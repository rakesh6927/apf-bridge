//! Saved rules and the append-only audit log (SQLite).

use super::destructive::{is_destructive, is_known};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS consent_rules (
  id INTEGER PRIMARY KEY,
  capability TEXT NOT NULL,
  udid_pattern TEXT NOT NULL,
  package_pattern TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('allow','deny')),
  scope TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  last_matched_at TEXT,
  match_count INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_consent_rules_capability ON consent_rules(capability);
CREATE TABLE IF NOT EXISTS consent_audit (
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  capability TEXT NOT NULL,
  udid TEXT,
  package TEXT,
  decision TEXT NOT NULL,
  scope TEXT,
  reason TEXT,
  resolver TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS consent_audit_no_update BEFORE UPDATE ON consent_audit
  BEGIN SELECT RAISE(ABORT, 'consent_audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS consent_audit_no_delete BEFORE DELETE ON consent_audit
  BEGIN SELECT RAISE(ABORT, 'consent_audit is append-only'); END;
";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: i64,
    pub capability: String,
    pub udid_pattern: String,
    pub package_pattern: String,
    /// `allow` | `deny`
    pub decision: String,
    #[serde(default)]
    pub match_count: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub ts: String,
    pub capability: String,
    pub udid: Option<String>,
    pub package: Option<String>,
    pub decision: String,
    pub scope: Option<String>,
    pub reason: Option<String>,
    pub resolver: String,
}

pub struct AuditEntry<'a> {
    pub capability: &'a str,
    pub udid: Option<&'a str>,
    pub package: Option<&'a str>,
    pub decision: &'a str,
    pub scope: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub resolver: &'a str,
}

/// A literal, or a literal prefix followed by one trailing `*`.
fn matches(pattern: &str, value: Option<&str>) -> bool {
    match pattern.strip_suffix('*') {
        Some("") => true,
        Some(prefix) => value.is_some_and(|v| v.starts_with(prefix)),
        None => value == Some(pattern),
    }
}

fn valid_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && (pattern == "*" || !pattern.trim_end_matches('*').is_empty())
        && pattern.matches('*').count() <= usize::from(pattern.ends_with('*'))
}

pub fn validate_rule(rule: &Rule) -> Result<(), String> {
    let cap = rule.capability.as_str();
    let allow = match rule.decision.as_str() {
        "allow" => true,
        "deny" => false,
        other => return Err(format!("decision must be allow or deny, got {other:?}")),
    };
    match cap.strip_suffix(".*") {
        Some(prefix) => {
            let prefix = format!("{prefix}.");
            if !super::destructive::all()
                .iter()
                .any(|c| c.starts_with(&prefix))
            {
                return Err(format!("no known capability matches {cap:?}"));
            }
        }
        None if !is_known(cap) => return Err(format!("unknown capability {cap:?}")),
        None if allow && is_destructive(cap) => {
            return Err(format!("{cap} is destructive and cannot be always allowed"))
        }
        None => {}
    }
    for p in [&rule.udid_pattern, &rule.package_pattern] {
        if !valid_pattern(p) {
            return Err(format!("invalid pattern {p:?}"));
        }
    }
    if allow && rule.udid_pattern == "*" && rule.package_pattern == "*" {
        return Err("a rule cannot allow any package on any device".into());
    }
    Ok(())
}

pub struct Store(Mutex<Connection>);

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::init(Connection::open(path).map_err(|e| e.to_string())?)
    }

    pub fn in_memory() -> Result<Self, String> {
        Self::init(Connection::open_in_memory().map_err(|e| e.to_string())?)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        Ok(Self(Mutex::new(conn)))
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T, String> {
        f(&self.0.lock().expect("consent db lock")).map_err(|e| e.to_string())
    }

    /// Test seam (failure injection).
    pub fn execute_batch(&self, sql: &str) -> Result<(), String> {
        self.with(|c| c.execute_batch(sql))
    }

    pub fn add_rule(&self, rule: &Rule, created_by: &str) -> Result<i64, String> {
        validate_rule(rule)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO consent_rules (capability, udid_pattern, package_pattern, decision, scope, created_at, created_by)
                 VALUES (?1, ?2, ?3, ?4, 'always', datetime('now'), ?5)",
                params![rule.capability, rule.udid_pattern, rule.package_pattern, rule.decision, created_by],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn delete_rule(&self, id: i64) -> Result<(), String> {
        self.with(|c| {
            c.execute("DELETE FROM consent_rules WHERE id = ?1", [id])
                .map(|_| ())
        })
    }

    pub fn rules(&self) -> Result<Vec<Rule>, String> {
        self.with(|c| {
            let mut q = c.prepare(
                "SELECT id, capability, udid_pattern, package_pattern, decision, match_count
                 FROM consent_rules ORDER BY id",
            )?;
            let rows = q.query_map([], |r| {
                Ok(Rule {
                    id: r.get(0)?,
                    capability: r.get(1)?,
                    udid_pattern: r.get(2)?,
                    package_pattern: r.get(3)?,
                    decision: r.get(4)?,
                    match_count: r.get(5)?,
                })
            })?;
            rows.collect()
        })
    }

    /// The rule that applies, if any. Any matching `deny` wins; among the rest
    /// an exact capability and longer patterns are preferred.
    pub fn lookup(
        &self,
        capability: &str,
        udid: Option<&str>,
        package: Option<&str>,
    ) -> Result<Option<Rule>, String> {
        let best = self
            .rules()?
            .into_iter()
            .filter(|r| {
                matches(&r.capability, Some(capability))
                    && matches(&r.udid_pattern, udid)
                    && matches(&r.package_pattern, package)
            })
            .max_by_key(|r| {
                (
                    r.decision == "deny",
                    r.capability == capability,
                    r.udid_pattern.trim_end_matches('*').len()
                        + r.package_pattern.trim_end_matches('*').len(),
                )
            });
        if let Some(r) = &best {
            self.with(|c| {
                c.execute(
                    "UPDATE consent_rules SET match_count = match_count + 1,
                     last_matched_at = datetime('now') WHERE id = ?1",
                    [r.id],
                )
            })?;
        }
        Ok(best)
    }

    pub fn audit(&self, e: &AuditEntry<'_>) -> Result<(), String> {
        self.with(|c| {
            c.execute(
                "INSERT INTO consent_audit (ts, capability, udid, package, decision, scope, reason, resolver)
                 VALUES (datetime('now'), ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![e.capability, e.udid, e.package, e.decision, e.scope, e.reason, e.resolver],
            )
            .map(|_| ())
        })
    }

    /// Newest first. Empty filters match everything; `limit` of -1 is all.
    pub fn audit_rows(
        &self,
        capability: &str,
        decision: &str,
        resolver: &str,
        offset: i64,
        limit: i64,
    ) -> Result<Vec<AuditRow>, String> {
        self.with(|c| {
            let mut q = c.prepare(
                "SELECT id, ts, capability, udid, package, decision, scope, reason, resolver
                 FROM consent_audit
                 WHERE (?1 = '' OR capability = ?1) AND (?2 = '' OR decision = ?2)
                   AND (?3 = '' OR resolver = ?3)
                 ORDER BY id DESC LIMIT ?5 OFFSET ?4",
            )?;
            let rows = q.query_map(
                params![capability, decision, resolver, offset, limit],
                |r| {
                    Ok(AuditRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        capability: r.get(2)?,
                        udid: r.get(3)?,
                        package: r.get(4)?,
                        decision: r.get(5)?,
                        scope: r.get(6)?,
                        reason: r.get(7)?,
                        resolver: r.get(8)?,
                    })
                },
            )?;
            rows.collect()
        })
    }
}
