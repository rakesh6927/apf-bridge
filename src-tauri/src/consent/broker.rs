//! Decides every consent request. Order: saved deny, scan grant, the
//! destructive/unknown floor (always prompt), saved allow, autonomy, prompt.
//! Every failure answers no, and nothing is allowed without an audit row.

use super::autonomy::AutonomyPosture;
use super::destructive::{is_destructive, is_known};
use super::store::{AuditEntry, Rule, Store};
use crate::consent_gate::{BoxFuture, ConsentGate};
use crate::proto::v1::{ConsentAsk, ConsentResult, Decision, Scope};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// How long an "allow once" from `consent.ask` waits for its device operation.
const ONCE_GRANT_TTL: Duration = Duration::from_secs(60);

/// What the operator is shown.
#[derive(Debug, Clone, Serialize)]
pub struct Card {
    pub capability: String,
    pub udid: Option<String>,
    pub package: Option<String>,
    pub summary: String,
    pub details: serde_json::Map<String, serde_json::Value>,
    pub destructive: bool,
    /// False when "allow always" is not offered.
    pub can_always: bool,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(tag = "choice", rename_all = "snake_case")]
pub enum Answer {
    Deny,
    Once,
    Scan,
    Always { any_device: bool, any_package: bool },
}

pub trait ConsentUi: Send + Sync {
    /// Show one card and wait for the click. `None` means no UI can show it.
    fn prompt(&self, card: Card) -> BoxFuture<'_, Option<Answer>>;
}

type Key = (String, Option<String>);

#[derive(Default)]
struct Grants {
    scan: HashSet<Key>,
    once: HashMap<Key, Instant>,
    /// Bumped when the connection ends, so a late click grants nothing.
    epoch: u64,
}

struct Verdict {
    result: ConsentResult,
    resolver: &'static str,
}

fn allow(scope: Scope, resolver: &'static str) -> Verdict {
    Verdict {
        result: ConsentResult {
            decision: Decision::Allow,
            scope_granted: Some(scope),
            reason: None,
        },
        resolver,
    }
}

fn refuse(decision: Decision, reason: &str, resolver: &'static str) -> Verdict {
    Verdict {
        result: ConsentResult {
            decision,
            scope_granted: None,
            reason: Some(reason.into()),
        },
        resolver,
    }
}

fn package_of(r: &ConsentAsk) -> Option<&str> {
    r.details.get("package").and_then(|v| v.as_str())
}

fn destructive_request(r: &ConsentAsk) -> bool {
    is_destructive(&r.capability)
        || r.details.get("destructive").and_then(|v| v.as_bool()) == Some(true)
}

pub struct ConsentBroker {
    /// `None` when the database could not be opened: everything is refused.
    store: Option<Arc<Store>>,
    autonomy: RwLock<AutonomyPosture>,
    autonomy_file: Option<PathBuf>,
    ui: Arc<dyn ConsentUi>,
    timeout: Duration,
    grants: Mutex<Grants>,
    /// One card at a time, oldest first.
    queue: tokio::sync::Mutex<()>,
}

impl ConsentBroker {
    pub fn new(store: Option<Arc<Store>>, ui: Arc<dyn ConsentUi>) -> Self {
        Self {
            store,
            autonomy: RwLock::default(),
            autonomy_file: None,
            ui,
            timeout: DEFAULT_TIMEOUT,
            grants: Mutex::default(),
            queue: tokio::sync::Mutex::new(()),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Load the posture from `env` if set, else from `file`. An unreadable or
    /// unrecognized posture is `Off`, loudly.
    pub fn with_autonomy_from(mut self, env: Option<String>, file: PathBuf) -> Self {
        let text = match env {
            Some(v) => Ok(v),
            None => match std::fs::read_to_string(&file) {
                Ok(t) => serde_json::from_str::<String>(&t).map_err(|e| e.to_string()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok("off".into()),
                Err(e) => Err(e.to_string()),
            },
        };
        let posture = text
            .and_then(|t| AutonomyPosture::parse(&t))
            .unwrap_or_else(|e| {
                eprintln!("apf-bridge: WARN autonomy posture not loaded, using off: {e}");
                self.record(
                    "autonomy.load",
                    None,
                    None,
                    &refuse(Decision::Deny, &e, "autonomy"),
                );
                AutonomyPosture::Off
            });
        self.autonomy = RwLock::new(posture);
        self.autonomy_file = Some(file);
        self
    }

    pub fn store(&self) -> Option<&Store> {
        self.store.as_deref()
    }

    pub fn autonomy(&self) -> AutonomyPosture {
        self.autonomy.read().expect("autonomy lock").clone()
    }

    /// Persist first: a posture that cannot be saved is not applied.
    pub fn set_autonomy(&self, text: &str) -> Result<(), String> {
        let posture = AutonomyPosture::parse(text)?;
        if let Some(file) = &self.autonomy_file {
            let json = serde_json::to_string(&posture.to_text()).map_err(|e| e.to_string())?;
            std::fs::write(file, json).map_err(|e| e.to_string())?;
        }
        *self.autonomy.write().expect("autonomy lock") = posture;
        Ok(())
    }

    fn record(
        &self,
        capability: &str,
        udid: Option<&str>,
        package: Option<&str>,
        v: &Verdict,
    ) -> bool {
        let Some(store) = &self.store else {
            return false;
        };
        let decision = match v.result.decision {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
            Decision::OperatorAway => "operator_away",
        };
        let scope = v.result.scope_granted.map(|s| match s {
            Scope::Once => "once",
            Scope::Scan => "scan",
            Scope::Always => "always",
        });
        store
            .audit(&AuditEntry {
                capability,
                udid,
                package,
                decision,
                scope,
                reason: v.result.reason.as_deref(),
                resolver: v.resolver,
            })
            .map_err(|e| eprintln!("apf-bridge: WARN consent audit write failed: {e}"))
            .is_ok()
    }

    /// Audit the verdict; an allow that cannot be recorded becomes a refusal.
    fn finish(&self, r: &ConsentAsk, v: Verdict) -> ConsentResult {
        let recorded = self.record(&r.capability, r.udid.as_deref(), package_of(r), &v);
        if !recorded && v.result.decision == Decision::Allow {
            return refuse(Decision::OperatorAway, "persist_failed", v.resolver).result;
        }
        v.result
    }

    /// Answers that need no prompt. `None` means ask the operator.
    fn without_prompt(&self, r: &ConsentAsk) -> Option<Verdict> {
        let Some(store) = &self.store else {
            return Some(refuse(Decision::OperatorAway, "store_unavailable", "rule"));
        };
        let rule = match store.lookup(&r.capability, r.udid.as_deref(), package_of(r)) {
            Ok(rule) => rule,
            Err(_) => return Some(refuse(Decision::OperatorAway, "store_unavailable", "rule")),
        };
        if rule.as_ref().is_some_and(|x| x.decision == "deny") {
            return Some(refuse(Decision::Deny, "denied_by_rule", "rule"));
        }
        let key = (r.capability.clone(), r.udid.clone());
        if self.grants.lock().expect("grants lock").scan.contains(&key) {
            return Some(allow(Scope::Scan, "ui"));
        }
        let destructive = destructive_request(r);
        if destructive || !is_known(&r.capability) {
            return None;
        }
        if rule.is_some() {
            return Some(allow(Scope::Always, "rule"));
        }
        self.autonomy()
            .allows(&r.capability, destructive)
            .then(|| allow(Scope::Scan, "autonomy"))
    }

    async fn prompt(&self, r: &ConsentAsk) -> Verdict {
        let destructive = destructive_request(r);
        let package = package_of(r).map(str::to_string);
        let resolver = if !is_known(&r.capability) {
            "unknown_cap_prompt"
        } else if destructive {
            "hard_deny"
        } else {
            "ui"
        };
        let card = Card {
            capability: r.capability.clone(),
            udid: r.udid.clone(),
            package: package.clone(),
            summary: r.summary.clone(),
            details: r.details.clone(),
            destructive,
            can_always: !destructive
                && is_known(&r.capability)
                && (r.udid.is_some() || package.is_some()),
            timeout_ms: self.timeout.as_millis() as u64,
        };
        let can_always = card.can_always;
        let epoch = self.grants.lock().expect("grants lock").epoch;
        let answer = match tokio::time::timeout(self.timeout, self.ui.prompt(card)).await {
            Err(_) => return refuse(Decision::OperatorAway, "timeout", resolver),
            Ok(None) => return refuse(Decision::OperatorAway, "ui_not_mounted", resolver),
            Ok(Some(a)) => a,
        };
        if self.grants.lock().expect("grants lock").epoch != epoch {
            return refuse(Decision::OperatorAway, "connection_closed", resolver);
        }
        match answer {
            Answer::Deny => refuse(Decision::Deny, "operator_denied", resolver),
            Answer::Once => allow(Scope::Once, resolver),
            Answer::Scan => {
                let key = (r.capability.clone(), r.udid.clone());
                self.grants.lock().expect("grants lock").scan.insert(key);
                allow(Scope::Scan, resolver)
            }
            // Not offered, so not honoured beyond this one call.
            Answer::Always { .. } if !can_always => allow(Scope::Once, resolver),
            Answer::Always {
                any_device,
                any_package,
            } => {
                let pick = |any: bool, value: Option<&str>| match value {
                    Some(v) if !any => v.to_string(),
                    _ => "*".to_string(),
                };
                let rule = Rule {
                    id: 0,
                    capability: r.capability.clone(),
                    udid_pattern: pick(any_device, r.udid.as_deref()),
                    package_pattern: pick(any_package, package.as_deref()),
                    decision: "allow".into(),
                    match_count: 0,
                };
                match self.store.as_ref().map(|s| s.add_rule(&rule, "operator")) {
                    Some(Ok(_)) => allow(Scope::Always, resolver),
                    other => {
                        eprintln!("apf-bridge: WARN rule not saved: {other:?}");
                        refuse(Decision::OperatorAway, "persist_failed", resolver)
                    }
                }
            }
        }
    }

    pub async fn decide(&self, r: &ConsentAsk) -> ConsentResult {
        if let Some(v) = self.without_prompt(r) {
            return self.finish(r, v);
        }
        let _turn = self.queue.lock().await;
        // The card ahead of us may have granted this for the scan.
        let v = match self.without_prompt(r) {
            Some(v) => v,
            None => self.prompt(r).await,
        };
        self.finish(r, v)
    }
}

impl ConsentGate for ConsentBroker {
    fn ask(&self, request: ConsentAsk) -> BoxFuture<'_, ConsentResult> {
        Box::pin(async move {
            let result = self.decide(&request).await;
            if result.scope_granted == Some(Scope::Once) {
                let key = (request.capability, request.udid);
                let mut grants = self.grants.lock().expect("grants lock");
                grants.once.insert(key, Instant::now() + ONCE_GRANT_TTL);
            }
            result
        })
    }

    fn authorize(&self, request: ConsentAsk) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let key = (request.capability.clone(), request.udid.clone());
            let granted = self.grants.lock().expect("grants lock").once.remove(&key);
            let result = match granted {
                // A deny rule added since the click still wins.
                Some(expiry) if Instant::now() < expiry => match self.without_prompt(&request) {
                    Some(v) if v.result.decision != Decision::Allow => self.finish(&request, v),
                    _ => self.finish(&request, allow(Scope::Once, "ui")),
                },
                _ => self.decide(&request).await,
            };
            match result.decision {
                Decision::Allow => Ok(()),
                _ => Err(result.reason.unwrap_or_else(|| "denied".into())),
            }
        })
    }

    fn connection_closed(&self) {
        let mut grants = self.grants.lock().expect("grants lock");
        grants.scan.clear();
        grants.once.clear();
        grants.epoch += 1;
    }
}
