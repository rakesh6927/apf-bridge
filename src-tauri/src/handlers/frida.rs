//! `frida.*` handlers (protocol v1) — #3029.
//!
//! Every device-touching call is consent-gated BEFORE the Frida runtime is
//! touched (`frida.attach` / `frida.spawn` / `frida.script.load`; scope
//! `once`). `frida.script.unload` and `frida.detach` are teardown — they end
//! instrumentation rather than start it, so they are not prompted (the
//! capability list in `consent/destructive.rs` has no `frida.detach`; gating
//! them would prompt as unknown capabilities on every teardown).

use crate::adb;
use crate::handlers::devices;
use crate::proto::v1::{
    ConsentAsk, ErrorBody, ErrorCode, FridaAttach, FridaDetach, FridaDetachResult,
    FridaScriptLoad, FridaScriptLoadResult, FridaScriptRef, FridaSession, Scope, Target,
};
use crate::ws::Server;
use serde_json::{json, Map};

const MAX_ID_CHARS: usize = 128;

fn bad(message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, message)
}

fn validate_udid(udid: &str) -> Result<(), ErrorBody> {
    adb::validate_arg("udid", udid).map_err(|_| {
        bad("udid must be non-empty and free of control characters").with(json!({ "udid": udid }))
    })
}

fn validate_target(target: &Target) -> Result<(), ErrorBody> {
    match target {
        Target::Pid(pid) if *pid > 0 => Ok(()),
        Target::Pid(_) => Err(bad("target.pid must be a positive process id")),
        Target::Package(pkg) => {
            let ok = !pkg.is_empty()
                && pkg.len() <= 255
                && !pkg.starts_with('.')
                && pkg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            if ok {
                Ok(())
            } else {
                Err(bad("target.package is not a package name").with(json!({ "package": pkg })))
            }
        }
    }
}

fn validate_id(name: &str, value: &str) -> Result<(), ErrorBody> {
    let ok = !value.is_empty()
        && value.len() <= MAX_ID_CHARS
        && value.chars().all(|c| c.is_ascii_graphic());
    if ok {
        Ok(())
    } else {
        Err(bad(format!(
            "{name} must be 1-{MAX_ID_CHARS} printable ASCII characters"
        )))
    }
}

async fn require_consent(server: &Server, ask: ConsentAsk) -> Result<(), ErrorBody> {
    server.gate.authorize(ask).await.map_err(|reason| {
        ErrorBody::new(ErrorCode::NotAuthorized, "consent not granted")
            .with(json!({ "reason": reason }))
    })
}

fn target_desc(target: &Target) -> String {
    match target {
        Target::Pid(pid) => format!("pid {pid}"),
        Target::Package(pkg) => pkg.clone(),
    }
}

pub async fn attach(server: &Server, r: FridaAttach) -> Result<FridaSession, ErrorBody> {
    validate_udid(&r.udid)?;
    validate_target(&r.target)?;
    devices::require_android(server, &r.udid).await?;
    let mut details = Map::new();
    details.insert("target".into(), json!(target_desc(&r.target)));
    if let Target::Package(pkg) = &r.target {
        details.insert("package".into(), json!(pkg));
    }
    require_consent(
        server,
        ConsentAsk {
            capability: "frida.attach".into(),
            udid: Some(r.udid.clone()),
            summary: format!("Attach frida to {} on {}", target_desc(&r.target), r.udid),
            details,
            scope: Scope::Once,
        },
    )
    .await?;
    server.app.frida_runtime().attach(&r.udid, &r.target).await
}

pub async fn spawn(server: &Server, r: FridaAttach) -> Result<FridaSession, ErrorBody> {
    validate_udid(&r.udid)?;
    validate_target(&r.target)?;
    let Target::Package(pkg) = &r.target else {
        return Err(bad("frida.spawn needs target.package"));
    };
    devices::require_android(server, &r.udid).await?;
    let mut details = Map::new();
    details.insert("package".into(), json!(pkg));
    details.insert("target".into(), json!(pkg));
    require_consent(
        server,
        ConsentAsk {
            capability: "frida.spawn".into(),
            udid: Some(r.udid.clone()),
            summary: format!("Spawn {pkg} under frida on {}", r.udid),
            details,
            scope: Scope::Once,
        },
    )
    .await?;
    server.app.frida_runtime().spawn(&r.udid, &r.target).await
}

pub async fn script_load(
    server: &Server,
    r: FridaScriptLoad,
) -> Result<FridaScriptLoadResult, ErrorBody> {
    validate_id("session_id", &r.session_id)?;
    validate_id("script_id", &r.script_id)?;
    if r.source.is_empty() {
        return Err(bad("frida.script.load needs a non-empty source"));
    }
    let mut details = Map::new();
    details.insert("session_id".into(), json!(r.session_id));
    details.insert("script_id".into(), json!(r.script_id));
    details.insert("source_bytes".into(), json!(r.source.len()));
    require_consent(
        server,
        ConsentAsk {
            capability: "frida.script.load".into(),
            udid: None,
            summary: format!(
                "Load frida script {} ({} bytes) into session {}",
                r.script_id,
                r.source.len(),
                r.session_id
            ),
            details,
            scope: Scope::Once,
        },
    )
    .await?;
    server
        .app
        .frida_runtime()
        .script_load(&r.session_id, &r.script_id, &r.source)
        .await
}

pub async fn script_unload(server: &Server, r: FridaScriptRef) -> Result<(), ErrorBody> {
    validate_id("session_id", &r.session_id)?;
    validate_id("script_id", &r.script_id)?;
    server
        .app
        .frida_runtime()
        .script_unload(&r.session_id, &r.script_id)
        .await
}

pub async fn detach(server: &Server, r: FridaDetach) -> Result<FridaDetachResult, ErrorBody> {
    validate_id("session_id", &r.session_id)?;
    server.app.frida_runtime().detach(&r.session_id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_validated() {
        assert!(validate_target(&Target::Pid(123)).is_ok());
        assert!(validate_target(&Target::Pid(0)).is_err());
        assert!(validate_target(&Target::Package("com.example.app".into())).is_ok());
        assert!(validate_target(&Target::Package("bad pkg".into())).is_err());
        assert!(validate_target(&Target::Package(";drop".into())).is_err());
        assert!(validate_target(&Target::Package(".hidden".into())).is_err());
        assert!(validate_target(&Target::Package(String::new())).is_err());
    }

    #[test]
    fn ids_are_printable_and_bounded() {
        assert!(validate_id("session_id", "sess-1").is_ok());
        assert!(validate_id("session_id", "").is_err());
        assert!(validate_id("session_id", "a b").is_err());
        assert!(validate_id("session_id", "a\nb").is_err());
        assert!(validate_id("session_id", &"x".repeat(129)).is_err());
    }
}
