use crate::adb::{self, AdbError};
use crate::http::AppState;
use crate::proto::v1::{
    Connection, ConsentAsk, DeviceChanged, DeviceEntry, DeviceListResult, DeviceShell,
    DeviceShellResult, Empty, ErrorBody, ErrorCode, Message, Platform, Scope, SourceStatus,
    TrustState,
};
use crate::ws::Server;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// Below the APF client's 30 s request timeout, so APF gets a real error.
const SHELL_TIMEOUT: Duration = Duration::from_secs(25);

fn status(reason: Option<String>) -> SourceStatus {
    SourceStatus {
        available: reason.is_none(),
        reason,
    }
}

fn adb_reason(error: &AdbError) -> String {
    match error {
        AdbError::NotFound => "tool_missing".into(),
        AdbError::Timeout => "timeout".into(),
        AdbError::Command { stderr } => format!("adb_error: {}", stderr.trim()),
        AdbError::Spawn(e) => format!("adb_spawn_failed: {e}"),
        AdbError::InvalidArg(e) => format!("invalid_argument: {e}"),
    }
}

async fn android(app: &Arc<AppState>) -> (Vec<DeviceEntry>, SourceStatus) {
    let Some(bin) = app.adb_bin() else {
        return (Vec::new(), status(Some("tool_missing".into())));
    };
    let devices = match adb::list_devices(&bin).await {
        Ok(d) => d,
        Err(e) => return (Vec::new(), status(Some(adb_reason(&e)))),
    };
    let mut out = Vec::new();
    for d in devices {
        let os_version = if d.state == "device" {
            adb::run(
                &bin,
                &[
                    "-s",
                    &d.serial,
                    "shell",
                    "getprop",
                    "ro.build.version.release",
                ],
            )
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        } else {
            None
        };
        let mut capabilities = vec!["adb".to_string()];
        if app.frida_version(&d.serial).is_some() {
            capabilities.push("frida".into());
        }
        let model = Some(d.model).filter(|m| !m.is_empty());
        out.push(DeviceEntry {
            udid: d.serial,
            platform: Platform::Android,
            name: model.clone(),
            model,
            os_version,
            trust_state: match d.state.as_str() {
                "device" => TrustState::Trusted,
                "unauthorized" => TrustState::Untrusted,
                "authorizing" => TrustState::Pending,
                _ => TrustState::Unknown,
            },
            connection: match d.transport {
                adb::Transport::Usb => Connection::Usb,
                adb::Transport::Tcp => Connection::Network,
            },
            capabilities,
        });
    }
    (out, status(None))
}

pub async fn list(server: &Server) -> DeviceListResult {
    list_app(&server.app).await
}

/// The device list for any caller that only holds the shared state (the
/// hotplug poller — #3029).
pub async fn list_app(app: &Arc<AppState>) -> DeviceListResult {
    let ((mut devices, adb), (ios_devices, libimobile)) =
        tokio::join!(android(app), super::ios::list(app));
    devices.extend(ios_devices);
    let mut result = DeviceListResult {
        devices,
        ..Default::default()
    };
    result.sources.insert("adb".into(), adb);
    result.sources.insert("libimobile".into(), libimobile);
    result
}

/// Require adb + an ATTACHED Android device with this serial. Shared by the
/// consent-gated handlers so a missing tool / unknown device is reported
/// before the operator is ever prompted.
pub async fn require_android(server: &Server, udid: &str) -> Result<(), ErrorBody> {
    let tool_missing = |m: String| {
        ErrorBody::new(ErrorCode::ToolMissing, m).with(json!({ "tool": "adb" }))
    };
    let Some(bin) = server.app.adb_bin() else {
        return Err(tool_missing("adb not found".into()));
    };
    let attached = adb::list_devices(&bin)
        .await
        .map_err(|e| tool_missing(adb_reason(&e)))?;
    if attached.iter().any(|d| d.serial == udid) {
        Ok(())
    } else {
        Err(ErrorBody::new(ErrorCode::DeviceNotFound, "no such device")
            .with(json!({ "udid": udid })))
    }
}

/// Diff two device snapshots into `event.device.changed` payloads: a new
/// serial is `connected`, a vanished one `disconnected`, a trust-state
/// change `trust_changed`. Pure so the hotplug contract is testable without
/// adb. Keyed by udid (deterministic order via BTreeMap).
pub fn device_changes(
    prev: &BTreeMap<String, DeviceEntry>,
    next: &BTreeMap<String, DeviceEntry>,
) -> Vec<DeviceChanged> {
    let mut out = Vec::new();
    for (udid, dev) in next {
        match prev.get(udid) {
            None => out.push(DeviceChanged {
                change: "connected".into(),
                device: dev.clone(),
            }),
            Some(old) if old.trust_state != dev.trust_state => out.push(DeviceChanged {
                change: "trust_changed".into(),
                device: dev.clone(),
            }),
            _ => {}
        }
    }
    for (udid, old) in prev {
        if !next.contains_key(udid) {
            out.push(DeviceChanged {
                change: "disconnected".into(),
                device: old.clone(),
            });
        }
    }
    out
}

fn hotplug_period() -> Duration {
    let ms = std::env::var("APF_BRIDGE_HOTPLUG_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(2500);
    Duration::from_millis(ms)
}

fn snapshot(result: DeviceListResult) -> BTreeMap<String, DeviceEntry> {
    result
        .devices
        .into_iter()
        .map(|d| (d.udid.clone(), d))
        .collect()
}

/// Poll the device list every `period` and push one `event.device.changed`
/// per difference until the subscription is stopped (unsubscribe, disconnect
/// — the poller task is aborted) or the event channel closes.
pub async fn poll_hotplug(
    app: Arc<AppState>,
    tx: tokio::sync::mpsc::UnboundedSender<Message>,
    period: Duration,
) {
    let mut prev = snapshot(list_app(&app).await);
    loop {
        tokio::time::sleep(period).await;
        let next = snapshot(list_app(&app).await);
        for change in device_changes(&prev, &next) {
            if tx.send(Message::EventDeviceChanged(change)).is_err() {
                return;
            }
        }
        prev = next;
    }
}

/// `device.subscribe` — acknowledge, then arm the hotplug poller (#3029).
/// Re-subscribing replaces the running poller (idempotent).
pub async fn subscribe(server: &Server) -> Result<Empty, ErrorBody> {
    let Some(tx) = server.event_sender() else {
        return Err(ErrorBody::new(
            ErrorCode::Internal,
            "no live connection for device events",
        ));
    };
    let period = hotplug_period();
    server.replace_hotplug(tokio::spawn(poll_hotplug(
        server.app.clone(),
        tx,
        period,
    )));
    Ok(Empty {})
}

/// `device.unsubscribe` — stop the hotplug poller (and its in-flight poll).
pub async fn unsubscribe(server: &Server) -> Result<Empty, ErrorBody> {
    server.stop_hotplug();
    Ok(Empty {})
}

/// The consent capability for a shell command; mirrors APF's device broker.
pub fn shell_capability(argv: &[String]) -> &'static str {
    let tool = argv
        .first()
        .map(|a| a.rsplit('/').next().unwrap_or(a))
        .unwrap_or_default();
    match (tool, argv.get(1).map(String::as_str)) {
        ("pm", Some("uninstall")) => "install.remove",
        ("pm", Some("clear")) => "device.app_clear",
        ("pm", Some("disable" | "disable-user" | "suspend")) => "device.app_disable",
        _ => "device.shell",
    }
}

pub async fn shell(server: &Server, r: DeviceShell) -> Result<DeviceShellResult, ErrorBody> {
    let bad = |m: String| ErrorBody::new(ErrorCode::BadRequest, m);
    adb::validate_arg("udid", &r.udid).map_err(|e| bad(adb_reason(&e)))?;
    // Control characters could hide part of the command on the consent card.
    if r.argv.is_empty() || r.argv.iter().any(|a| a.chars().any(char::is_control)) {
        return Err(bad(
            "argv must be non-empty and free of control characters".into()
        ));
    }
    let tool_missing =
        |m: String| ErrorBody::new(ErrorCode::ToolMissing, m).with(json!({ "tool": "adb" }));
    let Some(bin) = server.app.adb_bin() else {
        return Err(tool_missing("adb not found".into()));
    };
    let attached = adb::run(&bin, &["devices"])
        .await
        .map_err(|e| tool_missing(adb_reason(&e)))?;
    if !adb::parse_devices_output(&attached)
        .iter()
        .any(|d| d.serial == r.udid)
    {
        return Err(ErrorBody::new(ErrorCode::DeviceNotFound, "no such device")
            .with(json!({ "udid": r.udid })));
    }

    let command = r.argv.join(" ");
    let mut details = serde_json::Map::new();
    details.insert("command".into(), command.clone().into());
    server
        .gate
        .authorize(ConsentAsk {
            capability: shell_capability(&r.argv).into(),
            udid: Some(r.udid.clone()),
            summary: format!("adb shell {command}"),
            details,
            scope: Scope::Once,
        })
        .await
        .map_err(|reason| {
            ErrorBody::new(ErrorCode::NotAuthorized, "consent not granted")
                .with(json!({ "reason": reason }))
        })?;

    let mut args = vec!["-s", r.udid.as_str(), "shell"];
    args.extend(r.argv.iter().map(String::as_str));
    match adb::output(&bin, &args, SHELL_TIMEOUT).await {
        Ok(o) => Ok(DeviceShellResult {
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            exit_code: o.status.code().unwrap_or(-1),
        }),
        Err(AdbError::Timeout) => Err(ErrorBody::new(ErrorCode::Timeout, "operation timed out")
            .with(json!({ "op": "device.shell", "elapsed_ms": SHELL_TIMEOUT.as_millis() as u64 }))),
        Err(e) => Err(ErrorBody::new(ErrorCode::Internal, adb_reason(&e))),
    }
}

#[cfg(test)]
mod tests {
    use super::{device_changes, shell_capability};
    use crate::proto::v1::{Connection, DeviceEntry, Platform, TrustState};
    use std::collections::BTreeMap;

    #[test]
    fn destructive_pm_commands_get_their_own_capability() {
        let cap = |c: &str| shell_capability(&c.split(' ').map(String::from).collect::<Vec<_>>());
        assert_eq!(cap("pm uninstall a.b"), "install.remove");
        assert_eq!(cap("/system/bin/pm clear a.b"), "device.app_clear");
        assert_eq!(cap("pm disable-user a.b"), "device.app_disable");
        assert_eq!(cap("pm list packages"), "device.shell");
    }

    fn device(udid: &str, trust: TrustState) -> DeviceEntry {
        DeviceEntry {
            udid: udid.into(),
            platform: Platform::Android,
            name: None,
            model: None,
            os_version: None,
            trust_state: trust,
            connection: Connection::Usb,
            capabilities: vec!["adb".into()],
        }
    }

    fn snap(devs: Vec<DeviceEntry>) -> BTreeMap<String, DeviceEntry> {
        devs.into_iter().map(|d| (d.udid.clone(), d)).collect()
    }

    #[test]
    fn device_changes_reports_connect_disconnect_and_trust() {
        let before = snap(vec![
            device("A", TrustState::Trusted),
            device("B", TrustState::Pending),
        ]);
        let after = snap(vec![
            device("A", TrustState::Trusted),
            device("B", TrustState::Trusted),
            device("C", TrustState::Trusted),
        ]);
        let changes = device_changes(&before, &after);
        // B -> trust_changed, C -> connected (A unchanged, nothing disconnected)
        assert_eq!(changes.len(), 2, "{changes:?}");
        let by_udid: BTreeMap<_, _> = changes
            .into_iter()
            .map(|c| (c.device.udid.clone(), c.change))
            .collect();
        assert_eq!(by_udid.get("B").map(String::as_str), Some("trust_changed"));
        assert_eq!(by_udid.get("C").map(String::as_str), Some("connected"));
    }

    #[test]
    fn device_changes_reports_disconnect_with_the_old_entry() {
        let before = snap(vec![device("A", TrustState::Trusted)]);
        let after = BTreeMap::new();
        let changes = device_changes(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].change, "disconnected");
        assert_eq!(changes[0].device.udid, "A");
    }

    #[test]
    fn device_changes_is_empty_for_an_identical_snapshot() {
        let before = snap(vec![device("A", TrustState::Trusted)]);
        let after = snap(vec![device("A", TrustState::Trusted)]);
        assert!(device_changes(&before, &after).is_empty());
    }
}
