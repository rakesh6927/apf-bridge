use crate::adb::{self, AdbError};
use crate::proto::v1::{
    Connection, ConsentAsk, DeviceEntry, DeviceListResult, DeviceShell, DeviceShellResult,
    ErrorBody, ErrorCode, Platform, Scope, SourceStatus, TrustState,
};
use crate::ws::Server;
use serde_json::json;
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

async fn android(server: &Server) -> (Vec<DeviceEntry>, SourceStatus) {
    let Some(bin) = server.app.adb_bin() else {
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
        if server.app.frida_version(&d.serial).is_some() {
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
    let ((mut devices, adb), (ios_devices, libimobile)) =
        tokio::join!(android(server), super::ios::list(server));
    devices.extend(ios_devices);
    let mut result = DeviceListResult {
        devices,
        ..Default::default()
    };
    result.sources.insert("adb".into(), adb);
    result.sources.insert("libimobile".into(), libimobile);
    result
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
    use super::shell_capability;

    #[test]
    fn destructive_pm_commands_get_their_own_capability() {
        let cap = |c: &str| shell_capability(&c.split(' ').map(String::from).collect::<Vec<_>>());
        assert_eq!(cap("pm uninstall a.b"), "install.remove");
        assert_eq!(cap("/system/bin/pm clear a.b"), "device.app_clear");
        assert_eq!(cap("pm disable-user a.b"), "device.app_disable");
        assert_eq!(cap("pm list packages"), "device.shell");
    }
}
