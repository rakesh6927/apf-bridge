//! Process wrapper. Security invariants: no shell; UDIDs are validated before
//! they become arguments; binary paths are resolved once and never again.

use super::parse;
use super::types::*;
use super::windows_driver::check_driver;
use crate::adb::resolve_in_path;
use crate::proto::v1::{Connection, TrustState};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const APPS_TIMEOUT: Duration = Duration::from_secs(30);

/// Accepts `8hex-16hex` (A12 and later), 40 hex (earlier devices) and 25 hex.
pub fn validate_udid(udid: &str) -> Result<(), IosError> {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let ok = match udid.split_once('-') {
        Some((a, b)) => a.len() == 8 && b.len() == 16 && hex(a) && hex(b),
        None => matches!(udid.len(), 25 | 40) && hex(udid),
    };
    if ok {
        Ok(())
    } else {
        Err(IosError::InvalidUdid(udid.to_string()))
    }
}

pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        "Install libimobiledevice and add it to PATH; iTunes or Apple Mobile Device Support is also required."
    } else if cfg!(target_os = "macos") {
        "brew install libimobiledevice ideviceinstaller"
    } else {
        "sudo apt install libimobiledevice-utils ideviceinstaller"
    }
}

/// The five allowed binaries, resolved once.
#[derive(Debug, Clone)]
pub struct Tools {
    id: Option<PathBuf>,
    info: Option<PathBuf>,
    pair: Option<PathBuf>,
    installer: Option<PathBuf>,
    syslog: Option<PathBuf>,
    probe_timeout: Duration,
}

impl Tools {
    pub fn resolve(path_env: Option<&OsStr>) -> Self {
        let find = |name: &str| {
            let file = if cfg!(windows) {
                format!("{name}.exe")
            } else {
                name.to_string()
            };
            resolve_in_path(path_env, &[&file])
        };
        Self {
            id: find("idevice_id"),
            info: find("ideviceinfo"),
            pair: find("idevicepair"),
            installer: find("ideviceinstaller"),
            syslog: find("idevicesyslog"),
            probe_timeout: PROBE_TIMEOUT,
        }
    }

    /// Test seam.
    pub fn with_probe_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    async fn output(
        bin: &Option<PathBuf>,
        name: &'static str,
        args: &[&str],
        limit: Duration,
    ) -> Result<Output, IosError> {
        let bin = bin.as_ref().ok_or(IosError::ToolMissing)?;
        let child = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        tokio::time::timeout(limit, child)
            .await
            .map_err(|_| IosError::Timeout)?
            .map_err(|e| IosError::SpawnFailed {
                bin: name,
                kind: e.kind(),
            })
    }

    async fn stdout(
        bin: &Option<PathBuf>,
        name: &'static str,
        args: &[&str],
        limit: Duration,
    ) -> Result<String, IosError> {
        let out = Self::output(bin, name, args, limit).await?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        Err(IosError::Command {
            bin: name,
            stderr: message_of(&out),
        })
    }

    pub async fn is_available(&self) -> AvailabilityReport {
        let windows_driver_ok = check_driver();
        let installed = self.id.is_some() && self.info.is_some() && self.pair.is_some();
        let version = Self::stdout(
            &self.info,
            "ideviceinfo",
            &["--version"],
            self.probe_timeout,
        )
        .await
        .ok()
        .and_then(|v| v.split_whitespace().last().map(str::to_string));
        let (reason, hint) = if !installed {
            (Some("tool_missing"), Some(install_hint()))
        } else if windows_driver_ok == Some(false) {
            (
                Some("windows_driver_missing"),
                Some("Install iTunes or Apple Mobile Device Support from https://www.apple.com/itunes/"),
            )
        } else {
            (None, None)
        };
        AvailabilityReport {
            installed,
            version,
            windows_driver_ok,
            reason: reason.map(str::to_string),
            install_hint: hint.map(str::to_string),
        }
    }

    /// UDIDs attached over USB.
    pub async fn device_ids(&self) -> Result<Vec<String>, IosError> {
        let listed = Self::stdout(&self.id, "idevice_id", &["-l"], self.probe_timeout)
            .await
            .map(|out| parse::parse_device_ids(&out));
        match listed {
            // Without the Apple driver an empty or failed listing means
            // nothing. A non-empty one proves a working driver is present.
            Ok(ids) if ids.is_empty() && check_driver() == Some(false) => {
                Err(IosError::WindowsDriverMissing)
            }
            Err(IosError::Command { .. }) if check_driver() == Some(false) => {
                Err(IosError::WindowsDriverMissing)
            }
            other => other,
        }
    }

    pub async fn trust_state(&self, udid: &str) -> Result<TrustState, IosError> {
        validate_udid(udid)?;
        let out = Self::output(
            &self.pair,
            "idevicepair",
            &["-u", udid, "validate"],
            self.probe_timeout,
        )
        .await?;
        Ok(if out.status.success() {
            TrustState::Trusted
        } else {
            parse::parse_trust_stderr(&message_of(&out))
        })
    }

    pub async fn device_info(&self, udid: &str) -> Result<DeviceInfo, IosError> {
        validate_udid(udid)?;
        let out =
            Self::stdout(&self.info, "ideviceinfo", &["-u", udid], self.probe_timeout).await?;
        let info = parse::parse_device_info(&out);
        if info.raw.is_empty() {
            return Err(IosError::Unparsed { bin: "ideviceinfo" });
        }
        Ok(info)
    }

    /// Every attached device, including unpaired ones. A device whose details
    /// cannot be read is still listed, with those fields empty.
    pub async fn list_devices(&self) -> Result<Vec<IosDevice>, IosError> {
        let mut devices = Vec::new();
        for udid in self.device_ids().await? {
            let trust_state = self.trust_state(&udid).await.unwrap_or(TrustState::Unknown);
            let info = match trust_state {
                TrustState::Trusted => self.device_info(&udid).await.unwrap_or_default(),
                _ => DeviceInfo::default(),
            };
            devices.push(IosDevice {
                udid,
                name: info.name,
                model: info.model,
                ios_version: info.ios_version,
                trust_state,
                connection: Connection::Usb,
            });
        }
        Ok(devices)
    }

    pub async fn list_apps(&self, udid: &str) -> Result<Vec<InstalledApp>, IosError> {
        validate_udid(udid)?;
        let run = |args: [&'static str; 1]| async move {
            Self::stdout(
                &self.installer,
                "ideviceinstaller",
                &["-u", udid, args[0]],
                APPS_TIMEOUT,
            )
            .await
        };
        // ideviceinstaller 1.1.1 and older spell the command `-l`.
        let out = match run(["list"]).await {
            Err(IosError::Command { .. }) => run(["-l"]).await?,
            other => other?,
        };
        parse::parse_apps(&out).ok_or(IosError::Unparsed {
            bin: "ideviceinstaller",
        })
    }

    /// Live syslog. Dropping the stream kills the process.
    pub fn stream_syslog(&self, udid: &str) -> Result<SyslogStream, IosError> {
        validate_udid(udid)?;
        let bin = self.syslog.as_ref().ok_or(IosError::ToolMissing)?;
        let failed = |kind| IosError::SpawnFailed {
            bin: "idevicesyslog",
            kind,
        };
        let mut child = Command::new(bin)
            .args(["-u", udid])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| failed(e.kind()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| failed(std::io::ErrorKind::BrokenPipe))?;
        Ok(SyslogStream {
            child,
            lines: BufReader::new(stdout).lines(),
        })
    }
}

/// idevicepair and friends report errors on either stream.
fn message_of(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    )
}

pub struct SyslogStream {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
}

impl SyslogStream {
    /// `Ok(None)` when the process has ended.
    pub async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        self.lines.next_line().await
    }

    pub async fn stop(mut self) -> std::io::Result<()> {
        self.child.kill().await
    }
}
