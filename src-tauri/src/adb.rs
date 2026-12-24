//! adb integration: device discovery, wireless pair/connect, sticky serials.
//!
//! Honest-fail invariants (mirrored from APF — never fail open, never stub):
//! - `adb` missing from PATH → [`AdbError::NotFound`], surfaced by the HTTP
//!   layer as `{"error":"adb_not_found","install_hint":...}`. Never a silent
//!   empty result.
//! - A nonzero adb exit → [`AdbError::Command`] carrying the process stderr
//!   VERBATIM. Never reinterpreted, never swallowed.
//! - Zero devices → an empty `Vec`. Never a fabricated device.
//! - Every spawn is `Command::new(bin).args(...)` — never a shell string, so
//!   no host/platform values can be interpolated into a command line.

use serde::Serialize;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::process::Command;

/// Default wireless port adb uses when the host has none.
const DEFAULT_ADB_PORT: u16 = 5555;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Usb,
    Tcp,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Device {
    pub serial: String,
    pub transport: Transport,
    /// adb state column: `device`, `offline`, `unauthorized`, ...
    pub state: String,
    /// `ro.product.model` (from getprop; falls back to the `model:` field of
    /// `adb devices -l`). Empty when unknown (e.g. unauthorized devices).
    pub model: String,
}

#[derive(Debug, Serialize)]
pub struct PairResult {
    pub ok: bool,
    pub host_port: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ConnectResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug)]
pub enum AdbError {
    /// `adb` is not on PATH.
    NotFound,
    /// The adb process could not be spawned at all.
    Spawn(std::io::Error),
    /// adb exited nonzero — stderr is carried verbatim.
    Command { stderr: String },
    /// adb did not finish within [`ADB_TIMEOUT`]; the child is killed.
    Timeout,
    /// A caller-supplied value was rejected before any spawn (it could be
    /// parsed by adb as an option or carries control characters).
    InvalidArg(String),
}

/// Upper bound for any single adb invocation. A wedged wireless device must
/// not hang a request (or the per-device getprop loop) forever.
const ADB_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Reject values adb could mistake for an option or that carry whitespace /
/// control characters. Honest `InvalidArg`, never silently stripped.
pub fn validate_arg(name: &str, v: &str) -> Result<(), AdbError> {
    if v.is_empty() || v.starts_with('-') || v.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AdbError::InvalidArg(format!("{name} is empty, starts with '-', or contains whitespace/control characters")));
    }
    Ok(())
}

/// Sticky set of wireless serials this Bridge connected to. Stored in Tauri
/// state so `POST /device/connect` results survive for the app's lifetime.
#[derive(Default)]
pub struct PairedDevices(Mutex<HashSet<String>>);

impl PairedDevices {
    pub fn insert(&self, serial: &str) {
        self.0.lock().expect("paired-devices lock").insert(serial.to_string());
    }

    pub fn contains(&self, serial: &str) -> bool {
        self.0.lock().expect("paired-devices lock").contains(serial)
    }

    pub fn remove(&self, serial: &str) {
        self.0.lock().expect("paired-devices lock").remove(serial);
    }
}

/// Locate an executable with any of `names` by scanning `PATH`. Injectable
/// (tests pass a fake PATH / a shim directory); the HTTP layer passes the
/// process PATH.
pub fn resolve_in_path(path_env: Option<&OsStr>, names: &[&str]) -> Option<PathBuf> {
    let path = path_env?;
    for dir in std::env::split_paths(path) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Locate the `adb` executable by scanning `PATH`.
pub fn resolve_adb(path_env: Option<&OsStr>) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["adb.exe", "adb.bat", "adb.cmd"]
    } else {
        &["adb"]
    };
    resolve_in_path(path_env, names)
}

/// The process PATH plus well-known adb install dirs. A GUI app launched from
/// Finder/Explorer gets a minimal PATH that misses Homebrew / SDK installs.
pub fn search_path() -> Option<std::ffi::OsString> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(h) = std::env::var_os(var) {
            dirs.push(PathBuf::from(h).join("platform-tools"));
        }
    }
    if cfg!(target_os = "macos") {
        dirs.push("/opt/homebrew/bin".into());
        dirs.push("/usr/local/bin".into());
        if let Some(h) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(h).join("Library/Android/sdk/platform-tools"));
        }
    }
    std::env::join_paths(dirs).ok()
}

/// Platform-specific hint returned with `adb_not_found` so the operator can
/// act on it instead of staring at a dead route.
pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        "adb not found. Install Android platform-tools: `winget install Google.PlatformTools` (or download https://developer.android.com/tools/releases/platform-tools and add it to PATH), then restart apf-bridge."
    } else if cfg!(target_os = "macos") {
        "adb not found. Install: `brew install --cask android-platform-tools`, then restart apf-bridge."
    } else {
        "adb not found. Install: `sudo apt install adb` (Debian/Ubuntu) or your distro's android-tools package, then restart apf-bridge."
    }
}

/// Run adb with argv and return stdout on exit 0. Nonzero exit → stderr
/// verbatim in [`AdbError::Command`]. argv array only — never a shell string.
/// Public so the frida provisioning pipeline reuses the same honest adb lane.
pub async fn run(bin: &Path, args: &[&str]) -> Result<String, AdbError> {
    run_timeout(bin, args, ADB_TIMEOUT).await
}

/// Like [`run`] with an explicit bound (e.g. a ~100MB `adb push` over wifi).
pub async fn run_timeout(
    bin: &Path,
    args: &[&str],
    limit: std::time::Duration,
) -> Result<String, AdbError> {
    let output = output(bin, args, limit).await?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(AdbError::Command {
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Run adb and return whatever it produced, nonzero exit included.
pub async fn output(
    bin: &Path,
    args: &[&str],
    limit: std::time::Duration,
) -> Result<std::process::Output, AdbError> {
    let child = Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = match tokio::time::timeout(limit, child).await {
        Ok(r) => r.map_err(AdbError::Spawn)?,
        // Dropping the future kills the child (kill_on_drop).
        Err(_) => return Err(AdbError::Timeout),
    };
    Ok(output)
}

/// Normalize a host to adb's `host:port` form, defaulting the port to 5555
/// when the operator gave only an address.
fn ensure_port(host: &str) -> String {
    if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:{DEFAULT_ADB_PORT}")
    }
}

/// Parse `adb devices -l` output. Tolerates the daemon-start noise (`* ...`)
/// lines and the header. Transport is `tcp` when the serial looks like
/// `ip:port`, `usb` otherwise (emulators and USB serials have no colon).
pub fn parse_devices_output(out: &str) -> Vec<Device> {
    out.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty()
                || line.starts_with("List of devices")
                || line.starts_with("* ")
            {
                return None;
            }
            let mut cols = line.split_whitespace();
            let serial = cols.next()?;
            let state = cols.next()?;
            if !state.chars().all(|c| c.is_ascii_alphanumeric()) {
                // Not a `<serial> <state> ...` row — skip rather than guess.
                return None;
            }
            let model = cols
                .find_map(|field| field.strip_prefix("model:").map(str::to_string))
                .unwrap_or_default();
            // `no permissions (reason)` is a two-word state; keep it whole.
            let state = if state == "no" && cols_next_is_permissions(line) {
                "no_permissions"
            } else {
                state
            };
            // ip:port serials and mDNS wireless-debugging serials are tcp.
            let transport = if serial.contains(':') || serial.contains("._adb-tls-") {
                Transport::Tcp
            } else {
                Transport::Usb
            };
            Some(Device {
                serial: serial.to_string(),
                transport,
                state: state.to_string(),
                model,
            })
        })
        .collect()
}

fn cols_next_is_permissions(line: &str) -> bool {
    line.split_whitespace().nth(2) == Some("permissions")
}

/// `adb devices -l` + `adb -s <serial> shell getprop ro.product.model` per
/// connected device. Returns the parsed list (empty when nothing attached).
pub async fn list_devices(bin: &Path) -> Result<Vec<Device>, AdbError> {
    let out = run(bin, &["devices", "-l"]).await?;
    let mut devices = parse_devices_output(&out);
    for device in &mut devices {
        // getprop only answers on a fully authorized device; for anything
        // else (offline/unauthorized) the `model:` field from -l stands.
        if device.state != "device" {
            continue;
        }
        if let Ok(model) = run(
            bin,
            &["-s", &device.serial, "shell", "getprop", "ro.product.model"],
        )
        .await
        {
            let model = model.trim();
            if !model.is_empty() {
                device.model = model.to_string();
            }
        }
    }
    Ok(devices)
}

/// `adb pair <host> <code>`. Exit 0 → ok. Nonzero exit → `ok:false` with the
/// adb stderr verbatim in `error`. Never reinterpreted into a friendlier lie.
pub async fn pair(bin: &Path, host: &str, code: &str) -> Result<PairResult, AdbError> {
    validate_arg("host", host)?;
    validate_arg("code", code)?;
    match run(bin, &["pair", host, code]).await {
        Ok(stdout) => {
            // Success line: `Successfully paired to <host:port> [guid]`. Exit 0
            // WITHOUT it is not a success — never fabricate one.
            match stdout
                .lines()
                .find_map(|l| l.trim().strip_prefix("Successfully paired to "))
            {
                Some(rest) => Ok(PairResult {
                    ok: true,
                    host_port: rest.split_whitespace().next().unwrap_or(host).to_string(),
                    error: None,
                }),
                None => Ok(PairResult {
                    ok: false,
                    host_port: host.to_string(),
                    error: Some(format!(
                        "adb pair exited 0 but did not report success; adb said: {}",
                        stdout.trim()
                    )),
                }),
            }
        }
        Err(AdbError::Command { stderr }) => Ok(PairResult {
            ok: false,
            host_port: host.to_string(),
            error: Some(stderr),
        }),
        Err(other) => Err(other),
    }
}

/// `adb connect <host:port>` followed by the `adb devices` verification the
/// issue requires: `adb connect` can exit 0 while failing, so the only
/// success signal is the serial appearing with state `device`.
/// On success the serial is stored in the sticky [`PairedDevices`] state.
pub async fn connect(
    bin: &Path,
    host: &str,
    paired: &PairedDevices,
) -> Result<ConnectResult, AdbError> {
    validate_arg("host", host)?;
    let host_port = ensure_port(host);
    // `adb connect` exits 0 on failure and prints the failure on STDOUT
    // ("failed to connect to ..."), so keep both streams for the report.
    let connect_note = match run(bin, &["connect", &host_port]).await {
        Ok(stdout) => Some(stdout.trim().to_string()).filter(|s| !s.is_empty()),
        Err(AdbError::Command { stderr }) => Some(stderr),
        Err(other) => return Err(other),
    };

    // Verification: the serial must reach state `device`. A device that is
    // present but still `offline`/`connecting` right after connect gets a few
    // short retries; an absent serial fails immediately.
    let mut last_state: Option<String> = None;
    for attempt in 0..6 {
        let devices_out = run(bin, &["devices"]).await?;
        let found = parse_devices_output(&devices_out)
            .into_iter()
            .find(|d| d.serial == host_port);
        match found {
            Some(d) if d.state == "device" => {
                paired.insert(&host_port);
                return Ok(ConnectResult {
                    ok: true,
                    serial: Some(host_port),
                    error: None,
                });
            }
            Some(d) => last_state = Some(d.state),
            None => {
                last_state = None;
                break;
            }
        }
        if attempt < 5 {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        }
    }

    let why = match (&connect_note, &last_state) {
        (Some(note), _) => note.clone(),
        (None, Some(st)) => format!("{host_port} did not reach state `device` (last state: {st})"),
        (None, None) => format!("{host_port} not present in `adb devices` after connect"),
    };
    Ok(ConnectResult {
        ok: false,
        serial: None,
        error: Some(why),
    })
}

/// `adb disconnect <serial>` and drop the sticky entry on success.
pub async fn disconnect(bin: &Path, serial: &str, paired: &PairedDevices) -> Result<(), AdbError> {
    validate_arg("serial", serial)?;
    run(bin, &["disconnect", serial]).await?;
    paired.remove(serial);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handles_usb_tcp_unauthorized_and_noise() {
        let out = concat!(
            "* daemon not running; starting now at tcp:5037\n",
            "* daemon started successfully\n",
            "List of devices attached\n",
            "R3CNB0XYZ device usb:1-1 product:shiba model:Pixel_8 device:shiba transport_id:1\n",
            "192.168.1.5:5555 device product:raven model:Pixel_6_Pro transport_id:2\n",
            "BADET2 unauthorized\n",
            "emulator-5554 offline\n",
            "\n"
        );
        let devices = parse_devices_output(out);
        assert_eq!(
            devices,
            vec![
                Device {
                    serial: "R3CNB0XYZ".into(),
                    transport: Transport::Usb,
                    state: "device".into(),
                    model: "Pixel_8".into(),
                },
                Device {
                    serial: "192.168.1.5:5555".into(),
                    transport: Transport::Tcp,
                    state: "device".into(),
                    model: "Pixel_6_Pro".into(),
                },
                Device {
                    serial: "BADET2".into(),
                    transport: Transport::Usb,
                    state: "unauthorized".into(),
                    model: String::new(),
                },
                Device {
                    serial: "emulator-5554".into(),
                    transport: Transport::Usb,
                    state: "offline".into(),
                    model: String::new(),
                },
            ]
        );
    }

    #[test]
    fn parse_empty_output_is_empty_never_fabricated() {
        assert!(parse_devices_output("List of devices attached\n\n").is_empty());
        assert!(parse_devices_output("").is_empty());
    }

    #[test]
    fn resolve_adb_scans_path_and_reports_none_honestly() {
        let dir = std::env::temp_dir().join(format!("apf-bridge-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let name = if cfg!(windows) { "adb.exe" } else { "adb" };
        let path = dir.join(name);
        std::fs::write(&path, b"placeholder").unwrap();

        let fake = std::env::join_paths([
            Path::new("/definitely/not/here"),
            dir.as_path(),
        ])
        .unwrap();
        assert!(resolve_adb(Some(&fake)).is_some());

        // Empty / missing PATH → None (surfaced as adb_not_found upstream).
        let empty = std::env::join_paths([Path::new("/definitely/not/here")]).unwrap();
        assert!(resolve_adb(Some(&empty)).is_none());
        assert!(resolve_adb(None).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_classifies_mdns_as_tcp_and_keeps_no_permissions() {
        let out = "adb-ABC123-xyz._adb-tls-connect._tcp device model:Pixel_8\nXYZ no permissions (user in plugdev group)\n";
        let d = parse_devices_output(out);
        assert_eq!(d[0].transport, Transport::Tcp);
        assert_eq!(d[1].state, "no_permissions");
    }

    #[test]
    fn validate_arg_rejects_option_like_and_blank_values() {
        assert!(validate_arg("host", "192.168.1.5:5555").is_ok());
        for bad in ["", "-a", "--help", "a b", "a\nb"] {
            assert!(validate_arg("host", bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn ensure_port_defaults_5555_without_a_colon() {
        assert_eq!(ensure_port("192.168.1.5"), "192.168.1.5:5555");
        assert_eq!(ensure_port("192.168.1.5:7777"), "192.168.1.5:7777");
        assert_eq!(ensure_port("127.0.0.1:5555"), "127.0.0.1:5555");
    }
}
