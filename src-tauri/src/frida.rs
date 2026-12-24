//! frida-server provisioning over wireless adb: pinned-release download with
//! SHA-256 verification, ABI detection, push/chmod/launch, and an RPC
//! handshake check.
//!
//! Honest-fail invariants (mirrored from APF — never fail open, never stub):
//! - SHA-256 is verified BEFORE the pushed binary is built from it; on
//!   mismatch the partial download file is DELETED and
//!   `frida_checksum_mismatch` is surfaced with expected/actual hashes.
//! - The device ABI must be one of the four the pinned manifest carries.
//!   Anything else → `frida_abi_unsupported: <abi>` — no guess, no fallback.
//! - A requested version absent from the pinned manifest →
//!   `frida_version_unknown` — the Bridge pins exactly one release.
//! - Download failure (offline, DNS, HTTP error) →
//!   `frida_download_failed: <err>` with the underlying error verbatim.
//! - RPC handshake (`frida-ps -D <serial>`) beyond 5s → `frida_rpc_timeout`
//!   with the device-side log tail (last 20 lines) attached.
//! - Host spawns are argv arrays only. The detached launch is an argv
//!   sequence joined by adb on the device side, built exclusively from
//!   manifest-pinned data.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::adb;

/// The pinned frida release manifest, embedded at compile time from
/// `resources/frida-versions.json` (repo root). Each entry carries the exact
/// download URL and SHA-256 of one frida-server artifact.
pub const PINNED_MANIFEST: &str = include_str!("../../resources/frida-versions.json");

/// How long the RPC handshake may take before we call it a timeout.
const RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// A ~50-100MB push over wireless adb needs far more than the default adb bound.
const PUSH_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Deserialize)]
pub struct ManifestEntry {
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Provisioned {
    pub serial: String,
    pub version: String,
    pub abi: String,
    pub device_path: String,
}

#[derive(Debug, Serialize)]
pub struct StatusResult {
    pub running: bool,
    pub pid: Option<String>,
}

#[derive(Debug)]
pub enum FridaError {
    /// Wraps an adb failure (stderr carried verbatim by `adb::AdbError`).
    Adb(adb::AdbError),
    /// getprop returned an ABI the pinned manifest does not carry.
    AbiUnsupported(String),
    /// The pinned manifest itself is malformed.
    Manifest(String),
    /// The requested version is not the pinned one.
    VersionUnknown(String),
    /// SHA-256 mismatch — expected/actual, lowercase hex.
    ChecksumMismatch { expected: String, actual: String },
    /// Download could not complete (offline, DNS, HTTP error...).
    Download(String),
    /// xz decompression failed.
    Extract(String),
    /// `frida-ps` is not on the host PATH.
    RpcUnavailable(String),
    /// RPC handshake exceeded 5s; carries the device log tail (last 20 lines).
    RpcTimeout { log_tail: String },
    /// RPC handshake answered but produced no process list.
    RpcFailed(String),
    /// Another provision for the same serial is already in flight.
    Busy(String),
    /// A frida-server is already running on the device (pid). Pushing over a
    /// running binary fails ("Text file busy") and an old server could answer
    /// the RPC check — either would read as a false success. Stop it first.
    AlreadyRunning(String),
    /// Host temp workspace could not be created.
    Workspace(String),
}

impl FridaError {
    /// The honest NDJSON error line for the provision stream, with every
    /// detail field the error carries (expected/actual hashes, abi, log
    /// tail...) — nothing reinterpreted, nothing softened.
    pub fn error_line(&self) -> String {
        let line = match self {
            FridaError::Adb(e) => match e {
                adb::AdbError::Command { stderr } => serde_json::json!({
                    "step": "error", "error": "adb_error", "stderr": stderr,
                }),
                adb::AdbError::Spawn(e) => serde_json::json!({
                    "step": "error", "error": "adb_spawn_failed", "detail": e.to_string(),
                }),
                adb::AdbError::NotFound => serde_json::json!({
                    "step": "error", "error": "adb_not_found",
                }),
                adb::AdbError::Timeout => serde_json::json!({
                    "step": "error", "error": "adb_timeout",
                }),
                adb::AdbError::InvalidArg(detail) => serde_json::json!({
                    "step": "error", "error": "invalid_argument", "detail": detail,
                }),
            },
            FridaError::Busy(serial) => serde_json::json!({
                "step": "error", "error": "frida_provision_busy", "serial": serial,
            }),
            FridaError::AlreadyRunning(pid) => serde_json::json!({
                "step": "error", "error": "frida_server_already_running", "pid": pid,
                "detail": "stop the running frida-server on the device, then provision again",
            }),
            FridaError::Workspace(detail) => serde_json::json!({
                "step": "error", "error": "frida_workspace_failed", "detail": detail,
            }),
            FridaError::AbiUnsupported(abi) => serde_json::json!({
                "step": "error", "error": "frida_abi_unsupported", "abi": abi,
            }),
            FridaError::Manifest(detail) => serde_json::json!({
                "step": "error", "error": "frida_manifest_invalid", "detail": detail,
            }),
            FridaError::VersionUnknown(version) => serde_json::json!({
                "step": "error", "error": "frida_version_unknown", "version": version,
            }),
            FridaError::ChecksumMismatch { expected, actual } => serde_json::json!({
                "step": "error", "error": "frida_checksum_mismatch",
                "expected": expected, "actual": actual,
            }),
            FridaError::Download(detail) => serde_json::json!({
                "step": "error", "error": "frida_download_failed", "detail": detail,
            }),
            FridaError::Extract(detail) => serde_json::json!({
                "step": "error", "error": "frida_extract_failed", "detail": detail,
            }),
            FridaError::RpcUnavailable(detail) => serde_json::json!({
                "step": "error", "error": "frida_rpc_unavailable", "detail": detail,
            }),
            FridaError::RpcTimeout { log_tail } => serde_json::json!({
                "step": "error", "error": "frida_rpc_timeout", "log_tail": log_tail,
            }),
            FridaError::RpcFailed(detail) => serde_json::json!({
                "step": "error", "error": "frida_rpc_failed", "detail": detail,
            }),
        };
        line.to_string()
    }
}

/// Parse the pinned manifest. Every entry must carry version/platform/arch/
/// url/sha256 — a malformed manifest is surfaced, never skipped over.
pub fn parse_manifest(json: &str) -> Result<Vec<ManifestEntry>, FridaError> {
    serde_json::from_str::<Vec<ManifestEntry>>(json)
        .map_err(|e| FridaError::Manifest(e.to_string()))
}

/// Find the pinned entry for `arch` (frida naming: arm64/arm/x86_64/x86).
/// `version_req` None → the pinned version (the manifest pins exactly one);
/// Some(v) → that exact version must be pinned.
pub fn lookup<'a>(
    entries: &'a [ManifestEntry],
    version_req: Option<&str>,
    arch: &str,
) -> Result<&'a ManifestEntry, FridaError> {
    let matching_arch: Vec<&ManifestEntry> = entries
        .iter()
        .filter(|e| e.platform == "android" && e.arch == arch)
        .collect();
    if matching_arch.is_empty() {
        return Err(FridaError::AbiUnsupported(arch.to_string()));
    }
    let version = match version_req {
        Some(v) => v.to_string(),
        None => matching_arch[0].version.clone(),
    };
    matching_arch
        .into_iter()
        .find(|e| e.version == version)
        .ok_or_else(|| FridaError::VersionUnknown(version))
}

/// Parse `getprop ro.product.cpu.abi` output. Only the four ABIs the pinned
/// manifest carries are accepted — anything else (including empty output) is
/// an honest `frida_abi_unsupported`, never a guess.
pub fn parse_abi(getprop_out: &str) -> Result<&'static str, String> {
    let abi = getprop_out.trim().trim_end_matches('\r');
    match abi {
        "arm64-v8a" => Ok("arm64-v8a"),
        "armeabi-v7a" => Ok("armeabi-v7a"),
        "x86_64" => Ok("x86_64"),
        "x86" => Ok("x86"),
        other => Err(other.to_string()),
    }
}

/// adb ABI string → frida asset naming (`arm64-v8a` → `arm64`, …).
pub fn abi_to_frida_arch(abi: &str) -> &'static str {
    match abi {
        "arm64-v8a" => "arm64",
        "armeabi-v7a" => "arm",
        "x86_64" => "x86_64",
        "x86" => "x86",
        _ => "",
    }
}

/// SHA-256 of `bytes`, lowercase hex. The unit test pins the "abc" vector.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Emit one NDJSON log line into the provision stream. Each message carries
/// its own trailing newline — HTTP chunks concatenate into one body, so the
/// newline is what keeps the stream newline-delimited.
async fn emit(log: &mpsc::Sender<String>, value: serde_json::Value) {
    let _ = log.send(format!("{}\n", value.to_string())).await;
}

static WORK_SEQ: AtomicU64 = AtomicU64::new(0);

/// A private, uniquely named host workspace for one provision run. Created
/// with `create_dir` (atomic: fails if the name exists, so a pre-planted path
/// or symlink is refused, never followed) and mode 0700 on unix. Removed with
/// everything in it on drop — on success, on every error path, and on panic.
pub struct WorkDir(PathBuf);

impl WorkDir {
    pub fn create() -> Result<WorkDir, FridaError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = WORK_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "apf-bridge-frida-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).map_err(|e| FridaError::Workspace(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| FridaError::Workspace(e.to_string()))?;
        }
        Ok(WorkDir(dir))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

static IN_FLIGHT: Mutex<Option<HashSet<String>>> = Mutex::new(None);

/// One provision per serial at a time. Released on drop.
struct SerialGuard(String);

impl SerialGuard {
    fn acquire(serial: &str) -> Result<SerialGuard, FridaError> {
        let mut g = IN_FLIGHT.lock().unwrap_or_else(|p| p.into_inner());
        if !g.get_or_insert_with(HashSet::new).insert(serial.to_string()) {
            return Err(FridaError::Busy(serial.to_string()));
        }
        Ok(SerialGuard(serial.to_string()))
    }
}

impl Drop for SerialGuard {
    fn drop(&mut self) {
        let mut g = IN_FLIGHT.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(set) = g.as_mut() {
            set.remove(&self.0);
        }
    }
}

/// The device-side install path for a pinned frida-server binary.
fn device_path(version: &str) -> String {
    format!("/data/local/tmp/frida-server-{version}")
}

/// Download `url` to `dest`, hashing while streaming. On ANY failure the
/// partial file is removed — a checksum mismatch never leaves a partial
/// artifact behind, and the error carries expected vs actual SHA-256.
/// Runs on a blocking thread (ureq is sync; the download can be ~50MB).
async fn download_and_verify(
    url: &str,
    expected_sha256: &str,
    dest: PathBuf,
) -> Result<u64, FridaError> {
    let expected = expected_sha256.to_lowercase();
    let url = url.to_string();
    tokio::task::spawn_blocking(move || match download_and_verify_blocking(&url, &expected, &dest)
    {
        Ok(bytes) => Ok(bytes),
        Err(e) => {
            // The invariant: no partial file survives a failed download.
            let _ = std::fs::remove_file(&dest);
            Err(e)
        }
    })
    .await
    .map_err(|e| FridaError::Download(format!("download task panicked: {e}")))?
}

fn download_and_verify_blocking(
    url: &str,
    expected: &str,
    dest: &Path,
) -> Result<u64, FridaError> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(300))
        .build();
    let response = agent
        .get(url)
        .call()
        .map_err(|e| FridaError::Download(e.to_string()))?;
    if response.status() != 200 {
        return Err(FridaError::Download(format!("HTTP {}", response.status())));
    }

    let mut reader = response.into_reader();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|e| FridaError::Download(e.to_string()))?;
    let mut file = std::io::BufWriter::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| FridaError::Download(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])
            .map_err(|e| FridaError::Download(e.to_string()))?;
        total += n as u64;
    }
    file.flush().map_err(|e| FridaError::Download(e.to_string()))?;
    drop(file);

    let actual = hex_encode(&hasher.finalize());
    if actual != expected {
        return Err(FridaError::ChecksumMismatch {
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(total)
}

/// Decompress a frida-server .xz into `dest` (blocking).
fn extract_blocking(xz_path: &Path, dest: &Path) -> Result<u64, FridaError> {
    let input = std::fs::File::open(xz_path).map_err(|e| FridaError::Extract(e.to_string()))?;
    let mut input = std::io::BufReader::new(input);
    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|e| FridaError::Extract(e.to_string()))?;
    let mut out = std::io::BufWriter::new(out);
    lzma_rs::xz_decompress(&mut input, &mut out)
        .map_err(|e| FridaError::Extract(e.to_string()))?;
    out.flush().map_err(|e| FridaError::Extract(e.to_string()))?;
    let meta = out
        .get_ref()
        .metadata()
        .map_err(|e| FridaError::Extract(e.to_string()))?;
    Ok(meta.len())
}

/// `adb -s <serial> shell logcat -d -t 20` — the device log tail attached to
/// an RPC timeout so the failure is diagnosable, not just announced.
async fn device_log_tail(adb_bin: &Path, serial: &str) -> String {
    match adb::run(
        adb_bin,
        &["-s", serial, "shell", "logcat", "-d", "-t", "20"],
    )
    .await
    {
        Ok(tail) => tail,
        // A failed logcat must not read as an empty log.
        Err(e) => format!("(device log tail unavailable: {e:?})"),
    }
}

/// Full provision pipeline: ABI detect → pinned manifest lookup → download
/// + SHA-256 verify → extract → adb push → chmod 755 → detached launch →
/// RPC handshake check. Emits one NDJSON log line per step (and the error
/// line on any failure) into `log`; returns the provisioned facts so the
/// caller can make them sticky.
#[allow(clippy::too_many_arguments)]
pub async fn provision(
    adb_bin: &Path,
    manifest_json: &str,
    serial: &str,
    version_req: Option<&str>,
    frida_ps_bin: Option<&Path>,
    log: &mpsc::Sender<String>,
) -> Result<Provisioned, FridaError> {
    adb::validate_arg("serial", serial).map_err(FridaError::Adb)?;
    let _serial_guard = SerialGuard::acquire(serial)?;
    emit(
        log,
        serde_json::json!({"step": "start", "serial": serial, "version": version_req}),
    )
    .await;

    // 0. Pre-flight: the RPC check cannot run without frida-ps. Say so BEFORE
    // downloading ~50MB and changing the device.
    let Some(ps_bin) = frida_ps_bin else {
        return Err(FridaError::RpcUnavailable(
            "frida-ps not on PATH — install frida-tools (pip install frida-tools), then re-run provision"
                .to_string(),
        ));
    };

    // 1. ABI — from the device, never assumed.
    let abi_out = adb::run(
        adb_bin,
        &["-s", serial, "shell", "getprop", "ro.product.cpu.abi"],
    )
    .await
    .map_err(FridaError::Adb)?;
    let abi = parse_abi(&abi_out).map_err(FridaError::AbiUnsupported)?;
    let arch = abi_to_frida_arch(abi);
    emit(log, serde_json::json!({"step": "abi", "abi": abi})).await;

    // 2. Pinned manifest lookup.
    let entries = parse_manifest(manifest_json)?;
    let entry = lookup(&entries, version_req, arch)?;
    let version = entry.version.clone();
    emit(
        log,
        serde_json::json!({"step": "resolve", "version": version, "url": entry.url}),
    )
    .await;

    // 3. Download + verify, inside a private per-run workspace that is
    // removed on every exit path.
    let work = WorkDir::create()?;
    let xz_path = work.path().join("frida-server.xz");
    let bytes = download_and_verify(&entry.url, &entry.sha256, xz_path.clone()).await?;
    emit(
        log,
        serde_json::json!({"step": "download", "bytes": bytes, "checksum_ok": true}),
    )
    .await;

    // 4. Extract.
    let bin_path = work.path().join("frida-server.bin");
    let extracted = {
        let xz = xz_path.clone();
        let bin = bin_path.clone();
        tokio::task::spawn_blocking(move || extract_blocking(&xz, &bin))
            .await
            .map_err(|e| FridaError::Extract(format!("extract task panicked: {e}")))?
    }?;
    emit(
        log,
        serde_json::json!({"step": "extract", "bytes": extracted}),
    )
    .await;

    // 5. Push to /data/local/tmp. Refuse if a frida-server is already running.
    if let Some(pid) = probe_running(adb_bin, serial).await.map_err(FridaError::Adb)? {
        return Err(FridaError::AlreadyRunning(pid));
    }
    let target = device_path(&version);
    adb::run_timeout(
        adb_bin,
        &["-s", serial, "push", bin_path.to_string_lossy().as_ref(), &target],
        PUSH_TIMEOUT,
    )
    .await
    .map_err(FridaError::Adb)?;
    emit(log, serde_json::json!({"step": "push", "path": &target})).await;

    // Host-side temp files are done once pushed (the workspace also goes on drop).
    drop(work);

    // 6. chmod 755.
    adb::run(adb_bin, &["-s", serial, "shell", "chmod", "755", &target])
        .await
        .map_err(FridaError::Adb)?;
    emit(log, serde_json::json!({"step": "chmod", "mode": "755"})).await;

    // 7. Launch detached. adb joins the argv after `shell` with spaces on
    // the device side; every piece here is manifest-pinned data — never an
    // arbitrary string.
    adb::run(
        adb_bin,
        &["-s", serial, "shell", "nohup", &target, ">/dev/null", "2>&1", "</dev/null", "&"],
    )
    .await
    .map_err(FridaError::Adb)?;
    emit(log, serde_json::json!({"step": "launch", "path": &target})).await;

    // 8. RPC handshake check. frida-server needs a moment to start listening,
    // so poll frida-ps until it answers or the RPC_TIMEOUT deadline passes.
    let deadline = tokio::time::Instant::now() + RPC_TIMEOUT;
    let mut last_failure: Option<String> = None;
    let processes = loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(match last_failure {
                Some(detail) => FridaError::RpcFailed(detail),
                None => FridaError::RpcTimeout {
                    log_tail: device_log_tail(adb_bin, serial).await,
                },
            });
        }
        match tokio::time::timeout(
            remaining,
            // kill_on_drop: when the deadline cancels the wait, the hung
            // frida-ps is killed with the future — no orphan host process.
            Command::new(ps_bin)
                .args(["-D", serial])
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        {
            Err(_) => {
                return Err(match last_failure {
                    Some(detail) => FridaError::RpcFailed(detail),
                    None => FridaError::RpcTimeout {
                        log_tail: device_log_tail(adb_bin, serial).await,
                    },
                });
            }
            Ok(Err(e)) => return Err(FridaError::RpcUnavailable(e.to_string())),
            Ok(Ok(output)) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let count = stdout
                    .lines()
                    .filter(|l| {
                        l.split_whitespace()
                            .next()
                            .and_then(|t| t.parse::<u32>().ok())
                            .is_some()
                    })
                    .count();
                if output.status.success() && count > 0 {
                    break count;
                }
                last_failure = Some(if output.status.success() {
                    format!("frida-ps returned no processes: {stdout}")
                } else {
                    String::from_utf8_lossy(&output.stderr).into_owned()
                });
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        }
    };
    emit(
        log,
        serde_json::json!({"step": "verify", "processes": processes}),
    )
    .await;

    Ok(Provisioned {
        serial: serial.to_string(),
        version,
        abi: abi.to_string(),
        device_path: target,
    })
}

/// Is frida-server currently running on the device? Parses `adb shell ps -A`
/// for a frida-server process and returns its PID.
pub async fn probe_running(adb_bin: &Path, serial: &str) -> Result<Option<String>, adb::AdbError> {
    let out = adb::run(adb_bin, &["-s", serial, "shell", "ps", "-A"]).await?;
    Ok(parse_ps_output(&out))
}

/// Parse `ps -A` output for the frida-server row → PID (second column).
pub fn parse_ps_output(ps_out: &str) -> Option<String> {
    ps_out.lines().find_map(|line| {
        if !line.contains("frida-server") {
            return None;
        }
        line.split_whitespace().nth(1).map(str::to_string)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workdir_is_private_unique_and_removed() {
        let a = WorkDir::create().unwrap();
        let b = WorkDir::create().unwrap();
        assert_ne!(a.path(), b.path(), "every run gets its own workspace");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(a.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "workspace must be private");
        }
        let p = a.path().to_path_buf();
        std::fs::write(p.join("x"), b"y").unwrap();
        drop(a);
        assert!(!p.exists(), "workspace and contents removed on drop");
        drop(b);
    }

    #[test]
    fn serial_guard_refuses_concurrent_provision_of_same_serial() {
        let g = SerialGuard::acquire("S-GUARD-TEST").unwrap();
        assert!(matches!(
            SerialGuard::acquire("S-GUARD-TEST"),
            Err(FridaError::Busy(_))
        ));
        assert!(SerialGuard::acquire("S-OTHER").is_ok());
        drop(g);
        assert!(SerialGuard::acquire("S-GUARD-TEST").is_ok());
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn parse_abi_accepts_only_pinned_abis() {
        assert_eq!(parse_abi("arm64-v8a\n"), Ok("arm64-v8a"));
        assert_eq!(parse_abi("armeabi-v7a\r\n"), Ok("armeabi-v7a"));
        assert_eq!(parse_abi("x86_64"), Ok("x86_64"));
        assert_eq!(parse_abi("x86"), Ok("x86"));
        // Unknown/empty → the honest error, never a fallback guess.
        assert_eq!(parse_abi("mips\n"), Err("mips".to_string()));
        assert_eq!(parse_abi(""), Err(String::new()));
    }

    #[test]
    fn abi_maps_to_frida_asset_names() {
        assert_eq!(abi_to_frida_arch("arm64-v8a"), "arm64");
        assert_eq!(abi_to_frida_arch("armeabi-v7a"), "arm");
        assert_eq!(abi_to_frida_arch("x86_64"), "x86_64");
        assert_eq!(abi_to_frida_arch("x86"), "x86");
    }

    #[test]
    fn pinned_manifest_parses_and_lookup_resolves_all_abis() {
        let entries = parse_manifest(PINNED_MANIFEST).expect("pinned manifest must parse");
        assert_eq!(entries.len(), 4, "one pinned version, four ABIs");
        for arch in ["arm64", "arm", "x86_64", "x86"] {
            let entry = lookup(&entries, None, arch).expect("pinned arch must resolve");
            assert_eq!(entry.version, "17.31.1");
            assert_eq!(entry.platform, "android");
            assert_eq!(entry.sha256.len(), 64, "sha256 pinned per entry");
            assert!(entry.url.contains("github.com/frida/frida/releases"));
        }
    }

    #[test]
    fn lookup_rejects_unpinned_version_honestly() {
        let entries = parse_manifest(PINNED_MANIFEST).unwrap();
        match lookup(&entries, Some("1.2.3"), "arm64") {
            Err(FridaError::VersionUnknown(v)) => assert_eq!(v, "1.2.3"),
            other => panic!("expected VersionUnknown, got {other:?}"),
        }
    }

    #[test]
    fn lookup_rejects_unknown_arch_honestly() {
        let entries = parse_manifest(PINNED_MANIFEST).unwrap();
        match lookup(&entries, None, "mips") {
            Err(FridaError::AbiUnsupported(a)) => assert_eq!(a, "mips"),
            other => panic!("expected AbiUnsupported, got {other:?}"),
        }
    }

    #[test]
    fn xz_round_trip_through_the_real_extractor() {
        let payload = b"#!/bin/sh\necho frida-server-test-payload\n".repeat(4);
        let mut compressed = Vec::new();
        lzma_rs::xz_compress(&mut std::io::Cursor::new(&payload[..]), &mut compressed)
            .expect("compress for fixture");
        let dir = std::env::temp_dir().join(format!(
            "apf-bridge-xz-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let xz_path = dir.join("fixture.xz");
        let out_path = dir.join("fixture.bin");
        std::fs::write(&xz_path, &compressed).unwrap();
        let len = extract_blocking(&xz_path, &out_path).expect("extract");
        assert_eq!(std::fs::read(&out_path).unwrap(), payload);
        assert_eq!(len, payload.len() as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ps_parse_finds_frida_server_pid() {
        let out = "USER           PID  PPID  VSZ  RSS WCHAN          ADDR S NAME\n\
                   root          1234     1  10M  5M 0                   0 S frida-server-17.31.1\n\
                   root          5678     1  10M  5M 0                   0 S com.android.chrome\n";
        assert_eq!(parse_ps_output(out), Some("1234".to_string()));
        assert_eq!(parse_ps_output("no frida here"), None);
    }
}
