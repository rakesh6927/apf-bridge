//! Integration tests for the R3 frida provisioning routes (issue #2983):
//! the full pipeline runs against a fake `adb` shim, a fake `frida-ps` shim,
//! and a local HTTP server standing in for the GitHub release — download,
//! SHA-256 verify, extract, push/chmod/launch, RPC check, sticky status —
//! plus every honest-fail path. No real device, no real frida, no internet.

use apf_bridge::frida::sha256_hex;
use apf_bridge::http::{self, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode, header::AUTHORIZATION};
use http_body_util::BodyExt;
use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

const TOKEN: &str = "cd01";
const SERIAL: &str = "FRIDATEST";
const VERSION: &str = "9.9.9-test";

static SHIM_SEQ: AtomicU64 = AtomicU64::new(0);

/// A temp dir holding fake `adb` and/or `frida-ps` executables. Unique per
/// instance; removed on drop.
struct Shim {
    dir: PathBuf,
    // All tests share one device serial, and the server (rightly) refuses two
    // concurrent provisions of the same serial — so each test holds this for
    // its whole life.
    _serial: std::sync::MutexGuard<'static, ()>,
}

static SERIAL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Shim {
    /// `adb` shim kinds: `frida_ok` (happy pipeline + status + logcat tail),
    /// `abi_bad` (getprop answers an unsupported ABI).
    /// `frida_ps` shim kinds: `ps_ok`, `ps_slow` (hangs past the 5s RPC
    /// timeout, forcing `frida_rpc_timeout`).
    fn new(adb_kind: Option<&str>, ps_kind: Option<&str>) -> Shim {
        let _serial = SERIAL_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let n = SHIM_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "apf-bridge-frida-shim-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(kind) = adb_kind {
            let body = adb_shim_script(kind);
            write_shim(&dir, "adb", &body);
        }
        if let Some(kind) = ps_kind {
            let body = frida_ps_shim_script(kind);
            write_shim(&dir, "frida-ps", &body);
        }
        Shim { dir, _serial }
    }

    fn path_env(&self) -> std::ffi::OsString {
        std::env::join_paths(std::iter::once(&self.dir)).unwrap()
    }
}

/// A shim written while another test thread forks can fail to exec with
/// ETXTBSY (the child briefly inherits our write handle). Exec it until that
/// window has closed.
#[cfg(unix)]
fn wait_until_executable(path: &std::path::Path) {
    for _ in 0..200 {
        match std::process::Command::new(path)
            .stdin(std::process::Stdio::null())
            .output()
        {
            // 26 = ETXTBSY (the named ErrorKind is newer than our MSRV).
            Err(e) if e.raw_os_error() == Some(26) => {
                std::thread::sleep(std::time::Duration::from_millis(5))
            }
            _ => return,
        }
    }
}

impl Drop for Shim {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_shim(dir: &std::path::Path, name: &str, body: &str) {
    if cfg!(windows) {
        std::fs::write(dir.join(format!("{name}.cmd")), body).unwrap();
    } else {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                wait_until_executable(&path);
        }
    }
}

fn adb_shim_script(kind: &str) -> String {
    if cfg!(windows) {
        match kind {
            "frida_ok" => "@echo off\r\n\
                 if \"%3\"==\"push\" ( echo 1 file pushed\r\n exit /b 0 )\r\n\
                 if \"%4\"==\"getprop\" if \"%5\"==\"ro.product.cpu.abi\" ( echo arm64-v8a\r\n exit /b 0 )\r\n\
                 if \"%4\"==\"chmod\" ( exit /b 0 )\r\n\
                 if \"%4\"==\"nohup\" ( type nul > \"%~dp0launched\"\r\n exit /b 0 )\r\n\
                 if \"%4\"==\"ps\" ( if exist \"%~dp0launched\" echo root 1234 1 0 0 0 0 0 S frida-server-9.9.9-test\r\n exit /b 0 )\r\n\
                 if \"%4\"==\"logcat\" ( echo log tail line A\r\n echo log tail line B\r\n exit /b 0 )\r\n\
                 echo unexpected adb args 1>&2\r\n\
                 exit /b 9\r\n"
                .to_string(),
            "frida_running" => "@echo off\r\n\
                 if \"%4\"==\"ps\" ( echo root 1234 1 0 0 0 0 0 S frida-server-old\r\n exit /b 0 )\r\n\
                 if \"%4\"==\"getprop\" if \"%5\"==\"ro.product.cpu.abi\" ( echo arm64-v8a\r\n exit /b 0 )\r\n\
                 echo unexpected adb args 1>&2\r\n\
                 exit /b 9\r\n"
                .to_string(),
            "abi_bad" => "@echo off\r\n\
                 if \"%4\"==\"getprop\" if \"%5\"==\"ro.product.cpu.abi\" ( echo mips\r\n exit /b 0 )\r\n\
                 echo unexpected adb args 1>&2\r\n\
                 exit /b 9\r\n"
                .to_string(),
            _ => panic!("unknown adb shim kind {kind}"),
        }
    } else {
        match kind {
            "frida_ok" => "#!/bin/sh\n\
                 if [ \"$3\" = \"push\" ]; then echo \"1 file pushed\"; exit 0; fi\n\
                 if [ \"$4\" = \"getprop\" ] && [ \"$5\" = \"ro.product.cpu.abi\" ]; then echo \"arm64-v8a\"; exit 0; fi\n\
                 if [ \"$4\" = \"chmod\" ]; then exit 0; fi\n\
                 if [ \"$4\" = \"nohup\" ]; then : > \"$(dirname \"$0\")/launched\"; exit 0; fi\n\
                 if [ \"$4\" = \"ps\" ]; then if [ -f \"$(dirname \"$0\")/launched\" ]; then printf 'root 1234 1 0 0 0 0 0 S frida-server-9.9.9-test\\n'; fi; exit 0; fi\n\
                 if [ \"$4\" = \"logcat\" ]; then printf 'log tail line A\\nlog tail line B\\n'; exit 0; fi\n\
                 echo \"unexpected adb args\" >&2\n\
                 exit 9\n"
                .to_string(),
            "frida_running" => "#!/bin/sh\n\
                 if [ \"$4\" = \"ps\" ]; then printf 'root 1234 1 0 0 0 0 0 S frida-server-old\\n'; exit 0; fi\n\
                 if [ \"$4\" = \"getprop\" ] && [ \"$5\" = \"ro.product.cpu.abi\" ]; then echo \"arm64-v8a\"; exit 0; fi\n\
                 echo \"unexpected adb args\" >&2\n\
                 exit 9\n"
                .to_string(),
            "abi_bad" => "#!/bin/sh\n\
                 if [ \"$4\" = \"getprop\" ] && [ \"$5\" = \"ro.product.cpu.abi\" ]; then echo \"mips\"; exit 0; fi\n\
                 echo \"unexpected adb args\" >&2\n\
                 exit 9\n"
                .to_string(),
            _ => panic!("unknown adb shim kind {kind}"),
        }
    }
}

fn frida_ps_shim_script(kind: &str) -> String {
    if cfg!(windows) {
        match kind {
            "ps_ok" => "@echo off\r\n\
                 echo PID Name\r\n\
                 echo 1234 system_server\r\n"
                .to_string(),
            "ps_late" => "@echo off\r\n\
                 if exist \"%~dp0seen\" ( echo PID Name\r\n echo 1234 system_server\r\n exit /b 0 )\r\n\
                 type nul > \"%~dp0seen\"\r\n\
                 echo unable to connect to remote frida-server 1>&2\r\n\
                 exit /b 1\r\n"
                .to_string(),
            "ps_slow" => "@echo off\r\n\
                 ping -n 9 127.0.0.1 >nul\r\n\
                 echo PID Name\r\n\
                 echo 1234 system_server\r\n"
                .to_string(),
            _ => panic!("unknown frida-ps shim kind {kind}"),
        }
    } else {
        match kind {
            "ps_ok" => "#!/bin/sh\n\
                 echo \" PID  Name\"\n\
                 echo \"1234  system_server\"\n"
                .to_string(),
            "ps_late" => "#!/bin/sh\n\
                 d=\"$(dirname \"$0\")\"\n\
                 if [ -f \"$d/seen\" ]; then echo \" PID  Name\"; echo \"1234  system_server\"; exit 0; fi\n\
                 : > \"$d/seen\"\n\
                 echo \"unable to connect to remote frida-server\" >&2\n\
                 exit 1\n"
                .to_string(),
            "ps_slow" => "#!/bin/sh\n\
                 sleep 7\n\
                 echo \" PID  Name\"\n\
                 echo \"1234  system_server\"\n"
                .to_string(),
            _ => panic!("unknown frida-ps shim kind {kind}"),
        }
    }
}

/// Serve `payload` exactly once-per-connection over plain HTTP on a random
/// localhost port. Returns the URL to put in the manifest.
fn spawn_local_server(payload: Arc<Vec<u8>>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut head = [0u8; 4096];
            let _ = std::io::Read::read(&mut stream, &mut head);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&payload);
            let _ = stream.flush();
        }
    });
    format!("http://{addr}/frida-server-{VERSION}-android-arm64.xz")
}

/// Build a pinned-style manifest pointing at the local server.
fn test_manifest(url: &str, sha256: &str) -> String {
    serde_json::json!([{
        "version": VERSION,
        "platform": "android",
        "arch": "arm64",
        "url": url,
        "sha256": sha256,
    }])
    .to_string()
}

/// Compress a fake frida-server payload with the same xz the extractor
/// consumes, and return (compressed, url-of-served-compressed).
fn make_payload_and_url() -> (String, String, Vec<u8>) {
    let payload = b"#!/bin/sh\necho fake frida-server payload for tests\n".repeat(64);
    let mut compressed = Vec::new();
    lzma_rs::xz_compress(&mut std::io::Cursor::new(&payload[..]), &mut compressed)
        .expect("test payload compression");
    let url = spawn_local_server(Arc::new(compressed.clone()));
    (url, sha256_hex(&compressed), payload)
}

fn app(state: AppState) -> axum::Router {
    http::build_router(Arc::new(state))
}

async fn body_bytes(body: Body) -> Vec<u8> {
    body.collect()
        .await
        .expect("body collect")
        .to_bytes()
        .to_vec()
}

async fn body_ndjson(body: Body) -> Vec<Value> {
    let text = String::from_utf8(body_bytes(body).await).expect("ndjson is utf-8");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("each provision line must be valid JSON"))
        .collect()
}

async fn run(state: Arc<AppState>, req: Request<Body>) -> (StatusCode, axum::body::Body) {
    let res = http::build_router(state).oneshot(req).await.unwrap();
    (res.status(), res.into_body())
}

fn authed_post(uri: &str, json: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from(json.to_string()))
        .unwrap()
}

fn authed_get(uri: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap()
}

fn state_with(shim: &Shim, manifest: String) -> AppState {
    AppState::new(TOKEN.into())
        .with_adb_path_env(shim.path_env())
        .with_frida_ps_path_env(shim.path_env())
        .with_frida_manifest(manifest)
}

/// Extract the error line's `error` code from a provision stream.
fn error_code(lines: &[Value]) -> String {
    lines
        .iter()
        .find_map(|l| l.get("error").and_then(|e| e.as_str().map(str::to_string)))
        .expect("provision stream must contain an error line")
}

#[tokio::test]
async fn provision_full_pipeline_streams_steps_and_makes_status_sticky() {
    let shim = Shim::new(Some("frida_ok"), Some("ps_ok"));
    let (url, sha, _payload) = make_payload_and_url();
    let manifest = test_manifest(&url, &sha);
    let state = Arc::new(state_with(&shim, manifest));

    let (status, body) = run(
        state.clone(),
        authed_post(
            "/frida/provision",
            &format!(r#"{{"serial":"{SERIAL}","version":"{VERSION}"}}"#),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let lines = body_ndjson(body).await;
    let steps: Vec<&str> = lines
        .iter()
        .filter_map(|l| l["step"].as_str())
        .collect();
    assert_eq!(
        steps,
        vec![
            "start", "abi", "resolve", "download", "extract", "push", "chmod", "launch",
            "verify", "done"
        ],
        "the whole pipeline must stream its steps in order; got {steps:?} from {lines:?}"
    );
    let done = lines.last().unwrap();
    assert_eq!(done["ok"], true);
    assert_eq!(done["version"], VERSION);
    assert_eq!(done["abi"], "arm64-v8a");

    // Sticky: the provisioned version is remembered by the app state.
    assert_eq!(
        state.frida_version(SERIAL),
        Some(VERSION.to_string()),
        "provision must record the sticky version"
    );

    // Status route: running + pid + the sticky version.
    let (status, body) = run(
        state.clone(),
        authed_get(&format!("/frida/status?serial={SERIAL}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body_bytes(body).await).unwrap();
    assert_eq!(v["running"], true, "shim ps -A shows frida-server running");
    assert_eq!(v["pid"], "1234");
    assert_eq!(v["version"], VERSION);
}

#[tokio::test]
async fn provision_checksum_mismatch_aborts_and_deletes_partial() {
    let shim = Shim::new(Some("frida_ok"), Some("ps_ok"));
    let (url, _real_sha, _payload) = make_payload_and_url();
    let manifest = test_manifest(&url, &"0".repeat(64));
    let state = Arc::new(state_with(&shim, manifest));

    let (status, body) = run(
        state.clone(),
        authed_post(
            "/frida/provision",
            &format!(r#"{{"serial":"{SERIAL}","version":"{VERSION}"}}"#),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let lines = body_ndjson(body).await;
    assert_eq!(error_code(&lines), "frida_checksum_mismatch");
    let err = lines.iter().find(|l| l["error"].is_string()).unwrap();
    assert_eq!(err["expected"], "0".repeat(64));
    assert_ne!(
        err["actual"], "0".repeat(64),
        "actual hash must be the real download hash"
    );
    assert!(
        lines.iter().all(|l| l["step"] != "push"),
        "a checksum mismatch must abort BEFORE any push"
    );
    assert!(
        state.frida_version(SERIAL).is_none(),
        "a failed provision must not record a sticky version"
    );
    // The private per-run workspace (and the partial download in it) is removed
    // by the WorkDir guard; see frida::tests::workdir_is_private_unique_and_removed.
}

#[tokio::test]
async fn provision_abi_unsupported_is_honest_no_fallback() {
    let shim = Shim::new(Some("abi_bad"), Some("ps_ok"));
    let (url, sha, _payload) = make_payload_and_url();
    let manifest = test_manifest(&url, &sha);
    let state = Arc::new(state_with(&shim, manifest));

    let (status, body) = run(
        state,
        authed_post(
            "/frida/provision",
            &format!(r#"{{"serial":"{SERIAL}","version":"{VERSION}"}}"#),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let lines = body_ndjson(body).await;
    assert_eq!(error_code(&lines), "frida_abi_unsupported");
    let err = lines.iter().find(|l| l["error"].is_string()).unwrap();
    assert_eq!(err["abi"], "mips", "the unsupported ABI is surfaced verbatim");
}

#[tokio::test]
async fn provision_unknown_version_is_rejected_not_downloaded() {
    let shim = Shim::new(Some("frida_ok"), Some("ps_ok"));
    let (url, sha, _payload) = make_payload_and_url();
    let manifest = test_manifest(&url, &sha);
    let state = Arc::new(state_with(&shim, manifest));

    let (status, body) = run(
        state,
        authed_post("/frida/provision", r#"{"serial":"FRIDATEST","version":"1.2.3"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let lines = body_ndjson(body).await;
    assert_eq!(error_code(&lines), "frida_version_unknown");
    let err = lines.iter().find(|l| l["error"].is_string()).unwrap();
    assert_eq!(err["version"], "1.2.3");
}

#[tokio::test]
async fn provision_rpc_timeout_surfaces_device_log_tail() {
    let shim = Shim::new(Some("frida_ok"), Some("ps_slow"));
    let (url, sha, _payload) = make_payload_and_url();
    let manifest = test_manifest(&url, &sha);
    let state = Arc::new(state_with(&shim, manifest));

    let (_status, body) = run(
        state,
        authed_post(
            "/frida/provision",
            &format!(r#"{{"serial":"{SERIAL}","version":"{VERSION}"}}"#),
        ),
    )
    .await;
    let lines = body_ndjson(body).await;
    assert_eq!(error_code(&lines), "frida_rpc_timeout");
    let err = lines.iter().find(|l| l["error"].is_string()).unwrap();
    let tail = err["log_tail"].as_str().expect("log_tail must be present");
    assert!(
        tail.contains("log tail line"),
        "the device log tail must be attached, got: {tail}"
    );
    assert!(
        lines.iter().any(|l| l["step"] == "launch"),
        "the server was launched; only the RPC check timed out"
    );
}

#[tokio::test]
async fn provision_without_frida_ps_fails_honestly() {
    // adb shim present, but NO frida-ps anywhere on the injected PATH.
    let shim = Shim::new(Some("frida_ok"), None);
    let (url, sha, _payload) = make_payload_and_url();
    let manifest = test_manifest(&url, &sha);
    let state = Arc::new(state_with(&shim, manifest));

    let (_status, body) = run(
        state,
        authed_post(
            "/frida/provision",
            &format!(r#"{{"serial":"{SERIAL}","version":"{VERSION}"}}"#),
        ),
    )
    .await;
    let lines = body_ndjson(body).await;
    assert_eq!(error_code(&lines), "frida_rpc_unavailable");
    let err = lines.iter().find(|l| l["error"].is_string()).unwrap();
    assert!(
        err["detail"]
            .as_str()
            .unwrap()
            .contains("frida-tools"),
        "the honest error must carry the install hint"
    );
    assert!(
        !lines.iter().any(|l| l["step"] == "download" || l["step"] == "launch"),
        "pre-flight: nothing is downloaded or launched when the RPC check cannot run"
    );
}

#[tokio::test]
async fn frida_routes_require_auth_like_every_route() {
    let res = app(AppState::new(TOKEN.into()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/frida/provision")
                .body(Body::from(r#"{"serial":"x"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Hermetic: pin adb to a shim so the 400 below is the missing-serial
    // check, not an adb_not_found short-circuit from an adb-less host.
    let shim = Shim::new(Some("frida_ok"), None);
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let res = http::build_router(state)
        .oneshot(authed_get("/frida/status"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST, "missing serial → 400");
    let v: serde_json::Value = serde_json::from_slice(&body_bytes(res.into_body()).await).unwrap();
    assert_eq!(v["error"], "missing_serial");
}

#[tokio::test]
async fn frida_status_accepts_serial_in_json_body_too() {
    // The issue sketch sends GET /frida/status with a JSON body; the
    // query-param form is primary but the body form must work identically.
    let shim = Shim::new(Some("frida_running"), Some("ps_ok"));
    let state = Arc::new(
        AppState::new(TOKEN.into())
            .with_adb_path_env(shim.path_env())
            .with_frida_ps_path_env(shim.path_env())
            .with_frida_manifest(test_manifest("http://127.0.0.1:1/x", &"f".repeat(64))),
    );
    let res = http::build_router(state)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/frida/status")
                .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"serial":"FRIDATEST"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body_bytes(res.into_body()).await).unwrap();
    assert_eq!(v["running"], true);
    assert_eq!(v["pid"], "1234");
}

#[tokio::test]
async fn status_decodes_percent_encoded_wireless_serial() {
    // Standard clients (URLSearchParams, requests) send ':' as %3A.
    let shim = Shim::new(Some("frida_running"), Some("ps_ok"));
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let res = http::build_router(state)
        .oneshot(authed_get("/frida/status?serial=192.168.1.5%3A5555"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let v: Value = serde_json::from_slice(&body_bytes(res.into_body()).await).unwrap();
    assert_eq!(v["running"], true);
}

#[tokio::test]
async fn provision_refuses_when_a_frida_server_is_already_running() {
    let shim = Shim::new(Some("frida_running"), Some("ps_ok"));
    let (url, sha, _payload) = make_payload_and_url();
    let state = Arc::new(state_with(&shim, test_manifest(&url, &sha)));
    let (_s, body) = run(
        state.clone(),
        authed_post(
            "/frida/provision",
            &format!(r#"{{"serial":"{SERIAL}","version":"{VERSION}"}}"#),
        ),
    )
    .await;
    let lines = body_ndjson(body).await;
    assert_eq!(error_code(&lines), "frida_server_already_running");
    assert!(!lines.iter().any(|l| l["step"] == "push"), "must not push over a running server");
    assert!(state.frida_version(SERIAL).is_none(), "no false sticky version");
}

#[tokio::test]
async fn rpc_check_polls_until_the_server_is_listening() {
    // First frida-ps attempt fails (server still starting); the poll retries.
    let shim = Shim::new(Some("frida_ok"), Some("ps_late"));
    let (url, sha, _payload) = make_payload_and_url();
    let state = Arc::new(state_with(&shim, test_manifest(&url, &sha)));
    let (_s, body) = run(
        state,
        authed_post(
            "/frida/provision",
            &format!(r#"{{"serial":"{SERIAL}","version":"{VERSION}"}}"#),
        ),
    )
    .await;
    let lines = body_ndjson(body).await;
    assert_eq!(lines.last().unwrap()["ok"], true, "late-starting server must still verify: {lines:?}");
}

#[tokio::test]
async fn hostile_serial_is_rejected_before_any_spawn() {
    let shim = Shim::new(Some("frida_ok"), Some("ps_ok"));
    let (url, sha, _payload) = make_payload_and_url();
    let state = Arc::new(state_with(&shim, test_manifest(&url, &sha)));
    let (_s, body) = run(
        state,
        authed_post("/frida/provision", r#"{"serial":"-s evil","version":"9.9.9-test"}"#),
    )
    .await;
    let lines = body_ndjson(body).await;
    assert_eq!(error_code(&lines), "invalid_argument");
}
