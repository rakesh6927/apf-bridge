//! The bundled HTTP server.
//!
//! Security invariants (mirrored from APF: honest-fail LOUD, never fail open):
//! - Binds `127.0.0.1` ONLY, on the fixed port [`PORT`]. Never rebinds.
//! - Every route except `/health` and `/auth` requires a Bearer token,
//!   compared in constant time.
//! - A failed bind is a hard failure: the process exits non-zero with
//!   `port_in_use` on stderr. It does NOT pick a different port — APF
//!   expects a fixed endpoint.

use axum::extract::State;
use axum::extract::Request;
use axum::http::{header::AUTHORIZATION, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use crate::adb;
use rand::rngs::OsRng;
use rand::TryRngCore;
use serde::Deserialize;
use serde_json::json;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// The fixed localhost port APF expects. Never auto-rebound.
pub const PORT: u16 = 17654;
pub const BIND_HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub const PROTOCOL_VERSION: &str = "v1";

/// Shared application state: the per-start bearer token.
///
/// A fresh 32-byte token is generated on every app start (see
/// [`generate_token`]) and shown in the window UI so the operator can
/// copy it into APF once.
pub struct AppState {
    token: String,
    /// libimobiledevice binaries, resolved once at startup.
    ios: crate::ios::Tools,
    /// Sticky wireless serials connected via `POST /device/connect`.
    paired: adb::PairedDevices,
    /// Override for the PATH used to resolve `adb` (test seam). `None` → the
    /// process PATH, which is what production uses.
    adb_path_env: Option<std::ffi::OsString>,
    /// Sticky frida-server versions provisioned per serial (serial → version).
    frida_versions: std::sync::Mutex<std::collections::HashMap<String, String>>,
    /// Test seam: override the pinned frida manifest (None → the embedded
    /// `resources/frida-versions.json`). Production never sets this.
    frida_manifest: Option<String>,
    /// Test seam: PATH override for resolving `frida-ps` (None → process PATH).
    frida_ps_path_env: Option<std::ffi::OsString>,
    /// Test seam: replace the Frida session driver command (`python3 <bundled
    /// driver>`) with a fake. Production never sets this.
    frida_driver: Option<Vec<String>>,
}

impl AppState {
    pub fn new(token: String) -> Self {
        Self {
            token,
            ios: crate::ios::Tools::resolve(adb::search_path().as_deref()),
            paired: adb::PairedDevices::default(),
            adb_path_env: None,
            frida_versions: std::sync::Mutex::new(std::collections::HashMap::new()),
            frida_manifest: None,
            frida_ps_path_env: None,
            frida_driver: None,
        }
    }

    /// Test seam: use `argv` as the Frida session driver command instead of
    /// `python3 <bundled driver>`. Production never calls this.
    pub fn with_frida_driver(mut self, argv: Vec<String>) -> Self {
        self.frida_driver = Some(argv);
        self
    }

    /// The Frida driver command override, if a test set one.
    pub fn frida_driver_override(&self) -> Option<&[String]> {
        self.frida_driver.as_deref()
    }

    /// Test seam: pin the PATH used for adb resolution instead of the
    /// process PATH. Production never calls this.
    pub fn with_adb_path_env(mut self, path: std::ffi::OsString) -> Self {
        self.adb_path_env = Some(path);
        self
    }

    /// Test seam: override the embedded pinned frida manifest. Production
    /// never calls this.
    pub fn with_frida_manifest(mut self, manifest: String) -> Self {
        self.frida_manifest = Some(manifest);
        self
    }

    /// Test seam: pin the PATH used for frida-ps resolution. Production
    /// never calls this.
    pub fn with_frida_ps_path_env(mut self, path: std::ffi::OsString) -> Self {
        self.frida_ps_path_env = Some(path);
        self
    }

    /// Test seam: use these iOS tools instead of the ones found at startup.
    pub fn with_ios_tools(mut self, tools: crate::ios::Tools) -> Self {
        self.ios = tools;
        self
    }

    pub fn ios(&self) -> &crate::ios::Tools {
        &self.ios
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Resolve adb now (re-resolved per call, so installing adb while the
    /// Bridge runs is picked up without a restart).
    pub fn adb_bin(&self) -> Option<std::path::PathBuf> {
        let path_env = self.adb_path_env.clone().or_else(adb::search_path);
        adb::resolve_adb(path_env.as_deref())
    }

    pub fn paired(&self) -> &adb::PairedDevices {
        &self.paired
    }

    /// Remember the frida-server version provisioned on `serial` (sticky for
    /// the app's lifetime).
    pub fn frida_insert(&self, serial: &str, version: &str) {
        self.frida_versions
            .lock()
            .expect("frida-versions lock")
            .insert(serial.to_string(), version.to_string());
    }

    /// The sticky provisioned version for `serial`, if any (this session).
    pub fn frida_version(&self, serial: &str) -> Option<String> {
        self.frida_versions
            .lock()
            .expect("frida-versions lock")
            .get(serial)
            .cloned()
    }
}

/// Generate the per-start auth token: 32 cryptographically random bytes
/// (`OsRng`, direct OS entropy), hex-encoded (64 chars).
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    // OsRng is TryRngCore with an Infallible error type in rand 0.9.
    OsRng
        .try_fill_bytes(&mut bytes)
        .expect("OS entropy source cannot fail");
    hex_encode(&bytes)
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

/// Constant-time equality. Used for every token comparison; a short-circuit
/// `==` here would leak token bytes through timing.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Bind `127.0.0.1:PORT`. Returns the listener or the IO error so the caller
/// can honest-fail LOUD (`port_in_use`, non-zero exit). Never retries, never
/// falls back to another port or address.
pub fn try_bind() -> std::io::Result<TcpListener> {
    bind_on(PORT)
}

/// Bind loopback-only on `port` (0 = ephemeral, used by the real-socket test).
/// The socket is set non-blocking because tokio's `from_std` requires it; a
/// blocking one can pin a runtime worker inside `accept`.
pub fn bind_on(port: u16) -> std::io::Result<TcpListener> {
    let l = TcpListener::bind(SocketAddr::new(BIND_HOST.into(), port))?;
    l.set_nonblocking(true)?;
    Ok(l)
}

pub fn build_router(state: Arc<AppState>) -> Router {
    // Public routes: the health probe and the token exchange. Everything
    // else (the `protected` half below, and every route added in R2+)
    // requires the Bearer token.
    let public = Router::new()
        .route("/health", get(health))
        .route("/auth", post(auth));

    let protected = Router::new()
        .route("/v1/info", get(info))
        .route("/api/capabilities", get(capabilities))
        .route("/device/list", get(device_list))
        .route("/device/pair", post(device_pair))
        .route("/device/connect", post(device_connect))
        .route("/device/disconnect", post(device_disconnect))
        .route("/frida/provision", post(frida_provision))
        .route("/frida/status", get(frida_status))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ));

    public.merge(protected).with_state(state)
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": PROTOCOL_VERSION,
    }))
}

#[derive(Deserialize)]
struct AuthRequest {
    token: String,
}

/// `POST /auth` with `{"token": "<hex>"}`. Constant-time comparison against
/// the per-start token; on success echoes the token back for the client to
/// use as `Authorization: Bearer <token>` on subsequent routes.
async fn auth(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AuthRequest>,
) -> Response {
    if constant_time_eq(body.token.as_bytes(), state.token().as_bytes()) {
        Json(json!({ "ok": true, "token": state.token() })).into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "auth_required" })),
        )
            .into_response()
    }
}

/// The auth middleware applied to every protected route (present and future).
/// Missing or wrong token -> 401 `{"error": "auth_required"}`. Never fails
/// open: an absent header, a malformed header, or a failed comparison all
/// deny.
async fn require_auth(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let ok = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|tok| constant_time_eq(tok.as_bytes(), state.token().as_bytes()))
        .unwrap_or(false);
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "auth_required" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn capabilities() -> Json<serde_json::Value> {
    Json(json!({
        "capabilities": crate::consent::destructive::all(),
        "destructive": crate::consent::destructive::DESTRUCTIVE_CAPABILITIES,
    }))
}

async fn info(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({
        "name": "apf-bridge",
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": PROTOCOL_VERSION,
        // Intentionally NOT the token: the token is exchanged via /auth,
        // never re-read from an already-authed route.
        "token_configured": !state.token().is_empty(),
    }))
}

/// Serve on an already-bound std listener (bound on the main thread before
/// the Tauri app starts, so a bind failure honest-fails before any UI).
pub async fn serve(listener: TcpListener, state: Arc<AppState>) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::from_std(listener)?;
    axum::serve(listener, build_router(state)).await
}

// ---------------------------------------------------------------------------
// Device routes (R2). All behind the R1 auth middleware.
// ---------------------------------------------------------------------------

fn adb_bin(state: &AppState) -> Option<std::path::PathBuf> {
    state.adb_bin()
}

/// The honest `adb_not_found` body. Never silently stubbed as an empty list.
fn adb_not_found_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": "adb_not_found",
            "install_hint": adb::install_hint(),
        })),
    )
        .into_response()
}

/// Map an adb failure to its honest HTTP body. Nonzero adb exits carry the
/// stderr verbatim — no reinterpretation, no prettier paraphrase.
fn adb_error_response(err: adb::AdbError) -> Response {
    match err {
        adb::AdbError::NotFound => adb_not_found_response(),
        adb::AdbError::Command { stderr } => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "adb_error", "stderr": stderr })),
        )
            .into_response(),
        adb::AdbError::Spawn(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "adb_spawn_failed", "detail": e.to_string() })),
        )
            .into_response(),
        adb::AdbError::Timeout => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({ "error": "adb_timeout" })),
        )
            .into_response(),
        adb::AdbError::InvalidArg(detail) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_argument", "detail": detail })),
        )
            .into_response(),
    }
}

async fn device_list(State(state): State<Arc<AppState>>) -> Response {
    let Some(bin) = adb_bin(&state) else {
        return adb_not_found_response();
    };
    match adb::list_devices(&bin).await {
        Ok(devices) => Json(json!({ "devices": devices })).into_response(),
        Err(e) => adb_error_response(e),
    }
}

#[derive(Deserialize)]
struct PairRequest {
    host: String,
    code: String,
}

async fn device_pair(
    State(state): State<Arc<AppState>>,
    Json(body): Json<PairRequest>,
) -> Response {
    let Some(bin) = adb_bin(&state) else {
        return adb_not_found_response();
    };
    match adb::pair(&bin, &body.host, &body.code).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => adb_error_response(e),
    }
}

#[derive(Deserialize)]
struct ConnectRequest {
    host: String,
}

async fn device_connect(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ConnectRequest>,
) -> Response {
    let Some(bin) = adb_bin(&state) else {
        return adb_not_found_response();
    };
    match adb::connect(&bin, &body.host, state.paired()).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => adb_error_response(e),
    }
}

#[derive(Deserialize)]
struct DisconnectRequest {
    serial: String,
}

async fn device_disconnect(
    State(state): State<Arc<AppState>>,
    Json(body): Json<DisconnectRequest>,
) -> Response {
    let Some(bin) = adb_bin(&state) else {
        return adb_not_found_response();
    };
    match adb::disconnect(&bin, &body.serial, state.paired()).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => adb_error_response(e),
    }
}

// ---------------------------------------------------------------------------
// Frida routes (R3). All behind the R1 auth middleware.
// ---------------------------------------------------------------------------

/// Resolve `frida-ps` for this request (state PATH override when pinned,
/// else the process PATH).
fn frida_ps_bin(state: &AppState) -> Option<std::path::PathBuf> {
    let path_env = state
        .frida_ps_path_env
        .clone()
        .or_else(|| std::env::var_os("PATH"));
    let names: &[&str] = if cfg!(windows) {
        &["frida-ps.exe", "frida-ps.bat", "frida-ps.cmd"]
    } else {
        &["frida-ps"]
    };
    adb::resolve_in_path(path_env.as_deref(), names)
}

#[derive(Deserialize)]
struct ProvisionRequest {
    serial: String,
    /// None → the pinned version from `resources/frida-versions.json`.
    version: Option<String>,
}

/// `POST /frida/provision` — runs the whole pipeline and streams NDJSON log
/// lines (one per step; the last is `done` or `error`). Always 200: the
/// stream itself carries success or the honest error, so a mid-stream
/// failure is never reduced to a bare status code.
async fn frida_provision(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ProvisionRequest>,
) -> Response {
    let Some(adb_bin) = adb_bin(&state) else {
        return adb_not_found_response();
    };
    let frida_ps = frida_ps_bin(&state);
    let manifest = state
        .frida_manifest
        .clone()
        .unwrap_or_else(|| crate::frida::PINNED_MANIFEST.to_string());
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
    let state2 = state.clone();
    let serial = body.serial.clone();

    tokio::spawn(async move {
        let result = crate::frida::provision(
            &adb_bin,
            &manifest,
            &serial,
            body.version.as_deref(),
            frida_ps.as_deref(),
            &tx,
        )
        .await;
        match result {
            Ok(provisioned) => {
                // Make the provisioned version sticky for /frida/status.
                state2.frida_insert(&provisioned.serial, &provisioned.version);
                let _ = tx
                    .send(
                        format!(
                            "{}\n",
                            json!({
                                "step": "done",
                                "ok": true,
                                "serial": provisioned.serial,
                                "version": provisioned.version,
                                "abi": provisioned.abi,
                                "device_path": provisioned.device_path,
                            })
                        ),
                    )
                    .await;
            }
            // The pipeline only emits step lines; the error line (with every
            // detail field) is emitted here, then the stream closes.
            Err(e) => {
                let _ = tx.send(format!("{}\n", e.error_line())).await;
            }
        }
    });

    let stream = tokio_stream::StreamExt::map(
        tokio_stream::wrappers::ReceiverStream::new(rx),
        |line| Ok::<_, std::io::Error>(axum::body::Bytes::from(line)),
    );
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// `GET /frida/status?serial=<serial>` — the issue's sketch put `serial` in
/// a GET body; both are accepted (query param wins) so no client choice is
/// penalized. Running is probed live via `adb shell ps -A`; the version is
/// the sticky value from a provision performed during this app session.
async fn frida_status(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let Some(adb_bin) = adb_bin(&state) else {
        return adb_not_found_response();
    };
    let (parts, body) = req.into_parts();
    let mut serial = serial_from_query(parts.uri.query());
    if serial.is_none() {
        // Fallback: `{"serial": ...}` JSON body (the issue's sketch).
        match axum::body::to_bytes(body, 8192).await {
            Ok(bytes) => {
                serial = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|v| {
                        v.get("serial")
                            .and_then(|s| s.as_str().map(str::to_string))
                    })
                    .filter(|s| !s.is_empty());
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "unreadable_body", "detail": e.to_string() })),
                )
                    .into_response();
            }
        }
    }
    let Some(serial) = serial else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing_serial" })),
        )
            .into_response();
    };
    match crate::frida::probe_running(&adb_bin, &serial).await {
        Ok(pid) => {
            let version = state.frida_version(&serial);
            Json(json!({
                "running": pid.is_some(),
                "pid": pid,
                "version": version,
            }))
            .into_response()
        }
        Err(e) => adb_error_response(e),
    }
}

/// Extract `serial` from the `?serial=` query param.
fn serial_from_query(query: Option<&str>) -> Option<String> {
    let q = query?;
    q.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k != "serial" || v.is_empty() {
            return None;
        }
        percent_decode(v)
    })
}

/// Decode `%XX` escapes (e.g. `192.168.1.5%3A5555` → `192.168.1.5:5555`).
/// Malformed escapes or non-UTF-8 → `None` (reported as missing, never guessed).
fn percent_decode(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_32_bytes_hex() {
        let t = generate_token();
        assert_eq!(t.len(), 64, "token must be 64 hex chars (32 bytes)");
        assert!(
            t.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "token must be lowercase hex, got {t}"
        );
    }

    #[test]
    fn token_is_unique_per_start() {
        let a = generate_token();
        let b = generate_token();
        assert_ne!(a, b, "each generated token must be fresh");
    }

    #[test]
    fn constant_time_eq_matches_only_identical() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn bind_conflict_surfaces_as_error_not_silence() {
        // The honest-fail contract: binding the SAME fixed port twice must
        // surface Err(AddrInUse), never a silent fallback to another port.
        let first = try_bind().expect("first bind of 127.0.0.1:17654 must succeed in tests");
        let second = try_bind();
        assert!(second.is_err(), "second bind must fail, not rebind");
        assert_eq!(
            second.unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse,
            "must be AddrInUse"
        );
        let _ = first; // hold open until end of test
    }
}
