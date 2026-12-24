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
}

impl AppState {
    pub fn new(token: String) -> Self {
        Self { token }
    }

    pub fn token(&self) -> &str {
        &self.token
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
    TcpListener::bind(SocketAddr::new(BIND_HOST.into(), PORT))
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
