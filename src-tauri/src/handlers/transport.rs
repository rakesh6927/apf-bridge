//! `transport.http`: make an HTTP request from the Bridge host's network
//! vantage on the operator's behalf, scoped to a device for consent + audit.
//!
//! Why the Bridge and not APF directly: in a containerized scan APF has no
//! route to the device's LAN, but the companion Bridge runs on the operator
//! host that the device is wired to, so it can reach services the device can.
//! The request itself originates from the host (ureq), exactly like the frida
//! provisioning download in `frida.rs`.
//!
//! Honest-fail invariants (mirrored from the rest of the Bridge):
//! - Every AI/peer-supplied value is validated before use; a bad method, a
//!   non-http(s) URL, a zero/huge timeout or invalid base64 body is rejected
//!   with `bad_request` and the offending value, never silently coerced.
//! - A non-2xx response is a REAL result (its status + headers + body come
//!   back), not an error — the caller decides. Only a transport failure
//!   (DNS, connect, read, timeout) is an error, carrying the cause verbatim.
//! - The request runs only after `ConsentGate::authorize` grants it; the grant
//!   is `Scope::Scan` so a replay-heavy scan prompts once, never per request.
//! - Never fail open: an away/denied operator → `not_authorized`, no request.

use crate::proto::v1::{ConsentAsk, ErrorBody, ErrorCode, HttpRequest, HttpResponse, Scope};
use crate::ws::Server;
use base64::Engine;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Read;
use std::time::{Duration, Instant};

/// Upper bound on a single request's timeout — a peer cannot pin the host's
/// network thread open indefinitely.
const MAX_TIMEOUT_MS: u64 = 120_000;

/// Largest response body we buffer. Kept under the 16 MiB protocol frame limit
/// with headroom for base64's ~33% inflation, so a legitimate reply still
/// serializes. A body past this honest-fails rather than being truncated.
const MAX_BODY_BYTES: u64 = 11 * 1024 * 1024;

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

pub async fn http(server: &Server, r: HttpRequest) -> Result<HttpResponse, ErrorBody> {
    let bad = |m: String| ErrorBody::new(ErrorCode::BadRequest, m);

    // Method: a bare HTTP token (letters only). Never interpolated into a
    // shell, but still validated so the wire stays an HTTP method.
    let method = r.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(bad(format!("invalid HTTP method: {:?}", r.method)));
    }
    // Scheme allowlist: http/https only (no file://, no ftp://, no scheme-less).
    let url = r.url.trim().to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(bad("url must be http:// or https://".into()));
    }
    if r.timeout_ms == 0 || r.timeout_ms > MAX_TIMEOUT_MS {
        return Err(bad(format!("timeout_ms must be 1..={MAX_TIMEOUT_MS}")));
    }
    // Header names/values must be free of control chars (CRLF header splitting).
    for (k, v) in &r.headers {
        if k.is_empty()
            || k.chars().any(|c| c.is_control() || c == '\n' || c == '\r')
            || v.chars().any(|c| c == '\n' || c == '\r')
        {
            return Err(bad(format!("illegal header: {k:?}")));
        }
    }
    // Decode the request body up front: reject bad base64 honestly.
    let body: Option<Vec<u8>> = match r.body_b64.as_deref() {
        None => None,
        Some(s) => Some(
            b64()
                .decode(s)
                .map_err(|e| bad(format!("body_b64 is not valid base64: {e}")))?,
        ),
    };

    // Consent — tied to the device, granted for the whole scan.
    let mut details = serde_json::Map::new();
    details.insert("method".into(), method.clone().into());
    details.insert("url".into(), url.clone().into());
    server
        .gate
        .authorize(ConsentAsk {
            capability: "transport.http".into(),
            udid: Some(r.udid.clone()),
            summary: format!("{method} {url}"),
            details,
            scope: Scope::Scan,
        })
        .await
        .map_err(|reason| {
            ErrorBody::new(ErrorCode::NotAuthorized, "consent not granted")
                .with(json!({ "reason": reason }))
        })?;

    let headers = r.headers.clone();
    let timeout = Duration::from_millis(r.timeout_ms);
    // ureq is synchronous; keep it off the async runtime's worker threads.
    tokio::task::spawn_blocking(move || blocking_http(&method, &url, &headers, body, timeout))
        .await
        .map_err(|e| ErrorBody::new(ErrorCode::Internal, format!("http task panicked: {e}")))?
}

fn blocking_http(
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<HttpResponse, ErrorBody> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(timeout)
        .timeout_read(timeout)
        .build();
    let mut req = agent.request(method, url);
    for (k, v) in headers {
        req = req.set(k, v);
    }
    let started = Instant::now();
    let sent = match body {
        Some(b) => req.send_bytes(&b),
        None => req.call(),
    };
    // A non-2xx status is a real response in ureq's `Status` error variant —
    // unwrap it back to a response so the caller sees the status/body.
    let response = match sent {
        Ok(resp) => resp,
        Err(ureq::Error::Status(_code, resp)) => resp,
        Err(ureq::Error::Transport(t)) => {
            let msg = t.to_string();
            let code = if msg.to_ascii_lowercase().contains("timed out") {
                ErrorCode::Timeout
            } else {
                ErrorCode::Internal
            };
            return Err(ErrorBody::new(code, format!("transport.http failed: {msg}")));
        }
    };

    let status = response.status();
    let mut out_headers = BTreeMap::new();
    for name in response.headers_names() {
        if let Some(val) = response.header(&name) {
            // Protocol carries one value per name (BTreeMap); names lowercased
            // so the caller can look them up case-insensitively.
            out_headers.insert(name.to_ascii_lowercase(), val.to_string());
        }
    }

    // Read with a hard cap: one byte over the limit is an honest failure, not
    // a silent truncation that would corrupt a replayed response.
    let mut buf = Vec::new();
    response
        .into_reader()
        .take(MAX_BODY_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| ErrorBody::new(ErrorCode::Internal, format!("reading response body: {e}")))?;
    if buf.len() as u64 > MAX_BODY_BYTES {
        return Err(ErrorBody::new(
            ErrorCode::Internal,
            format!("response body exceeds {MAX_BODY_BYTES} bytes"),
        ));
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let body_b64 = if buf.is_empty() {
        None
    } else {
        Some(b64().encode(&buf))
    };
    Ok(HttpResponse {
        status,
        headers: out_headers,
        body_b64,
        elapsed_ms,
    })
}
