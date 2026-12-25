//! `transport.http` (protocol v1) — #3029: one HTTP request to the device via
//! an `adb forward` tunnel.
//!
//! Flow: validate → require the Android device → consent (`transport.http.get`
//! or the mutating `.post`/`.put`/`.delete`/`.patch`, which the broker treats
//! as destructive and always prompts for) → `adb -s <udid> forward tcp:0
//! tcp:<port>` (the Bridge gets an ephemeral loopback port that reaches
//! `<port>` on the DEVICE) → send the request to that loopback port with the
//! original path+query and Host header → remove the forward.
//!
//! Invariants:
//! - The forward is removed on every exit path (success, error, timeout, even
//!   a cancelled request) by an RAII guard.
//! - Only `http://` URLs are accepted — the tunnel carries a plain-HTTP
//!   request; any other scheme is an honest `bad_request`, never a silent
//!   downgrade or upgrade.
//! - Redirects are NOT followed (`redirects(0)`): the caller gets the 3xx
//!   status and Location verbatim and decides.
//! - A response body over 8 MiB is an honest `internal` error rather than a
//!   silent truncation (the protocol frame cap is 16 MiB and base64 expands
//!   4/3).
//! - Repeated response headers are joined with ", " because the frozen v1
//!   `headers` field is a string map, not a multi-map.

use crate::adb::{self, AdbError};
use crate::handlers::devices;
use crate::proto::v1::{ConsentAsk, ErrorBody, ErrorCode, HttpRequest, HttpResponse, Scope};
use crate::ws::Server;
use serde_json::{json, Map};
use std::collections::BTreeMap;
use std::io::Read;
use std::time::{Duration, Instant};
use url::Url;

/// Cap on the decoded response body (base64 expansion stays under 16 MiB).
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

fn bad(message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, message)
}

fn adb_error(e: AdbError) -> ErrorBody {
    match e {
        AdbError::NotFound => ErrorBody::new(ErrorCode::ToolMissing, "adb not found")
            .with(json!({ "tool": "adb" })),
        AdbError::Timeout => ErrorBody::new(ErrorCode::Timeout, "adb timed out"),
        AdbError::Command { stderr } => {
            ErrorBody::new(ErrorCode::Internal, format!("adb_error: {}", stderr.trim()))
        }
        AdbError::Spawn(e) => ErrorBody::new(ErrorCode::Internal, format!("adb_spawn_failed: {e}")),
        AdbError::InvalidArg(e) => bad(format!("invalid_argument: {e}")),
    }
}

/// The capability for an HTTP method — the mutating methods are in the
/// destructive set (`consent/destructive.rs`), so they prompt every time.
fn capability_for(method: &str) -> Result<&'static str, ErrorBody> {
    match method {
        "GET" => Ok("transport.http.get"),
        "POST" => Ok("transport.http.post"),
        "PUT" => Ok("transport.http.put"),
        "DELETE" => Ok("transport.http.delete"),
        "PATCH" => Ok("transport.http.patch"),
        other => Err(bad(format!(
            "unsupported http method: {other} (transport.http supports GET|POST|PUT|DELETE|PATCH)"
        ))),
    }
}

/// Removes the temporary `adb forward` on drop. Sync `Drop` spawns the
/// removal, so it runs on success, error, timeout and cancellation alike.
struct ForwardGuard {
    bin: std::path::PathBuf,
    udid: String,
    local_port: u16,
}

impl Drop for ForwardGuard {
    fn drop(&mut self) {
        let bin = self.bin.clone();
        let udid = self.udid.clone();
        let spec = format!("tcp:{}", self.local_port);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = adb::run(&bin, &["-s", &udid, "forward", "--remove", &spec]).await;
            });
        }
    }
}

struct BlockingRequest {
    method: String,
    local_port: u16,
    path: String,
    authority: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    timeout_ms: u64,
}

impl BlockingRequest {
    fn execute(self, started: Instant) -> Result<HttpResponse, ErrorBody> {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(self.timeout_ms))
            .redirects(0)
            .build();
        let url = format!("http://127.0.0.1:{}{}", self.local_port, self.path);
        let mut req = agent.request(&self.method, &url);
        // The app on the device sees its own authority as Host; a
        // caller-supplied Host header still wins.
        let caller_host = self
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("host"));
        if !caller_host {
            req = req.set("Host", &self.authority);
        }
        for (k, v) in &self.headers {
            req = req.set(k, v);
        }
        let outcome = if self.body.is_empty() {
            req.call()
        } else {
            req.send_bytes(&self.body)
        };
        let resp = match outcome {
            Ok(resp) => resp,
            // A non-2xx status is a response to report, not a transport error.
            Err(ureq::Error::Status(_, resp)) => resp,
            Err(ureq::Error::Transport(t)) => {
                let kind = t.kind();
                let message = t.to_string();
                if message.to_ascii_lowercase().contains("timed out") {
                    return Err(ErrorBody::new(
                        ErrorCode::Timeout,
                        format!("transport.http timed out after {} ms", self.timeout_ms),
                    )
                    .with(json!({ "elapsed_ms": started.elapsed().as_millis() as u64 })));
                }
                return Err(ErrorBody::new(
                    ErrorCode::Internal,
                    format!("transport.http failed ({kind:?}): {message}"),
                ));
            }
        };

        let status = resp.status();
        let mut headers = BTreeMap::new();
        for name in resp.headers_names() {
            let values = resp.all(&name);
            if values.is_empty() {
                continue;
            }
            headers.insert(name.to_ascii_lowercase(), values.join(", "));
        }
        let mut buf = Vec::new();
        resp.into_reader()
            .take((MAX_RESPONSE_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| {
                ErrorBody::new(
                    ErrorCode::Internal,
                    format!("reading the transport.http response body failed: {e}"),
                )
            })?;
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(ErrorBody::new(
                ErrorCode::Internal,
                format!("response body exceeds the {MAX_RESPONSE_BYTES}-byte transport.http limit"),
            ));
        }
        let body_b64 = if buf.is_empty() {
            None
        } else {
            Some(b64_encode(&buf))
        };
        Ok(HttpResponse {
            status,
            headers,
            body_b64,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

pub async fn send(server: &Server, r: HttpRequest) -> Result<HttpResponse, ErrorBody> {
    adb::validate_arg("udid", &r.udid).map_err(|_| {
        bad("udid must be non-empty and free of control characters").with(json!({ "udid": r.udid }))
    })?;
    let method = r.method.trim().to_ascii_uppercase();
    let capability = capability_for(&method)?;
    let target = Url::parse(&r.url).map_err(|e| bad(format!("url is not a valid URL: {e}")))?;
    if target.scheme() != "http" {
        return Err(bad(format!(
            "transport.http carries a plain-HTTP request via adb forward; unsupported scheme: {}://",
            target.scheme()
        )));
    }
    let host = target
        .host_str()
        .ok_or_else(|| bad("URL has no host"))?
        .to_string();
    let port = target.port().unwrap_or(80);
    let mut path = target.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = target.query() {
        path.push('?');
        path.push_str(q);
    }
    let authority = match target.port() {
        Some(p) if p != 80 => format!("{host}:{p}"),
        _ => host,
    };
    if r.timeout_ms == 0 {
        return Err(bad("timeout_ms must be greater than 0"));
    }
    let body = match &r.body_b64 {
        Some(b64) if !b64.is_empty() => {
            b64_decode(b64).ok_or_else(|| bad("body_b64 is not valid base64"))?
        }
        _ => Vec::new(),
    };

    devices::require_android(server, &r.udid).await?;
    let bin = server.app.adb_bin().ok_or_else(|| {
        ErrorBody::new(ErrorCode::ToolMissing, "adb not found").with(json!({ "tool": "adb" }))
    })?;

    let mut details = Map::new();
    details.insert("method".into(), json!(method));
    details.insert("url".into(), json!(r.url));
    details.insert("device_port".into(), json!(port));
    details.insert("body_bytes".into(), json!(body.len()));
    server
        .gate
        .authorize(ConsentAsk {
            capability: capability.into(),
            udid: Some(r.udid.clone()),
            summary: format!(
                "{method} {} via {} (adb forward tcp -> device:{port})",
                r.url, r.udid
            ),
            details,
            scope: Scope::Once,
        })
        .await
        .map_err(|reason| {
            ErrorBody::new(ErrorCode::NotAuthorized, "consent not granted")
                .with(json!({ "reason": reason }))
        })?;

    let udid = r.udid.as_str();
    let device_tcp = format!("tcp:{port}");
    let forwarded = adb::run(&bin, &["-s", udid, "forward", "tcp:0", device_tcp.as_str()])
        .await
        .map_err(adb_error)?;
    let local_port: u16 = forwarded.trim().parse().map_err(|_| {
        ErrorBody::new(
            ErrorCode::Internal,
            format!(
                "adb forward did not report an allocated local port: {:?}",
                forwarded.trim()
            ),
        )
    })?;
    let _guard = ForwardGuard {
        bin,
        udid: r.udid.clone(),
        local_port,
    };

    let started = Instant::now();
    let request = BlockingRequest {
        method,
        local_port,
        path,
        authority,
        headers: r.headers,
        body,
        timeout_ms: r.timeout_ms,
    };
    tokio::task::spawn_blocking(move || request.execute(started))
        .await
        .map_err(|e| {
            ErrorBody::new(
                ErrorCode::Internal,
                format!("transport.http request task failed: {e}"),
            )
        })?
}

/// Standard base64 encode (RFC 4648, padded).
fn b64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard base64 decode (whitespace ignored). `None` on any malformed input
/// — never a partial decode.
fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    if cleaned.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    let total = cleaned.len();
    for (i, chunk) in cleaned.chunks(4).enumerate() {
        let last = i == total / 4 - 1;
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 0 && (!last || pad > 2) {
            return None;
        }
        if chunk[2] == b'=' && chunk[3] != b'=' {
            return None;
        }
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let c = if chunk[2] == b'=' { 0 } else { b64_val(chunk[2])? };
        let d = if chunk[3] == b'=' { 0 } else { b64_val(chunk[3])? };
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk[2] != b'=' {
            out.push(((b << 4) | (c >> 2)) as u8);
        }
        if chunk[3] != b'=' {
            out.push(((c << 6) | d) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_standard_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
            ("hello world", "aGVsbG8gd29ybGQ="),
        ] {
            assert_eq!(b64_encode(plain.as_bytes()), encoded, "encode {plain:?}");
            assert_eq!(
                b64_decode(encoded).expect("decode"),
                plain.as_bytes(),
                "decode {encoded:?}"
            );
        }
        assert_eq!(b64_decode("Z m 9 v").unwrap(), b"foo");
    }

    #[test]
    fn base64_decode_rejects_malformed_input() {
        assert!(b64_decode("Zg=").is_none(), "bad length");
        assert!(b64_decode("Zm9!").is_none(), "invalid char");
        assert!(b64_decode("Zg==ZXhh").is_none(), "padding before the end");
        assert!(b64_decode("Zm=v").is_none(), "bad padding order");
    }

    #[test]
    fn capability_map_covers_the_methods_and_rejects_others() {
        assert_eq!(capability_for("GET").unwrap(), "transport.http.get");
        assert_eq!(capability_for("POST").unwrap(), "transport.http.post");
        assert_eq!(capability_for("PUT").unwrap(), "transport.http.put");
        assert_eq!(capability_for("DELETE").unwrap(), "transport.http.delete");
        assert_eq!(capability_for("PATCH").unwrap(), "transport.http.patch");
        assert!(capability_for("TRACE").is_err());
        assert!(capability_for("").is_err());
    }
}
