//! #3029 — frida.* / transport.http / device.subscribe over the real WS server.
//!
//! A mock `FridaRuntime` replaces the Python sidecar (no device, no Python) so
//! the handler wiring, consent gates, error mapping and the event channel are
//! all exercised against real sockets. The unix-only modules add a fake `adb`
//! shim so the device-required paths (frida attach/spawn, transport.http) run
//! end-to-end without a phone.

use apf_bridge::consent_gate::{BoxFuture, ConsentGate, NoConsentUi};
use apf_bridge::frida_runtime::{EventSink, FridaRuntime};
use apf_bridge::http::{self, AppState};
use apf_bridge::proto::v1::{
    ConsentAsk, ConsentResult, Decision, ErrorBody, ErrorCode, FridaDetachResult,
    FridaScriptLoadResult, FridaSession, Level, Message, Target,
};
use apf_bridge::ws::{self, Server};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as Frame;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

type Client =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct AllowAll;

impl ConsentGate for AllowAll {
    fn ask(&self, _r: ConsentAsk) -> BoxFuture<'_, ConsentResult> {
        Box::pin(async {
            ConsentResult {
                decision: Decision::Allow,
                scope_granted: None,
                reason: None,
            }
        })
    }
    fn authorize(&self, _r: ConsentAsk) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

fn target_desc(target: &Target) -> String {
    match target {
        Target::Pid(p) => format!("pid:{p}"),
        Target::Package(p) => format!("pkg:{p}"),
    }
}

/// Records every runtime request, answers with canned successes (or a
/// configured failure) and lets the test push events through the sink the
/// server installed for the live connection.
#[derive(Default)]
struct MockFrida {
    sink: Mutex<Option<EventSink>>,
    calls: Mutex<Vec<String>>,
    fail: Mutex<Option<ErrorBody>>,
}

impl MockFrida {
    fn record(&self, what: String) {
        self.calls.lock().expect("calls lock").push(what);
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("calls lock").clone()
    }
    fn set_fail(&self, error: Option<ErrorBody>) {
        *self.fail.lock().expect("fail lock") = error;
    }
    fn sink_is_set(&self) -> bool {
        self.sink.lock().expect("sink lock").is_some()
    }
    fn emit(&self, message: Message) {
        let sink = self.sink.lock().expect("sink lock").clone();
        if let Some(f) = sink {
            f(message);
        }
    }
}

impl FridaRuntime for MockFrida {
    fn attach(&self, udid: &str, target: &Target) -> BoxFuture<'_, Result<FridaSession, ErrorBody>> {
        self.record(format!("attach:{udid}:{}", target_desc(target)));
        Box::pin(async move {
            if let Some(e) = self.fail.lock().expect("fail lock").clone() {
                return Err(e);
            }
            Ok(FridaSession {
                session_id: "sess-1".into(),
                pid: 4242,
                process_name: None,
            })
        })
    }

    fn spawn(&self, udid: &str, target: &Target) -> BoxFuture<'_, Result<FridaSession, ErrorBody>> {
        self.record(format!("spawn:{udid}:{}", target_desc(target)));
        Box::pin(async move {
            if let Some(e) = self.fail.lock().expect("fail lock").clone() {
                return Err(e);
            }
            Ok(FridaSession {
                session_id: "sess-2".into(),
                pid: 99,
                process_name: Some("com.example.app".into()),
            })
        })
    }

    fn script_load(
        &self,
        session_id: &str,
        script_id: &str,
        source: &str,
    ) -> BoxFuture<'_, Result<FridaScriptLoadResult, ErrorBody>> {
        self.record(format!("script.load:{session_id}:{script_id}:{}", source.len()));
        let out_id = script_id.to_string();
        Box::pin(async move {
            if let Some(e) = self.fail.lock().expect("fail lock").clone() {
                return Err(e);
            }
            Ok(FridaScriptLoadResult {
                script_id: out_id,
                loaded: true,
            })
        })
    }

    fn script_unload(
        &self,
        session_id: &str,
        script_id: &str,
    ) -> BoxFuture<'_, Result<(), ErrorBody>> {
        self.record(format!("script.unload:{session_id}:{script_id}"));
        Box::pin(async move {
            if let Some(e) = self.fail.lock().expect("fail lock").clone() {
                return Err(e);
            }
            Ok(())
        })
    }

    fn detach(&self, session_id: &str) -> BoxFuture<'_, Result<FridaDetachResult, ErrorBody>> {
        self.record(format!("detach:{session_id}"));
        Box::pin(async move {
            if let Some(e) = self.fail.lock().expect("fail lock").clone() {
                return Err(e);
            }
            Ok(FridaDetachResult { detached: true })
        })
    }

    fn set_sink(&self, sink: Option<EventSink>) {
        *self.sink.lock().expect("sink lock") = sink;
    }
}

fn app_with(mock: Arc<MockFrida>, adb_path: Option<std::ffi::OsString>) -> AppState {
    let mut app = AppState::new(TOKEN.into()).with_frida_runtime(mock);
    if let Some(p) = adb_path {
        app = app.with_adb_path_env(p);
    }
    app
}

async fn start(app: AppState, gate: Arc<dyn ConsentGate>) -> u16 {
    let listener = http::bind_on(0).unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(addr.ip().is_loopback(), "the server must never bind elsewhere");
    tokio::spawn(ws::serve(listener, Server::new(Arc::new(app), gate)));
    addr.port()
}

async fn connect(port: u16) -> Client {
    let mut req = format!("ws://127.0.0.1:{port}/v1")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", "apf-bridge-v1".parse().unwrap());
    req.headers_mut()
        .insert("Authorization", format!("Bearer {TOKEN}").parse().unwrap());
    tokio_tungstenite::connect_async(req).await.unwrap().0
}

async fn send_request(client: &mut Client, id: &str, kind: &str, payload: Value) {
    let frame = json!({ "id": id, "type": kind, "payload": payload });
    client.send(Frame::text(frame.to_string())).await.unwrap();
}

async fn next_frame(client: &mut Client) -> Value {
    let msg = tokio::time::timeout(Duration::from_secs(5), client.next())
        .await
        .expect("frame timeout")
        .expect("socket closed")
        .expect("frame error");
    serde_json::from_str(msg.to_text().expect("text frame")).expect("json frame")
}

async fn call(client: &mut Client, kind: &str, payload: Value) -> Value {
    send_request(client, "req-1", kind, payload).await;
    next_frame(client).await
}

// ───────────────────────── non-device tests (all platforms) ─────────────────

#[tokio::test]
async fn frida_attach_reports_a_missing_adb_before_prompting_consent() {
    // No adb on the path: the handler must say tool_missing, not prompt an
    // operator for a device it cannot even see.
    let mock = Arc::new(MockFrida::default());
    let app = app_with(mock.clone(), Some("/nonexistent".into()));
    let port = start(app, Arc::new(NoConsentUi)).await;
    let mut c = connect(port).await;

    let reply = call(
        &mut c,
        "frida.attach",
        json!({ "udid": "emulator-5554", "target": { "pid": 42 } }),
    )
    .await;
    assert_eq!(reply["type"], "error");
    assert_eq!(reply["payload"]["code"], "tool_missing");
    assert_eq!(reply["payload"]["details"]["tool"], "adb");
    assert!(mock.calls().is_empty(), "runtime must not be touched");
}

#[tokio::test]
async fn frida_attach_validates_input_before_any_device_check() {
    let mock = Arc::new(MockFrida::default());
    let app = app_with(mock.clone(), Some("/nonexistent".into()));
    let port = start(app, Arc::new(NoConsentUi)).await;
    let mut c = connect(port).await;

    for (payload, why) in [
        (json!({ "udid": "", "target": { "pid": 1 } }), "empty udid"),
        (json!({ "udid": "emulator-5554", "target": { "pid": 0 } }), "zero pid"),
        (
            json!({ "udid": "emulator-5554", "target": { "package": "bad pkg" } }),
            "bad package",
        ),
        (
            json!({ "udid": "emulator-5554", "target": { "package": ";drop" } }),
            "injection-shaped package",
        ),
    ] {
        let reply = call(&mut c, "frida.attach", payload).await;
        assert_eq!(reply["payload"]["code"], "bad_request", "{why}: {reply}");
    }

    let spawn_pid = call(
        &mut c,
        "frida.spawn",
        json!({ "udid": "emulator-5554", "target": { "pid": 42 } }),
    )
    .await;
    assert_eq!(spawn_pid["payload"]["code"], "bad_request");
}

#[tokio::test]
async fn frida_script_load_is_consent_gated_and_returns_the_runtime_result() {
    let mock = Arc::new(MockFrida::default());

    // Denied: nothing reaches the runtime.
    let port = start(
        app_with(mock.clone(), Some("/nonexistent".into())),
        Arc::new(NoConsentUi),
    )
    .await;
    let mut c = connect(port).await;
    let denied = call(
        &mut c,
        "frida.script.load",
        json!({ "session_id": "sess-1", "script_id": "script-1", "source": "console.log(1)" }),
    )
    .await;
    assert_eq!(denied["id"], "req-1");
    assert_eq!(denied["payload"]["code"], "not_authorized");
    assert!(mock.calls().is_empty());
    drop(c);

    // Allowed: the runtime is called and its result is returned verbatim.
    let port = start(
        app_with(mock.clone(), Some("/nonexistent".into())),
        Arc::new(AllowAll),
    )
    .await;
    let mut c = connect(port).await;
    let loaded = call(
        &mut c,
        "frida.script.load",
        json!({ "session_id": "sess-1", "script_id": "script-1", "source": "console.log(1)" }),
    )
    .await;
    assert_eq!(loaded["id"], "req-1");
    assert_eq!(loaded["type"], "frida.script.load.result");
    assert_eq!(loaded["payload"]["script_id"], "script-1");
    assert_eq!(loaded["payload"]["loaded"], true);
    assert_eq!(mock.calls(), vec!["script.load:sess-1:script-1:14".to_string()]);
}

#[tokio::test]
async fn frida_unload_and_detach_are_teardown_not_prompted() {
    let mock = Arc::new(MockFrida::default());
    let app = app_with(mock.clone(), Some("/nonexistent".into()));
    // NoConsentUi would refuse anything gated — teardown must still work.
    let port = start(app, Arc::new(NoConsentUi)).await;
    let mut c = connect(port).await;

    let unload = call(
        &mut c,
        "frida.script.unload",
        json!({ "session_id": "sess-1", "script_id": "script-1" }),
    )
    .await;
    assert_eq!(unload["type"], "frida.script.unload.result");

    let detached = call(&mut c, "frida.detach", json!({ "session_id": "sess-1" })).await;
    assert_eq!(detached["type"], "frida.detach.result");
    assert_eq!(detached["payload"]["detached"], true);
    assert_eq!(
        mock.calls(),
        vec![
            "script.unload:sess-1:script-1".to_string(),
            "detach:sess-1".to_string()
        ]
    );
}

#[tokio::test]
async fn frida_runtime_errors_surface_with_the_request_id() {
    let mock = Arc::new(MockFrida::default());
    mock.set_fail(Some(ErrorBody::new(
        ErrorCode::DeviceNotFound,
        "no such frida session",
    )));
    let app = app_with(mock, Some("/nonexistent".into()));
    let port = start(app, Arc::new(NoConsentUi)).await;
    let mut c = connect(port).await;

    let reply = call(&mut c, "frida.detach", json!({ "session_id": "sess-x" })).await;
    assert_eq!(reply["id"], "req-1");
    assert_eq!(reply["type"], "error");
    assert_eq!(reply["payload"]["code"], "device_not_found");
    assert_eq!(reply["payload"]["message"], "no such frida session");
}

#[tokio::test]
async fn frida_events_ride_the_connection_event_channel_with_null_id() {
    let mock = Arc::new(MockFrida::default());
    let app = app_with(mock.clone(), Some("/nonexistent".into()));
    let port = start(app, Arc::new(AllowAll)).await;
    let mut c = connect(port).await;

    // The live connection installs the sink the runtime pushes through.
    assert!(mock.sink_is_set());

    mock.emit(Message::EventFridaMessage(
        apf_bridge::proto::v1::FridaMessage {
            session_id: "sess-1".into(),
            script_id: "script-1".into(),
            level: Level::Send,
            payload: json!({"hello": "world"}),
            data: Some("AQID".into()),
        },
    ));
    let msg = next_frame(&mut c).await;
    assert_eq!(msg["id"], Value::Null);
    assert_eq!(msg["type"], "event.frida.message");
    assert_eq!(msg["payload"]["session_id"], "sess-1");
    assert_eq!(msg["payload"]["script_id"], "script-1");
    assert_eq!(msg["payload"]["level"], "send");
    assert_eq!(msg["payload"]["payload"]["hello"], "world");
    assert_eq!(msg["payload"]["data"], "AQID");

    mock.emit(Message::EventFridaDetached(
        apf_bridge::proto::v1::FridaDetached {
            session_id: "sess-1".into(),
            reason: Some("process-terminated".into()),
        },
    ));
    let msg = next_frame(&mut c).await;
    assert_eq!(msg["id"], Value::Null);
    assert_eq!(msg["type"], "event.frida.detached");
    assert_eq!(msg["payload"]["reason"], "process-terminated");
}

#[tokio::test]
async fn the_event_sink_is_cleared_when_the_client_disconnects() {
    let mock = Arc::new(MockFrida::default());
    let app = app_with(mock.clone(), Some("/nonexistent".into()));
    let port = start(app, Arc::new(AllowAll)).await;
    let mut c = connect(port).await;
    assert!(mock.sink_is_set(), "connected client must have a sink");
    // A round-trip proves the connection task is running with the slot held.
    let _ = call(&mut c, "device.list", json!({})).await;
    drop(c);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while mock.sink_is_set() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!mock.sink_is_set(), "sink must be cleared when the slot drops");
}

#[tokio::test]
async fn device_subscribe_acks_and_unsubscribe_stops_it() {
    let mock = Arc::new(MockFrida::default());
    let app = app_with(mock, Some("/nonexistent".into()));
    let port = start(app, Arc::new(NoConsentUi)).await;
    let mut c = connect(port).await;

    let sub = call(&mut c, "device.subscribe", json!({})).await;
    assert_eq!(sub["type"], "device.subscribe.result");
    let unsub = call(&mut c, "device.unsubscribe", json!({})).await;
    assert_eq!(unsub["type"], "device.unsubscribe.result");
}

// ───────────────────────── fake adb (unix only) ────────────────────────────

#[cfg(unix)]
mod with_fake_adb {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A fake `adb` on PATH: lists `emulator-5554`, answers getprop, and for
    /// `forward tcp:0 tcp:<port>` prints the supplied host port (the test's
    /// own local HTTP server is the "device"). Forward add/remove calls are
    /// appended to `log` so a test can assert the forward lifecycle.
    fn shim_adb(name: &str, forward_port: u16) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "apf-frida-shim-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("forward.log");
        let adb = dir.join("adb");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = devices ]; then\n\
             \x20 printf 'List of devices attached\\nemulator-5554 device\\n'\n\
             \x20 exit 0\n\
             fi\n\
             if [ \"$1\" = \"-s\" ] && [ \"$3\" = forward ]; then\n\
             \x20 echo \"forward $4 $5\" >> '{log}'\n\
             \x20 if [ \"$4\" = \"tcp:0\" ]; then\n\
             \x20\x20 echo {forward_port}\n\
             \x20\x20 exit 0\n\
             \x20 fi\n\
             \x20 exit 0\n\
             fi\n\
             exit 0\n",
            log = log.display(),
            forward_port = forward_port,
        );
        std::fs::write(&adb, script).unwrap();
        std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Wait out ETXTBSY from a concurrent fork holding the write handle.
        while std::process::Command::new(&adb)
            .output()
            .is_err_and(|e| e.raw_os_error() == Some(26))
        {}
        (dir, log)
    }

    #[tokio::test]
    async fn frida_attach_and_spawn_are_consent_gated_then_reach_the_runtime() {
        let mock = Arc::new(MockFrida::default());
        let (adb_dir, _log) = shim_adb("attach", 1);

        // Denied: consent stops the call before the runtime.
        let port = start(
            app_with(mock.clone(), Some(adb_dir.clone().into_os_string())),
            Arc::new(NoConsentUi),
        )
        .await;
        let mut c = connect(port).await;
        let denied = call(
            &mut c,
            "frida.attach",
            json!({ "udid": "emulator-5554", "target": { "package": "com.example.app" } }),
        )
        .await;
        assert_eq!(denied["payload"]["code"], "not_authorized");
        assert!(mock.calls().is_empty());
        drop(c);

        // Allowed: attach by package, spawn by package (pids are not spawn targets).
        let port = start(
            app_with(mock.clone(), Some(adb_dir.clone().into_os_string())),
            Arc::new(AllowAll),
        )
        .await;
        let mut c = connect(port).await;
        let attach = call(
            &mut c,
            "frida.attach",
            json!({ "udid": "emulator-5554", "target": { "package": "com.example.app" } }),
        )
        .await;
        assert_eq!(attach["type"], "frida.attach.result");
        assert_eq!(attach["payload"]["session_id"], "sess-1");
        assert_eq!(attach["payload"]["pid"], 4242);

        let attach_pid = call(
            &mut c,
            "frida.attach",
            json!({ "udid": "emulator-5554", "target": { "pid": 7 } }),
        )
        .await;
        assert_eq!(attach_pid["payload"]["session_id"], "sess-1");

        let spawn = call(
            &mut c,
            "frida.spawn",
            json!({ "udid": "emulator-5554", "target": { "package": "com.example.app" } }),
        )
        .await;
        assert_eq!(spawn["type"], "frida.spawn.result");
        assert_eq!(spawn["payload"]["session_id"], "sess-2");
        assert_eq!(spawn["payload"]["pid"], 99);
        assert_eq!(spawn["payload"]["process_name"], "com.example.app");

        assert_eq!(
            mock.calls(),
            vec![
                "attach:emulator-5554:pkg:com.example.app".to_string(),
                "attach:emulator-5554:pid:7".to_string(),
                "spawn:emulator-5554:pkg:com.example.app".to_string(),
            ]
        );
    }

    /// The fake adb reports `emulator-5554` even though `require_android`
    /// validates the serial — test a device the list does NOT contain.
    #[tokio::test]
    async fn frida_attach_unknown_device_is_device_not_found() {
        let mock = Arc::new(MockFrida::default());
        let (adb_dir, _log) = shim_adb("unknown", 1);
        let app = app_with(mock, Some(adb_dir.clone().into_os_string()));
        let port = start(app, Arc::new(AllowAll)).await;
        let mut c = connect(port).await;

        let reply = call(
            &mut c,
            "frida.attach",
            json!({ "udid": "no-such-serial", "target": { "pid": 1 } }),
        )
        .await;
        assert_eq!(reply["payload"]["code"], "device_not_found");
        assert_eq!(reply["payload"]["details"]["udid"], "no-such-serial");
    }

    /// A tiny blocking HTTP server that answers one request with a fixed
    /// response and reports the raw request bytes back to the test.
    fn start_http_server() -> (u16, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                stream
                    .set_read_timeout(Some(Duration::from_millis(500)))
                    .unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                let mut body_len = 0usize;
                let mut headers_done = 0usize;
                loop {
                    match std::io::Read::read(&mut stream, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&buf[..n]);
                            if headers_done == 0 {
                                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    headers_done = pos + 4;
                                    let head = String::from_utf8_lossy(&raw[..pos]);
                                    for line in head.lines() {
                                        let lower = line.to_ascii_lowercase();
                                        if let Some(v) = lower.strip_prefix("content-length:") {
                                            body_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                            if headers_done > 0 && raw.len() >= headers_done + body_len {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&raw).into_owned());
                let body = "{\"ok\":true}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Device: yes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
                let _ = std::io::Write::flush(&mut stream);
            }
        });
        (port, rx)
    }

    fn b64(s: &str) -> String {
        // Test helper: encode known ASCII via the handler's own decoder's
        // inverse. Kept independent (a tiny constant table) so the test does
        // not depend on private functions.
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = s.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0] as u32,
                *chunk.get(1).unwrap_or(&0) as u32,
                *chunk.get(2).unwrap_or(&0) as u32,
            ];
            let n = (b[0] << 16) | (b[1] << 8) | b[2];
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    #[tokio::test]
    async fn transport_http_forwards_and_returns_the_device_response() {
        let mock = Arc::new(MockFrida::default());
        let (port_http, requests) = start_http_server();
        let (adb_dir, log) = shim_adb("http", port_http);

        // Denied: consent refuses before any forward or request.
        let port = start(
            app_with(mock.clone(), Some(adb_dir.clone().into_os_string())),
            Arc::new(NoConsentUi),
        )
        .await;
        let mut c = connect(port).await;
        let denied = call(
            &mut c,
            "transport.http",
            json!({
                "udid": "emulator-5554", "method": "GET",
                "url": format!("http://localhost:{port_http}/api/thing"),
                "headers": {}, "body_b64": null, "timeout_ms": 5000,
            }),
        )
        .await;
        assert_eq!(denied["payload"]["code"], "not_authorized");
        assert!(requests.try_recv().is_err(), "no request may be sent when denied");
        drop(c);

        // Allowed: POST with a body and headers goes through the forward.
        let port = start(
            app_with(mock.clone(), Some(adb_dir.clone().into_os_string())),
            Arc::new(AllowAll),
        )
        .await;
        let mut c = connect(port).await;
        let body = "{\"a\":1}";
        let reply = call(
            &mut c,
            "transport.http",
            json!({
                "udid": "emulator-5554",
                "method": "POST",
                "url": format!("http://localhost:{port_http}/api/thing"),
                "headers": { "Content-Type": "application/json", "X-Probe": "1" },
                "body_b64": b64(body),
                "timeout_ms": 5000,
            }),
        )
        .await;
        assert_eq!(reply["type"], "transport.http.result");
        assert_eq!(reply["payload"]["status"], 200);
        assert_eq!(reply["payload"]["headers"]["content-type"], "application/json");
        assert_eq!(reply["payload"]["headers"]["x-device"], "yes");
        assert_eq!(reply["payload"]["body_b64"], b64("{\"ok\":true}"));
        assert!(reply["payload"]["elapsed_ms"].is_u64());

        // The device saw the original authority as Host plus the caller headers
        // and body.
        let seen = requests.recv_timeout(Duration::from_secs(3)).expect("request seen");
        assert!(seen.starts_with("POST /api/thing HTTP/1.1"), "raw request: {seen}");
        let lower = seen.to_ascii_lowercase();
        assert!(lower.contains(&format!("host: localhost:{port_http}")), "raw request: {seen}");
        assert!(lower.contains("x-probe: 1"), "raw request: {seen}");
        assert!(seen.ends_with(body), "raw request: {seen}");

        // The forward was added and later removed.
        let log_text = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(log_text.contains(&format!("forward tcp:0 tcp:{port_http}")), "log: {log_text}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !log_text.contains("--remove") && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let t = std::fs::read_to_string(&log).unwrap_or_default();
            if t.contains("--remove") {
                break;
            }
        }
        let log_text = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(log_text.contains("--remove"), "forward must be removed: {log_text}");
    }

    #[tokio::test]
    async fn transport_http_rejects_bad_scheme_and_method() {
        let mock = Arc::new(MockFrida::default());
        let (adb_dir, _log) = shim_adb("httpbad", 1);
        let app = app_with(mock, Some(adb_dir.clone().into_os_string()));
        let port = start(app, Arc::new(AllowAll)).await;
        let mut c = connect(port).await;

        let https = call(
            &mut c,
            "transport.http",
            json!({
                "udid": "emulator-5554", "method": "GET",
                "url": "https://example.test/x", "headers": {}, "body_b64": null, "timeout_ms": 5000,
            }),
        )
        .await;
        assert_eq!(https["payload"]["code"], "bad_request");

        let trace = call(
            &mut c,
            "transport.http",
            json!({
                "udid": "emulator-5554", "method": "TRACE",
                "url": "http://localhost:1/x", "headers": {}, "body_b64": null, "timeout_ms": 5000,
            }),
        )
        .await;
        assert_eq!(trace["payload"]["code"], "bad_request");
    }
}
