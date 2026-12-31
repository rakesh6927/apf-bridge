//! Protocol v1 server over real sockets.

use apf_bridge::consent_gate::{BoxFuture, ConsentGate, NoConsentUi};
use apf_bridge::http::{self, AppState};
use apf_bridge::proto::v1::{ConsentAsk, ConsentResult, Decision};
use apf_bridge::ws::{self, Server};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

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

async fn start(app: AppState, gate: Arc<dyn ConsentGate>) -> u16 {
    let listener = http::bind_on(0).unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(
        addr.ip().is_loopback(),
        "the server must never bind elsewhere"
    );
    tokio::spawn(ws::serve(listener, Server::new(Arc::new(app), gate)));
    addr.port()
}

async fn bare(gate: Arc<dyn ConsentGate>) -> u16 {
    // An adb search path that holds nothing: independent of the host's adb.
    let app = AppState::new(TOKEN.into()).with_adb_path_env("/nonexistent".into());
    start(app, gate).await
}

async fn connect(port: u16, token: Option<&str>) -> Client {
    let mut req = format!("ws://127.0.0.1:{port}/v1")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", "apf-bridge-v1".parse().unwrap());
    if let Some(t) = token {
        req.headers_mut()
            .insert("Authorization", format!("Bearer {t}").parse().unwrap());
    }
    tokio_tungstenite::connect_async(req).await.unwrap().0
}

async fn close_of(client: &mut Client) -> (u16, String) {
    match client.next().await.unwrap().unwrap() {
        Message::Close(Some(f)) => (f.code.into(), f.reason.to_string()),
        other => panic!("expected a close frame, got {other:?}"),
    }
}

async fn call(client: &mut Client, kind: &str, payload: Value) -> Value {
    let frame = json!({ "id": "req-1", "type": kind, "payload": payload });
    client.send(Message::text(frame.to_string())).await.unwrap();
    let reply = client.next().await.unwrap().unwrap();
    serde_json::from_str(reply.to_text().unwrap()).unwrap()
}

#[tokio::test]
async fn missing_and_wrong_tokens_close_4401_then_cool_down() {
    let port = bare(Arc::new(NoConsentUi)).await;
    let mut c = connect(port, None).await;
    assert_eq!(close_of(&mut c).await, (4401, "missing_bearer".into()));
    let mut c = connect(port, Some("wrong-token-wrong-token")).await;
    assert_eq!(close_of(&mut c).await, (4401, "unauthorized".into()));
    let mut c = connect(port, Some(TOKEN)).await;
    assert_eq!(close_of(&mut c).await, (4401, "rate_limited".into()));
}

#[tokio::test]
async fn a_second_client_is_refused_until_the_first_leaves() {
    let port = bare(Arc::new(NoConsentUi)).await;
    let mut first = connect(port, Some(TOKEN)).await;
    call(&mut first, "device.list", json!({})).await;
    let mut second = connect(port, Some(TOKEN)).await;
    assert_eq!(close_of(&mut second).await, (4409, "busy".into()));
    drop(first);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let mut third = connect(port, Some(TOKEN)).await;
    let reply = call(&mut third, "device.list", json!({})).await;
    assert_eq!(reply["type"], "device.list.result");
}

#[tokio::test]
async fn an_empty_device_list_says_why() {
    let port = bare(Arc::new(NoConsentUi)).await;
    let mut c = connect(port, Some(TOKEN)).await;
    let reply = call(&mut c, "device.list", json!({})).await;
    assert_eq!(reply["id"], "req-1");
    assert_eq!(reply["payload"]["devices"], json!([]));
    assert_eq!(reply["payload"]["sources"]["adb"]["reason"], "tool_missing");
}

#[tokio::test]
async fn unknown_and_unimplemented_types_are_answered() {
    let port = bare(Arc::new(NoConsentUi)).await;
    let mut c = connect(port, Some(TOKEN)).await;
    let unknown = call(&mut c, "future.feature", json!({})).await;
    assert_eq!(unknown["payload"]["code"], "unsupported");
    // A known message type that is not a client request (a `*.result`) is also
    // refused as unsupported, never mistaken for one.
    let later = call(&mut c, "device.list.result", json!({})).await;
    assert_eq!(later["payload"]["code"], "unsupported");
}

mod transport_http {
    use super::*;
    use std::io::{Read, Write};

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    /// A one-shot-per-connection HTTP/1.1 server: echoes the request body back,
    /// or `pong` when the request had none. Returns its loopback port.
    fn echo_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                let mut content_length = 0usize;
                let mut header_end = None;
                loop {
                    let n = match s.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = find(&buf, b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                            for line in head.lines() {
                                if let Some(v) = line.strip_prefix("content-length:") {
                                    content_length = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(he) = header_end {
                        if buf.len() >= he + content_length {
                            break;
                        }
                    }
                }
                let body = header_end.map(|he| buf[he..].to_vec()).unwrap_or_default();
                let out = if body.is_empty() { b"pong".to_vec() } else { body };
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    out.len()
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&out);
                let _ = s.flush();
            }
        });
        port
    }

    const B64: base64::engine::general_purpose::GeneralPurpose =
        base64::engine::general_purpose::STANDARD;

    #[tokio::test]
    async fn get_round_trips_status_headers_and_body() {
        use base64::Engine;
        let http_port = echo_server();
        let mut c = connect(bare(Arc::new(AllowAll)).await, Some(TOKEN)).await;
        let reply = call(
            &mut c,
            "transport.http",
            json!({
                "udid": "emulator-5554",
                "method": "GET",
                "url": format!("http://127.0.0.1:{http_port}/thing"),
                "timeout_ms": 10_000,
            }),
        )
        .await;
        assert_eq!(reply["type"], "transport.http.result");
        assert_eq!(reply["payload"]["status"], 200);
        assert_eq!(reply["payload"]["headers"]["content-type"], "text/plain");
        assert_eq!(reply["payload"]["body_b64"], B64.encode("pong"));
    }

    #[tokio::test]
    async fn post_body_is_sent_and_echoed() {
        use base64::Engine;
        let http_port = echo_server();
        let mut c = connect(bare(Arc::new(AllowAll)).await, Some(TOKEN)).await;
        let reply = call(
            &mut c,
            "transport.http",
            json!({
                "udid": "emulator-5554",
                "method": "POST",
                "url": format!("http://127.0.0.1:{http_port}/api"),
                "headers": { "content-type": "application/json" },
                "body_b64": B64.encode("{\"k\":1}"),
                "timeout_ms": 10_000,
            }),
        )
        .await;
        assert_eq!(reply["payload"]["status"], 200);
        assert_eq!(reply["payload"]["body_b64"], B64.encode("{\"k\":1}"));
    }

    #[tokio::test]
    async fn without_consent_no_request_is_made() {
        let mut c = connect(bare(Arc::new(NoConsentUi)).await, Some(TOKEN)).await;
        let reply = call(
            &mut c,
            "transport.http",
            json!({
                "udid": "emulator-5554",
                "method": "GET",
                "url": "http://127.0.0.1:1/never",
                "timeout_ms": 5_000,
            }),
        )
        .await;
        assert_eq!(reply["payload"]["code"], "not_authorized");
        assert_eq!(reply["payload"]["details"]["reason"], "consent_unavailable");
    }

    #[tokio::test]
    async fn malformed_requests_are_rejected_before_any_consent() {
        let mut c = connect(bare(Arc::new(AllowAll)).await, Some(TOKEN)).await;
        let base = |extra: Value| {
            let mut m = json!({
                "udid": "d", "method": "GET",
                "url": "http://x/", "timeout_ms": 5_000,
            });
            for (k, v) in extra.as_object().unwrap() {
                m[k] = v.clone();
            }
            m
        };
        // non-http scheme
        let r = call(&mut c, "transport.http", base(json!({ "url": "file:///etc/passwd" }))).await;
        assert_eq!(r["payload"]["code"], "bad_request");
        // bad method
        let r = call(&mut c, "transport.http", base(json!({ "method": "G E T" }))).await;
        assert_eq!(r["payload"]["code"], "bad_request");
        // zero timeout
        let r = call(&mut c, "transport.http", base(json!({ "timeout_ms": 0 }))).await;
        assert_eq!(r["payload"]["code"], "bad_request");
        // invalid base64 body
        let r = call(&mut c, "transport.http", base(json!({ "body_b64": "!!!!" }))).await;
        assert_eq!(r["payload"]["code"], "bad_request");
    }
}

#[cfg(unix)]
mod subscribe {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::Duration;

    /// A fake adb reporting one online device, so `device.list` (and thus the
    /// hotplug poller) sees it.
    fn shim() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("apf-ws-sub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let adb = dir.join("adb");
        std::fs::write(
            &adb,
            "#!/bin/sh\n\
             if [ \"$1\" = devices ]; then \
               printf 'List of devices attached\\nemulator-5554          device product:sdk model:Pixel device:generic transport_id:1\\n'; exit 0; fi\n\
             if [ \"$3\" = shell ]; then echo Pixel; exit 0; fi\n\
             exit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).unwrap();
        while std::process::Command::new(&adb)
            .output()
            .is_err_and(|e| e.raw_os_error() == Some(26))
        {}
        dir
    }

    async fn next_frame(c: &mut Client) -> Value {
        let f = tokio::time::timeout(Duration::from_secs(5), c.next())
            .await
            .expect("a frame within 5s")
            .unwrap()
            .unwrap();
        serde_json::from_str(f.to_text().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn subscribe_pushes_connected_then_unsubscribe_acks() {
        let dir = shim();
        let app = AppState::new(TOKEN.into()).with_adb_path_env(dir.clone().into());
        // subscribe/list touch no consent-gated op, so NoConsentUi is fine.
        let port = start(app, Arc::new(NoConsentUi)).await;
        let mut c = connect(port, Some(TOKEN)).await;

        c.send(Message::text(
            json!({ "id": "req-1", "type": "device.subscribe", "payload": {} }).to_string(),
        ))
        .await
        .unwrap();

        // Exactly two frames follow (order not guaranteed): the result and one
        // `connected` event. After that the poller is quiet (2 s default).
        let f1 = next_frame(&mut c).await;
        let f2 = next_frame(&mut c).await;
        let frames = [f1, f2];
        assert!(
            frames.iter().any(|v| v["type"] == "device.subscribe.result"),
            "expected a subscribe result, got {frames:?}"
        );
        let event = frames
            .iter()
            .find(|v| v["type"] == "event.device.changed")
            .expect("a device.changed event");
        assert_eq!(event["id"], Value::Null); // events carry no id
        assert_eq!(event["payload"]["change"], "connected");
        assert_eq!(event["payload"]["device"]["udid"], "emulator-5554");

        // No device change since, so unsubscribe's result is the next frame.
        let ack = call(&mut c, "device.unsubscribe", json!({})).await;
        assert_eq!(ack["type"], "device.unsubscribe.result");

        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(unix)]
mod frida_over_ws {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::Duration;

    /// A fake Frida driver: announces a session, answers load/unload/detach,
    /// and emits one script message on load. Stands in for the real Python
    /// driver so the Bridge's session plumbing is testable with no device.
    fn fake_driver() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("apf-ws-frida-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("driver.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             printf '{\"ev\":\"session\",\"pid\":4321,\"name\":\"com.example.app\"}\\n'\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *'\"op\":\"load\"'*) printf '{\"ev\":\"ok\",\"for\":\"load\"}\\n'; printf '{\"ev\":\"message\",\"script_id\":\"s1\",\"level\":\"send\",\"payload\":{\"hooked\":true},\"data\":null}\\n' ;;\n\
                 *'\"op\":\"unload\"'*) printf '{\"ev\":\"ok\",\"for\":\"unload\"}\\n' ;;\n\
                 *'\"op\":\"detach\"'*) printf '{\"ev\":\"ok\",\"for\":\"detach\"}\\n'; printf '{\"ev\":\"detached\",\"reason\":\"requested\"}\\n'; exit 0 ;;\n\
               esac\n\
             done\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        while std::process::Command::new(&script)
            .arg("x").arg("attach").arg("pid").arg("1")
            .stdin(std::process::Stdio::null())
            .output()
            .is_err_and(|e| e.raw_os_error() == Some(26))
        {}
        script
    }

    async fn client(gate: Arc<dyn ConsentGate>) -> (Client, PathBuf) {
        let driver = fake_driver();
        let app = AppState::new(TOKEN.into())
            .with_adb_path_env("/nonexistent".into())
            .with_frida_driver(vec!["/bin/sh".into(), driver.to_string_lossy().into_owned()]);
        let c = connect(start(app, gate).await, Some(TOKEN)).await;
        (c, driver)
    }

    async fn next_frame(c: &mut Client) -> Value {
        let f = tokio::time::timeout(Duration::from_secs(5), c.next())
            .await
            .expect("a frame within 5s")
            .unwrap()
            .unwrap();
        serde_json::from_str(f.to_text().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn attach_load_message_detach_full_lifecycle() {
        let (mut c, dir) = client(Arc::new(AllowAll)).await;

        // attach
        let att = call(
            &mut c,
            "frida.attach",
            json!({ "udid": "emulator-5554", "target": { "package": "com.example.app" } }),
        )
        .await;
        assert_eq!(att["type"], "frida.attach.result");
        assert_eq!(att["payload"]["pid"], 4321);
        assert_eq!(att["payload"]["process_name"], "com.example.app");
        let sid = att["payload"]["session_id"].as_str().unwrap().to_string();

        // load → one result plus one message event (order not guaranteed)
        c.send(Message::text(
            json!({ "id": "req-l", "type": "frida.script.load",
                    "payload": { "session_id": sid, "script_id": "s1", "source": "// js" } })
            .to_string(),
        ))
        .await
        .unwrap();
        let a = next_frame(&mut c).await;
        let b = next_frame(&mut c).await;
        let frames = [a, b];
        assert!(
            frames.iter().any(|v| v["type"] == "frida.script.load.result"
                && v["payload"]["loaded"] == true),
            "expected a load result in {frames:?}"
        );
        let msg = frames
            .iter()
            .find(|v| v["type"] == "event.frida.message")
            .expect("a frida message event");
        assert_eq!(msg["id"], Value::Null);
        assert_eq!(msg["payload"]["session_id"], sid);
        assert_eq!(msg["payload"]["script_id"], "s1");
        assert_eq!(msg["payload"]["payload"]["hooked"], true);

        // detach → result plus a detached event
        c.send(Message::text(
            json!({ "id": "req-d", "type": "frida.detach", "payload": { "session_id": sid } })
                .to_string(),
        ))
        .await
        .unwrap();
        let a = next_frame(&mut c).await;
        let b = next_frame(&mut c).await;
        let frames = [a, b];
        assert!(
            frames.iter().any(|v| v["type"] == "frida.detach.result"
                && v["payload"]["detached"] == true),
            "expected a detach result in {frames:?}"
        );
        assert!(
            frames.iter().any(|v| v["type"] == "event.frida.detached"
                && v["payload"]["session_id"] == sid),
            "expected a detached event in {frames:?}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn attach_without_consent_is_refused() {
        let (mut c, dir) = client(Arc::new(NoConsentUi)).await;
        let r = call(
            &mut c,
            "frida.attach",
            json!({ "udid": "d", "target": { "pid": 1 } }),
        )
        .await;
        assert_eq!(r["payload"]["code"], "not_authorized");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn script_op_on_unknown_session_is_device_not_found() {
        let (mut c, dir) = client(Arc::new(AllowAll)).await;
        let r = call(
            &mut c,
            "frida.detach",
            json!({ "session_id": "sess-does-not-exist" }),
        )
        .await;
        assert_eq!(r["payload"]["code"], "device_not_found");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(unix)]
mod ios_over_ws {
    use super::*;
    use apf_bridge::ios::Tools;

    const UDID: &str = "00008030-001234567890ABCD";

    async fn client(gate: Arc<dyn ConsentGate>) -> Client {
        let mocks = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mock-idevice");
        let app = AppState::new(TOKEN.into())
            .with_adb_path_env("/nonexistent".into())
            .with_ios_tools(Tools::resolve(Some(mocks.as_ref())));
        connect(start(app, gate).await, Some(TOKEN)).await
    }

    #[tokio::test]
    async fn device_list_merges_ios_and_info_is_served() {
        let mut c = client(Arc::new(NoConsentUi)).await;
        let list = call(&mut c, "device.list", json!({})).await;
        assert_eq!(list["payload"]["devices"][0]["platform"], "ios");
        assert_eq!(list["payload"]["sources"]["libimobile"]["available"], true);
        let info = call(&mut c, "ios.info", json!({ "udid": UDID })).await;
        assert_eq!(info["payload"]["os_version"], "17.4.1");
        let trust = call(&mut c, "ios.trust", json!({ "udid": UDID })).await;
        assert_eq!(trust["payload"]["trust_state"], "trusted");
        let bad = call(&mut c, "ios.info", json!({ "udid": "a;b" })).await;
        assert_eq!(bad["payload"]["details"]["udid"], "a;b");
    }

    #[tokio::test]
    async fn the_app_list_needs_consent() {
        let mut c = client(Arc::new(NoConsentUi)).await;
        let denied = call(&mut c, "ios.apps", json!({ "udid": UDID })).await;
        assert_eq!(denied["payload"]["code"], "not_authorized");
        drop(c);
        let mut c = client(Arc::new(AllowAll)).await;
        let apps = call(&mut c, "ios.apps", json!({ "udid": UDID })).await;
        assert_eq!(apps["payload"]["apps"][0]["bundle_id"], "com.example.app");
    }
}

#[cfg(unix)]
mod shell {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A fake adb whose `shell` leaves a marker, so "did it run?" is observable.
    fn shim(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("apf-ws-shim-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("ran");
        let adb = dir.join("adb");
        std::fs::write(
            &adb,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = devices ]; then printf 'List of devices attached\\nemulator-5554 device\\n'; exit 0; fi\n\
                 if [ \"$3\" = shell ]; then touch '{}'; echo out; echo err >&2; exit 3; fi\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Wait out ETXTBSY from a concurrent fork holding the write handle.
        while std::process::Command::new(&adb)
            .output()
            .is_err_and(|e| e.raw_os_error() == Some(26))
        {}
        (dir, marker)
    }

    async fn run(name: &str, gate: Arc<dyn ConsentGate>, udid: &str, argv: Value) -> (Value, bool) {
        let (dir, marker) = shim(name);
        let app = AppState::new(TOKEN.into()).with_adb_path_env(dir.clone().into());
        let port = start(app, gate).await;
        let mut c = connect(port, Some(TOKEN)).await;
        let reply = call(
            &mut c,
            "device.shell",
            json!({ "udid": udid, "argv": argv }),
        )
        .await;
        let ran = marker.exists();
        let _ = std::fs::remove_dir_all(dir);
        (reply, ran)
    }

    #[tokio::test]
    async fn without_consent_nothing_runs() {
        let (reply, ran) = run(
            "deny",
            Arc::new(NoConsentUi),
            "emulator-5554",
            json!(["id"]),
        )
        .await;
        assert_eq!(reply["payload"]["code"], "not_authorized");
        assert_eq!(reply["payload"]["details"]["reason"], "consent_unavailable");
        assert!(!ran);
    }

    #[tokio::test]
    async fn with_consent_the_output_and_exit_code_come_back() {
        let (reply, ran) = run("allow", Arc::new(AllowAll), "emulator-5554", json!(["id"])).await;
        assert!(ran);
        assert_eq!(
            reply["payload"],
            json!({ "stdout": "out\n", "stderr": "err\n", "exitCode": 3 })
        );
    }

    #[tokio::test]
    async fn unknown_devices_and_hidden_characters_are_refused() {
        let (reply, ran) = run("nodev", Arc::new(AllowAll), "other", json!(["id"])).await;
        assert_eq!(reply["payload"]["code"], "device_not_found");
        assert!(!ran);
        let (reply, ran) = run(
            "ctl",
            Arc::new(AllowAll),
            "emulator-5554",
            json!(["id\nrm x"]),
        )
        .await;
        assert_eq!(reply["payload"]["code"], "bad_request");
        assert!(!ran);
    }
}
