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
async fn unknown_types_are_answered_and_subscribe_is_implemented() {
    let port = bare(Arc::new(NoConsentUi)).await;
    let mut c = connect(port, Some(TOKEN)).await;
    let unknown = call(&mut c, "future.feature", json!({})).await;
    assert_eq!(unknown["payload"]["code"], "unsupported");
    // #3029: device.subscribe is now implemented — an empty ack, then
    // event.device.changed frames arrive on this connection when devices move.
    let sub = call(&mut c, "device.subscribe", json!({})).await;
    assert_eq!(sub["type"], "device.subscribe.result");
    let unsub = call(&mut c, "device.unsubscribe", json!({})).await;
    assert_eq!(unsub["type"], "device.unsubscribe.result");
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
