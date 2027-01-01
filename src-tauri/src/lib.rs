pub mod adb;
pub mod consent;
pub mod consent_gate;
pub mod frida;
pub mod handlers;
pub mod http;
pub mod ios;
pub mod proto;
pub mod ws;

use std::net::TcpListener;
use std::sync::Arc;
use tauri::Manager;

/// Entry point. Binds the HTTP server on the main thread FIRST so a port
/// conflict honest-fails LOUD (non-zero exit, `port_in_use` on stderr) before
/// any UI appears — then starts the Tauri window and serves the router.
pub fn run() {
    let listener: TcpListener = match http::try_bind() {
        Ok(l) => l,
        Err(e) => {
            fatal(&format!(
                "apf-bridge: port_in_use: cannot bind 127.0.0.1:{}: {e} (no auto-rebind; free the port and restart)",
                http::PORT
            ));
        }
    };

    let ws_port = match ws::port_from_env() {
        Ok(p) => p,
        Err(e) => fatal(&format!("apf-bridge: bad_config: {e}")),
    };
    let ws_listener: TcpListener = match http::bind_on(ws_port) {
        Ok(l) => l,
        Err(e) => fatal(&format!(
            "apf-bridge: port_in_use: cannot bind 127.0.0.1:{ws_port}: {e} (no auto-rebind; free the port and restart)"
        )),
    };
    let endpoint = format!("ws://127.0.0.1:{ws_port}{}", proto::v1::PATH);

    let token = http::generate_token();

    tauri::Builder::default()
        .setup(move |app| {
            let state = Arc::new(http::AppState::new(token.clone()));
            let serve_state = state.clone();
            let ui = Arc::new(consent::window::WindowUi::default());
            ui.attach(app.handle().clone());
            let broker = Arc::new(open_broker(app.handle(), ui.clone()));
            app.manage(consent::commands::Consent {
                broker: broker.clone(),
                ui,
            });
            let server = ws::Server::new(state.clone(), broker);
            tauri::async_runtime::spawn(async move {
                let why = match ws::serve(ws_listener, server).await {
                    Ok(()) => "accept loop ended unexpectedly".to_string(),
                    Err(e) => e.to_string(),
                };
                fatal(&format!("apf-bridge: ws_server_stopped: {why}"));
            });
            app.manage(Endpoint(endpoint.clone()));
            tauri::async_runtime::spawn(async move {
                // A server that stops serving while the UI still shows a token
                // is a silent failure: surface it LOUD and exit non-zero.
                let r = http::serve(listener, serve_state).await;
                let why = match r {
                    Ok(()) => "serve loop ended unexpectedly".to_string(),
                    Err(e) => e.to_string(),
                };
                fatal(&format!("apf-bridge: server_stopped: {why}"));
            });
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_token,
            get_endpoint,
            consent::commands::consent_pending,
            consent::commands::consent_answer,
            consent::commands::list_capabilities,
            consent::commands::get_autonomy,
            consent::commands::set_autonomy,
            consent::commands::list_rules,
            consent::commands::add_rule,
            consent::commands::delete_rule,
            consent::commands::list_audit,
        ])
        .run(tauri::generate_context!())
        .expect("error while running apf-bridge");
}

/// Headless entry point (#3034): serve the bridge with NO GUI — for CI, a
/// container, or an emulator e2e. Same bind + honest-fail-LOUD discipline as
/// `run()`, but:
///   * the per-start token comes from `BRIDGE_TOKEN` (so a harness can set a
///     known one); if unset, a random token is generated and printed to stderr.
///   * there is no operator window, so consent is driven ENTIRELY by
///     `BRIDGE_AUTONOMY` (+ saved rules). Anything autonomy does not auto-allow
///     is DENIED — never an implicit allow: the headless UI's prompt resolves
///     to `None`, which the broker already treats as operator-away => deny.
///   * `BRIDGE_DATA_DIR` is REQUIRED (there is no Tauri app-data dir without a
///     GUI), so a bad/absent data dir honest-fails LOUD rather than guessing.
///
/// Never returns: it blocks on the two serve loops and exits non-zero if either
/// one stops, exactly like `run()`.
pub async fn serve_headless() -> ! {
    let listener: TcpListener = match http::try_bind() {
        Ok(l) => l,
        Err(e) => fatal(&format!(
            "apf-bridge: port_in_use: cannot bind 127.0.0.1:{}: {e} (no auto-rebind; free the port and restart)",
            http::PORT
        )),
    };

    let ws_port = match ws::port_from_env() {
        Ok(p) => p,
        Err(e) => fatal(&format!("apf-bridge: bad_config: {e}")),
    };
    let ws_listener: TcpListener = match http::bind_on(ws_port) {
        Ok(l) => l,
        Err(e) => fatal(&format!(
            "apf-bridge: port_in_use: cannot bind 127.0.0.1:{ws_port}: {e} (no auto-rebind; free the port and restart)"
        )),
    };
    let endpoint = format!("ws://127.0.0.1:{ws_port}{}", proto::v1::PATH);

    let token = match std::env::var("BRIDGE_TOKEN") {
        Ok(t) if !t.is_empty() => t,
        _ => {
            let t = http::generate_token();
            eprintln!("apf-bridge: BRIDGE_TOKEN not set — generated a per-start token: {t}");
            t
        }
    };

    let data_dir = match std::env::var_os("BRIDGE_DATA_DIR") {
        Some(d) => std::path::PathBuf::from(d),
        None => fatal(
            "apf-bridge: bad_config: BRIDGE_DATA_DIR is required in headless mode (no GUI app-data dir)",
        ),
    };

    let broker = Arc::new(open_broker_headless(&data_dir));
    let state = Arc::new(http::AppState::new(token.clone()));
    let server = ws::Server::new(state.clone(), broker);

    eprintln!(
        "apf-bridge: headless serving {endpoint} (http on 127.0.0.1:{})",
        http::PORT
    );

    let ws_task = tokio::spawn(async move { ws::serve(ws_listener, server).await });
    let http_task = tokio::spawn(async move { http::serve(listener, state).await });

    tokio::select! {
        r = ws_task => fatal(&format!("apf-bridge: ws_server_stopped: {r:?}")),
        r = http_task => fatal(&format!("apf-bridge: server_stopped: {r:?}")),
    }
}

/// Headless consent UI: there is no operator, so a prompt that reaches here is
/// an op that autonomy did NOT auto-allow — deny it by resolving to `None`,
/// which the broker maps to operator-away. NEVER an implicit allow.
struct HeadlessUi;
impl consent::ConsentUi for HeadlessUi {
    fn prompt(
        &self,
        _card: consent::Card,
    ) -> crate::consent_gate::BoxFuture<'_, Option<consent::Answer>> {
        Box::pin(async { None })
    }
}

/// Like `open_broker` but without a Tauri `AppHandle`: the data dir is given
/// explicitly (headless requires `BRIDGE_DATA_DIR`). Same store-open + timeout
/// + autonomy behavior; a store that cannot open refuses everything, loudly.
fn open_broker_headless(dir: &std::path::Path) -> consent::ConsentBroker {
    let store = (|| -> Result<Arc<consent::Store>, String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        Ok(Arc::new(consent::Store::open(&dir.join("consent.db"))?))
    })();
    let store = match store {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("apf-bridge: WARN consent database unavailable, refusing all requests: {e}");
            None
        }
    };
    let mut broker = consent::ConsentBroker::new(store, Arc::new(HeadlessUi));
    if let Ok(ms) = std::env::var("BRIDGE_CONSENT_TIMEOUT_MS") {
        match ms.parse::<u64>() {
            Ok(ms) => broker = broker.with_timeout(std::time::Duration::from_millis(ms)),
            Err(e) => eprintln!("apf-bridge: WARN ignoring BRIDGE_CONSENT_TIMEOUT_MS={ms:?}: {e}"),
        }
    }
    broker.with_autonomy_from(
        std::env::var("BRIDGE_AUTONOMY").ok(),
        dir.join("autonomy.json"),
    )
}

/// Data dir from `BRIDGE_DATA_DIR`, else the platform's app data dir. If the
/// database cannot be opened the broker refuses everything, loudly.
fn open_broker(
    app: &tauri::AppHandle,
    ui: Arc<consent::window::WindowUi>,
) -> consent::ConsentBroker {
    let dir = std::env::var_os("BRIDGE_DATA_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| app.path().app_data_dir().ok());
    let store = dir
        .as_ref()
        .ok_or_else(|| "no data directory".to_string())
        .and_then(|d| {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
            consent::Store::open(&d.join("consent.db"))
        });
    let store = match store {
        Ok(s) => Some(Arc::new(s)),
        Err(e) => {
            eprintln!("apf-bridge: WARN consent database unavailable, refusing all requests: {e}");
            None
        }
    };
    let mut broker = consent::ConsentBroker::new(store, ui);
    if let Ok(ms) = std::env::var("BRIDGE_CONSENT_TIMEOUT_MS") {
        match ms.parse::<u64>() {
            Ok(ms) => broker = broker.with_timeout(std::time::Duration::from_millis(ms)),
            Err(e) => eprintln!("apf-bridge: WARN ignoring BRIDGE_CONSENT_TIMEOUT_MS={ms:?}: {e}"),
        }
    }
    match dir {
        Some(d) => broker.with_autonomy_from(
            std::env::var("BRIDGE_AUTONOMY").ok(),
            d.join("autonomy.json"),
        ),
        None => broker,
    }
}

/// Honest-fail LOUD. Release builds on Windows use `windows_subsystem =
/// "windows"`, so stderr is invisible there: also write the message to a log
/// file in the temp dir and name it on stderr. Then exit non-zero.
fn fatal(msg: &str) -> ! {
    eprintln!("{msg}");
    let path = std::env::temp_dir().join("apf-bridge-error.log");
    match std::fs::write(&path, format!("{msg}
")) {
        Ok(()) => eprintln!("apf-bridge: details written to {}", path.display()),
        Err(e) => eprintln!("apf-bridge: could not write {}: {e}", path.display()),
    }
    std::process::exit(1);
}

/// Tauri command: the window UI reads the per-start token here so the
/// operator can copy-paste it into APF once.
#[tauri::command]
fn get_token(state: tauri::State<Arc<http::AppState>>) -> String {
    state.token().to_string()
}

struct Endpoint(String);

/// Tauri command: the WebSocket URL to put in APF's `APF_BRIDGE_URL`.
#[tauri::command]
fn get_endpoint(state: tauri::State<Endpoint>) -> String {
    state.0.clone()
}

#[cfg(test)]
mod headless_tests {
    //! #3034 — the headless consent posture. The binary has no operator
    //! window, so these prove autonomy GOVERNS and the lane NEVER fails open.
    use super::{open_broker_headless, HeadlessUi};
    use crate::consent::ConsentUi;
    use crate::consent_gate::ConsentGate;
    use crate::proto::v1::{ConsentAsk, Decision, Scope};

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("apf-bridge-headless-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn ask(cap: &str) -> ConsentAsk {
        ConsentAsk {
            capability: cap.into(),
            udid: Some("emulator-5554".into()),
            summary: "headless test".into(),
            details: Default::default(),
            scope: Scope::Once,
        }
    }

    #[tokio::test]
    async fn headless_never_fails_open_without_autonomy() {
        // No autonomy + no operator: the op reaches the UI, which resolves to
        // None (operator-away) — decision must be OperatorAway, never Allow.
        let broker = open_broker_headless(&tmpdir("deny"));
        let r = broker.decide(&ask("frida.attach")).await;
        assert_ne!(r.decision, Decision::Allow, "headless must never fail open");
        assert_eq!(r.decision, Decision::OperatorAway);
    }

    #[tokio::test]
    async fn headless_autonomy_governs_but_never_auto_allows_destructive() {
        let broker = open_broker_headless(&tmpdir("allow"));
        broker.set_autonomy("*").unwrap();
        // A benign, autonomy-covered op is auto-allowed with no operator.
        assert_eq!(broker.decide(&ask("frida.attach")).await.decision, Decision::Allow);
        // A destructive op is NEVER auto-allowed under autonomy `*` — with no
        // operator it falls through to an honest refusal (OperatorAway), never
        // Allow. (A GUI build would instead prompt; headless cannot.)
        for cap in crate::consent::destructive::DESTRUCTIVE_CAPABILITIES {
            assert_ne!(broker.decide(&ask(cap)).await.decision, Decision::Allow, "{cap}");
        }
    }

    #[tokio::test]
    async fn headless_ui_resolves_every_prompt_to_none() {
        // The UI itself answers nothing — the guarantee decide() relies on.
        let card = crate::consent::Card {
            capability: "frida.attach".into(),
            udid: None,
            package: None,
            summary: "s".into(),
            details: Default::default(),
            destructive: false,
            can_always: false,
            timeout_ms: 0,
        };
        assert!(HeadlessUi.prompt(card).await.is_none());
    }
}
