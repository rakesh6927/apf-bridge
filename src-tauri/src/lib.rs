pub mod adb;
pub mod consent;
pub mod consent_gate;
pub mod frida;
pub mod frida_runtime;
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
