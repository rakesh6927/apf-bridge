pub mod adb;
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
            let server = ws::Server::new(state.clone(), Arc::new(consent_gate::NoConsentUi));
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
        .invoke_handler(tauri::generate_handler![get_token, get_endpoint])
        .run(tauri::generate_context!())
        .expect("error while running apf-bridge");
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
