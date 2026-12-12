pub mod adb;
pub mod frida;
pub mod http;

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
            eprintln!(
                "apf-bridge: port_in_use: cannot bind 127.0.0.1:{}: {e} (no auto-rebind; free the port and restart)",
                http::PORT
            );
            std::process::exit(1);
        }
    };

    let token = http::generate_token();

    tauri::Builder::default()
        .setup(move |app| {
            let state = Arc::new(http::AppState::new(token.clone()));
            tauri::async_runtime::spawn(http::serve(listener, state.clone()));
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![get_token])
        .run(tauri::generate_context!())
        .expect("error while running apf-bridge");
}

/// Tauri command: the window UI reads the per-start token here so the
/// operator can copy-paste it into APF once.
#[tauri::command]
fn get_token(state: tauri::State<Arc<http::AppState>>) -> String {
    state.token().to_string()
}
