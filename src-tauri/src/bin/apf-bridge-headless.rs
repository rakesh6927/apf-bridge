//! Headless launcher for the APF bridge (#3034).
//!
//! Serves the protocol-v1 WebSocket bridge with NO Tauri window — for CI, a
//! container, or an emulator e2e. The bearer token comes from `BRIDGE_TOKEN`
//! and consent is governed entirely by `BRIDGE_AUTONOMY`; anything autonomy
//! does not auto-allow is denied (no operator to ask). `BRIDGE_DATA_DIR` is
//! required. See `apf_bridge::serve_headless` for the full contract.

#[tokio::main]
async fn main() {
    apf_bridge::serve_headless().await
}
