//! Protocol server without the window, for interop checks. The token comes
//! from `APF_BRIDGE_TOKEN`; the gate refuses every device operation.

use apf_bridge::consent_gate::NoConsentUi;
use apf_bridge::{http, ws};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = std::env::var("APF_BRIDGE_TOKEN")?;
    let port = ws::port_from_env()?;
    let server = ws::Server::new(Arc::new(http::AppState::new(token)), Arc::new(NoConsentUi));
    let listener = http::bind_on(port)?;
    println!("listening on 127.0.0.1:{port}");
    ws::serve(listener, server).await?;
    Ok(())
}
