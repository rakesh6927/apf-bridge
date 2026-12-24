//! One function per protocol v1 request.

mod devices;
mod ios;

use crate::proto::v1::{ErrorBody, ErrorCode, Message};
use crate::ws::Server;

pub async fn handle(server: &Server, request: Message) -> Result<Message, ErrorBody> {
    match request {
        Message::DeviceList(_) => Ok(Message::DeviceListResult(devices::list(server).await)),
        Message::DeviceShell(r) => devices::shell(server, r)
            .await
            .map(Message::DeviceShellResult),
        Message::IosInfo(r) => ios::info(server, r).await.map(Message::IosInfoResult),
        Message::IosTrust(r) => ios::trust(server, r).await.map(Message::IosTrustResult),
        Message::IosApps(r) => ios::apps(server, r).await.map(Message::IosAppsResult),
        Message::ConsentAsk(r) => Ok(Message::ConsentAskResult(server.gate.ask(r).await)),
        _ => Err(ErrorBody::new(
            ErrorCode::Unsupported,
            "not implemented by this Bridge build",
        )),
    }
}
