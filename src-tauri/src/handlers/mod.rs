//! One function per protocol v1 request.

mod devices;

use crate::proto::v1::{ErrorBody, ErrorCode, Message};
use crate::ws::Server;

pub async fn handle(server: &Server, request: Message) -> Result<Message, ErrorBody> {
    match request {
        Message::DeviceList(_) => Ok(Message::DeviceListResult(devices::list(server).await)),
        Message::DeviceShell(r) => devices::shell(server, r)
            .await
            .map(Message::DeviceShellResult),
        Message::ConsentAsk(r) => Ok(Message::ConsentAskResult(server.gate.ask(r).await)),
        _ => Err(ErrorBody::new(
            ErrorCode::Unsupported,
            "not implemented by this Bridge build",
        )),
    }
}
