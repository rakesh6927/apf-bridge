//! One function per protocol v1 request.

mod devices;
mod frida;
mod http_transport;
mod ios;

use crate::proto::v1::{Empty, ErrorBody, ErrorCode, Message};
use crate::ws::Server;

pub async fn handle(server: &Server, request: Message) -> Result<Message, ErrorBody> {
    match request {
        Message::DeviceList(_) => Ok(Message::DeviceListResult(devices::list(server).await)),
        Message::DeviceSubscribe(_) => devices::subscribe(server)
            .await
            .map(Message::DeviceSubscribeResult),
        Message::DeviceUnsubscribe(_) => devices::unsubscribe(server)
            .await
            .map(Message::DeviceUnsubscribeResult),
        Message::DeviceShell(r) => devices::shell(server, r)
            .await
            .map(Message::DeviceShellResult),
        Message::IosInfo(r) => ios::info(server, r).await.map(Message::IosInfoResult),
        Message::IosTrust(r) => ios::trust(server, r).await.map(Message::IosTrustResult),
        Message::IosApps(r) => ios::apps(server, r).await.map(Message::IosAppsResult),
        Message::FridaAttach(r) => frida::attach(server, r)
            .await
            .map(Message::FridaAttachResult),
        Message::FridaSpawn(r) => frida::spawn(server, r)
            .await
            .map(Message::FridaSpawnResult),
        Message::FridaScriptLoad(r) => frida::script_load(server, r)
            .await
            .map(Message::FridaScriptLoadResult),
        Message::FridaScriptUnload(r) => frida::script_unload(server, r)
            .await
            .map(|()| Message::FridaScriptUnloadResult(Empty {})),
        Message::FridaDetach(r) => frida::detach(server, r)
            .await
            .map(Message::FridaDetachResult),
        Message::TransportHttp(r) => http_transport::send(server, r)
            .await
            .map(Message::TransportHttpResult),
        Message::ConsentAsk(r) => Ok(Message::ConsentAskResult(server.gate.ask(r).await)),
        _ => Err(ErrorBody::new(
            ErrorCode::Unsupported,
            "not implemented by this Bridge build",
        )),
    }
}
