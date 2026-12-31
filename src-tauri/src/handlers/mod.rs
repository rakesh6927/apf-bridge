//! One function per protocol v1 request.

mod devices;
pub mod frida;
mod ios;
mod subscribe;
mod transport;

use crate::proto::v1::{Empty, ErrorBody, ErrorCode, Message};
use crate::ws::Server;
use std::sync::Arc;

pub async fn handle(server: &Arc<Server>, request: Message) -> Result<Message, ErrorBody> {
    match request {
        Message::DeviceList(_) => Ok(Message::DeviceListResult(devices::list(server).await)),
        Message::DeviceShell(r) => devices::shell(server, r)
            .await
            .map(Message::DeviceShellResult),
        Message::DeviceSubscribe(_) => subscribe::subscribe(server)
            .await
            .map(Message::DeviceSubscribeResult),
        Message::DeviceUnsubscribe(_) => {
            Ok(Message::DeviceUnsubscribeResult(subscribe::unsubscribe(server)))
        }
        Message::IosInfo(r) => ios::info(server, r).await.map(Message::IosInfoResult),
        Message::IosTrust(r) => ios::trust(server, r).await.map(Message::IosTrustResult),
        Message::IosApps(r) => ios::apps(server, r).await.map(Message::IosAppsResult),
        Message::TransportHttp(r) => transport::http(server, r)
            .await
            .map(Message::TransportHttpResult),
        Message::FridaAttach(r) => frida::attach(server, r, false)
            .await
            .map(Message::FridaAttachResult),
        Message::FridaSpawn(r) => frida::attach(server, r, true)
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
        Message::ConsentAsk(r) => Ok(Message::ConsentAskResult(server.gate.ask(r).await)),
        _ => Err(ErrorBody::new(
            ErrorCode::Unsupported,
            "not implemented by this Bridge build",
        )),
    }
}
