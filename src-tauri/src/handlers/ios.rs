use crate::ios::{validate_udid, IosError};
use crate::http::AppState;
use crate::proto::v1::{
    ConsentAsk, DeviceEntry, ErrorBody, ErrorCode, IosApp, IosApps, IosAppsResult, IosInfoResult,
    IosTrustResult, IosUdid, Platform, Scope, SourceStatus,
};
use crate::ws::Server;
use serde_json::json;
use std::sync::Arc;

fn error(e: IosError) -> ErrorBody {
    let message = e.to_string();
    match e {
        IosError::ToolMissing => ErrorBody::new(ErrorCode::ToolMissing, message)
            .with(json!({ "tool": "libimobiledevice" })),
        IosError::WindowsDriverMissing => ErrorBody::new(ErrorCode::ToolMissing, message)
            .with(json!({ "tool": "apple-mobile-device-service" })),
        IosError::Timeout => ErrorBody::new(ErrorCode::Timeout, message),
        IosError::InvalidUdid(udid) => {
            ErrorBody::new(ErrorCode::BadRequest, message).with(json!({ "udid": udid }))
        }
        _ => ErrorBody::new(ErrorCode::Internal, message),
    }
}

/// Validate, then confirm the device is attached.
async fn attached(server: &Server, udid: &str) -> Result<(), ErrorBody> {
    validate_udid(udid).map_err(error)?;
    let ids = server.app.ios().device_ids().await.map_err(error)?;
    if ids.iter().any(|id| id == udid) {
        Ok(())
    } else {
        Err(ErrorBody::new(ErrorCode::DeviceNotFound, "no such device")
            .with(json!({ "udid": udid })))
    }
}

/// iOS devices for `device.list`, and why there are none if so.
pub async fn list(app: &Arc<AppState>) -> (Vec<DeviceEntry>, SourceStatus) {
    let (devices, reason) = match app.ios().list_devices().await {
        Ok(devices) => (devices, None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let entries = devices
        .into_iter()
        .map(|d| DeviceEntry {
            udid: d.udid,
            platform: Platform::Ios,
            name: d.name,
            model: d.model,
            os_version: d.ios_version,
            trust_state: d.trust_state,
            connection: d.connection,
            capabilities: vec!["libimobile".into()],
        })
        .collect();
    let status = SourceStatus {
        available: reason.is_none(),
        reason,
    };
    (entries, status)
}

pub async fn info(server: &Server, r: IosUdid) -> Result<IosInfoResult, ErrorBody> {
    attached(server, &r.udid).await?;
    let info = server.app.ios().device_info(&r.udid).await.map_err(error)?;
    Ok(IosInfoResult {
        name: info.name,
        model: info.model,
        os_version: info.ios_version,
        raw: info.raw,
    })
}

pub async fn trust(server: &Server, r: IosUdid) -> Result<IosTrustResult, ErrorBody> {
    attached(server, &r.udid).await?;
    let trust_state = server.app.ios().trust_state(&r.udid).await.map_err(error)?;
    Ok(IosTrustResult { trust_state })
}

/// The installed-app list is personal data, so it needs consent.
pub async fn apps(server: &Server, r: IosApps) -> Result<IosAppsResult, ErrorBody> {
    attached(server, &r.udid).await?;
    server
        .gate
        .authorize(ConsentAsk {
            capability: "device.read".into(),
            udid: Some(r.udid.clone()),
            summary: "Read the list of installed apps".into(),
            details: Default::default(),
            scope: Scope::Once,
        })
        .await
        .map_err(|reason| {
            ErrorBody::new(ErrorCode::NotAuthorized, "consent not granted")
                .with(json!({ "reason": reason }))
        })?;
    let apps = server.app.ios().list_apps(&r.udid).await.map_err(error)?;
    Ok(IosAppsResult {
        apps: apps
            .into_iter()
            .map(|a| IosApp {
                bundle_id: a.bundle_id,
                version: a.version,
                name: a.name,
            })
            .collect(),
    })
}
