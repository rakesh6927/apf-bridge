//! Protocol v1 (frozen). Field additions are allowed (peers ignore unknown
//! fields); removing or renaming anything, or adding an [`ErrorCode`],
//! requires `/v2`. The normative text is `docs/protocol-v1.md`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub const PATH: &str = "/v1";
pub const SUBPROTOCOL: &str = "apf-bridge-v1";
pub const DEFAULT_PORT: u16 = 47821;
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Close code: missing or wrong bearer token.
pub const CLOSE_UNAUTHORIZED: u16 = 4401;
/// Close code: another APF client is already connected.
pub const CLOSE_BUSY: u16 = 4409;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Empty {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Android,
    Ios,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Trusted,
    Untrusted,
    Pending,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Connection {
    Usb,
    Network,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceEntry {
    pub udid: String,
    pub platform: Platform,
    pub name: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub trust_state: TrustState,
    pub connection: Connection,
    pub capabilities: Vec<String>,
}

/// Why a device source did or did not contribute entries. An empty device
/// list is only meaningful alongside this.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceStatus {
    pub available: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct DeviceListResult {
    pub devices: Vec<DeviceEntry>,
    /// Keys: `adb`, `libimobile`.
    pub sources: BTreeMap<String, SourceStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceShell {
    pub udid: String,
    pub argv: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceShellResult {
    pub stdout: String,
    pub stderr: String,
    /// The one camelCase field in v1: it is what the APF client already reads.
    #[serde(rename = "exitCode")]
    pub exit_code: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Pid(u32),
    Package(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaAttach {
    pub udid: String,
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaSession {
    pub session_id: String,
    pub pid: u32,
    #[serde(default)]
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaScriptLoad {
    pub session_id: String,
    pub script_id: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaScriptRef {
    pub session_id: String,
    pub script_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaScriptLoadResult {
    pub script_id: String,
    pub loaded: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaDetach {
    pub session_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaDetachResult {
    pub detached: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Once,
    Scan,
    Always,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    OperatorAway,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsentAsk {
    pub capability: String,
    /// `null` when the operation is not tied to one device.
    #[serde(default)]
    pub udid: Option<String>,
    pub summary: String,
    #[serde(default)]
    pub details: Map<String, Value>,
    pub scope: Scope,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsentResult {
    pub decision: Decision,
    #[serde(default)]
    pub scope_granted: Option<Scope>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpRequest {
    pub udid: String,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: Option<String>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: Option<String>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceChanged {
    /// `connected` | `disconnected` | `trust_changed`
    pub change: String,
    pub device: DeviceEntry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Send,
    Error,
    Warning,
    Log,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaMessage {
    pub session_id: String,
    pub script_id: String,
    pub level: Level,
    pub payload: Value,
    #[serde(default)]
    pub data: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaDetached {
    pub session_id: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    DeviceNotFound,
    NotAuthorized,
    ToolMissing,
    Timeout,
    Internal,
    BadRequest,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl ErrorBody {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosUdid {
    pub udid: String,
}

/// Same shape as [`IosUdid`]; separate so the catalog reads clearly.
pub type IosApps = IosUdid;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosInfoResult {
    pub name: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub raw: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosTrustResult {
    pub trust_state: TrustState,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosApp {
    pub bundle_id: String,
    pub version: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosAppsResult {
    pub apps: Vec<IosApp>,
}

/// Every v1 message, adjacently tagged as `{"type": ..., "payload": ...}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum Message {
    #[serde(rename = "device.list")]
    DeviceList(Empty),
    #[serde(rename = "device.list.result")]
    DeviceListResult(DeviceListResult),
    #[serde(rename = "device.subscribe")]
    DeviceSubscribe(Empty),
    #[serde(rename = "device.subscribe.result")]
    DeviceSubscribeResult(Empty),
    #[serde(rename = "device.unsubscribe")]
    DeviceUnsubscribe(Empty),
    #[serde(rename = "device.unsubscribe.result")]
    DeviceUnsubscribeResult(Empty),
    #[serde(rename = "device.shell")]
    DeviceShell(DeviceShell),
    #[serde(rename = "device.shell.result")]
    DeviceShellResult(DeviceShellResult),
    #[serde(rename = "ios.info")]
    IosInfo(IosUdid),
    #[serde(rename = "ios.info.result")]
    IosInfoResult(IosInfoResult),
    #[serde(rename = "ios.trust")]
    IosTrust(IosUdid),
    #[serde(rename = "ios.trust.result")]
    IosTrustResult(IosTrustResult),
    #[serde(rename = "ios.apps")]
    IosApps(IosApps),
    #[serde(rename = "ios.apps.result")]
    IosAppsResult(IosAppsResult),
    #[serde(rename = "frida.attach")]
    FridaAttach(FridaAttach),
    #[serde(rename = "frida.attach.result")]
    FridaAttachResult(FridaSession),
    #[serde(rename = "frida.spawn")]
    FridaSpawn(FridaAttach),
    #[serde(rename = "frida.spawn.result")]
    FridaSpawnResult(FridaSession),
    #[serde(rename = "frida.script.load")]
    FridaScriptLoad(FridaScriptLoad),
    #[serde(rename = "frida.script.load.result")]
    FridaScriptLoadResult(FridaScriptLoadResult),
    #[serde(rename = "frida.script.unload")]
    FridaScriptUnload(FridaScriptRef),
    #[serde(rename = "frida.script.unload.result")]
    FridaScriptUnloadResult(Empty),
    #[serde(rename = "frida.detach")]
    FridaDetach(FridaDetach),
    #[serde(rename = "frida.detach.result")]
    FridaDetachResult(FridaDetachResult),
    #[serde(rename = "consent.ask")]
    ConsentAsk(ConsentAsk),
    #[serde(rename = "consent.ask.result")]
    ConsentAskResult(ConsentResult),
    #[serde(rename = "transport.http")]
    TransportHttp(HttpRequest),
    #[serde(rename = "transport.http.result")]
    TransportHttpResult(HttpResponse),
    #[serde(rename = "event.device.changed")]
    EventDeviceChanged(DeviceChanged),
    #[serde(rename = "event.frida.message")]
    EventFridaMessage(FridaMessage),
    #[serde(rename = "event.frida.detached")]
    EventFridaDetached(FridaDetached),
    #[serde(rename = "event.consent.result")]
    EventConsentResult(ConsentResult),
    #[serde(rename = "error")]
    Error(ErrorBody),
}

/// A framed message. `id` is `null` on server-pushed events.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub id: Option<String>,
    #[serde(flatten)]
    pub message: Message,
}

/// Required payload fields per request type; drives `details.missing`.
/// `None` means the type is not a v1 request.
fn required_fields(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "device.list" | "device.subscribe" | "device.unsubscribe" => &[],
        "device.shell" => &["udid", "argv"],
        "ios.info" | "ios.trust" | "ios.apps" => &["udid"],
        "frida.attach" | "frida.spawn" => &["udid", "target"],
        "frida.script.load" => &["session_id", "script_id", "source"],
        "frida.script.unload" => &["session_id", "script_id"],
        "frida.detach" => &["session_id"],
        "consent.ask" => &["capability", "summary", "scope"],
        "transport.http" => &["udid", "method", "url", "timeout_ms"],
        _ => return None,
    })
}

/// Parse a client frame. On failure returns the id to echo (if one could be
/// read) and the error to send: never a silent drop.
pub fn parse_request(text: &str) -> Result<(String, Message), (Option<String>, ErrorBody)> {
    let bad = |id: Option<String>, why: &str| (id, ErrorBody::new(ErrorCode::BadRequest, why));
    let mut raw: Value = serde_json::from_str(text).map_err(|_| bad(None, "frame is not JSON"))?;
    let id = raw.get("id").and_then(Value::as_str).map(str::to_string);
    let Some(obj) = raw.as_object_mut() else {
        return Err(bad(None, "frame is not a JSON object"));
    };
    let Some(kind) = obj.get("type").and_then(Value::as_str).map(str::to_string) else {
        return Err(bad(id, "missing `type`"));
    };
    let Some(required) = required_fields(&kind) else {
        let e = ErrorBody::new(ErrorCode::Unsupported, format!("unknown type: {kind}"));
        return Err((id, e));
    };
    let Some(id) = id else {
        return Err(bad(None, "requests need a string `id`"));
    };
    let payload = obj
        .entry("payload")
        .or_insert_with(|| Value::Object(Map::new()));
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|f| payload.get(f).is_none())
        .collect();
    if !missing.is_empty() {
        let e = ErrorBody::new(ErrorCode::BadRequest, "missing required field")
            .with(serde_json::json!({ "missing": missing }));
        return Err((Some(id), e));
    }
    match serde_json::from_value::<Message>(raw) {
        Ok(m) => Ok((id, m)),
        Err(e) => Err(bad(Some(id), &format!("invalid payload: {e}"))),
    }
}
