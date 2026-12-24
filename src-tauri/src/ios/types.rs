use crate::proto::v1::{Connection, TrustState};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosDevice {
    pub udid: String,
    pub name: Option<String>,
    pub model: Option<String>,
    pub ios_version: Option<String>,
    pub trust_state: TrustState,
    pub connection: Connection,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub name: Option<String>,
    pub model: Option<String>,
    pub ios_version: Option<String>,
    /// Every top-level key `ideviceinfo` reported.
    pub raw: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstalledApp {
    pub bundle_id: String,
    pub version: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AvailabilityReport {
    pub installed: bool,
    pub version: Option<String>,
    /// Windows only: the Apple Mobile Device Service is registered.
    pub windows_driver_ok: Option<bool>,
    pub reason: Option<String>,
    pub install_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum IosError {
    ToolMissing,
    WindowsDriverMissing,
    Timeout,
    /// Carries the rejected value verbatim.
    InvalidUdid(String),
    SpawnFailed {
        bin: &'static str,
        kind: std::io::ErrorKind,
    },
    Command {
        bin: &'static str,
        stderr: String,
    },
    /// The tool succeeded but its output was not understood. Never reported
    /// as an empty result.
    Unparsed {
        bin: &'static str,
    },
}

impl std::fmt::Display for IosError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ToolMissing => write!(f, "tool_missing"),
            Self::WindowsDriverMissing => write!(f, "windows_driver_missing"),
            Self::Timeout => write!(f, "timeout"),
            Self::InvalidUdid(u) => write!(f, "invalid_udid: {u:?}"),
            Self::SpawnFailed { bin, kind } => write!(f, "spawn_failed: {bin}: {kind}"),
            Self::Command { bin, stderr } => write!(f, "{bin} failed: {}", stderr.trim()),
            Self::Unparsed { bin } => write!(f, "unrecognized output from {bin}"),
        }
    }
}

impl std::error::Error for IosError {}
