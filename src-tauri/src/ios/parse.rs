//! Parsers for libimobiledevice output.

use super::types::{DeviceInfo, InstalledApp};
use crate::proto::v1::TrustState;

/// `idevice_id -l`: one UDID per line. Lines that are not UDIDs are skipped.
pub fn parse_device_ids(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|l| super::validate_udid(l).is_ok())
        .map(str::to_string)
        .collect()
}

/// `ideviceinfo`: `Key: Value` lines. Indented lines belong to nested
/// structures and are ignored.
pub fn parse_device_info(out: &str) -> DeviceInfo {
    let mut info = DeviceInfo::default();
    for line in out.lines().filter(|l| !l.starts_with([' ', '\t'])) {
        if let Some((k, v)) = line.split_once(':') {
            info.raw.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let get = |k: &str| info.raw.get(k).filter(|v| !v.is_empty()).cloned();
    info.name = get("DeviceName");
    info.model = get("ProductType");
    info.ios_version = get("ProductVersion");
    info
}

/// The message of a failed `idevicepair validate`. An unrecognized message is
/// `Unknown`, never `Trusted`.
pub fn parse_trust_stderr(message: &str) -> TrustState {
    if message.contains("accept the trust dialog") {
        TrustState::Pending
    } else if message.contains("not paired") || message.contains("denied the trust dialog") {
        TrustState::Untrusted
    } else {
        TrustState::Unknown
    }
}

/// `ideviceinstaller list`: CSV with a `CFBundleIdentifier, ...` header.
/// `None` when the header is absent (format not understood).
pub fn parse_apps(out: &str) -> Option<Vec<InstalledApp>> {
    let mut lines = out
        .lines()
        .skip_while(|l| !l.starts_with("CFBundleIdentifier"));
    lines.next()?;
    Some(
        lines
            .filter_map(|line| {
                let mut fields = csv_fields(line).into_iter();
                let bundle_id = fields.next().filter(|s| !s.is_empty())?;
                Some(InstalledApp {
                    bundle_id,
                    version: fields.next().filter(|s| !s.is_empty()),
                    name: fields.next().filter(|s| !s.is_empty()),
                })
            })
            .collect(),
    )
}

fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(std::mem::take(&mut field).trim().to_string()),
            _ => field.push(c),
        }
    }
    fields.push(field.trim().to_string());
    fields
}
