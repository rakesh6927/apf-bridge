//! The one place capability names are listed.

/// Never allowed by autonomy or a saved rule: the operator clicks each time
/// (or grants it for the current scan). Adding is a one-line change; removing
/// needs explicit owner review.
pub const DESTRUCTIVE_CAPABILITIES: &[&str] = &[
    "account.suspend",
    "account.delete",
    "file.write",
    "install.unknown_source",
    "install.overwrite",
    "install.remove",
    "device.app_clear",
    "device.app_disable",
    "device.shell",
    "device.ops",
    "frida.script.load",
    "transport.http.post",
    "transport.http.put",
    "transport.http.delete",
    "transport.http.patch",
    "ios.pair.unpair",
];

/// Capabilities the Bridge knows that are not destructive. Anything in
/// neither list is unknown and always prompts.
pub const OTHER_CAPABILITIES: &[&str] = &[
    "device.list",
    "device.read",
    "device.logcat",
    "device.port_forward",
    "file.read",
    "install.apk",
    "ios.install",
    "frida.spawn",
    "frida.attach",
    "transport.http.get",
];

pub fn is_destructive(capability: &str) -> bool {
    DESTRUCTIVE_CAPABILITIES.contains(&capability)
}

pub fn is_known(capability: &str) -> bool {
    is_destructive(capability) || OTHER_CAPABILITIES.contains(&capability)
}

pub fn all() -> Vec<&'static str> {
    let mut all = [DESTRUCTIVE_CAPABILITIES, OTHER_CAPABILITIES].concat();
    all.sort_unstable();
    all
}
