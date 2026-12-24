/// `Some(registered)` on Windows, `None` elsewhere.
#[cfg(windows)]
pub fn check_driver() -> Option<bool> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let key = r"SYSTEM\CurrentControlSet\Services\Apple Mobile Device Service";
    Some(
        winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(key)
            .is_ok(),
    )
}

#[cfg(not(windows))]
pub fn check_driver() -> Option<bool> {
    None
}
