//! iOS lane (rakesh6927/APF#2990).

use apf_bridge::ios::{self, IosError, Tools};
use apf_bridge::proto::v1::TrustState;

fn missing() -> Tools {
    Tools::resolve(Some("/nonexistent".as_ref()))
}

#[tokio::test]
async fn availability_when_binary_missing_returns_installed_false() {
    let r = missing().is_available().await;
    assert!(!r.installed);
    assert_eq!(r.reason.as_deref(), Some("tool_missing"));
    assert!(r.install_hint.is_some());
}

#[tokio::test]
async fn list_devices_returns_error_not_empty_when_tool_missing() {
    assert_eq!(missing().list_devices().await, Err(IosError::ToolMissing));
}

#[test]
fn parse_idevice_id_output() {
    let input = "00008030-001234567890ABCD\n00008101-00098765FEDCBA12\nERROR: noise\n";
    assert_eq!(ios::parse::parse_device_ids(input).len(), 2);
}

#[test]
fn parse_ideviceinfo_output() {
    let input = "DeviceName: Test\nProductType: iPhone14,2\nProductVersion: 17.4.1\n x: nested\n";
    let info = ios::parse::parse_device_info(input);
    assert_eq!(info.name, Some("Test".into()));
    assert_eq!(info.ios_version, Some("17.4.1".into()));
    assert!(!info.raw.contains_key("x"));
}

#[test]
fn udid_validation_rejects_shell_metachars_and_option_lookalikes() {
    assert!(ios::validate_udid("00008030-001234567890ABCD").is_ok());
    assert!(ios::validate_udid(&"a1".repeat(20)).is_ok());
    for bad in ["foo;rm -rf /", "", "-u", "00008030-001234567890ABC;"] {
        assert_eq!(
            ios::validate_udid(bad),
            Err(IosError::InvalidUdid(bad.into()))
        );
    }
}

#[test]
fn trust_states_from_messages() {
    let parse = ios::parse::parse_trust_stderr;
    assert_eq!(
        parse("ERROR: Please accept the trust dialog on the device."),
        TrustState::Pending
    );
    assert_eq!(
        parse("ERROR: Device x is not paired with this host"),
        TrustState::Untrusted
    );
    assert_eq!(parse("ERROR: something new"), TrustState::Unknown);
}

#[test]
fn unrecognized_app_output_is_not_an_empty_list() {
    assert_eq!(ios::parse::parse_apps("com.example - App 1.0\n"), None);
}

/// These run the checked-in shell mocks through the real `Command` path.
#[cfg(unix)]
mod with_mocks {
    use super::*;
    use std::time::Duration;

    const PAIRED: &str = "00008030-001234567890ABCD";

    fn mocks(dir: &str) -> Tools {
        let path = format!("{}/tests/fixtures/{dir}", env!("CARGO_MANIFEST_DIR"));
        Tools::resolve(Some(path.as_ref()))
    }

    #[tokio::test]
    async fn lists_paired_and_unpaired_devices() {
        let devices = mocks("mock-idevice").list_devices().await.unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].trust_state, TrustState::Trusted);
        assert_eq!(devices[0].model.as_deref(), Some("iPhone14,2"));
        assert_eq!(devices[1].trust_state, TrustState::Pending);
        assert_eq!(devices[1].name, None);
    }

    #[tokio::test]
    async fn reports_version_apps_and_syslog() {
        let tools = mocks("mock-idevice");
        assert_eq!(tools.is_available().await.version.as_deref(), Some("1.3.0"));
        let apps = tools.list_apps(PAIRED).await.unwrap();
        assert_eq!(apps[0].bundle_id, "com.example.app");
        assert_eq!(apps[0].name.as_deref(), Some("Example, the App"));
        let mut log = tools.stream_syslog(PAIRED).unwrap();
        assert!(log.next_line().await.unwrap().unwrap().contains(PAIRED));
        log.stop().await.unwrap();
    }

    #[tokio::test]
    async fn a_hung_tool_times_out() {
        let tools = mocks("mock-idevice-slow").with_probe_timeout(Duration::from_secs(1));
        let started = std::time::Instant::now();
        assert_eq!(tools.list_devices().await, Err(IosError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
