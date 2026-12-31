//! `device.subscribe` / `device.unsubscribe`: push `event.device.changed` as
//! devices connect, disconnect, or change trust.
//!
//! The Bridge has no OS hotplug hook that is portable across adb + usbmuxd on
//! all three desktops, so this polls the same `device.list` the client would
//! call and diffs successive snapshots. Deliberately simple (CLAUDE.md
//! "simplest first"); the client sees the same device set either way.
//!
//! Honest-fail invariants:
//! - A momentarily unavailable tool source (adb/libimobile errored this poll)
//!   is NOT read as "every device of that platform disconnected" — a device is
//!   only reported `disconnected` when its platform's source WAS available and
//!   the device is genuinely absent. Otherwise its last-known state is kept.
//!   A false "disconnected" would silently abort live device work.
//! - The poller holds only a cloned event sender; when the client goes away
//!   the channel closes and the poller exits on its next send (and the slot
//!   aborts it regardless), so no poller outlives its connection.

use crate::proto::v1::{DeviceChanged, DeviceEntry, DeviceListResult, Empty, ErrorBody, Message, Platform};
use crate::ws::Server;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// How often to re-list. Overridable for tests via `APF_BRIDGE_SUBSCRIBE_POLL_MS`
/// (production never sets it; the default keeps adb/usbmuxd load light).
fn poll_interval() -> Duration {
    match std::env::var("APF_BRIDGE_SUBSCRIBE_POLL_MS") {
        Ok(s) => match s.parse::<u64>() {
            Ok(ms) if ms > 0 => Duration::from_millis(ms),
            _ => Duration::from_secs(2),
        },
        Err(_) => Duration::from_secs(2),
    }
}

fn source_available(list: &DeviceListResult, platform: Platform) -> bool {
    let key = match platform {
        Platform::Android => "adb",
        Platform::Ios => "libimobile",
    };
    list.sources.get(key).is_some_and(|s| s.available)
}

pub async fn subscribe(server: &Arc<Server>) -> Result<Empty, ErrorBody> {
    // No connected sink means no one to notify — nothing to start. (Should not
    // happen while a request is being served, but never panic on it.)
    let Some(tx) = server.event_sender() else {
        return Ok(Empty {});
    };
    let task_server = Arc::clone(server);
    let interval = poll_interval();
    let handle = tokio::spawn(async move {
        let mut known: HashMap<String, DeviceEntry> = HashMap::new();
        loop {
            let list = super::devices::list(&task_server).await;
            let mut seen = HashSet::new();
            for d in &list.devices {
                seen.insert(d.udid.clone());
                let change = match known.get(&d.udid) {
                    None => Some("connected"),
                    Some(prev) if prev.trust_state != d.trust_state => Some("trust_changed"),
                    _ => None,
                };
                known.insert(d.udid.clone(), d.clone());
                if let Some(change) = change {
                    if tx
                        .send(Message::EventDeviceChanged(DeviceChanged {
                            change: change.into(),
                            device: d.clone(),
                        }))
                        .is_err()
                    {
                        return; // client gone
                    }
                }
            }
            // Disconnections — only for devices whose source actually answered
            // this poll, so a flaky adb never fabricates a disconnect.
            let gone: Vec<String> = known
                .iter()
                .filter(|(udid, dev)| !seen.contains(*udid) && source_available(&list, dev.platform))
                .map(|(udid, _)| udid.clone())
                .collect();
            for udid in gone {
                if let Some(dev) = known.remove(&udid) {
                    if tx
                        .send(Message::EventDeviceChanged(DeviceChanged {
                            change: "disconnected".into(),
                            device: dev,
                        }))
                        .is_err()
                    {
                        return;
                    }
                }
            }
            tokio::time::sleep(interval).await;
        }
    });
    server.set_subscription(handle);
    Ok(Empty {})
}

pub fn unsubscribe(server: &Server) -> Empty {
    server.clear_subscription();
    Empty {}
}
