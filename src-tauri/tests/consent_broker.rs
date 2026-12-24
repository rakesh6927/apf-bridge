//! Consent broker (rakesh6927/APF#2992).

use apf_bridge::consent::{destructive, Answer, AutonomyPosture, Card, ConsentBroker};
use apf_bridge::consent::{store::validate_rule, ConsentUi, Rule, Store};
use apf_bridge::consent_gate::{BoxFuture, ConsentGate};
use apf_bridge::proto::v1::{ConsentAsk, Decision, Scope};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Answers every card the same way and remembers what it was shown.
/// `None` answer = never click.
struct MockUi {
    answer: Option<Answer>,
    shown: Mutex<Vec<Card>>,
}

impl ConsentUi for MockUi {
    fn prompt(&self, card: Card) -> BoxFuture<'_, Option<Answer>> {
        self.shown.lock().unwrap().push(card);
        Box::pin(async move {
            match self.answer {
                Some(a) => Some(a),
                None => std::future::pending().await,
            }
        })
    }
}

const ALWAYS: Answer = Answer::Always {
    any_device: false,
    any_package: true,
};

fn setup(answer: Option<Answer>) -> (ConsentBroker, Arc<Store>, Arc<MockUi>) {
    let store = Arc::new(Store::in_memory().unwrap());
    let ui = Arc::new(MockUi {
        answer,
        shown: Mutex::default(),
    });
    let broker = ConsentBroker::new(Some(store.clone()), ui.clone())
        .with_timeout(Duration::from_millis(200));
    (broker, store, ui)
}

fn ask(capability: &str) -> ConsentAsk {
    ConsentAsk {
        capability: capability.into(),
        udid: Some("emulator-5554".into()),
        summary: "s".into(),
        details: Default::default(),
        scope: Scope::Once,
    }
}

fn rule(capability: &str, udid: &str, decision: &str) -> Rule {
    Rule {
        id: 0,
        capability: capability.into(),
        udid_pattern: udid.into(),
        package_pattern: "*".into(),
        decision: decision.into(),
        match_count: 0,
    }
}

fn prompts(ui: &MockUi) -> usize {
    ui.shown.lock().unwrap().len()
}

#[tokio::test]
async fn destructive_still_prompts_under_autonomy_all() {
    let (broker, _, ui) = setup(Some(Answer::Deny));
    broker.set_autonomy("*").unwrap();
    assert_eq!(
        broker.decide(&ask("frida.attach")).await.decision,
        Decision::Allow
    );
    assert_eq!(prompts(&ui), 0);
    for cap in destructive::DESTRUCTIVE_CAPABILITIES {
        assert_eq!(
            broker.decide(&ask(cap)).await.decision,
            Decision::Deny,
            "{cap}"
        );
    }
    assert_eq!(prompts(&ui), destructive::DESTRUCTIVE_CAPABILITIES.len());
    // A request APF marks destructive is treated the same way.
    let mut flagged = ask("frida.attach");
    flagged.details.insert("destructive".into(), true.into());
    assert_eq!(broker.decide(&flagged).await.decision, Decision::Deny);
}

#[tokio::test]
async fn no_click_is_operator_away() {
    let (broker, _, _) = setup(None);
    let r = broker.decide(&ask("frida.attach")).await;
    assert_eq!(r.decision, Decision::OperatorAway);
    assert_eq!(r.reason.as_deref(), Some("timeout"));
}

#[tokio::test]
async fn no_database_means_no() {
    let ui = Arc::new(MockUi {
        answer: Some(Answer::Once),
        shown: Mutex::default(),
    });
    let broker = ConsentBroker::new(None, ui.clone());
    let r = broker.decide(&ask("frida.attach")).await;
    assert_eq!(r.decision, Decision::OperatorAway);
    assert_eq!(prompts(&ui), 0);
}

#[tokio::test]
async fn failed_writes_never_allow() {
    for table in ["consent_rules", "consent_audit"] {
        let (broker, store, _) = setup(Some(ALWAYS));
        store
            .execute_batch(&format!(
                "CREATE TRIGGER t BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'x'); END;"
            ))
            .unwrap();
        let r = broker.decide(&ask("frida.attach")).await;
        assert_eq!(r.decision, Decision::OperatorAway, "{table}");
        assert_eq!(r.reason.as_deref(), Some("persist_failed"));
    }
}

#[tokio::test]
async fn allow_always_is_saved_and_reused() {
    let (broker, store, ui) = setup(Some(ALWAYS));
    for _ in 0..2 {
        assert_eq!(
            broker.decide(&ask("frida.attach")).await.decision,
            Decision::Allow
        );
    }
    assert_eq!(prompts(&ui), 1);
    assert_eq!(store.rules().unwrap()[0].udid_pattern, "emulator-5554");
}

#[tokio::test]
async fn always_is_not_saved_for_destructive() {
    let (broker, store, _) = setup(Some(ALWAYS));
    let r = broker.decide(&ask("file.write")).await;
    assert_eq!(r.scope_granted, Some(Scope::Once));
    assert!(store.rules().unwrap().is_empty());
}

#[tokio::test]
async fn saved_deny_beats_saved_allow_even_when_less_specific() {
    let (broker, store, ui) = setup(Some(Answer::Once));
    store
        .add_rule(&rule("frida.attach", "emulator-5554", "allow"), "t")
        .unwrap();
    store.add_rule(&rule("frida.*", "*", "deny"), "t").unwrap();
    let r = broker.decide(&ask("frida.attach")).await;
    assert_eq!(r.reason.as_deref(), Some("denied_by_rule"));
    assert_eq!(prompts(&ui), 0);
}

#[tokio::test]
async fn unknown_capability_prompts_despite_autonomy() {
    let (broker, store, ui) = setup(Some(Answer::Once));
    broker.set_autonomy("*").unwrap();
    assert_eq!(
        broker.decide(&ask("unknown.thing")).await.decision,
        Decision::Allow
    );
    assert!(!ui.shown.lock().unwrap()[0].can_always);
    let rows = store
        .audit_rows("", "", "unknown_cap_prompt", 0, -1)
        .unwrap();
    assert_eq!(rows.len(), 1);
}

#[tokio::test]
async fn every_decision_is_audited_and_the_log_is_append_only() {
    let (broker, store, _) = setup(Some(Answer::Once));
    broker.set_autonomy("capabilities: device.read").unwrap();
    store
        .add_rule(&rule("frida.attach", "emulator-5554", "allow"), "t")
        .unwrap();
    for cap in [
        "device.read",
        "frida.attach",
        "file.write",
        "frida.spawn",
        "x.y",
    ] {
        broker.decide(&ask(cap)).await;
        broker.decide(&ask(cap)).await;
    }
    assert_eq!(store.audit_rows("", "", "", 0, -1).unwrap().len(), 10);
    assert!(store.execute_batch("DELETE FROM consent_audit").is_err());
    assert!(store
        .execute_batch("UPDATE consent_audit SET reason = 'x'")
        .is_err());
}

#[tokio::test]
async fn a_once_answer_covers_exactly_one_operation() {
    let (broker, _, ui) = setup(Some(Answer::Once));
    broker.ask(ask("device.shell")).await;
    broker.authorize(ask("device.shell")).await.unwrap();
    assert_eq!(prompts(&ui), 1);
    broker.authorize(ask("device.shell")).await.unwrap();
    assert_eq!(prompts(&ui), 2);
}

#[tokio::test]
async fn a_scan_grant_ends_with_the_connection() {
    let (broker, _, ui) = setup(Some(Answer::Scan));
    broker.decide(&ask("device.shell")).await;
    broker.decide(&ask("device.shell")).await;
    assert_eq!(prompts(&ui), 1);
    broker.connection_closed();
    broker.decide(&ask("device.shell")).await;
    assert_eq!(prompts(&ui), 2);
}

#[test]
fn rule_validation_rejects_broad_and_dangerous_rules() {
    assert!(validate_rule(&rule("frida.*", "emulator-*", "allow")).is_ok());
    assert!(validate_rule(&rule("frida.*", "*", "deny")).is_ok());
    for bad in [
        rule("*", "emulator-5554", "allow"),
        rule("frida.*", "*", "allow"),
        rule("nope.*", "a", "allow"),
        rule("file.write", "a", "allow"),
        rule("frida.attach", "*a", "allow"),
        rule("frida.attach", "", "allow"),
        rule("frida.attach", "a", "maybe"),
    ] {
        assert!(validate_rule(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn autonomy_text_parses_and_bad_text_is_an_error() {
    let p = AutonomyPosture::parse("capabilities: frida.attach, device.list").unwrap();
    assert!(p.allows("frida.attach", false));
    assert!(!p.allows("frida.spawn", false));
    assert!(AutonomyPosture::parse("everything").is_err());
    assert!(AutonomyPosture::parse("capabilities: nope").is_err());
}

#[test]
fn destructive_list_is_frozen() {
    let frozen = [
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
    assert_eq!(destructive::DESTRUCTIVE_CAPABILITIES, frozen);
}
