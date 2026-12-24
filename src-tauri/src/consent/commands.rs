//! Commands the window calls.

use super::broker::{Answer, ConsentBroker};
use super::destructive;
use super::store::{AuditRow, Rule, Store};
use super::window::{PendingCard, WindowUi};
use std::sync::Arc;
use tauri::State;

pub struct Consent {
    pub broker: Arc<ConsentBroker>,
    pub ui: Arc<WindowUi>,
}

impl Consent {
    fn store(&self) -> Result<&Store, String> {
        self.broker
            .store()
            .ok_or_else(|| "consent database unavailable".to_string())
    }
}

#[tauri::command]
pub fn consent_pending(c: State<Consent>) -> Option<PendingCard> {
    c.ui.pending()
}

#[tauri::command]
pub fn consent_answer(c: State<Consent>, id: u64, answer: Answer) -> bool {
    c.ui.answer(id, answer)
}

#[tauri::command]
pub fn list_capabilities() -> Vec<(&'static str, bool)> {
    destructive::all()
        .into_iter()
        .map(|cap| (cap, destructive::is_destructive(cap)))
        .collect()
}

#[tauri::command]
pub fn get_autonomy(c: State<Consent>) -> String {
    c.broker.autonomy().to_text()
}

#[tauri::command]
pub fn set_autonomy(c: State<Consent>, posture: String) -> Result<(), String> {
    c.broker.set_autonomy(&posture)
}

#[tauri::command]
pub fn list_rules(c: State<Consent>) -> Result<Vec<Rule>, String> {
    c.store()?.rules()
}

#[tauri::command]
pub fn add_rule(c: State<Consent>, rule: Rule) -> Result<i64, String> {
    c.store()?.add_rule(&rule, "operator")
}

#[tauri::command]
pub fn delete_rule(c: State<Consent>, id: i64) -> Result<(), String> {
    c.store()?.delete_rule(id)
}

#[tauri::command]
pub fn list_audit(
    c: State<Consent>,
    capability: String,
    decision: String,
    resolver: String,
    offset: i64,
    limit: i64,
) -> Result<Vec<AuditRow>, String> {
    c.store()?
        .audit_rows(&capability, &decision, &resolver, offset, limit)
}
