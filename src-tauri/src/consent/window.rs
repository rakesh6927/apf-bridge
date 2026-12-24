//! The Tauri side: hands one card to the window and waits for the answer.

use super::broker::{Answer, Card, ConsentUi};
use crate::consent_gate::BoxFuture;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, UserAttentionType};
use tokio::sync::oneshot;

#[derive(Clone, Serialize)]
pub struct PendingCard {
    pub id: u64,
    pub card: Card,
}

#[derive(Default)]
pub struct WindowUi {
    app: Mutex<Option<AppHandle>>,
    pending: Mutex<Option<(PendingCard, oneshot::Sender<Answer>)>>,
    next_id: AtomicU64,
    /// Set once the page has asked for pending cards, i.e. it can show them.
    ready: AtomicBool,
}

impl WindowUi {
    pub fn attach(&self, app: AppHandle) {
        *self.app.lock().expect("app lock") = Some(app);
    }

    pub fn pending(&self) -> Option<PendingCard> {
        self.ready.store(true, Ordering::SeqCst);
        let pending = self.pending.lock().expect("pending lock");
        pending.as_ref().map(|(card, _)| card.clone())
    }

    /// False when the card is gone (timed out or the connection closed).
    pub fn answer(&self, id: u64, answer: Answer) -> bool {
        let mut pending = self.pending.lock().expect("pending lock");
        if !pending.as_ref().is_some_and(|(c, _)| c.id == id) {
            return false;
        }
        pending
            .take()
            .is_some_and(|(_, tx)| tx.send(answer).is_ok())
    }
}

/// Removes the card however the wait ends.
struct Shown<'a>(&'a WindowUi);

impl Drop for Shown<'_> {
    fn drop(&mut self) {
        self.0.pending.lock().expect("pending lock").take();
        if let Some(app) = self.0.app.lock().expect("app lock").as_ref() {
            let _ = app.emit("consent-changed", ());
        }
    }
}

impl ConsentUi for WindowUi {
    fn prompt(&self, card: Card) -> BoxFuture<'_, Option<Answer>> {
        Box::pin(async move {
            let app = self.app.lock().expect("app lock").clone()?;
            let window = app.get_webview_window("main")?;
            if !self.ready.load(Ordering::SeqCst) {
                return None;
            }
            let (tx, rx) = oneshot::channel();
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            *self.pending.lock().expect("pending lock") = Some((PendingCard { id, card }, tx));
            let _shown = Shown(self);
            app.emit("consent-changed", ()).ok()?;
            let _ = window.request_user_attention(Some(UserAttentionType::Critical));
            rx.await.ok()
        })
    }
}
