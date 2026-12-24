//! The seam between the protocol server and the operator. Device-touching
//! handlers ask a [`ConsentGate`] before doing anything; the default gate
//! refuses, so a build without a consent UI can never act on its own.

use crate::proto::v1::{ConsentAsk, ConsentResult, Decision};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ConsentGate: Send + Sync {
    /// Answer an explicit `consent.ask`.
    fn ask(&self, request: ConsentAsk) -> BoxFuture<'_, ConsentResult>;

    /// Decide whether a device operation may run now. A grant from an earlier
    /// `ask` may satisfy this without prompting again. `Err` carries the reason.
    fn authorize(&self, request: ConsentAsk) -> BoxFuture<'_, Result<(), String>>;

    /// The APF connection ended: drop anything scoped to it.
    fn connection_closed(&self) {}
}

/// Refuses everything as `operator_away`.
pub struct NoConsentUi;

impl ConsentGate for NoConsentUi {
    fn ask(&self, _request: ConsentAsk) -> BoxFuture<'_, ConsentResult> {
        Box::pin(async {
            ConsentResult {
                decision: Decision::OperatorAway,
                scope_granted: None,
                reason: Some("consent_unavailable".into()),
            }
        })
    }

    fn authorize(&self, _request: ConsentAsk) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err("consent_unavailable".into()) })
    }
}
