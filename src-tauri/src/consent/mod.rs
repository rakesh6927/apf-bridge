//! Device consent, decided on the operator's machine.

pub mod autonomy;
pub mod broker;
pub mod commands;
pub mod destructive;
pub mod store;
pub mod window;

pub use autonomy::AutonomyPosture;
pub use broker::{Answer, Card, ConsentBroker, ConsentUi};
pub use store::{Rule, Store};
