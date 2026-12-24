//! Standing pre-authorization, mirroring APF's autonomy posture. It never
//! reaches destructive or unknown capabilities.

use super::destructive::{is_destructive, is_known};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Default)]
pub enum AutonomyPosture {
    #[default]
    Off,
    Capabilities(BTreeSet<String>),
    All,
}

impl AutonomyPosture {
    pub fn allows(&self, capability: &str, destructive: bool) -> bool {
        if destructive || is_destructive(capability) || !is_known(capability) {
            return false;
        }
        match self {
            Self::Off => false,
            Self::Capabilities(set) => set.contains(capability),
            Self::All => true,
        }
    }

    /// `off`, `*`, or `capabilities: a, b`. Anything else is an error so the
    /// caller can fall back to `Off` loudly.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim() {
            "off" => Ok(Self::Off),
            "*" => Ok(Self::All),
            other => {
                let list = other
                    .strip_prefix("capabilities:")
                    .ok_or_else(|| format!("unrecognized autonomy posture: {other:?}"))?;
                let set: BTreeSet<String> = list
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if let Some(bad) = set.iter().find(|c| !is_known(c)) {
                    return Err(format!("unknown capability in posture: {bad:?}"));
                }
                Ok(Self::Capabilities(set))
            }
        }
    }

    pub fn to_text(&self) -> String {
        match self {
            Self::Off => "off".into(),
            Self::All => "*".into(),
            Self::Capabilities(set) => format!(
                "capabilities: {}",
                set.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        }
    }
}
