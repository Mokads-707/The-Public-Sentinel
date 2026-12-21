//! FrancoPersonality — a configurable, security-engine-independent personality
//! layer (directive §6).
//!
//! This module is deliberately isolated from the offensive/scanning logic. It
//! produces two things and nothing else:
//!
//! 1. Cosmetic operational commentary keyed to lifecycle events. Comments are
//!    pure strings returned to the caller; they are never written into request
//!    bodies, parameters, forms, or any application data.
//! 2. A configurable request identity (User-Agent + optional identification
//!    headers). The identity always announces Sentinel honestly: it never
//!    impersonates a browser, a real user, or another security product, and it
//!    never attempts to hide Sentinel from security monitoring.
//!
//! The engine can run with the personality set to [`PersonalityMode::Silent`]
//! and behave identically to a personality-free build.

pub mod commentary;
pub mod identity;

pub use commentary::{comment, OperationalEvent};
pub use identity::RequestIdentity;

use serde::{Deserialize, Serialize};

/// The three personality settings required by the directive. The mode controls
/// commentary and the default request identity, but never the security logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PersonalityMode {
    /// Concise, neutral English commentary suitable for formal reports.
    #[default]
    Professional,
    /// Egyptian Franco-Arabic operational commentary (cosmetic only).
    EgyptianFranco,
    /// No commentary at all; identity reduced to a bare honest User-Agent.
    Silent,
}

impl PersonalityMode {
    pub const ALL: &'static [PersonalityMode] =
        &[Self::Professional, Self::EgyptianFranco, Self::Silent];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Professional => "Professional",
            Self::EgyptianFranco => "Egyptian Franco",
            Self::Silent => "Silent",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "professional" => Some(Self::Professional),
            "egyptian franco" | "egyptian-franco" | "franco" | "egyptian" => {
                Some(Self::EgyptianFranco)
            }
            "silent" => Some(Self::Silent),
            _ => None,
        }
    }
}

impl std::fmt::Display for PersonalityMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_is_professional() {
        assert_eq!(PersonalityMode::default(), PersonalityMode::Professional);
    }

    #[test]
    fn label_round_trips_through_from_label() {
        for mode in PersonalityMode::ALL {
            assert_eq!(PersonalityMode::from_label(mode.label()), Some(*mode));
        }
    }

    #[test]
    fn from_label_accepts_common_aliases_and_is_case_insensitive() {
        assert_eq!(
            PersonalityMode::from_label("franco"),
            Some(PersonalityMode::EgyptianFranco)
        );
        assert_eq!(
            PersonalityMode::from_label("  SILENT  "),
            Some(PersonalityMode::Silent)
        );
        assert_eq!(PersonalityMode::from_label("nonsense"), None);
    }
}
