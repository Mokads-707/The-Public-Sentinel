//! Exploit confidence model (directive §9).
//!
//! The confidence of a validated hypothesis is derived from *observed evidence
//! facts*, never from a model's subjective certainty. [`ExploitConfidence`] is
//! produced by [`ExploitConfidence::from_evidence`] which applies a fixed set of
//! deterministic rules, so the same evidence always yields the same rating and
//! the rating is explainable.

use crate::models::finding::Confidence;
use serde::{Deserialize, Serialize};

/// The five-rung confidence ladder from §9.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExploitConfidence {
    /// Direct, repeatable technical evidence demonstrates exploitability.
    Confirmed,
    /// Strong indicators with substantial evidence; one verification remains.
    HighConfidence,
    /// A credible hypothesis exists but exploitability is not demonstrated.
    Potential,
    /// Safe autonomous testing cannot conclusively establish the issue.
    NeedsManualVerification,
    /// A security observation without demonstrated vulnerability.
    Informational,
}

/// The objective facts a validation run can establish. Every field is a concrete
/// observation, not an opinion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EvidenceFacts {
    /// A baseline request/response was captured for comparison.
    pub baseline_established: bool,
    /// The test produced a response that differs from the baseline in a way that
    /// matches the hypothesis (e.g. injected marker reflected/executed).
    pub positive_differential: bool,
    /// The positive result was reproduced at least once more.
    pub reproduced: bool,
    /// The vulnerability class can be validated safely and autonomously at all.
    /// When false, the best we can offer is a manual-verification plan.
    pub safely_testable: bool,
    /// The observation is only informational (no exploit hypothesis attached).
    pub informational_only: bool,
}

impl ExploitConfidence {
    /// Derive confidence from evidence using fixed rules:
    ///
    /// * informational-only observation → `Informational`;
    /// * cannot be safely tested autonomously → `NeedsManualVerification`;
    /// * baseline + positive differential + reproduced → `Confirmed`;
    /// * baseline + positive differential (not yet reproduced) → `HighConfidence`;
    /// * otherwise → `Potential`.
    pub fn from_evidence(facts: EvidenceFacts) -> Self {
        if facts.informational_only {
            return Self::Informational;
        }
        if !facts.safely_testable {
            return Self::NeedsManualVerification;
        }
        if facts.baseline_established && facts.positive_differential && facts.reproduced {
            return Self::Confirmed;
        }
        if facts.baseline_established && facts.positive_differential {
            return Self::HighConfidence;
        }
        Self::Potential
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Confirmed => "Confirmed",
            Self::HighConfidence => "High Confidence",
            Self::Potential => "Potential",
            Self::NeedsManualVerification => "Needs Manual Verification",
            Self::Informational => "Informational",
        }
    }

    /// Only a `Confirmed` rating may be reported as a confirmed finding.
    pub fn is_confirmed(&self) -> bool {
        matches!(self, Self::Confirmed)
    }

    /// Map onto the existing persisted [`Confidence`] enum so findings written to
    /// the database keep a single source of truth.
    pub fn to_finding_confidence(&self) -> Confidence {
        match self {
            Self::Confirmed => Confidence::Confirmed,
            Self::HighConfidence => Confidence::High,
            Self::Potential => Confidence::Medium,
            Self::NeedsManualVerification => Confidence::Low,
            Self::Informational => Confidence::Low,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_evidence_is_confirmed() {
        let facts = EvidenceFacts {
            baseline_established: true,
            positive_differential: true,
            reproduced: true,
            safely_testable: true,
            informational_only: false,
        };
        assert_eq!(
            ExploitConfidence::from_evidence(facts),
            ExploitConfidence::Confirmed
        );
        assert!(ExploitConfidence::from_evidence(facts).is_confirmed());
    }

    #[test]
    fn differential_without_reproduction_is_high_not_confirmed() {
        let facts = EvidenceFacts {
            baseline_established: true,
            positive_differential: true,
            reproduced: false,
            safely_testable: true,
            informational_only: false,
        };
        let c = ExploitConfidence::from_evidence(facts);
        assert_eq!(c, ExploitConfidence::HighConfidence);
        assert!(!c.is_confirmed(), "must not confirm without reproduction");
    }

    #[test]
    fn a_sent_payload_alone_is_only_potential() {
        // No baseline, no differential: sending a payload proves nothing.
        let facts = EvidenceFacts {
            baseline_established: false,
            positive_differential: false,
            reproduced: false,
            safely_testable: true,
            informational_only: false,
        };
        assert_eq!(
            ExploitConfidence::from_evidence(facts),
            ExploitConfidence::Potential
        );
    }

    #[test]
    fn unsafe_to_test_requires_manual_verification() {
        let facts = EvidenceFacts {
            baseline_established: true,
            positive_differential: true,
            reproduced: true,
            safely_testable: false,
            informational_only: false,
        };
        assert_eq!(
            ExploitConfidence::from_evidence(facts),
            ExploitConfidence::NeedsManualVerification
        );
    }

    #[test]
    fn informational_short_circuits() {
        let facts = EvidenceFacts {
            informational_only: true,
            ..Default::default()
        };
        assert_eq!(
            ExploitConfidence::from_evidence(facts),
            ExploitConfidence::Informational
        );
    }

    #[test]
    fn maps_to_persisted_confidence() {
        assert_eq!(
            ExploitConfidence::Confirmed.to_finding_confidence(),
            Confidence::Confirmed
        );
        assert_eq!(
            ExploitConfidence::HighConfidence.to_finding_confidence(),
            Confidence::High
        );
    }
}
