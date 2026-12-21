//! Deterministic commentary engine.
//!
//! Every comment is a pure function of `(mode, event)`. There is no randomness,
//! no network access, and no mutation of any security state, which keeps the
//! output reproducible and unit-testable. The comments are operational flavour
//! only — the directive is explicit that they must never interfere with request
//! integrity, exploit logic, or evidence collection, so this module hands back
//! plain strings and leaves all I/O to the caller.

use super::PersonalityMode;

/// Lifecycle moments the engine may annotate. These mirror the trigger points
/// listed in directive §6 and are intentionally cosmetic — emitting one has no
/// effect on test selection, scoring, or evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalEvent {
    EndpointDiscovered,
    InterestingParameter,
    ValidationStarted,
    SqlInjectionSuspected,
    AuthorizationWeakness,
    VulnerabilityConfirmed,
    TestFailed,
    NoVulnerabilities,
    ProtectedEndpoint,
}

/// Returns the comment for an event under the given mode, or `None` when the
/// mode is silent (so callers can treat "no personality" uniformly).
pub fn comment(mode: PersonalityMode, event: OperationalEvent) -> Option<String> {
    match mode {
        PersonalityMode::Silent => None,
        PersonalityMode::Professional => Some(professional(event).to_string()),
        PersonalityMode::EgyptianFranco => Some(franco(event).to_string()),
    }
}

fn professional(event: OperationalEvent) -> &'static str {
    match event {
        OperationalEvent::EndpointDiscovered => "New endpoint discovered; analysing its behaviour.",
        OperationalEvent::InterestingParameter => {
            "Parameter looks interesting; inspecting how it is handled."
        }
        OperationalEvent::ValidationStarted => "Beginning controlled validation of the hypothesis.",
        OperationalEvent::SqlInjectionSuspected => {
            "Query behaviour suggests possible SQL injection; verifying."
        }
        OperationalEvent::AuthorizationWeakness => {
            "Possible authorization weakness: a user may be accessing data that is not theirs."
        }
        OperationalEvent::VulnerabilityConfirmed => "Finding confirmed with reproducible evidence.",
        OperationalEvent::TestFailed => "Attempt yielded no result; trying a different approach.",
        OperationalEvent::NoVulnerabilities => {
            "No easy weaknesses found; all executed tests came back clean."
        }
        OperationalEvent::ProtectedEndpoint => {
            "Endpoint is protected; respecting the access controls."
        }
    }
}

fn franco(event: OperationalEvent) -> &'static str {
    match event {
        OperationalEvent::EndpointDiscovered => "ya salam, endpoint gedid! yalla nefham by3mel eh.",
        OperationalEvent::InterestingParameter => {
            "el parameter da shaklo mesh sade2... neshof warah eh."
        }
        OperationalEvent::ValidationStarted => "tab yalla negarab el hypothesis de bas bel adab.",
        OperationalEvent::SqlInjectionSuspected => {
            "mmm... el query shaklha feha kalam. n2aked el mawdoo3."
        }
        OperationalEvent::AuthorizationWeakness => {
            "hwa el user da shayef data mesh beta3to? de mohema."
        }
        OperationalEvent::VulnerabilityConfirmed => {
            "aywa keda, el finding de confirmed bel evidence."
        }
        OperationalEvent::TestFailed => {
            "la2, el attempt da mafesh meno fayda. negarab tari2a tanya."
        }
        OperationalEvent::NoVulnerabilities => {
            "el target da mesayebsh 7aga sahla. kollo tamam fel tests elly et3emlet."
        }
        OperationalEvent::ProtectedEndpoint => {
            "el endpoint da 2afl el bab. ne7tarem el access controls."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENTS: &[OperationalEvent] = &[
        OperationalEvent::EndpointDiscovered,
        OperationalEvent::InterestingParameter,
        OperationalEvent::ValidationStarted,
        OperationalEvent::SqlInjectionSuspected,
        OperationalEvent::AuthorizationWeakness,
        OperationalEvent::VulnerabilityConfirmed,
        OperationalEvent::TestFailed,
        OperationalEvent::NoVulnerabilities,
        OperationalEvent::ProtectedEndpoint,
    ];

    #[test]
    fn silent_mode_never_comments() {
        for e in EVENTS {
            assert_eq!(comment(PersonalityMode::Silent, *e), None);
        }
    }

    #[test]
    fn professional_and_franco_cover_every_event_nonempty() {
        for e in EVENTS {
            let p = comment(PersonalityMode::Professional, *e).unwrap();
            let f = comment(PersonalityMode::EgyptianFranco, *e).unwrap();
            assert!(!p.trim().is_empty());
            assert!(!f.trim().is_empty());
        }
    }

    #[test]
    fn commentary_is_deterministic() {
        for e in EVENTS {
            assert_eq!(
                comment(PersonalityMode::EgyptianFranco, *e),
                comment(PersonalityMode::EgyptianFranco, *e),
            );
        }
    }

    #[test]
    fn confirmation_comment_does_not_overclaim_in_professional() {
        // Confirmation flavour must still reference evidence, not raw certainty.
        let c = comment(
            PersonalityMode::Professional,
            OperationalEvent::VulnerabilityConfirmed,
        )
        .unwrap()
        .to_lowercase();
        assert!(c.contains("evidence"));
    }
}
