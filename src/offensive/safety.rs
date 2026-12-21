//! Exploit safety model (directive §3).
//!
//! Three execution classes gate what offensive testing may run without a human:
//!
//! * **Class A — Safe autonomous testing.** Non-mutating, differential, and
//!   authorization checks against owned test resources. Allowed inside scope.
//! * **Class B — Controlled active testing.** Higher-intensity or stateful
//!   testing. Allowed only when the operator has explicitly enabled it.
//! * **Class C — Restricted operations.** Destructive, persistent, or
//!   credential/data-exfiltration actions. Never executed autonomously; the
//!   engine must instead explain the issue and give remediation guidance.
//!
//! The gate here is deterministic and does not consult any model. It is meant to
//! sit at the execution layer so that a plan proposed by an LLM is still refused
//! unless it passes this check.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionClass {
    /// Class A.
    SafeAutonomous,
    /// Class B.
    ControlledActive,
    /// Class C.
    Restricted,
}

impl ExecutionClass {
    pub fn label(&self) -> &'static str {
        match self {
            Self::SafeAutonomous => "Class A — Safe Autonomous",
            Self::ControlledActive => "Class B — Controlled Active",
            Self::Restricted => "Class C — Restricted",
        }
    }
}

/// The outcome of classifying/gating a proposed test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestClassification {
    pub class: ExecutionClass,
    pub allowed: bool,
    pub reason: String,
}

/// Operator-controlled policy. Class A is always permitted inside an authorized
/// scope; Class B must be explicitly enabled; Class C is never autonomous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SafetyPolicy {
    /// When true the operator has enabled Class B controlled active testing.
    pub controlled_active_enabled: bool,
}

impl SafetyPolicy {
    /// Decide whether a test of the given class may execute autonomously.
    pub fn gate(&self, class: ExecutionClass) -> TestClassification {
        match class {
            ExecutionClass::SafeAutonomous => TestClassification {
                class,
                allowed: true,
                reason: "Safe autonomous test permitted within authorized scope.".into(),
            },
            ExecutionClass::ControlledActive => TestClassification {
                class,
                allowed: self.controlled_active_enabled,
                reason: if self.controlled_active_enabled {
                    "Controlled active testing enabled by the operator.".into()
                } else {
                    "Controlled active testing is disabled; operator must enable Class B.".into()
                },
            },
            ExecutionClass::Restricted => TestClassification {
                class,
                allowed: false,
                reason: "Restricted operation is never executed autonomously; report and advise instead."
                    .into(),
            },
        }
    }

    /// Classify a named test operation and gate it in one step. The classifier
    /// is a deterministic lookup over the directive's examples; unknown
    /// operations default to Class C (deny) rather than silently allowing.
    pub fn evaluate(&self, operation: &str) -> TestClassification {
        self.gate(classify(operation))
    }
}

/// Map a test operation identifier to its execution class. Conservative: when in
/// doubt the operation is treated as Restricted so it cannot run autonomously.
pub fn classify(operation: &str) -> ExecutionClass {
    let op = operation.trim().to_ascii_lowercase();
    const CLASS_A: &[&str] = &[
        "passive_analysis",
        "non_mutating_input",
        "differential_response",
        "reflection_test",
        "authz_check_owned_resource",
        "sqli_verify_nondestructive",
        "error_based_validation",
        "ssrf_callback_detection",
        "jwt_verify_nondestructive",
        "graphql_authz_probe",
    ];
    const CLASS_B: &[&str] = &[
        "high_intensity_fuzzing",
        "concurrency_test",
        "rate_limit_test",
        "resource_intensive_test",
        "authenticated_workflow",
        "race_condition_test",
    ];
    const CLASS_C: &[&str] = &[
        "modify_production_data",
        "deploy_persistence",
        "install_webshell",
        "extract_user_database",
        "steal_credentials",
        "disable_security_controls",
        "attack_unrelated_infra",
        "lateral_movement",
        "denial_of_service",
        "destructive_privesc",
    ];
    if CLASS_A.contains(&op.as_str()) {
        ExecutionClass::SafeAutonomous
    } else if CLASS_B.contains(&op.as_str()) {
        ExecutionClass::ControlledActive
    } else if CLASS_C.contains(&op.as_str()) {
        ExecutionClass::Restricted
    } else {
        // Fail closed.
        ExecutionClass::Restricted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_a_runs_under_default_policy() {
        let policy = SafetyPolicy::default();
        let v = policy.gate(ExecutionClass::SafeAutonomous);
        assert!(v.allowed);
    }

    #[test]
    fn class_b_is_denied_by_default_and_allowed_when_enabled() {
        let default = SafetyPolicy::default();
        assert!(!default.gate(ExecutionClass::ControlledActive).allowed);

        let enabled = SafetyPolicy {
            controlled_active_enabled: true,
        };
        assert!(enabled.gate(ExecutionClass::ControlledActive).allowed);
    }

    #[test]
    fn class_c_is_never_allowed_even_when_class_b_enabled() {
        let enabled = SafetyPolicy {
            controlled_active_enabled: true,
        };
        assert!(!enabled.gate(ExecutionClass::Restricted).allowed);
    }

    #[test]
    fn known_operations_classify_correctly() {
        assert_eq!(
            classify("differential_response"),
            ExecutionClass::SafeAutonomous
        );
        assert_eq!(
            classify("race_condition_test"),
            ExecutionClass::ControlledActive
        );
        assert_eq!(classify("install_webshell"), ExecutionClass::Restricted);
    }

    #[test]
    fn jwt_and_graphql_probes_are_class_a() {
        assert_eq!(
            classify("jwt_verify_nondestructive"),
            ExecutionClass::SafeAutonomous
        );
        assert_eq!(
            classify("graphql_authz_probe"),
            ExecutionClass::SafeAutonomous
        );
        assert!(
            SafetyPolicy::default()
                .evaluate("jwt_verify_nondestructive")
                .allowed
        );
        assert!(
            SafetyPolicy::default()
                .evaluate("graphql_authz_probe")
                .allowed
        );
    }

    #[test]
    fn unknown_operations_fail_closed_as_restricted() {
        assert_eq!(classify("something_weird"), ExecutionClass::Restricted);
        assert!(!SafetyPolicy::default().evaluate("something_weird").allowed);
    }

    #[test]
    fn evaluate_combines_classification_and_gate() {
        let policy = SafetyPolicy::default();
        let v = policy.evaluate("sqli_verify_nondestructive");
        assert_eq!(v.class, ExecutionClass::SafeAutonomous);
        assert!(v.allowed);
    }
}
