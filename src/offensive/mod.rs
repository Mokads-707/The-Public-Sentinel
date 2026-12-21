//! Offensive-testing safety and confidence primitives.
//!
//! This module holds the deterministic guardrails the directive requires before
//! any autonomous offensive capability is built on top of them:
//!
//! * [`safety`] — the three execution classes (A/B/C) and the gate that decides,
//!   independently of any LLM, whether a proposed test may run autonomously.
//! * [`confidence`] — the exploit confidence ladder (§9), derived from observed
//!   evidence facts rather than from a model's subjective certainty.
//!
//! Both are pure, side-effect-free, and unit-tested so that higher layers (an
//! eventual autonomous engine) can rely on them as a trust boundary.

pub mod confidence;
pub mod graphql;
pub mod hypothesis;
pub mod idor;
pub mod jwt;
pub mod reasoning;
pub mod safety;
pub mod surface;

pub use confidence::{EvidenceFacts, ExploitConfidence};
pub use graphql::{GraphqlOutcome, GraphqlPlan};
pub use hypothesis::{generate as generate_hypotheses, Hypothesis, HypothesisKind};
pub use idor::{IdorPlan, ValidationOutcome};
pub use jwt::{JwtOutcome, JwtPlan, JwtTest};
pub use safety::{ExecutionClass, SafetyPolicy, TestClassification};
pub use surface::{AttackSurfaceGraph, EndpointNode, SurfaceEdge};
