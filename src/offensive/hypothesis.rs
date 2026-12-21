//! Vulnerability hypothesis generation (directive §2, Phase 3).
//!
//! A hypothesis is a *claim to be tested*, never a finding. Each one names the
//! endpoint and parameter, states why it was raised (the observed evidence), what
//! evidence would settle it, which deterministic test operation would gather that
//! evidence, and the safety class that operation belongs to. Generation is a pure
//! function of the attack surface graph, so the same graph always yields the same
//! hypotheses and every one is explainable.

use serde::{Deserialize, Serialize};

use crate::intelligence::profiler::EndpointCategory;
use crate::offensive::safety::{SafetyPolicy, TestClassification};
use crate::offensive::surface::{AttackSurfaceGraph, ParamType};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisKind {
    SqlInjection,
    CrossSiteScripting,
    ServerSideRequestForgery,
    PathTraversal,
    CommandInjection,
    Idor,
    BrokenAccessControl,
    JwtWeakness,
    GraphqlAuthorization,
}

impl HypothesisKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::SqlInjection => "SQL injection",
            Self::CrossSiteScripting => "Cross-site scripting",
            Self::ServerSideRequestForgery => "Server-side request forgery",
            Self::PathTraversal => "Path traversal",
            Self::CommandInjection => "Command injection",
            Self::Idor => "Insecure direct object reference",
            Self::BrokenAccessControl => "Broken access control",
            Self::JwtWeakness => "JWT implementation weakness",
            Self::GraphqlAuthorization => "GraphQL authorization weakness",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: String,
    pub kind: HypothesisKind,
    pub endpoint: String,
    pub parameter: Option<String>,
    /// Why this hypothesis was raised, from observed shape only.
    pub rationale: String,
    /// What would have to be observed to settle it.
    pub required_evidence: String,
    /// The deterministic test operation that gathers that evidence.
    pub proposed_operation: String,
    pub safety: TestClassification,
    /// Higher runs first. Derived from category/parameter strength, not opinion.
    pub priority: u8,
}

/// Generate hypotheses for a graph. Deterministic, deduplicated, priority-sorted.
pub fn generate(graph: &AttackSurfaceGraph, policy: &SafetyPolicy) -> Vec<Hypothesis> {
    let mut out: Vec<Hypothesis> = Vec::new();

    for node in &graph.nodes {
        if node.category == EndpointCategory::Static {
            continue;
        }

        if node.category == EndpointCategory::Admin && !node.requires_auth {
            push(
                &mut out,
                policy,
                node.id.clone(),
                HypothesisKind::BrokenAccessControl,
                None,
                format!(
                    "admin endpoint returned {} without an auth challenge",
                    node.response_status
                ),
                "the endpoint serves administrative content to an unauthenticated client".into(),
                "authz_check_owned_resource".into(),
                90,
            );
        }

        if node.jwt_observed {
            push(
                &mut out,
                policy,
                node.id.clone(),
                HypothesisKind::JwtWeakness,
                None,
                "a JSON Web Token was observed in this endpoint's response".into(),
                "a token with a tampered claim, an altered signature or an expired exp is still accepted"
                    .into(),
                "jwt_verify_nondestructive".into(),
                78,
            );
        }

        if node.graphql {
            push(
                &mut out,
                policy,
                node.id.clone(),
                HypothesisKind::GraphqlAuthorization,
                None,
                "the endpoint speaks GraphQL".into(),
                "a query for another account's object returns that object's data".into(),
                "graphql_authz_probe".into(),
                76,
            );
        }

        for p in &node.parameters {
            let name = p.name.to_ascii_lowercase();

            if p.value_type == ParamType::Numeric && is_object_id(&name) {
                push(
                    &mut out,
                    policy,
                    node.id.clone(),
                    HypothesisKind::Idor,
                    Some(p.name.clone()),
                    format!("numeric object identifier '{}' in the request", p.name),
                    "a second authorized account can read a record it does not own".into(),
                    "authz_check_owned_resource".into(),
                    80,
                );
            }

            if p.value_type == ParamType::Numeric && is_query_id(&name) {
                push(
                    &mut out,
                    policy,
                    node.id.clone(),
                    HypothesisKind::SqlInjection,
                    Some(p.name.clone()),
                    format!(
                        "numeric parameter '{}' likely reaches a database query",
                        p.name
                    ),
                    "a boolean pair diverges or a database error appears only under injection"
                        .into(),
                    "sqli_verify_nondestructive".into(),
                    85,
                );
            }

            if is_url_param(&name) {
                push(
                    &mut out,
                    policy,
                    node.id.clone(),
                    HypothesisKind::ServerSideRequestForgery,
                    Some(p.name.clone()),
                    format!(
                        "parameter '{}' appears to carry a URL or destination",
                        p.name
                    ),
                    "a unique callback address placed in the parameter is contacted by the server"
                        .into(),
                    "ssrf_callback_detection".into(),
                    75,
                );
            }

            if is_path_param(&name) {
                push(
                    &mut out,
                    policy,
                    node.id.clone(),
                    HypothesisKind::PathTraversal,
                    Some(p.name.clone()),
                    format!("parameter '{}' appears to select a file or path", p.name),
                    "file content from outside the intended directory is returned".into(),
                    "differential_response".into(),
                    70,
                );
            }

            if is_reflection_param(&name) {
                push(
                    &mut out,
                    policy,
                    node.id.clone(),
                    HypothesisKind::CrossSiteScripting,
                    Some(p.name.clone()),
                    format!("parameter '{}' is a likely reflected input", p.name),
                    "a unique marker is reflected verbatim and unescaped in an HTML context".into(),
                    "reflection_test".into(),
                    65,
                );
            }
        }
    }

    out.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.endpoint.cmp(&b.endpoint))
            .then_with(|| a.parameter.cmp(&b.parameter))
    });
    out
}

#[allow(clippy::too_many_arguments)]
fn push(
    out: &mut Vec<Hypothesis>,
    policy: &SafetyPolicy,
    endpoint: String,
    kind: HypothesisKind,
    parameter: Option<String>,
    rationale: String,
    required_evidence: String,
    operation: String,
    priority: u8,
) {
    let id = format!(
        "{}|{}|{}",
        kind.label(),
        endpoint,
        parameter.as_deref().unwrap_or("-")
    );
    if out.iter().any(|h| h.id == id) {
        return;
    }
    out.push(Hypothesis {
        id,
        kind,
        endpoint,
        parameter,
        rationale,
        required_evidence,
        safety: policy.evaluate(&operation),
        proposed_operation: operation,
        priority,
    });
}

fn is_object_id(n: &str) -> bool {
    matches!(
        n,
        "id" | "user"
            | "user_id"
            | "userid"
            | "uid"
            | "account"
            | "account_id"
            | "order"
            | "order_id"
            | "profile"
            | "record"
    )
}

fn is_query_id(n: &str) -> bool {
    matches!(
        n,
        "id" | "order" | "order_id" | "item" | "product" | "product_id" | "invoice" | "invoice_id"
    )
}

fn is_url_param(n: &str) -> bool {
    matches!(
        n,
        "url"
            | "uri"
            | "redirect"
            | "redirect_uri"
            | "next"
            | "return"
            | "returnurl"
            | "dest"
            | "destination"
            | "callback"
            | "image"
            | "feed"
            | "target"
            | "link"
    )
}

fn is_path_param(n: &str) -> bool {
    matches!(
        n,
        "file"
            | "filename"
            | "path"
            | "doc"
            | "document"
            | "template"
            | "page"
            | "include"
            | "download"
            | "dir"
    )
}

fn is_reflection_param(n: &str) -> bool {
    matches!(
        n,
        "q" | "query" | "search" | "s" | "name" | "title" | "message" | "comment" | "msg" | "text"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::profiler::{self, Observation};
    use crate::offensive::safety::{ExecutionClass, SafetyPolicy};
    use crate::offensive::surface;

    fn graph_for(urls: &[&str]) -> AttackSurfaceGraph {
        let observations: Vec<Observation> = urls
            .iter()
            .map(|u| Observation {
                url: (*u).into(),
                status: 200,
                headers: vec![],
                body: String::new(),
            })
            .collect();
        let profile = profiler::profile(&observations);
        surface::build(&profile, &observations)
    }

    #[test]
    fn numeric_object_id_raises_idor_and_sqli() {
        let g = graph_for(&["https://app.test/api/users?id=1042"]);
        let hs = generate(&g, &SafetyPolicy::default());
        assert!(hs.iter().any(|h| h.kind == HypothesisKind::Idor));
        assert!(hs.iter().any(|h| h.kind == HypothesisKind::SqlInjection));
        assert!(hs
            .iter()
            .all(|h| h.safety.class == ExecutionClass::SafeAutonomous));
        assert!(hs.iter().all(|h| h.safety.allowed));
    }

    #[test]
    fn url_parameter_raises_ssrf() {
        let g = graph_for(&["https://app.test/fetch?url=https://example.test/x"]);
        let hs = generate(&g, &SafetyPolicy::default());
        assert!(hs
            .iter()
            .any(|h| h.kind == HypothesisKind::ServerSideRequestForgery));
    }

    #[test]
    fn static_assets_produce_no_hypotheses() {
        let g = graph_for(&["https://app.test/static/app.css"]);
        let hs = generate(&g, &SafetyPolicy::default());
        assert!(hs.is_empty(), "static content must not raise hypotheses");
    }

    #[test]
    fn hypotheses_are_deduplicated_and_sorted_by_priority() {
        let g = graph_for(&[
            "https://app.test/api/orders?id=1",
            "https://app.test/api/orders?id=2",
        ]);
        let hs = generate(&g, &SafetyPolicy::default());
        let mut ids: Vec<&str> = hs.iter().map(|h| h.id.as_str()).collect();
        let unique = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(unique, ids.len(), "no duplicate hypothesis ids");
        assert!(
            hs.windows(2).all(|w| w[0].priority >= w[1].priority),
            "sorted by priority descending"
        );
    }

    #[test]
    fn every_hypothesis_is_explainable() {
        let g = graph_for(&["https://app.test/search?q=shoes&file=manifest.pdf"]);
        for h in generate(&g, &SafetyPolicy::default()) {
            assert!(!h.rationale.trim().is_empty());
            assert!(!h.required_evidence.trim().is_empty());
            assert!(!h.proposed_operation.trim().is_empty());
        }
    }

    fn graph_with(
        url: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
    ) -> AttackSurfaceGraph {
        let observations = vec![Observation {
            url: url.into(),
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.into(),
        }];
        let profile = profiler::profile(&observations);
        surface::build(&profile, &observations)
    }

    #[test]
    fn observed_jwt_raises_a_jwt_hypothesis() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln";
        let cookie = format!("token={jwt}; Path=/");
        let g = graph_with(
            "https://app.test/api/me",
            200,
            &[("Set-Cookie", cookie.as_str())],
            "",
        );
        let hs = generate(&g, &SafetyPolicy::default());
        let jwt_h = hs
            .iter()
            .find(|h| h.kind == HypothesisKind::JwtWeakness)
            .expect("JWT hypothesis expected");
        assert_eq!(jwt_h.safety.class, ExecutionClass::SafeAutonomous);
        assert!(jwt_h.safety.allowed);
        assert!(jwt_h.rationale.contains("JSON Web Token"));
    }

    #[test]
    fn graphql_endpoint_raises_an_authorization_hypothesis() {
        let g = graph_with("https://app.test/graphql", 200, &[], "");
        let hs = generate(&g, &SafetyPolicy::default());
        let gql = hs
            .iter()
            .find(|h| h.kind == HypothesisKind::GraphqlAuthorization)
            .expect("GraphQL hypothesis expected");
        assert_eq!(gql.safety.class, ExecutionClass::SafeAutonomous);
        assert!(gql.safety.allowed);
    }

    #[test]
    fn a_plain_endpoint_raises_neither_jwt_nor_graphql() {
        let g = graph_with("https://app.test/about", 200, &[], "<html>hi</html>");
        let hs = generate(&g, &SafetyPolicy::default());
        assert!(hs.iter().all(|h| h.kind != HypothesisKind::JwtWeakness));
        assert!(hs
            .iter()
            .all(|h| h.kind != HypothesisKind::GraphqlAuthorization));
    }
}
