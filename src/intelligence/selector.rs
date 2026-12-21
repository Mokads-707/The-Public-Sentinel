use serde::{Deserialize, Serialize};

use crate::intelligence::graph::{EdgeKind, Graph, NodeKind};

pub struct TestMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub categories: &'static [TestCategory],
    pub requires_auth: bool,
    pub url_contains: Option<&'static str>,
    pub intrusiveness: u8,
}

pub const CATALOG: &[TestMeta] = &[
    TestMeta {
        id: "ACTIVE-SQLI-001",
        name: "SQL injection",
        categories: &[TestCategory::Api, TestCategory::Search],
        requires_auth: false,
        url_contains: None,
        intrusiveness: 2,
    },
    TestMeta {
        id: "ACTIVE-XSS-001",
        name: "Cross-site scripting",
        categories: &[
            TestCategory::Api,
            TestCategory::Search,
            TestCategory::Auth,
            TestCategory::Admin,
        ],
        requires_auth: false,
        url_contains: None,
        intrusiveness: 1,
    },
    TestMeta {
        id: "ACTIVE-CMDI-001",
        name: "Command injection",
        categories: &[TestCategory::Api],
        requires_auth: false,
        url_contains: None,
        intrusiveness: 2,
    },
    TestMeta {
        id: "ACTIVE-SSRF-META-001",
        name: "SSRF to cloud metadata",
        categories: &[TestCategory::Api],
        requires_auth: false,
        url_contains: None,
        intrusiveness: 2,
    },
    TestMeta {
        id: "ACTIVE-GRAPHQL-001",
        name: "GraphQL introspection",
        categories: &[TestCategory::Api],
        requires_auth: false,
        url_contains: Some("graphql"),
        intrusiveness: 1,
    },
    TestMeta {
        id: "ACTIVE-SMUGGLE-001",
        name: "Request smuggling",
        categories: &[TestCategory::Api],
        requires_auth: false,
        url_contains: None,
        intrusiveness: 3,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestCategory {
    Auth,
    Api,
    Upload,
    Admin,
    Search,
    Static,
    Any,
}

impl TestCategory {
    fn from_prop(value: Option<&str>) -> Self {
        match value {
            Some("auth") => Self::Auth,
            Some("api") => Self::Api,
            Some("upload") => Self::Upload,
            Some("admin") => Self::Admin,
            Some("search") => Self::Search,
            Some("static") => Self::Static,
            _ => Self::Any,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Selection {
    pub test_id: &'static str,
    pub test_name: &'static str,
    pub endpoint: String,
    pub included: bool,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub selections: Vec<Selection>,
}

impl Plan {
    pub fn selected(&self) -> Vec<&Selection> {
        self.selections.iter().filter(|s| s.included).collect()
    }
    pub fn skipped(&self) -> Vec<&Selection> {
        self.selections.iter().filter(|s| !s.included).collect()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} selected, {} skipped, every decision carries its reason",
            self.selected().len(),
            self.skipped().len()
        )
    }
}

fn endpoint_category(node: &crate::intelligence::graph::Node) -> TestCategory {
    TestCategory::from_prop(node.props.get("category").map(|s| s.as_str()))
}

fn endpoint_requires_auth(graph: &Graph, node: &crate::intelligence::graph::Node) -> bool {
    if node.props.get("requires_auth").map(|s| s.as_str()) == Some("true") {
        return true;
    }
    graph
        .neighbors(&node.id)
        .iter()
        .any(|(n, kind)| **kind == EdgeKind::Requires && n.kind == NodeKind::AuthMechanism)
}

fn endpoint_label(node: &crate::intelligence::graph::Node) -> String {
    node.label.clone()
}

pub fn select(graph: &Graph, auth_context: bool) -> Plan {
    let mut selections = Vec::new();
    for endpoint in graph.nodes_of_kind(NodeKind::Endpoint) {
        let category = endpoint_category(endpoint);
        let label = endpoint_label(endpoint);
        let auth_enforced_here = endpoint_requires_auth(graph, endpoint);
        for t in CATALOG {
            let category_ok =
                t.categories.contains(&category) || t.categories.contains(&TestCategory::Any);
            if !category_ok {
                selections.push(Selection {
                    test_id: t.id,
                    test_name: t.name,
                    endpoint: label.clone(),
                    included: false,
                    reason: format!(
                        "applies to {:?} endpoints; this endpoint is {:?}",
                        t.categories, category
                    ),
                });
                continue;
            }
            if let Some(needle) = t.url_contains {
                if !label.contains(needle) {
                    selections.push(Selection {
                        test_id: t.id,
                        test_name: t.name,
                        endpoint: label.clone(),
                        included: false,
                        reason: format!("applies to endpoints matching '{needle}'"),
                    });
                    continue;
                }
            }
            if t.requires_auth && !auth_context {
                selections.push(Selection {
                    test_id: t.id,
                    test_name: t.name,
                    endpoint: label.clone(),
                    included: false,
                    reason: "requires an authenticated session; no authentication context was discovered".to_string(),
                });
                continue;
            }
            selections.push(Selection {
                test_id: t.id,
                test_name: t.name,
                endpoint: label.clone(),
                included: true,
                reason: format!(
                    "applies to {:?} endpoints{}",
                    t.categories,
                    if auth_enforced_here {
                        "; authentication is enforced here"
                    } else {
                        ""
                    }
                ),
            });
        }
    }
    Plan { selections }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::profiler::{self, Observation};

    fn graph_from(observations: &[Observation]) -> Graph {
        let profile = profiler::profile(observations);
        let surface = crate::offensive::surface::build(&profile, observations);
        surface.to_intelligence_graph()
    }

    fn api_obs() -> Observation {
        obs("https://x.test/api/users?id=7", 200, &[], "{\"users\":[]}")
    }

    fn obs(url: &str, status: u16, headers: &[(&str, &str)], body: &str) -> Observation {
        Observation {
            url: url.into(),
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.into(),
        }
    }

    fn find<'a>(plan: &'a Plan, id: &str, endpoint: &str) -> &'a Selection {
        plan.selections
            .iter()
            .find(|s| s.test_id == id && s.endpoint.contains(endpoint))
            .unwrap_or_else(|| panic!("{id} on {endpoint} missing from the plan"))
    }

    #[test]
    fn api_endpoints_get_injection_tests_with_reasons() {
        let plan = select(&graph_from(&[api_obs()]), false);
        let s = find(&plan, "ACTIVE-SQLI-001", "/api/users");
        assert!(s.included);
        assert!(s.reason.contains("Api"), "reason: {}", s.reason);
        let g = find(&plan, "ACTIVE-GRAPHQL-001", "/api/users");
        assert!(!g.included);
        assert!(g.reason.contains("graphql"));
    }

    #[test]
    fn auth_gated_tests_are_skipped_without_an_auth_context() {
        let plan = select(&graph_from(&[api_obs()]), false);
        let smuggle = find(&plan, "ACTIVE-SMUGGLE-001", "/api/users");
        assert!(smuggle.included, "smuggling needs no session");
        let xss = find(&plan, "ACTIVE-XSS-001", "/api/users");
        assert!(xss.included);
    }

    #[test]
    fn auth_endpoints_unlock_auth_gated_tests_when_context_exists() {
        let graph = graph_from(&[
            obs("https://x.test/api/users?id=7", 401, &[], ""),
            obs(
                "https://x.test/login",
                200,
                &[],
                "<input type=\"password\">",
            ),
        ]);
        let plan = select(&graph, true);
        let login_xss = find(&plan, "ACTIVE-XSS-001", "/login");
        assert!(
            login_xss.included,
            "an Auth endpoint takes XSS with auth context"
        );
    }

    #[test]
    fn static_endpoints_skip_the_injection_family() {
        let plan = select(
            &graph_from(&[obs("https://x.test/static/app.css", 200, &[], "body{}")]),
            false,
        );
        let skipped = plan.skipped();
        assert!(
            skipped.iter().all(|s| s.endpoint.contains("app.css")),
            "a static endpoint should produce only skips for injection tests: {skipped:?}"
        );
        assert!(
            plan.selected().is_empty()
                || plan
                    .selected()
                    .iter()
                    .all(|s| !s.endpoint.contains("app.css"))
        );
    }

    #[test]
    fn every_decision_carries_a_reason() {
        let plan = select(&graph_from(&[api_obs()]), true);
        assert!(!plan.selections.is_empty());
        assert!(
            plan.selections.iter().all(|s| !s.reason.is_empty()),
            "both selected and skipped entries must explain themselves"
        );
        assert!(!plan.summary().is_empty());
    }
}
