use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::offensive::hypothesis::{Hypothesis, HypothesisKind};
use crate::offensive::safety::SafetyPolicy;
use crate::offensive::surface::AttackSurfaceGraph;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisorProposal {
    pub kind: String,
    pub endpoint: String,
    pub parameter: Option<String>,
    pub rationale: String,
    pub required_evidence: String,
    pub proposed_operation: String,
    pub priority: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rejection {
    pub endpoint: String,
    pub proposed_operation: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AdvisorOutput {
    pub accepted: Vec<Hypothesis>,
    pub rejected: Vec<Rejection>,
}

pub fn parse_proposals(text: &str) -> Vec<AdvisorProposal> {
    let Some(start) = text.find('[') else {
        return Vec::new();
    };
    let Some(end) = text.rfind(']') else {
        return Vec::new();
    };
    if end < start {
        return Vec::new();
    }
    let Ok(items) = serde_json::from_str::<Vec<Value>>(&text[start..=end]) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| proposal_from_value(&item))
        .collect()
}

fn proposal_from_value(item: &Value) -> Option<AdvisorProposal> {
    let obj = item.as_object()?;
    let kind = obj.get("kind")?.as_str()?.to_string();
    let endpoint = obj.get("endpoint")?.as_str()?.to_string();
    if kind.trim().is_empty() || endpoint.trim().is_empty() {
        return None;
    }
    Some(AdvisorProposal {
        kind,
        endpoint,
        parameter: obj
            .get("parameter")
            .and_then(Value::as_str)
            .filter(|p| !p.trim().is_empty())
            .map(str::to_string),
        rationale: obj
            .get("rationale")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        required_evidence: obj
            .get("required_evidence")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        proposed_operation: obj
            .get("proposed_operation")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        priority: obj
            .get("priority")
            .and_then(Value::as_u64)
            .map(|p| p.min(99) as u8)
            .unwrap_or(50),
    })
}

pub fn review(
    text: &str,
    graph: &AttackSurfaceGraph,
    deterministic: &[Hypothesis],
    policy: &SafetyPolicy,
) -> AdvisorOutput {
    let mut out = AdvisorOutput::default();
    for proposal in parse_proposals(text) {
        let endpoint = proposal.endpoint.clone();
        let operation = proposal.proposed_operation.clone();
        if let Err(reason) = validate(&proposal, graph, deterministic, policy) {
            out.rejected.push(Rejection {
                endpoint,
                proposed_operation: operation,
                reason,
            });
            continue;
        }
        let kind = resolve_kind(&proposal.kind).expect("validated kind");
        let classification = policy.evaluate(&operation);
        out.accepted.push(Hypothesis {
            id: format!(
                "{}|{}|{}",
                kind.label(),
                proposal.endpoint,
                proposal.parameter.as_deref().unwrap_or("-")
            ),
            kind,
            endpoint: proposal.endpoint,
            parameter: proposal.parameter,
            rationale: if proposal.rationale.trim().is_empty() {
                "proposed by the reasoning advisor; rationale missing".to_string()
            } else {
                proposal.rationale
            },
            required_evidence: if proposal.required_evidence.trim().is_empty() {
                "evidence definition missing; manual verification required".to_string()
            } else {
                proposal.required_evidence
            },
            proposed_operation: proposal.proposed_operation,
            safety: classification,
            priority: proposal.priority,
        });
    }
    out.accepted
        .sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
    out
}

fn validate(
    proposal: &AdvisorProposal,
    graph: &AttackSurfaceGraph,
    deterministic: &[Hypothesis],
    policy: &SafetyPolicy,
) -> Result<(), String> {
    let id = format!(
        "{}|{}|{}",
        resolve_kind(&proposal.kind)
            .ok_or_else(|| format!("unknown hypothesis kind '{}'", proposal.kind))?
            .label(),
        proposal.endpoint,
        proposal.parameter.as_deref().unwrap_or("-")
    );
    if deterministic.iter().any(|h| h.id == id) {
        return Err("duplicate of a deterministic hypothesis".into());
    }
    if !endpoint_known(graph, &proposal.endpoint) {
        return Err("endpoint is not part of the scanned surface".into());
    }
    let classification = policy.evaluate(&proposal.proposed_operation);
    if classification.class == crate::offensive::safety::ExecutionClass::Restricted {
        return Err(
            "operation is restricted or unknown; the advisor may not invent test operations".into(),
        );
    }
    if !classification.allowed {
        return Err(classification.reason);
    }
    Ok(())
}

fn endpoint_known(graph: &AttackSurfaceGraph, endpoint: &str) -> bool {
    let target = endpoint.trim();
    if target.is_empty() {
        return false;
    }
    let path = path_of(target);
    graph.nodes.iter().any(|n| {
        n.id == target
            || n.url == target
            || n.path_template == target
            || same_path(&n.path_template, &path)
            || same_path(&path_of(&n.url), &path)
    })
}

fn path_of(endpoint: &str) -> String {
    let rest = endpoint.split("://").nth(1).unwrap_or(endpoint);
    let no_query = rest.split(['?', '#']).next().unwrap_or(rest);
    let after_host = no_query.split_once('/').map(|(_, p)| p).unwrap_or("");
    format!("/{}", after_host)
}

fn same_path(a: &str, b: &str) -> bool {
    !a.is_empty() && !b.is_empty() && (a == b || a.ends_with(b) || b.ends_with(a))
}

fn resolve_kind(text: &str) -> Option<HypothesisKind> {
    let low = text.trim().to_ascii_lowercase();
    Some(match low.as_str() {
        "sql_injection" | "sqli" | "sql injection" => HypothesisKind::SqlInjection,
        "cross_site_scripting" | "xss" | "cross-site scripting" => {
            HypothesisKind::CrossSiteScripting
        }
        "server_side_request_forgery" | "ssrf" | "server-side request forgery" => {
            HypothesisKind::ServerSideRequestForgery
        }
        "path_traversal" | "traversal" | "path traversal" => HypothesisKind::PathTraversal,
        "command_injection" | "rce" | "command injection" => HypothesisKind::CommandInjection,
        "idor" | "insecure_direct_object_reference" | "insecure direct object reference" => {
            HypothesisKind::Idor
        }
        "broken_access_control" | "access_control" | "broken access control" => {
            HypothesisKind::BrokenAccessControl
        }
        "jwt_weakness" | "jwt" | "jwt implementation weakness" => HypothesisKind::JwtWeakness,
        "graphql_authorization"
        | "graphql_authorization_weakness"
        | "graphql authorization weakness" => HypothesisKind::GraphqlAuthorization,
        _ => return None,
    })
}

pub fn build_prompt(graph: &AttackSurfaceGraph, deterministic: &[Hypothesis]) -> String {
    let mut surface = String::new();
    for node in &graph.nodes {
        let params: Vec<String> = node
            .parameters
            .iter()
            .map(|p| format!("{} ({})", p.name, p.value_type as i32))
            .collect();
        let category = format!("{:?}", node.category);
        surface.push_str(&format!(
            "- {} [{}] auth={} params={}\n",
            node.url,
            category,
            node.requires_auth,
            if params.is_empty() {
                "none".to_string()
            } else {
                params.join(", ")
            }
        ));
    }
    let mut existing = String::new();
    for h in deterministic {
        existing.push_str(&format!(
            "- {} -> {} (evidence: {})\n",
            h.id, h.proposed_operation, h.required_evidence
        ));
    }
    format!(
        "You are a security reasoning advisor inside a scanning engine. You may ONLY propose hypotheses; you have no execution authority. Every proposal is gated by a deterministic safety classifier and duplicate/unknown operations are rejected.\n\nKnown kinds: sql_injection, cross_site_scripting, server_side_request_forgery, path_traversal, command_injection, idor, broken_access_control, jwt_weakness, graphql_authorization.\nKnown operations: passive_analysis, non_mutating_input, differential_response, reflection_test, authz_check_owned_resource, sqli_verify_nondestructive, error_based_validation, ssrf_callback_detection, jwt_verify_nondestructive, graphql_authz_probe, high_intensity_fuzzing, concurrency_test, rate_limit_test, resource_intensive_test, authenticated_workflow, race_condition_test.\n\nAttack surface:\n{surface}\nDeterministic hypotheses already raised:\n{existing}\nReply with a JSON array only, each item: {{\"kind\":\"<known kind>\",\"endpoint\":\"<surface url or path>\",\"parameter\":\"<name or null>\",\"rationale\":\"<why, from observed shape>\",\"required_evidence\":\"<what settles it>\",\"proposed_operation\":\"<known operation>\",\"priority\":<0-99>}}. Do not repeat the deterministic hypotheses. Do not invent kinds or operations."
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

    fn valid_json(endpoint: &str, operation: &str) -> String {
        format!(
            "[{{\"kind\":\"idor\",\"endpoint\":\"{endpoint}\",\"parameter\":\"id\",\"rationale\":\"numeric id\",\"required_evidence\":\"second account reads foreign record\",\"proposed_operation\":\"{operation}\",\"priority\":80}}]"
        )
    }

    #[test]
    fn parses_json_wrapped_in_prose() {
        let text = "Here are my ideas:\n".to_string()
            + &valid_json("https://app.test/api/users", "authz_check_owned_resource")
            + "\nDone.";
        let out = parse_proposals(&text);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, "idor");
        assert_eq!(out[0].priority, 80);
    }

    #[test]
    fn a_class_a_proposal_is_accepted_and_gated() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let deterministic = crate::offensive::hypothesis::generate(&g, &SafetyPolicy::default());
        let text = valid_json("https://app.test/api/users", "authz_check_owned_resource");
        let out = review(&text, &g, &deterministic, &SafetyPolicy::default());
        assert_eq!(out.accepted.len(), 1);
        assert_eq!(out.accepted[0].safety.class, ExecutionClass::SafeAutonomous);
        assert!(out.rejected.is_empty());
    }

    #[test]
    fn an_unknown_operation_is_rejected() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let text = valid_json("https://app.test/api/users", "drop_all_tables");
        let out = review(&text, &g, &[], &SafetyPolicy::default());
        assert!(out.accepted.is_empty());
        assert_eq!(out.rejected.len(), 1);
        assert!(out.rejected[0].reason.contains("restricted or unknown"));
    }

    #[test]
    fn a_class_c_operation_is_rejected_even_when_class_b_enabled() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let policy = SafetyPolicy {
            controlled_active_enabled: true,
        };
        let text = valid_json("https://app.test/api/users", "extract_user_database");
        let out = review(&text, &g, &[], &policy);
        assert!(out.accepted.is_empty());
        assert!(
            out.rejected[0].reason.contains("restricted or unknown")
                || out.rejected[0].reason.contains("never")
        );
    }

    #[test]
    fn a_class_b_operation_is_rejected_until_enabled() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let text = valid_json("https://app.test/api/users", "rate_limit_test");
        let out = review(&text, &g, &[], &SafetyPolicy::default());
        assert!(out.accepted.is_empty());
        assert!(out.rejected[0].reason.contains("Class B"));

        let enabled = SafetyPolicy {
            controlled_active_enabled: true,
        };
        let out = review(&text, &g, &[], &enabled);
        assert_eq!(out.accepted.len(), 1);
    }

    #[test]
    fn an_endpoint_outside_the_surface_is_rejected() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let text = valid_json("https://elsewhere.test/admin", "authz_check_owned_resource");
        let out = review(&text, &g, &[], &SafetyPolicy::default());
        assert!(out.accepted.is_empty());
        assert!(out.rejected[0].reason.contains("scanned surface"));
    }

    #[test]
    fn a_duplicate_of_deterministic_output_is_rejected() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let deterministic = crate::offensive::hypothesis::generate(&g, &SafetyPolicy::default());
        assert!(
            !deterministic.is_empty(),
            "graph must raise deterministic hypotheses"
        );
        let idor = deterministic
            .iter()
            .find(|h| h.kind == HypothesisKind::Idor)
            .expect("idor hypothesis exists");
        let text = valid_json(&idor.endpoint, "authz_check_owned_resource");
        let out = review(&text, &g, &deterministic, &SafetyPolicy::default());
        assert!(
            out.accepted.is_empty(),
            "advisor adds nothing the engine already knows"
        );
        assert!(out.rejected[0].reason.contains("duplicate"));
    }

    #[test]
    fn an_unknown_kind_is_rejected() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let text = "[{\"kind\":\"telepathy\",\"endpoint\":\"https://app.test/api/users\",\"parameter\":null,\"rationale\":\"r\",\"required_evidence\":\"e\",\"proposed_operation\":\"differential_response\",\"priority\":10}]";
        let out = review(text, &g, &[], &SafetyPolicy::default());
        assert!(out.accepted.is_empty());
        assert!(out.rejected[0].reason.contains("unknown hypothesis kind"));
    }

    #[test]
    fn accepted_output_is_sorted_by_priority_desc() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let text = "[{\"kind\":\"idor\",\"endpoint\":\"https://app.test/api/users\",\"parameter\":\"id\",\"rationale\":\"a\",\"required_evidence\":\"b\",\"proposed_operation\":\"authz_check_owned_resource\",\"priority\":20},{\"kind\":\"xss\",\"endpoint\":\"https://app.test/api/users\",\"parameter\":\"q\",\"rationale\":\"a\",\"required_evidence\":\"b\",\"proposed_operation\":\"reflection_test\",\"priority\":60}]";
        let out = review(text, &g, &[], &SafetyPolicy::default());
        assert_eq!(out.accepted.len(), 2);
        assert!(out.accepted[0].priority >= out.accepted[1].priority);
    }

    #[test]
    fn prompt_lists_surface_schema_and_operations() {
        let g = graph_for(&["https://app.test/api/users?id=7"]);
        let deterministic = crate::offensive::hypothesis::generate(&g, &SafetyPolicy::default());
        let prompt = build_prompt(&g, &deterministic);
        assert!(prompt.contains("https://app.test/api/users"));
        assert!(prompt.contains("authz_check_owned_resource"));
        assert!(prompt.contains("no execution authority"));
        assert!(prompt.contains("proposed_operation"));
    }

    #[test]
    fn broken_json_yields_no_proposals() {
        assert!(parse_proposals("no json here").is_empty());
        assert!(parse_proposals("[{\"kind\":\"idor\"}").is_empty());
        assert!(parse_proposals("[{\"kind\":\"idor\",\"endpoint\":\"\"}]").is_empty());
    }
}
