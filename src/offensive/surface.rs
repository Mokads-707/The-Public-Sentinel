//! Attack surface graph (directive §2, Phase 2).
//!
//! Built on top of the existing [`crate::intelligence::profiler`] output rather
//! than duplicating fingerprinting. Each discovered endpoint becomes a node with
//! its parameters, auth expectation, response shape and discovery source; edges
//! record relationships (same host, same path template, shared parameter) so the
//! engine reasons about the application as a graph, not a list of URLs.
//!
//! Nothing here decides that a vulnerability exists. It records observed shape
//! and a confidence in the observation itself.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::intelligence::graph::{EdgeKind, Graph, NodeKind, Provenance};
use crate::intelligence::profiler::{ApplicationProfile, EndpointCategory, Observation};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Other,
}

impl HttpMethod {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Other => "OTHER",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLocation {
    Query,
    Path,
    Body,
    Header,
    Cookie,
}

impl ParamLocation {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Path => "path",
            Self::Body => "body",
            Self::Header => "header",
            Self::Cookie => "cookie",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    Numeric,
    Uuid,
    Boolean,
    String,
    Empty,
}

impl ParamType {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Numeric => "numeric",
            Self::Uuid => "uuid",
            Self::Boolean => "boolean",
            Self::String => "string",
            Self::Empty => "empty",
        }
    }

    /// Classify a parameter value from its literal shape. Deterministic and
    /// explainable: the caller can see exactly why a parameter was typed.
    pub fn infer(value: &str) -> Self {
        let v = value.trim();
        if v.is_empty() {
            return Self::Empty;
        }
        if v.chars().all(|c| c.is_ascii_digit()) {
            return Self::Numeric;
        }
        if is_uuid(v) {
            return Self::Uuid;
        }
        if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("false") {
            return Self::Boolean;
        }
        Self::String
    }
}

fn is_uuid(v: &str) -> bool {
    let parts: Vec<&str> = v.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let lens = [8, 4, 4, 4, 12];
    parts
        .iter()
        .zip(lens)
        .all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parameter {
    pub name: String,
    pub location: ParamLocation,
    pub value_type: ParamType,
    pub sample: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointNode {
    pub id: String,
    pub url: String,
    pub host: String,
    pub path_template: String,
    pub method: HttpMethod,
    pub parameters: Vec<Parameter>,
    pub category: EndpointCategory,
    pub requires_auth: bool,
    pub response_status: u16,
    pub content_type: Option<String>,
    pub technologies: Vec<String>,
    pub discovery_source: String,
    pub confidence: f64,
    /// A JWT was observed in this endpoint's response (cookie, header or body).
    pub jwt_observed: bool,
    /// The endpoint speaks GraphQL (path, content type or body shape).
    pub graphql: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub rationale: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AttackSurfaceGraph {
    pub nodes: Vec<EndpointNode>,
    pub edges: Vec<SurfaceEdge>,
}

impl AttackSurfaceGraph {
    pub fn node(&self, id: &str) -> Option<&EndpointNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn neighbours(&self, id: &str) -> Vec<&EndpointNode> {
        let mut out = Vec::new();
        for e in &self.edges {
            let other = if e.from == id {
                &e.to
            } else if e.to == id {
                &e.from
            } else {
                continue;
            };
            if let Some(n) = self.node(other) {
                out.push(n);
            }
        }
        out
    }

    pub fn to_intelligence_graph(&self) -> Graph {
        let mut g = Graph::default();
        for n in &self.nodes {
            let prov = Provenance {
                source: n.discovery_source.clone(),
                method: format!("{} {}", n.method.label(), n.path_template),
                at: chrono::Utc::now().to_rfc3339(),
                confidence: n.confidence,
            };
            let id = g.upsert_node(NodeKind::Endpoint, &n.url, prov.clone());
            g.set_prop(&id, "host", &n.host);
            g.set_prop(&id, "method", n.method.label());
            g.set_prop(&id, "path_template", &n.path_template);
            g.set_prop(
                &id,
                "category",
                serde_json::to_string(&n.category)
                    .unwrap_or_default()
                    .trim_matches('"'),
            );
            g.set_prop(
                &id,
                "requires_auth",
                if n.requires_auth { "true" } else { "false" },
            );
            g.set_prop(&id, "response_status", &n.response_status.to_string());
            if n.jwt_observed {
                g.set_prop(&id, "jwt_observed", "true");
            }
            if n.graphql {
                g.set_prop(&id, "graphql", "true");
            }
            for p in &n.parameters {
                let pid = g.upsert_node(
                    NodeKind::Parameter,
                    &format!("{}#{}", n.id, p.name),
                    prov.clone(),
                );
                g.set_prop(&pid, "location", p.location.label());
                g.set_prop(&pid, "type", p.value_type.label());
                g.set_prop(&pid, "sample", &p.sample);
                g.link(&id, &pid, EdgeKind::Accepts, prov.clone());
            }
            for t in &n.technologies {
                let tid = g.upsert_node(NodeKind::Technology, t, prov.clone());
                g.link(&id, &tid, EdgeKind::Uses, prov.clone());
            }
            if n.requires_auth {
                let auth = g.upsert_node(NodeKind::AuthMechanism, "authentication", prov.clone());
                g.link(&id, &auth, EdgeKind::Requires, prov.clone());
            }
        }
        for e in &self.edges {
            let prov = Provenance {
                source: "surface relations".into(),
                method: e.rationale.clone(),
                at: chrono::Utc::now().to_rfc3339(),
                confidence: 0.8,
            };
            g.link(&e.from, &e.to, e.kind, prov);
        }
        g
    }
}

/// Build the graph from the profiler's application profile and the raw
/// observations it was derived from. Nodes are deduplicated by
/// `(method, path template)` so the same route observed twice is one node.
pub fn build(profile: &ApplicationProfile, observations: &[Observation]) -> AttackSurfaceGraph {
    let technologies: Vec<String> = profile
        .technologies
        .iter()
        .filter(|t| t.confidence >= 0.5)
        .map(|t| t.name.clone())
        .collect();

    let mut nodes: Vec<EndpointNode> = Vec::new();
    for o in observations {
        let Some((host, path, params)) = split_url(&o.url) else {
            continue;
        };
        let template = template_of(&path);
        let method = HttpMethod::Get;
        let id = format!("{} {}", method.label(), template);
        if nodes.iter().any(|n| n.id == id) {
            continue;
        }
        let category = profile
            .endpoints
            .iter()
            .find(|e| e.url == o.url)
            .map(|e| e.category.clone())
            .unwrap_or(EndpointCategory::Unknown);
        let requires_auth = o.status == 401 || o.status == 403;
        let graphql = speaks_graphql(o, &path);
        nodes.push(EndpointNode {
            id,
            url: o.url.clone(),
            host,
            path_template: template,
            method,
            parameters: params,
            category,
            requires_auth,
            response_status: o.status,
            content_type: header(o, "content-type"),
            technologies: technologies.clone(),
            discovery_source: "crawl observation".into(),
            confidence: 0.9,
            jwt_observed: observes_jwt(o),
            graphql,
        });
    }

    let edges = relate(&nodes);
    AttackSurfaceGraph { nodes, edges }
}

fn relate(nodes: &[EndpointNode]) -> Vec<SurfaceEdge> {
    let mut edges = Vec::new();
    let mut seen: BTreeSet<(String, String, EdgeKind)> = BTreeSet::new();
    for i in 0..nodes.len() {
        for j in (i + 1)..nodes.len() {
            let (a, b) = (&nodes[i], &nodes[j]);
            let mut push = |kind: EdgeKind, rationale: String| {
                let key = (a.id.clone(), b.id.clone(), kind);
                if seen.insert(key) {
                    edges.push(SurfaceEdge {
                        from: a.id.clone(),
                        to: b.id.clone(),
                        kind,
                        rationale,
                    });
                }
            };
            if a.host == b.host {
                push(EdgeKind::SameHost, format!("both on host {}", a.host));
            }
            if a.path_template == b.path_template && a.id != b.id {
                push(
                    EdgeKind::SamePathTemplate,
                    format!("both resolve to {}", a.path_template),
                );
            }
            let shared: Vec<&str> = a
                .parameters
                .iter()
                .filter(|p| b.parameters.iter().any(|q| q.name == p.name))
                .map(|p| p.name.as_str())
                .collect();
            if !shared.is_empty() {
                push(
                    EdgeKind::SharesParameter,
                    format!("share parameter(s): {}", shared.join(", ")),
                );
            }
        }
    }
    edges
}

fn header(o: &Observation, name: &str) -> Option<String> {
    o.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

/// True when `s` has the three base64url segments of a JWT and the header
/// segment decodes to JSON carrying an `alg` field. Shape only — the token is
/// never validated or stored.
pub fn looks_like_jwt(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return false;
    }
    let b64 = parts[0].replace('-', "+").replace('_', "/");
    let padded = match b64.len() % 4 {
        2 => format!("{b64}=="),
        3 => format!("{b64}="),
        _ => b64,
    };
    let Ok(bytes) = base64_decode(&padded) else {
        return false;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return false;
    };
    text.contains("\"alg\"")
}

fn base64_decode(s: &str) -> Result<Vec<u8>, ()> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let Some(v) = TABLE.iter().position(|&t| t == c) else {
            return Err(());
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

/// A JWT was observed in the response: in a cookie, an auth header, or the body.
fn observes_jwt(o: &Observation) -> bool {
    for (k, v) in &o.headers {
        let key = k.to_ascii_lowercase();
        if (key == "set-cookie" || key == "authorization" || key == "x-auth-token")
            && v.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
                .any(looks_like_jwt)
        {
            return true;
        }
    }
    o.body
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        .any(looks_like_jwt)
}

/// The endpoint speaks GraphQL: a graphql path, a graphql content type, or a
/// body carrying a GraphQL document/schema shape.
fn speaks_graphql(o: &Observation, path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    if p.contains("graphql") || p.contains("/gql") {
        return true;
    }
    if let Some(ct) = header(o, "content-type") {
        if ct.to_ascii_lowercase().contains("application/graphql") {
            return true;
        }
    }
    let body = &o.body;
    body.contains("\"__schema\"")
        || body.contains("\"data\":{")
        || (body.contains("\"query\"") && body.contains("\"variables\""))
}

/// Split a URL into host, path and query parameters. Returns `None` when the URL
/// cannot be parsed, so a malformed observation never becomes a node.
pub fn split_url(url: &str) -> Option<(String, String, Vec<Parameter>)> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_string();
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    let mut params = Vec::new();
    for (k, v) in parsed.query_pairs() {
        params.push(Parameter {
            name: k.to_string(),
            location: ParamLocation::Query,
            value_type: ParamType::infer(&v),
            sample: v.to_string(),
        });
    }
    Some((host, path, params))
}

/// Replace numeric and UUID path segments with placeholders so
/// `/api/users/1042/profile` and `/api/users/7/profile` share a template.
pub fn template_of(path: &str) -> String {
    let parts: Vec<String> = path
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else if seg.chars().all(|c| c.is_ascii_digit()) {
                "{id}".to_string()
            } else if is_uuid(seg) {
                "{uuid}".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect();
    let joined = parts.join("/");
    if joined.is_empty() {
        "/".to_string()
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::graph::NodeKind;
    use crate::intelligence::profiler;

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

    #[test]
    fn the_surface_graph_converts_into_the_intelligence_graph() {
        let observations = vec![
            obs(
                "https://x.test/api/users?id=7",
                200,
                &[("Authorization", "Bearer x")],
                "{\"users\":[]}",
            ),
            obs(
                "https://x.test/login",
                200,
                &[],
                "<input type=\"password\">",
            ),
        ];
        let profile = profiler::profile(&observations);
        let surface = build(&profile, &observations);
        let generic = surface.to_intelligence_graph();

        let endpoints = generic.nodes_of_kind(NodeKind::Endpoint);
        assert_eq!(endpoints.len(), surface.nodes.len());
        for n in &surface.nodes {
            let node = generic
                .nodes_of_kind(NodeKind::Endpoint)
                .into_iter()
                .find(|e| e.label == n.url)
                .expect("every surface endpoint must exist in the intelligence graph");
            assert!(node.props.contains_key("category"));
            assert_eq!(
                node.props.get("requires_auth").map(|s| s.as_str()),
                Some(if n.requires_auth { "true" } else { "false" })
            );
        }
        assert!(
            !generic.edges().is_empty(),
            "parameters and technologies must appear as edges"
        );
    }

    #[test]
    fn auth_required_endpoints_link_to_an_auth_mechanism_node() {
        let observations = vec![
            obs(
                "https://x.test/api/users?id=7",
                401,
                &[("Authorization", "Bearer x")],
                "",
            ),
            obs(
                "https://x.test/login",
                200,
                &[],
                "<input type=\"password\">",
            ),
        ];
        let profile = profiler::profile(&observations);
        let surface = build(&profile, &observations);
        let generic = surface.to_intelligence_graph();
        let auth_nodes = generic.nodes_of_kind(NodeKind::AuthMechanism);
        assert_eq!(
            auth_nodes.len(),
            1,
            "the 401 endpoint requires authentication"
        );
        assert!(
            generic
                .edges()
                .iter()
                .any(|e| e.kind == crate::intelligence::graph::EdgeKind::Requires),
            "a Requires edge must connect the protected endpoint"
        );
        let open = generic
            .nodes_of_kind(NodeKind::Endpoint)
            .into_iter()
            .find(|e| e.label.contains("/login"))
            .unwrap();
        assert_eq!(
            open.props.get("requires_auth").map(|s| s.as_str()),
            Some("false")
        );
    }

    #[test]
    fn numeric_and_uuid_paths_share_a_template() {
        assert_eq!(
            template_of("/api/users/1042/profile"),
            "/api/users/{id}/profile"
        );
        assert_eq!(
            template_of("/api/users/7/profile"),
            "/api/users/{id}/profile"
        );
        assert_eq!(
            template_of("/api/x/123e4567-e89b-12d3-a456-426614174000"),
            "/api/x/{uuid}"
        );
    }

    #[test]
    fn parameter_types_are_inferred_deterministically() {
        assert_eq!(ParamType::infer("1042"), ParamType::Numeric);
        assert_eq!(
            ParamType::infer("123e4567-e89b-12d3-a456-426614174000"),
            ParamType::Uuid
        );
        assert_eq!(ParamType::infer("true"), ParamType::Boolean);
        assert_eq!(ParamType::infer("hello"), ParamType::String);
        assert_eq!(ParamType::infer(""), ParamType::Empty);
    }

    #[test]
    fn duplicate_routes_collapse_to_one_node() {
        let observations = vec![
            obs("https://app.test/api/orders?id=1", 200, &[], ""),
            obs("https://app.test/api/orders?id=2", 200, &[], ""),
        ];
        let profile = profiler::profile(&observations);
        let graph = build(&profile, &observations);
        assert_eq!(graph.nodes.len(), 1, "same template must dedupe");
        assert_eq!(graph.nodes[0].parameters[0].value_type, ParamType::Numeric);
    }

    #[test]
    fn auth_is_inferred_from_status_and_edges_are_recorded() {
        let observations = vec![
            obs("https://app.test/api/users/1", 401, &[], ""),
            obs("https://app.test/api/users/2", 401, &[], ""),
            obs("https://app.test/api/orders?id=5", 200, &[], ""),
        ];
        let profile = profiler::profile(&observations);
        let graph = build(&profile, &observations);
        assert!(graph
            .nodes
            .iter()
            .all(|n| n.requires_auth == (n.response_status == 401)));
        assert!(
            graph.edges.iter().any(|e| e.kind == EdgeKind::SameHost),
            "same-host edge expected"
        );
    }

    #[test]
    fn malformed_urls_are_skipped_not_fabricated() {
        let observations = vec![obs("not a url", 200, &[], "")];
        let profile = profiler::profile(&observations);
        let graph = build(&profile, &observations);
        assert!(graph.nodes.is_empty());
    }

    #[test]
    fn neighbours_are_reachable_from_a_node() {
        let observations = vec![
            obs("https://app.test/a?id=1", 200, &[], ""),
            obs("https://app.test/b?id=2", 200, &[], ""),
        ];
        let profile = profiler::profile(&observations);
        let graph = build(&profile, &observations);
        let id = graph.nodes[0].id.clone();
        assert!(!graph.neighbours(&id).is_empty());
    }

    #[test]
    fn jwt_shape_is_recognised_and_junk_is_not() {
        // {"alg":"HS256","typ":"JWT"} base64url
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln";
        assert!(looks_like_jwt(jwt));
        assert!(!looks_like_jwt("not.a.jwt"));
        assert!(!looks_like_jwt("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!looks_like_jwt(""));
    }

    #[test]
    fn jwt_in_a_cookie_marks_the_node() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln";
        let cookie = format!("token={jwt}; Path=/; HttpOnly");
        let observations = vec![obs(
            "https://app.test/api/me",
            200,
            &[("Set-Cookie", cookie.as_str())],
            "",
        )];
        let profile = profiler::profile(&observations);
        let graph = build(&profile, &observations);
        assert!(graph.nodes[0].jwt_observed);
    }

    #[test]
    fn graphql_is_detected_by_path_and_body() {
        let observations = vec![
            obs("https://app.test/graphql", 200, &[], ""),
            obs(
                "https://app.test/api",
                200,
                &[],
                "{\"__schema\":{\"types\":[]}}",
            ),
            obs("https://app.test/plain", 200, &[], "{\"ok\":true}"),
        ];
        let profile = profiler::profile(&observations);
        let graph = build(&profile, &observations);
        let by_path = graph
            .nodes
            .iter()
            .find(|n| n.path_template == "/graphql")
            .unwrap();
        assert!(by_path.graphql);
        let by_body = graph
            .nodes
            .iter()
            .find(|n| n.path_template == "/api")
            .unwrap();
        assert!(by_body.graphql);
        let plain = graph
            .nodes
            .iter()
            .find(|n| n.path_template == "/plain")
            .unwrap();
        assert!(!plain.graphql);
    }
}
