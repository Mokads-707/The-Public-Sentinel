use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Application,
    Endpoint,
    Technology,
    Parameter,
    Service,
    AuthMechanism,
    Finding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Contains,
    Exposes,
    Accepts,
    Requires,
    Uses,
    Returns,
    InteractsWith,
    Indicates,
    SameHost,
    SamePathTemplate,
    SharesParameter,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Provenance {
    pub source: String,
    pub method: String,
    pub at: String,
    pub confidence: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    pub props: BTreeMap<String, String>,
    pub provenance: Vec<Provenance>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub provenance: Vec<Provenance>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Graph {
    nodes: BTreeMap<String, Node>,
    edges: Vec<Edge>,
}

fn node_id(kind: NodeKind, label: &str) -> String {
    let kind = serde_json::to_string(&kind).unwrap_or_else(|_| "\"node\"".into());
    format!("{}:{label}", kind.trim_matches('"'))
}

impl Graph {
    pub fn upsert_node(&mut self, kind: NodeKind, label: &str, provenance: Provenance) -> String {
        let id = node_id(kind, label);
        match self.nodes.get_mut(&id) {
            Some(node) => {
                if !node.provenance.contains(&provenance) {
                    node.provenance.push(provenance);
                }
            }
            None => {
                self.nodes.insert(
                    id.clone(),
                    Node {
                        id: id.clone(),
                        kind,
                        label: label.to_string(),
                        props: BTreeMap::new(),
                        provenance: vec![provenance],
                    },
                );
            }
        }
        id
    }

    pub fn set_prop(&mut self, node_id: &str, key: &str, value: &str) {
        if let Some(node) = self.nodes.get_mut(node_id) {
            node.props.insert(key.to_string(), value.to_string());
        }
    }

    pub fn link(&mut self, from: &str, to: &str, kind: EdgeKind, provenance: Provenance) {
        let exists = self
            .edges
            .iter()
            .any(|e| e.from == from && e.to == to && e.kind == kind);
        if !exists {
            self.edges.push(Edge {
                from: from.to_string(),
                to: to.to_string(),
                kind,
                provenance: vec![provenance],
            });
        }
    }

    pub fn node(&self, node_id: &str) -> Option<&Node> {
        self.nodes.get(node_id)
    }

    pub fn nodes_of_kind(&self, kind: NodeKind) -> Vec<&Node> {
        self.nodes.values().filter(|n| n.kind == kind).collect()
    }

    pub fn neighbors(&self, node_id: &str) -> Vec<(&Node, &EdgeKind)> {
        let mut out = Vec::new();
        for e in &self.edges {
            if e.from == node_id {
                if let Some(n) = self.nodes.get(&e.to) {
                    out.push((n, &e.kind));
                }
            }
            if e.to == node_id {
                if let Some(n) = self.nodes.get(&e.from) {
                    out.push((n, &e.kind));
                }
            }
        }
        out
    }

    pub fn edges(&self) -> &[Edge] {
        &self.edges
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".into())
    }

    pub fn from_json(text: &str) -> Graph {
        serde_json::from_str(text).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prov() -> Provenance {
        Provenance {
            source: "https://x.test/".to_string(),
            method: "http observation".to_string(),
            at: "2026-12-09T00:00:00Z".to_string(),
            confidence: 0.9,
        }
    }

    #[test]
    fn nodes_dedupe_by_kind_and_label_and_stack_provenance() {
        let mut g = Graph::default();
        let tech = g.upsert_node(NodeKind::Technology, "React", prov());
        let tech2 = g.upsert_node(NodeKind::Technology, "React", prov());
        assert_eq!(tech, tech2);
        assert_eq!(g.nodes_of_kind(NodeKind::Technology).len(), 1);
        assert_eq!(
            g.node(&tech).unwrap().provenance.len(),
            1,
            "identical provenance is not duplicated"
        );
    }

    #[test]
    fn edges_dedupe_and_neighbors_resolve_both_directions() {
        let mut g = Graph::default();
        let app = g.upsert_node(NodeKind::Application, "x.test", prov());
        let tech = g.upsert_node(NodeKind::Technology, "React", prov());
        g.link(&app, &tech, EdgeKind::Uses, prov());
        g.link(&app, &tech, EdgeKind::Uses, prov());
        assert_eq!(g.edges().len(), 1);
        let neighbors = g.neighbors(&app);
        assert_eq!(neighbors.len(), 1);
        let reverse = g.neighbors(&tech);
        assert_eq!(reverse.len(), 1, "the graph is readable from either end");
    }

    #[test]
    fn props_update_existing_nodes() {
        let mut g = Graph::default();
        let ep = g.upsert_node(NodeKind::Endpoint, "/api/users", prov());
        g.set_prop(&ep, "auth", "required");
        assert_eq!(
            g.node(&ep).unwrap().props.get("auth").map(|s| s.as_str()),
            Some("required")
        );
    }

    #[test]
    fn the_graph_round_trips_through_json() {
        let mut g = Graph::default();
        let app = g.upsert_node(NodeKind::Application, "x.test", prov());
        let tech = g.upsert_node(NodeKind::Technology, "React", prov());
        g.link(&app, &tech, EdgeKind::Uses, prov());
        let restored = Graph::from_json(&g.to_json());
        assert_eq!(restored, g);
    }

    #[test]
    fn a_corrupted_persistence_file_degrades_to_an_empty_graph() {
        assert_eq!(Graph::from_json("garbage"), Graph::default());
    }

    #[test]
    fn kind_queries_partition_the_graph() {
        let mut g = Graph::default();
        g.upsert_node(NodeKind::Endpoint, "/login", prov());
        g.upsert_node(NodeKind::Endpoint, "/api/users", prov());
        g.upsert_node(NodeKind::Technology, "React", prov());
        assert_eq!(g.nodes_of_kind(NodeKind::Endpoint).len(), 2);
        assert_eq!(g.nodes_of_kind(NodeKind::Technology).len(), 1);
    }
}
