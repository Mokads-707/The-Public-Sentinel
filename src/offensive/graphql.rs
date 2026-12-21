//! GraphQL authorization probe (directive §3, §2 Phase 4).
//!
//! Queries an object owned by account A using account B's credentials. The proof
//! is the same shape as IDOR — B receives A's object — so this reuses
//! [`crate::offensive::idor::assess`] rather than duplicating the decision rules.
//!
//! GraphQL returns `200` for both success and authorization errors, so a status
//! code proves nothing here. The probe therefore requires a non-empty `data`
//! object with no `errors` array before it counts as an accepted read.

use serde::{Deserialize, Serialize};

use crate::network::client::HttpClient;
use crate::network::models::HttpBody;
use crate::network::request_builder::RequestBuilder;
use crate::offensive::confidence::{EvidenceFacts, ExploitConfidence};
use crate::offensive::idor::{self, Snapshot};
use crate::offensive::safety::SafetyPolicy;

const OPERATION: &str = "graphql_authz_probe";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphqlPlan {
    pub hypothesis_id: String,
    pub url: String,
    /// Headers authenticating as the object owner (account A).
    pub owner_headers: Vec<(String, String)>,
    /// Headers authenticating as a different authorized account (account B).
    pub other_headers: Vec<(String, String)>,
    /// The GraphQL document, e.g. `{ basket(id: 1) { id quantity } }`.
    pub query: String,
    /// Optional variables object.
    pub variables: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphqlOutcome {
    pub hypothesis_id: String,
    pub executed: bool,
    pub facts: EvidenceFacts,
    pub confidence: ExploitConfidence,
    pub baseline: Option<Snapshot>,
    pub other: Option<Snapshot>,
    pub requests_sent: usize,
    pub notes: Vec<String>,
}

fn refused(hypothesis_id: &str, note: String) -> GraphqlOutcome {
    GraphqlOutcome {
        hypothesis_id: hypothesis_id.to_string(),
        executed: false,
        facts: EvidenceFacts::default(),
        confidence: ExploitConfidence::NeedsManualVerification,
        baseline: None,
        other: None,
        requests_sent: 0,
        notes: vec![note],
    }
}

/// A GraphQL response counts as a successful read only when it carries a
/// non-empty `data` object and no `errors`.
pub fn is_successful_read(body: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let has_errors = v
        .get("errors")
        .and_then(|e| e.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if has_errors {
        return false;
    }
    v.get("data")
        .and_then(|d| d.as_object())
        .map(|o| !o.is_empty())
        .unwrap_or(false)
}

/// Execute the probe. Scope is checked before anything is sent.
pub async fn run(
    client: &HttpClient,
    policy: &SafetyPolicy,
    in_scope: impl Fn(&str) -> bool,
    plan: &GraphqlPlan,
) -> GraphqlOutcome {
    let gate = policy.evaluate(OPERATION);
    if !gate.allowed {
        return refused(
            &plan.hypothesis_id,
            format!("operation not permitted autonomously: {}", gate.reason),
        );
    }
    if !in_scope(&plan.url) {
        return refused(
            &plan.hypothesis_id,
            "target is outside the authorized scope; nothing was sent".into(),
        );
    }

    let mut notes = Vec::new();
    let mut sent = 0usize;

    let baseline = match fetch(client, plan, &plan.owner_headers).await {
        Ok(s) => {
            sent += 1;
            Some(s)
        }
        Err(e) => {
            notes.push(format!("owner query failed: {e}"));
            None
        }
    };

    let other = match fetch(client, plan, &plan.other_headers).await {
        Ok(s) => {
            sent += 1;
            Some(s)
        }
        Err(e) => {
            notes.push(format!("second-account query failed: {e}"));
            None
        }
    };

    let (facts, _) = idor::assess(baseline.as_ref(), other.as_ref(), false);
    let mut reproduced = false;
    if facts.positive_differential {
        if let Ok(s) = fetch(client, plan, &plan.other_headers).await {
            sent += 1;
            if let Some(first) = &other {
                reproduced = s.status == 200 && s.body_hash == first.body_hash;
            }
        }
    }

    let (facts, confidence) = idor::assess(baseline.as_ref(), other.as_ref(), reproduced);
    if confidence.is_confirmed() {
        notes.push("second account received the owner's GraphQL object twice".into());
    }

    GraphqlOutcome {
        hypothesis_id: plan.hypothesis_id.clone(),
        executed: true,
        facts,
        confidence,
        baseline,
        other,
        requests_sent: sent,
        notes,
    }
}

async fn fetch(
    client: &HttpClient,
    plan: &GraphqlPlan,
    headers: &[(String, String)],
) -> Result<Snapshot, String> {
    let mut payload = serde_json::json!({ "query": plan.query });
    if let Some(v) = &plan.variables {
        payload["variables"] = v.clone();
    }
    let mut builder = RequestBuilder::post(&plan.url)
        .header("Content-Type", "application/json")
        .json_body(&payload)
        .map_err(|e| e.to_string())?;
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let response = client
        .execute(builder.build())
        .await
        .map_err(|e| e.to_string())?;
    let body = body_text(&response.body);
    let content_type = response
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.clone());
    let effective_len = if is_successful_read(&body) {
        body.len()
    } else {
        0
    };
    Ok(Snapshot {
        status: response.status_code,
        body_len: effective_len,
        body_hash: hash(&body),
        content_type,
    })
}

fn body_text(body: &HttpBody) -> String {
    match body {
        HttpBody::Text(s) => s.clone(),
        HttpBody::Bytes(v) => String::from_utf8_lossy(v).to_string(),
        HttpBody::Json(v) => v.to_string(),
        HttpBody::Empty => String::new(),
    }
}

fn hash(body: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(body.as_bytes());
    format!("{:x}", h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn data_without_errors_is_a_successful_read() {
        assert!(is_successful_read(r#"{"data":{"basket":{"id":1}}}"#));
        assert!(!is_successful_read(
            r#"{"data":null,"errors":[{"message":"denied"}]}"#
        ));
        assert!(!is_successful_read(r#"{"data":{}}"#));
        assert!(!is_successful_read("not json"));
    }

    async fn spawn_server(vulnerable: bool, hits: Arc<AtomicUsize>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let hits = hits.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    hits.fetch_add(1, Ordering::SeqCst);
                    let is_other = req.contains("x-account: b");
                    let (status, body) = if is_other && !vulnerable {
                        (
                            "200 OK",
                            r#"{"data":null,"errors":[{"message":"forbidden"}]}"#,
                        )
                    } else {
                        ("200 OK", r#"{"data":{"basket":{"id":1,"owner":"alice"}}}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{}", addr)
    }

    fn plan(url: &str) -> GraphqlPlan {
        GraphqlPlan {
            hypothesis_id: "gql-test".into(),
            url: url.into(),
            owner_headers: vec![("X-Account".into(), "A".into())],
            other_headers: vec![("X-Account".into(), "B".into())],
            query: "{ basket(id: 1) { id owner } }".into(),
            variables: None,
        }
    }

    #[tokio::test]
    async fn end_to_end_confirms_when_other_account_reads_the_object() {
        let hits = Arc::new(AtomicUsize::new(0));
        let base = spawn_server(true, hits.clone()).await;
        let client = HttpClient::new(HttpClientConfig::default()).unwrap();
        let out = run(
            &client,
            &SafetyPolicy::default(),
            |u| u.starts_with(&base),
            &plan(&format!("{base}/graphql")),
        )
        .await;
        assert!(out.executed);
        assert_eq!(out.requests_sent, 3);
        assert!(out.confidence.is_confirmed(), "notes: {:?}", out.notes);
    }

    #[tokio::test]
    async fn end_to_end_does_not_confirm_on_a_graphql_error() {
        let hits = Arc::new(AtomicUsize::new(0));
        let base = spawn_server(false, hits.clone()).await;
        let client = HttpClient::new(HttpClientConfig::default()).unwrap();
        let out = run(
            &client,
            &SafetyPolicy::default(),
            |u| u.starts_with(&base),
            &plan(&format!("{base}/graphql")),
        )
        .await;
        assert!(out.executed);
        assert!(!out.confidence.is_confirmed());
        assert_eq!(out.confidence, ExploitConfidence::Potential);
    }

    #[tokio::test]
    async fn out_of_scope_sends_nothing() {
        let hits = Arc::new(AtomicUsize::new(0));
        let base = spawn_server(true, hits.clone()).await;
        let client = HttpClient::new(HttpClientConfig::default()).unwrap();
        let out = run(
            &client,
            &SafetyPolicy::default(),
            |_| false,
            &plan(&format!("{base}/graphql")),
        )
        .await;
        assert!(!out.executed);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }
}
