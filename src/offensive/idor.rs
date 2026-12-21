//! Autonomous IDOR validation loop (directive §5 example, §2 Phase 4).
//!
//! This is a real execution system, not a model narrating actions. It:
//!   1. gates the operation through [`SafetyPolicy`] (Class A only),
//!   2. refuses any URL outside the caller-supplied scope predicate,
//!   3. establishes a baseline with the *owner* account,
//!   4. re-requests the same resource with a *second* account,
//!   5. repeats the second request once to test reproducibility,
//!   6. derives confidence from observed facts via [`ExploitConfidence`].
//!
//! It confirms only when a second account actually receives a different, non-empty
//! body with a 200 — never because a payload was sent or a status looked odd. A
//! 401/403 for the second account is treated as correct access control.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::network::client::HttpClient;
use crate::network::models::HttpBody;
use crate::network::request_builder::RequestBuilder;
use crate::offensive::confidence::{EvidenceFacts, ExploitConfidence};
use crate::offensive::safety::SafetyPolicy;

const OPERATION: &str = "authz_check_owned_resource";

/// A resource request to validate, with both accounts' headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdorPlan {
    pub hypothesis_id: String,
    pub url: String,
    pub method: String,
    /// Headers authenticating as the resource owner (account A).
    pub owner_headers: Vec<(String, String)>,
    /// Headers authenticating as a different, authorized test account (account B).
    pub other_headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub status: u16,
    pub body_len: usize,
    pub body_hash: String,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationOutcome {
    pub hypothesis_id: String,
    pub executed: bool,
    pub facts: EvidenceFacts,
    pub confidence: ExploitConfidence,
    pub baseline: Option<Snapshot>,
    pub other: Option<Snapshot>,
    pub requests_sent: usize,
    pub notes: Vec<String>,
}

impl ValidationOutcome {
    fn refused(hypothesis_id: &str, note: String) -> Self {
        Self {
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
}

/// Pure decision core.
///
/// IDOR proof is not a body *difference*: it is the second account receiving the
/// **owner's** record for the owner's resource URL. So unauthorized access is
/// demonstrated when the second account gets a `200` with a non-empty body whose
/// hash equals the owner's baseline. A different body is inconclusive — it could
/// be the second account's own record — and is never treated as proof. A refusal
/// (`401`/`403`) means access control held.
pub fn assess(
    baseline: Option<&Snapshot>,
    other: Option<&Snapshot>,
    reproduced: bool,
) -> (EvidenceFacts, ExploitConfidence) {
    let baseline_established = baseline
        .map(|b| b.status == 200 && b.body_len > 0)
        .unwrap_or(false);

    let unauthorized_access = match (baseline, other) {
        (Some(b), Some(o)) => {
            baseline_established && o.status == 200 && o.body_len > 0 && o.body_hash == b.body_hash
        }
        _ => false,
    };

    let facts = EvidenceFacts {
        baseline_established,
        positive_differential: unauthorized_access,
        reproduced: unauthorized_access && reproduced,
        safely_testable: true,
        informational_only: false,
    };
    let confidence = ExploitConfidence::from_evidence(facts);
    (facts, confidence)
}

/// Execute the validation loop. Every network call goes through the shared
/// [`HttpClient`]; the scope predicate is checked before anything is sent.
pub async fn run(
    client: &HttpClient,
    policy: &SafetyPolicy,
    in_scope: impl Fn(&str) -> bool,
    plan: &IdorPlan,
) -> ValidationOutcome {
    let gate = policy.evaluate(OPERATION);
    if !gate.allowed {
        return ValidationOutcome::refused(
            &plan.hypothesis_id,
            format!("operation not permitted autonomously: {}", gate.reason),
        );
    }
    if !in_scope(&plan.url) {
        return ValidationOutcome::refused(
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
            notes.push(format!("baseline request failed: {e}"));
            None
        }
    };

    let other = match fetch(client, plan, &plan.other_headers).await {
        Ok(s) => {
            sent += 1;
            Some(s)
        }
        Err(e) => {
            notes.push(format!("second-account request failed: {e}"));
            None
        }
    };

    if let Some(o) = &other {
        if o.status == 401 || o.status == 403 {
            notes.push(format!(
                "second account was refused with {}; access control held",
                o.status
            ));
        }
    }

    let (facts, _) = assess(baseline.as_ref(), other.as_ref(), false);

    // Reproduce only when a differential was seen; a second identical read is
    // what separates High Confidence from Confirmed.
    let mut reproduced = false;
    if facts.positive_differential {
        match fetch(client, plan, &plan.other_headers).await {
            Ok(s) => {
                sent += 1;
                if let Some(first) = &other {
                    reproduced = s.status == 200 && s.body_hash == first.body_hash;
                }
            }
            Err(e) => notes.push(format!("reproduction request failed: {e}")),
        }
    }

    let (facts, confidence) = assess(baseline.as_ref(), other.as_ref(), reproduced);
    if confidence.is_confirmed() {
        notes.push("second account received the owner's record on two independent reads".into());
    }

    ValidationOutcome {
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
    plan: &IdorPlan,
    headers: &[(String, String)],
) -> Result<Snapshot, String> {
    let mut builder = RequestBuilder::new(&plan.method, &plan.url);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let request = builder.build();
    let response = client.execute(request).await.map_err(|e| e.to_string())?;
    let body = body_text(&response.body);
    let content_type = response
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.clone());
    Ok(Snapshot {
        status: response.status_code,
        body_len: body.len(),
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

    fn snap(status: u16, body: &str) -> Snapshot {
        Snapshot {
            status,
            body_len: body.len(),
            body_hash: hash(body),
            content_type: Some("application/json".into()),
        }
    }

    #[test]
    fn a_different_body_is_inconclusive_not_proof() {
        // The second account may simply be reading its own record.
        let b = snap(200, "{\"id\":1,\"owner\":\"alice\"}");
        let o = snap(200, "{\"id\":1,\"owner\":\"bob\"}");
        let (facts, c) = assess(Some(&b), Some(&o), true);
        assert!(!facts.positive_differential);
        assert_eq!(c, ExploitConfidence::Potential);
    }

    #[test]
    fn a_refusal_is_not_a_vulnerability() {
        let b = snap(200, "{\"id\":1}");
        let o = snap(403, "{\"error\":\"forbidden\"}");
        let (_, c) = assess(Some(&b), Some(&o), true);
        assert_eq!(c, ExploitConfidence::Potential);
    }

    #[test]
    fn owner_record_without_reproduction_is_high_confidence() {
        let b = snap(200, "{\"id\":1,\"owner\":\"alice\"}");
        let o = snap(200, "{\"id\":1,\"owner\":\"alice\"}");
        let (facts, c) = assess(Some(&b), Some(&o), false);
        assert!(facts.positive_differential);
        assert_eq!(c, ExploitConfidence::HighConfidence);
        assert!(!c.is_confirmed());
    }

    #[test]
    fn owner_record_reproduced_is_confirmed() {
        let b = snap(200, "{\"id\":1,\"owner\":\"alice\"}");
        let o = snap(200, "{\"id\":1,\"owner\":\"alice\"}");
        let (facts, c) = assess(Some(&b), Some(&o), true);
        assert!(facts.positive_differential && facts.reproduced);
        assert!(c.is_confirmed());
    }

    #[test]
    fn no_baseline_is_only_potential() {
        let o = snap(200, "{\"id\":1}");
        let (_, c) = assess(None, Some(&o), true);
        assert_eq!(c, ExploitConfidence::Potential);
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
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    hits.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = if req.contains("x-account: b") && !vulnerable {
                        ("403 Forbidden", "{\"error\":\"forbidden\"}")
                    } else {
                        (
                            "200 OK",
                            "{\"id\":1042,\"owner\":\"alice\",\"secret\":\"alpha\"}",
                        )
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

    fn plan_for(url: &str) -> IdorPlan {
        IdorPlan {
            hypothesis_id: "idor-test".into(),
            url: url.into(),
            method: "GET".into(),
            owner_headers: vec![("X-Account".into(), "A".into())],
            other_headers: vec![("X-Account".into(), "B".into())],
        }
    }

    #[tokio::test]
    async fn end_to_end_confirms_a_real_idor() {
        let hits = Arc::new(AtomicUsize::new(0));
        let base = spawn_server(true, hits.clone()).await;
        let client = HttpClient::new(HttpClientConfig::default()).unwrap();
        let out = run(
            &client,
            &SafetyPolicy::default(),
            |u| u.starts_with(&base),
            &plan_for(&format!("{base}/api/users/1042/profile")),
        )
        .await;
        assert!(out.executed);
        assert_eq!(
            out.requests_sent, 3,
            "baseline + second account + reproduction"
        );
        assert!(out.confidence.is_confirmed(), "notes: {:?}", out.notes);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn end_to_end_does_not_confirm_when_access_is_refused() {
        let hits = Arc::new(AtomicUsize::new(0));
        let base = spawn_server(false, hits.clone()).await;
        let client = HttpClient::new(HttpClientConfig::default()).unwrap();
        let out = run(
            &client,
            &SafetyPolicy::default(),
            |u| u.starts_with(&base),
            &plan_for(&format!("{base}/api/users/1042/profile")),
        )
        .await;
        assert!(out.executed);
        assert!(!out.confidence.is_confirmed());
        assert_eq!(out.confidence, ExploitConfidence::Potential);
        assert_eq!(out.requests_sent, 2, "no reproduction after a refusal");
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
            &plan_for(&format!("{base}/api/users/1")),
        )
        .await;
        assert!(!out.executed);
        assert_eq!(out.requests_sent, 0);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }
}
