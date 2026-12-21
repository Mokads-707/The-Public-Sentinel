//! Autonomous IDOR validation as a Tauri command (directive §2 Phase 4, §5).
//!
//! The command is a thin adapter: it resolves the project scope, builds the
//! shared HTTP client, delegates the whole decision to
//! [`sentinel::offensive::idor::run`], then persists a finding only when the
//! evidence actually supports one. It never invents a result: a refused or
//! inconclusive run returns the outcome with `confirmed: false` and writes no
//! finding.

use tauri::{Emitter, State};
use uuid::Uuid;

use sentinel::models::finding::{Finding, FindingStatus, Severity};
use sentinel::network::client::HttpClient;
use sentinel::offensive::confidence::ExploitConfidence;
use sentinel::offensive::idor::{self, IdorPlan};
use sentinel::offensive::safety::SafetyPolicy;

use super::{http_client_config, ProxyState};

/// What the UI receives. Mirrors the validation outcome plus the finding id when
/// one was persisted.
#[derive(serde::Serialize, Clone)]
pub struct IdorValidationView {
    pub hypothesis_id: String,
    pub executed: bool,
    pub confirmed: bool,
    pub confidence: String,
    pub requests_sent: usize,
    pub baseline_status: Option<u16>,
    pub other_status: Option<u16>,
    pub notes: Vec<String>,
    pub finding_id: Option<String>,
}

#[tauri::command]
pub async fn validate_idor(
    app: tauri::AppHandle,
    proxy: State<'_, ProxyState>,
    assessment_id: String,
    plan: IdorPlan,
) -> Result<IdorValidationView, String> {
    let aid = Uuid::parse_str(&assessment_id).map_err(|e| format!("bad assessment id: {e}"))?;

    let project_target = {
        let db = proxy.db.lock().unwrap();
        let list = db.list_assessments().map_err(|e| e.to_string())?;
        list.iter()
            .find(|a| a.id == aid)
            .map(|a| a.target.clone())
            .ok_or_else(|| "assessment not found".to_string())?
    };

    if !sentinel::scope::project::url_in_scope(&plan.url, &project_target) {
        return Err(format!(
            "{} is outside this project's scope ({project_target}); nothing was sent",
            plan.url
        ));
    }

    let client = HttpClient::new(http_client_config(&proxy)).map_err(|e| e.to_string())?;
    let policy = SafetyPolicy::default();
    let scope_target = project_target.clone();
    let outcome = idor::run(
        &client,
        &policy,
        |u| sentinel::scope::project::url_in_scope(u, &scope_target),
        &plan,
    )
    .await;

    let confirmed = outcome.confidence.is_confirmed();
    let mut finding_id = None;

    if confirmed || outcome.confidence == ExploitConfidence::HighConfidence {
        let severity = if confirmed { Severity::High } else { Severity::Medium };
        let title = format!("IDOR on {}", plan.url);
        let description = format!(
            "A second authorized account received the owner's record for {}. \
             Baseline status {}, second-account status {}.",
            plan.url,
            outcome.baseline.as_ref().map(|s| s.status).unwrap_or(0),
            outcome.other.as_ref().map(|s| s.status).unwrap_or(0),
        );
        let row = Finding {
            id: Uuid::new_v4(),
            assessment_id: aid,
            task_id: Uuid::nil(),
            title: title.clone(),
            description,
            severity,
            confidence: outcome.confidence.to_finding_confidence(),
            status: FindingStatus::Draft,
            impact: "An authenticated user can read another user's object by changing an identifier."
                .into(),
            recommendation: "Authorize every object read against the requesting principal, not just authentication."
                .into(),
            references: "CWE-639".into(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let record = serde_json::json!({
            "technique": "IDOR validation",
            "parameter": plan.url,
            "payload": "",
            "endpoint": plan.url,
            "baseline": outcome.baseline.as_ref().map(|s| format!("status {} · {} bytes", s.status, s.body_len)),
            "observed": outcome.other.as_ref().map(|s| format!("status {} · {} bytes", s.status, s.body_len)),
            "delta": if confirmed { "second account received the owner's record" } else { "owner record not reproduced" },
            "reproduction": format!("{} request(s) sent within scope", outcome.requests_sent),
            "idor": {
                "confirmed": confirmed,
                "confidence": outcome.confidence.label(),
                "requests_sent": outcome.requests_sent,
                "baseline_status": outcome.baseline.as_ref().map(|s| s.status),
                "other_status": outcome.other.as_ref().map(|s| s.status),
                "notes": outcome.notes,
            }
        })
        .to_string();
        {
            let db = proxy.db.lock().unwrap();
            db.insert_finding(&row).map_err(|e| e.to_string())?;
            db.save_finding_record(&row.id, &record)
                .map_err(|e| e.to_string())?;
            if confirmed {
                let _ = db.insert_learning_feedback(&sentinel::learning::FeedbackEvent {
                    id: Uuid::new_v4().to_string(),
                    rule_id: "AUTHZ-IDOR".to_string(),
                    category: "Broken access control".to_string(),
                    endpoint: plan.url.clone(),
                    parameter: "".to_string(),
                    verdict: sentinel::learning::Verdict::Confirmed,
                    source: "gate".to_string(),
                    rule_version: sentinel::learning::DATASET_VERSION.to_string(),
                    recorded_at: chrono::Utc::now().to_rfc3339(),
                });
            }
        }
        finding_id = Some(row.id.to_string());
        let _ = app.emit("idor-validated", &title);
    }

    Ok(IdorValidationView {
        hypothesis_id: outcome.hypothesis_id,
        executed: outcome.executed,
        confirmed,
        confidence: outcome.confidence.label().to_string(),
        requests_sent: outcome.requests_sent,
        baseline_status: outcome.baseline.as_ref().map(|s| s.status),
        other_status: outcome.other.as_ref().map(|s| s.status),
        notes: outcome.notes,
        finding_id,
    })
}

#[derive(serde::Serialize, Clone)]
pub struct JwtTestView {
    pub test: String,
    pub accepted: bool,
    pub status: u16,
    pub note: String,
}

#[derive(serde::Serialize, Clone)]
pub struct JwtValidationView {
    pub hypothesis_id: String,
    pub executed: bool,
    pub confirmed: bool,
    pub confidence: String,
    pub requests_sent: usize,
    pub baseline_status: Option<u16>,
    pub results: Vec<JwtTestView>,
    pub notes: Vec<String>,
    pub finding_id: Option<String>,
}

fn assessment_target(proxy: &ProxyState, aid: Uuid) -> Result<String, String> {
    let db = proxy.db.lock().unwrap();
    let list = db.list_assessments().map_err(|e| e.to_string())?;
    list.iter()
        .find(|a| a.id == aid)
        .map(|a| a.target.clone())
        .ok_or_else(|| "assessment not found".to_string())
}

#[tauri::command]
pub async fn validate_jwt(
    app: tauri::AppHandle,
    proxy: State<'_, ProxyState>,
    assessment_id: String,
    plan: sentinel::offensive::jwt::JwtPlan,
) -> Result<JwtValidationView, String> {
    let aid = Uuid::parse_str(&assessment_id).map_err(|e| format!("bad assessment id: {e}"))?;
    let project_target = assessment_target(&proxy, aid)?;

    if !sentinel::scope::project::url_in_scope(&plan.url, &project_target) {
        return Err(format!(
            "{} is outside this project's scope ({project_target}); nothing was sent",
            plan.url
        ));
    }

    let client = HttpClient::new(http_client_config(&proxy)).map_err(|e| e.to_string())?;
    let policy = SafetyPolicy::default();
    let scope_target = project_target.clone();
    let outcome = sentinel::offensive::jwt::run(
        &client,
        &policy,
        |u| sentinel::scope::project::url_in_scope(u, &scope_target),
        &plan,
        chrono::Utc::now().timestamp(),
    )
    .await;

    let confirmed = outcome.confidence.is_confirmed();
    let mut finding_id = None;

    if confirmed || outcome.confidence == ExploitConfidence::HighConfidence {
        let accepted: Vec<String> = outcome
            .results
            .iter()
            .filter(|r| r.accepted)
            .map(|r| r.test.label().to_string())
            .collect();
        let severity = if confirmed { Severity::Critical } else { Severity::High };
        let title = format!("JWT weakness on {}", plan.url);
        let description = format!(
            "The endpoint accepted a forged token: {}.",
            accepted.join(", ")
        );
        let row = Finding {
            id: Uuid::new_v4(),
            assessment_id: aid,
            task_id: Uuid::nil(),
            title: title.clone(),
            description,
            severity,
            confidence: outcome.confidence.to_finding_confidence(),
            status: FindingStatus::Draft,
            impact: "A forged or expired token is trusted, so authentication can be bypassed."
                .into(),
            recommendation: "Pin the accepted algorithm, verify the signature, and enforce exp/nbf."
                .into(),
            references: "CWE-347".into(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let record = serde_json::json!({
            "technique": "JWT validation",
            "parameter": plan.header_name,
            "payload": "",
            "endpoint": plan.url,
            "baseline": outcome.baseline.as_ref().map(|s| format!("status {} · {} bytes", s.status, s.body_len)),
            "observed": accepted.join(", "),
            "delta": if confirmed { "forged token accepted on two requests" } else { "forged token accepted once" },
            "reproduction": format!("{} request(s) sent within scope", outcome.requests_sent),
            "jwt": {
                "confirmed": confirmed,
                "confidence": outcome.confidence.label(),
                "requests_sent": outcome.requests_sent,
                "baseline_status": outcome.baseline.as_ref().map(|s| s.status),
                "results": outcome.results,
                "notes": outcome.notes,
            }
        })
        .to_string();
        {
            let db = proxy.db.lock().unwrap();
            db.insert_finding(&row).map_err(|e| e.to_string())?;
            db.save_finding_record(&row.id, &record)
                .map_err(|e| e.to_string())?;
        }
        finding_id = Some(row.id.to_string());
        let _ = app.emit("jwt-validated", &title);
    }

    Ok(JwtValidationView {
        hypothesis_id: outcome.hypothesis_id,
        executed: outcome.executed,
        confirmed,
        confidence: outcome.confidence.label().to_string(),
        requests_sent: outcome.requests_sent,
        baseline_status: outcome.baseline.as_ref().map(|s| s.status),
        results: outcome
            .results
            .iter()
            .map(|r| JwtTestView {
                test: r.test.label().to_string(),
                accepted: r.accepted,
                status: r.status,
                note: r.note.clone(),
            })
            .collect(),
        notes: outcome.notes,
        finding_id,
    })
}

#[derive(serde::Serialize, Clone)]
pub struct GraphqlValidationView {
    pub hypothesis_id: String,
    pub executed: bool,
    pub confirmed: bool,
    pub confidence: String,
    pub requests_sent: usize,
    pub baseline_status: Option<u16>,
    pub other_status: Option<u16>,
    pub notes: Vec<String>,
    pub finding_id: Option<String>,
}

#[tauri::command]
pub async fn validate_graphql(
    app: tauri::AppHandle,
    proxy: State<'_, ProxyState>,
    assessment_id: String,
    plan: sentinel::offensive::graphql::GraphqlPlan,
) -> Result<GraphqlValidationView, String> {
    let aid = Uuid::parse_str(&assessment_id).map_err(|e| format!("bad assessment id: {e}"))?;
    let project_target = assessment_target(&proxy, aid)?;

    if !sentinel::scope::project::url_in_scope(&plan.url, &project_target) {
        return Err(format!(
            "{} is outside this project's scope ({project_target}); nothing was sent",
            plan.url
        ));
    }

    let client = HttpClient::new(http_client_config(&proxy)).map_err(|e| e.to_string())?;
    let policy = SafetyPolicy::default();
    let scope_target = project_target.clone();
    let outcome = sentinel::offensive::graphql::run(
        &client,
        &policy,
        |u| sentinel::scope::project::url_in_scope(u, &scope_target),
        &plan,
    )
    .await;

    let confirmed = outcome.confidence.is_confirmed();
    let mut finding_id = None;

    if confirmed || outcome.confidence == ExploitConfidence::HighConfidence {
        let severity = if confirmed { Severity::High } else { Severity::Medium };
        let title = format!("GraphQL authorization weakness on {}", plan.url);
        let description = format!(
            "A second authorized account received the owner's object for the query `{}`.",
            plan.query
        );
        let row = Finding {
            id: Uuid::new_v4(),
            assessment_id: aid,
            task_id: Uuid::nil(),
            title: title.clone(),
            description,
            severity,
            confidence: outcome.confidence.to_finding_confidence(),
            status: FindingStatus::Draft,
            impact: "Object-level authorization is missing on a GraphQL field."
                .into(),
            recommendation: "Authorize each resolver against the requesting principal."
                .into(),
            references: "CWE-639".into(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let record = serde_json::json!({
            "technique": "GraphQL authorization probe",
            "parameter": plan.query,
            "payload": "",
            "endpoint": plan.url,
            "baseline": outcome.baseline.as_ref().map(|s| format!("status {} · {} bytes", s.status, s.body_len)),
            "observed": outcome.other.as_ref().map(|s| format!("status {} · {} bytes", s.status, s.body_len)),
            "delta": if confirmed { "second account received the owner's object" } else { "owner object not reproduced" },
            "reproduction": format!("{} request(s) sent within scope", outcome.requests_sent),
            "graphql": {
                "confirmed": confirmed,
                "confidence": outcome.confidence.label(),
                "requests_sent": outcome.requests_sent,
                "baseline_status": outcome.baseline.as_ref().map(|s| s.status),
                "other_status": outcome.other.as_ref().map(|s| s.status),
                "notes": outcome.notes,
            }
        })
        .to_string();
        {
            let db = proxy.db.lock().unwrap();
            db.insert_finding(&row).map_err(|e| e.to_string())?;
            db.save_finding_record(&row.id, &record)
                .map_err(|e| e.to_string())?;
        }
        finding_id = Some(row.id.to_string());
        let _ = app.emit("graphql-validated", &title);
    }

    Ok(GraphqlValidationView {
        hypothesis_id: outcome.hypothesis_id,
        executed: outcome.executed,
        confirmed,
        confidence: outcome.confidence.label().to_string(),
        requests_sent: outcome.requests_sent,
        baseline_status: outcome.baseline.as_ref().map(|s| s.status),
        other_status: outcome.other.as_ref().map(|s| s.status),
        notes: outcome.notes,
        finding_id,
    })
}

#[cfg(test)]
mod tests {
    use sentinel::offensive::confidence::ExploitConfidence;

    #[test]
    fn only_confirmed_and_high_confidence_persist_a_finding() {
        for (c, persists) in [
            (ExploitConfidence::Confirmed, true),
            (ExploitConfidence::HighConfidence, true),
            (ExploitConfidence::Potential, false),
            (ExploitConfidence::NeedsManualVerification, false),
            (ExploitConfidence::Informational, false),
        ] {
            let would = c.is_confirmed() || c == ExploitConfidence::HighConfidence;
            assert_eq!(would, persists, "{} must persist={}", c.label(), persists);
        }
    }
}
