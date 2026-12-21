use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::insertion;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const CANARY: &str = "sentinel-mass-assign";

fn payloads() -> Vec<String> {
    vec![CANARY.into(), "true".into(), "admin".into(), "1".into()]
}

const PARAMS: &[&str] = &[
    "isAdmin",
    "is_admin",
    "admin",
    "role",
    "roles",
    "privilege",
    "privileges",
    "balance",
    "credit",
    "verified",
    "active",
    "status",
    "permissions",
];

pub struct MassAssignmentRule {
    metadata: RuleMetadata,
}

impl Default for MassAssignmentRule {
    fn default() -> Self {
        Self::new()
    }
}

impl MassAssignmentRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-MA-001", "Mass Assignment", "Validation")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["mass-assignment", "validation"]),
        }
    }
}

fn echoed_as_json_field(body: &str, field: &str) -> bool {
    let key = format!("\"{field}\"");
    let mut from = 0;
    while let Some(i) = body[from..].find(&key) {
        let after = body[from + i + key.len()..].trim_start();
        if let Some(rest) = after.strip_prefix(':') {
            if rest
                .trim_start()
                .strip_prefix('"')
                .map(|r| r.starts_with(CANARY))
                .unwrap_or(false)
            {
                return true;
            }
        }
        from += i + key.len();
    }
    false
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

impl ScanRule for MassAssignmentRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_post("/", "{}");
        let mut reqs = Vec::new();
        for p in payloads() {
            reqs.extend(insertion::variants(&base, PARAMS, &p));
        }
        reqs
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let body = body_text(response);
        if !body.contains(CANARY) {
            return Vec::new();
        }

        let Some((_, name_hint)) =
            insertion::injected(request, &payloads()).map(|(pt, v)| (v, pt.name().to_string()))
        else {
            return Vec::new();
        };
        if !echoed_as_json_field(&body, &name_hint) {
            return Vec::new();
        }
        let base = context
            .baseline
            .as_ref()
            .and_then(|b| b.body.as_text())
            .unwrap_or("");
        if base.contains(CANARY) {
            return Vec::new();
        }
        let Some((point, value)) = insertion::injected(request, &payloads()) else {
            return Vec::new();
        };
        let evidence = format!(
            "An extra field ({}) carrying a canary value was reflected/accepted by the response, which the baseline did not contain.\nCanary: {CANARY}\nPayload: {value}\nStatus: Potential - the endpoint binds request fields onto the model without an allow-list.",
            point.label(),
        );
        vec![
            RuleResult::new(&self.metadata.id, "Mass assignment", RuleSeverity::High)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::Medium)
                .with_description(&format!(
                    "The {} is bound onto a model without an allow-list.",
                    point.label()
                ))
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "Mass assignment",
                    point.name(),
                    &value,
                    request,
                    context.baseline.as_ref(),
                    response,
                    &evidence,
                )),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;
    use crate::network::models::{HttpBody, RequestTiming};
    use std::sync::Arc;

    fn resp(body: &str) -> HttpResponse {
        HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Text(body.into()),
            protocol: "HTTP/1.1".into(),
            content_type: None,
            content_length: None,
            timing: RequestTiming::default(),
            url: String::new(),
        }
    }
    fn ctx(base: &str) -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp(base))
    }
    fn req(v: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            url: "https://h.test/s".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("isAdmin".into(), v.into())],
        }
    }

    #[test]
    fn accepted_extra_field_is_reported() {
        let out = MassAssignmentRule::new().execute(
            &ctx("{}"),
            &req(CANARY),
            &resp(r#"{"isAdmin":"sentinel-mass-assign"}"#),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_field_already_in_the_baseline_is_not_reported() {
        let out = MassAssignmentRule::new().execute(
            &ctx(r#"{"isAdmin":"sentinel-mass-assign"}"#),
            &req(CANARY),
            &resp(r#"{"isAdmin":"sentinel-mass-assign"}"#),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn a_normal_response_is_not_reported() {
        let out =
            MassAssignmentRule::new().execute(&ctx("{}"), &req(CANARY), &resp(r#"{"ok":true}"#));
        assert!(out.is_empty());
    }
}
