use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

fn payloads() -> Vec<String> {
    vec![
        r#"{"__proto__":{"sentinel":"pp"}}"#.into(),
        r#"{"constructor":{"prototype":{"sentinel":"pp"}}}"#.into(),
        r#"{"__proto__":{"toString":"polluted"}}"#.into(),
    ]
}

pub struct PrototypePollutionRule {
    metadata: RuleMetadata,
}

impl Default for PrototypePollutionRule {
    fn default() -> Self {
        Self::new()
    }
}

impl PrototypePollutionRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-PP-001", "Prototype Pollution", "Validation")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["prototype-pollution", "validation"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

impl ScanRule for PrototypePollutionRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        payloads()
            .into_iter()
            .map(|p| {
                let mut r = context.build_post("/", &p);
                r.headers.push(crate::network::models::HttpHeader {
                    name: "Content-Type".into(),
                    value: "application/json".into(),
                });
                r
            })
            .collect()
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let body = body_text(response);
        if !body.to_ascii_lowercase().contains("sentinel")
            && !body.to_ascii_lowercase().contains("polluted")
        {
            return Vec::new();
        }
        let base = context
            .baseline
            .as_ref()
            .and_then(|b| b.body.as_text())
            .unwrap_or("");
        if base.to_ascii_lowercase().contains("sentinel")
            || base.to_ascii_lowercase().contains("polluted")
        {
            return Vec::new();
        }
        let payload = request.body.as_text().unwrap_or("");
        let evidence = format!(
            "A JSON merge payload carrying a prototype-pollution canary was reflected/accepted, which the baseline did not contain.\nPayload: {payload}\nStatus: Potential - the endpoint may merge user input into an object without guarding __proto__/constructor.",
        );
        vec![
            RuleResult::new(&self.metadata.id, "Prototype pollution", RuleSeverity::High)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::Medium)
                .with_description(
                    "The endpoint may merge user JSON without guarding prototype keys.",
                )
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "Prototype pollution",
                    "body",
                    payload,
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
    fn req() -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            url: "https://h.test/s".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Text(payloads()[0].clone()),
            query_params: vec![],
        }
    }

    #[test]
    fn polluted_response_is_reported() {
        let out = PrototypePollutionRule::new().execute(
            &ctx("{}"),
            &req(),
            &resp(r#"{"sentinel":"pp"}"#),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_clean_response_is_not_reported() {
        let out =
            PrototypePollutionRule::new().execute(&ctx("{}"), &req(), &resp(r#"{"ok":true}"#));
        assert!(out.is_empty());
    }

    #[test]
    fn canary_already_in_baseline_is_not_reported() {
        let out = PrototypePollutionRule::new().execute(
            &ctx(r#"{"sentinel":"pp"}"#),
            &req(),
            &resp(r#"{"sentinel":"pp"}"#),
        );
        assert!(out.is_empty());
    }
}
