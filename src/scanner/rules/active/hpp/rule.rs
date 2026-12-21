use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const CANARY: &str = "sentinel-hpp";

const PARAMS: &[&str] = &[
    "id", "user", "q", "search", "name", "page", "sort", "filter", "lang", "role",
];

pub struct HppRule {
    metadata: RuleMetadata,
}

impl Default for HppRule {
    fn default() -> Self {
        Self::new()
    }
}

impl HppRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-HPP-001", "HTTP Parameter Pollution", "Validation")
                .with_severity(RuleSeverity::Medium)
                .with_confidence(RuleConfidence::Low)
                .with_tags(vec!["hpp", "validation"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

impl ScanRule for HppRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        let mut reqs = Vec::new();
        for param in PARAMS {
            let mut r = base.clone();
            r.query_params.push((param.to_string(), "1".into()));
            r.query_params.push((param.to_string(), CANARY.into()));
            reqs.push(r);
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
        let base = context
            .baseline
            .as_ref()
            .and_then(|b| b.body.as_text())
            .unwrap_or("");
        if base.contains(CANARY) {
            return Vec::new();
        }

        let dup = request
            .query_params
            .iter()
            .filter(|(n, _)| request.query_params.iter().filter(|(m, _)| m == n).count() > 1)
            .map(|(n, _)| n.clone())
            .next();
        let Some(param) = dup else {
            return Vec::new();
        };
        let evidence = format!(
            "A duplicate '{param}' parameter reached the server and its canary value was reflected, which the single-value baseline did not show.\nCanary: {CANARY}\nStatus: Potential - the server and any intermediary may disagree on which value applies.",
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "HTTP parameter pollution",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Low)
        .with_description(&format!(
            "The '{param}' parameter is accepted more than once."
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "HPP",
            &param,
            CANARY,
            request,
            context.baseline.as_ref(),
            response,
            &evidence,
        ))]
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
            method: "GET".into(),
            url: "https://h.test/s".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("id".into(), "1".into()), ("id".into(), CANARY.into())],
        }
    }

    #[test]
    fn reflected_duplicate_is_reported() {
        let out = HppRule::new().execute(&ctx("id=1"), &req(), &resp("id=1 and sentinel-hpp"));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_single_value_response_is_not_reported() {
        let out = HppRule::new().execute(&ctx("id=1"), &req(), &resp("id=1 only"));
        assert!(out.is_empty());
    }

    #[test]
    fn canary_already_in_baseline_is_not_reported() {
        let out = HppRule::new().execute(&ctx("sentinel-hpp"), &req(), &resp("sentinel-hpp"));
        assert!(out.is_empty());
    }
}
