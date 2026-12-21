use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

pub struct VerbTamperingRule {
    metadata: RuleMetadata,
}

impl Default for VerbTamperingRule {
    fn default() -> Self {
        Self::new()
    }
}

impl VerbTamperingRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-VERB-001", "HTTP Verb Tampering", "Access Control")
                .with_severity(RuleSeverity::Medium)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["verb-tampering", "access-control", "methods"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

impl ScanRule for VerbTamperingRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let get = context.build_get("/");
        let mut head = get.clone();
        head.method = "HEAD".into();
        let mut options = get.clone();
        options.method = "OPTIONS".into();
        vec![get, head, options]
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        if request.method != "HEAD" && request.method != "OPTIONS" {
            return Vec::new();
        }
        let Some(baseline) = context.baseline.as_ref() else {
            return Vec::new();
        };
        let get_denied = baseline.status_code == 401 || baseline.status_code == 403;
        if !get_denied {
            return Vec::new();
        }
        if response.status_code != 200 {
            return Vec::new();
        }
        let evidence = format!(
            "The GET request to this endpoint was denied with {} but {} answered {} with content. The access control checks the verb instead of the resource, so alternate verbs bypass it.\nGET status: {}\n{} status: {}\nResponse: {} bytes\nStatus: Potential - confirm that the alternate verb actually returns protected content.",
            baseline.status_code,
            request.method,
            response.status_code,
            baseline.status_code,
            request.method,
            response.status_code,
            body_text(response).len()
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Verb tampering bypasses access control",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description("The access control is enforced on GET but not on alternate verbs.")
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "verb tampering probe",
            "method",
            request.method.as_str(),
            request,
            Some(baseline),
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

    fn resp(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status_code: status,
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

    fn ctx(get_status: u16) -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://x.test/").with_baseline(resp(get_status, ""))
    }

    fn alt_req(method: &str) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            url: "https://x.test/admin".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn a_401_on_get_but_200_on_head_is_reported() {
        let out = VerbTamperingRule::new().execute(
            &ctx(401),
            &alt_req("HEAD"),
            &resp(200, "protected content"),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::Medium);
    }

    #[test]
    fn an_open_endpoint_is_not_reported() {
        let out =
            VerbTamperingRule::new().execute(&ctx(200), &alt_req("HEAD"), &resp(200, "content"));
        assert!(out.is_empty(), "no GET denial means no bypass to report");
    }

    #[test]
    fn an_enforced_alternate_verb_is_not_reported() {
        let out =
            VerbTamperingRule::new().execute(&ctx(401), &alt_req("OPTIONS"), &resp(401, "denied"));
        assert!(
            out.is_empty(),
            "a consistent denial is correct access control"
        );
    }
}
