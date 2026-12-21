use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const HEADER_CANDIDATES: &[&str] = &[
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
];

pub struct MethodOverrideRule {
    metadata: RuleMetadata,
}

impl Default for MethodOverrideRule {
    fn default() -> Self {
        Self::new()
    }
}

impl MethodOverrideRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-MOVER-001",
                "HTTP Method Override",
                "Access Control",
            )
            .with_severity(RuleSeverity::Medium)
            .with_confidence(RuleConfidence::Medium)
            .with_tags(vec!["method-override", "access-control", "headers"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

fn hashes_differ(a: &str, b: &str) -> bool {
    use sha2::{Digest, Sha256};
    let mut ha = Sha256::new();
    ha.update(a.as_bytes());
    let mut hb = Sha256::new();
    hb.update(b.as_bytes());
    format!("{:x}", ha.finalize()) != format!("{:x}", hb.finalize())
}

impl ScanRule for MethodOverrideRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let mut reqs = Vec::new();
        for header in HEADER_CANDIDATES {
            let mut r = context.build_get("/");
            r.headers.push(crate::network::models::HttpHeader {
                name: header.to_string(),
                value: "DELETE".to_string(),
            });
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
        if response.status_code != 200 {
            return Vec::new();
        }
        let Some(header) = request
            .headers
            .iter()
            .find(|h| {
                HEADER_CANDIDATES
                    .iter()
                    .any(|x| h.name.eq_ignore_ascii_case(x))
            })
            .map(|h| h.name.clone())
        else {
            return Vec::new();
        };
        let baseline = context.baseline.as_ref().map(body_text).unwrap_or_default();
        let body = body_text(response);
        if !hashes_differ(&body, &baseline) {
            return Vec::new();
        }
        let evidence = format!(
            "The server honored {header}: DELETE on a GET endpoint and returned a different response body from the baseline. Method override headers can turn read-only routes into destructive ones when the framework dispatches on the override instead of the real method.\nRequest header: {header}: DELETE\nResponse: HTTP {} (body differs from baseline)\nStatus: Potential - confirm that the dispatched operation actually mutated state.",
            response.status_code
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Method override header honored",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description(
            "The server dispatches on an override header instead of the actual HTTP method.",
        )
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "method override probe",
            &header,
            "DELETE",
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

    fn ctx(baseline: &str) -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://x.test/").with_baseline(resp(200, baseline))
    }

    fn req_with(header: &str) -> HttpRequest {
        let mut r = HttpRequest {
            method: "GET".into(),
            url: "https://x.test/api/users".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        r.headers.push(crate::network::models::HttpHeader {
            name: header.into(),
            value: "DELETE".into(),
        });
        r
    }

    #[test]
    fn an_honored_override_on_a_get_endpoint_is_reported() {
        let out = MethodOverrideRule::new().execute(
            &ctx("<html>list</html>"),
            &req_with("X-HTTP-Method-Override"),
            &resp(200, "{\"deleted\":true}"),
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].evidence.contains("X-HTTP-Method-Override"));
    }

    #[test]
    fn an_ignored_override_is_not_reported() {
        let out = MethodOverrideRule::new().execute(
            &ctx("<html>list</html>"),
            &req_with("X-HTTP-Method-Override"),
            &resp(200, "<html>list</html>"),
        );
        assert!(out.is_empty(), "identical body = the header was ignored");
    }

    #[test]
    fn a_rejection_is_not_reported() {
        let out = MethodOverrideRule::new().execute(
            &ctx("<html>list</html>"),
            &req_with("X-Method-Override"),
            &resp(405, "method not allowed"),
        );
        assert!(out.is_empty());
    }
}
