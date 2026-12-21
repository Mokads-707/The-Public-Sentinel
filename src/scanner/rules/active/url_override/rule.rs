use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const PROBE_PATH: &str = "/sentinel-original-url-probe";
const HEADERS: &[&str] = &["X-Original-URL", "X-Rewrite-URL"];

pub struct OriginalUrlRule {
    metadata: RuleMetadata,
}

impl Default for OriginalUrlRule {
    fn default() -> Self {
        Self::new()
    }
}

impl OriginalUrlRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-URLHDR-001",
                "URL Override Header",
                "Access Control",
            )
            .with_severity(RuleSeverity::High)
            .with_confidence(RuleConfidence::Medium)
            .with_tags(vec!["access-control", "headers", "routing"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

impl ScanRule for OriginalUrlRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        HEADERS
            .iter()
            .map(|header| {
                let mut r = context.build_get("/");
                r.headers.push(crate::network::models::HttpHeader {
                    name: header.to_string(),
                    value: PROBE_PATH.to_string(),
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
        let Some(header) = request
            .headers
            .iter()
            .find(|h| HEADERS.iter().any(|x| h.name.eq_ignore_ascii_case(x)))
            .map(|h| h.name.clone())
        else {
            return Vec::new();
        };
        if response.status_code != 200 {
            return Vec::new();
        }
        let baseline = context.baseline.as_ref().map(body_text).unwrap_or_default();
        let body = body_text(response);
        if body.is_empty() || body == baseline {
            return Vec::new();
        }
        let evidence = format!(
            "The {header} header was honored by the front-end: the request was served from {PROBE_PATH} while the visible URL stayed on '/'. If the front-end's access control only inspects the visible path, protected routes can be reached by rewriting the URL in a header.\nRequest header: {header}: {PROBE_PATH}\nResponse status: {} (body differs from the baseline)\nStatus: Potential - confirm that a protected route actually answers through this header.",
            response.status_code
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "URL override header honored",
            RuleSeverity::High,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description("The front-end serves the rewritten path from an override header, bypassing the visible URL.")
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "URL override header probe",
            &header,
            PROBE_PATH,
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
            url: "https://x.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        r.headers.push(crate::network::models::HttpHeader {
            name: header.into(),
            value: PROBE_PATH.into(),
        });
        r
    }

    #[test]
    fn an_honored_override_header_is_reported() {
        let out = OriginalUrlRule::new().execute(
            &ctx("<html>home</html>"),
            &req_with("X-Original-URL"),
            &resp(200, "<html>the probe page</html>"),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::High);
    }

    #[test]
    fn an_ignored_header_is_not_reported() {
        let out = OriginalUrlRule::new().execute(
            &ctx("<html>home</html>"),
            &req_with("X-Rewrite-URL"),
            &resp(200, "<html>home</html>"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn a_403_answer_is_not_a_finding() {
        let out = OriginalUrlRule::new().execute(
            &ctx("<html>home</html>"),
            &req_with("X-Original-URL"),
            &resp(403, "forbidden"),
        );
        assert!(out.is_empty());
    }
}
