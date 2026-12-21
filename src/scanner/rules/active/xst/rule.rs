use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

pub struct XstRule {
    metadata: RuleMetadata,
}

impl Default for XstRule {
    fn default() -> Self {
        Self::new()
    }
}

impl XstRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-XST-001",
                "Cross-Site Tracing (TRACE)",
                "Misconfiguration",
            )
            .with_severity(RuleSeverity::Low)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["xst", "trace", "method", "misconfiguration"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

impl ScanRule for XstRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let mut r = context.build_get("/");
        r.method = "TRACE".into();
        vec![r]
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
        let body = body_text(response);
        let echoed = body.contains("TRACE") || body.contains("sentinel");
        if !echoed {
            return Vec::new();
        }
        let evidence = format!(
            "The TRACE method is enabled and the request line came back reflected in the response body.\nRequest: {} {}\nStatus: Potential - TRACE can leak credentials through cross-site tracing; disable it at the server.",
            request.method, request.url
        );
        vec![
            RuleResult::new(&self.metadata.id, "TRACE method enabled", RuleSeverity::Low)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::High)
                .with_description(
                    "The server answers the TRACE method, echoing the request back to the client.",
                )
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "TRACE method probe",
                    "method",
                    "TRACE",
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

    fn ctx() -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://x.test/")
    }

    fn trace_req() -> HttpRequest {
        let mut r = HttpRequest {
            method: "TRACE".into(),
            url: "https://x.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        r.method = "TRACE".into();
        r
    }

    #[test]
    fn a_trace_echo_is_reported() {
        let out = XstRule::new().execute(&ctx(), &trace_req(), &resp(200, "TRACE / HTTP/1.1"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::Low);
    }

    #[test]
    fn a_trace_refusal_is_not_reported() {
        let out = XstRule::new().execute(&ctx(), &trace_req(), &resp(405, "Method Not Allowed"));
        assert!(out.is_empty());
    }

    #[test]
    fn a_200_without_an_echo_is_not_reported() {
        let out = XstRule::new().execute(&ctx(), &trace_req(), &resp(200, "<html>page</html>"));
        assert!(out.is_empty());
    }
}
