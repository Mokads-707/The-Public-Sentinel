use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const MARKER_HEADER: &str = "x-sentinel-crlf";
const MARKER_VALUE: &str = "injected";

fn payloads() -> Vec<String> {
    let h = format!("{MARKER_HEADER}: {MARKER_VALUE}");
    vec![
        format!("%0d%0a{h}"),
        format!("%0D%0A{h}"),
        format!("\r\n{h}"),
        format!("%E5%98%8A%E5%98%8D{h}"),
        format!("test%0d%0a{h}"),
    ]
}

const PARAMS: &[&str] = &[
    "url", "redirect", "next", "return", "lang", "page", "q", "ref", "callback", "location",
];

pub struct CrlfRule {
    metadata: RuleMetadata,
}

impl Default for CrlfRule {
    fn default() -> Self {
        Self::new()
    }
}

impl CrlfRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-CRLF-001",
                "HTTP Header (CRLF) Injection",
                "Injection",
            )
            .with_severity(RuleSeverity::High)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["crlf", "header-injection", "response-splitting"]),
        }
    }
}

fn has_marker(resp: &HttpResponse) -> bool {
    resp.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case(MARKER_HEADER)
            && h.value.trim().eq_ignore_ascii_case(MARKER_VALUE)
    })
}

impl ScanRule for CrlfRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        let mut reqs = Vec::new();
        for p in payloads() {
            reqs.extend(crate::scanner::sdk::insertion::variants(&base, PARAMS, &p));
        }
        reqs
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        if !has_marker(response) {
            return Vec::new();
        }
        if context.baseline.as_ref().map(has_marker).unwrap_or(false) {
            return Vec::new();
        }
        let known = payloads();
        let Some((point, value)) = crate::scanner::sdk::insertion::injected(request, &known) else {
            return Vec::new();
        };
        let evidence = format!(
            "A CRLF sequence injected into {} added a new response header. The marker header {MARKER_HEADER} appears in the response but not in the baseline and is never set by the application, so the input controls the response headers.\nPayload: {value}\nStatus: Potential - header injection confirmed; response splitting may follow depending on the server.",
            point.label(),
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "HTTP header (CRLF) injection",
            RuleSeverity::High,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(&format!(
            "The {} can inject HTTP response headers.",
            point.label()
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "CRLF header injection",
            point.name(),
            &value,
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
    use crate::network::models::{HttpBody, HttpHeader, RequestTiming};
    use std::sync::Arc;

    fn resp(headers: Vec<(&str, &str)>) -> HttpResponse {
        HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: headers
                .into_iter()
                .map(|(n, v)| HttpHeader {
                    name: n.into(),
                    value: v.into(),
                })
                .collect(),
            cookies: vec![],
            body: HttpBody::Empty,
            protocol: "HTTP/1.1".into(),
            content_type: None,
            content_length: None,
            timing: RequestTiming::default(),
            url: String::new(),
        }
    }
    fn ctx(baseline: Vec<(&str, &str)>) -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp(baseline))
    }
    fn req(value: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/go".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("redirect".into(), value.into())],
        }
    }

    #[test]
    fn injected_marker_header_is_reported() {
        let out = CrlfRule::new().execute(
            &ctx(vec![("Content-Type", "text/html")]),
            &req(&payloads()[0]),
            &resp(vec![
                ("Content-Type", "text/html"),
                (MARKER_HEADER, MARKER_VALUE),
            ]),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn no_marker_is_not_reported() {
        let out = CrlfRule::new().execute(
            &ctx(vec![]),
            &req(&payloads()[0]),
            &resp(vec![("Content-Type", "text/html")]),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn marker_already_in_baseline_is_not_reported() {
        let out = CrlfRule::new().execute(
            &ctx(vec![(MARKER_HEADER, MARKER_VALUE)]),
            &req(&payloads()[0]),
            &resp(vec![(MARKER_HEADER, MARKER_VALUE)]),
        );
        assert!(out.is_empty());
    }
}
