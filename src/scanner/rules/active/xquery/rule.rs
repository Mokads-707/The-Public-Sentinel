use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::insertion;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

fn payloads() -> Vec<String> {
    vec![
        "'".into(),
        "\"".into(),
        "' or '1'='1".into(),
        ")]".into(),
        "()".into(),
        "1 div 0".into(),
        "</x>".into(),
    ]
}

const PARAMS: &[&str] = &[
    "q",
    "search",
    "name",
    "user",
    "id",
    "query",
    "xquery",
    "xml",
    "filter",
    "doc",
    "collection",
];

const FINGERPRINTS: &[&str] = &[
    "xqueryexception",
    "xquery error",
    "xqst",
    "xpst",
    "basex",
    "marklogic",
    "exist-db",
    "saxon",
    "unexpected token in xquery",
    "could not parse xquery",
    "err:x",
    "xquery syntax",
];

fn fingerprint_in(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    FINGERPRINTS.iter().copied().find(|f| low.contains(f))
}

pub struct XQueryRule {
    metadata: RuleMetadata,
}

impl Default for XQueryRule {
    fn default() -> Self {
        Self::new()
    }
}

impl XQueryRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-XQUERY-001", "XQuery Injection", "Injection")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["xquery", "injection", "xml"]),
        }
    }
}

impl ScanRule for XQueryRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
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
        let body = response.body.as_text().unwrap_or("");
        let stripped = crate::scanner::sdk::insertion::unreflected(body, &payloads());
        let body = stripped.as_str();
        let Some(fp) = fingerprint_in(body) else {
            return Vec::new();
        };
        let base = context
            .baseline
            .as_ref()
            .and_then(|b| b.body.as_text())
            .unwrap_or("");
        if fingerprint_in(base).is_some() {
            return Vec::new();
        }
        let Some((point, value)) = insertion::injected(request, &payloads()) else {
            return Vec::new();
        };
        let evidence = format!(
            "An XQuery break character in {} produced an XQuery-engine error absent from the baseline.\nError fingerprint: {fp}\nPayload: {value}\nStatus: Potential - the input reaches an XQuery expression unsanitised.",
            point.label(),
        );
        vec![
            RuleResult::new(&self.metadata.id, "XQuery injection", RuleSeverity::High)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::Medium)
                .with_description(&format!(
                    "The {} is used in an XQuery expression without sanitisation.",
                    point.label()
                ))
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "XQuery error-based",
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
            status_code: 500,
            status_text: "E".into(),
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
            method: "GET".into(),
            url: "https://h.test/s".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("q".into(), v.into())],
        }
    }

    #[test]
    fn xquery_error_is_reported() {
        let out = XQueryRule::new().execute(
            &ctx("ok"),
            &req("'"),
            &resp("XQueryException: unexpected token in xquery [XPST0003]"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_generic_page_is_not_reported() {
        let out = XQueryRule::new().execute(&ctx("ok"), &req("'"), &resp("<html>welcome</html>"));
        assert!(out.is_empty());
    }

    #[test]
    fn error_already_in_baseline_is_not_reported() {
        let out = XQueryRule::new().execute(
            &ctx("XQueryException earlier"),
            &req("'"),
            &resp("XQueryException now"),
        );
        assert!(out.is_empty());
    }
}
