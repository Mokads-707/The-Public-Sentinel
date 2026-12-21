use crate::network::models::{HttpBody, HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const MARKER: &str = "sentinelxxe";

const FINGERPRINTS: &[&str] = &[
    "sentinelxxe",
    "external entity",
    "doctype is not allowed",
    "entity is not defined",
    "failed to load external entity",
    "xmlparseentityref",
    "disallowed-doctype",
    "no such file or directory",
    "systemid",
];

fn payload() -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE root [<!ENTITY xxe SYSTEM \"file:///nonexistent/{MARKER}\">]>\n<root>&xxe;</root>"
    )
}

pub struct XxeRule {
    metadata: RuleMetadata,
}

impl Default for XxeRule {
    fn default() -> Self {
        Self::new()
    }
}

impl XxeRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-XXE-001", "XML External Entity (XXE)", "Injection")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["xxe", "xml", "injection"]),
        }
    }
}

fn fingerprint_in(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    FINGERPRINTS.iter().copied().find(|f| low.contains(f))
}

impl ScanRule for XxeRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let mut req = context.build_get("/");
        req.method = "POST".into();
        req.headers.push(crate::network::models::HttpHeader {
            name: "Content-Type".into(),
            value: "application/xml".into(),
        });
        req.body = HttpBody::Text(payload());
        vec![req]
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let is_probe = matches!(&request.body, HttpBody::Text(b) if b.contains(MARKER));
        if !is_probe {
            return Vec::new();
        }
        let body = response.body.as_text().unwrap_or("");

        let stripped = crate::scanner::sdk::insertion::unreflected(body, &[payload()]);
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
        let evidence = format!(
            "An XML document defining an external entity was posted, and the parser tried to resolve it: the response leaks an entity/parser error.\nError fingerprint: {fp}\nStatus: Potential - the XML parser resolves external entities; the out-of-band check confirms data can leave the server."
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "XML external entity (XXE)",
            RuleSeverity::High,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description("The XML parser resolves external entities (XXE).")
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "XXE error-based",
            "XML body",
            &payload(),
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
            status_code: 500,
            status_text: "Error".into(),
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
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp("<ok/>"))
    }
    fn probe() -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            url: "https://h.test/import".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Text(payload()),
            query_params: vec![],
        }
    }

    #[test]
    fn entity_error_is_reported() {
        let out = XxeRule::new().execute(
            &ctx(),
            &probe(),
            &resp("Warning: failed to load external entity \"file:///nonexistent/sentinelxxe\""),
        );
        assert_eq!(out.len(), 1);
    }
    #[test]
    fn a_plain_xml_ok_is_not_reported() {
        let out = XxeRule::new().execute(&ctx(), &probe(), &resp("<result>imported</result>"));
        assert!(out.is_empty());
    }
    #[test]
    fn non_probe_request_is_ignored() {
        let plain = HttpRequest {
            method: "GET".into(),
            url: "https://h.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        let out = XxeRule::new().execute(&ctx(), &plain, &resp("failed to load external entity"));
        assert!(out.is_empty());
    }
}
