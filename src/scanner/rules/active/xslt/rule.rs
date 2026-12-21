use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::insertion;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

fn payloads() -> Vec<String> {
    vec![
        "<xsl:value-of select=\"1/0\"/>".into(),
        "</xsl:template>".into(),
        "<xsl:stylesheet>".into(),
        "]]>".into(),
        "'".into(),
        "\"".into(),
    ]
}

const PARAMS: &[&str] = &[
    "q", "search", "name", "user", "id", "xml", "xsl", "xslt", "template", "lang", "filter",
];

const FINGERPRINTS: &[&str] = &[
    "xsltcompilerexception",
    "xsltprocessingexception",
    "javax.xml.transform",
    "transformerconfigurationexception",
    "system.xml.xsl",
    "xsltc",
    "could not compile stylesheet",
    "error in xslt",
    "xalan",
    "saxon",
    "xsl:stylesheet",
    "xsl:template",
];

fn fingerprint_in(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    FINGERPRINTS.iter().copied().find(|f| low.contains(f))
}

pub struct XsltRule {
    metadata: RuleMetadata,
}

impl Default for XsltRule {
    fn default() -> Self {
        Self::new()
    }
}

impl XsltRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-XSLT-001", "XSLT Injection", "Injection")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["xslt", "injection", "xml"]),
        }
    }
}

impl ScanRule for XsltRule {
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
            "An XSLT break sequence in {} produced an XSLT-processor error absent from the baseline.\nError fingerprint: {fp}\nPayload: {value}\nStatus: Potential - the input reaches an XSLT stylesheet unsanitised.",
            point.label(),
        );
        vec![
            RuleResult::new(&self.metadata.id, "XSLT injection", RuleSeverity::High)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::Medium)
                .with_description(&format!(
                    "The {} is used in an XSLT transform without sanitisation.",
                    point.label()
                ))
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "XSLT error-based",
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
    fn xslt_error_is_reported() {
        let out = XsltRule::new().execute(&ctx("ok"), &req(&payloads()[0]), &resp("javax.xml.transform.TransformerConfigurationException: could not compile stylesheet"));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_generic_page_is_not_reported() {
        let out = XsltRule::new().execute(
            &ctx("ok"),
            &req(&payloads()[0]),
            &resp("<html>welcome</html>"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn error_already_in_baseline_is_not_reported() {
        let out = XsltRule::new().execute(
            &ctx("XSLTCompilerException earlier"),
            &req(&payloads()[0]),
            &resp("XSLTCompilerException now"),
        );
        assert!(out.is_empty());
    }
}
