use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const FINGERPRINTS: &[&str] = &[
    "mongoerror",
    "mongoservererror",
    "bsonerror",
    "casterror",
    "e11000",
    "$where",
    "unexpected token in expression",
    "failed to parse",
    "unterminated object",
    "couldn't parse",
    "unknown operator",
];

fn payloads() -> Vec<String> {
    vec![
        "'".into(),
        "\"".into(),
        "';return true;var x='".into(),
        "'||'1'=='1".into(),
        "{\"$gt\":\"\"}".into(),
        "{\"$ne\":null}".into(),
        "[$ne]=x".into(),
        "';sleep(1);'".into(),
    ]
}

const PARAMS: &[&str] = &[
    "id", "user", "username", "email", "q", "search", "filter", "name", "key",
];

fn fingerprint_in(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    FINGERPRINTS.iter().copied().find(|f| low.contains(f))
}

pub struct NoSqlRule {
    metadata: RuleMetadata,
}

impl Default for NoSqlRule {
    fn default() -> Self {
        Self::new()
    }
}

impl NoSqlRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-NOSQL-001", "NoSQL Injection", "Injection")
                .with_severity(RuleSeverity::Critical)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["nosql", "mongodb", "injection"]),
        }
    }
}

impl ScanRule for NoSqlRule {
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
        let known = payloads();
        let Some((point, value)) = crate::scanner::sdk::insertion::injected(request, &known) else {
            return Vec::new();
        };
        let evidence = format!(
            "A NoSQL payload in {} produced a database error absent from the baseline.\nError fingerprint: {fp}\nPayload: {value}\nStatus: Potential - the input reaches a NoSQL query unsanitised.",
            point.label(),
        );
        vec![
            RuleResult::new(&self.metadata.id, "NoSQL injection", RuleSeverity::Critical)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::Medium)
                .with_description(&format!(
                    "The {} is used in a NoSQL query without sanitisation.",
                    point.label()
                ))
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "NoSQL error-based",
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
    fn ctx(base: &str) -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp(base))
    }
    fn req(v: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/api".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("username".into(), v.into())],
        }
    }

    #[test]
    fn mongo_error_is_reported() {
        let out = NoSqlRule::new().execute(
            &ctx("ok"),
            &req(&payloads()[0]),
            &resp("MongoError: unexpected token in expression"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn no_error_is_not_reported() {
        let out =
            NoSqlRule::new().execute(&ctx("ok"), &req(&payloads()[0]), &resp("<p>no results</p>"));
        assert!(out.is_empty());
    }

    #[test]
    fn error_already_in_baseline_is_not_reported() {
        let out = NoSqlRule::new().execute(
            &ctx("MongoError: something"),
            &req(&payloads()[0]),
            &resp("MongoError: unexpected token"),
        );
        assert!(out.is_empty());
    }
}
