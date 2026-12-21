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
        "from User".into(),
        "1' and '1'='2".into(),
        ")]".into(),
    ]
}

const PARAMS: &[&str] = &[
    "q", "search", "name", "user", "username", "id", "filter", "query", "role", "email",
];

const FINGERPRINTS: &[&str] = &[
    "org.hibernate",
    "hibernateexception",
    "hibernate query",
    "org.hibernate.hql",
    "queryexception",
    "javax.persistence",
    "jakarta.persistence",
    "persistenceexception",
    "jpql",
    "hql",
    "org.springframework.orm",
    "unexpected token",
];

fn fingerprint_in(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    FINGERPRINTS.iter().copied().find(|f| low.contains(f))
}

pub struct OrmRule {
    metadata: RuleMetadata,
}

impl Default for OrmRule {
    fn default() -> Self {
        Self::new()
    }
}

impl OrmRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-ORM-001", "ORM / Hibernate Injection", "Injection")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["orm", "hibernate", "jpql", "injection"]),
        }
    }
}

impl ScanRule for OrmRule {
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
            "An ORM break character in {} produced a Hibernate/JPA error absent from the baseline.\nError fingerprint: {fp}\nPayload: {value}\nStatus: Potential - the input is concatenated into an ORM query instead of bound as a parameter.",
            point.label(),
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "ORM / Hibernate injection",
            RuleSeverity::High,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description(&format!(
            "The {} reaches a Hibernate/JPQL query without parameter binding.",
            point.label()
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "ORM error-based",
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
    fn hibernate_error_is_reported() {
        let out = OrmRule::new().execute(
            &ctx("ok"),
            &req("'"),
            &resp("org.hibernate.QueryException: unexpected token: '"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_generic_page_is_not_reported() {
        let out = OrmRule::new().execute(&ctx("ok"), &req("'"), &resp("<html>welcome</html>"));
        assert!(out.is_empty());
    }

    #[test]
    fn error_already_in_baseline_is_not_reported() {
        let out = OrmRule::new().execute(
            &ctx("org.hibernate earlier"),
            &req("'"),
            &resp("org.hibernate now"),
        );
        assert!(out.is_empty());
    }
}
