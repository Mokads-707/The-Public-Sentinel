use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const FINGERPRINTS: &[&str] = &[
    "ldapexception",
    "javax.naming.directory",
    "com.sun.jndi.ldap",
    "invalid dn syntax",
    "ldap: error code",
    "not a valid ldap",
    "bad search filter",
    "protocol error",
    "ldap_search",
];

fn payloads() -> Vec<String> {
    vec![
        "*".into(),
        "*)(uid=*))(|(uid=*".into(),
        "*)(&".into(),
        ")(cn=*".into(),
        "admin)(&)".into(),
        "*()|&'".into(),
    ]
}

const PARAMS: &[&str] = &[
    "user", "username", "uid", "cn", "search", "q", "name", "login", "group",
];

fn fingerprint_in(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    FINGERPRINTS.iter().copied().find(|f| low.contains(f))
}

pub struct LdapRule {
    metadata: RuleMetadata,
}

impl Default for LdapRule {
    fn default() -> Self {
        Self::new()
    }
}

impl LdapRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-LDAP-001", "LDAP Injection", "Injection")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["ldap", "injection", "directory"]),
        }
    }
}

impl ScanRule for LdapRule {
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
            "An LDAP filter payload in {} produced a directory error absent from the baseline.\nError fingerprint: {fp}\nPayload: {value}\nStatus: Potential - the input reaches an LDAP query unsanitised.",
            point.label(),
        );
        vec![
            RuleResult::new(&self.metadata.id, "LDAP injection", RuleSeverity::High)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::Medium)
                .with_description(&format!(
                    "The {} is used in an LDAP query without sanitisation.",
                    point.label()
                ))
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "LDAP error-based",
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
            url: "https://h.test/search".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("user".into(), v.into())],
        }
    }

    #[test]
    fn ldap_error_is_reported() {
        let out = LdapRule::new().execute(
            &ctx("ok"),
            &req(&payloads()[1]),
            &resp("javax.naming.directory.InvalidSearchFilterException: bad search filter"),
        );
        assert_eq!(out.len(), 1);
    }
    #[test]
    fn no_error_is_not_reported() {
        let out =
            LdapRule::new().execute(&ctx("ok"), &req(&payloads()[1]), &resp("<p>0 users</p>"));
        assert!(out.is_empty());
    }
    #[test]
    fn baseline_error_is_not_reported() {
        let out = LdapRule::new().execute(
            &ctx("ldap: error code 32"),
            &req(&payloads()[1]),
            &resp("ldap: error code 49"),
        );
        assert!(out.is_empty());
    }
}
