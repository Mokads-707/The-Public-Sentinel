use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const DENIED: &[&str] = &[
    "not found",
    "forbidden",
    "unauthorized",
    "access denied",
    "no permission",
    "does not exist",
    "404",
    "error",
];

pub struct IdorRule {
    metadata: RuleMetadata,
}

impl Default for IdorRule {
    fn default() -> Self {
        Self::new()
    }
}

impl IdorRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-IDOR-001",
                "Object Reference Worth Checking (IDOR)",
                "Access Control",
            )
            .with_severity(RuleSeverity::Medium)
            .with_confidence(RuleConfidence::Low)
            .with_tags(vec!["idor", "access-control", "bola"]),
        }
    }
}

fn numeric_params(target: &str) -> Vec<(String, i64)> {
    let Ok(u) = url::Url::parse(target) else {
        return Vec::new();
    };
    u.query_pairs()
        .filter_map(|(k, v)| v.parse::<i64>().ok().map(|n| (k.into_owned(), n)))
        .collect()
}

fn with_value(target: &str, param: &str, value: i64) -> Option<String> {
    let mut u = url::Url::parse(target).ok()?;
    let pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| {
            if k == param {
                (k.into_owned(), value.to_string())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();
    u.query_pairs_mut().clear();
    for (k, v) in pairs {
        u.query_pairs_mut().append_pair(&k, &v);
    }
    Some(u.to_string())
}

fn looks_denied(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    DENIED.iter().any(|d| low.contains(d))
}

fn record_like(baseline: &str, altered: &str) -> bool {
    if altered.len() < 50 || looks_denied(altered) || altered == baseline {
        return false;
    }
    let (a, b) = (baseline.len() as f64, altered.len() as f64);
    if a == 0.0 {
        return false;
    }
    let ratio = b / a;
    (0.5..=2.0).contains(&ratio)
}

impl ScanRule for IdorRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let mut reqs = Vec::new();
        for (param, value) in numeric_params(&context.target) {
            for alt in [value.wrapping_sub(1), 1] {
                if alt == value {
                    continue;
                }
                if let Some(url) = with_value(&context.target, &param, alt) {
                    reqs.push(HttpRequest {
                        method: "GET".into(),
                        url,
                        headers: vec![],
                        cookies: vec![],
                        body: crate::network::models::HttpBody::Empty,

                        query_params: vec![(param.clone(), alt.to_string())],
                    });
                }
            }
        }
        reqs
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let Some(baseline) = context.baseline.as_ref() else {
            return Vec::new();
        };

        if baseline.status_code != 200 || response.status_code != 200 {
            return Vec::new();
        }
        let base_body = baseline.body.as_text().unwrap_or("");
        let alt_body = response.body.as_text().unwrap_or("");
        if !record_like(base_body, alt_body) {
            return Vec::new();
        }
        let (param, alt) = match request.query_params.first() {
            Some((p, v)) => (p.clone(), v.clone()),
            None => return Vec::new(),
        };
        let evidence = format!(
            "Changing the object id '{param}' to {alt} still returned a 200 with a different, record-shaped body (similar size, no error). The endpoint may serve other users' objects by id without an access check.\nThis is NOT confirmed: verify by hand whether {alt} belongs to another user and whether your session should be allowed to read it.\nStatus: Potential - manual verification with a second account required."
        );
        vec![RuleResult::new(&self.metadata.id, "Object reference worth checking for IDOR", RuleSeverity::Medium)
            .with_status(RuleStatus::Potential)
            .with_confidence(RuleConfidence::Low)
            .with_description(&format!("The numeric parameter '{param}' returns other records when changed, with no visible access check."))
            .with_evidence(&evidence)
            .with_record(VerificationRecord::capture(
                "IDOR candidate (manual verify)", &param, &alt, request, context.baseline.as_ref(), response, &evidence,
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
    fn ctx(baseline: HttpResponse) -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test/account?id=1000").with_baseline(baseline)
    }
    fn altered_req(alt: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/account?id=".to_string() + alt,
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("id".into(), alt.into())],
        }
    }

    #[test]
    fn a_different_record_is_flagged_for_manual_check() {
        let base = resp(
            200,
            "{\"id\":1000,\"name\":\"Alice\",\"email\":\"alice@h.test\",\"balance\":500}",
        );
        let alt = resp(
            200,
            "{\"id\":999,\"name\":\"Bob\",\"email\":\"bob@h.test\",\"balance\":9999}",
        );
        let out = IdorRule::new().execute(&ctx(base), &altered_req("999"), &alt);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].confidence, RuleConfidence::Low);
    }

    #[test]
    fn an_access_denied_response_is_not_flagged() {
        let base = resp(
            200,
            "{\"id\":1000,\"name\":\"Alice\",\"email\":\"alice@h.test\"}",
        );
        let alt = resp(
            200,
            "{\"error\":\"Forbidden: you do not have access to this record\"}",
        );
        let out = IdorRule::new().execute(&ctx(base), &altered_req("999"), &alt);
        assert!(out.is_empty());
    }

    #[test]
    fn an_identical_body_is_not_flagged() {
        let base = resp(200, "{\"id\":1000,\"name\":\"Alice\"}");
        let alt = resp(200, "{\"id\":1000,\"name\":\"Alice\"}");
        let out = IdorRule::new().execute(&ctx(base), &altered_req("999"), &alt);
        assert!(out.is_empty());
    }

    #[test]
    fn numeric_params_are_detected() {
        let ps = numeric_params("https://h.test/a?id=5&name=bob&page=2");
        assert!(ps.iter().any(|(k, v)| k == "id" && *v == 5));
        assert!(ps.iter().any(|(k, v)| k == "page" && *v == 2));
        assert!(!ps.iter().any(|(k, _)| k == "name"));
    }
}
