use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const SUFFIX: &str = "/sentinel-wcd.css";
const SENSITIVE_MARKERS: &[&str] = &["account", "email", "profile", "user", "balance"];

pub struct WebCacheDeceptionRule {
    metadata: RuleMetadata,
}

impl Default for WebCacheDeceptionRule {
    fn default() -> Self {
        Self::new()
    }
}

impl WebCacheDeceptionRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-WCD-001", "Web Cache Deception", "Validation")
                .with_severity(RuleSeverity::Medium)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["cache", "deception", "privacy"]),
        }
    }
}

fn header<'a>(resp: &'a HttpResponse, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.trim())
}

fn has_cache_indicator(resp: &HttpResponse) -> bool {
    if let Some(v) = header(resp, "x-cache") {
        if v.to_ascii_lowercase().contains("hit") {
            return true;
        }
    }
    if let Some(v) = header(resp, "age") {
        if v.parse::<u64>().unwrap_or(0) > 0 {
            return true;
        }
    }
    if let Some(v) = header(resp, "cache-control") {
        let l = v.to_ascii_lowercase();
        if l.contains("public") || l.contains("max-age") {
            return true;
        }
    }
    false
}

fn sensitive_body(body: &str) -> bool {
    let l = body.to_ascii_lowercase();
    SENSITIVE_MARKERS.iter().any(|m| l.contains(m))
}

fn weakness(resp: &HttpResponse) -> bool {
    resp.status_code == 200 && has_cache_indicator(resp) && sensitive_body(&body_text(resp))
}

fn body_text(resp: &HttpResponse) -> String {
    match &resp.body {
        crate::network::models::HttpBody::Text(s) => s.clone(),
        crate::network::models::HttpBody::Json(v) => v.to_string(),
        crate::network::models::HttpBody::Bytes(b) => String::from_utf8_lossy(b).to_string(),
        _ => String::new(),
    }
}

impl ScanRule for WebCacheDeceptionRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        vec![context.build_get(SUFFIX)]
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        if !request.url.ends_with(SUFFIX) {
            return Vec::new();
        }
        if !weakness(response) {
            return Vec::new();
        }
        let cc = header(response, "cache-control").unwrap_or("");
        let xc = header(response, "x-cache").unwrap_or("");
        let age = header(response, "age").unwrap_or("");
        let evidence = format!(
            "A sensitive response was returned for a cacheable, static-looking URL ({SUFFIX}) \
             and the response advertises caching. A shared cache may store the private content \
             and serve it to other users.\n\
             URL: {}\nX-Cache: {}\nAge: {}\nCache-Control: {}\n\
             Status: Potential - confirm cache behaviour by hand before exploiting.",
            request.url, xc, age, cc
        );
        vec![RuleResult::new(&self.metadata.id, "Web cache deception", RuleSeverity::Medium)
            .with_status(RuleStatus::Potential)
            .with_confidence(RuleConfidence::Medium)
            .with_description("A sensitive endpoint may be cached under a static-looking URL, exposing private data to other users.")
            .with_evidence(&evidence)
            .with_record(VerificationRecord::capture(
                "Sensitive content served for cacheable static suffix",
                "path",
                SUFFIX,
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

    fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        HttpResponse {
            status_code: status,
            status_text: "OK".into(),
            headers: headers
                .iter()
                .map(|(n, v)| HttpHeader {
                    name: n.to_string(),
                    value: v.to_string(),
                })
                .collect(),
            cookies: vec![],
            body: HttpBody::Text(body.to_string()),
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
        ScanRuleContext::new(c, "https://h.test")
    }

    fn probe() -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/sentinel-wcd.css".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn cached_sensitive_response_is_reported() {
        let out = WebCacheDeceptionRule::new().execute(
            &ctx(),
            &probe(),
            &resp(
                200,
                &[
                    ("X-Cache", "HIT"),
                    ("Cache-Control", "public, max-age=3600"),
                ],
                "account email profile",
            ),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn age_header_counts_as_cache_indicator() {
        let out = WebCacheDeceptionRule::new().execute(
            &ctx(),
            &probe(),
            &resp(200, &[("Age", "120")], "user balance"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn missing_cache_headers_not_reported() {
        let out = WebCacheDeceptionRule::new().execute(
            &ctx(),
            &probe(),
            &resp(200, &[], "account email profile"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn not_sensitive_body_not_reported() {
        let out = WebCacheDeceptionRule::new().execute(
            &ctx(),
            &probe(),
            &resp(200, &[("X-Cache", "HIT")], "hello world"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn non_200_not_reported() {
        let out = WebCacheDeceptionRule::new().execute(
            &ctx(),
            &probe(),
            &resp(404, &[("X-Cache", "HIT")], "account email profile"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn non_probe_url_not_reported() {
        let out = WebCacheDeceptionRule::new().execute(
            &ctx(),
            &HttpRequest {
                method: "GET".into(),
                url: "https://h.test/api".into(),
                headers: vec![],
                cookies: vec![],
                body: HttpBody::Empty,
                query_params: vec![],
            },
            &resp(200, &[("X-Cache", "HIT")], "account email profile"),
        );
        assert!(out.is_empty());
    }
}
