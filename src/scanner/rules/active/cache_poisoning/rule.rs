use crate::network::models::{HttpHeader, HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const MARKER: &str = "sentinel-cache-poison.example";
const POISON_HEADERS: &[&str] = &[
    "X-Forwarded-Host",
    "X-Forwarded-Scheme",
    "X-Host",
    "X-Original-URL",
];

pub struct CachePoisoningRule {
    metadata: RuleMetadata,
}

impl Default for CachePoisoningRule {
    fn default() -> Self {
        Self::new()
    }
}

impl CachePoisoningRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-CACHE-001", "Web Cache Poisoning", "Validation")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["cache", "poisoning", "header"]),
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
    for name in [
        "x-cache",
        "x-cache-status",
        "cf-cache-status",
        "x-proxy-cache",
    ] {
        if let Some(v) = header(resp, name) {
            if v.to_ascii_lowercase().contains("hit") {
                return true;
            }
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

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

fn marker_in_response(resp: &HttpResponse) -> bool {
    if body_text(resp).to_ascii_lowercase().contains(MARKER) {
        return true;
    }
    if let Some(loc) = header(resp, "location") {
        if loc.to_ascii_lowercase().contains(MARKER) {
            return true;
        }
    }
    false
}

fn probe_header(request: &HttpRequest) -> Option<&str> {
    request
        .headers
        .iter()
        .find(|h| {
            POISON_HEADERS
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&h.name))
                && h.value.contains(MARKER)
        })
        .map(|h| h.name.as_str())
}

impl ScanRule for CachePoisoningRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        POISON_HEADERS
            .iter()
            .map(|name| {
                let mut r = base.clone();
                r.headers.push(HttpHeader {
                    name: (*name).to_string(),
                    value: MARKER.to_string(),
                });
                r
            })
            .collect()
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let Some(hname) = probe_header(request) else {
            return Vec::new();
        };
        if !marker_in_response(response) || !has_cache_indicator(response) {
            return Vec::new();
        }

        if context
            .baseline
            .as_ref()
            .map(marker_in_response)
            .unwrap_or(false)
        {
            return Vec::new();
        }
        let cc = header(response, "cache-control").unwrap_or("");
        let xc = header(response, "x-cache")
            .or_else(|| header(response, "cf-cache-status"))
            .unwrap_or("");
        let evidence = format!(
            "An unkeyed header ({hname}: {MARKER}) is reflected by the origin and the response advertises caching.\n\
             A cache that keys only on the URL may store and serve the poisoned response to other users.\n\
             Cache-Control: {cc}\nX-Cache: {xc}\n\
             Status: Potential - confirm that a second request returns the poisoned value before exploiting.",
        );
        vec![
            RuleResult::new(&self.metadata.id, "Web cache poisoning", RuleSeverity::High)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::Medium)
                .with_description(
                    "An unkeyed request header is reflected into a cacheable response.",
                )
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "Unkeyed header reflection with caching",
                    hname,
                    MARKER,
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
    use crate::network::models::{HttpBody, HttpHeader, RequestTiming};
    use std::sync::Arc;

    fn resp(body: &str, headers: &[(&str, &str)]) -> HttpResponse {
        HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: headers
                .iter()
                .map(|(n, v)| HttpHeader {
                    name: n.to_string(),
                    value: v.to_string(),
                })
                .collect(),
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
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp(base, &[]))
    }
    fn req() -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/".into(),
            headers: vec![HttpHeader {
                name: "X-Forwarded-Host".into(),
                value: MARKER.into(),
            }],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn reflected_marker_with_cache_is_reported() {
        let out = CachePoisoningRule::new().execute(
            &ctx("normal page"),
            &req(),
            &resp(
                &format!("<a href=\"https://{MARKER}/\">x</a>"),
                &[("X-Cache", "HIT"), ("Cache-Control", "public, max-age=600")],
            ),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn reflection_without_cache_is_not_reported() {
        let out =
            CachePoisoningRule::new().execute(&ctx("normal page"), &req(), &resp(MARKER, &[]));
        assert!(out.is_empty());
    }

    #[test]
    fn cache_without_reflection_is_not_reported() {
        let out = CachePoisoningRule::new().execute(
            &ctx("normal page"),
            &req(),
            &resp("normal page", &[("X-Cache", "HIT")]),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn marker_already_in_baseline_is_not_reported() {
        let out = CachePoisoningRule::new().execute(
            &ctx(MARKER),
            &req(),
            &resp(MARKER, &[("X-Cache", "HIT")]),
        );
        assert!(out.is_empty());
    }
}
