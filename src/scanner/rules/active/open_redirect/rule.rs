use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const MARKER_HOST: &str = "sentinel-redirect.example";

fn payloads() -> Vec<String> {
    vec![
        format!("https://{MARKER_HOST}/"),
        format!("//{MARKER_HOST}/"),
        format!("https:{MARKER_HOST}/"),
        format!("/\\{MARKER_HOST}"),
    ]
}

const PARAMS: &[&str] = &[
    "url",
    "next",
    "redirect",
    "redirect_uri",
    "return",
    "returnUrl",
    "dest",
    "destination",
    "continue",
    "r",
    "u",
    "to",
];

pub struct OpenRedirectRule {
    metadata: RuleMetadata,
}

impl Default for OpenRedirectRule {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenRedirectRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-REDIR-001", "Open Redirect", "Validation")
                .with_severity(RuleSeverity::Medium)
                .with_confidence(RuleConfidence::High)
                .with_tags(vec!["open-redirect", "phishing"]),
        }
    }
}

fn location_host_matches(response: &HttpResponse) -> bool {
    response
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("location"))
        .map(|h| {
            let v = h.value.to_ascii_lowercase();

            let after_scheme = v.split_once("//").map(|x| x.1).unwrap_or(&v);
            let host = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            host.contains(MARKER_HOST) || host.ends_with(MARKER_HOST)
        })
        .unwrap_or(false)
}

impl ScanRule for OpenRedirectRule {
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
        let is_redirect = (300..=399).contains(&response.status_code);
        if !is_redirect || !location_host_matches(response) {
            return Vec::new();
        }
        let known = payloads();
        let Some((point, value)) = crate::scanner::sdk::insertion::injected(request, &known) else {
            return Vec::new();
        };
        let location = response
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("location"))
            .map(|h| h.value.clone())
            .unwrap_or_default();
        let evidence = format!(
            "The {} controls the redirect destination. Injecting {value} produced a {} response whose Location points to {MARKER_HOST}:\nLocation: {location}\nStatus: Potential - the target redirects to an external host chosen by the request.",
            point.label(), response.status_code,
        );
        vec![
            RuleResult::new(&self.metadata.id, "Open redirect", RuleSeverity::Medium)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::High)
                .with_description(&format!(
                    "The {} redirects to any host it is given.",
                    point.label()
                ))
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "Controlled redirect destination",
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
    use crate::network::models::{HttpBody, HttpHeader, RequestTiming};
    use std::sync::Arc;

    fn redirect(status: u16, location: &str) -> HttpResponse {
        HttpResponse {
            status_code: status,
            status_text: "Found".into(),
            headers: vec![HttpHeader {
                name: "Location".into(),
                value: location.into(),
            }],
            cookies: vec![],
            body: HttpBody::Empty,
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

    fn req_with(value: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/login".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("next".into(), value.into())],
        }
    }

    #[test]
    fn redirect_to_marker_host_is_reported() {
        let rule = OpenRedirectRule::new();
        let payload = payloads()[0].clone();
        let out = rule.execute(
            &ctx(),
            &req_with(&payload),
            &redirect(302, &format!("https://{MARKER_HOST}/")),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn redirect_to_own_host_is_not_reported() {
        let rule = OpenRedirectRule::new();
        let payload = payloads()[0].clone();

        let out = rule.execute(
            &ctx(),
            &req_with(&payload),
            &redirect(302, "https://h.test/home"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn marker_only_in_path_is_not_reported() {
        let rule = OpenRedirectRule::new();
        let payload = payloads()[0].clone();

        let out = rule.execute(
            &ctx(),
            &req_with(&payload),
            &redirect(302, &format!("https://h.test/go?to={MARKER_HOST}")),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn non_redirect_is_not_reported() {
        let rule = OpenRedirectRule::new();
        let payload = payloads()[0].clone();
        let out = rule.execute(
            &ctx(),
            &req_with(&payload),
            &redirect(200, &format!("https://{MARKER_HOST}/")),
        );
        assert!(out.is_empty());
    }
}
