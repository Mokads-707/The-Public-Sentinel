use crate::network::models::{HttpHeader, HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const EVIL_HOST: &str = "sentinel-poison.example";

pub struct HostHeaderRule {
    metadata: RuleMetadata,
}

impl Default for HostHeaderRule {
    fn default() -> Self {
        Self::new()
    }
}

impl HostHeaderRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-HOST-001", "Host Header Injection", "Injection")
                .with_severity(RuleSeverity::Medium)
                .with_confidence(RuleConfidence::High)
                .with_tags(vec![
                    "host-header",
                    "cache-poisoning",
                    "password-reset-poisoning",
                ]),
        }
    }

    fn probe_headers() -> Vec<Vec<HttpHeader>> {
        vec![
            vec![HttpHeader {
                name: "Host".into(),
                value: EVIL_HOST.into(),
            }],
            vec![
                HttpHeader {
                    name: "X-Forwarded-Host".into(),
                    value: EVIL_HOST.into(),
                },
                HttpHeader {
                    name: "X-Forwarded-Server".into(),
                    value: EVIL_HOST.into(),
                },
            ],
        ]
    }
}

fn reflected(resp: &HttpResponse) -> Option<&'static str> {
    let in_location = resp
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("location"))
        .map(|h| h.value.contains(EVIL_HOST))
        .unwrap_or(false);
    if in_location {
        return Some("redirect Location");
    }
    if resp
        .body
        .as_text()
        .map(|b| b.contains(EVIL_HOST))
        .unwrap_or(false)
    {
        return Some("response body");
    }
    None
}

impl ScanRule for HostHeaderRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        Self::probe_headers()
            .into_iter()
            .map(|extra| {
                let mut r = base.clone();
                for h in extra {
                    r.headers
                        .retain(|existing| !existing.name.eq_ignore_ascii_case(&h.name));
                    r.headers.push(h);
                }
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
        let carries_probe = request.headers.iter().any(|h| {
            (h.name.eq_ignore_ascii_case("host") || h.name.eq_ignore_ascii_case("x-forwarded-host"))
                && h.value.contains(EVIL_HOST)
        });
        if !carries_probe {
            return Vec::new();
        }

        if context
            .baseline
            .as_ref()
            .and_then(|b| b.body.as_text())
            .map(|b| b.contains(EVIL_HOST))
            .unwrap_or(false)
        {
            return Vec::new();
        }
        let Some(location) = reflected(response) else {
            return Vec::new();
        };
        let via = request
            .headers
            .iter()
            .find(|h| h.value.contains(EVIL_HOST))
            .map(|h| h.name.clone())
            .unwrap_or_else(|| "Host".into());
        let evidence = format!(
            "A poisoned host sent in '{via}' was reflected in the {location}. The application builds URLs from the request host, so links it generates (password-reset, redirects) can point at an attacker's domain.\nInjected host: {EVIL_HOST}\nStatus: Potential - host-header injection confirmed by reflection."
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Host header injection",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(
            "The application reflects an attacker-controlled Host into generated URLs.",
        )
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "Host header reflection",
            &via,
            EVIL_HOST,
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

    fn resp(status: u16, location: &str, body: &str) -> HttpResponse {
        let mut headers = vec![];
        if !location.is_empty() {
            headers.push(HttpHeader {
                name: "Location".into(),
                value: location.into(),
            });
        }
        HttpResponse {
            status_code: status,
            status_text: String::new(),
            headers,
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
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp(
            200,
            "",
            "<p>welcome to h.test</p>",
        ))
    }
    fn probe() -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/reset".into(),
            headers: vec![HttpHeader {
                name: "Host".into(),
                value: EVIL_HOST.into(),
            }],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn reflected_in_body_is_reported() {
        let out = HostHeaderRule::new().execute(
            &ctx(),
            &probe(),
            &resp(
                200,
                "",
                &format!("<a href=\"https://{EVIL_HOST}/reset?t=1\">reset</a>"),
            ),
        );
        assert_eq!(out.len(), 1);
    }
    #[test]
    fn reflected_in_location_is_reported() {
        let out = HostHeaderRule::new().execute(
            &ctx(),
            &probe(),
            &resp(302, &format!("https://{EVIL_HOST}/next"), ""),
        );
        assert_eq!(out.len(), 1);
    }
    #[test]
    fn accepted_but_not_reflected_is_not_reported() {
        let out = HostHeaderRule::new().execute(
            &ctx(),
            &probe(),
            &resp(200, "", "<p>welcome to h.test</p>"),
        );
        assert!(out.is_empty());
    }
}
