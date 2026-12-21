use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const PARAM: &str = "sentinel_html_probe";

const PAYLOADS: &[&str] = &[
    "<h1>sentinel-marker</h1>",
    "<b>sentinel-marker</b>",
    "<img src=x alt=marker>",
];

pub struct HtmlInjectionRule {
    metadata: RuleMetadata,
}

impl Default for HtmlInjectionRule {
    fn default() -> Self {
        Self::new()
    }
}

impl HtmlInjectionRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-HTML-001", "HTML Injection", "Injection")
                .with_severity(RuleSeverity::Medium)
                .with_confidence(RuleConfidence::High)
                .with_tags(vec!["html-injection", "reflection"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

impl ScanRule for HtmlInjectionRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        PAYLOADS
            .iter()
            .map(|payload| {
                let mut r = base.clone();
                r.query_params
                    .push((PARAM.to_string(), payload.to_string()));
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
        let body = body_text(response);
        let payload = PAYLOADS
            .iter()
            .find(|p| request.url.contains(*p))
            .unwrap_or(&PAYLOADS[0]);
        let Some(marker) = payload.split('>').nth(1).and_then(|i| i.split('<').next()) else {
            return Vec::new();
        };
        if !body.contains(marker) {
            return Vec::new();
        }
        if !body.contains(*payload) {
            return Vec::new();
        }
        let baseline = context.baseline.as_ref().map(body_text).unwrap_or_default();
        if baseline.contains(marker) {
            return Vec::new();
        }
        let evidence = format!(
            "The injected HTML payload came back verbatim in the response, so the parameter's content is rendered as markup.\nPayload: {payload}\nMarker '{marker}' present in the response and absent from the baseline.\nStatus: Potential - the reflection is real; whether it is exploitable depends on the page context.",
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "HTML injection reflected verbatim",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description("An injected HTML fragment is reflected verbatim into the response body.")
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "HTML injection reflection",
            PARAM,
            payload,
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
            status_code: 200,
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

    fn ctx(baseline_body: &str) -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://x.test/").with_baseline(resp(baseline_body))
    }

    fn req_with(payload: &str) -> HttpRequest {
        let mut r = HttpRequest {
            method: "GET".into(),
            url: format!("https://x.test/?{PARAM}={payload}"),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        r.query_params.push((PARAM.into(), payload.into()));
        r
    }

    #[test]
    fn a_verbatim_reflection_is_reported() {
        let out = HtmlInjectionRule::new().execute(
            &ctx("clean"),
            &req_with(PAYLOADS[0]),
            &resp("<div>before <h1>sentinel-marker</h1> after</div>"),
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].evidence.contains("verbatim"));
    }

    #[test]
    fn escaped_output_is_not_reported() {
        let out = HtmlInjectionRule::new().execute(
            &ctx("clean"),
            &req_with(PAYLOADS[0]),
            &resp("<div>&lt;h1&gt;sentinel-marker&lt;/h1&gt;</div>"),
        );
        assert!(out.is_empty(), "escaped reflection is not HTML injection");
    }

    #[test]
    fn a_marker_in_the_baseline_is_not_a_finding() {
        let out = HtmlInjectionRule::new().execute(
            &ctx("<div><h1>sentinel-marker</h1> page text</div>"),
            &req_with(PAYLOADS[0]),
            &resp("<div><h1>sentinel-marker</h1> page text</div>"),
        );
        assert!(out.is_empty());
    }
}
