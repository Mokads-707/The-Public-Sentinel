use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const PROBES: &[&str] = &[
    "/main.js.map",
    "/app.js.map",
    "/bundle.js.map",
    "/index.js.map",
    "/static/js/main.js.map",
    "/assets/index.js.map",
];

pub struct SourceMapRule {
    metadata: RuleMetadata,
}

impl Default for SourceMapRule {
    fn default() -> Self {
        Self::new()
    }
}

impl SourceMapRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-SRCMAP-001",
                "Source Map Exposure",
                "Information Disclosure",
            )
            .with_severity(RuleSeverity::Low)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["sourcemap", "javascript", "disclosure"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

fn is_sourcemap_json(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    low.contains("\"version\"")
        && (low.contains("\"sources\"") || low.contains("\"sourcescontent\""))
}

impl ScanRule for SourceMapRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        PROBES
            .iter()
            .map(|p| {
                let mut r = context.build_get(p);
                r.url = format!("{}://{}{}", scheme_of(&r.url), authority_of(&r.url), p);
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
        if response.status_code != 200 {
            return Vec::new();
        }
        let body = body_text(response);
        if !is_sourcemap_json(&body) {
            return Vec::new();
        }
        let evidence = format!(
            "A source map file is publicly served at {}.\nResponse: HTTP {} ({} bytes)\nSource maps expose the original source code of minified bundles, including comments and internal paths.\nStatus: Potential - remove the .map files from production deployments.",
            request.url,
            response.status_code,
            body.len()
        );
        vec![
            RuleResult::new(&self.metadata.id, "Source map exposed", RuleSeverity::Low)
                .with_status(RuleStatus::Potential)
                .with_confidence(RuleConfidence::High)
                .with_description(
                    "A .map source map file is publicly reachable and exposes original sources.",
                )
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "source map probe",
                    "path",
                    "GET",
                    request,
                    context.baseline.as_ref(),
                    response,
                    &evidence,
                )),
        ]
    }
}

fn scheme_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|u| u.scheme().to_string())
        .unwrap_or_else(|_| "https".into())
}

fn authority_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|u| u.authority().to_string())
        .unwrap_or_default()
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

    fn ctx() -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://x.test/")
    }

    fn req(path: &str) -> HttpRequest {
        let mut r = HttpRequest {
            method: "GET".into(),
            url: format!("https://x.test{path}"),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        r.url = format!("https://x.test{path}");
        r
    }

    #[test]
    fn a_sourcemap_json_is_reported() {
        let out = SourceMapRule::new().execute(
            &ctx(),
            &req("/main.js.map"),
            &resp(200, "{\"version\":3,\"sources\":[\"src/app.ts\"]}"),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::Low);
    }

    #[test]
    fn a_missing_or_invalid_map_is_not_reported() {
        assert!(SourceMapRule::new()
            .execute(&ctx(), &req("/main.js.map"), &resp(404, "not found"))
            .is_empty());
        assert!(SourceMapRule::new()
            .execute(&ctx(), &req("/main.js.map"), &resp(200, "{\"version\":1}"))
            .is_empty());
    }
}
