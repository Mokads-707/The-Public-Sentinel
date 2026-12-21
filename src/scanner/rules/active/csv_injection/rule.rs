use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const PARAM: &str = "sentinel_csv_probe";

const PAYLOADS: &[&str] = &[
    "sentinel=HYPERLINK(\"http://attacker.test\",\"click\")",
    "sentinel=cmd|' /C calc'!A1",
    "sentinel@SUM(1+1)",
];

pub struct CsvInjectionRule {
    metadata: RuleMetadata,
}

impl Default for CsvInjectionRule {
    fn default() -> Self {
        Self::new()
    }
}

impl CsvInjectionRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-CSV-001", "CSV Formula Injection", "Injection")
                .with_severity(RuleSeverity::Medium)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["csv", "formula-injection", "reflection"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

fn formula_start(payload: &str) -> &str {
    payload.split('=').nth(1).unwrap_or(payload)
}

impl ScanRule for CsvInjectionRule {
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
            .find(|p| request.url.contains(**p))
            .unwrap_or(&PAYLOADS[0]);
        if !body.contains(*payload) {
            return Vec::new();
        }
        let baseline = context.baseline.as_ref().map(body_text).unwrap_or_default();
        if baseline.contains(*payload) {
            return Vec::new();
        }
        let evidence = format!(
            "A spreadsheet formula was reflected verbatim into the response. If this content ever lands in an exported CSV or spreadsheet, the formula executes on the reviewer's machine when the file is opened.\nPayload: {payload}\nFormula body: {}\nStatus: Potential - the reflection is proven; exploitation requires an export path.",
            formula_start(payload)
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "CSV formula reflected verbatim",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description(
            "An injected spreadsheet formula is reflected verbatim into the response.",
        )
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "CSV formula reflection",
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
    fn a_verbatim_formula_is_reported() {
        let out = CsvInjectionRule::new().execute(
            &ctx("clean"),
            &req_with(PAYLOADS[1]),
            &resp("<div>result: sentinel=cmd|' /C calc'!A1</div>"),
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].evidence.contains("export path"));
    }

    #[test]
    fn a_sanitized_reflection_is_not_reported() {
        let out = CsvInjectionRule::new().execute(
            &ctx("clean"),
            &req_with(PAYLOADS[1]),
            &resp("<div>result: sentinel'=cmd|' /C calc'!A1</div>"),
        );
        assert!(out.is_empty(), "a quote-escaped payload is neutralized");
    }

    #[test]
    fn a_baseline_hit_is_not_a_finding() {
        let payload = PAYLOADS[0];
        let out = CsvInjectionRule::new().execute(
            &ctx(&format!("export: {payload}")),
            &req_with(payload),
            &resp(&format!("export: {payload}")),
        );
        assert!(out.is_empty());
    }
}
