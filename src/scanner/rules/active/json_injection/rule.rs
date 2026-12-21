use crate::network::models::HttpBody;
use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const KEY: &str = "sentinel_probe";

pub struct JsonInjectionRule {
    metadata: RuleMetadata,
}

impl Default for JsonInjectionRule {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonInjectionRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-JSONI-001",
                "JSON Structure Injection",
                "Injection",
            )
            .with_severity(RuleSeverity::Medium)
            .with_confidence(RuleConfidence::Medium)
            .with_tags(vec!["json", "type-confusion", "prototype"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

#[cfg(test)]
fn confused_body(original: &str, key: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(original).ok()?;
    let mut obj = v.as_object()?.clone();
    obj.insert(key.to_string(), serde_json::json!({"injected": true}));
    serde_json::to_string(&serde_json::Value::Object(obj)).ok()
}

impl ScanRule for JsonInjectionRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        let mut r = base.clone();
        r.method = "POST".into();
        r.body = HttpBody::Text(format!("{{\"{KEY}\":\"original\"}}"));
        r.headers.push(crate::network::models::HttpHeader {
            name: "Content-Type".into(),
            value: "application/json".into(),
        });
        let mut second = base.clone();
        second.method = "POST".into();
        second.body = HttpBody::Text(format!("{{\"{KEY}\":{{\"injected\":true}}}}"));
        second.headers.push(crate::network::models::HttpHeader {
            name: "Content-Type".into(),
            value: "application/json".into(),
        });
        vec![r, second]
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
        let injected_json = format!("\"{KEY}\":{{\"injected\":true}}");
        let echoed = body.contains(&injected_json) || body.contains("\"injected\":true");
        if !echoed {
            return Vec::new();
        }
        let baseline = context.baseline.as_ref().map(body_text).unwrap_or_default();
        if baseline.contains(&injected_json) {
            return Vec::new();
        }
        let evidence = format!(
            "A JSON string value was re-submitted as an object and the structure came back echoed in the response. An application that re-serializes unvalidated input leaks its internal shape, and the same confusion is the first step in prototype-pollution style attacks on Node stacks.\nInjected structure: {{\"{KEY}\":{{\"injected\":true}}}}\nStatus: Potential - the echo is proven; impact depends on how the shape is consumed.",
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "JSON structure echoed back",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description("A string value re-typed as an object is echoed back in the response.")
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "JSON structure injection",
            KEY,
            "object",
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

    fn ctx(status: u16, baseline: &str) -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://x.test/").with_baseline(resp(status, baseline))
    }

    fn build_requests() -> Vec<HttpRequest> {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        JsonInjectionRule::new().build_requests(&ScanRuleContext::new(client, "https://x.test/"))
    }

    #[test]
    fn confused_body_rewrites_the_string_value() {
        let out = confused_body("{\"name\":\"x\",\"other\":1}", "name").unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(v["name"].is_object());
        assert_eq!(v["name"]["injected"], serde_json::json!(true));
        assert_eq!(v["other"], serde_json::json!(1), "other fields survive");
    }

    #[test]
    fn a_string_field_that_stays_a_string_is_not_reported() {
        let reqs = build_requests();
        let out = JsonInjectionRule::new().execute(
            &ctx(200, "{\"sentinel_probe\":\"original\"}"),
            &reqs[0],
            &resp(200, "{\"sentinel_probe\":\"original\"}"),
        );
        assert!(
            out.is_empty(),
            "a plain echo of the string is not structure injection"
        );
    }

    #[test]
    fn an_object_echo_is_reported() {
        let reqs = build_requests();
        let out = JsonInjectionRule::new().execute(
            &ctx(200, "{\"sentinel_probe\":\"original\"}"),
            &reqs[1],
            &resp(200, "{\"sentinel_probe\":{\"injected\":true}}"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn two_requests_are_sent_in_order() {
        let reqs = build_requests();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].body.as_text().unwrap().contains("\"original\""));
        assert!(reqs[1]
            .body
            .as_text()
            .unwrap()
            .contains("\"injected\":true"));
    }
}
