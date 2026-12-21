use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const A: u32 = 7;
const B: u32 = 191;

fn payloads() -> Vec<String> {
    vec![
        format!("${{{A}*{B}}}"),
        format!("{{{{{A}*{B}}}}}"),
        format!("#{{{A}*{B}}}"),
        format!("<%= {A}*{B} %>"),
        format!("${{{{{A}*{B}}}}}"),
        format!("@({A}*{B})"),
        format!("[[${{{A}*{B}}}]]"),
    ]
}

const PARAMS: &[&str] = &[
    "q", "search", "name", "query", "message", "template", "input", "lang", "page",
];

pub struct SstiRule {
    metadata: RuleMetadata,
}

impl Default for SstiRule {
    fn default() -> Self {
        Self::new()
    }
}

impl SstiRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-SSTI-001",
                "Server-Side Template Injection",
                "Injection",
            )
            .with_severity(RuleSeverity::Critical)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["ssti", "template-injection", "rce"]),
        }
    }
}

impl ScanRule for SstiRule {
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
        let product = (A * B).to_string();
        let body = response.body.as_text().unwrap_or("");
        let base = context
            .baseline
            .as_ref()
            .and_then(|b| b.body.as_text())
            .unwrap_or("");
        let known = payloads();

        let Some((point, value)) = crate::scanner::sdk::insertion::injected(request, &known) else {
            return Vec::new();
        };

        let evaluated =
            body.contains(&product) && !base.contains(&product) && !body.contains(&value);
        if !evaluated {
            return Vec::new();
        }
        let evidence = format!(
            "The template expression {value} was evaluated: the response contains {product} ({A}*{B}), which is absent from the baseline, and the literal expression is not echoed back. This indicates the input reaches a server-side template engine.\nInsertion point: {}\nStatus: Potential - a template expression evaluated; confirm before treating as remote code execution.",
            point.label(),
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Server-side template injection",
            RuleSeverity::Critical,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(&format!(
            "The {} is evaluated by a server-side template engine.",
            point.label()
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "Template expression evaluation",
            point.name(),
            &value,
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

    fn resp(body: &str) -> HttpResponse {
        HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: vec![HttpHeader {
                name: "Content-Type".into(),
                value: "text/html".into(),
            }],
            cookies: vec![],
            body: HttpBody::Text(body.into()),
            protocol: "HTTP/1.1".into(),
            content_type: Some("text/html".into()),
            content_length: None,
            timing: RequestTiming::default(),
            url: String::new(),
        }
    }

    fn ctx_with_baseline(base: &str) -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp(base))
    }

    #[test]
    fn evaluated_expression_is_reported() {
        let rule = SstiRule::new();
        let payload = payloads()[0].clone();
        let mut req = HttpRequest {
            method: "GET".into(),
            url: "https://h.test/?q=".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("q".into(), payload.clone())],
        };
        req.url = format!("https://h.test/?q={payload}");
        let out = rule.execute(
            &ctx_with_baseline("<p>hello</p>"),
            &req,
            &resp("<p>result: 1337</p>"),
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].title.contains("template"));
    }

    #[test]
    fn echoed_expression_is_not_reported() {
        let rule = SstiRule::new();
        let payload = payloads()[0].clone();
        let req = HttpRequest {
            method: "GET".into(),
            url: "https://h.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("q".into(), payload.clone())],
        };
        let out = rule.execute(
            &ctx_with_baseline("<p>hi</p>"),
            &req,
            &resp(&format!("<p>you said {payload}</p>")),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn product_already_in_baseline_is_not_reported() {
        let rule = SstiRule::new();
        let payload = payloads()[0].clone();
        let req = HttpRequest {
            method: "GET".into(),
            url: "https://h.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("q".into(), payload)],
        };

        let out = rule.execute(
            &ctx_with_baseline("<p>order 1337</p>"),
            &req,
            &resp("<p>order 1337</p>"),
        );
        assert!(out.is_empty());
    }
}
