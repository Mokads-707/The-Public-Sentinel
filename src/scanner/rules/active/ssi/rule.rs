use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::insertion;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const A: u32 = 7919;
const B: u32 = 13;

fn payloads() -> Vec<String> {
    vec![
        format!("<!--#config timefmt=\"{A}x{B}\" --><!--#echo var=\"DATE_LOCAL\" -->"),
        format!("<!--#set var=\"p\" value=\"${{{A}*{B}}}\" --><!--#echo var=\"p\" -->"),
    ]
}

const PARAMS: &[&str] = &[
    "q", "search", "name", "msg", "message", "page", "lang", "input", "comment",
];

pub struct SsiRule {
    metadata: RuleMetadata,
}

impl Default for SsiRule {
    fn default() -> Self {
        Self::new()
    }
}

impl SsiRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-SSI-001",
                "Server-Side Includes Injection",
                "Injection",
            )
            .with_severity(RuleSeverity::High)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["ssi", "injection"]),
        }
    }
}

impl ScanRule for SsiRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        let mut reqs = Vec::new();
        for p in payloads() {
            reqs.extend(insertion::variants(&base, PARAMS, &p));
        }
        reqs
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let body = response.body.as_text().unwrap_or("");
        let base = context
            .baseline
            .as_ref()
            .and_then(|b| b.body.as_text())
            .unwrap_or("");
        let product = (A as u64 * B as u64).to_string();

        let Some((point, value)) = insertion::injected(request, &payloads()) else {
            return Vec::new();
        };

        let evaluated =
            body.contains(&product) && !base.contains(&product) && !body.contains(&value);
        if !evaluated {
            return Vec::new();
        }
        let evidence = format!(
            "An SSI directive injected into {} was executed: the response contains {product} ({A}×{B}), absent from the baseline, while the literal directive is not echoed back. The server parses Server-Side Includes in this input.\nPayload: {value}\nStatus: Potential - SSI parsing confirmed; exec directives may allow command execution.",
            point.label(),
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Server-side includes injection",
            RuleSeverity::High,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(&format!(
            "The {} is parsed for Server-Side Includes directives.",
            point.label()
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "SSI directive executed",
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
    fn ctx(base: &str) -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp(base))
    }
    fn req(v: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/s".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("q".into(), v.into())],
        }
    }

    #[test]
    fn executed_directive_is_reported() {
        let product = (A as u64 * B as u64).to_string();
        let out = SsiRule::new().execute(
            &ctx("hello"),
            &req(&payloads()[1]),
            &resp(&format!("<p>{product}</p>")),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn echoed_directive_is_not_reported() {
        let p = payloads()[1].clone();
        let out = SsiRule::new().execute(&ctx("hello"), &req(&p), &resp(&format!("<p>{p}</p>")));
        assert!(out.is_empty());
    }

    #[test]
    fn product_in_baseline_is_not_reported() {
        let product = (A as u64 * B as u64).to_string();
        let out = SsiRule::new().execute(&ctx(&product), &req(&payloads()[1]), &resp(&product));
        assert!(out.is_empty());
    }
}
