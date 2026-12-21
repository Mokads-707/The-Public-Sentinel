use crate::network::models::{HttpBody, HttpHeader, HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const BATCH: &str = r#"[{"query":"{__typename}"},{"query":"{__typename}"}]"#;

const CANDIDATES: &[&str] = &["/", "/graphql", "/api/graphql", "/v1/graphql", "/query"];

pub struct GraphqlBatchRule {
    metadata: RuleMetadata,
}

impl Default for GraphqlBatchRule {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphqlBatchRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-GRAPHQL-002",
                "GraphQL Query Batching Enabled",
                "Validation",
            )
            .with_severity(RuleSeverity::Medium)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["graphql", "batching", "rate-limit-bypass"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    match &resp.body {
        HttpBody::Text(t) => t.clone(),
        HttpBody::Bytes(b) => String::from_utf8_lossy(b).to_string(),
        HttpBody::Json(v) => v.to_string(),
        HttpBody::Empty => String::new(),
    }
}

fn batch_resolved(text: &str) -> bool {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('[') {
        return false;
    }

    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    compact.matches("\"__typename\"").count() >= 2
}

impl ScanRule for GraphqlBatchRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        CANDIDATES
            .iter()
            .map(|p| {
                let mut req = context.build_post(p, BATCH);
                req.headers.push(HttpHeader {
                    name: "Content-Type".into(),
                    value: "application/json".into(),
                });
                req
            })
            .collect()
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let is_probe = matches!(&request.body, HttpBody::Text(t) if t == BATCH);
        if !is_probe {
            return Vec::new();
        }
        if !batch_resolved(&body_text(response)) {
            return Vec::new();
        }
        let evidence = format!(
            "A batch of two GraphQL queries in one request was executed and returned two results, so an attacker can pack many operations into a single request and bypass per-request rate limits (brute force, OTP checks).\nEndpoint: {}\nStatus: Potential - disable query batching or rate-limit by operation count.",
            request.url,
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "GraphQL query batching enabled",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(
            "The GraphQL endpoint runs batched query arrays, enabling rate-limit bypass.",
        )
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "GraphQL batch executed two queries",
            "body",
            "two-query batch",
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
    use crate::network::models::RequestTiming;
    use std::sync::Arc;

    fn resp(body: &str) -> HttpResponse {
        HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Text(body.into()),
            protocol: "HTTP/1.1".into(),
            content_type: Some("application/json".into()),
            content_length: None,
            timing: RequestTiming::default(),
            url: String::new(),
        }
    }
    fn ctx() -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test/graphql")
    }
    fn probe() -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            url: "https://h.test/graphql".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Text(BATCH.into()),
            query_params: vec![],
        }
    }

    #[test]
    fn a_resolved_batch_is_reported() {
        let body = r#"[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]"#;
        assert_eq!(
            GraphqlBatchRule::new()
                .execute(&ctx(), &probe(), &resp(body))
                .len(),
            1
        );
    }

    #[test]
    fn a_single_object_response_is_not_reported() {
        let body = r#"{"errors":[{"message":"Batching is not supported"}]}"#;
        assert!(GraphqlBatchRule::new()
            .execute(&ctx(), &probe(), &resp(body))
            .is_empty());
    }

    #[test]
    fn an_array_that_resolved_only_once_is_not_reported() {
        let body = r#"[{"data":{"__typename":"Query"}},{"errors":[{"message":"stopped"}]}]"#;
        assert!(GraphqlBatchRule::new()
            .execute(&ctx(), &probe(), &resp(body))
            .is_empty());
    }
}
