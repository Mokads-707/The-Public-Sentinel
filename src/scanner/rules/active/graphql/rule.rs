use crate::network::models::{HttpBody, HttpHeader, HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const INTROSPECTION: &str = r#"{"query":"query{__schema{queryType{name} types{name}}}"}"#;

const CANDIDATES: &[&str] = &[
    "/",
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphql/v1",
    "/query",
];

pub struct GraphqlRule {
    metadata: RuleMetadata,
}

impl Default for GraphqlRule {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphqlRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-GRAPHQL-001",
                "GraphQL Introspection Enabled",
                "Validation",
            )
            .with_severity(RuleSeverity::Medium)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["graphql", "introspection", "information-disclosure"]),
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

fn introspection_succeeded(text: &str) -> bool {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("\"data\"")
        && compact.contains("\"__schema\"")
        && compact.contains("\"queryType\"")
        && compact.contains("\"name\":")
        && !compact.contains("\"errors\":[{")
}

impl ScanRule for GraphqlRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        CANDIDATES
            .iter()
            .map(|p| {
                let mut req = context.build_post(p, INTROSPECTION);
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
        let is_probe = matches!(&request.body, HttpBody::Text(t) if t.contains("__schema"));
        if !is_probe {
            return Vec::new();
        }
        let text = body_text(response);
        if !introspection_succeeded(&text) {
            return Vec::new();
        }
        let snippet: String = text.chars().take(400).collect();
        let evidence = format!(
            "A GraphQL introspection query returned the schema, so the full API shape (types, fields, arguments) is exposed to anyone.\nEndpoint: {}\nResponse (truncated): {snippet}\nStatus: Potential - introspection should be disabled in production.",
            request.url,
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "GraphQL introspection enabled",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(
            "The GraphQL endpoint answers introspection queries, exposing its entire schema.",
        )
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "GraphQL introspection returned schema data",
            "body",
            "introspection query",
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
            headers: vec![HttpHeader {
                name: "Content-Type".into(),
                value: "application/json".into(),
            }],
            cookies: vec![],
            body: HttpBody::Text(body.to_string()),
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
            body: HttpBody::Text(INTROSPECTION.into()),
            query_params: vec![],
        }
    }

    #[test]
    fn introspection_schema_is_reported() {
        let body =
            r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}"#;
        let out = GraphqlRule::new().execute(&ctx(), &probe(), &resp(body));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn introspection_disabled_error_is_not_reported() {
        let body = r#"{"errors":[{"message":"GraphQL introspection is not allowed, but the query contained __schema"}]}"#;
        let out = GraphqlRule::new().execute(&ctx(), &probe(), &resp(body));
        assert!(out.is_empty());
    }

    #[test]
    fn a_plain_non_graphql_page_is_not_reported() {
        let out = GraphqlRule::new().execute(
            &ctx(),
            &probe(),
            &resp("<html><body>Not here</body></html>"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn responses_to_other_requests_are_ignored() {
        let other = HttpRequest {
            method: "GET".into(),
            url: "https://h.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        let body = r#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#;
        let out = GraphqlRule::new().execute(&ctx(), &other, &resp(body));
        assert!(out.is_empty());
    }
}
