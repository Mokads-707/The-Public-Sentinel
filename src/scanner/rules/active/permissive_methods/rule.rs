use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const DANGEROUS: &[&str] = &["PUT", "DELETE", "PATCH", "TRACE"];

pub struct PermissiveMethodsRule {
    metadata: RuleMetadata,
}

impl Default for PermissiveMethodsRule {
    fn default() -> Self {
        Self::new()
    }
}

impl PermissiveMethodsRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-PERMM-001",
                "Permissive HTTP Methods",
                "Misconfiguration",
            )
            .with_severity(RuleSeverity::Low)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["options", "methods", "misconfiguration"]),
        }
    }
}

fn header_value(resp: &HttpResponse, name: &str) -> Option<String> {
    resp.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.clone())
}

fn declared(response: &HttpResponse) -> Vec<String> {
    let text = header_value(response, "Allow")
        .or_else(|| header_value(response, "Access-Control-Allow-Methods"))
        .unwrap_or_default();
    text.split(',')
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| DANGEROUS.contains(&m.as_str()))
        .collect()
}

impl ScanRule for PermissiveMethodsRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let mut options = context.build_get("/");
        options.method = "OPTIONS".into();
        options.url = format!(
            "{}://{}{}",
            scheme_of(&options.url),
            authority_of(&options.url),
            "/"
        );
        vec![options]
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        if request.method != "OPTIONS" {
            return Vec::new();
        }
        if !(200..300).contains(&response.status_code) {
            return Vec::new();
        }
        let found = declared(response);
        if found.is_empty() {
            return Vec::new();
        }
        let evidence = format!(
            "The OPTIONS response to {} declares dangerous methods: {}.\nResponse: HTTP {}\nAllow / Access-Control-Allow-Methods advertises state-changing verbs, so write access may be exposed before any authentication check is examined.\nStatus: Potential - confirm that one of the declared methods is actually accepted on a real resource.",
            request.url,
            found.join(", "),
            response.status_code
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Permissive HTTP methods declared",
            RuleSeverity::Low,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description("OPTIONS advertises state-changing verbs such as PUT or DELETE.")
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "permissive methods probe",
            "header",
            "OPTIONS",
            request,
            context.baseline.as_ref(),
            response,
            &evidence,
        ))]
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

    fn resp(status: u16, headers: &[(&str, &str)]) -> HttpResponse {
        HttpResponse {
            status_code: status,
            status_text: "OK".into(),
            headers: headers
                .iter()
                .map(|(n, v)| crate::network::models::HttpHeader {
                    name: n.to_string(),
                    value: v.to_string(),
                })
                .collect(),
            cookies: vec![],
            body: HttpBody::Text(String::new()),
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

    fn options_req() -> HttpRequest {
        HttpRequest {
            method: "OPTIONS".into(),
            url: "https://x.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn a_put_delete_allow_header_is_reported() {
        let out = PermissiveMethodsRule::new().execute(
            &ctx(),
            &options_req(),
            &resp(200, &[("Allow", "GET, POST, PUT, DELETE, OPTIONS")]),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::Low);
    }

    #[test]
    fn a_cors_allow_methods_header_is_reported() {
        let out = PermissiveMethodsRule::new().execute(
            &ctx(),
            &options_req(),
            &resp(204, &[("Access-Control-Allow-Methods", "GET, PATCH, POST")]),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_get_only_server_is_not_reported() {
        let out = PermissiveMethodsRule::new().execute(
            &ctx(),
            &options_req(),
            &resp(200, &[("Allow", "GET, HEAD, POST, OPTIONS")]),
        );
        assert!(
            out.is_empty(),
            "GET/HEAD/POST are ordinary and not reported"
        );
    }

    #[test]
    fn a_failed_options_is_not_reported() {
        let out = PermissiveMethodsRule::new().execute(
            &ctx(),
            &options_req(),
            &resp(405, &[("Allow", "PUT, DELETE")]),
        );
        assert!(out.is_empty(), "a 405 refusal is correct behavior");
    }
}
