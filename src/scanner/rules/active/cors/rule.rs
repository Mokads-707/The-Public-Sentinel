use crate::network::models::{HttpHeader, HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const EVIL_ORIGIN: &str = "https://sentinel-evil.example";

pub struct CorsRule {
    metadata: RuleMetadata,
}

impl Default for CorsRule {
    fn default() -> Self {
        Self::new()
    }
}

impl CorsRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-CORS-001", "CORS Misconfiguration", "Validation")
                .with_severity(RuleSeverity::High)
                .with_confidence(RuleConfidence::High)
                .with_tags(vec!["cors", "acao", "credentials"]),
        }
    }
}

fn header<'a>(resp: &'a HttpResponse, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.trim())
}

fn weakness(resp: &HttpResponse) -> Option<String> {
    let acao = header(resp, "access-control-allow-origin")?;
    let creds = header(resp, "access-control-allow-credentials")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if acao == EVIL_ORIGIN && creds {
        Some(format!(
            "reflects the request's Origin ({EVIL_ORIGIN}) and allows credentials"
        ))
    } else if acao.eq_ignore_ascii_case("null") && creds {
        Some("allows the 'null' origin with credentials".into())
    } else if acao == "*" && creds {
        Some("sends a wildcard origin together with credentials".into())
    } else {
        None
    }
}

impl ScanRule for CorsRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let mut req = context.build_get("/");
        req.headers.push(HttpHeader {
            name: "Origin".into(),
            value: EVIL_ORIGIN.into(),
        });

        let mut null_req = context.build_get("/");
        null_req.headers.push(HttpHeader {
            name: "Origin".into(),
            value: "null".into(),
        });
        vec![req, null_req]
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let origin = request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("origin"))
            .map(|h| h.value.clone());
        if !matches!(origin.as_deref(), Some(EVIL_ORIGIN) | Some("null")) {
            return Vec::new();
        }
        let Some(reason) = weakness(response) else {
            return Vec::new();
        };
        let acao = header(response, "access-control-allow-origin").unwrap_or("");
        let evidence = format!(
            "The endpoint {reason}. A page on an attacker's origin could read authenticated responses from it.\nRequest Origin: {}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: true\nStatus: Potential - a cross-origin read of credentialed responses is possible.",
            origin.clone().unwrap_or_default()
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "CORS misconfiguration",
            RuleSeverity::High,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description("The CORS policy lets another origin read credentialed responses.")
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "CORS reflected origin with credentials",
            "Origin",
            origin.as_deref().unwrap_or(""),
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

    fn resp(headers: &[(&str, &str)]) -> HttpResponse {
        HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: headers
                .iter()
                .map(|(n, v)| HttpHeader {
                    name: n.to_string(),
                    value: v.to_string(),
                })
                .collect(),
            cookies: vec![],
            body: HttpBody::Empty,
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
        ScanRuleContext::new(c, "https://h.test")
    }
    fn probe(origin: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/api".into(),
            headers: vec![HttpHeader {
                name: "Origin".into(),
                value: origin.into(),
            }],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn reflected_origin_with_credentials_is_reported() {
        let out = CorsRule::new().execute(
            &ctx(),
            &probe(EVIL_ORIGIN),
            &resp(&[
                ("Access-Control-Allow-Origin", EVIL_ORIGIN),
                ("Access-Control-Allow-Credentials", "true"),
            ]),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn wildcard_without_credentials_is_not_reported() {
        let out = CorsRule::new().execute(
            &ctx(),
            &probe(EVIL_ORIGIN),
            &resp(&[("Access-Control-Allow-Origin", "*")]),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn same_origin_echo_without_credentials_is_not_reported() {
        let out = CorsRule::new().execute(
            &ctx(),
            &probe(EVIL_ORIGIN),
            &resp(&[("Access-Control-Allow-Origin", EVIL_ORIGIN)]),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn null_origin_with_credentials_is_reported() {
        let out = CorsRule::new().execute(
            &ctx(),
            &probe("null"),
            &resp(&[
                ("Access-Control-Allow-Origin", "null"),
                ("Access-Control-Allow-Credentials", "true"),
            ]),
        );
        assert_eq!(out.len(), 1);
    }
}
