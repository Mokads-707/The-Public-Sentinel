use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const FINGERPRINTS: &[&str] = &[
    "invalidclassexception",
    "streamcorruptedexception",
    "classnotfoundexception",
    "optionaldataexception",
    "java.io.objectinputstream",
    "com.caucho.hessian",
    "hessianprotocolexception",
    "com.esotericsoftware.kryo",
    "__php_incomplete_class",
    "error at offset",
    "unserialize()",
    "phar error",
    "internal corruption of phar",
    "unpicklingerror",
    "pickle data was truncated",
    "unpickling stack underflow",
    "yaml.constructor",
    "could not determine a constructor for the tag",
    "incompatible marshal file format",
    "marshal data too short",
    "serializationexception",
    "binaryformatter",
    "system.runtime.serialization",
    "losformatter",
    "objectstateformatter",
];

fn payloads() -> Vec<String> {
    vec![
        "rO0ABXNyAAV".into(),
        "O:8:\"stdClass\":1:{s:3:\"foo\"".into(),
        "gASVBQAAAAAAAAD/".into(),
        "BAhbBg".into(),
        "AAEAAAD/////AQ".into(),
        "__HALT_COMPILER();".into(),
        "!!python/object/apply:__sentinel_nonexistent__.probe []".into(),
    ]
}

const PARAMS: &[&str] = &[
    "data",
    "state",
    "session",
    "payload",
    "obj",
    "object",
    "ser",
    "cache",
    "token",
    "viewstate",
];

fn fingerprint_in(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    FINGERPRINTS.iter().copied().find(|f| low.contains(f))
}

pub struct DeserializationRule {
    metadata: RuleMetadata,
}

impl Default for DeserializationRule {
    fn default() -> Self {
        Self::new()
    }
}

impl DeserializationRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-DESER-001",
                "Insecure Deserialization",
                "Injection",
            )
            .with_severity(RuleSeverity::Critical)
            .with_confidence(RuleConfidence::Medium)
            .with_tags(vec!["deserialization", "rce", "injection"]),
        }
    }
}

impl ScanRule for DeserializationRule {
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
        let body = response.body.as_text().unwrap_or("");
        let stripped = crate::scanner::sdk::insertion::unreflected(body, &payloads());
        let body = stripped.as_str();
        let Some(fp) = fingerprint_in(body) else {
            return Vec::new();
        };

        let base = context
            .baseline
            .as_ref()
            .and_then(|b| b.body.as_text())
            .unwrap_or("");
        if fingerprint_in(base).is_some() {
            return Vec::new();
        }
        let known = payloads();
        let Some((point, value)) = crate::scanner::sdk::insertion::injected(request, &known) else {
            return Vec::new();
        };
        let evidence = format!(
            "A malformed serialized blob in {} produced a deserializer error absent from the baseline — the value reaches a native deserializer. No gadget was sent; only a truncated stream.\nError fingerprint: {fp}\nPayload (truncated serialized blob): {value}\nStatus: Potential - insecure deserialization reachable; a real gadget could mean remote code execution.",
            point.label(),
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Insecure deserialization",
            RuleSeverity::Critical,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description(&format!(
            "The {} is deserialized by a native deserializer without validation.",
            point.label()
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "Deserialization error-based",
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
            status_code: 500,
            status_text: "Error".into(),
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
            url: "https://h.test/api".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("data".into(), v.into())],
        }
    }

    #[test]
    fn java_deserialization_error_is_reported() {
        let out = DeserializationRule::new().execute(
            &ctx("ok"),
            &req(&payloads()[0]),
            &resp("java.io.InvalidClassException: local class incompatible"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn php_offset_error_is_reported() {
        let out = DeserializationRule::new().execute(
            &ctx("ok"),
            &req(&payloads()[1]),
            &resp("Notice: unserialize(): Error at offset 0 of 24 bytes"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_generic_500_is_not_reported() {
        let out = DeserializationRule::new().execute(
            &ctx("ok"),
            &req(&payloads()[0]),
            &resp("<h1>500 Internal Server Error</h1>"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn error_already_in_baseline_is_not_reported() {
        let out = DeserializationRule::new().execute(
            &ctx("java.io.InvalidClassException: x"),
            &req(&payloads()[0]),
            &resp("java.io.InvalidClassException: y"),
        );
        assert!(out.is_empty());
    }
}
