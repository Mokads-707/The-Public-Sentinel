use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

fn payloads() -> Vec<String> {
    vec![
        "http://169.254.169.254/latest/meta-data/".into(),
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/".into(),
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01".into(),
        "http://metadata.google.internal/computeMetadata/v1/".into(),
        "http://100.100.100.200/latest/meta-data/".into(),
    ]
}

const PARAMS: &[&str] = &[
    "url", "uri", "link", "redirect", "next", "dest", "target", "callback", "image", "img",
    "fetch", "load", "feed", "site", "out", "to", "u", "path", "continue", "return", "proxy",
    "domain", "host", "resource",
];

const FINGERPRINTS: &[&str] = &[
    "ami-launch-index",
    "security-credentials",
    "instance-identity",
    "computemetadata",
    "metadata-flavor",
    "azenvironment",
    "accesskeyid",
    "reservation-id",
    "block-device-mapping",
];

fn fingerprint_in(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    FINGERPRINTS.iter().copied().find(|f| low.contains(f))
}

pub struct SsrfMetadataRule {
    metadata: RuleMetadata,
}

impl Default for SsrfMetadataRule {
    fn default() -> Self {
        Self::new()
    }
}

impl SsrfMetadataRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-SSRF-META-001",
                "SSRF to Cloud Metadata",
                "Injection",
            )
            .with_severity(RuleSeverity::Critical)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["ssrf", "cloud", "metadata", "imds"]),
        }
    }
}

impl ScanRule for SsrfMetadataRule {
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
            "A cloud metadata URL in {} was fetched by the server and its contents came back in the response — the input drives a server-side request (SSRF) reaching the instance metadata service.\nPayload: {value}\nMetadata fingerprint in response: {fp}\nStatus: Potential - metadata can expose IAM credentials; treat as critical.",
            point.label(),
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "SSRF to cloud metadata service",
            RuleSeverity::Critical,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(&format!(
            "The {} causes a server-side fetch that reached the cloud metadata service.",
            point.label()
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "SSRF cloud-metadata (response-based)",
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
            url: "https://h.test/fetch".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("url".into(), v.into())],
        }
    }

    #[test]
    fn aws_metadata_contents_are_reported() {
        let out = SsrfMetadataRule::new().execute(
            &ctx("welcome"),
            &req(&payloads()[1]),
            &resp("ami-launch-index\nhostname\niam/security-credentials/role"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_reflected_url_without_metadata_is_not_reported() {
        let out = SsrfMetadataRule::new().execute(
            &ctx("welcome"),
            &req(&payloads()[0]),
            &resp("You requested http://169.254.169.254/latest/meta-data/ (blocked)"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn fingerprint_already_in_baseline_is_not_reported() {
        let out = SsrfMetadataRule::new().execute(
            &ctx("security-credentials here"),
            &req(&payloads()[1]),
            &resp("security-credentials again"),
        );
        assert!(out.is_empty());
    }
}
