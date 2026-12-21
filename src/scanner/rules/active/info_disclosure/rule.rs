use regex::Regex;

use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

pub struct InfoDisclosureRule {
    metadata: RuleMetadata,
    secrets: Vec<(&'static str, Regex)>,
}

impl Default for InfoDisclosureRule {
    fn default() -> Self {
        Self::new()
    }
}

impl InfoDisclosureRule {
    pub fn new() -> Self {
        let specs: &[(&str, &str)] = &[
            ("AWS access key", r"AKIA[0-9A-Z]{16}"),
            ("Google API key", r"AIza[0-9A-Za-z_\-]{35}"),
            ("GitHub personal token", r"ghp_[0-9A-Za-z]{36}"),
            ("GitHub fine-grained token", r"github_pat_[0-9A-Za-z_]{40,}"),
            ("Slack token", r"xox[baprs]-[0-9A-Za-z-]{10,48}"),
            ("Stripe live secret key", r"sk_live_[0-9A-Za-z]{24,}"),
            ("Google OAuth access token", r"ya29\.[0-9A-Za-z_\-]{20,}"),
            (
                "Private key block",
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
            ),
            (
                "JSON Web Token",
                r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
            ),
        ];
        let secrets = specs
            .iter()
            .filter_map(|(name, pat)| Regex::new(pat).ok().map(|re| (*name, re)))
            .collect();
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-INFO-001",
                "Information Disclosure",
                "Information Disclosure",
            )
            .with_severity(RuleSeverity::High)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["disclosure", "secrets", "fingerprint"]),
            secrets,
        }
    }
}

fn redact(m: &str) -> String {
    let prefix: String = m.chars().take(6).collect();
    format!("{prefix}… ({} chars, redacted)", m.chars().count())
}

fn header<'a>(resp: &'a HttpResponse, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

impl ScanRule for InfoDisclosureRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        vec![context.build_get("/")]
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let mut results = Vec::new();
        let body = response.body.as_text().unwrap_or("");

        for (name, re) in &self.secrets {
            if let Some(m) = re.find(body) {
                let evidence = format!(
                    "A {name} appears in the response body. Secrets must never be served to clients.\nMatch: {}\nStatus: Potential - rotate the exposed credential and remove it from the response.",
                    redact(m.as_str()),
                );
                results.push(
                    RuleResult::new(
                        &self.metadata.id,
                        &format!("Secret leaked in response: {name}"),
                        RuleSeverity::High,
                    )
                    .with_status(RuleStatus::Potential)
                    .with_confidence(RuleConfidence::High)
                    .with_description(&format!("A {name} was found in the response body."))
                    .with_evidence(&evidence)
                    .with_record(VerificationRecord::capture(
                        "Secret in response",
                        "body",
                        name,
                        request,
                        context.baseline.as_ref(),
                        response,
                        &evidence,
                    )),
                );
            }
        }

        let mut fp = Vec::new();
        for h in ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"] {
            if let Some(v) = header(response, h) {
                if !v.trim().is_empty() {
                    fp.push(format!("{h}: {v}"));
                }
            }
        }
        if !fp.is_empty() {
            let evidence = format!(
                "The server advertises its technology and version in response headers, which helps an attacker target known vulnerabilities.\n{}\nStatus: Informational - suppress version banners where possible.",
                fp.join("\n"),
            );
            results.push(
                RuleResult::new(
                    &self.metadata.id,
                    "Technology/version disclosed in headers",
                    RuleSeverity::Informational,
                )
                .with_status(RuleStatus::Informational)
                .with_confidence(RuleConfidence::High)
                .with_description("Response headers reveal the server technology and version.")
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "Version banner",
                    "headers",
                    "fingerprint",
                    request,
                    context.baseline.as_ref(),
                    response,
                    &evidence,
                )),
            );
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;
    use crate::network::models::{HttpBody, HttpHeader, RequestTiming};
    use std::sync::Arc;

    fn resp(body: &str, headers: &[(&str, &str)]) -> HttpResponse {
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
            body: HttpBody::Text(body.into()),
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
    fn req() -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn an_aws_key_is_reported_and_redacted() {
        let out = InfoDisclosureRule::new().execute(
            &ctx(),
            &req(),
            &resp("config: AKIAIOSFODNN7EXAMPLE end", &[]),
        );
        assert_eq!(out.iter().filter(|r| r.title.contains("AWS")).count(), 1);
        let ev = &out
            .iter()
            .find(|r| r.title.contains("AWS"))
            .unwrap()
            .evidence;
        assert!(
            !ev.contains("AKIAIOSFODNN7EXAMPLE"),
            "the full key must be redacted"
        );
        assert!(ev.contains("redacted"));
    }

    #[test]
    fn a_clean_page_reports_no_secret() {
        let out =
            InfoDisclosureRule::new().execute(&ctx(), &req(), &resp("<html>welcome</html>", &[]));
        assert!(out.iter().all(|r| !r.title.contains("Secret")));
    }

    #[test]
    fn a_version_banner_is_informational() {
        let out = InfoDisclosureRule::new().execute(
            &ctx(),
            &req(),
            &resp(
                "ok",
                &[("Server", "Apache/2.4.49"), ("X-Powered-By", "PHP/7.2.1")],
            ),
        );
        assert_eq!(
            out.iter()
                .filter(|r| r.title.contains("Technology"))
                .count(),
            1
        );
    }

    #[test]
    fn a_private_key_block_is_reported() {
        let out = InfoDisclosureRule::new().execute(
            &ctx(),
            &req(),
            &resp("-----BEGIN RSA PRIVATE KEY-----\nMIIE...", &[]),
        );
        assert!(out.iter().any(|r| r.title.contains("Private key")));
    }
}
