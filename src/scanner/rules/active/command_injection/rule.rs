use std::time::Duration;

use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const SLEEP_SECS: u64 = 7;

fn payloads() -> Vec<String> {
    let s = SLEEP_SECS;
    vec![
        format!("; sleep {s}"),
        format!("| sleep {s}"),
        format!("& sleep {s}"),
        format!("&& sleep {s}"),
        format!("$(sleep {s})"),
        format!("`sleep {s}`"),
        format!("; ping -c {s} 127.0.0.1"),
    ]
}

const PARAMS: &[&str] = &[
    "cmd", "command", "host", "ip", "ping", "domain", "name", "file", "q", "query", "exec", "run",
];

pub struct CommandInjectionRule {
    metadata: RuleMetadata,
}

impl Default for CommandInjectionRule {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandInjectionRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-CMDI-001", "OS Command Injection", "Injection")
                .with_severity(RuleSeverity::Critical)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["command-injection", "rce", "time-based"]),
        }
    }
}

impl ScanRule for CommandInjectionRule {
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
        let Some(baseline) = context.baseline.as_ref() else {
            return Vec::new();
        };
        let base_ms = baseline.timing.total_duration.as_millis() as u64;
        let test_ms = response.timing.total_duration.as_millis() as u64;

        let abs = Duration::from_secs(SLEEP_SECS).as_millis() as u64 - 2000;
        let slow = test_ms >= abs && test_ms >= base_ms.saturating_add(abs);
        if !slow {
            return Vec::new();
        }
        let known = payloads();
        let Some((point, value)) = crate::scanner::sdk::insertion::injected(request, &known) else {
            return Vec::new();
        };
        let evidence = format!(
            "A command that sleeps for {SLEEP_SECS}s made the response much slower than the baseline, which suggests the {} is passed to a shell.\nBaseline: {base_ms} ms\nWith payload: {test_ms} ms\nPayload: {value}\nStatus: Potential - timing is noisy; the out-of-band check is what confirms command execution.",
            point.label(),
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "OS command injection (timing)",
            RuleSeverity::Critical,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::Medium)
        .with_description(&format!(
            "The {} appears to be passed to an operating-system shell.",
            point.label()
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "Time-based command injection",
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
    use std::time::Instant;

    fn resp(ms: u64) -> HttpResponse {
        HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            protocol: "HTTP/1.1".into(),
            content_type: None,
            content_length: None,
            timing: RequestTiming {
                started_at: Instant::now(),
                total_duration: Duration::from_millis(ms),
                ..Default::default()
            },
            url: String::new(),
        }
    }

    fn ctx(base_ms: u64) -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test").with_baseline(resp(base_ms))
    }

    fn req(value: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/ping".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![("host".into(), value.into())],
        }
    }

    #[test]
    fn a_clear_delay_is_reported() {
        let rule = CommandInjectionRule::new();
        let out = rule.execute(&ctx(120), &req(&payloads()[0]), &resp(7100));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_fast_response_is_not_reported() {
        let rule = CommandInjectionRule::new();
        let out = rule.execute(&ctx(120), &req(&payloads()[0]), &resp(140));
        assert!(out.is_empty());
    }

    #[test]
    fn a_uniformly_slow_server_is_not_reported() {
        let rule = CommandInjectionRule::new();
        let out = rule.execute(&ctx(7000), &req(&payloads()[0]), &resp(7100));
        assert!(out.is_empty());
    }
}
