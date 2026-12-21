use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::rules::active::waf_common::{body_of, refusal};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const PARAM: &str = "sentinel_waf_probe";
const BLOCKED_TITLE: &str = "WAF behavior: probe blocked";
const PASSED_TITLE: &str = "WAF behavior: probe passed";
const INCONCLUSIVE_TITLE: &str = "WAF behavior: inconclusive";

const PAYLOADS: &[&str] = &[
    "<script>alert(1)</script>",
    "' OR 1=1--",
    "../../../../etc/passwd",
    "${7*7}",
    ";cat /etc/passwd",
    "UNION SELECT 1,2,3--",
    "<svg/onload=alert(1)>",
];

pub struct WafBehaviorRule {
    metadata: RuleMetadata,
}

impl Default for WafBehaviorRule {
    fn default() -> Self {
        Self::new()
    }
}

impl WafBehaviorRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-WAF-001", "WAF Behavior", "Configuration")
                .with_severity(RuleSeverity::Informational)
                .with_confidence(RuleConfidence::High)
                .with_tags(vec!["aws", "waf", "cloudfront", "edge", "measurement"]),
        }
    }
}

fn probe_value(request: &HttpRequest) -> Option<String> {
    if let Some((_, value)) = request.query_params.iter().find(|(name, _)| name == PARAM) {
        return Some(value.clone());
    }
    url::Url::parse(&request.url)
        .ok()?
        .query_pairs()
        .find(|(name, _)| name.as_ref() == PARAM)
        .map(|(_, value)| value.into_owned())
}

impl ScanRule for WafBehaviorRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        PAYLOADS
            .iter()
            .map(|payload| {
                let mut request = base.clone();
                crate::scanner::payload::inserter::set_query_param(&mut request, PARAM, payload);
                request
            })
            .collect()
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

        if refusal(baseline.status_code, body_of(baseline), &baseline.headers).is_some() {
            return Vec::new();
        }
        let Some(payload) = probe_value(request) else {
            return Vec::new();
        };

        let signal = refusal(response.status_code, body_of(response), &response.headers);
        let (title, description, evidence) = match &signal {
            Some(why) => (
                BLOCKED_TITLE,
                format!("The probe `{payload}` was refused ({why}) while the baseline was not."),
                format!("Probe: {payload}\nResult: HTTP {} ({why})\nBaseline: HTTP {}\nMeaning: the edge/WAF or the application's input validation reacts to this shape.", response.status_code, baseline.status_code),
            ),
            None if response.status_code == baseline.status_code => (
                PASSED_TITLE,
                format!("The probe `{payload}` returned the same status as the baseline."),
                format!("Probe: {payload}\nResult: HTTP {} (same as baseline)\nBaseline: HTTP {}\nMeaning: no filtering was observed for this shape.", response.status_code, baseline.status_code),
            ),


            None => (
                INCONCLUSIVE_TITLE,
                format!("The probe `{payload}` returned a different status from the baseline, but not a known refusal."),
                format!("Probe: {payload}\nResult: HTTP {}\nBaseline: HTTP {}\nMeaning: inconclusive; this status is not a recognised block response, so no filtering conclusion is drawn.", response.status_code, baseline.status_code),
            ),
        };

        vec![
            RuleResult::new(&self.metadata.id, title, RuleSeverity::Informational)
                .with_status(RuleStatus::Informational)
                .with_confidence(RuleConfidence::High)
                .with_description(&description)
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "WAF behavior measurement",
                    PARAM,
                    &payload,
                    request,
                    Some(baseline),
                    response,
                    &evidence,
                )),
        ]
    }

    fn analyze(&self, results: &[RuleResult]) -> Vec<RuleResult> {
        if results.is_empty() {
            return Vec::new();
        }
        let blocked: Vec<&RuleResult> = results
            .iter()
            .filter(|r| r.title == BLOCKED_TITLE)
            .collect();
        if !blocked.is_empty() {
            let mut merged = blocked[0].clone();
            merged.title = "Edge/WAF filtering observed".into();
            merged.description = format!(
                "{} of {} probes were refused while the unmodified baseline was not. This shows the edge/WAF (or the application's input validation) reacts to common attack shapes; it does not show that any payload gets past it.",
                blocked.len(),
                results.len(),
            );
            merged.evidence = blocked
                .iter()
                .map(|r| r.evidence.clone())
                .collect::<Vec<_>>()
                .join("\n\n");
            merged.status = RuleStatus::Informational;
            merged.severity = RuleSeverity::Informational;
            merged.confidence = RuleConfidence::High;
            return vec![merged];
        }

        let mut merged = results[0].clone();
        if let Some(inconclusive) = results.iter().find(|r| r.title == INCONCLUSIVE_TITLE) {
            merged = inconclusive.clone();
            merged.title = "WAF behavior inconclusive".into();
            merged.description = format!(
                "{} of {} probes returned a status that is neither the baseline nor a recognised block response, so no filtering conclusion is drawn.",
                results.iter().filter(|r| r.title == INCONCLUSIVE_TITLE).count(),
                results.len(),
            );
            merged.evidence = results
                .iter()
                .map(|r| r.evidence.clone())
                .collect::<Vec<_>>()
                .join("\n\n");
            merged.status = RuleStatus::Informational;
            merged.severity = RuleSeverity::Informational;
            merged.confidence = RuleConfidence::Low;
            return vec![merged];
        }

        merged.title = "No WAF filtering observed for common payloads".into();
        merged.description = format!(
            "All {} probes returned the baseline status, so no edge/WAF filtering was observed for these shapes. The application may still reject them downstream; this is an observation, not a vulnerability.",
            results.len(),
        );
        merged.evidence = results
            .iter()
            .map(|r| r.evidence.clone())
            .collect::<Vec<_>>()
            .join("\n\n");
        merged.status = RuleStatus::Informational;
        merged.severity = RuleSeverity::Informational;
        merged.confidence = RuleConfidence::Medium;
        vec![merged]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;
    use crate::network::models::{HttpBody, RequestTiming};
    use std::sync::Arc;

    fn resp(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status_code: status,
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

    fn ctx(baseline: HttpResponse) -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://portal.example.test/").with_baseline(baseline)
    }

    fn req(payload: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: format!("https://portal.example.test/?{PARAM}={payload}"),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![(PARAM.into(), payload.into())],
        }
    }

    #[test]
    fn a_blocked_probe_is_reported_as_an_observation() {
        let rule = WafBehaviorRule::new();
        let out = rule.execute(
            &ctx(resp(200, "ok")),
            &req("' OR 1=1--"),
            &resp(403, "<html>Request blocked</html>"),
        );
        assert_eq!(out.len(), 1);
        let merged = rule.analyze(&out);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].title, "Edge/WAF filtering observed");
        assert_eq!(merged[0].status, RuleStatus::Informational);
        assert_eq!(merged[0].severity, RuleSeverity::Informational);
        assert!(merged[0].evidence.contains("request blocked"));
    }

    #[test]
    fn a_passing_probe_is_reported_as_no_filtering() {
        let rule = WafBehaviorRule::new();
        let out = rule.execute(
            &ctx(resp(200, "ok")),
            &req("<script>alert(1)</script>"),
            &resp(200, "ok"),
        );
        let merged = rule.analyze(&out);
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged[0].title,
            "No WAF filtering observed for common payloads"
        );
        assert_eq!(merged[0].severity, RuleSeverity::Informational);
    }

    #[test]
    fn a_refused_baseline_skips_the_measurement() {
        let out = WafBehaviorRule::new().execute(
            &ctx(resp(403, "Access Denied")),
            &req("x"),
            &resp(403, "Access Denied"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn an_ordinary_response_is_not_flagged_as_a_vulnerability() {
        let rule = WafBehaviorRule::new();
        let out = rule.execute(
            &ctx(resp(200, "ok")),
            &req("<svg/onload=alert(1)>"),
            &resp(200, "ok"),
        );
        let merged = rule.analyze(&out);
        assert!(merged
            .iter()
            .all(|r| r.severity == RuleSeverity::Informational));
        assert!(merged.iter().all(|r| r.status == RuleStatus::Informational));
    }

    #[test]
    fn a_different_status_that_is_not_a_refusal_is_inconclusive() {
        let rule = WafBehaviorRule::new();
        let out = rule.execute(
            &ctx(resp(200, "ok")),
            &req("<svg/onload=alert(1)>"),
            &resp(404, "not found"),
        );
        let merged = rule.analyze(&out);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].title, "WAF behavior inconclusive");
        assert_eq!(merged[0].severity, RuleSeverity::Informational);
    }

    #[test]
    fn one_request_per_payload() {
        let requests = WafBehaviorRule::new().build_requests(&ctx(resp(200, "ok")));
        assert_eq!(requests.len(), PAYLOADS.len());
        assert!(requests
            .iter()
            .all(|r| r.query_params.iter().any(|(k, _)| k == PARAM)));
    }
}
