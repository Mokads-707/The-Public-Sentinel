use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const PROBES: &[(&str, &str)] = &[
    ("/actuator/env", "spring boot actuator"),
    ("/actuator/heapdump", "spring heapdump"),
    ("/debug/vars", "expvar/pprof dump"),
    ("/debug/pprof/", "go pprof index"),
    ("/actuator", "actuator index"),
    ("/.well-known/debug", "debug discovery"),
];

pub struct ActuatorRule {
    metadata: RuleMetadata,
}

impl Default for ActuatorRule {
    fn default() -> Self {
        Self::new()
    }
}

impl ActuatorRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-ACTUATOR-001",
                "Debug Endpoint Exposure",
                "Misconfiguration",
            )
            .with_severity(RuleSeverity::High)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["debug", "actuator", "pprof", "exposure"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

fn signature_for(path: &str, body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    match path {
        "/actuator/heapdump" => false,
        "/debug/vars" => low.contains("\"memstats\"") || low.contains("cmdline"),
        "/debug/pprof/" => low.contains("profiles:") || low.contains("heap"),
        "/actuator/env" => low.contains("property") || low.contains("activeprofiles"),
        "/actuator" => low.contains("_links") || low.contains("\"_links\""),
        _ => low.len() > 50 && !low.contains("<html") && !low.contains("<!doctype"),
    }
}

impl ScanRule for ActuatorRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        PROBES
            .iter()
            .map(|(path, _)| {
                let mut r = context.build_get(path);
                r.url = format!(
                    "{}://{}{}",
                    url::Url::parse(&r.url)
                        .map(|u| u.scheme().to_string())
                        .unwrap_or_default(),
                    url::Url::parse(&r.url)
                        .map(|u| u.authority().to_string())
                        .unwrap_or_default(),
                    path
                );
                r
            })
            .collect()
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        if response.status_code != 200 {
            return Vec::new();
        }
        let path = url::Url::parse(&request.url)
            .map(|u| u.path().to_string())
            .unwrap_or_default();
        let Some((probe_path, label)) = PROBES.iter().find(|(p, _)| *p == path) else {
            return Vec::new();
        };
        let body = body_text(response);
        if !signature_for(probe_path, &body) {
            return Vec::new();
        }
        let evidence = format!(
            "A debug/actuator endpoint answered with its characteristic content: {label} at {probe_path}.\nResponse: HTTP {} ({} bytes)\nExcerpt: {}\nStatus: Potential - this endpoint can leak configuration, memory or internals; restrict it to internal access.",
            response.status_code,
            body.len(),
            body.chars().take(120).collect::<String>()
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Debug endpoint exposed",
            RuleSeverity::High,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(&format!(
            "A debug/diagnostic endpoint ({label}) is publicly reachable."
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "debug endpoint probe",
            probe_path,
            "GET",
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

    fn ctx() -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://x.test/")
    }

    fn req(path: &str) -> HttpRequest {
        let mut r = HttpRequest {
            method: "GET".into(),
            url: format!("https://x.test{path}"),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        r.url = format!("https://x.test{path}");
        r
    }

    #[test]
    fn an_actuator_env_dump_is_reported() {
        let out = ActuatorRule::new().execute(
            &ctx(),
            &req("/actuator/env"),
            &resp(200, "{\"propertySources\":[],\"activeProfiles\":[]}"),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::High);
    }

    #[test]
    fn a_pprof_index_is_reported() {
        let out = ActuatorRule::new().execute(
            &ctx(),
            &req("/debug/pprof/"),
            &resp(200, "<html>profiles:<br>/heap</html>"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_404_or_a_page_is_not_reported() {
        assert!(ActuatorRule::new()
            .execute(&ctx(), &req("/actuator/env"), &resp(404, "not found"))
            .is_empty());
        assert!(ActuatorRule::new()
            .execute(
                &ctx(),
                &req("/actuator/env"),
                &resp(200, "<!doctype html><html>site</html>")
            )
            .is_empty());
    }
}
