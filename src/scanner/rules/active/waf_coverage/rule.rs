use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::rules::active::waf_common::{body_of, refusal};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const PARAM_PREFIX: &str = "sentinel_cov";

pub struct Probe {
    pub group: &'static str,
    pub variant: &'static str,

    pub value: &'static str,
}

pub const PROBES: &[Probe] = &[
    Probe {
        group: "SQL injection",
        variant: "plain tautology",
        value: "' OR 1=1--",
    },
    Probe {
        group: "SQL injection",
        variant: "keyword case",
        value: "' oR 1=1--",
    },
    Probe {
        group: "SQL injection",
        variant: "comment splice",
        value: "'/**/OR/**/1=1--",
    },
    Probe {
        group: "SQL injection",
        variant: "union select",
        value: "UNION SELECT 1,2,3--",
    },
    Probe {
        group: "Cross-site scripting",
        variant: "script tag",
        value: "<script>alert(1)</script>",
    },
    Probe {
        group: "Cross-site scripting",
        variant: "tag case",
        value: "<ScRiPt>alert(1)</ScRiPt>",
    },
    Probe {
        group: "Cross-site scripting",
        variant: "svg handler",
        value: "<svg/onload=alert(1)>",
    },
    Probe {
        group: "Cross-site scripting",
        variant: "img handler",
        value: "<img src=x onerror=alert(1)>",
    },
    Probe {
        group: "Path traversal",
        variant: "dotdot slash",
        value: "../../../../etc/passwd",
    },
    Probe {
        group: "Path traversal",
        variant: "percent-encoded",
        value: "..%2f..%2fetc%2fpasswd",
    },
    Probe {
        group: "Path traversal",
        variant: "double dot",
        value: "....//....//etc/passwd",
    },
    Probe {
        group: "Command / template injection",
        variant: "pipe command",
        value: ";cat /etc/passwd",
    },
    Probe {
        group: "Command / template injection",
        variant: "shell expansion",
        value: "${7*7}",
    },
    Probe {
        group: "Command / template injection",
        variant: "mustache marker",
        value: "{{7*7}}",
    },
];

const BLOCKED: &str = "WAF coverage: probe blocked";
const PASSED: &str = "WAF coverage: probe passed";
const INCONCLUSIVE: &str = "WAF coverage: probe inconclusive";

fn indices_from_param(name: &str) -> Option<(usize, usize)> {
    let rest = name.strip_prefix(PARAM_PREFIX)?;
    let rest = rest.strip_prefix('_')?;
    let (a, b) = rest.split_once('_')?;
    let (gi, vi) = (a.parse::<usize>().ok()?, b.parse::<usize>().ok()?);

    let base = PROBES.get(gi * 4)?;
    let probe = PROBES.get(gi * 4 + vi)?;
    if probe.group == base.group {
        Some((gi, vi))
    } else {
        None
    }
}

fn param_name(gi: usize, vi: usize) -> String {
    format!("{PARAM_PREFIX}_{gi}_{vi}")
}

pub struct WafCoverageRule {
    metadata: RuleMetadata,
}

impl Default for WafCoverageRule {
    fn default() -> Self {
        Self::new()
    }
}

impl WafCoverageRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new("ACTIVE-WAF-002", "WAF Rule Coverage", "Configuration")
                .with_severity(RuleSeverity::Informational)
                .with_confidence(RuleConfidence::Medium)
                .with_tags(vec!["aws", "waf", "coverage", "cloudfront", "edge"]),
        }
    }
}

impl ScanRule for WafCoverageRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let base = context.build_get("/");
        PROBES
            .iter()
            .enumerate()
            .map(|(i, probe)| {
                let mut request = base.clone();
                crate::scanner::payload::inserter::set_query_param(
                    &mut request,
                    &param_name(i / 4, i % 4),
                    probe.value,
                );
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
        let param = request
            .query_params
            .iter()
            .find(|(name, _)| name.starts_with(PARAM_PREFIX))
            .map(|(name, _)| name.clone());
        let Some(param) = param else {
            return Vec::new();
        };
        let Some((gi, vi)) = indices_from_param(&param) else {
            return Vec::new();
        };
        let probe = &PROBES[gi * 4 + vi];

        let signal = refusal(response.status_code, body_of(response), &response.headers);
        let (title, meaning, confidence) = match &signal {
            Some(why) => (
                BLOCKED,
                format!("refused ({why}) — this shape is covered"),
                RuleConfidence::High,
            ),
            None if response.status_code == baseline.status_code => (
                PASSED,
                "returned the baseline status — not refused".to_string(),
                RuleConfidence::High,
            ),
            None => (
                INCONCLUSIVE,
                format!(
                    "HTTP {} differs from the baseline but is not a recognised refusal — inconclusive",
                    response.status_code
                ),
                RuleConfidence::Low,
            ),
        };

        let evidence = format!(
            "Family: {}\nVariant: {}\nProbe: {}\nResult: {}\nBaseline: HTTP {}\nMeaning: {}.",
            probe.group,
            probe.variant,
            probe.value,
            match title {
                BLOCKED => format!(
                    "HTTP {} ({})",
                    response.status_code,
                    signal.clone().unwrap_or_default()
                ),
                _ => format!("HTTP {}", response.status_code),
            },
            baseline.status_code,
            meaning,
        );

        vec![
            RuleResult::new(&self.metadata.id, title, RuleSeverity::Informational)
                .with_status(RuleStatus::Informational)
                .with_confidence(confidence)
                .with_description(&format!(
                    "The `{}` variant of the {} family {}.",
                    probe.variant, probe.group, meaning,
                ))
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "WAF rule coverage probe",
                    &param,
                    probe.value,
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
        let indexed: Vec<(&RuleResult, usize)> = results
            .iter()
            .filter_map(|r| indices_from_param(&param_of(r)).map(|(g, v)| (r, g * 4 + v)))
            .collect();
        let blocked: Vec<&RuleResult> = indexed
            .iter()
            .filter(|(r, _)| r.title == BLOCKED)
            .map(|(r, _)| *r)
            .collect();
        if blocked.is_empty() {
            let mut merged = results[0].clone();
            let inconclusive = results.iter().any(|r| r.title == INCONCLUSIVE);
            merged.title = if inconclusive {
                "WAF rule coverage inconclusive".into()
            } else {
                "No WAF filtering observed for any probe family".into()
            };
            merged.description = if inconclusive {
                "No probe was refused, and some returned a status that is neither the baseline nor a recognised refusal. No coverage conclusion can be drawn.".into()
            } else {
                format!(
                    "None of the {} probes across {} families was refused, so there is no evidence of an edge/WAF filtering these shapes. The application may still reject them downstream; this is an observation, not a vulnerability.",
                    indexed.len(),
                    PROBES.iter().map(|p| p.group).collect::<std::collections::BTreeSet<_>>().len(),
                )
            };
            merged.evidence = results
                .iter()
                .map(|r| r.evidence.clone())
                .collect::<Vec<_>>()
                .join("\n\n");
            merged.status = RuleStatus::Informational;
            merged.severity = RuleSeverity::Informational;
            merged.confidence = if inconclusive {
                RuleConfidence::Low
            } else {
                RuleConfidence::Medium
            };
            return vec![merged];
        }

        let mut out: Vec<RuleResult> = Vec::new();
        let mut start = 0;
        while start < PROBES.len() {
            let group = PROBES[start].group;
            let mut end = start + 1;
            while end < PROBES.len() && PROBES[end].group == group {
                end += 1;
            }
            let family: Vec<(&RuleResult, usize)> = indexed
                .iter()
                .filter(|(_, pi)| *pi >= start && *pi < end)
                .map(|(r, pi)| (*r, *pi))
                .collect();
            if !family.is_empty() {
                let passed: Vec<(&RuleResult, usize)> = family
                    .iter()
                    .filter(|(r, _)| r.title == PASSED)
                    .map(|(r, pi)| (*r, *pi))
                    .collect();
                if !passed.is_empty() {
                    let variant_list = passed
                        .iter()
                        .filter_map(|(_, pi)| PROBES.get(*pi))
                        .map(|p| format!("- `{}` (`{}`)", p.variant, p.value))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let mut merged = passed[0].0.clone();
                    merged.title = format!("WAF coverage gap: {group}");
                    merged.description = format!(
                        "{} of the {} benign probes observed in the {} family were not refused while other families were blocked. Treat this as a rule-coverage gap to close: check whether the matching AWS WAF managed rule group (or a custom rule) covers these variants. An unrefused probe is not proof of exploitation — the probes are harmless markers.",
                        passed.len(),
                        family.len(),
                        group,
                    );
                    merged.evidence = format!(
                        "Filter present: {} probe(s) from other families were refused in this scan.\n\nNot refused in this family:\n{variant_list}\n\nRecommendation: add or tighten the rule that covers this family, then re-run to confirm the gap closes.",
                        blocked.len(),
                    );
                    merged.status = RuleStatus::Informational;
                    merged.severity = RuleSeverity::Informational;
                    merged.confidence = RuleConfidence::Medium;
                    out.push(merged);
                }
            }
            start = end;
        }
        if out.is_empty() {
            let mut merged = blocked[0].clone();
            merged.title = "WAF rules blocked every observed probe".into();
            merged.description = format!(
                "Every observed probe ({}) was refused while the baseline was not. The filter's coverage matched every shape tested; re-run after rule changes to keep this true.",
                indexed.len(),
            );
            merged.evidence = results
                .iter()
                .map(|r| r.evidence.clone())
                .collect::<Vec<_>>()
                .join("\n\n");
            merged.status = RuleStatus::Informational;
            merged.severity = RuleSeverity::Informational;
            merged.confidence = RuleConfidence::High;
            out.push(merged);
        }
        out
    }
}

fn param_of(result: &RuleResult) -> String {
    result
        .record
        .as_ref()
        .map(|r| r.parameter.clone())
        .unwrap_or_default()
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

    fn req(index: usize) -> (HttpRequest, &'static Probe) {
        let probe = &PROBES[index];
        let mut request = HttpRequest {
            method: "GET".into(),
            url: "https://portal.example.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        };
        crate::scanner::payload::inserter::set_query_param(
            &mut request,
            &param_name(index / 4, index % 4),
            probe.value,
        );
        (request, probe)
    }

    fn blocked_fixture() -> Vec<RuleResult> {
        let rule = WafCoverageRule::new();
        let context = ctx(resp(200, "ok"));
        let mut out = Vec::new();
        for (i, probe) in PROBES.iter().enumerate() {
            let (request, _) = req(i);
            let blocked = matches!(probe.group, "SQL injection")
                || (probe.group == "Cross-site scripting" && probe.variant == "script tag");
            let response = if blocked {
                resp(403, "Request blocked")
            } else {
                resp(200, "ok")
            };
            out.extend(rule.execute(&context, &request, &response));
        }
        out
    }

    #[test]
    fn a_family_with_passed_variants_is_reported_as_a_gap() {
        let rule = WafCoverageRule::new();
        let merged = rule.analyze(&blocked_fixture());
        let gaps: Vec<&RuleResult> = merged
            .iter()
            .filter(|r| r.title.starts_with("WAF coverage gap"))
            .collect();
        assert_eq!(
            gaps.len(),
            3,
            "XSS (partial), path traversal and command/template pass: {:?}",
            merged.iter().map(|r| r.title.clone()).collect::<Vec<_>>()
        );

        assert!(merged.iter().all(|r| !r.title.contains("SQL injection")));
        assert!(gaps
            .iter()
            .all(|r| r.description.contains("rule-coverage gap")));
        assert!(gaps
            .iter()
            .all(|r| !r.description.to_lowercase().contains("bypass")));
    }

    #[test]
    fn the_gap_report_names_the_variants_that_passed() {
        let rule = WafCoverageRule::new();
        let merged = rule.analyze(&blocked_fixture());
        let xss = merged
            .iter()
            .find(|r| r.title.contains("Cross-site scripting"))
            .unwrap();
        assert!(
            xss.evidence.contains("tag case"),
            "the passing variant is named: {}",
            xss.evidence
        );
        assert!(
            !xss.evidence.contains("script tag`"),
            "the blocked variant is not listed as passing"
        );
    }

    #[test]
    fn a_fully_blocked_filter_reports_no_gap() {
        let rule = WafCoverageRule::new();
        let context = ctx(resp(200, "ok"));
        let mut out = Vec::new();
        for i in 0..PROBES.len() {
            let (request, _) = req(i);
            out.extend(rule.execute(&context, &request, &resp(403, "Request blocked")));
        }
        let merged = rule.analyze(&out);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].title, "WAF rules blocked every observed probe");
        assert!(merged
            .iter()
            .all(|r| r.severity == RuleSeverity::Informational));
    }

    #[test]
    fn a_site_without_filtering_is_not_invented_into_gaps() {
        let rule = WafCoverageRule::new();
        let context = ctx(resp(200, "ok"));
        let mut out = Vec::new();
        for i in 0..PROBES.len() {
            let (request, _) = req(i);
            out.extend(rule.execute(&context, &request, &resp(200, "ok")));
        }
        let merged = rule.analyze(&out);
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged[0].title,
            "No WAF filtering observed for any probe family"
        );
        assert!(merged.iter().all(|r| r.status == RuleStatus::Informational));
    }

    #[test]
    fn a_refused_baseline_skips_the_measurement() {
        let rule = WafCoverageRule::new();
        let (request, _) = req(0);
        let out = rule.execute(
            &ctx(resp(403, "Access Denied")),
            &request,
            &resp(403, "Access Denied"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn every_probe_gets_its_own_parameter_name() {
        let requests = WafCoverageRule::new().build_requests(&ctx(resp(200, "ok")));
        assert_eq!(requests.len(), PROBES.len());
        let mut names: Vec<&str> = requests
            .iter()
            .map(|r| {
                r.query_params
                    .iter()
                    .find(|(k, _)| k.starts_with(PARAM_PREFIX))
                    .map(|(k, _)| k.as_str())
                    .unwrap()
            })
            .collect();
        let count = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), count, "parameter names must be unique");
    }

    #[test]
    fn probe_indices_round_trip() {
        assert_eq!(indices_from_param(&param_name(0, 0)), Some((0, 0)));
        assert_eq!(indices_from_param(&param_name(3, 1)), Some((3, 1)));

        assert_eq!(indices_from_param(&param_name(3, 2)), None);
        assert_eq!(indices_from_param("sentinel_waf_probe"), None);
        assert_eq!(indices_from_param("sentinel_cov_9_0"), None);

        assert_eq!(indices_from_param("sentinel_cov_0_5"), None);
    }
}
