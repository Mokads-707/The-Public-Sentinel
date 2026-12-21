use std::sync::Arc;

use serde::Serialize;

use crate::network::client::HttpClient;
use crate::network::config::HttpClientConfig;
use crate::scanner::chains::{self, FindingFacts, Link};
use crate::scanner::pipeline::executor::PipelineExecutor;
use crate::scanner::rules::active::actuator::rule::ActuatorRule;
use crate::scanner::rules::active::autoindex::rule::AutoIndexRule;
use crate::scanner::rules::active::cache_poisoning::rule::CachePoisoningRule;
use crate::scanner::rules::active::command_injection::rule::CommandInjectionRule;
use crate::scanner::rules::active::cors::rule::CorsRule;
use crate::scanner::rules::active::crlf::rule::CrlfRule;
use crate::scanner::rules::active::csv_injection::rule::CsvInjectionRule;
use crate::scanner::rules::active::deserialization::rule::DeserializationRule;
use crate::scanner::rules::active::exposed_files::rule::ExposedFilesRule;
use crate::scanner::rules::active::graphql::batch::GraphqlBatchRule;
use crate::scanner::rules::active::graphql::rule::GraphqlRule;
use crate::scanner::rules::active::host_header::rule::HostHeaderRule;
use crate::scanner::rules::active::hpp::rule::HppRule;
use crate::scanner::rules::active::html_injection::rule::HtmlInjectionRule;
use crate::scanner::rules::active::idor::rule::IdorRule;
use crate::scanner::rules::active::info_disclosure::rule::InfoDisclosureRule;
use crate::scanner::rules::active::json_injection::rule::JsonInjectionRule;
use crate::scanner::rules::active::ldap::rule::LdapRule;
use crate::scanner::rules::active::mass_assignment::rule::MassAssignmentRule;
use crate::scanner::rules::active::method_override::rule::MethodOverrideRule;
use crate::scanner::rules::active::nosql::rule::NoSqlRule;
use crate::scanner::rules::active::open_redirect::rule::OpenRedirectRule;
use crate::scanner::rules::active::orm::rule::OrmRule;
use crate::scanner::rules::active::path_traversal::rule::PathTraversalRule;
use crate::scanner::rules::active::permissive_methods::rule::PermissiveMethodsRule;
use crate::scanner::rules::active::prototype_pollution::rule::PrototypePollutionRule;
use crate::scanner::rules::active::s3_bucket::rule::S3BucketRule;
use crate::scanner::rules::active::sqli::rule::SqliRule;
use crate::scanner::rules::active::srcmap::rule::SourceMapRule;
use crate::scanner::rules::active::ssi::rule::SsiRule;
use crate::scanner::rules::active::ssrf_metadata::rule::SsrfMetadataRule;
use crate::scanner::rules::active::ssti::rule::SstiRule;
use crate::scanner::rules::active::url_override::rule::OriginalUrlRule;
use crate::scanner::rules::active::verb_tampering::rule::VerbTamperingRule;
use crate::scanner::rules::active::waf_behavior::rule::WafBehaviorRule;
use crate::scanner::rules::active::waf_coverage::rule::WafCoverageRule;
use crate::scanner::rules::active::web_cache_deception::WebCacheDeceptionRule;
use crate::scanner::rules::active::xpath::rule::XpathRule;
use crate::scanner::rules::active::xquery::rule::XQueryRule;
use crate::scanner::rules::active::xslt::rule::XsltRule;
use crate::scanner::rules::active::xss::rule::XssRule;
use crate::scanner::rules::active::xst::rule::XstRule;
use crate::scanner::rules::active::xxe::rule::XxeRule;
use crate::scanner::sdk::record::{corroborate, VerificationRecord};
use crate::scanner::sdk::result::RuleStatus;
use crate::scanner::sdk::rule::ScanRule;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub target: String,
    pub scope: Option<String>,

    pub passive_only: bool,

    pub oob: bool,

    pub both_schemes: bool,

    pub login: Option<crate::scanner::auth_step::LoginStep>,

    pub rules: Option<Vec<String>>,
    pub http: HttpClientConfig,
}

#[derive(Debug, Clone, Serialize)]
pub struct CliFinding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,

    pub status: String,
    pub confidence: String,
    pub endpoint: String,
    pub parameter: String,
    pub description: String,
    pub evidence: String,
    pub references: String,

    pub gate: Option<serde_json::Value>,

    pub reproduction: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub tool: &'static str,
    pub version: &'static str,
    pub target: String,
    pub scope: String,
    pub started_at: String,
    pub finished_at: String,
    pub requests_sent: usize,
    pub skipped_out_of_scope: usize,
    pub findings: Vec<CliFinding>,
    pub links: Vec<Link>,
}

fn emit(
    r: &crate::scanner::sdk::result::RuleResult,
    seen: &mut std::collections::HashSet<String>,
    facts: &mut Vec<FindingFacts>,
    findings: &mut Vec<CliFinding>,
) {
    if !seen.insert(format!("{}|{}", r.rule_id, r.title)) {
        return;
    }
    let gate = r.record.as_ref().map(|rec| rec.derive_gate(r.confidence));
    let status = match &gate {
        Some(g) => VerificationRecord::gate_status(g, r.status),
        None => r.status,
    };
    let id = uuid::Uuid::new_v4().to_string();
    let rec = r.record.clone().unwrap_or_default();
    facts.push(FindingFacts {
        id: id.clone(),
        title: r.title.clone(),
        severity: r.severity.label().into(),
        status: status.label().into(),
        endpoint: rec.endpoint.clone(),
        parameter: rec.parameter.clone(),
        observed: rec.observed.clone(),
    });
    findings.push(CliFinding {
        id,
        rule_id: r.rule_id.clone(),
        title: r.title.clone(),
        severity: r.severity.label().into(),
        status: status.label().into(),
        confidence: r.confidence.label().into(),
        endpoint: rec.endpoint.clone(),
        parameter: rec.parameter.clone(),
        description: r.description.clone(),
        evidence: r.evidence.clone(),
        references: r.references.clone(),
        gate: gate.map(|g| serde_json::to_value(g).unwrap_or_default()),
        reproduction: rec.reproduction.clone(),
    });
}

fn add_passive(
    results: Vec<crate::scanner::passive::models::ScanResult>,
    probe: &crate::network::models::HttpRequest,
    resp: &crate::network::models::HttpResponse,
    findings: &mut Vec<CliFinding>,
    facts: &mut Vec<FindingFacts>,
) {
    for r in results {
        let id = uuid::Uuid::new_v4().to_string();
        let rec = VerificationRecord::capture(
            &format!("Passive: {}", r.rule_id),
            "",
            "",
            probe,
            None,
            resp,
            &r.evidence,
        );
        facts.push(FindingFacts {
            id: id.clone(),
            title: r.title.clone(),
            severity: r.severity.label().into(),
            status: "Potential".into(),
            endpoint: rec.endpoint.clone(),
            parameter: String::new(),
            observed: rec.observed.clone(),
        });
        findings.push(CliFinding {
            id,
            rule_id: r.rule_id.clone(),
            title: r.title.clone(),
            severity: r.severity.label().into(),
            status: "Potential".into(),
            confidence: r.confidence.label().into(),
            endpoint: rec.endpoint.clone(),
            parameter: String::new(),
            description: r.description.clone(),
            evidence: r.evidence.clone(),
            references: r.references.clone(),
            gate: None,
            reproduction: rec.reproduction.clone(),
        });
    }
}

pub async fn run_scan(opts: &ScanOptions) -> anyhow::Result<ScanReport> {
    let scope = match &opts.scope {
        Some(s) => s.clone(),
        None => crate::scope::project::host_of(&opts.target)
            .ok_or_else(|| anyhow::anyhow!("target has no host: {}", opts.target))?,
    };
    if !crate::scope::project::url_in_scope(&opts.target, &scope) {
        anyhow::bail!(
            "{} is outside the scope {scope}. Nothing was sent.",
            opts.target
        );
    }
    let started_at = chrono::Utc::now().to_rfc3339();
    let client = Arc::new(HttpClient::new(opts.http.clone())?);

    if let Some(login) = &opts.login {
        login
            .establish(&client, &scope)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
    }
    let mut findings: Vec<CliFinding> = Vec::new();
    let mut facts: Vec<FindingFacts> = Vec::new();
    let mut sent = 0usize;
    let mut skipped = 0usize;

    let passive_enabled = opts
        .rules
        .as_ref()
        .map(|ids| !ids.is_empty() && ids.iter().any(|s| s.trim() == "passive"))
        .unwrap_or(true);

    let probe = crate::network::request_builder::RequestBuilder::get(&opts.target).build();

    match client.execute(probe.clone()).await {
        Ok(resp) => {
            sent += 1;
            let rs = crate::scanner::passive::builtin::analyze(&probe, &resp);
            if passive_enabled {
                add_passive(rs, &probe, &resp, &mut findings, &mut facts);
            }
        }
        Err(e) => {
            let msg = e.to_string();
            let low = msg.to_lowercase();
            let hint = if low.contains("certificate")
                || low.contains("tls")
                || low.contains("invalid peer")
                || low.contains("unknownissuer")
            {
                " If this is a staging server with a self-signed certificate, pass --insecure."
            } else if low.contains("dns") || low.contains("lookup") {
                " Check the host name for a typo."
            } else {
                ""
            };
            anyhow::bail!("could not reach {}: {msg}.{hint}", opts.target);
        }
    }

    if opts.both_schemes {
        if let Some((http_url, https_url)) = crate::scanner::transport::both_urls(&opts.target) {
            if crate::scope::project::url_in_scope(&http_url, &scope)
                && crate::scope::project::url_in_scope(&https_url, &scope)
            {
                let mut cfg = opts.http.clone();
                cfg.follow_redirects = false;
                let nf = HttpClient::new(cfg)?;
                let mut got: Vec<(
                    crate::network::models::HttpRequest,
                    Result<crate::network::models::HttpResponse, String>,
                )> = Vec::new();
                for u in [&http_url, &https_url] {
                    let req = crate::network::request_builder::RequestBuilder::get(u).build();
                    let r = nf.execute(req.clone()).await.map_err(|e| e.to_string());
                    sent += 1;
                    got.push((req, r));
                }
                let as_probe = |r: &Result<crate::network::models::HttpResponse, String>| match r {
                    Ok(resp) => crate::scanner::transport::Probe::Reached {
                        status: resp.status_code,
                        location: resp
                            .headers
                            .iter()
                            .find(|h| h.name.eq_ignore_ascii_case("location"))
                            .map(|h| h.value.clone()),
                    },
                    Err(e) => crate::scanner::transport::Probe::Failed(e.clone()),
                };
                let (hp, sp) = (as_probe(&got[0].1), as_probe(&got[1].1));

                let other = if opts.target.starts_with("https://") {
                    &got[0]
                } else {
                    &got[1]
                };
                if let Ok(resp) = &other.1 {
                    let rs = crate::scanner::passive::builtin::analyze(&other.0, resp);
                    if passive_enabled {
                        add_passive(rs, &other.0, resp, &mut findings, &mut facts);
                    }
                }
                if let (req, Ok(resp)) = (&got[0].0, &got[0].1) {
                    let rs = crate::scanner::transport::assess(
                        &http_url,
                        &hp,
                        &https_url,
                        &sp,
                        uuid::Uuid::new_v4(),
                    );
                    add_passive(rs, req, resp, &mut findings, &mut facts);
                }
            }
        }
    }

    if let Some(login) = &opts.login {
        if let Ok(probe) = client
            .execute(crate::network::request_builder::RequestBuilder::get(&opts.target).build())
            .await
        {
            if login.looks_logged_out(&probe) {
                let _ = login.establish(&client, &scope).await;
            }
        }
    }

    if !opts.passive_only {
        let rules: Vec<Box<dyn ScanRule>> = vec![
            Box::new(SqliRule::new()),
            Box::new(JsonInjectionRule::new()),
            Box::new(HtmlInjectionRule::new()),
            Box::new(CsvInjectionRule::new()),
            Box::new(XstRule::new()),
            Box::new(OriginalUrlRule::new()),
            Box::new(XssRule::new()),
            Box::new(PathTraversalRule::new()),
            Box::new(PrototypePollutionRule::new()),
            Box::new(S3BucketRule::new()),
            Box::new(SstiRule::new()),
            Box::new(CommandInjectionRule::new()),
            Box::new(OpenRedirectRule::new()),
            Box::new(CrlfRule::new()),
            Box::new(NoSqlRule::new()),
            Box::new(LdapRule::new()),
            Box::new(XxeRule::new()),
            Box::new(CorsRule::new()),
            Box::new(HostHeaderRule::new()),
            Box::new(HppRule::new()),
            Box::new(MassAssignmentRule::new()),
            Box::new(GraphqlRule::new()),
            Box::new(GraphqlBatchRule::new()),
            Box::new(DeserializationRule::new()),
            Box::new(SsrfMetadataRule::new()),
            Box::new(ExposedFilesRule::new()),
            Box::new(InfoDisclosureRule::new()),
            Box::new(IdorRule::new()),
            Box::new(XpathRule::new()),
            Box::new(XQueryRule::new()),
            Box::new(XsltRule::new()),
            Box::new(OrmRule::new()),
            Box::new(CachePoisoningRule::new()),
            Box::new(SsiRule::new()),
            Box::new(WafBehaviorRule::new()),
            Box::new(WafCoverageRule::new()),
            Box::new(WebCacheDeceptionRule::new()),
            Box::new(ActuatorRule::new()),
            Box::new(MethodOverrideRule::new()),
            Box::new(SourceMapRule::new()),
            Box::new(VerbTamperingRule::new()),
            Box::new(AutoIndexRule::new()),
            Box::new(PermissiveMethodsRule::new()),
        ];

        let mut rules: Vec<Box<dyn ScanRule>> = rules;
        if let Some(ids) = &opts.rules {
            let set: std::collections::HashSet<&str> = ids
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if !set.is_empty() {
                rules.retain(|r| set.contains(r.metadata().id.as_str()));
            }
        }
        let (cancel_tx, _rx) = tokio::sync::watch::channel(false);
        let mut seen = std::collections::HashSet::new();
        for rule in &rules {
            let ex = PipelineExecutor::new().with_scope(&scope);
            let (mut results, progress) = ex
                .execute(
                    rule.as_ref(),
                    client.clone(),
                    &opts.target,
                    cancel_tx.clone(),
                )
                .await;
            sent += progress.requests_sent;
            skipped += progress.skipped_out_of_scope;
            corroborate(&mut results);
            for r in results
                .iter()
                .filter(|r| matches!(r.status, RuleStatus::Confirmed | RuleStatus::Potential))
            {
                emit(r, &mut seen, &mut facts, &mut findings);
            }
        }

        if opts.oob {
            if let Ok((_addr, registry)) = crate::oast::server::start_local().await {
                let oob = crate::scanner::oast_scan::run(
                    &client,
                    &registry,
                    &opts.target,
                    &scope,
                    std::time::Duration::from_secs(3),
                )
                .await;
                sent += oob.len();
                for r in &oob {
                    emit(r, &mut seen, &mut facts, &mut findings);
                }
            }
        }
    }

    Ok(ScanReport {
        tool: "Sentinel",
        version: env!("CARGO_PKG_VERSION"),
        target: opts.target.clone(),
        scope,
        started_at,
        finished_at: chrono::Utc::now().to_rfc3339(),
        requests_sent: sent,
        skipped_out_of_scope: skipped,
        links: chains::correlate(&facts),
        findings,
    })
}

pub fn severity_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn failing<'a>(
    report: &'a ScanReport,
    threshold: &str,
    proven_only: bool,
) -> Vec<&'a CliFinding> {
    let min = severity_rank(threshold);
    report
        .findings
        .iter()
        .filter(|f| severity_rank(&f.severity) >= min && min > 0)
        .filter(|f| !proven_only || f.status == "Confirmed")
        .collect()
}

pub fn to_sarif(report: &ScanReport) -> serde_json::Value {
    use serde_json::json;
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for f in &report.findings {
        if seen.insert(f.rule_id.clone()) {
            rules.push(json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": f.title },
                "helpUri": "https://github.com/Neutron-png/sentinel",
            }));
        }
    }
    let level = |s: &str| match severity_rank(s) {
        4 | 3 => "error",
        2 => "warning",
        _ => "note",
    };
    let origin = url::Url::parse(&report.target)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| report.target.clone());
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            let path = f.endpoint.split_once(' ').map(|(_, p)| p).unwrap_or(&f.endpoint);
            let uri = if path.is_empty() { report.target.clone() } else { format!("{origin}{path}") };
            let linked: Vec<&str> = report
                .links
                .iter()
                .filter(|l| l.a == f.id || l.b == f.id)
                .map(|l| l.title.as_str())
                .collect();
            json!({
                "ruleId": f.rule_id,
                "level": level(&f.severity),
                "message": { "text": format!("{} [{}]. {}", f.title, f.status, f.description) },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": uri } } }],
                "partialFingerprints": { "sentinel/v1": format!("{}|{}|{}", f.rule_id, f.endpoint, f.parameter) },
                "properties": {
                    "severity": f.severity,
                    "status": f.status,
                    "confidence": f.confidence,
                    "parameter": f.parameter,
                    "linkedTo": linked,
                }
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "Sentinel",
                "version": report.version,
                "informationUri": "https://github.com/Neutron-png/sentinel",
                "rules": rules,
            }},
            "results": results,
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> ScanReport {
        let f = |id: &str, sev: &str, status: &str| CliFinding {
            id: id.into(),
            rule_id: "R".into(),
            title: "t".into(),
            severity: sev.into(),
            status: status.into(),
            confidence: "High".into(),
            endpoint: "GET /a?x=1".into(),
            parameter: "x".into(),
            description: String::new(),
            evidence: String::new(),
            references: String::new(),
            gate: None,
            reproduction: String::new(),
        };
        ScanReport {
            tool: "Sentinel",
            version: "0",
            target: "https://h.test/a".into(),
            scope: "h.test".into(),
            started_at: String::new(),
            finished_at: String::new(),
            requests_sent: 0,
            skipped_out_of_scope: 0,
            findings: vec![
                f("1", "High", "Potential"),
                f("2", "Critical", "Confirmed"),
                f("3", "Low", "Confirmed"),
            ],
            links: vec![],
        }
    }

    #[test]
    fn fail_threshold_and_proven_only() {
        let r = report();
        assert_eq!(failing(&r, "high", false).len(), 2);
        assert_eq!(failing(&r, "high", true).len(), 1);
        assert_eq!(failing(&r, "none", false).len(), 0);
    }

    #[test]
    fn sarif_has_one_result_per_finding_and_absolute_uris() {
        let s = to_sarif(&report());
        let results = s["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://h.test/a?x=1"
        );
        assert_eq!(s["version"], "2.1.0");
    }

    #[tokio::test]
    async fn out_of_scope_target_is_refused_before_sending() {
        let opts = ScanOptions {
            target: "https://other.test/".into(),
            scope: Some("h.test".into()),
            passive_only: true,
            oob: false,
            both_schemes: false,
            login: None,
            rules: None,
            http: HttpClientConfig::default(),
        };
        let err = run_scan(&opts).await.unwrap_err().to_string();
        assert!(err.contains("outside the scope"));
    }
}

#[derive(Debug, Serialize)]
pub struct AdviseOutcome {
    pub prompt: String,
    pub surface_endpoints: usize,
    pub deterministic_count: usize,
    pub output: crate::offensive::reasoning::AdvisorOutput,
}

pub async fn advise(
    target: &str,
    http: HttpClientConfig,
    allow_class_b: bool,
    proposals_path: Option<&std::path::Path>,
) -> Result<AdviseOutcome, String> {
    let client = Arc::new(HttpClient::new(http).map_err(|e| e.to_string())?);
    let probe = crate::network::request_builder::RequestBuilder::get(target).build();
    let response = client
        .execute(probe.clone())
        .await
        .map_err(|e| format!("target request failed: {e}"))?;
    let observation = crate::intelligence::profiler::Observation {
        url: probe.url.clone(),
        status: response.status_code,
        headers: response
            .headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect(),
        body: response.body.as_text().unwrap_or("").to_string(),
    };
    let observations = vec![observation];
    let profile = crate::intelligence::profiler::profile(&observations);
    let graph = crate::offensive::surface::build(&profile, &observations);
    let policy = crate::offensive::safety::SafetyPolicy {
        controlled_active_enabled: allow_class_b,
    };
    let deterministic = crate::offensive::hypothesis::generate(&graph, &policy);
    let prompt = crate::offensive::reasoning::build_prompt(&graph, &deterministic);
    let output = match proposals_path {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read proposals file: {e}"))?;
            crate::offensive::reasoning::review(&text, &graph, &deterministic, &policy)
        }
        None => Default::default(),
    };
    Ok(AdviseOutcome {
        prompt,
        surface_endpoints: graph.nodes.len(),
        deterministic_count: deterministic.len(),
        output,
    })
}
