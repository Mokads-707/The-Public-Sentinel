use std::sync::Arc;
use std::collections::HashSet;

use chrono::Utc;
use tauri::{Emitter, Manager, State};
use uuid::Uuid;

use sentinel::network::client::HttpClient;
use sentinel::models::finding::{Confidence, Finding, FindingStatus, Severity};
use sentinel::scanner::pipeline::executor::PipelineExecutor;
use sentinel::scanner::rules::active::cache_poisoning::rule::CachePoisoningRule;
use sentinel::scanner::rules::active::command_injection::rule::CommandInjectionRule;
use sentinel::scanner::rules::active::cors::rule::CorsRule;
use sentinel::scanner::rules::active::deserialization::rule::DeserializationRule;
use sentinel::scanner::rules::active::exposed_files::rule::ExposedFilesRule;
use sentinel::scanner::rules::active::graphql::batch::GraphqlBatchRule;
use sentinel::scanner::rules::active::graphql::rule::GraphqlRule;
use sentinel::scanner::rules::active::host_header::rule::HostHeaderRule;
use sentinel::scanner::rules::active::hpp::rule::HppRule;
use sentinel::scanner::rules::active::idor::rule::IdorRule;
use sentinel::scanner::rules::active::info_disclosure::rule::InfoDisclosureRule;
use sentinel::scanner::rules::active::mass_assignment::rule::MassAssignmentRule;
use sentinel::scanner::rules::active::ssi::rule::SsiRule;
use sentinel::scanner::rules::active::waf_behavior::rule::WafBehaviorRule;
use sentinel::scanner::rules::active::waf_coverage::rule::WafCoverageRule;
use sentinel::scanner::rules::active::ssrf_metadata::rule::SsrfMetadataRule;
use sentinel::scanner::rules::active::xpath::rule::XpathRule;
use sentinel::scanner::rules::active::crlf::rule::CrlfRule;
use sentinel::scanner::rules::active::ldap::rule::LdapRule;
use sentinel::scanner::rules::active::nosql::rule::NoSqlRule;
use sentinel::scanner::rules::active::open_redirect::rule::OpenRedirectRule;
use sentinel::scanner::rules::active::orm::rule::OrmRule;
use sentinel::scanner::rules::active::path_traversal::rule::PathTraversalRule;
use sentinel::scanner::rules::active::prototype_pollution::rule::PrototypePollutionRule;
use sentinel::scanner::rules::active::s3_bucket::rule::S3BucketRule;
use sentinel::scanner::rules::active::sqli::rule::SqliRule;
use sentinel::scanner::rules::active::ssti::rule::SstiRule;
use sentinel::scanner::rules::active::web_cache_deception::WebCacheDeceptionRule;

use sentinel::scanner::rules::active::actuator::rule::ActuatorRule;
use sentinel::scanner::rules::active::autoindex::rule::AutoIndexRule;
use sentinel::scanner::rules::active::method_override::rule::MethodOverrideRule;
use sentinel::scanner::rules::active::permissive_methods::rule::PermissiveMethodsRule;
use sentinel::scanner::rules::active::srcmap::rule::SourceMapRule;
use sentinel::scanner::rules::active::verb_tampering::rule::VerbTamperingRule;
use sentinel::scanner::rules::active::xquery::rule::XQueryRule;
use sentinel::scanner::rules::active::xslt::rule::XsltRule;
use sentinel::scanner::rules::active::xxe::rule::XxeRule;
use sentinel::scanner::rules::active::csv_injection::rule::CsvInjectionRule;
use sentinel::scanner::rules::active::html_injection::rule::HtmlInjectionRule;
use sentinel::scanner::rules::active::url_override::rule::OriginalUrlRule;
use sentinel::scanner::rules::active::xst::rule::XstRule;
use sentinel::scanner::rules::active::json_injection::rule::JsonInjectionRule;
use sentinel::scanner::rules::active::xss::rule::XssRule;
use sentinel::scanner::sdk::record::VerificationRecord;
use sentinel::scanner::sdk::result::RuleStatus;
use sentinel::scanner::sdk::rule::ScanRule;

use super::{http_client_config, ProxyState};


#[derive(Default)]
pub struct ScanControl(pub std::sync::Mutex<Option<tokio::sync::watch::Sender<bool>>>);


struct TaskGuard<'a> {
    registry: &'a crate::execution::TaskRegistry,
    id: String,
}

impl TaskGuard<'_> {
    fn phase(&self, phase: &str) {
        self.registry.phase(&self.id, phase);
    }
    fn progress(&self, completed: u64, total: u64) {
        self.registry.progress(&self.id, completed, total);
    }
    fn finding(&self, title: &str) {
        self.registry.finding(&self.id, title);
    }
}

impl Drop for TaskGuard<'_> {
    fn drop(&mut self) {
        let still_running = self
            .registry
            .snapshot()
            .iter()
            .any(|t| t.id == self.id && t.status == crate::execution::TaskStatus::Running);
        if still_running {
            self.registry.finish(&self.id, crate::execution::TaskStatus::Failed);
        }
    }
}

#[tauri::command]
pub fn cancel_scan(control: State<'_, ScanControl>) -> Result<(), String> {
    match control.0.lock().unwrap().as_ref() {
        Some(tx) => {
            let _ = tx.send(true);
            Ok(())
        }
        None => Err("No scan is running.".into()),
    }
}

#[derive(serde::Serialize, Clone)]
pub struct ScanFinding {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub status: String,
    pub description: String,
    pub recommendation: String,
    pub evidence: String,
}

#[derive(serde::Serialize, Clone)]
pub struct ScanProgress {
    pub rule_id: String,
    pub rule_name: String,
    pub stage: String,
    pub done: bool,
}

#[tauri::command]
pub async fn start_scan(
    app: tauri::AppHandle,
    proxy: State<'_, ProxyState>,
    control: State<'_, ScanControl>,
    oast: State<'_, crate::OastState>,
    assessment_id: String,
    target: String,
    login: Option<sentinel::scanner::auth_step::LoginStep>,
    extra_targets: Option<Vec<String>>,



    rule_ids: Option<Vec<String>>,
) -> Result<Vec<ScanFinding>, String> {
    let aid = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
    let cfg = http_client_config(&proxy);
    let client = Arc::new(HttpClient::new(cfg).map_err(|e| format!("http client: {e}"))?);


    let registry: State<'_, crate::execution::TaskRegistry> = app.state();
    let task_id = registry.start("Active scan");

    let mut rules: Vec<Box<dyn ScanRule>> = vec![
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


    let policy: Option<std::collections::HashSet<String>> = rule_ids
        .and_then(|ids| {
            let set: std::collections::HashSet<String> = ids.into_iter().filter(|s| !s.trim().is_empty()).collect();
            if set.is_empty() { None } else { Some(set) }
        });
    let passive_enabled = policy.as_ref().map(|p| p.contains("passive")).unwrap_or(true);
    if let Some(p) = &policy {
        rules.retain(|r| p.contains(r.metadata().id.as_str()));
    }




    let total_units = (rules.len() as u64) + 5;
    let mut units_done: u64 = 0;
    let guard = TaskGuard {
        registry: &registry,
        id: task_id.clone(),
    };



    let shared_oast = oast.registry().await;

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    {
        let mut slot = control.0.lock().unwrap();
        if slot.is_some() {
            return Err("A scan is already running. Cancel it or wait for it to finish.".into());
        }
        *slot = Some(cancel_tx.clone());
    }

    struct ClearOnDrop<'a>(&'a ScanControl);
    impl Drop for ClearOnDrop<'_> {
        fn drop(&mut self) {
            *self.0 .0.lock().unwrap() = None;
        }
    }
    let _clear = ClearOnDrop(&control);


    let (project_target, task_id) = {
        let db = proxy.db.lock().unwrap();
        let project = db
            .list_assessments()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|a| a.id == aid)
            .ok_or_else(|| "Project not found.".to_string())?;
        let task_id = db.ensure_scan_task(&aid).map_err(|e| e.to_string())?;
        (project.target, task_id)
    };
    if !sentinel::scope::project::url_in_scope(&target, &project_target) {
        return Err(format!(
            "{target} is outside this project's scope ({project_target}). Nothing was sent."
        ));
    }


    if let Some(login) = &login {
        login.establish(&client, &project_target).await?;
    }





    let mut scan_targets: Vec<String> = vec![target.clone()];
    for t in extra_targets.unwrap_or_default() {
        if t != target
            && !scan_targets.contains(&t)
            && sentinel::scope::project::url_in_scope(&t, &project_target)
        {
            scan_targets.push(t);
        }
    }

    let mut all_findings: Vec<ScanFinding> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();




    if passive_enabled {
    guard.phase("Passive checks");
    let _ = app.emit("scan-progress", ScanProgress {
        rule_id: "passive".into(),
        rule_name: "Passive checks".into(),
        stage: "running".into(),
        done: false,
    });
    let probe = sentinel::network::request_builder::RequestBuilder::get(&target).build();
    if let Ok(resp) = client.execute(probe.clone()).await {
        for r in sentinel::scanner::passive::builtin::analyze(&probe, &resp) {
            let key = format!("{}|{}", r.rule_id, r.title);
            if !seen.insert(key) {
                continue;
            }
            let finding = ScanFinding {
                rule_id: r.rule_id.clone(),
                title: r.title.clone(),
                severity: r.severity.label().to_string(),
                confidence: r.confidence.label().to_string(),

                status: "Potential".into(),
                description: r.description.clone(),
                recommendation: String::new(),
                evidence: r.evidence.clone(),
            };
            let row = Finding {
                id: Uuid::new_v4(),
                assessment_id: aid,
                task_id,
                title: finding.title.clone(),
                description: finding.description.clone(),
                severity: Severity::from_label(&finding.severity).unwrap_or(Severity::Informational),
                confidence: Confidence::from_label(&finding.confidence).unwrap_or(Confidence::Medium),
                status: FindingStatus::Draft,
                impact: String::new(),
                recommendation: String::new(),
                references: r.references.clone(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            {
                let db = proxy.db.lock().unwrap();
                db.insert_finding(&row).map_err(|e| e.to_string())?;



                let rec = VerificationRecord::capture(
                    &format!("Passive: {}", r.rule_id), "", "", &probe, None, &resp, &r.evidence,
                );
                let json = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
                db.save_finding_record(&row.id, &json).map_err(|e| e.to_string())?;
            }
            let _ = app.emit("scan-finding", &finding);
            guard.finding(&finding.title);
            all_findings.push(finding);
        }
    }
    }
    units_done += 1;
    guard.progress(units_done, total_units);
    let _ = app.emit("scan-progress", ScanProgress {
        rule_id: "passive".into(),
        rule_name: "Passive checks".into(),
        stage: "complete".into(),
        done: true,
    });

    for rule in &rules {
        if *cancel_rx.borrow() {
            break;
        }
        let rid = rule.metadata().id.clone();
        let rname = rule.metadata().name.clone();
        guard.phase(&rname);
        let _ = app.emit("scan-progress", ScanProgress {
            rule_id: rid.clone(),
            rule_name: rname.clone(),
            stage: "running".into(),
            done: false,
        });

        for t in &scan_targets {
            if *cancel_rx.borrow() {
                break;
            }
            let ex = PipelineExecutor::new().with_scope(&project_target);
            let (mut results, _progress) =
                ex.execute(rule.as_ref(), client.clone(), t, cancel_tx.clone()).await;
            sentinel::scanner::sdk::record::corroborate(&mut results);

            for r in results
                .iter()
                .filter(|r| r.status == RuleStatus::Confirmed || r.status == RuleStatus::Potential)
            {
                if let Some(finding) = persist_result(&app, &proxy, aid, task_id, r, &mut seen)? {
                    guard.finding(&finding.title);
                    all_findings.push(finding);
                }
            }
        }

        let _ = app.emit("scan-progress", ScanProgress {
            rule_id: rid,
            rule_name: rname,
            stage: "complete".into(),
            done: true,
        });
        units_done += 1;
        guard.progress(units_done, total_units);
    }





    if !*cancel_rx.borrow() {
        guard.phase("Out-of-band checks");
        let _ = app.emit("scan-progress", ScanProgress {
            rule_id: "oast".into(),
            rule_name: "Out-of-band checks".into(),
            stage: "running".into(),
            done: false,
        });
        let registry = match shared_oast.clone() {
            Some(r) => Some(r),
            None => sentinel::oast::server::start_local().await.ok().map(|(_addr, r)| r),
        };
        if let Some(registry) = registry {
            for t in &scan_targets {
                if *cancel_rx.borrow() {
                    break;
                }
                let oob = sentinel::scanner::oast_scan::run(
                    &client, &registry, t, &project_target, std::time::Duration::from_secs(3),
                ).await;
                for r in &oob {
                    if let Some(finding) = persist_result(&app, &proxy, aid, task_id, r, &mut seen)? {
                        guard.finding(&finding.title);
                        all_findings.push(finding);
                    }
                }
            }
        }
        let _ = app.emit("scan-progress", ScanProgress {
            rule_id: "oast".into(),
            rule_name: "Out-of-band checks".into(),
            stage: "complete".into(),
            done: true,
        });
    }



    if !*cancel_rx.borrow() {
        guard.phase("Content discovery");
        let _ = app.emit("scan-progress", ScanProgress {
            rule_id: "ACTIVE-DISCOVERY-001".into(),
            rule_name: "Content discovery".into(),
            stage: "running".into(),
            done: false,
        });
        let found = sentinel::scanner::content_discovery::run(&client, &target, &project_target).await;
        for r in &found {
            if let Some(finding) = persist_result(&app, &proxy, aid, task_id, r, &mut seen)? {
                guard.finding(&finding.title);
                all_findings.push(finding);
            }
        }
        let _ = app.emit("scan-progress", ScanProgress {
            rule_id: "ACTIVE-DISCOVERY-001".into(),
            rule_name: "Content discovery".into(),
            stage: "complete".into(),
            done: true,
        });
        units_done += 1;
        guard.progress(units_done, total_units);
    }




    if !*cancel_rx.borrow() {
        if let Some(chrome) = sentinel::crawler::browser::find_chrome() {
            guard.phase("DOM-based XSS");
            let _ = app.emit("scan-progress", ScanProgress {
                rule_id: "ACTIVE-DOMXSS-001".into(),
                rule_name: "DOM-based XSS".into(),
                stage: "running".into(),
                done: false,
            });
            for t in &scan_targets {
                if *cancel_rx.borrow() {
                    break;
                }
                let found = sentinel::scanner::dom_xss::run(&chrome, t, &project_target, std::time::Duration::from_secs(15)).await;
                for r in &found {
                    if let Some(finding) = persist_result(&app, &proxy, aid, task_id, r, &mut seen)? {
                        guard.finding(&finding.title);
                        all_findings.push(finding);
                    }
                }
            }
            let _ = app.emit("scan-progress", ScanProgress {
                rule_id: "ACTIVE-DOMXSS-001".into(),
                rule_name: "DOM-based XSS".into(),
                stage: "complete".into(),
                done: true,
            });
        }
    }



    if !*cancel_rx.borrow() {
        guard.phase("Request smuggling");
        let _ = app.emit("scan-progress", ScanProgress {
            rule_id: "ACTIVE-SMUGGLE-001".into(),
            rule_name: "Request smuggling".into(),
            stage: "running".into(),
            done: false,
        });
        if let Some(found) =
            smuggling_stage(&app, &proxy, aid, task_id, &target, &mut seen).await?
        {
            for finding in &found {
                guard.finding(&finding.title);
            }
            all_findings.extend(found);
        }
        let _ = app.emit("scan-progress", ScanProgress {
            rule_id: "ACTIVE-SMUGGLE-001".into(),
            rule_name: "Request smuggling".into(),
            stage: "complete".into(),
            done: true,
        });
    }

    if *cancel_rx.borrow() {
        registry.finish(&task_id.to_string(), crate::execution::TaskStatus::Canceled);
        return Err(format!(
            "Scan cancelled. {} result{} found before cancelling {} saved.",
            all_findings.len(),
            if all_findings.len() == 1 { "" } else { "s" },
            if all_findings.len() == 1 { "is" } else { "are" },
        ));
    }
    units_done = total_units;
    guard.progress(units_done, total_units);
    registry.finish(&task_id.to_string(), crate::execution::TaskStatus::Completed);
    Ok(all_findings)
}


async fn smuggling_stage(
    app: &tauri::AppHandle,
    proxy: &State<'_, ProxyState>,
    aid: Uuid,
    task_id: Uuid,
    target: &str,
    seen: &mut HashSet<String>,
) -> Result<Option<Vec<ScanFinding>>, String> {
    use sentinel::scanner::smuggling::{probe_transport, Technique};
    let url = match url::Url::parse(target) {
        Ok(u) => u,
        Err(_) => return Ok(None),
    };
    let tls = url.scheme() == "https";
    if !tls && url.scheme() != "http" {
        return Ok(None);
    }
    let insecure = !crate::http_client_config(proxy).tls_verify;
    let host = match url.host_str() {
        Some(h) => h.to_string(),
        None => return Ok(None),
    };
    let port = url.port().unwrap_or(if tls { 443 } else { 80 });
    let addr = format!("{host}:{port}");
    let path = if url.path().is_empty() { "/" } else { url.path() };
    let timeout = std::time::Duration::from_secs(8);

    let mut out = Vec::new();
    for technique in [Technique::ClTe, Technique::TeCl] {
        let Some(sig) = probe_transport(&addr, &host, path, technique, timeout, tls, insecure).await else {
            continue;
        };
        if !sig.suspicious {
            continue;
        }
        let title = format!("Possible HTTP request smuggling ({})", technique.label());
        if !seen.insert(format!("ACTIVE-SMUGGLE-001|{title}")) {
            continue;
        }
        let evidence = format!(
            "A {} timing probe was {}x slower than a normal request ({} ms vs {} ms{}). The front-end and back-end may disagree on request framing. Timing is suggestive only — confirm by hand before exploiting.\nStatus: Potential - manual verification required.",
            technique.label(),
            if sig.baseline.as_millis() > 0 { sig.probe.as_millis() / sig.baseline.as_millis().max(1) } else { 0 },
            sig.probe.as_millis(),
            sig.baseline.as_millis(),
            if sig.timed_out { ", probe timed out" } else { "" },
        );
        let row = Finding {
            id: Uuid::new_v4(),
            assessment_id: aid,
            task_id,
            title: title.clone(),
            description: "A timing differential suggests the front-end and back-end parse request boundaries differently (request smuggling).".into(),
            severity: Severity::High,
            confidence: Confidence::Low,
            status: FindingStatus::Draft,
            impact: String::new(),
            recommendation: "Make the front-end and back-end agree on framing; reject requests with both Content-Length and Transfer-Encoding.".into(),
            references: "https://portswigger.net/web-security/request-smuggling".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        {
            let db = proxy.db.lock().unwrap();
            db.insert_finding(&row).map_err(|e| e.to_string())?;
            db.save_finding_record(&row.id, &serde_json::json!({ "evidence": evidence }).to_string())
                .map_err(|e| e.to_string())?;
        }
        let finding = ScanFinding {
            rule_id: "ACTIVE-SMUGGLE-001".into(),
            title,
            severity: "High".into(),
            confidence: "Low".into(),
            status: "Potential".into(),
            description: row.description.clone(),
            recommendation: row.recommendation.clone(),
            evidence,
        };
        let _ = app.emit("scan-finding", &finding);
        out.push(finding);
    }
    Ok(Some(out))
}


#[tauri::command]
pub fn list_attack_links(
    proxy: State<'_, ProxyState>,
    assessment_id: String,
) -> Result<Vec<sentinel::scanner::chains::Link>, String> {
    let aid = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
    let facts = {
        let db = proxy.db.lock().unwrap();
        sentinel::scanner::chains::facts_for_assessment(&db, &aid).map_err(|e| e.to_string())?
    };
    Ok(sentinel::scanner::chains::correlate(&facts))
}



fn persist_result(
    app: &tauri::AppHandle,
    proxy: &State<ProxyState>,
    aid: Uuid,
    task_id: Uuid,
    r: &sentinel::scanner::sdk::result::RuleResult,
    seen: &mut HashSet<String>,
) -> Result<Option<ScanFinding>, String> {



    let gate = r.record.as_ref().map(|rec| rec.derive_gate(r.confidence));
    let status = match &gate {
        Some(g) => VerificationRecord::gate_status(g, r.status),
        None => r.status,
    };
    if !seen.insert(format!("{}|{}", r.rule_id, r.title)) {
        return Ok(None);
    }
    let finding = ScanFinding {
        rule_id: r.rule_id.clone(),
        title: r.title.clone(),
        severity: r.severity.label().to_string(),
        confidence: r.confidence.label().to_string(),
        status: status.label().to_string(),
        description: r.description.clone(),
        recommendation: r.recommendation.clone(),
        evidence: r.evidence.clone(),
    };
    let severity = Severity::from_label(&finding.severity).unwrap_or(Severity::Informational);
    let confidence = Confidence::from_label(&finding.confidence).unwrap_or(Confidence::Medium);
    let row = Finding {
        id: Uuid::new_v4(),
        assessment_id: aid,
        task_id,
        title: finding.title.clone(),
        description: finding.description.clone(),
        severity,
        confidence,
        status: if status == RuleStatus::Confirmed { FindingStatus::Verified } else { FindingStatus::Draft },
        impact: String::new(),
        recommendation: finding.recommendation.clone(),
        references: r.references.clone(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    {
        let db = proxy.db.lock().unwrap();
        db.insert_finding(&row).map_err(|e| e.to_string())?;
        if let (Some(rec), Some(gate)) = (r.record.as_ref(), gate.as_ref()) {
            let mut json = serde_json::to_value(rec).map_err(|e| e.to_string())?;
            json["gate"] = serde_json::to_value(gate).map_err(|e| e.to_string())?;
            db.save_finding_record(&row.id, &json.to_string()).map_err(|e| e.to_string())?;
        }
    }
    let _ = app.emit("scan-finding", &finding);
    Ok(Some(finding))
}



#[tauri::command]
pub async fn crawl_site(
    proxy: State<'_, ProxyState>,
    assessment_id: String,
    render: Option<bool>,
) -> Result<sentinel::crawler::sitemap::SiteMap, String> {
    let aid = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
    let project_target = {
        let db = proxy.db.lock().unwrap();
        db.list_assessments()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|a| a.id == aid)
            .map(|a| a.target)
            .ok_or_else(|| "Project not found.".to_string())?
    };



    if render.unwrap_or(false) {
        if let Some(chrome) = sentinel::crawler::browser::find_chrome() {
            return Ok(sentinel::crawler::browser::crawl(&chrome, &project_target, &project_target, &Default::default()).await);
        }
    }
    let client = Arc::new(HttpClient::new(http_client_config(&proxy)).map_err(|e| e.to_string())?);
    Ok(sentinel::crawler::sitemap::crawl(&client, &project_target, &project_target, &Default::default()).await)
}


