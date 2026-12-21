use std::io::Write;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "sentinel",
    version,
    about = "A professional web application security assessment workflow tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Scan {
        #[arg(long)]
        target: String,

        #[arg(long)]
        scope: Option<String>,

        #[arg(long)]
        passive_only: bool,

        #[arg(long)]
        oob: bool,

        #[arg(long)]
        login: Option<std::path::PathBuf>,

        #[arg(long, value_parser = ["json", "sarif", "text"], default_value = "text")]
        format: String,

        #[arg(long)]
        output: Option<std::path::PathBuf>,

        #[arg(long, value_parser = ["none", "low", "medium", "high", "critical"], default_value = "none")]
        fail_on: String,

        #[arg(long)]
        proven_only: bool,

        #[arg(long)]
        single_scheme: bool,

        #[arg(long)]
        proxy: Option<String>,

        #[arg(long)]
        insecure: bool,

        #[arg(long, value_delimiter = ',')]
        rules: Option<Vec<String>>,
    },

    Code {
        #[arg(default_value = ".")]
        path: String,

        #[arg(long, value_parser = ["text", "json", "sarif"], default_value = "text")]
        format: String,

        #[arg(long)]
        output: Option<std::path::PathBuf>,

        #[arg(long)]
        validate_secrets: bool,
    },

    Ingest {
        #[arg(required = true)]
        files: Vec<String>,

        #[arg(long, value_parser = ["text", "json"], default_value = "text")]
        format: String,
    },

    Correlate {
        #[arg(long)]
        code: String,

        #[arg(long)]
        dast: String,
    },

    Advise {
        #[arg(long)]
        target: String,

        #[arg(long)]
        proposals: Option<std::path::PathBuf>,

        #[arg(long)]
        emit_prompt: bool,

        #[arg(long)]
        allow_class_b: bool,

        #[arg(long)]
        proxy: Option<String>,

        #[arg(long)]
        insecure: bool,
    },

    Serve {
        #[arg(long, default_value_t = 8420)]
        port: u16,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        None => {
            sentinel::app::App::run()?;
            Ok(())
        }
        Some(Command::Code {
            path,
            format,
            output,
            validate_secrets,
        }) => {
            let (findings, skipped, raw_secrets) = {
                let outcome =
                    sentinel::codereview::scan_path_ex(std::path::Path::new(&path), 1024 * 1024);
                (outcome.findings, outcome.skipped, outcome.raw_secrets)
            };
            if skipped > 0 {
                eprintln!("sentinel: {skipped} file(s) skipped (binary or oversized).");
            }
            let mut findings = findings;
            if validate_secrets && !raw_secrets.is_empty() {
                eprintln!(
                    "sentinel: validating {} secret(s) against their service — a safe read-only identity call. Only do this for credentials you are authorised to test.",
                    raw_secrets.len()
                );
                let rt = tokio::runtime::Runtime::new()?;
                rt.block_on(async {
                    let client = sentinel::secrets::http_client();
                    for (index, raw, file) in &raw_secrets {
                        let context = std::fs::read_to_string(file).unwrap_or_default();
                        let kind = sentinel::secrets::classify(raw, &context);
                        let verdict = sentinel::secrets::validate(&kind, &client).await;
                        if let Some(f) = findings.get_mut(*index) {
                            let note = format!("{} — {}", f.evidence, verdict.label());
                            f.evidence = note;
                            if matches!(verdict, sentinel::secrets::Verdict::Active) {
                                f.severity = sentinel::codereview::Severity::High;
                            }
                        }
                    }
                });
            }
            let text = match format.as_str() {
                "json" => serde_json::to_string_pretty(&findings)?,
                "sarif" => {
                    serde_json::to_string_pretty(&sentinel::codereview::to_sarif(&findings))?
                }
                _ => render_code_text(&findings),
            };
            match output {
                Some(out) => std::fs::write(out, text)?,
                None => {
                    let mut out = std::io::stdout().lock();
                    out.write_all(text.as_bytes())?;
                    out.write_all(b"\n")?;
                }
            }
            Ok(())
        }
        Some(Command::Ingest { files, format }) => {
            let mut docs = Vec::new();
            for f in &files {
                docs.push(
                    std::fs::read_to_string(f)
                        .map_err(|e| anyhow::anyhow!("cannot read {f}: {e}"))?,
                );
            }
            let merged =
                sentinel::ingest::merge(&docs.iter().map(|s| s.as_str()).collect::<Vec<_>>());
            let text = match format.as_str() {
                "json" => serde_json::to_string_pretty(&merged)?,
                _ => {
                    let mut s = format!(
                        "{} external finding(s) after deduplication:\n\n",
                        merged.len()
                    );
                    for (f, tools) in &merged {
                        s.push_str(&format!(
                            "[{:?}] {} {}\n  {}:{} — {}\n",
                            severity_hint(&f.severity),
                            f.tool,
                            sentinel::ingest::source_note(tools),
                            f.file.as_deref().unwrap_or("-"),
                            f.line.map(|l| l.to_string()).unwrap_or_else(|| "-".into()),
                            f.message
                        ));
                    }
                    s
                }
            };
            let mut out = std::io::stdout().lock();
            out.write_all(text.as_bytes())?;
            out.write_all(b"\n")?;
            Ok(())
        }
        Some(Command::Correlate { code, dast }) => {
            let code_text = std::fs::read_to_string(&code)
                .map_err(|e| anyhow::anyhow!("cannot read {code}: {e}"))?;
            let dast_text = std::fs::read_to_string(&dast)
                .map_err(|e| anyhow::anyhow!("cannot read {dast}: {e}"))?;
            let code_findings = sentinel::correlate::code_from_json(&code_text);
            let dast_findings = sentinel::correlate::dast_from_scan_report(&dast_text);
            let out = sentinel::correlate::correlate(&code_findings, &dast_findings);
            let mut s = format!(
                "{} code finding(s), {} runtime finding(s) → {} correlation(s)\n\n",
                code_findings.len(),
                dast_findings.len(),
                out.len()
            );
            for c in &out {
                s.push_str(&format!(
                    "[{}] {} at {}:{}\n  ↔ {} on parameter '{}' at {}\n  {}\n\n",
                    c.code_rule,
                    "string-built input",
                    c.code_file,
                    c.code_line,
                    c.dast_title,
                    c.parameter,
                    c.endpoint,
                    c.note
                ));
            }
            let mut o = std::io::stdout().lock();
            o.write_all(s.as_bytes())?;
            Ok(())
        }
        Some(Command::Advise {
            target,
            proposals,
            emit_prompt,
            allow_class_b,
            proxy,
            insecure,
        }) => {
            let mut http = sentinel::network::config::HttpClientConfig {
                proxy_url: proxy,
                ..Default::default()
            };
            if insecure {
                http.tls_verify = false;
            }
            let rt = tokio::runtime::Runtime::new()?;
            match rt.block_on(sentinel::headless::advise(
                &target,
                http,
                allow_class_b,
                proposals.as_deref(),
            )) {
                Ok(outcome) => {
                    let text = if emit_prompt {
                        outcome.prompt
                    } else {
                        serde_json::to_string_pretty(&serde_json::json!({
                            "surface_endpoints": outcome.surface_endpoints,
                            "deterministic_hypotheses": outcome.deterministic_count,
                            "accepted": outcome.output.accepted,
                            "rejected": outcome.output.rejected,
                        }))?
                    };
                    let mut o = std::io::stdout().lock();
                    o.write_all(text.as_bytes())?;
                    o.write_all(b"\n")?;
                    Ok(())
                }
                Err(e) => {
                    eprintln!("sentinel: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Command::Serve { port }) => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(sentinel::api::serve(sentinel::api::ApiConfig::local(port)))?;
            Ok(())
        }
        Some(Command::Scan {
            target,
            scope,
            passive_only,
            oob,
            login,
            format,
            output,
            fail_on,
            proven_only,
            single_scheme,
            proxy,
            insecure,
            rules,
        }) => {
            let mut http = sentinel::network::config::HttpClientConfig {
                proxy_url: proxy,
                ..Default::default()
            };
            if insecure {
                http.tls_verify = false;
            }
            let login = match login {
                Some(path) => {
                    let text = std::fs::read_to_string(&path)?;
                    Some(
                        serde_json::from_str(&text)
                            .map_err(|e| anyhow::anyhow!("invalid login file: {e}"))?,
                    )
                }
                None => None,
            };
            let opts = sentinel::headless::ScanOptions {
                target,
                scope,
                passive_only,
                oob,
                both_schemes: !single_scheme,
                login,
                rules,
                http,
            };
            let rt = tokio::runtime::Runtime::new()?;
            let report = match rt.block_on(sentinel::headless::run_scan(&opts)) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("sentinel: {e}");
                    std::process::exit(1);
                }
            };
            let text = match format.as_str() {
                "json" => serde_json::to_string_pretty(&report)?,
                "sarif" => serde_json::to_string_pretty(&sentinel::headless::to_sarif(&report))?,
                _ => render_text(&report),
            };
            match output {
                Some(path) => std::fs::write(&path, text)?,
                None => {
                    let mut out = std::io::stdout().lock();
                    out.write_all(text.as_bytes())?;
                    out.write_all(b"\n")?;
                }
            }
            let failing = sentinel::headless::failing(&report, &fail_on, proven_only);
            if !failing.is_empty() {
                eprintln!(
                    "sentinel: {} finding(s) at or above '{fail_on}'{}.",
                    failing.len(),
                    if proven_only { " (proven only)" } else { "" }
                );
                std::process::exit(2);
            }
            Ok(())
        }
    }
}

fn severity_hint(level: &str) -> &'static str {
    match level {
        "error" => "High",
        "warning" => "Medium",
        _ => "Low",
    }
}

fn render_code_text(findings: &[sentinel::codereview::CodeFinding]) -> String {
    if findings.is_empty() {
        return String::from("No findings. The pattern rules found nothing — that is a valid result, not a guarantee.");
    }
    let order = [
        sentinel::codereview::Severity::High,
        sentinel::codereview::Severity::Medium,
        sentinel::codereview::Severity::Low,
        sentinel::codereview::Severity::Info,
    ];
    let mut s = String::new();
    for sev in order {
        for f in findings.iter().filter(|f| f.severity == sev) {
            s.push_str(&format!(
                "[{:?}] {} — {} ({} confidence)\n  {}:{}\n  {}\n  {}\n",
                f.severity,
                f.title,
                f.rule_id,
                f.confidence,
                f.file,
                f.line,
                f.evidence,
                f.recommendation,
            ));
        }
    }
    s
}

fn render_text(r: &sentinel::headless::ScanReport) -> String {
    let mut s = format!(
        "Sentinel {} scan of {} (scope {})\n{} request(s) sent, {} skipped as out of scope\n\n",
        r.version, r.target, r.scope, r.requests_sent, r.skipped_out_of_scope
    );
    if r.findings.is_empty() {
        s.push_str("No findings. Sentinel only reports what it can show.\n");
    }
    for f in &r.findings {
        s.push_str(&format!(
            "[{:<8}] {:<13} {}\n           {} {}\n",
            f.severity,
            f.status,
            f.title,
            f.endpoint,
            if f.parameter.is_empty() {
                String::new()
            } else {
                format!("({})", f.parameter)
            }
        ));
    }
    if !r.links.is_empty() {
        s.push_str("\nAttack graph\n");
        for l in &r.links {
            s.push_str(&format!(
                "  {} ({}, {:?}): {}\n",
                l.kind_label, l.combined_severity, l.strength, l.title
            ));
        }
    }
    s
}
