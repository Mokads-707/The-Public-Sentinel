use std::time::Duration;

use crate::network::models::{HttpBody, HttpRequest, HttpResponse, RequestTiming};
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};

const RULE_ID: &str = "ACTIVE-DOMXSS-001";

const PARAMS: &[&str] = &[
    "q", "search", "name", "redirect", "next", "return", "lang", "id", "page", "ref", "callback",
    "msg", "message",
];

struct Payload {
    context: &'static str,

    template: &'static str,
}

const PAYLOADS: &[Payload] = &[
    Payload {
        context: "HTML",
        template: r#""><img src=x onerror="document.documentElement.setAttribute('data-sx',{A}*{B})">"#,
    },
    Payload {
        context: "SVG",
        template: r#""><svg onload="document.documentElement.setAttribute('data-sx',{A}*{B})">"#,
    },
    Payload {
        context: "attribute",
        template: r#"" autofocus onfocus="document.documentElement.setAttribute('data-sx',{A}*{B})" x=""#,
    },
    Payload {
        context: "script-string",
        template: r#"';document.documentElement.setAttribute('data-sx',{A}*{B});//"#,
    },
];

fn marker(a: u32, b: u32) -> String {
    format!("data-sx=\"{}\"", a as u64 * b as u64)
}

pub fn executed(dom: &str, a: u32, b: u32) -> bool {
    dom.contains(&marker(a, b))
}

fn fill(template: &str, a: u32, b: u32) -> String {
    template
        .replace("{A}", &a.to_string())
        .replace("{B}", &b.to_string())
}

fn with_param(target: &str, param: &str, value: &str) -> Option<String> {
    let mut u = url::Url::parse(target).ok()?;
    let others: Vec<(String, String)> = u
        .query_pairs()
        .filter(|(k, _)| k != param)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    u.query_pairs_mut().clear();
    for (k, v) in others {
        u.query_pairs_mut().append_pair(&k, &v);
    }
    u.query_pairs_mut().append_pair(param, value);
    Some(u.to_string())
}

fn params_for(target: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Ok(u) = url::Url::parse(target) {
        for (k, _) in u.query_pairs() {
            if !out.contains(&k.to_string()) {
                out.push(k.into_owned());
            }
        }
    }
    for p in PARAMS {
        if !out.iter().any(|x| x == p) {
            out.push((*p).to_string());
        }
    }
    out
}

fn synth_response(dom: &str) -> HttpResponse {
    HttpResponse {
        status_code: 200,
        status_text: "OK".into(),
        headers: vec![],
        cookies: vec![],
        body: HttpBody::Text(dom.chars().take(2000).collect()),
        protocol: "HTTP/1.1".into(),
        content_type: Some("text/html".into()),
        content_length: None,
        timing: RequestTiming::default(),
        url: String::new(),
    }
}

pub async fn run(
    chrome: &str,
    target: &str,
    scope_target: &str,
    per_page: Duration,
) -> Vec<RuleResult> {
    let mut results = Vec::new();
    let mut seen_param: std::collections::HashSet<String> = std::collections::HashSet::new();

    for param in params_for(target) {
        let baseline = match with_param(target, &param, "sentinel-baseline") {
            Some(clean_url) if crate::scope::project::url_in_scope(&clean_url, scope_target) => {
                match crate::crawler::browser::render_dom(chrome, &clean_url, per_page).await {
                    Some(clean_dom) => {
                        let a0 = 1000 + (rand::random::<u16>() as u32 % 9000);
                        let b0 = 100 + (rand::random::<u16>() as u32 % 900);
                        if executed(&clean_dom, a0, b0) {
                            continue;
                        }
                        Some(synth_response(&clean_dom))
                    }
                    None => None,
                }
            }
            _ => None,
        };

        for p in PAYLOADS {
            let a = 1000 + (rand::random::<u16>() as u32 % 9000);
            let b = 100 + (rand::random::<u16>() as u32 % 900);
            let payload = fill(p.template, a, b);
            let Some(url) = with_param(target, &param, &payload) else {
                continue;
            };
            if !crate::scope::project::url_in_scope(&url, scope_target) {
                continue;
            }
            let Some(dom) = crate::crawler::browser::render_dom(chrome, &url, per_page).await
            else {
                continue;
            };
            if executed(&dom, a, b) {
                if !seen_param.insert(param.clone()) {
                    continue;
                }
                let evidence = format!(
                    "A payload injected in '{param}' executed in the browser ({} context): it set a data attribute to the *product* of two numbers, which only running JavaScript could produce. This is DOM-based XSS.\nPayload: {payload}\nBaseline render: {}.\nStatus: Confirmed - the script executed in a real browser render.",
                    p.context,
                    if baseline.is_some() { "captured (the clean page, without the payload)" } else { "unavailable" },
                );
                let req = HttpRequest {
                    method: "GET".into(),
                    url: url.clone(),
                    headers: vec![],
                    cookies: vec![],
                    body: HttpBody::Empty,
                    query_params: vec![(param.clone(), payload.clone())],
                };
                results.push(
                    RuleResult::new(
                        RULE_ID,
                        "DOM-based cross-site scripting",
                        RuleSeverity::High,
                    )
                    .with_status(RuleStatus::Confirmed)
                    .with_confidence(RuleConfidence::Confirmed)
                    .with_description(&format!(
                        "The parameter '{param}' reaches a dangerous DOM sink and executes."
                    ))
                    .with_evidence(&evidence)
                    .with_record(VerificationRecord::capture(
                        "DOM XSS executed in browser",
                        &param,
                        &payload,
                        &req,
                        baseline.as_ref(),
                        &synth_response(&dom),
                        &evidence,
                    )),
                );
                break;
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_marker_is_the_product_not_the_payload() {
        let reflected = r#"<html data-x><div>"&gt;&lt;img onerror="...setAttribute('data-sx',131*137)"></div></html>"#;
        assert!(
            !executed(reflected, 131, 137),
            "reflection must not count as execution"
        );

        let run = r#"<html data-sx="17947"><body>ok</body></html>"#;
        assert!(
            executed(run, 131, 137),
            "the computed product proves execution"
        );
    }

    #[test]
    fn with_param_replaces_not_duplicates() {
        let u = with_param("https://h.test/s?q=old&p=1", "q", "NEW").unwrap();
        assert!(u.contains("q=NEW"));
        assert!(!u.contains("q=old"));
        assert!(u.contains("p=1"));
    }

    #[test]
    fn params_include_existing_and_common() {
        let ps = params_for("https://h.test/s?token=abc");
        assert!(ps.iter().any(|p| p == "token"));
        assert!(ps.iter().any(|p| p == "q"));
    }

    #[test]
    fn fill_substitutes_numbers() {
        let s = fill(PAYLOADS[0].template, 12, 34);
        assert!(s.contains("12*34"));
        assert!(!s.contains("{A}"));
    }

    #[tokio::test]
    async fn real_browser_tells_execution_from_escaping() {
        use crate::crawler::browser::{find_chrome, render_dom};
        let Some(chrome) = find_chrome() else { return };
        let dir = std::env::temp_dir().join(format!("sentinel-domxss-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let vuln = dir.join("vuln.html");
        std::fs::write(
            &vuln,
            r#"<!doctype html><html><body><div id=o></div>
            <script>
              var q = new URLSearchParams(location.search).get('q') || '';
              document.getElementById('o').innerHTML = q;
            </script></body></html>"#,
        )
        .unwrap();
        let safe = dir.join("safe.html");
        std::fs::write(
            &safe,
            r#"<!doctype html><html><body><div id=o></div>
            <script>
              var q = new URLSearchParams(location.search).get('q') || '';
              document.getElementById('o').textContent = q;
            </script></body></html>"#,
        )
        .unwrap();

        let (a, b) = (131u32, 137u32);
        let payload = fill(PAYLOADS[0].template, a, b);

        let vuln_url = with_param(&format!("file://{}", vuln.display()), "q", &payload).unwrap();
        let dom = render_dom(&chrome, &vuln_url, Duration::from_secs(120))
            .await
            .expect("render");
        assert!(
            executed(&dom, a, b),
            "innerHTML sink should execute the payload"
        );

        let safe_url = with_param(&format!("file://{}", safe.display()), "q", &payload).unwrap();
        let dom2 = render_dom(&chrome, &safe_url, Duration::from_secs(120))
            .await
            .expect("render");
        assert!(
            !executed(&dom2, a, b),
            "textContent sink must not execute (safe twin)"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
