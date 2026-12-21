use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingFacts {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,

    pub endpoint: String,
    pub parameter: String,

    pub observed: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Sqli,
    Xss,
    PathTraversal,
    CookieReadable,
    MissingCsp,
    Other,
}

pub fn classify(f: &FindingFacts) -> Kind {
    let t = f.title.to_ascii_lowercase();
    if t.contains("sql injection") || t.contains("sqli") {
        Kind::Sqli
    } else if t.contains("cross-site scripting") || t.contains("xss") {
        Kind::Xss
    } else if t.contains("path traversal") || t.contains("directory traversal") {
        Kind::PathTraversal
    } else if t.contains("cookie") && (t.contains("readable by script") || t.contains("httponly")) {
        Kind::CookieReadable
    } else if t.contains("content-security-policy")
        || t.contains("content security policy")
        || t.contains(" csp")
    {
        Kind::MissingCsp
    } else {
        Kind::Other
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkKind {
    AttackChain,

    SameRootCause,

    MakesWorse,
}

impl LinkKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::AttackChain => "Attack chain",
            Self::SameRootCause => "Same root cause",
            Self::MakesWorse => "Makes it worse",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strength {
    Strong,
    Possible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeHint {
    pub location: String,

    pub from_finding: String,

    pub basis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Link {
    pub id: String,
    pub a: String,
    pub b: String,
    pub kind: LinkKind,
    pub kind_label: String,
    pub strength: Strength,
    pub title: String,

    pub combined_severity: String,
    pub how: String,
    pub in_code: Vec<CodeHint>,
    pub evidence: Vec<String>,
    pub if_unfixed: String,
    pub breaks: Vec<String>,
    pub fix_first: String,
}

pub fn code_hints(raw: &str) -> Vec<String> {
    use std::sync::OnceLock;
    static PATTERNS: OnceLock<Vec<regex::Regex>> = OnceLock::new();
    let pats = PATTERNS.get_or_init(|| {
        [
            r"at ([A-Za-z_$][\w$.<>]*) \(([^()\s]+?\.(?:js|ts|mjs|cjs|jsx|tsx)):(\d+)(?::\d+)?\)",
            r#"File "([^"]+\.py)", line (\d+), in ([\w<>]+)"#,
            r"at ((?:[\w$]+\.)+[\w$<>]+)\(([\w$]+\.(?:java|kt|scala)):(\d+)\)",
            r"in (/[\w./-]+\.php) on line (\d+)",
            r"at ([\w.`<>]+)\([^)]*\) in ([^\r\n:]+\.cs):line (\d+)",
            r"([\w./-]+\.rb):(\d+):in `([^']+)'",
        ]
        .iter()
        .map(|p| regex::Regex::new(p).expect("static pattern"))
        .collect()
    });
    let mut out: Vec<String> = Vec::new();
    for (i, re) in pats.iter().enumerate() {
        for c in re.captures_iter(raw) {
            let hint = match i {
                0 | 2 => format!("{} ({}:{})", &c[1], &c[2], &c[3]),
                1 => format!("{} ({}:{})", &c[3], &c[1], &c[2]),
                3 => format!("{}:{}", &c[1], &c[2]),
                4 => format!("{} ({}:{})", &c[1], &c[2], &c[3]),
                _ => format!("{} ({}:{})", &c[3], &c[1], &c[2]),
            };
            if !out.contains(&hint) {
                out.push(hint);
            }
        }
    }
    for line in raw.lines() {
        if let Some((name, value)) = line.split_once(':') {
            let n = name.trim().to_ascii_lowercase();
            if n == "x-handler" || n == "x-route" || n == "x-controller" {
                let h = format!("{}: {}", name.trim(), value.trim());
                if !out.contains(&h) {
                    out.push(h);
                }
            }
        }
    }
    out
}

pub fn error_fingerprint(raw: &str) -> Option<String> {
    let body = raw
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or(raw)
        .to_ascii_lowercase();
    const MARKERS: [&str; 9] = [
        "sql syntax",
        "unterminated quoted string",
        "unclosed quotation mark",
        "ora-",
        "sqlite",
        "syntax error at or near",
        "pg::",
        "sqlstate",
        "odbc",
    ];
    let marker = MARKERS.iter().find(|m| body.contains(*m))?;
    let start = body.find(marker).unwrap_or(0);
    let snippet: String = body[start..].chars().take(80).collect();
    let quoted = regex::Regex::new(r#"("[^"]*"|'[^']*'|\d+)"#).expect("static pattern");
    Some(quoted.replace_all(&snippet, "?").trim().to_string())
}

fn header_value(raw: &str, name: &str) -> Option<String> {
    raw.split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_string())
        })
}

fn path_of(endpoint: &str) -> String {
    let p = endpoint.split_once(' ').map(|(_, p)| p).unwrap_or(endpoint);
    p.split('?').next().unwrap_or(p).to_string()
}

fn first_segment(endpoint: &str) -> String {
    path_of(endpoint)
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

fn sev_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn raise(a: &str, b: &str, steps: u8) -> String {
    let top = sev_rank(a).max(sev_rank(b)).saturating_add(steps).min(4);
    ["Informational", "Low", "Medium", "High", "Critical"][top as usize].to_string()
}

fn label(f: &FindingFacts) -> String {
    if f.endpoint.is_empty() {
        f.title.clone()
    } else if f.parameter.is_empty() {
        format!("{} ({})", f.title, f.endpoint)
    } else {
        format!("{} ({}, {})", f.title, f.endpoint, f.parameter)
    }
}

fn hints_for(f: &FindingFacts) -> Vec<CodeHint> {
    code_hints(&f.observed)
        .into_iter()
        .map(|location| CodeHint {
            location,
            from_finding: f.id.clone(),
            basis: "Inferred from responses, not source".into(),
        })
        .collect()
}

fn active(f: &FindingFacts) -> bool {
    let s = f.status.to_ascii_lowercase();
    s != "false positive" && s != "false-positive" && s != "accepted risk"
}

pub fn correlate(findings: &[FindingFacts]) -> Vec<Link> {
    let live: Vec<&FindingFacts> = findings.iter().filter(|f| active(f)).collect();
    let of = |k: Kind| {
        live.iter()
            .copied()
            .filter(move |f| classify(f) == k)
            .collect::<Vec<_>>()
    };
    let mut links = Vec::new();

    for x in of(Kind::Xss) {
        for c in of(Kind::CookieReadable) {
            links.push(Link {
                id: format!("{}~{}", x.id, c.id),
                a: x.id.clone(),
                b: c.id.clone(),
                kind: LinkKind::AttackChain,
                kind_label: LinkKind::AttackChain.label().into(),
                strength: Strength::Possible,
                title: "Script injection can steal the session".into(),
                combined_severity: raise(&x.severity, &c.severity, 1),
                how: format!(
                    "Script injected through {} runs on the same site that sets the session cookie. \
                     The cookie has no HttpOnly flag, so that script can read it and send it anywhere.",
                    if x.parameter.is_empty() { x.endpoint.clone() } else { format!("'{}'", x.parameter) }
                ),
                in_code: hints_for(x).into_iter().chain(hints_for(c)).collect(),
                evidence: vec![
                    format!("Reflection: {}", label(x)),
                    format!("Cookie: {}", label(c)),
                    "Not exercised end to end: no browser executed the script in this scan.".into(),
                ],
                if_unfixed: "Anyone who gets a victim to open one crafted link can take over that victim's session, \
                             with no password and no warning."
                    .into(),
                breaks: vec!["Account takeover".into(), "Actions performed as the victim".into()],
                fix_first: "Set HttpOnly on the session cookie. It is a one-line change and breaks the chain \
                            even before the injection is fixed."
                    .into(),
            });
        }

        for p in of(Kind::MissingCsp) {
            links.push(Link {
                id: format!("{}~{}", x.id, p.id),
                a: x.id.clone(),
                b: p.id.clone(),
                kind: LinkKind::MakesWorse,
                kind_label: LinkKind::MakesWorse.label().into(),
                strength: Strength::Strong,
                title: "No policy limits injected script".into(),
                combined_severity: raise(&x.severity, &p.severity, 0),
                how: "The page sends no Content-Security-Policy, so the browser has no rule that would block \
                      an injected inline script or a request to an attacker's server."
                    .into(),
                in_code: hints_for(x),
                evidence: vec![format!("Reflection: {}", label(x)), format!("Policy: {}", label(p))],
                if_unfixed: "Any script that gets into the page runs with no restrictions.".into(),
                breaks: vec!["Defence in depth against script injection".into()],
                fix_first: "Encode the output first; add a strict Content-Security-Policy as the safety net.".into(),
            });
        }
    }

    let sqli = of(Kind::Sqli);
    for (i, a) in sqli.iter().enumerate() {
        for b in sqli.iter().skip(i + 1) {
            if a.endpoint == b.endpoint && a.parameter == b.parameter {
                continue;
            }
            let fa = error_fingerprint(&a.observed);
            let fb = error_fingerprint(&b.observed);
            let ha = header_value(&a.observed, "x-handler");
            let hb = header_value(&b.observed, "x-handler");
            let hints_a = code_hints(&a.observed);
            let shared_frame = hints_a
                .iter()
                .find(|h| code_hints(&b.observed).contains(h))
                .cloned();
            let same_error = fa.is_some() && fa == fb;
            let same_handler = ha.is_some() && ha == hb;
            let same_area = !first_segment(&a.endpoint).is_empty()
                && first_segment(&a.endpoint) == first_segment(&b.endpoint);
            if !(same_error || same_handler || shared_frame.is_some() || same_area) {
                continue;
            }
            let strong = same_error || same_handler || shared_frame.is_some();
            let mut evidence = Vec::new();
            if let Some(f) = &shared_frame {
                evidence.push(format!("Both error pages show the same stack frame: {f}"));
            }
            if same_handler {
                evidence.push(format!(
                    "Both responses carry X-Handler: {}",
                    ha.clone().unwrap_or_default()
                ));
            }
            if same_error {
                evidence.push(format!(
                    "Same database error shape: {}",
                    fa.clone().unwrap_or_default()
                ));
            }
            if !strong {
                evidence.push(format!(
                    "Both endpoints live under /{}.",
                    first_segment(&a.endpoint)
                ));
            }
            evidence.push(format!("A: {}", label(a)));
            evidence.push(format!("B: {}", label(b)));
            let mut in_code: Vec<CodeHint> = hints_for(a);
            for h in hints_for(b) {
                if !in_code.iter().any(|x| x.location == h.location) {
                    in_code.push(h);
                }
            }
            links.push(Link {
                id: format!("{}~{}", a.id, b.id),
                a: a.id.clone(),
                b: b.id.clone(),
                kind: LinkKind::SameRootCause,
                kind_label: LinkKind::SameRootCause.label().into(),
                strength: if strong { Strength::Strong } else { Strength::Possible },
                title: "Two SQL injections, one query builder".into(),
                combined_severity: raise(&a.severity, &b.severity, 0),
                how: "Both parameters reach the database through code that builds SQL by joining strings. \
                      The matching evidence below points to one shared piece of code."
                    .into(),
                in_code,
                evidence,
                if_unfixed: "Patching one endpoint leaves the other open. Every new endpoint that reuses the same \
                             helper will be injectable too."
                    .into(),
                breaks: vec!["Data confidentiality".into(), "Data integrity".into()],
                fix_first: "Fix the shared query builder (parameterised queries), not each endpoint.".into(),
            });
        }
    }

    for t in of(Kind::PathTraversal) {
        for s in &sqli {
            links.push(Link {
                id: format!("{}~{}", t.id, s.id),
                a: t.id.clone(),
                b: s.id.clone(),
                kind: LinkKind::AttackChain,
                kind_label: LinkKind::AttackChain.label().into(),
                strength: Strength::Possible,
                title: "File read could expose the database login".into(),
                combined_severity: raise(&t.severity, &s.severity, 1),
                how: "If the file download can read files outside its folder, configuration files usually hold \
                      the database password. That turns query-level injection into direct database access."
                    .into(),
                in_code: hints_for(t),
                evidence: vec![
                    format!("File read: {}", label(t)),
                    format!("Database: {}", label(s)),
                    "Not exercised end to end: no configuration file was read in this scan.".into(),
                ],
                if_unfixed: "An attacker could connect to the database directly and read or change every record."
                    .into(),
                breaks: vec!["Every record in the database".into()],
                fix_first: "Restrict the download to an allow-list of files; rotate the database password if any \
                            file read is confirmed."
                    .into(),
            });
        }
    }

    links
}

pub fn facts_for_assessment(
    repo: &crate::db::repository::Repository,
    assessment_id: &uuid::Uuid,
) -> anyhow::Result<Vec<FindingFacts>> {
    let findings = repo.list_findings_by_assessment(assessment_id)?;
    let mut records = repo.load_finding_records(assessment_id)?;
    Ok(findings
        .into_iter()
        .map(|f| {
            let rec: Option<serde_json::Value> = records
                .remove(&f.id)
                .and_then(|j| serde_json::from_str(&j).ok());
            let field = |k: &str| {
                rec.as_ref()
                    .and_then(|r| r.get(k))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            FindingFacts {
                id: f.id.to_string(),
                title: f.title.clone(),
                severity: f.severity.to_string(),
                status: f.status.to_string(),
                endpoint: field("endpoint"),
                parameter: field("parameter"),
                observed: field("observed"),
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(
        id: &str,
        title: &str,
        sev: &str,
        endpoint: &str,
        param: &str,
        observed: &str,
    ) -> FindingFacts {
        FindingFacts {
            id: id.into(),
            title: title.into(),
            severity: sev.into(),
            status: "Potential".into(),
            endpoint: endpoint.into(),
            parameter: param.into(),
            observed: observed.into(),
        }
    }

    #[test]
    fn xss_and_readable_cookie_form_a_possible_chain() {
        let links = correlate(&[
            f(
                "x",
                "Reflected cross-site scripting in search",
                "High",
                "GET /search?q=a",
                "q",
                "",
            ),
            f(
                "c",
                "Session cookie 'session' readable by script",
                "Low",
                "POST /api/login",
                "",
                "",
            ),
        ]);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].kind, LinkKind::AttackChain);
        assert_eq!(links[0].strength, Strength::Possible);
        assert_eq!(links[0].combined_severity, "Critical");
    }

    #[test]
    fn sqli_with_same_handler_and_frame_is_strong_same_root_cause() {
        let obs = "HTTP/1.1 500 Internal Server Error\r\nX-Handler: billing-repository\r\n\r\n\
                   {\"error\":\"ERROR: unterminated quoted string at or near \\\"'1''\\\"\",\
                   \"stack\":\"at BillingRepository.find (src/repositories/billing.ts:42:13)\"}";
        let obs2 = obs.replace("'1''", "'date''");
        let links = correlate(&[
            f(
                "a",
                "SQL Injection - Error-Based SQLi",
                "Critical",
                "GET /api/orders?id=1",
                "id",
                obs,
            ),
            f(
                "b",
                "SQL Injection - Time-Based Blind SQLi",
                "High",
                "GET /api/invoices?sort=d",
                "sort",
                &obs2,
            ),
        ]);
        assert_eq!(links.len(), 1);
        let l = &links[0];
        assert_eq!(l.kind, LinkKind::SameRootCause);
        assert_eq!(l.strength, Strength::Strong);
        assert!(l
            .in_code
            .iter()
            .any(|h| h.location == "BillingRepository.find (src/repositories/billing.ts:42)"));
        assert!(l.in_code.iter().all(|h| h.basis.contains("not source")));
    }

    #[test]
    fn unrelated_sqli_on_different_areas_are_not_linked() {
        let links = correlate(&[
            f(
                "a",
                "SQL Injection - Error-Based SQLi",
                "High",
                "GET /api/orders?id=1",
                "id",
                "",
            ),
            f(
                "b",
                "SQL Injection - Error-Based SQLi",
                "High",
                "GET /shop/items?id=1",
                "id",
                "",
            ),
        ]);
        assert!(links.is_empty());
    }

    #[test]
    fn rejected_findings_take_no_part() {
        let mut x = f(
            "x",
            "Reflected cross-site scripting",
            "High",
            "GET /s",
            "q",
            "",
        );
        x.status = "False Positive".into();
        let links = correlate(&[
            x,
            f(
                "c",
                "Session cookie 'sid' readable by script",
                "Low",
                "",
                "",
                "",
            ),
        ]);
        assert!(links.is_empty());
    }

    #[test]
    fn code_hints_cover_common_trace_formats() {
        let raw = "Traceback:\n  File \"app/db.py\", line 88, in find_order\n\
                   at com.acme.OrderDao.find(OrderDao.java:57)\n\
                   PHP Warning in /var/www/app/orders.php on line 31\n\
                   app/models/order.rb:19:in `find'";
        let h = code_hints(raw);
        assert!(h.contains(&"find_order (app/db.py:88)".to_string()));
        assert!(h.contains(&"com.acme.OrderDao.find (OrderDao.java:57)".to_string()));
        assert!(h.contains(&"/var/www/app/orders.php:31".to_string()));
        assert!(h.contains(&"find (app/models/order.rb:19)".to_string()));
    }

    #[test]
    fn error_fingerprint_ignores_values() {
        let a = error_fingerprint("ERROR: unterminated quoted string at or near \"'10442''\"");
        let b = error_fingerprint("ERROR: unterminated quoted string at or near \"'date''\"");
        assert!(a.is_some());
        assert_eq!(a, b);
    }
}
