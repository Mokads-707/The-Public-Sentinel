use crate::codereview::CodeFinding;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DastFinding {
    pub rule_id: String,
    pub title: String,
    pub endpoint: String,
    pub parameter: String,
}

pub fn dast_from_scan_report(text: &str) -> Vec<DastFinding> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(items) = json.get("findings").and_then(|f| f.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|f| {
            let rule_id = f.get("rule_id")?.as_str()?.to_string();
            let title = f
                .get("title")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();
            let endpoint = f
                .get("endpoint")
                .and_then(|e| e.as_str())
                .unwrap_or("")
                .to_string();
            let parameter = f
                .get("parameter")
                .and_then(|p| p.as_str())
                .unwrap_or("")
                .to_string();
            Some(DastFinding {
                rule_id,
                title,
                endpoint,
                parameter,
            })
        })
        .collect()
}

pub fn code_from_json(text: &str) -> Vec<CodeFinding> {
    serde_json::from_str(text).unwrap_or_default()
}

fn pairs_with(code_rule: &str) -> &'static [&'static str] {
    match code_rule {
        "CODE-SQLI-001" => &["ACTIVE-SQLI-001"],
        "CODE-XSS-001" => &["ACTIVE-XSS-001"],
        "CODE-INJECT-001" => &["ACTIVE-CMDI-001", "ACTIVE-CMDI-OOB-001"],
        _ => &[],
    }
}

fn word_in(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let hay: Vec<char> = haystack.chars().collect();
    let ned: Vec<char> = needle.chars().collect();
    for i in 0..=hay.len().saturating_sub(ned.len()) {
        if hay[i..i + ned.len()] == ned[..] {
            let before = i == 0 || !(hay[i - 1].is_ascii_alphanumeric() || hay[i - 1] == '_');
            let after = i + ned.len() == hay.len()
                || !(hay[i + ned.len()].is_ascii_alphanumeric() || hay[i + ned.len()] == '_');
            if before && after {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correlation {
    pub code_file: String,
    pub code_line: usize,
    pub code_rule: String,
    pub endpoint: String,
    pub parameter: String,
    pub dast_title: String,
    pub note: String,
}

pub fn correlate(code: &[CodeFinding], dast: &[DastFinding]) -> Vec<Correlation> {
    let mut out = Vec::new();
    for c in code {
        for d in dast {
            if !pairs_with(&c.rule_id).contains(&d.rule_id.as_str()) {
                continue;
            }
            if d.parameter.chars().count() < 3 {
                continue;
            }
            if !word_in(&c.evidence, &d.parameter) {
                continue;
            }
            let note = format!(
                "Code at {}:{} ({}) builds input by string handling, and the runtime scan found \"{}\" on parameter '{}' at {}.\nThe parameter name appears in the code line; follow the data path by hand before treating this as proven end to end.",
                c.file, c.line, c.rule_id, d.title, d.parameter, d.endpoint,
            );
            out.push(Correlation {
                code_file: c.file.clone(),
                code_line: c.line,
                code_rule: c.rule_id.clone(),
                endpoint: d.endpoint.clone(),
                parameter: d.parameter.clone(),
                dast_title: d.title.clone(),
                note,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sql_code() -> Vec<CodeFinding> {
        code_from_json(
            r#"[{"rule_id":"CODE-SQLI-001","title":"SQL built by string interpolation","severity":"Medium",
                 "confidence":"Medium","file":"src/api/users.rs","line":42,
                 "evidence":"format!(\"SELECT * FROM users WHERE name = '{}'\", userId)",
                 "description":"d","recommendation":"r","package":null}]"#,
        )
    }

    fn sql_dast(param: &str) -> Vec<DastFinding> {
        vec![DastFinding {
            rule_id: "ACTIVE-SQLI-001".into(),
            title: "SQL injection".into(),
            endpoint: "https://app.test/users?userId=1".into(),
            parameter: param.into(),
        }]
    }

    #[test]
    fn matching_parameter_correlates() {
        let out = correlate(&sql_code(), &sql_dast("userId"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].code_file, "src/api/users.rs");
        assert_eq!(out[0].parameter, "userId");
        assert!(out[0].note.contains("follow the data path by hand"));
    }

    #[test]
    fn short_generic_parameters_never_correlate() {
        assert!(correlate(&sql_code(), &sql_dast("q")).is_empty());
    }

    #[test]
    fn word_boundaries_hold() {
        assert!(correlate(&sql_code(), &sql_dast("user")).is_empty());
    }

    #[test]
    fn mismatched_families_do_not_correlate() {
        let tls = code_from_json(
            r#"[{"rule_id":"CODE-TLS-001","title":"TLS verification disabled","severity":"Medium",
                 "confidence":"High","file":"a.py","line":3,"evidence":"verify=False",
                 "description":"d","recommendation":"r","package":null}]"#,
        );
        assert!(correlate(&tls, &sql_dast("userId")).is_empty());
    }

    #[test]
    fn scan_report_parsing_is_loose() {
        let report = r#"{"tool":"sentinel","findings":[
            {"rule_id":"ACTIVE-SQLI-001","title":"SQL injection","endpoint":"https://x/","parameter":"userId"},
            {"rule_id":"other"}
        ]}"#;
        let out = dast_from_scan_report(report);
        assert_eq!(
            out.len(),
            2,
            "a finding without the needed fields still parses with defaults"
        );
        assert_eq!(out[0].parameter, "userId");
        assert!(dast_from_scan_report("garbage").is_empty());
    }
}
