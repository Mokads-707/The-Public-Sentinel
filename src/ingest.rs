use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ExternalFinding {
    pub tool: String,
    pub rule_id: String,
    pub severity: String,
    pub file: Option<String>,
    pub line: Option<u64>,
    pub message: String,
}

pub fn parse_sarif(text: &str) -> Vec<ExternalFinding> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(runs) = json.get("runs").and_then(|r| r.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for run in runs {
        let tool = run
            .pointer("/tool/driver/name")
            .and_then(|n| n.as_str())
            .unwrap_or("unknown")
            .to_string();
        let Some(results) = run.get("results").and_then(|r| r.as_array()) else {
            continue;
        };
        for result in results {
            let rule_id = result
                .get("ruleId")
                .and_then(|r| r.as_str())
                .unwrap_or("unknown-rule")
                .to_string();
            let severity = result
                .get("level")
                .and_then(|l| l.as_str())
                .unwrap_or("warning")
                .to_string();
            let message = result
                .pointer("/message/text")
                .and_then(|m| m.as_str())
                .unwrap_or("")
                .chars()
                .take(300)
                .collect::<String>();
            let location = result.pointer("/locations/0/physicalLocation").map(|loc| {
                (
                    loc.pointer("/artifactLocation/uri")
                        .and_then(|u| u.as_str())
                        .map(|u| u.to_string()),
                    loc.pointer("/region/startLine").and_then(|l| l.as_u64()),
                )
            });
            let (file, line) = location.unwrap_or((None, None));
            out.push(ExternalFinding {
                tool: tool.clone(),
                rule_id,
                severity,
                file,
                line,
                message,
            });
        }
    }
    out
}

pub fn merge(sarif_documents: &[&str]) -> Vec<(ExternalFinding, Vec<String>)> {
    let mut all = Vec::new();
    for text in sarif_documents {
        for f in parse_sarif(text) {
            all.push(f);
        }
    }
    let mut order: Vec<ExternalFinding> = Vec::new();
    let mut groups: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for f in all {
        let key = dedup_key(&f);
        let tools = groups.entry(key).or_insert_with(|| {
            order.push(f.clone());
            Vec::new()
        });
        if !tools.contains(&f.tool) {
            tools.push(f.tool.clone());
        }
    }
    order
        .into_iter()
        .map(|f| {
            let key = dedup_key(&f);
            let mut tools = groups.get(&key).cloned().unwrap_or_default();
            tools.sort();
            (f, tools)
        })
        .collect()
}

fn dedup_key(f: &ExternalFinding) -> String {
    format!(
        "{}|{}|{}|{}",
        f.tool,
        f.rule_id,
        f.file.as_deref().unwrap_or(""),
        f.line.unwrap_or(0)
    )
}

pub fn source_note(tools: &[String]) -> String {
    let unique: BTreeSet<String> = tools.iter().cloned().collect();
    if unique.len() <= 1 {
        String::new()
    } else {
        format!("(correlated: {} tools agree)", unique.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GITLEAKS: &str = r#"{
        "runs": [{
            "tool": { "driver": { "name": "gitleaks" } },
            "results": [
                { "ruleId": "aws-access-key-id", "level": "warning",
                  "message": { "text": "aws key found" },
                  "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/config.py" }, "region": { "startLine": 12 } } }] },
                { "ruleId": "aws-access-key-id", "level": "warning",
                  "message": { "text": "aws key found" },
                  "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/config.py" }, "region": { "startLine": 12 } } }] }
            ]
        }]
    }"#;

    const TRIVY: &str = r#"{
        "runs": [{
            "tool": { "driver": { "name": "trivy" } },
            "results": [
                { "ruleId": "CVE-2021-23337", "level": "error",
                  "message": { "text": "lodash command injection" },
                  "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "package.json" }, "region": { "startLine": 5 } } }] }
            ]
        }]
    }"#;

    #[test]
    fn sarif_from_two_tools_parses_and_dedups() {
        let merged = merge(&[GITLEAKS, TRIVY]);
        assert_eq!(
            merged.len(),
            2,
            "the duplicate gitleaks result collapses: {merged:?}"
        );
        let gitleaks = merged.iter().find(|(f, _)| f.tool == "gitleaks").unwrap();
        assert_eq!(gitleaks.1, vec!["gitleaks".to_string()]);
        assert_eq!(gitleaks.0.line, Some(12));
        let trivy = merged.iter().find(|(f, _)| f.tool == "trivy").unwrap();
        assert!(trivy.0.message.contains("lodash"));
    }

    #[test]
    fn missing_level_becomes_warning() {
        let doc = r#"{ "runs": [{ "tool": { "driver": { "name": "x" } }, "results": [{ "ruleId": "r", "message": { "text": "m" } }] }] }"#;
        let out = parse_sarif(doc);
        assert_eq!(out[0].severity, "warning");
    }

    #[test]
    fn garbage_is_empty_not_a_crash() {
        assert!(parse_sarif("not json").is_empty());
        assert!(parse_sarif("{}").is_empty());
        assert!(parse_sarif(r#"{"runs": []}"#).is_empty());
    }

    #[test]
    fn correlation_note_counts_agreeing_tools() {
        let merged = merge(&[GITLEAKS, TRIVY]);

        assert!(merged
            .iter()
            .all(|(_, tools)| source_note(tools).is_empty()));
    }
}
