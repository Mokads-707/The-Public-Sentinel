pub fn imports_in(rel_path: &str, text: &str) -> Vec<(String, usize)> {
    let ext = rel_path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut out: Vec<(String, usize)> = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        let package = match ext.as_str() {
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => js_import(line),
            "py" => py_import(line),
            "rs" => rs_import(line),
            _ => None,
        };
        if let Some(p) = package {
            let p = p.to_ascii_lowercase();
            if !p.is_empty() && !out.iter().any(|(x, _)| *x == p) {
                out.push((p, line_no));
            }
        }
    }
    out
}

fn js_import(line: &str) -> Option<String> {
    for marker in [
        "require(\"",
        "require('",
        "from \"",
        "from '",
        "import \"",
        "import '",
    ] {
        if let Some(start) = line.find(marker) {
            let rest = &line[start + marker.len()..];
            let end = rest.find(['"', '\'']).unwrap_or(rest.len());
            let path = &rest[..end];
            if !path.is_empty() {
                return Some(package_root(path));
            }
        }
    }
    None
}

fn py_import(line: &str) -> Option<String> {
    if let Some(rest) = line.strip_prefix("from ") {
        let name = rest.split_whitespace().next()?;
        return Some(package_root(name));
    }
    if let Some(rest) = line.strip_prefix("import ") {
        let name = rest.split_whitespace().next()?;
        return Some(package_root(name));
    }
    None
}

fn rs_import(line: &str) -> Option<String> {
    let rest = line
        .strip_prefix("use ")
        .or_else(|| line.strip_prefix("extern crate "))?;
    let name = rest.trim_end_matches(';').trim();
    let name = name.split_whitespace().next()?;
    let name = name.split("::").next()?;
    Some(package_root(name))
}

fn package_root(path: &str) -> String {
    let path = path.trim_matches(|c: char| c == '"' || c == '\'' || c == ';');
    if let Some(rest) = path.strip_prefix('@') {
        let mut segments = rest.split('/');
        let scope = segments.next().unwrap_or("");
        let name = segments.next().unwrap_or("");
        return format!("@{}/{}", scope, name);
    }
    path.split(['/', '.']).next().unwrap_or("").to_string()
}

pub fn correlate(
    findings: &mut [crate::codereview::CodeFinding],
    imports: &[(String, String, usize)],
) {
    for f in findings.iter_mut() {
        if f.rule_id != "CODE-DEP-001" {
            continue;
        }
        let Some(package) = &f.package else { continue };
        let hit = imports.iter().find(|(p, _, _)| p == package);
        match hit {
            Some((_, file, line)) => {
                f.evidence = format!("{}\nReachable: imported at {}:{}.", f.evidence, file, line);
            }
            None => {
                f.confidence = "Low".to_string();
                f.evidence = format!(
                    "{}\nNot imported in the scanned code — it may still load through sub-dependencies; verify with the ecosystem tooling (npm ls / pip show / cargo tree).",
                    f.evidence
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codereview::scan_text_ex;

    #[test]
    fn js_imports_collapse_to_the_package_root() {
        let code = "\
const _ = require('lodash/fp');
import axios from \"axios\";
import \"@scope/pkg/dist/style.css\";
const fs = require('fs');
";
        assert_eq!(
            imports_in("app.ts", code),
            vec![
                ("lodash".to_string(), 1),
                ("axios".to_string(), 2),
                ("@scope/pkg".to_string(), 3),
                ("fs".to_string(), 4)
            ]
        );
    }

    #[test]
    fn python_and_rust_imports_are_extracted() {
        assert_eq!(
            imports_in(
                "a.py",
                "# comment\nimport requests\nfrom django.db import models\n"
            ),
            vec![("requests".to_string(), 2), ("django".to_string(), 3)]
        );
        assert_eq!(
            imports_in("b.rs", "use chrono::{NaiveDate};\nextern crate openssl;\n"),
            vec![("chrono".to_string(), 1), ("openssl".to_string(), 2)]
        );
    }

    #[test]
    fn correlation_upgrades_reachable_and_downgrades_unreachable() {
        use crate::codereview::{scan_text_ex, CodeFinding};
        let dep = scan_text_ex(
            "package.json",
            "{\"dependencies\": {\"lodash\": \"^4.17.15\"}}",
        )
        .0;
        let mut findings: Vec<CodeFinding> = dep;

        let imports = vec![("lodash".to_string(), "src/app.js".to_string(), 3)];
        correlate(&mut findings, &imports);
        assert!(findings[0]
            .evidence
            .contains("Reachable: imported at src/app.js:3"));
        assert_eq!(findings[0].confidence, "High");

        let mut dep2 = scan_text_ex(
            "package.json",
            "{\"dependencies\": {\"lodash\": \"^4.17.15\"}}",
        )
        .0;
        correlate(&mut dep2, &[]);
        assert!(dep2[0]
            .evidence
            .contains("Not imported in the scanned code"));
        assert!(dep2[0].evidence.contains("sub-dependencies"));
        assert_eq!(dep2[0].confidence, "Low");
    }

    #[test]
    fn non_dependency_findings_are_untouched() {
        let secret = scan_text_ex("a.py", "password = \"supersecret9\"\n").0;
        let mut findings = secret;
        correlate(&mut findings, &[]);
        assert!(!findings[0].evidence.contains("Reachable"));
        assert!(!findings[0].evidence.contains("Not imported"));
    }
}
