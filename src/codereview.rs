use std::path::Path;

pub mod deps;
pub mod reachability;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Info => "Info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CodeFinding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: String,
    pub file: String,
    pub line: usize,

    pub evidence: String,
    pub description: String,
    pub recommendation: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "dist",
    "build",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".idea",
    ".vscode",
    "coverage",
];

const SOURCE_EXT: &[&str] = &[
    "js",
    "jsx",
    "ts",
    "tsx",
    "py",
    "rb",
    "php",
    "go",
    "rs",
    "java",
    "cs",
    "c",
    "cpp",
    "json",
    "yml",
    "yaml",
    "xml",
    "html",
    "sql",
    "sh",
    "ps1",
    "toml",
    "ini",
    "cfg",
    "conf",
    "env",
    "properties",
    "vue",
    "svelte",
];

fn looks_like_source(path: &Path) -> bool {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => SOURCE_EXT.iter().any(|e| ext.eq_ignore_ascii_case(e)),
        None => path.file_name().is_some_and(|n| {
            let n = n.to_string_lossy().to_lowercase();
            n == ".env" || n.starts_with(".env") || n.ends_with("rc")
        }),
    }
}

pub fn redact(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let keep = chars.len().min(6);
    let prefix: String = chars[..keep].iter().collect();
    format!("{prefix}… ({len} chars)", len = chars.len())
}

struct LineRule {
    rule_id: &'static str,
    title: &'static str,
    severity: Severity,
    confidence: &'static str,
    description: &'static str,
    recommendation: &'static str,

    needles: &'static [&'static str],

    validate: Option<fn(&str) -> bool>,

    secret: bool,
}

fn has_aws_key(line: &str) -> bool {
    let b = line.as_bytes();
    for i in 0..b.len().saturating_sub(19) {
        if &b[i..i + 4] == b"AKIA"
            && b[i + 4..i + 20]
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn token_after(line: &str, marker: &str, min: usize) -> bool {
    for (i, _) in line.match_indices(marker) {
        let body: String = line[i + marker.len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if body.chars().count() >= min {
            return true;
        }
    }
    false
}

fn has_password_assignment(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    let keyword = ["password", "passwd", "secret_key", "api_key", "auth_token"]
        .iter()
        .any(|k| low.contains(k));
    if !keyword {
        return false;
    }
    for quote in ['"', '\''] {
        if let Some(start) = low.find(&format!("= {quote}")) {
            let after = &line[start + 3..];
            let Some(close) = after.find(quote) else {
                continue;
            };
            if close >= 8 {
                return true;
            }
        }
    }
    false
}

fn has_private_key_header(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    if low.matches("-----begin").count() != 1 {
        return false;
    }
    [
        "-----begin private key-----",
        "-----begin rsa private key-----",
        "-----begin ec private key-----",
        "-----begin openssh private key-----",
    ]
    .iter()
    .any(|h| low.contains(h))
}

const LINE_RULES: &[LineRule] = &[
    LineRule {
        rule_id: "CODE-SECRET-001",
        title: "Hardcoded secret",
        severity: Severity::High,
        confidence: "High",
        description: "A credential or API key is embedded in source. Anyone with repository access (or a leaked copy) owns it.",
        recommendation: "Move the secret to a secret manager or environment configuration; rotate the exposed value.",
        needles: &[
            "akia", "-----begin private key", "-----begin rsa private key", "-----begin ec private key",
            "xoxb-", "xoxp-", "sk_live_", "ghp_", "gho_", "github_pat_", "aiza", "-----begin openssh private key",
        ],
        validate: Some(|line| has_aws_key(line) || has_private_key_header(line) || token_after(line, "ghp_", 36) || token_after(line, "gho_", 36) || token_after(line, "github_pat_", 20) || token_after(line, "xoxb-", 20) || token_after(line, "xoxp-", 20) || token_after(line, "sk_live_", 15) || token_after(line, "aiza", 30)),
        secret: true,
    },
    LineRule {
        rule_id: "CODE-SECRET-001",
        title: "Hardcoded password assignment",
        severity: Severity::High,
        confidence: "Medium",
        description: "A password-like assignment with a literal value — very often a real credential committed to the repository.",
        recommendation: "Move it to environment configuration or a secret manager; rotate it if already committed.",
        needles: &["password = \"", "password=\"", "passwd = \"", "secret_key = \"", "api_key = \"", "apikey: \"", "auth_token = \""],
        validate: Some(has_password_assignment),
        secret: true,
    },
    LineRule {
        rule_id: "CODE-INJECT-001",
        title: "Dynamic code execution",
        severity: Severity::Medium,
        confidence: "Medium",
        description: "Code executes a string at runtime (eval / exec / new Function / shell call). Whether it is exploitable depends on where the string comes from — that dataflow needs a human.",
        recommendation: "Remove dynamic execution; if unavoidable, the input must be strictly validated and never user-controlled.",
        needles: &["eval(", "exec(", "new function(", "os.system(", "subprocess.call(", "subprocess.run(", "child_process.exec(", "popen("],
        validate: None,
        secret: false,
    },
    LineRule {
        rule_id: "CODE-SQLI-001",
        title: "SQL built by string interpolation",
        severity: Severity::Medium,
        confidence: "Medium",
        description: "A query is built by concatenation/interpolation instead of a parameterised statement. If any part comes from user input this is SQL injection.",
        recommendation: "Use parameterised queries / prepared statements.",
        needles: &["f\"select ", "f'select ", "f\"insert ", "f\"update ", "f\"delete ", "\"select \" + ", "`select ", " + \" where ", "format!(\"select"],
        validate: None,
        secret: false,
    },
    LineRule {
        rule_id: "CODE-TLS-001",
        title: "TLS verification disabled",
        severity: Severity::Medium,
        confidence: "High",
        description: "Certificate verification is turned off in code — every connection silently accepts any certificate, including an attacker's.",
        recommendation: "Remove the override; fix the trust chain instead.",
        needles: &["verify=false", "verify = false", "rejectunauthorized: false", "rejectunauthorized: false", "insecureskipverify: true", "curl -k", "curl --insecure"],
        validate: None,
        secret: false,
    },
    LineRule {
        rule_id: "CODE-AUTH-001",
        title: "Protection explicitly disabled",
        severity: Severity::Medium,
        confidence: "High",
        description: "A CSRF or SSL protection is switched off in code, usually as a workaround that never went away.",
        recommendation: "Remove the exemption and fix the underlying cause.",
        needles: &["csrf_exempt", "validate_csrf = false", "antiforgery", "allow_credentials", "trust_proxy = true"],
        validate: None,
        secret: false,
    },
    LineRule {
        rule_id: "CODE-CRYPTO-001",
        title: "Weak cryptographic choice",
        severity: Severity::Low,
        confidence: "Low",
        description: "MD5/SHA1 used in a password-like context, or a token generated from a predictable random source. Both are breakable or predictable.",
        recommendation: "Use a password hash (argon2/bcrypt/scrypt) and a cryptographic random generator for tokens.",
        needles: &["md5(password", "md5(pass", "sha1(password", "sha1(pass", "math.random() * token", "math.random().tostring(36)", "des-ecb", "mode: ecb"],
        validate: None,
        secret: false,
    },
    LineRule {
        rule_id: "CODE-DEBUG-001",
        title: "Debug mode committed as on",
        severity: Severity::Low,
        confidence: "Medium",
        description: "A framework debug flag is enabled in committed configuration — debug pages leak source, paths and settings.",
        recommendation: "Default the flag off and drive it from the environment.",
        needles: &["debug=true", "debug = true", "debug: true"],
        validate: None,
        secret: false,
    },
    LineRule {
        rule_id: "CODE-XSS-001",
        title: "HTML sink in code",
        severity: Severity::Low,
        confidence: "Low",
        description: "A framework escape hatch writes HTML directly into the page. With user-controlled data this is XSS.",
        recommendation: "Render text, not HTML; sanitise anything that must contain markup.",
        needles: &["dangerouslysetinnerhtml", "v-html=", ".innerhtml =", "document.write("],
        validate: None,
        secret: false,
    },
];

const KNOWN_EXAMPLE_SECRETS: &[&str] = &[
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
];

pub fn scan_text_ex(rel_path: &str, text: &str) -> (Vec<CodeFinding>, Vec<(usize, String)>) {
    let mut raw_secrets: Vec<(usize, String)> = Vec::new();
    let lower_path = rel_path.to_ascii_lowercase();
    let mut out = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line_low = raw_line.to_ascii_lowercase().replace(' ', "");
        for rule in LINE_RULES {
            let is_fixture = [
                "example_",
                "placeholder",
                "change_me",
                "changeme",
                "your_",
                "xxx",
            ]
            .iter()
            .any(|f| line_low.contains(f));
            if is_fixture {
                continue;
            }
            if rule
                .needles
                .iter()
                .any(|n| line_low.contains(n.replace(' ', "").as_str()))
            {
                let raw = raw_line.trim().to_string();

                if let Some(validator) = rule.validate {
                    if !validator(raw_line) {
                        continue;
                    }
                }

                let trimmed = raw_line.trim_start();
                let is_comment = trimmed.starts_with("//")
                    || trimmed.starts_with('#')
                    || trimmed.starts_with("/*")
                    || trimmed.starts_with('*')
                    || trimmed.starts_with("<!--")
                    || trimmed.starts_with("--");
                if !rule.secret && is_comment {
                    continue;
                }

                if rule.secret && KNOWN_EXAMPLE_SECRETS.iter().any(|k| raw.contains(k)) {
                    continue;
                }
                let evidence = if rule.secret {
                    redact(&raw)
                } else {
                    raw.trim().chars().take(200).collect()
                };
                if rule.secret {
                    raw_secrets.push((out.len(), raw));
                }
                out.push(CodeFinding {
                    rule_id: rule.rule_id.to_string(),
                    title: rule.title.to_string(),
                    severity: rule.severity,
                    confidence: rule.confidence.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    evidence,
                    description: rule.description.to_string(),
                    recommendation: rule.recommendation.to_string(),
                    package: None,
                });
            }
        }
    }

    if lower_path.ends_with("package.json") {
        out.extend(deps::audit_package_json(text, rel_path));
    } else if lower_path.ends_with("requirements.txt") {
        out.extend(deps::audit_requirements(text, rel_path));
    } else if lower_path.ends_with("Cargo.toml") {
        out.extend(deps::audit_cargo_toml(text, rel_path));
    }
    (out, raw_secrets)
}

pub fn scan_text(rel_path: &str, text: &str) -> Vec<CodeFinding> {
    scan_text_ex(rel_path, text).0
}

pub struct ScanOutcome {
    pub findings: Vec<CodeFinding>,
    pub skipped: usize,
    pub raw_secrets: Vec<(usize, String, String)>,
}

pub fn scan_path(root: &Path, max_file_bytes: u64) -> (Vec<CodeFinding>, usize) {
    let o = scan_path_ex(root, max_file_bytes);
    (o.findings, o.skipped)
}

fn load_ignores(root: &Path) -> (Vec<String>, Vec<(String, usize)>) {
    let mut files = Vec::new();
    let mut spots = Vec::new();
    let mut dir = Some(root.to_path_buf());
    while let Some(d) = dir {
        let file = d.join(".sentinelignore");
        if let Ok(text) = std::fs::read_to_string(&file) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                match line.rsplit_once(':') {
                    Some((path, line_no))
                        if line_no.chars().all(|c| c.is_ascii_digit()) && !line_no.is_empty() =>
                    {
                        spots.push((path.trim().replace('\\', "/"), line_no.parse().unwrap_or(0)));
                    }
                    _ => files.push(line.replace('\\', "/")),
                }
            }
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    (files, spots)
}

fn is_ignored(file: &str, line_no: usize, files: &[String], spots: &[(String, usize)]) -> bool {
    if files.iter().any(|f| file.eq_ignore_ascii_case(f)) {
        return true;
    }
    spots
        .iter()
        .any(|(f, l)| file.eq_ignore_ascii_case(f) && *l == line_no)
}

pub fn scan_path_ex(root: &Path, max_file_bytes: u64) -> ScanOutcome {
    let (ignore_files, ignore_spots) = load_ignores(root);
    let mut findings = Vec::new();
    let mut raw_secrets: Vec<(usize, String, String)> = Vec::new();
    let mut imports: Vec<(String, String, usize)> = Vec::new();
    let mut skipped = 0usize;
    let root_is_file = root.is_file();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if path != root && SKIP_DIRS.iter().any(|s| name == *s) {
                continue;
            }
            if let Ok(entries) = std::fs::read_dir(&path) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
            continue;
        }
        let is_dep_manifest = {
            let n = path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            n == "package.json" || n == "requirements.txt" || n == "cargo.toml"
        };
        if !root_is_file && !looks_like_source(&path) && !is_dep_manifest {
            continue;
        }
        if meta.len() > max_file_bytes {
            skipped += 1;
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            skipped += 1;
            continue;
        };
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let (mut file_findings, raw) = scan_text_ex(&rel, &text);
        let base = findings.len();
        findings.append(&mut file_findings);
        for (i, raw) in raw {
            raw_secrets.push((base + i, raw, path.to_string_lossy().to_string()));
        }

        for (package, line_no) in reachability::imports_in(&rel, &text) {
            imports.push((package, rel.clone(), line_no));
        }

        findings.retain(|f| !is_ignored(&f.file, f.line, &ignore_files, &ignore_spots));
    }

    if !root_is_file {
        reachability::correlate(&mut findings, &imports);
    }
    ScanOutcome {
        findings,
        skipped,
        raw_secrets,
    }
}

pub fn to_sarif(findings: &[CodeFinding]) -> serde_json::Value {
    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": match f.severity { Severity::High => "error", Severity::Medium => "warning", _ => "note" },
                "message": { "text": format!("{} — {}", f.title, f.evidence) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": { "startLine": f.line }
                    }
                }],
            })
        })
        .collect();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let rule_declarations: Vec<serde_json::Value> = findings
        .iter()
        .filter(|f| seen.insert(f.rule_id.clone()))
        .map(|f| {
            serde_json::json!({
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": { "text": f.description },
                "properties": { "severity": f.severity.label(), "confidence": f.confidence },
            })
        })
        .collect();
    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "Sentinel code review", "informationUri": "https://example.invalid/", "rules": rule_declarations } },
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_rule_declarations_are_unique() {
        let findings = [
            scan_text("a.py", "aws_key = \"AKIAQ7ZXMPLERANDOM99KEY\"\n"),
            scan_text(
                "b.py",
                "const t = \"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd\";\n",
            ),
            scan_text("c.py", "console.log(eval(x));\n"),
        ]
        .concat();
        assert!(findings.len() >= 3);
        let sarif = to_sarif(&findings);
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        let ids: std::collections::HashSet<&str> =
            rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(
            rules.len(),
            ids.len(),
            "SARIF rule declarations must be unique"
        );
    }

    #[test]
    fn an_aws_key_is_found_and_redacted() {
        let out = scan_text("src/config.py", "aws_key = \"AKIAQ7ZXMPLERANDOM99KEY\"\n");
        let f = out.iter().find(|f| f.rule_id == "CODE-SECRET-001").unwrap();
        assert!(f.evidence.starts_with("aws_k"));
        assert!(
            f.evidence.contains("chars"),
            "the secret is described, not copied: {}",
            f.evidence
        );
        assert!(
            !f.evidence.contains("AKIAQ7ZXMPLERAND"),
            "the key body must not appear in evidence"
        );
    }

    #[test]
    fn eval_and_sql_interpolation_are_flagged() {
        let out = scan_text(
            "app.js",
            "const q = `SELECT * FROM users WHERE id = ${userId}`;\nconsole.log(eval(userInput));\n",
        );
        assert!(out.iter().any(|f| f.rule_id == "CODE-SQLI-001"));
        assert!(out.iter().any(|f| f.rule_id == "CODE-INJECT-001"));
    }

    #[test]
    fn disabled_tls_and_debug_are_flagged() {
        let out = scan_text(
            "client.py",
            "requests.get(url, verify=False)\napp.run(debug=True)\n",
        );
        assert!(out.iter().any(|f| f.rule_id == "CODE-TLS-001"));
        assert!(out.iter().any(|f| f.rule_id == "CODE-DEBUG-001"));
    }

    #[test]
    fn the_safe_twin_yields_nothing() {
        let clean = "\
const API_KEY = process.env.API_KEY;
db.query('SELECT * FROM users WHERE id = ?', [userId]);
requests.get(url)  # verify defaults to True
app.run();
";
        let out = scan_text("src/clean.ts", clean);
        assert!(
            out.iter()
                .all(|f| f.rule_id != "CODE-SECRET-001" && f.rule_id != "CODE-SQLI-001"),
            "the safe twin must be silent: {:?}",
            out
        );
    }

    #[test]
    fn private_key_blocks_are_caught() {
        let out = scan_text(
            "deploy/keystore.pem",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n",
        );
        assert!(out
            .iter()
            .any(|f| f.rule_id == "CODE-SECRET-001" && f.severity == Severity::High));
    }

    #[test]
    fn the_documented_aws_example_key_is_allowlisted_noise() {
        let out = scan_text("docs.md", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n");
        assert!(
            out.iter().all(|f| f.rule_id != "CODE-SECRET-001"),
            "the example key must not be flagged: {out:?}"
        );

        let out2 = scan_text(
            "src/config.py",
            "aws_access_key_id = AKIAQ7ZXMPLERANDOM99\n",
        );
        assert!(
            out2.iter().any(|f| f.rule_id == "CODE-SECRET-001"),
            "a non-allowlisted key must be flagged"
        );
    }

    #[test]
    fn the_ignore_file_excludes_reviewed_findings() {
        let dir = std::env::temp_dir().join(format!("sentinel-ignore-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("app.js"),
            "const t = \"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd\";\n",
        )
        .unwrap();

        let (findings, _) = scan_path(&dir, 1024 * 1024);
        assert_eq!(findings.len(), 1);

        std::fs::write(
            dir.join(".sentinelignore"),
            "# reviewed: test fixture\napp.js:1\n",
        )
        .unwrap();
        let (findings2, _) = scan_path(&dir, 1024 * 1024);
        assert!(
            findings2.is_empty(),
            "an ignored spot must not be flagged: {findings2:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_scanner_does_not_flag_its_own_needle_table() {
        let self_source = "\
let rules = [(\"ghp_\", Kind::GithubToken), (\"xoxb-\", Kind::SlackToken)];
needles: &[\"-----begin private key\", \"password = \\\"\"],
let has_access_id = line.contains(\"akia\");
";
        let out = scan_text("src/detector.rs", self_source);
        assert!(
            out.iter().all(|f| f.rule_id != "CODE-SECRET-001"),
            "bare markers must not be flagged: {out:?}"
        );
    }

    #[test]
    fn commented_out_config_is_not_a_running_configuration() {
        let out = scan_text(
            "app.py",
            "# app.run(debug=True)\n// requests.get(url, verify=False)\n",
        );
        assert!(out.is_empty(), "comments are not runtime: {out:?}");
    }

    #[test]
    fn scan_path_skips_vendor_directories_and_binaries() {
        let dir = std::env::temp_dir().join(format!("sentinel-coderev-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::write(dir.join("app.js"), "eval('x')\n").unwrap();
        std::fs::write(
            dir.join("node_modules/x.js"),
            "eval('should not be scanned')\n",
        )
        .unwrap();
        std::fs::write(dir.join("img.bin"), [0u8, 159, 146, 150]).unwrap();

        std::fs::write(dir.join("big.js"), "eval('x')\n".repeat(120_000)).unwrap();

        let (findings, skipped) = scan_path(&dir, 1024 * 1024);
        assert_eq!(
            findings.len(),
            1,
            "only the real source is scanned: {findings:?}"
        );
        assert_eq!(findings[0].file, "app.js");

        assert_eq!(
            skipped, 1,
            "the oversized source is skipped, not scanned badly"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
