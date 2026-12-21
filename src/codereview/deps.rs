pub struct Advisory {
    pub package: &'static str,
    pub ecosystem: &'static str,

    pub below: &'static str,
    pub fixed: &'static str,
    pub advisory: &'static str,
    pub summary: &'static str,
}

fn version_tuple(v: &str) -> Vec<u64> {
    v.split('.')
        .map(|p| {
            p.split('-')
                .next()
                .unwrap_or("0")
                .parse::<u64>()
                .unwrap_or(0)
        })
        .collect()
}

fn is_vulnerable(a: &Advisory, v: &str) -> bool {
    let (ver, bound) = (version_tuple(v), version_tuple(a.below));
    for i in 0..3 {
        let x = ver.get(i).copied().unwrap_or(0);
        let y = bound.get(i).copied().unwrap_or(0);
        if x != y {
            return x < y;
        }
    }
    false
}

const ADVISORIES: &[Advisory] = &[
    Advisory {
        package: "lodash",
        ecosystem: "npm",
        below: "4.17.21",
        fixed: "4.17.21",
        advisory: "CVE-2021-23337",
        summary: "command injection via template",
    },
    Advisory {
        package: "axios",
        ecosystem: "npm",
        below: "1.6.0",
        fixed: "1.6.0",
        advisory: "CVE-2023-45857",
        summary: "XSRF token leak on redirect",
    },
    Advisory {
        package: "node-fetch",
        ecosystem: "npm",
        below: "2.6.7",
        fixed: "2.6.7",
        advisory: "CVE-2022-0235",
        summary: "forwards sensitive headers on redirect",
    },
    Advisory {
        package: "qs",
        ecosystem: "npm",
        below: "6.10.3",
        fixed: "6.10.3",
        advisory: "CVE-2022-24999",
        summary: "DoS via crafted query string",
    },
    Advisory {
        package: "elliptic",
        ecosystem: "npm",
        below: "6.5.4",
        fixed: "6.5.4",
        advisory: "CVE-2021-0903",
        summary: "signature private key leakage",
    },
    Advisory {
        package: "requests",
        ecosystem: "pypi",
        below: "2.31.0",
        fixed: "2.31.0",
        advisory: "CVE-2023-32681",
        summary: "proxy-authorisation header leak on redirect",
    },
    Advisory {
        package: "cryptography",
        ecosystem: "pypi",
        below: "41.0.4",
        fixed: "41.0.4",
        advisory: "CVE-2023-38325",
        summary: "SSH certificate parsing overflow",
    },
    Advisory {
        package: "django",
        ecosystem: "pypi",
        below: "4.2.4",
        fixed: "4.2.4",
        advisory: "CVE-2023-36053",
        summary: "EmailValidator/URLValidator ReDoS",
    },
    Advisory {
        package: "flask",
        ecosystem: "pypi",
        below: "2.2.3",
        fixed: "2.2.3",
        advisory: "GHSA-m2qf",
        summary: "cookie leaking via crafted headers",
    },
    Advisory {
        package: "openssl",
        ecosystem: "cargo",
        below: "0.10.57",
        fixed: "0.10.57",
        advisory: "RUSTSEC-2023-0044",
        summary: "X509 verify OpenSSL advisory sync",
    },
    Advisory {
        package: "chrono",
        ecosystem: "cargo",
        below: "0.4.20",
        fixed: "0.4.20",
        advisory: "RUSTSEC-2020-0159",
        summary: "potential segfault in localtime APIs",
    },
];

fn finding(
    rel: &str,
    line_no: usize,
    a: &Advisory,
    version: &str,
) -> crate::codereview::CodeFinding {
    crate::codereview::CodeFinding {
        rule_id: "CODE-DEP-001".to_string(),
        title: "Dependency with a known vulnerable version".to_string(),
        severity: crate::codereview::Severity::Medium,
        confidence: "High".to_string(),
        file: rel.to_string(),
        line: line_no,
        evidence: format!("{} {} — {} ({})", a.package, version, a.summary, a.advisory),
        description: "A dependency is pinned in a range with a known vulnerability in the local curated list. This list is small by design; the CI tools (npm audit / cargo audit / Trivy) cover the full database.".to_string(),
        recommendation: format!("Upgrade {} to {} or later; see {}.", a.package, a.fixed, a.advisory),
        package: Some(a.package.to_string()),
    }
}

pub fn audit_package_json(text: &str, rel: &str) -> Vec<crate::codereview::CodeFinding> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        let Some(entries) = json.get(section).and_then(|s| s.as_object()) else {
            continue;
        };
        for (name, version_value) in entries {
            let Some(version) = version_value.as_str() else {
                continue;
            };

            let clean = version
                .trim_start_matches(['^', '~', '>', '<', '=', '*', ' '])
                .to_string();
            for a in ADVISORIES
                .iter()
                .filter(|a| a.ecosystem == "npm" && name == a.package && is_vulnerable(a, &clean))
            {
                out.push(finding(rel, 0, a, &clean));
            }
        }
    }
    out
}

pub fn audit_requirements(text: &str, rel: &str) -> Vec<crate::codereview::CodeFinding> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, version)) = line.split_once("==") else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let version = version.trim().to_string();
        for a in ADVISORIES
            .iter()
            .filter(|a| a.ecosystem == "pypi" && name == a.package && is_vulnerable(a, &version))
        {
            out.push(finding(rel, idx + 1, a, &version));
        }
    }
    out
}

pub fn audit_cargo_toml(text: &str, rel: &str) -> Vec<crate::codereview::CodeFinding> {
    let mut out = Vec::new();
    let mut in_deps = false;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_deps = line.starts_with("[dependencies]");
            continue;
        }
        if !in_deps {
            continue;
        }
        let Some((name, rest)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();

        let version = rest
            .split("version")
            .nth(1)
            .and_then(|s| s.split('"').nth(1))
            .unwrap_or(rest)
            .trim()
            .trim_matches('"')
            .to_string();
        for a in ADVISORIES
            .iter()
            .filter(|a| a.ecosystem == "cargo" && name == a.package && is_vulnerable(a, &version))
        {
            out.push(finding(rel, idx + 1, a, &version));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vulnerable_lodash_is_flagged_with_the_fix() {
        let json = r#"{"dependencies": {"lodash": "^4.17.15"}}"#;
        let out = audit_package_json(json, "package.json");
        assert_eq!(out.len(), 1);
        assert!(out[0].recommendation.contains("4.17.21"));
        assert!(out[0].evidence.contains("CVE-2021-23337"));
    }

    #[test]
    fn the_fixed_version_is_silent() {
        let json = r#"{"dependencies": {"lodash": "^4.17.21", "axios": "1.6.8"}}"#;
        let out = audit_package_json(json, "package.json");
        assert!(out.is_empty(), "expected silence, got: {:?}", out);
    }

    #[test]
    fn requirements_and_cargo_are_audited() {
        let req = "requests==2.30.0\nflask==2.3.2\n";
        let out = audit_requirements(req, "requirements.txt");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].line, 1);

        let toml = "[dependencies]\nchrono = \"0.4.19\"\nserde = \"1\"\n";
        let out = audit_cargo_toml(toml, "Cargo.toml");
        assert_eq!(out.len(), 1);
        assert!(out[0].evidence.contains("chrono"));
    }

    #[test]
    fn a_garbage_manifest_is_not_a_crash() {
        assert!(audit_package_json("not json {", "package.json").is_empty());
        assert!(audit_requirements("# only a comment", "requirements.txt").is_empty());
    }
}
