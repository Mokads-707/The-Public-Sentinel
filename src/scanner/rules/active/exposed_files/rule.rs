use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

struct Probe {
    path: &'static str,
    label: &'static str,
    signatures: &'static [&'static str],
    severity: RuleSeverity,
}

const PROBES: &[Probe] = &[
    Probe {
        path: "/.git/config",
        label: "Git repository config",
        signatures: &["[core]", "repositoryformatversion"],
        severity: RuleSeverity::High,
    },
    Probe {
        path: "/.git/HEAD",
        label: "Git HEAD",
        signatures: &["ref:", "refs/heads"],
        severity: RuleSeverity::High,
    },
    Probe {
        path: "/.env",
        label: "Environment file",
        signatures: &["app_key=", "db_password=", "secret=", "api_key="],
        severity: RuleSeverity::Critical,
    },
    Probe {
        path: "/.svn/entries",
        label: "Subversion metadata",
        signatures: &["svn://", "dir\n", "has-props"],
        severity: RuleSeverity::High,
    },
    Probe {
        path: "/.DS_Store",
        label: "macOS directory index",
        signatures: &["bud1", "dsdb"],
        severity: RuleSeverity::Low,
    },
    Probe {
        path: "/wp-config.php.bak",
        label: "WordPress config backup",
        signatures: &["db_password", "define("],
        severity: RuleSeverity::Critical,
    },
    Probe {
        path: "/config.php.bak",
        label: "PHP config backup",
        signatures: &["<?php", "password"],
        severity: RuleSeverity::High,
    },
    Probe {
        path: "/.htpasswd",
        label: "Apache credentials",
        signatures: &["$apr1$", ":$2y$", ":{sha}"],
        severity: RuleSeverity::High,
    },
    Probe {
        path: "/backup.zip",
        label: "Backup archive",
        signatures: &["pk\u{3}\u{4}"],
        severity: RuleSeverity::Medium,
    },
    Probe {
        path: "/.aws/credentials",
        label: "AWS credentials",
        signatures: &["aws_access_key_id", "aws_secret_access_key"],
        severity: RuleSeverity::Critical,
    },
];

pub struct ExposedFilesRule {
    metadata: RuleMetadata,
}

impl Default for ExposedFilesRule {
    fn default() -> Self {
        Self::new()
    }
}

impl ExposedFilesRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-EXPOSED-001",
                "Exposed Sensitive File",
                "Information Disclosure",
            )
            .with_severity(RuleSeverity::High)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["exposure", "git", "backup", "secrets"]),
        }
    }
}

fn probe_for(url: &str) -> Option<&'static Probe> {
    PROBES
        .iter()
        .find(|p| url.ends_with(p.path) || url.contains(&format!("{}?", p.path)))
}

impl ScanRule for ExposedFilesRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        PROBES.iter().map(|p| context.build_get(p.path)).collect()
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        let Some(probe) = probe_for(&request.url) else {
            return Vec::new();
        };

        if !(200..300).contains(&response.status_code) {
            return Vec::new();
        }
        let body = response.body.as_text().unwrap_or("").to_ascii_lowercase();

        if !probe
            .signatures
            .iter()
            .any(|s| body.contains(&s.to_ascii_lowercase()))
        {
            return Vec::new();
        }
        let evidence = format!(
            "{} is reachable at {}. The response carried content specific to this file, so it is genuinely exposed — not a catch-all page.\nStatus: {}\nStatus: Potential - remove the file or block the path.",
            probe.label, probe.path, response.status_code,
        );
        vec![RuleResult::new(
            &self.metadata.id,
            &format!("Exposed file: {}", probe.label),
            probe.severity,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(&format!(
            "{} is publicly reachable at {}.",
            probe.label, probe.path
        ))
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "Exposed sensitive file",
            "path",
            probe.path,
            request,
            context.baseline.as_ref(),
            response,
            &evidence,
        ))]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;
    use crate::network::models::{HttpBody, RequestTiming};
    use std::sync::Arc;

    fn resp(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status_code: status,
            status_text: "OK".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Text(body.into()),
            protocol: "HTTP/1.1".into(),
            content_type: None,
            content_length: None,
            timing: RequestTiming::default(),
            url: String::new(),
        }
    }
    fn ctx() -> ScanRuleContext {
        let c =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(c, "https://h.test")
    }
    fn req(path: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: format!("https://h.test{path}"),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn a_real_git_config_is_reported() {
        let out = ExposedFilesRule::new().execute(
            &ctx(),
            &req("/.git/config"),
            &resp(200, "[core]\n\trepositoryformatversion = 0\n\tbare = false"),
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_soft_404_catch_all_is_not_reported() {
        let out = ExposedFilesRule::new().execute(
            &ctx(),
            &req("/.git/config"),
            &resp(
                200,
                "<html><body>Page not found, back to home</body></html>",
            ),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn a_404_is_not_reported() {
        let out =
            ExposedFilesRule::new().execute(&ctx(), &req("/.env"), &resp(404, "APP_KEY=secret"));
        assert!(out.is_empty());
    }

    #[test]
    fn a_real_env_file_is_reported() {
        let out = ExposedFilesRule::new().execute(
            &ctx(),
            &req("/.env"),
            &resp(200, "APP_KEY=base64:abcd\nDB_PASSWORD=hunter2"),
        );
        assert_eq!(out.len(), 1);
    }
}
