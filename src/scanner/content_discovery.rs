use crate::network::client::HttpClient;
use crate::network::models::{HttpBody, HttpRequest, HttpResponse};
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};

const RULE_ID: &str = "ACTIVE-DISCOVERY-001";

const WORDLIST: &[&str] = &[
    "admin",
    "administrator",
    "login",
    "dashboard",
    "api",
    "api/v1",
    "graphql",
    "config",
    "config.php",
    "backup",
    "backup.zip",
    "db",
    "database.sql",
    "test",
    "dev",
    "staging",
    "old",
    "tmp",
    "uploads",
    "files",
    "logs",
    "phpinfo.php",
    "info.php",
    "server-status",
    "server-info",
    "actuator",
    "actuator/health",
    "actuator/env",
    "swagger",
    "swagger-ui",
    "api-docs",
    "openapi.json",
    "robots.txt",
    "sitemap.xml",
    ".well-known/security.txt",
    "wp-admin",
    "wp-login.php",
    "console",
    "debug",
    "status",
    "metrics",
    ".git/HEAD",
    ".env",
    ".svn",
    "web.config",
    "crossdomain.xml",
];

const SENSITIVE: &[&str] = &[
    "admin",
    "backup",
    "config",
    "db",
    "database",
    ".git",
    ".env",
    ".svn",
    "actuator",
    "phpinfo",
    "info.php",
    "server-status",
    "server-info",
    "web.config",
    "console",
    "debug",
    "wp-admin",
    "wp-login",
];

#[derive(Debug, Clone)]
pub struct Soft404 {
    pub status: u16,
    pub len: usize,

    pub honest: bool,
}

fn status_interesting(code: u16) -> bool {
    matches!(code, 200 | 201 | 204 | 301 | 302 | 307 | 308 | 401 | 403)
}

pub fn is_hit(soft: &Soft404, status: u16, len: usize) -> bool {
    if !status_interesting(status) {
        return false;
    }
    if soft.honest {
        return true;
    }

    if status != soft.status {
        return true;
    }
    let diff = (len as isize - soft.len as isize).unsigned_abs();
    diff > soft.len / 7 && diff > 64
}

fn sensitive(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    SENSITIVE.iter().any(|s| low.contains(s))
}

fn rand_path() -> String {
    format!("sentinel-{}-notthere", uuid::Uuid::new_v4().simple())
}

fn join(base: &url::Url, path: &str) -> Option<String> {
    base.join(path).ok().map(|u| u.to_string())
}

fn synth_req(url: &str) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        url: url.to_string(),
        headers: vec![],
        cookies: vec![],
        body: HttpBody::Empty,
        query_params: vec![],
    }
}

fn body_len(resp: &HttpResponse) -> usize {
    resp.body.as_text().map(|t| t.len()).unwrap_or(0)
}

pub async fn calibrate(client: &HttpClient, base: &url::Url) -> Option<Soft404> {
    let mut statuses = Vec::new();
    let mut lens = Vec::new();
    for _ in 0..2 {
        let url = join(base, &rand_path())?;
        if let Ok(resp) = client.get(&url).await {
            statuses.push(resp.status_code);
            lens.push(body_len(&resp));
        }
    }
    if statuses.is_empty() {
        return None;
    }
    let status = statuses[0];
    let honest = status == 404 || status == 410;
    let len = lens.iter().copied().max().unwrap_or(0);
    Some(Soft404 {
        status,
        len,
        honest,
    })
}

pub async fn run(client: &HttpClient, target: &str, scope_target: &str) -> Vec<RuleResult> {
    let Ok(base) = url::Url::parse(target) else {
        return Vec::new();
    };
    let Some(soft) = calibrate(client, &base).await else {
        return Vec::new();
    };

    let mut results = Vec::new();
    for path in WORDLIST {
        let Some(url) = join(&base, path) else {
            continue;
        };
        if !crate::scope::project::url_in_scope(&url, scope_target) {
            continue;
        }
        let Ok(resp) = client.get(&url).await else {
            continue;
        };
        if !is_hit(&soft, resp.status_code, body_len(&resp)) {
            continue;
        }
        let sev = if sensitive(path) {
            RuleSeverity::Low
        } else {
            RuleSeverity::Informational
        };
        let evidence = format!(
            "The path /{path} is reachable (HTTP {}) and is not the site's not-found page (which answers {}{}). It is not linked from the crawl, so it was found by guessing.\nStatus: Informational - a reachable path; review whether it should be exposed.",
            resp.status_code,
            soft.status,
            if soft.honest { "" } else { " for everything" },
        );
        let req = synth_req(&url);
        results.push(
            RuleResult::new(RULE_ID, &format!("Reachable path: /{path}"), sev)
                .with_status(RuleStatus::Informational)
                .with_confidence(RuleConfidence::High)
                .with_description(&format!(
                    "An unlinked path /{path} is reachable on the target."
                ))
                .with_evidence(&evidence)
                .with_record(VerificationRecord::capture(
                    "Content discovery",
                    "path",
                    path,
                    &req,
                    None,
                    &resp,
                    &evidence,
                )),
        );
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honest_404_site_flags_any_interesting_status() {
        let soft = Soft404 {
            status: 404,
            len: 150,
            honest: true,
        };
        assert!(is_hit(&soft, 200, 500));
        assert!(is_hit(&soft, 403, 90));
        assert!(!is_hit(&soft, 404, 150));
        assert!(!is_hit(&soft, 500, 0));
    }

    #[test]
    fn soft_404_site_needs_a_size_difference() {
        let soft = Soft404 {
            status: 200,
            len: 200,
            honest: false,
        };
        assert!(!is_hit(&soft, 200, 205));
        assert!(is_hit(&soft, 200, 900));
        assert!(is_hit(&soft, 301, 0));
    }

    #[test]
    fn sensitive_paths_are_recognised() {
        assert!(sensitive("admin"));
        assert!(sensitive(".git/HEAD"));
        assert!(!sensitive("robots.txt"));
    }
}
