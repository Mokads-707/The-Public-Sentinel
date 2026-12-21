use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

const PATHS: &[&str] = &[
    "/",
    "/backup/",
    "/files/",
    "/uploads/",
    "/static/",
    "/data/",
];

pub struct AutoIndexRule {
    metadata: RuleMetadata,
}

impl Default for AutoIndexRule {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoIndexRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-AUTOINDEX-001",
                "Directory Listing",
                "Misconfiguration",
            )
            .with_severity(RuleSeverity::Medium)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["autoindex", "directory-listing", "disclosure"]),
        }
    }
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body.as_text().unwrap_or("").to_string()
}

fn is_listing_title(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    low.contains("directory listing for")
        || low.contains("index of /")
        || low.contains("[parent directory]")
}

fn has_listing_entries(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    low.contains("<a href=\"") || low.contains("<a href='")
}

impl ScanRule for AutoIndexRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        PATHS
            .iter()
            .map(|p| {
                let mut r = context.build_get(p);
                r.url = format!("{}://{}{}", scheme_of(&r.url), authority_of(&r.url), p);
                r
            })
            .collect()
    }

    fn execute(
        &self,
        context: &ScanRuleContext,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<RuleResult> {
        if response.status_code != 200 {
            return Vec::new();
        }
        let body = body_text(response);
        if !is_listing_title(&body) || !has_listing_entries(&body) {
            return Vec::new();
        }
        let evidence = format!(
            "A web server directory listing is served at {}.\nResponse: HTTP {} ({} bytes)\nThe page title or heading is a listing marker and the body contains entry links, so the server auto-indexes the directory instead of returning an application page.\nStatus: Potential - confirm that the listed entries are real files, then disable autoindex.",
            request.url,
            response.status_code,
            body.len()
        );
        vec![RuleResult::new(
            &self.metadata.id,
            "Directory listing exposed",
            RuleSeverity::Medium,
        )
        .with_status(RuleStatus::Potential)
        .with_confidence(RuleConfidence::High)
        .with_description(
            "The server lists directory contents automatically, exposing file and path structure.",
        )
        .with_evidence(&evidence)
        .with_record(VerificationRecord::capture(
            "directory listing probe",
            "path",
            "GET",
            request,
            context.baseline.as_ref(),
            response,
            &evidence,
        ))]
    }
}

fn scheme_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|u| u.scheme().to_string())
        .unwrap_or_else(|_| "https".into())
}

fn authority_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|u| u.authority().to_string())
        .unwrap_or_default()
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
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, "https://x.test/")
    }

    fn req(path: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: format!("https://x.test{path}"),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn an_nginx_autoindex_is_reported() {
        let body = "<html><head><title>Index of /backup/</title></head><body><h1>Index of /backup/</h1><hr><pre><a href=\"../\">../</a><a href=\"db.sql\">db.sql</a></pre><hr></body></html>";
        let out = AutoIndexRule::new().execute(&ctx(), &req("/backup/"), &resp(200, body));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::Medium);
    }

    #[test]
    fn a_python_server_listing_is_reported() {
        let body = "<!DOCTYPE HTML><html><head><title>Directory listing for /files/</title></head><body><h1>Directory listing for /files/</h1><hr><ul><li><a href=\"notes.txt\">notes.txt</a></li></ul><hr></body></html>";
        let out = AutoIndexRule::new().execute(&ctx(), &req("/files/"), &resp(200, body));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn a_regular_page_or_missing_path_is_not_reported() {
        assert!(AutoIndexRule::new()
            .execute(&ctx(), &req("/backup/"), &resp(404, "not found"))
            .is_empty());
        assert!(
            AutoIndexRule::new()
                .execute(
                    &ctx(),
                    &req("/backup/"),
                    &resp(200, "<html><body>Welcome</body></html>")
                )
                .is_empty(),
            "an application page with no listing marker is not a listing"
        );
        assert!(
            AutoIndexRule::new()
                .execute(
                    &ctx(),
                    &req("/backup/"),
                    &resp(200, "<h1>Index of /backup/</h1>")
                )
                .is_empty(),
            "a title alone without entry links is not enough evidence"
        );
    }
}
