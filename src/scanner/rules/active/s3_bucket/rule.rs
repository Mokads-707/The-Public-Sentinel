use crate::aws::classify::{bucket_root, classify};
use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::metadata::RuleMetadata;
use crate::scanner::sdk::record::VerificationRecord;
use crate::scanner::sdk::result::{RuleConfidence, RuleResult, RuleSeverity, RuleStatus};
use crate::scanner::sdk::rule::ScanRule;

pub struct S3BucketRule {
    metadata: RuleMetadata,
}

impl Default for S3BucketRule {
    fn default() -> Self {
        Self::new()
    }
}

impl S3BucketRule {
    pub fn new() -> Self {
        Self {
            metadata: RuleMetadata::new(
                "ACTIVE-S3-001",
                "Public S3 Bucket",
                "Information Disclosure",
            )
            .with_severity(RuleSeverity::High)
            .with_confidence(RuleConfidence::High)
            .with_tags(vec!["aws", "s3", "cloud", "exposure"]),
        }
    }
}

fn with_query(base: &str, query: &str) -> Option<String> {
    let mut url = url::Url::parse(base).ok()?;
    url.set_query(Some(query));
    Some(url.to_string())
}

fn key_names(body: &str, limit: usize) -> Vec<String> {
    let lower = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = 0;
    while out.len() < limit {
        let Some(open) = lower[from..].find("<key>") else {
            break;
        };
        let start = from + open + "<key>".len();
        let Some(close) = lower[start..].find("</key>") else {
            break;
        };
        let key = body[start..start + close].trim();
        if !key.is_empty() {
            out.push(key.to_string());
        }
        from = start + close + "</key>".len();
    }
    out
}

impl ScanRule for S3BucketRule {
    fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    fn build_requests(&self, context: &ScanRuleContext) -> Vec<HttpRequest> {
        let Some(root) = bucket_root(&context.target) else {
            return Vec::new();
        };
        let base = context.build_get("/");
        let mut requests = Vec::new();
        if let Some(list) = with_query(&root, "list-type=2") {
            let mut r = base.clone();
            r.url = list;
            requests.push(r);
        }
        if let Some(acl) = with_query(&root, "acl") {
            let mut r = base;
            r.url = acl;
            requests.push(r);
        }
        requests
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
        let query = url::Url::parse(&request.url)
            .ok()
            .and_then(|u| u.query().map(|q| q.to_string()))
            .unwrap_or_default();
        let bucket = classify(&request.url)
            .and_then(|h| h.bucket)
            .unwrap_or_else(|| "the bucket".into());
        let body = response.body.as_text().unwrap_or("");
        let low = body.to_ascii_lowercase();

        if query.contains("list-type=2")
            && low.contains("listbucketresult")
            && (low.contains("<key>") || low.contains("<contents>"))
        {
            let keys = key_names(body, 5);
            let sample = if keys.is_empty() {
                String::new()
            } else {
                format!("\nFirst objects: {}", keys.join(", "))
            };
            let evidence = format!(
                    "The bucket answered an anonymous ListObjectsV2 request with a ListBucketResult containing object keys.{sample}\nBucket: {bucket}\nRequest: {}\nStatus: Potential - anyone can enumerate the bucket's contents.",
                    request.url,
                );
            return vec![RuleResult::new(
                &self.metadata.id,
                "Public S3 bucket listing",
                RuleSeverity::High,
            )
            .with_status(RuleStatus::Potential)
            .with_confidence(RuleConfidence::High)
            .with_description(&format!(
                "The S3 bucket '{bucket}' allows anonymous object listing."
            ))
            .with_evidence(&evidence)
            .with_record(VerificationRecord::capture(
                "S3 anonymous listing",
                "list-type=2",
                "list-type=2",
                request,
                context.baseline.as_ref(),
                response,
                &evidence,
            ))];
        }

        if query == "acl" && low.contains("accesscontrolpolicy") && low.contains("<grant>") {
            let evidence = format!(
                "The bucket returned an AccessControlPolicy to an anonymous request, so its ACL (owner and grants) is readable.\nBucket: {bucket}\nRequest: {}\nStatus: Potential - read the grants: a public-read or public-write grant is the exposure.",
                request.url,
            );
            return vec![RuleResult::new(
                &self.metadata.id,
                "Public S3 bucket ACL",
                RuleSeverity::Medium,
            )
            .with_status(RuleStatus::Potential)
            .with_confidence(RuleConfidence::High)
            .with_description(&format!(
                "The S3 bucket '{bucket}' exposes its ACL to anonymous callers."
            ))
            .with_evidence(&evidence)
            .with_record(VerificationRecord::capture(
                "S3 anonymous ACL read",
                "acl",
                "acl",
                request,
                context.baseline.as_ref(),
                response,
                &evidence,
            ))];
        }

        Vec::new()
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

    fn ctx(target: &str) -> ScanRuleContext {
        let client =
            Arc::new(crate::network::client::HttpClient::new(HttpClientConfig::default()).unwrap());
        ScanRuleContext::new(client, target)
    }

    fn req(url: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: url.into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn a_public_listing_is_reported() {
        let out = S3BucketRule::new().execute(
            &ctx("https://portal-assets.s3.eu-west-1.amazonaws.com/"),
            &req("https://portal-assets.s3.eu-west-1.amazonaws.com/?list-type=2"),
            &resp(200, "<?xml version=\"1.0\"?><ListBucketResult><Name>portal-assets</Name><Contents><Key>backup.zip</Key></Contents><Contents><Key>db.sql</Key></Contents></ListBucketResult>"),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::High);
        assert!(out[0].evidence.contains("backup.zip"));
    }

    #[test]
    fn access_denied_is_not_reported() {
        let out = S3BucketRule::new().execute(
            &ctx("https://portal-assets.s3.eu-west-1.amazonaws.com/"),
            &req("https://portal-assets.s3.eu-west-1.amazonaws.com/?list-type=2"),
            &resp(403, "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn a_website_index_page_is_not_a_listing() {
        let out = S3BucketRule::new().execute(
            &ctx("https://portal.s3-website-us-east-1.amazonaws.com/"),
            &req("https://portal.s3-website-us-east-1.amazonaws.com/?list-type=2"),
            &resp(
                200,
                "<!doctype html><html><body>Welcome to the site</body></html>",
            ),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn a_readable_acl_is_reported() {
        let out = S3BucketRule::new().execute(
            &ctx("https://s3.eu-west-1.amazonaws.com/portal-assets/"),
            &req("https://s3.eu-west-1.amazonaws.com/portal-assets/?acl"),
            &resp(200, "<AccessControlPolicy><Owner><ID>abc</ID></Owner><AccessControlList><Grant><Grantee>AllUsers</Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>"),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, RuleSeverity::Medium);
    }

    #[test]
    fn a_non_s3_target_sends_nothing() {
        let requests = S3BucketRule::new().build_requests(&ctx("https://portal.example.test/"));
        assert!(requests.is_empty());
    }

    #[test]
    fn an_s3_target_is_probed_at_its_bucket_root() {
        let requests = S3BucketRule::new().build_requests(&ctx(
            "https://portal-assets.s3.eu-west-1.amazonaws.com/css/app.css?v=1",
        ));
        assert_eq!(requests.len(), 2);
        assert!(requests[0]
            .url
            .starts_with("https://portal-assets.s3.eu-west-1.amazonaws.com/?list-type=2"));
        assert!(requests[1].url.ends_with("?acl"));
    }
}
