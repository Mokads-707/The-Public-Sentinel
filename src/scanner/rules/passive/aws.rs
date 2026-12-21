use std::sync::OnceLock;

use regex::Regex;

use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::passive::models::{ScanConfidence, ScanResult, ScanSeverity};
use crate::scanner::passive::rule::ScanRule;

fn result(
    rule_id: &str,
    tx: uuid::Uuid,
    title: &str,
    severity: ScanSeverity,
    confidence: ScanConfidence,
    description: &str,
    evidence: &str,
) -> ScanResult {
    let mut r = ScanResult::new(rule_id, tx, title, severity, confidence);
    r.description = description.to_string();
    r.evidence = evidence.to_string();
    r
}

pub struct AwsEdgeFingerprint;

impl ScanRule for AwsEdgeFingerprint {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-022"
    }
    fn name(&self) -> &'static str {
        "AWS Edge Service Fingerprint"
    }
    fn description(&self) -> &'static str {
        "Identifies the AWS service that served the response (CloudFront, API Gateway, S3, ELB)."
    }
    fn category(&self) -> &'static str {
        "Information Disclosure"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Informational
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }

    fn applies_to(&self, _request: &HttpRequest, _response: &HttpResponse) -> bool {
        true
    }

    fn analyze(
        &self,
        tx: uuid::Uuid,
        _request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<ScanResult> {
        let Some(fp) = crate::aws::edge::fingerprint(&response.headers) else {
            return Vec::new();
        };
        let description = format!(
            "The response was served through {}. This is a deployment observation, not a vulnerability: it tells the tester which layer answered and therefore where a 403 or a rate limit comes from.",
            fp.service,
        );
        vec![result(
            self.id(),
            tx,
            &format!("AWS edge: {}", fp.service),
            self.severity(),
            self.confidence(),
            &description,
            &fp.signals.join("\n"),
        )]
    }
}

fn virtual_hosted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)https?://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9\-]+)*\.amazonaws\.com")
            .expect("static S3 URL regex")
    })
}

fn path_style_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)https?://s3(?:[.\-][a-z0-9.\-]*)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])")
            .expect("static S3 path regex")
    })
}

fn s3_uri_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bs3://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])").expect("static s3:// regex")
    })
}

fn buckets_in(body: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for re in [virtual_hosted_re(), path_style_re(), s3_uri_re()] {
        for capture in re.captures_iter(body) {
            if let Some(name) = capture.get(1) {
                let name = name.as_str().to_ascii_lowercase();
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    names.sort();
    names.truncate(10);
    names
}

pub struct S3BucketReference;

impl ScanRule for S3BucketReference {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-023"
    }
    fn name(&self) -> &'static str {
        "S3 Bucket Reference"
    }
    fn description(&self) -> &'static str {
        "The page references one or more S3 buckets."
    }
    fn category(&self) -> &'static str {
        "Information Disclosure"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Informational
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }

    fn applies_to(&self, _request: &HttpRequest, response: &HttpResponse) -> bool {
        response.body.as_text().is_some()
    }

    fn analyze(
        &self,
        tx: uuid::Uuid,
        _request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<ScanResult> {
        let body = response.body.as_text().unwrap_or("");
        let buckets = buckets_in(body);
        if buckets.is_empty() {
            return Vec::new();
        }
        let description = format!(
            "The page references {} S3 bucket{}. They are listed for review only: Sentinel does not request them automatically, because a bucket may be outside this project's scope. Add a bucket to the project's scope to test it.",
            buckets.len(),
            if buckets.len() == 1 { "" } else { "s" },
        );
        vec![result(
            self.id(),
            tx,
            "S3 bucket referenced",
            self.severity(),
            self.confidence(),
            &description,
            &buckets.join("\n"),
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::{HttpBody, RequestTiming};

    fn resp(body: &str) -> HttpResponse {
        HttpResponse {
            status_code: 200,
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

    fn req() -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://portal.example.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn virtual_hosted_bucket_is_found() {
        let names =
            buckets_in("<img src=\"https://portal-assets.s3.eu-west-1.amazonaws.com/logo.png\">");
        assert_eq!(names, vec!["portal-assets"]);
    }

    #[test]
    fn path_style_and_s3_uri_are_found_and_deduped() {
        let body = "a https://s3.eu-west-1.amazonaws.com/backups/db.sql b s3://backups/db.sql c https://backups.s3.amazonaws.com/x";
        assert_eq!(buckets_in(body), vec!["backups"]);
    }

    #[test]
    fn an_ordinary_page_has_no_buckets() {
        let out = S3BucketReference.analyze(
            uuid::Uuid::new_v4(),
            &req(),
            &resp("<html><body>hello</body></html>"),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn a_reference_is_informational_only() {
        let out = S3BucketReference.analyze(
            uuid::Uuid::new_v4(),
            &req(),
            &resp("https://portal-assets.s3.amazonaws.com/a.png"),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, ScanSeverity::Informational);
        assert!(out[0].description.contains("does not request them"));
    }

    #[test]
    fn an_edge_header_is_reported() {
        let mut r = resp("ok");
        r.headers.push(crate::network::models::HttpHeader {
            name: "X-Amz-Cf-Id".into(),
            value: "abc".into(),
        });
        let out = AwsEdgeFingerprint.analyze(uuid::Uuid::new_v4(), &req(), &r);
        assert_eq!(out.len(), 1);
        assert!(out[0].title.contains("CloudFront"));
    }
}
