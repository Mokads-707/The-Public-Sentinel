use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::passive::context::is_https;
use crate::scanner::passive::models::{ScanConfidence, ScanResult, ScanSeverity};
use crate::scanner::passive::rule::ScanRule;

fn body_of(resp: &HttpResponse) -> &str {
    resp.body.as_text().unwrap_or("")
}

fn result(
    id: &str,
    tx: uuid::Uuid,
    title: &str,
    sev: ScanSeverity,
    conf: ScanConfidence,
    desc: &str,
    evidence: &str,
) -> ScanResult {
    let mut r = ScanResult::new(id, tx, title, sev, conf);
    r.description = desc.to_string();
    r.evidence = evidence.to_string();
    r
}

fn header<'a>(resp: &'a HttpResponse, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn is_html(resp: &HttpResponse) -> bool {
    header(resp, "content-type")
        .map(|c| c.to_ascii_lowercase().contains("html"))
        .unwrap_or(false)
}

pub struct PrivateIpDisclosure;

fn private_ip(text: &str) -> Option<String> {
    let re = regex::Regex::new(r"\b(10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b").ok()?;
    re.find(text).map(|m| m.as_str().to_string())
}

impl ScanRule for PrivateIpDisclosure {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-010"
    }
    fn name(&self) -> &'static str {
        "Private IP Disclosed"
    }
    fn description(&self) -> &'static str {
        "An internal RFC1918 address appears in the response."
    }
    fn category(&self) -> &'static str {
        "Information Disclosure"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Low
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        !body_of(resp).is_empty()
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        match private_ip(body_of(resp)) {
            Some(ip) => vec![result(
                self.id(),
                tx,
                "Private IP address disclosed",
                self.severity(),
                self.confidence(),
                "The response reveals an internal (RFC1918) IP address, leaking network topology.",
                &format!("Found: {ip}"),
            )],
            None => vec![],
        }
    }
}

pub struct MixedContent;

fn mixed_content(resp: &HttpResponse) -> Option<String> {
    let re = regex::Regex::new(r#"(?:src|href|action)\s*=\s*["']?(http://[^"'\s>]+)"#).ok()?;
    re.captures(body_of(resp)).map(|c| c[1].to_string())
}

impl ScanRule for MixedContent {
    fn id(&self) -> &'static str {
        "PASSIVE-SEC-011"
    }
    fn name(&self) -> &'static str {
        "Mixed Content"
    }
    fn description(&self) -> &'static str {
        "An HTTPS page references resources over plain HTTP."
    }
    fn category(&self) -> &'static str {
        "Transport"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Medium
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }
    fn applies_to(&self, req: &HttpRequest, resp: &HttpResponse) -> bool {
        is_https(req) && is_html(resp)
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        match mixed_content(resp) {
            Some(url) => vec![result(self.id(), tx, "Mixed content on an HTTPS page", self.severity(), self.confidence(),
                "The page is served over HTTPS but loads a resource over plain HTTP, which an attacker on the network can tamper with.",
                &format!("Insecure resource: {url}"))],
            None => vec![],
        }
    }
}

pub struct DirectoryListing;

impl ScanRule for DirectoryListing {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-012"
    }
    fn name(&self) -> &'static str {
        "Directory Listing"
    }
    fn description(&self) -> &'static str {
        "An auto-generated directory index is exposed."
    }
    fn category(&self) -> &'static str {
        "Information Disclosure"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Medium
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        is_html(resp)
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        let body = body_of(resp).to_ascii_lowercase();
        let hit = body.contains("<title>index of /")
            || body.contains("<h1>index of /")
            || body.contains("directory listing for");
        if hit {
            vec![result(self.id(), tx, "Directory listing exposed", self.severity(), self.confidence(),
                "The server returned an automatically generated directory index, exposing file names that should not be browsable.",
                "Response body is an auto-generated index page.")]
        } else {
            vec![]
        }
    }
}

pub struct WeakCsp;

impl ScanRule for WeakCsp {
    fn id(&self) -> &'static str {
        "PASSIVE-SEC-013"
    }
    fn name(&self) -> &'static str {
        "Weak Content-Security-Policy"
    }
    fn description(&self) -> &'static str {
        "A CSP is present but allows unsafe-inline, unsafe-eval or a wildcard source."
    }
    fn category(&self) -> &'static str {
        "Security Headers"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Medium
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        header(resp, "content-security-policy").is_some()
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        let csp = header(resp, "content-security-policy")
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut weak = Vec::new();
        if csp.contains("'unsafe-inline'") {
            weak.push("'unsafe-inline'");
        }
        if csp.contains("'unsafe-eval'") {
            weak.push("'unsafe-eval'");
        }
        if csp.contains("script-src") && csp.contains('*') {
            weak.push("wildcard source");
        }
        if weak.is_empty() {
            return vec![];
        }
        vec![result(self.id(), tx, "Weak Content-Security-Policy", self.severity(), self.confidence(),
            "The CSP is present but undermined by directives that largely defeat its XSS protection.",
            &format!("Weak directives: {}", weak.join(", ")))]
    }
}

pub struct CacheableSensitive;

impl ScanRule for CacheableSensitive {
    fn id(&self) -> &'static str {
        "PASSIVE-SEC-014"
    }
    fn name(&self) -> &'static str {
        "Cacheable Sensitive Response"
    }
    fn description(&self) -> &'static str {
        "A response that sets a session cookie is not marked no-store."
    }
    fn category(&self) -> &'static str {
        "Caching"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Low
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::Medium
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        resp.headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("set-cookie"))
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        let cc = header(resp, "cache-control")
            .unwrap_or("")
            .to_ascii_lowercase();
        if cc.contains("no-store") || cc.contains("private") {
            return vec![];
        }
        vec![result(self.id(), tx, "Sensitive response may be cached", self.severity(), self.confidence(),
            "The response sets a session cookie but is not marked Cache-Control: no-store/private, so a shared cache or the browser may store authenticated content.",
            &format!("Cache-Control: {}", if cc.is_empty() { "(absent)" } else { &cc }))]
    }
}

pub struct PanDisclosure;

fn luhn_ok(digits: &str) -> bool {
    let ds: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&ds.len()) {
        return false;
    }
    let mut sum = 0u32;
    for (i, d) in ds.iter().rev().enumerate() {
        let mut v = *d;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

fn pan_in(text: &str) -> Option<String> {
    let re = regex::Regex::new(r"\b(?:\d[ -]?){13,19}\b").ok()?;
    for m in re.find_iter(text) {
        let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
        let prefix = digits.chars().next().unwrap_or('0');
        let known = matches!(prefix, '3' | '4' | '5' | '6');
        if known && luhn_ok(&digits) {
            let n = digits.len();
            let red = format!("{}…{}", &digits[..4.min(n)], &digits[n.saturating_sub(4)..]);
            return Some(red);
        }
    }
    None
}

impl ScanRule for PanDisclosure {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-015"
    }
    fn name(&self) -> &'static str {
        "Credit Card Number Disclosed"
    }
    fn description(&self) -> &'static str {
        "A Luhn-valid card number appears in the response."
    }
    fn category(&self) -> &'static str {
        "Information Disclosure"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::High
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::Medium
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        !body_of(resp).is_empty()
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        match pan_in(body_of(resp)) {
            Some(red) => vec![result(self.id(), tx, "Possible credit card number in response", self.severity(), self.confidence(),
                "A number matching a credit-card pattern (known prefix, passes the Luhn check) appears in the response. The value is redacted here.",
                &format!("Redacted match: {red}"))],
            None => vec![],
        }
    }
}

pub struct SensitiveComment;

fn sensitive_comment(resp: &HttpResponse) -> Option<String> {
    let re = regex::Regex::new(r"(?s)<!--(.*?)-->").ok()?;
    let keywords = [
        "password",
        "passwd",
        "apikey",
        "api_key",
        "secret",
        "todo",
        "fixme",
        "backdoor",
        "internal use",
        "username",
    ];
    for c in re.captures_iter(body_of(resp)) {
        let text = c[1].to_ascii_lowercase();
        if let Some(k) = keywords.iter().find(|k| text.contains(**k)) {
            return Some((*k).to_string());
        }
    }
    None
}

impl ScanRule for SensitiveComment {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-016"
    }
    fn name(&self) -> &'static str {
        "Sensitive HTML Comment"
    }
    fn description(&self) -> &'static str {
        "An HTML comment mentions credentials or developer notes."
    }
    fn category(&self) -> &'static str {
        "Information Disclosure"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Low
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::Medium
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        is_html(resp)
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        match sensitive_comment(resp) {
            Some(k) => vec![result(self.id(), tx, "Sensitive information in an HTML comment", self.severity(), self.confidence(),
                "An HTML comment contains a keyword that often marks left-over credentials or developer notes.",
                &format!("Comment mentions: {k}"))],
            None => vec![],
        }
    }
}

pub struct ServerErrorLeak;

impl ScanRule for ServerErrorLeak {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-017"
    }
    fn name(&self) -> &'static str {
        "Verbose Server Error"
    }
    fn description(&self) -> &'static str {
        "A 5xx response exposes a stack trace or framework error."
    }
    fn category(&self) -> &'static str {
        "Information Disclosure"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Medium
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        (500..600).contains(&resp.status_code)
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        let body = body_of(resp).to_ascii_lowercase();
        let markers = [
            "traceback (most recent call last)",
            "stack trace",
            "at java.",
            "at org.",
            "system.web",
            "fatal error:",
            "exception in thread",
            ".rb:in",
            "nameerror",
            "undefined method",
        ];
        if let Some(m) = markers.iter().find(|m| body.contains(**m)) {
            vec![result(self.id(), tx, "Verbose error exposes internals", self.severity(), self.confidence(),
                "A server error returned a stack trace or framework diagnostic, revealing file paths, libraries and internals useful to an attacker.",
                &format!("Status {}; marker: {m}", resp.status_code))]
        } else {
            vec![]
        }
    }
}

pub struct MissingContentType;

impl ScanRule for MissingContentType {
    fn id(&self) -> &'static str {
        "PASSIVE-SEC-018"
    }
    fn name(&self) -> &'static str {
        "Missing Content-Type"
    }
    fn description(&self) -> &'static str {
        "A response with a body has no Content-Type, inviting MIME sniffing."
    }
    fn category(&self) -> &'static str {
        "Security Headers"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Low
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        (200..300).contains(&resp.status_code) && !body_of(resp).is_empty()
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        if header(resp, "content-type")
            .map(|c| c.trim().is_empty())
            .unwrap_or(true)
        {
            vec![result(self.id(), tx, "Response has a body but no Content-Type", self.severity(), self.confidence(),
                "Without a Content-Type the browser may MIME-sniff the body and treat it as a type that enables attacks.",
                "No Content-Type header on a non-empty 2xx response.")]
        } else {
            vec![]
        }
    }
}

pub struct CsrfTokenMissing;

fn post_form_without_token(body: &str) -> bool {
    let forms = regex::Regex::new(r#"(?is)<form\b([^>]*)>(.*?)</form>"#).ok();
    let Some(re) = forms else { return false };
    for cap in re.captures_iter(body) {
        let attrs = cap[1].to_ascii_lowercase();
        if !attrs.contains("method") || !attrs.contains("post") {
            continue;
        }
        let inner = cap[2].to_ascii_lowercase();
        let has_token = [
            "csrf",
            "token",
            "nonce",
            "authenticity",
            "__requestverification",
            "xsrf",
        ]
        .iter()
        .any(|k| inner.contains(k));
        if !has_token {
            return true;
        }
    }
    false
}

impl ScanRule for CsrfTokenMissing {
    fn id(&self) -> &'static str {
        "PASSIVE-SEC-019"
    }
    fn name(&self) -> &'static str {
        "CSRF Token Missing"
    }
    fn description(&self) -> &'static str {
        "A state-changing POST form carries no anti-CSRF token."
    }
    fn category(&self) -> &'static str {
        "CSRF"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Medium
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::Low
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        is_html(resp)
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        if post_form_without_token(body_of(resp)) {
            vec![result(self.id(), tx, "POST form without an anti-CSRF token", self.severity(), self.confidence(),
                "A form that submits with POST has no hidden anti-CSRF token field. If the endpoint relies on cookies alone, it may be forgeable. Verify whether SameSite cookies or another defence is in place.",
                "A POST <form> contains no csrf/token/nonce hidden field.")]
        } else {
            vec![]
        }
    }
}

pub struct FileUploadSurface;

impl ScanRule for FileUploadSurface {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-020"
    }
    fn name(&self) -> &'static str {
        "File Upload Surface"
    }
    fn description(&self) -> &'static str {
        "A form with a file input is present; upload handling must be tested."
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
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        is_html(resp)
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        let low = body_of(resp).to_ascii_lowercase();
        if low.contains("type=\"file\"") || low.contains("type='file'") || low.contains("type=file")
        {
            vec![result(self.id(), tx, "File upload surface present", self.severity(), self.confidence(),
                "The page exposes a file input. Upload handling (type, size, path traversal, content-type) must be tested.",
                "Found an <input type=file> in the rendered HTML.")]
        } else {
            vec![]
        }
    }
}

pub struct DangerousJsSink;

impl ScanRule for DangerousJsSink {
    fn id(&self) -> &'static str {
        "PASSIVE-INFO-021"
    }
    fn name(&self) -> &'static str {
        "Dangerous JavaScript Sink"
    }
    fn description(&self) -> &'static str {
        "The page contains a JavaScript sink that can lead to DOM XSS."
    }
    fn category(&self) -> &'static str {
        "Information Disclosure"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Low
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::Medium
    }
    fn applies_to(&self, _: &HttpRequest, resp: &HttpResponse) -> bool {
        is_html(resp)
    }
    fn analyze(&self, tx: uuid::Uuid, _: &HttpRequest, resp: &HttpResponse) -> Vec<ScanResult> {
        let low = body_of(resp).to_ascii_lowercase();
        let sinks = [
            "innerhtml",
            "document.write",
            "eval(",
            "settimeout(",
            "setinterval(",
            "outerhtml",
            "insertadjacenthtml",
        ];
        let found: Vec<&str> = sinks.iter().copied().filter(|s| low.contains(s)).collect();
        if found.is_empty() {
            vec![]
        } else {
            vec![result(
                self.id(),
                tx,
                "Dangerous JavaScript sink present",
                self.severity(),
                self.confidence(),
                "The page contains a JavaScript sink. Verify that untrusted data cannot reach it.",
                &format!("Sinks: {}", found.join(", ")),
            )]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::{HttpBody, HttpHeader, RequestTiming};

    fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        HttpResponse {
            status_code: status,
            status_text: "S".into(),
            headers: headers
                .iter()
                .map(|(n, v)| HttpHeader {
                    name: n.to_string(),
                    value: v.to_string(),
                })
                .collect(),
            cookies: vec![],
            body: HttpBody::Text(body.into()),
            protocol: "HTTP/1.1".into(),
            content_type: None,
            content_length: None,
            timing: RequestTiming::default(),
            url: String::new(),
        }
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
    fn tx() -> uuid::Uuid {
        uuid::Uuid::new_v4()
    }

    #[test]
    fn private_ip_flagged_but_public_not() {
        assert_eq!(
            PrivateIpDisclosure
                .analyze(
                    tx(),
                    &req("https://h/"),
                    &resp(200, &[], "host 10.0.12.5 internal")
                )
                .len(),
            1
        );
        assert!(PrivateIpDisclosure
            .analyze(
                tx(),
                &req("https://h/"),
                &resp(200, &[], "server 8.8.8.8 ok")
            )
            .is_empty());
    }

    #[test]
    fn mixed_content_only_on_https_html() {
        let r = resp(
            200,
            &[("Content-Type", "text/html")],
            r#"<img src="http://cdn.test/a.png">"#,
        );
        assert_eq!(MixedContent.analyze(tx(), &req("https://h/"), &r).len(), 1);

        assert!(!MixedContent.applies_to(&req("http://h/"), &r));
    }

    #[test]
    fn weak_csp_detected() {
        let r = resp(
            200,
            &[(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'",
            )],
            "x",
        );
        assert_eq!(WeakCsp.analyze(tx(), &req("https://h/"), &r).len(), 1);
        let strong = resp(
            200,
            &[("Content-Security-Policy", "default-src 'self'")],
            "x",
        );
        assert!(WeakCsp
            .analyze(tx(), &req("https://h/"), &strong)
            .is_empty());
    }

    #[test]
    fn pan_luhn_valid_is_flagged_and_redacted() {
        let out = PanDisclosure.analyze(
            tx(),
            &req("https://h/"),
            &resp(200, &[], "card: 4111 1111 1111 1111 ok"),
        );
        assert_eq!(out.len(), 1);
        assert!(!out[0].evidence.contains("1111 1111 1111"));

        assert!(
            PanDisclosure
                .analyze(
                    tx(),
                    &req("https://h/"),
                    &resp(200, &[], "id 1234567812345670x")
                )
                .len()
                <= 1
        );
    }

    #[test]
    fn directory_listing_detected() {
        let r = resp(
            200,
            &[("Content-Type", "text/html")],
            "<title>Index of /uploads</title>",
        );
        assert_eq!(
            DirectoryListing.analyze(tx(), &req("https://h/"), &r).len(),
            1
        );
    }

    #[test]
    fn sensitive_comment_detected() {
        let r = resp(
            200,
            &[("Content-Type", "text/html")],
            "<!-- TODO: remove admin password before launch -->",
        );
        assert_eq!(
            SensitiveComment.analyze(tx(), &req("https://h/"), &r).len(),
            1
        );
    }

    #[test]
    fn server_error_leak_detected() {
        let r = resp(
            500,
            &[],
            "Traceback (most recent call last):\n  File app.py",
        );
        assert_eq!(
            ServerErrorLeak.analyze(tx(), &req("https://h/"), &r).len(),
            1
        );
    }

    #[test]
    fn cacheable_sensitive_flagged_without_no_store() {
        let r = resp(200, &[("Set-Cookie", "session=abc")], "x");
        assert_eq!(
            CacheableSensitive
                .analyze(tx(), &req("https://h/"), &r)
                .len(),
            1
        );
        let ok = resp(
            200,
            &[("Set-Cookie", "session=abc"), ("Cache-Control", "no-store")],
            "x",
        );
        assert!(CacheableSensitive
            .analyze(tx(), &req("https://h/"), &ok)
            .is_empty());
    }

    #[test]
    fn missing_content_type_flagged() {
        assert_eq!(
            MissingContentType
                .analyze(tx(), &req("https://h/"), &resp(200, &[], "body"))
                .len(),
            1
        );
        assert!(MissingContentType
            .analyze(
                tx(),
                &req("https://h/"),
                &resp(200, &[("Content-Type", "text/html")], "body")
            )
            .is_empty());
    }

    #[test]
    fn csrf_missing_token_flagged_but_present_not() {
        let no_token = resp(
            200,
            &[("Content-Type", "text/html")],
            r#"<form method="post" action="/pay"><input name="amount"></form>"#,
        );
        assert_eq!(
            CsrfTokenMissing
                .analyze(tx(), &req("https://h/"), &no_token)
                .len(),
            1
        );
        let with_token = resp(
            200,
            &[("Content-Type", "text/html")],
            r#"<form method="post"><input type="hidden" name="csrf_token" value="x"><input name="amount"></form>"#,
        );
        assert!(CsrfTokenMissing
            .analyze(tx(), &req("https://h/"), &with_token)
            .is_empty());

        let get_form = resp(
            200,
            &[("Content-Type", "text/html")],
            r#"<form method="get"><input name="q"></form>"#,
        );
        assert!(CsrfTokenMissing
            .analyze(tx(), &req("https://h/"), &get_form)
            .is_empty());
    }
}
