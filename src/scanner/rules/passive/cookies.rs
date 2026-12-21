use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::passive::models::{ScanConfidence, ScanResult, ScanSeverity};
use crate::scanner::passive::rule::ScanRule;

pub struct CookieFlags;

const SESSION_HINTS: [&str; 10] = [
    "session",
    "sess",
    "sid",
    "auth",
    "token",
    "jwt",
    "login",
    "remember",
    "connect.sid",
    "phpsessid",
];

pub fn is_session_like(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SESSION_HINTS.iter().any(|h| n.contains(h)) || n == "jsessionid" || n.ends_with("_session")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieIssue {
    pub cookie: String,
    pub missing: Vec<&'static str>,
    pub header: String,
}

pub fn cookie_issues(request: &HttpRequest, response: &HttpResponse) -> Vec<CookieIssue> {
    let https = crate::scanner::passive::context::is_https(request);
    response
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|h| {
            let mut parts = h.value.split(';');
            let name = parts.next()?.split_once('=')?.0.trim().to_string();
            if name.is_empty() || !is_session_like(&name) {
                return None;
            }
            let attrs: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
            let has = |a: &str| {
                attrs
                    .iter()
                    .any(|x| x == a || x.starts_with(&format!("{a}=")))
            };
            let mut missing = Vec::new();
            if !has("httponly") {
                missing.push("HttpOnly");
            }
            if https && !has("secure") {
                missing.push("Secure");
            }
            if !has("samesite") {
                missing.push("SameSite");
            }
            if missing.is_empty() {
                return None;
            }
            let attrs_text = h.value.split_once(';').map(|(_, a)| a.trim()).unwrap_or("");
            Some(CookieIssue {
                header: if attrs_text.is_empty() {
                    format!("Set-Cookie: {name}=<redacted>")
                } else {
                    format!("Set-Cookie: {name}=<redacted>; {attrs_text}")
                },
                cookie: name,
                missing,
            })
        })
        .collect()
}

impl ScanRule for CookieFlags {
    fn id(&self) -> &'static str {
        "PASSIVE-COOKIE-001"
    }
    fn name(&self) -> &'static str {
        "Session cookie missing protective attributes"
    }
    fn description(&self) -> &'static str {
        "A cookie that looks like a session or auth token is set without HttpOnly, Secure or SameSite."
    }
    fn category(&self) -> &'static str {
        "Session Management"
    }
    fn severity(&self) -> ScanSeverity {
        ScanSeverity::Low
    }
    fn confidence(&self) -> ScanConfidence {
        ScanConfidence::High
    }
    fn references(&self) -> &'static str {
        "OWASP WSTG-SESS-02\nCWE-1004: Sensitive Cookie Without 'HttpOnly' Flag\nCWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"
    }
    fn applies_to(&self, request: &HttpRequest, response: &HttpResponse) -> bool {
        !cookie_issues(request, response).is_empty()
    }
    fn analyze(
        &self,
        transaction_id: uuid::Uuid,
        request: &HttpRequest,
        response: &HttpResponse,
    ) -> Vec<ScanResult> {
        cookie_issues(request, response)
            .into_iter()
            .map(|issue| {
                let no_httponly = issue.missing.contains(&"HttpOnly");
                let title = if no_httponly {
                    format!("Session cookie '{}' readable by script", issue.cookie)
                } else {
                    format!("Session cookie '{}' missing {}", issue.cookie, issue.missing.join(", "))
                };
                let mut r = ScanResult::new(self.id(), transaction_id, &title, self.severity(), self.confidence());
                r.description = format!(
                    "The cookie '{}' looks like a session or auth token and is set without {}. {}",
                    issue.cookie,
                    issue.missing.join(", "),
                    if no_httponly {
                        "Without HttpOnly, any script running on the page (for example through cross-site scripting) can read it."
                    } else {
                        "The missing attributes weaken how the browser protects it."
                    }
                );
                r.evidence = format!("Request: {} {}\n{}\nMissing: {}", request.method, request.url, issue.header, issue.missing.join(", "));
                r.references = self.references().to_string();
                r
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::{HttpBody, HttpHeader};

    fn req(url: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            url: url.into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }
    fn resp(set_cookies: &[&str]) -> HttpResponse {
        HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: set_cookies
                .iter()
                .map(|v| HttpHeader {
                    name: "Set-Cookie".into(),
                    value: v.to_string(),
                })
                .collect(),
            cookies: vec![],
            body: HttpBody::Empty,
            protocol: "HTTP/1.1".into(),
            content_type: None,
            content_length: None,
            timing: Default::default(),
            url: String::new(),
        }
    }

    #[test]
    fn session_cookie_without_httponly_is_reported_and_value_is_not_copied() {
        let issues = cookie_issues(
            &req("https://a.test/login"),
            &resp(&["session=s3cr3t; Path=/; Secure; SameSite=Lax"]),
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].missing, vec!["HttpOnly"]);
        assert!(!issues[0].header.contains("s3cr3t"));
    }

    #[test]
    fn fully_protected_and_non_session_cookies_are_quiet() {
        let r = resp(&[
            "session=x; Path=/; Secure; HttpOnly; SameSite=Strict",
            "theme=dark; Path=/",
        ]);
        assert!(cookie_issues(&req("https://a.test/"), &r).is_empty());
    }

    #[test]
    fn secure_is_only_required_over_https() {
        let r = resp(&["sid=x; HttpOnly; SameSite=Lax"]);
        assert!(cookie_issues(&req("http://a.test/"), &r).is_empty());
        assert_eq!(
            cookie_issues(&req("https://a.test/"), &r)[0].missing,
            vec!["Secure"]
        );
    }
}
