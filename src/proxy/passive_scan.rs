use crate::network::models::{HttpBody, HttpHeader, HttpResponse, RequestTiming};
use crate::scanner::passive::builtin;
use crate::scanner::passive::models::ScanResult;

pub fn parse_response(raw: &str, url: &str) -> Option<HttpResponse> {
    let first_end = raw.find('\n').unwrap_or(raw.len());
    let status_line = raw[..first_end].trim_end_matches('\r');
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next()?.trim();
    if !version.starts_with("HTTP/") {
        return None;
    }
    let code = parts.next()?.trim().parse::<u16>().ok()?;
    let reason = parts.next().unwrap_or("").trim().to_string();

    let mut headers = Vec::new();
    let mut pos = (first_end + 1).min(raw.len());
    let mut body_start = raw.len();
    while pos < raw.len() {
        let line_end = raw[pos..].find('\n').map(|i| pos + i).unwrap_or(raw.len());
        let line = raw[pos..line_end].trim_end_matches('\r');
        if line.is_empty() {
            pos = (line_end + 1).min(raw.len());
            body_start = pos;
            break;
        }
        match line.split_once(':') {
            Some((name, value)) => {
                headers.push(HttpHeader {
                    name: name.trim().to_string(),
                    value: value.trim().to_string(),
                });
                pos = (line_end + 1).min(raw.len());
            }

            None => {
                body_start = pos;
                break;
            }
        }
    }
    let body = &raw[body_start..];

    let content_type = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.clone());

    Some(HttpResponse {
        status_code: code,
        status_text: reason,
        headers,
        cookies: Vec::new(),
        body: if body.is_empty() {
            HttpBody::Empty
        } else {
            HttpBody::Text(body.to_string())
        },
        protocol: version.to_string(),
        content_type,
        content_length: None,
        timing: RequestTiming::default(),
        url: url.to_string(),
    })
}

pub fn parse_request(head: &str, url: &str) -> Option<crate::network::models::HttpRequest> {
    crate::repeater::parser::parse_raw_request(head)
        .ok()
        .map(|mut r| {
            r.url = url.to_string();
            r
        })
        .filter(|r| !r.url.is_empty())
}

pub fn parse_transaction(
    request_head: &str,
    url: &str,
    response_raw: &str,
) -> Option<(crate::network::models::HttpRequest, HttpResponse)> {
    let request = parse_request(request_head, url)?;
    let response = parse_response(response_raw, url)?;
    Some((request, response))
}

pub fn analyze_transaction(
    request: &crate::network::models::HttpRequest,
    response: &HttpResponse,
) -> Vec<ScanResult> {
    builtin::analyze(request, response)
}

pub fn analyze_live(request_head: &str, url: &str, response_raw: &str) -> Vec<ScanResult> {
    let Some(request) = parse_request(request_head, url) else {
        return Vec::new();
    };
    let Some(response) = parse_response(response_raw, url) else {
        return Vec::new();
    };
    builtin::analyze(&request, &response)
}

pub fn dedup_key(rule_id: &str, title: &str, url: &str) -> String {
    let path = url::Url::parse(url)
        .map(|u| {
            let mut s = u.host_str().unwrap_or("").to_string();
            s.push_str(u.path());
            s
        })
        .unwrap_or_else(|_| url.to_string());
    format!("{rule_id}|{title}|{path}")
}

#[derive(Default)]
pub struct LiveDedup {
    seen: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl LiveDedup {
    pub fn first_time(&self, key: &str) -> bool {
        let mut seen = self.seen.lock().unwrap();
        seen.insert(key.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEAK: &str = "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src * 'unsafe-inline'\r\n\r\n";
    const STRONG: &str =
        "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Security-Policy: default-src 'self'\r\n\r\n";
    const REQ: &str = "GET / HTTP/1.1\r\nHost: portal.example.test\r\nUser-Agent: test\r\n";

    fn resp(raw: &str) -> Option<HttpResponse> {
        parse_response(raw, "https://portal.example.test/")
    }

    #[test]
    fn a_response_head_parses() {
        let r = resp(&format!("{WEAK}<html>hi</html>")).unwrap();
        assert_eq!(r.status_code, 200);
        assert_eq!(r.headers.len(), 3);
        assert_eq!(r.content_type.as_deref(), Some("text/html"));
        assert_eq!(r.body.as_text(), Some("<html>hi</html>"));
    }

    #[test]
    fn a_head_joined_to_the_body_by_a_bare_newline_still_parses() {
        let joined = WEAK.trim_end_matches("\r\n\r\n").replace("\r\n", "\n");
        let r = resp(&format!("{joined}\n<html>hi</html>")).unwrap();
        assert_eq!(r.status_code, 200);
        assert!(r.body.as_text().unwrap_or("").contains("<html>hi</html>"));
    }

    #[test]
    fn garbage_is_not_a_response() {
        assert!(parse_response("not http at all", "https://x/").is_none());
        assert!(parse_response("", "https://x/").is_none());
    }

    #[test]
    fn weak_headers_are_flagged_strong_are_not() {
        let weak = analyze_live(
            REQ,
            "https://portal.example.test/",
            &format!("{WEAK}<html>hi</html>"),
        );
        assert!(!weak.is_empty(), "a weak-CSP page must be flagged");
        let strong = analyze_live(
            REQ,
            "https://portal.example.test/",
            &format!("{STRONG}<html>hi</html>"),
        );
        assert!(
            strong
                .iter()
                .all(|r| !r.title.to_lowercase().contains("csp")),
            "a strong-CSP page must not be flagged for CSP: {:?}",
            strong.iter().map(|r| r.title.clone()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_unparseable_request_yields_nothing() {
        assert!(analyze_live("garbage", "https://portal.example.test/", WEAK).is_empty());
    }

    #[test]
    fn dedup_keys_differ_per_path_but_repeat_per_visit() {
        let a = dedup_key("X", "t", "https://portal.example.test/a");
        let b = dedup_key("X", "t", "https://portal.example.test/b");
        let a2 = dedup_key("X", "t", "https://portal.example.test/a?page=2");
        let d = LiveDedup::default();
        assert!(d.first_time(&a));
        assert!(!d.first_time(&a), "same key twice must dedup");
        assert_ne!(a, b);
        assert_eq!(a, a2, "query change must not re-file the same finding");
    }
}
