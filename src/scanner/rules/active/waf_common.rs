use crate::network::models::{HttpHeader, HttpResponse};

pub const REFUSED_STATUS: &[u16] = &[400, 403, 405, 406, 418, 429, 501, 503];

pub const BLOCK_BODIES: &[&str] = &[
    "request blocked",
    "request could not be satisfied",
    "web application firewall",
    "modsecurity",
    "owasp crs",
    "the requested url was rejected",
    "attention required",
    "blocked by",
    "security policy",
    "not acceptable",
];

pub fn body_of(resp: &HttpResponse) -> &str {
    resp.body.as_text().unwrap_or("")
}

pub fn header_of<'a>(headers: &'a [HttpHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

pub fn refusal(status: u16, body: &str, headers: &[HttpHeader]) -> Option<String> {
    let low = body.to_ascii_lowercase();
    if let Some(sign) = BLOCK_BODIES.iter().find(|s| low.contains(**s)) {
        return Some(format!("body contains \"{sign}\""));
    }
    if REFUSED_STATUS.contains(&status) {
        return Some(format!("HTTP {status}"));
    }

    if status >= 400 && header_of(headers, "x-amz-cf-id").is_some() {
        return Some(format!("HTTP {status} from CloudFront"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_body_is_a_refusal() {
        assert!(refusal(200, "Sorry, Request blocked.", &[]).is_some());
    }

    #[test]
    fn a_refusal_status_is_a_refusal() {
        assert!(refusal(403, "", &[]).is_some());
        assert!(refusal(200, "", &[]).is_none());
    }

    #[test]
    fn cloudfront_4xx_with_edge_id_is_a_refusal() {
        let headers = [HttpHeader {
            name: "X-Amz-Cf-Id".into(),
            value: "abc".into(),
        }];
        assert!(refusal(404, "not found", &headers).is_some());
    }
}
