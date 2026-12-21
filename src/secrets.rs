use crate::network::client::HttpClient;
use crate::network::config::HttpClientConfig;
use crate::network::models::{HttpBody, HttpHeader, HttpRequest};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Active,

    Inactive,

    Unverifiable(String),
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Active => "ACTIVE — rotate immediately",
            Self::Inactive => "inactive",
            Self::Unverifiable(_) => "unverifiable",
        }
    }
}

#[derive(Debug)]
pub enum Kind {
    AwsPair {
        access_key: String,
        secret_key: String,
    },
    GithubToken(String),
    SlackToken(String),
    StripeKey(String),
    Unknown,
}

pub fn classify(raw_line: &str, context: &str) -> Kind {
    let line = raw_line.trim();

    for (needle, kind) in [
        ("ghp_", Kind::GithubToken(String::new())),
        ("xoxb-", Kind::SlackToken(String::new())),
        ("xoxp-", Kind::SlackToken(String::new())),
        ("sk_live_", Kind::StripeKey(String::new())),
    ] {
        if line.contains(needle) {
            let token = token_after(line, needle);
            return match kind {
                Kind::GithubToken(_) => Kind::GithubToken(token),
                Kind::SlackToken(_) => Kind::SlackToken(token),
                _ => Kind::StripeKey(token),
            };
        }
    }

    let has_access_id = line.contains("akia") || context.to_ascii_lowercase().contains("akia");
    let secret_in_context = find_aws_secret(context);
    if has_access_id {
        if let Some(secret) = secret_in_context {
            let access = find_aws_access(context).unwrap_or_else(|| extract_aws_id(line));
            return Kind::AwsPair {
                access_key: access,
                secret_key: secret,
            };
        }
        return Kind::Unknown;
    }

    Kind::Unknown
}

fn token_after(line: &str, marker: &str) -> String {
    let start = match line.find(marker) {
        Some(i) => i,
        None => return String::new(),
    };
    let rest = &line[start..];
    rest.split(['"', '\'', ' ', ',', ')', ';'])
        .find(|p| p.starts_with(marker))
        .unwrap_or(rest)
        .trim_end_matches(['"', '\'', ')', ';'])
        .to_string()
}

fn find_aws_access(context: &str) -> Option<String> {
    for line in context.lines() {
        let low = line.to_ascii_lowercase();
        if (low.contains("aws_access_key_id") || low.contains("access_key")) && low.contains("akia")
        {
            return Some(extract_aws_id(line));
        }
    }
    None
}

fn find_aws_secret(context: &str) -> Option<String> {
    for line in context.lines() {
        let low = line.to_ascii_lowercase();
        let marker_is_there = low.contains("aws_secret_access_key")
            || low.contains("secret_access_key")
            || low.contains("secret_key");
        if !marker_is_there {
            continue;
        }
        let value = line
            .split('=')
            .nth(1)
            .or_else(|| line.split(':').nth(1))?
            .trim();
        let value = value.trim_matches(|c: char| c == '"' || c == '\'' || c == ',' || c == ';');
        if value.len() >= 20 {
            return Some(value.to_string());
        }
    }
    None
}

fn extract_aws_id(line: &str) -> String {
    let bytes = line.as_bytes();
    for (i, w) in line.as_bytes().windows(4).enumerate() {
        if &w[..4] == b"AKIA" && bytes.len() >= i + 20 {
            let candidate: String = line[i..i + 20].to_string();
            if candidate[4..].bytes().all(|b| b.is_ascii_alphanumeric()) {
                return candidate;
            }
        }
    }
    String::new()
}

pub async fn validate(kind: &Kind, client: &HttpClient) -> Verdict {
    match kind {
        Kind::AwsPair {
            access_key,
            secret_key,
        } => validate_aws(access_key, secret_key, client).await,
        Kind::GithubToken(token) if !token.is_empty() => {
            let req = request(
                "https://api.github.com/user",
                &[(String::from("Authorization"), format!("token {token}"))],
            );
            judge(client.execute(req).await, 200, 401)
        }
        Kind::SlackToken(token) if !token.is_empty() => {
            let req = request(
                "https://slack.com/api/auth.test",
                &[(String::from("Authorization"), format!("Bearer {token}"))],
            );
            judge(client.execute(req).await, 200, 401)
        }
        Kind::StripeKey(token) if !token.is_empty() => {
            let req = request(
                "https://api.stripe.com/v1/charges?limit=1",
                &[(String::from("Authorization"), format!("Bearer {token}"))],
            );
            judge(client.execute(req).await, 200, 401)
        }
        _ => Verdict::Unverifiable("not enough material to validate safely".into()),
    }
}

async fn validate_aws(access_key: &str, secret_key: &str, client: &HttpClient) -> Verdict {
    use crate::aws::sigv4;
    let creds = sigv4::Credentials {
        access_key: access_key.to_string(),
        secret_key: secret_key.to_string(),
        session_token: None,
    };
    let url = "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15";
    let amz_date = sigv4::amz_date_now();
    let headers = vec![
        ("Host".into(), "sts.amazonaws.com".into()),
        ("X-Amz-Date".into(), amz_date.clone()),
    ];
    let signed = match sigv4::sign_headers(
        "GET",
        url,
        headers,
        b"",
        &creds,
        "us-east-1",
        "sts",
        &amz_date,
    ) {
        Ok(h) => h,
        Err(e) => return Verdict::Unverifiable(format!("signing failed: {e}")),
    };
    let mut req = HttpRequest {
        method: "GET".into(),
        url: url.into(),
        headers: vec![],
        cookies: vec![],
        body: HttpBody::Empty,
        query_params: vec![],
    };
    req.headers = signed
        .into_iter()
        .map(|(n, v)| HttpHeader { name: n, value: v })
        .collect();
    judge(client.execute(req).await, 200, 403)
}

fn request(url: &str, headers: &[(String, String)]) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        url: url.into(),
        headers: headers
            .iter()
            .map(|(n, v)| HttpHeader {
                name: n.clone(),
                value: v.clone(),
            })
            .collect(),
        cookies: vec![],
        body: HttpBody::Empty,
        query_params: vec![],
    }
}

fn judge(
    result: Result<crate::network::models::HttpResponse, crate::network::errors::NetworkError>,
    ok: u16,
    rejected: u16,
) -> Verdict {
    match result {
        Ok(resp) if resp.status_code == ok => Verdict::Active,
        Ok(resp) if resp.status_code == rejected => Verdict::Inactive,
        Ok(resp) => Verdict::Unverifiable(format!(
            "unexpected HTTP {} from the validator",
            resp.status_code
        )),
        Err(e) => Verdict::Unverifiable(format!("validation call failed: {e}")),
    }
}

pub fn http_client() -> HttpClient {
    HttpClient::new(HttpClientConfig::default()).expect("default http client")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_needs_an_aws_pair() {
        let ctx = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n";
        match classify("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", ctx) {
            Kind::AwsPair {
                access_key,
                secret_key,
            } => {
                assert_eq!(access_key, "AKIAIOSFODNN7EXAMPLE");
                assert!(secret_key.starts_with("wJalr"));
            }
            other => panic!("expected a pair, got {other:?}"),
        }

        assert!(matches!(
            classify("key = AKIAIOSFODNN7EXAMPLE", "nothing here"),
            Kind::Unknown
        ));
    }

    #[test]
    fn single_token_kinds_are_extracted() {
        match classify(
            "const t = \"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd\";",
            "",
        ) {
            Kind::GithubToken(t) => assert!(t.starts_with("ghp_ABCDEFGH")),
            other => panic!("wrong kind: {other:?}"),
        }
        match classify("slack_token = 'xoxb-1234-5678-abcdef'", "") {
            Kind::SlackToken(t) => assert!(t.starts_with("xoxb-1234")),
            other => panic!("wrong kind: {other:?}"),
        }
    }

    #[test]
    fn judging_is_strict() {
        let ok = crate::network::models::HttpResponse {
            status_code: 200,
            status_text: "OK".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            protocol: "HTTP/1.1".into(),
            content_type: None,
            content_length: None,
            timing: crate::network::models::RequestTiming::default(),
            url: String::new(),
        };
        let mut denied = ok.clone();
        denied.status_code = 401;
        assert_eq!(judge(Ok(ok), 200, 401), Verdict::Active);
        assert_eq!(judge(Ok(denied), 200, 401), Verdict::Inactive);
        assert!(matches!(
            judge(
                Err(crate::network::errors::NetworkError::Timeout(
                    "timeout".into()
                )),
                200,
                401
            ),
            Verdict::Unverifiable(_)
        ));
    }

    #[test]
    fn aws_id_extraction_finds_only_the_key() {
        assert_eq!(
            extract_aws_id("id = AKIAIOSFODNN7EXAMPLE;"),
            "AKIAIOSFODNN7EXAMPLE"
        );
        assert_eq!(extract_aws_id("no key here"), "");
    }
}
