use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::network::client::HttpClient;
use crate::network::models::{HttpBody, HttpHeader, HttpRequest, HttpResponse};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LoggedOutSignal {
    Status { codes: Vec<u16> },

    RedirectContains { needle: String },

    BodyContains { needle: String },
}

impl LoggedOutSignal {
    pub fn matches(&self, resp: &HttpResponse) -> bool {
        match self {
            Self::Status { codes } => codes.contains(&resp.status_code),
            Self::RedirectContains { needle } => {
                (300..=399).contains(&resp.status_code)
                    && resp
                        .headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case("location"))
                        .map(|h| h.value.contains(needle.as_str()))
                        .unwrap_or(false)
            }
            Self::BodyContains { needle } => resp
                .body
                .as_text()
                .map(|b| b.contains(needle.as_str()))
                .unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginStep {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    pub logged_out: LoggedOutSignal,
}

impl LoginStep {
    fn request(&self) -> HttpRequest {
        let mut headers: Vec<HttpHeader> = self
            .headers
            .iter()
            .map(|(n, v)| HttpHeader {
                name: n.clone(),
                value: v.clone(),
            })
            .collect();
        if let Some(ct) = &self.content_type {
            if !headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("content-type"))
            {
                headers.push(HttpHeader {
                    name: "Content-Type".into(),
                    value: ct.clone(),
                });
            }
        }
        HttpRequest {
            method: self.method.clone(),
            url: self.url.clone(),
            headers,
            cookies: vec![],
            body: self
                .body
                .clone()
                .map(HttpBody::Text)
                .unwrap_or(HttpBody::Empty),
            query_params: vec![],
        }
    }

    pub async fn establish(
        &self,
        client: &Arc<HttpClient>,
        scope_target: &str,
    ) -> Result<(), String> {
        if !crate::scope::project::url_in_scope(&self.url, scope_target) {
            return Err(format!(
                "the login URL {} is outside the project scope",
                self.url
            ));
        }
        client
            .execute(self.request())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn looks_logged_out(&self, resp: &HttpResponse) -> bool {
        self.logged_out.matches(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;
    use crate::network::models::RequestTiming;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn resp(status: u16, location: &str, body: &str) -> HttpResponse {
        let mut headers = vec![];
        if !location.is_empty() {
            headers.push(HttpHeader {
                name: "Location".into(),
                value: location.into(),
            });
        }
        HttpResponse {
            status_code: status,
            status_text: String::new(),
            headers,
            cookies: vec![],
            body: HttpBody::Text(body.into()),
            protocol: "HTTP/1.1".into(),
            content_type: None,
            content_length: None,
            timing: RequestTiming::default(),
            url: String::new(),
        }
    }

    #[test]
    fn logged_out_signals_match_the_right_responses() {
        let s = LoggedOutSignal::Status {
            codes: vec![401, 403],
        };
        assert!(s.matches(&resp(401, "", "")));
        assert!(!s.matches(&resp(200, "", "")));

        let r = LoggedOutSignal::RedirectContains {
            needle: "/login".into(),
        };
        assert!(r.matches(&resp(302, "https://h.test/login?next=/x", "")));
        assert!(!r.matches(&resp(302, "https://h.test/home", "")));

        let b = LoggedOutSignal::BodyContains {
            needle: "Please sign in".into(),
        };
        assert!(b.matches(&resp(200, "", "<h1>Please sign in</h1>")));
        assert!(!b.matches(&resp(200, "", "<h1>Welcome</h1>")));
    }

    fn spawn_auth_server() -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else { return };
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let n = match sock.read(&mut buf).await { Ok(0) | Err(_) => return, Ok(n) => n };
                        let text = String::from_utf8_lossy(&buf[..n]);
                        let line = text.lines().next().unwrap_or("");
                        let path = line.split_whitespace().nth(1).unwrap_or("/");
                        let has_cookie = text.lines().any(|l| l.to_ascii_lowercase().starts_with("cookie:") && l.contains("sid=ok"));
                        let r = if path.starts_with("/login") {
                            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=ok; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi".to_string()
                        } else if has_cookie {
                            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret".to_string()
                        } else {
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        };
                        let _ = sock.write_all(r.as_bytes()).await;
                    });
                }
            });
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn establish_carries_the_session_into_later_requests() {
        let addr = spawn_auth_server();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = Arc::new(HttpClient::new(HttpClientConfig::default()).unwrap());
        let base = format!("http://{addr}");

        let before = client
            .execute(HttpRequest {
                method: "GET".into(),
                url: format!("{base}/secure"),
                headers: vec![],
                cookies: vec![],
                body: HttpBody::Empty,
                query_params: vec![],
            })
            .await
            .unwrap();
        assert_eq!(before.status_code, 401);

        let step = LoginStep {
            method: "POST".into(),
            url: format!("{base}/login"),
            headers: vec![],
            body: Some("user=a&pass=b".into()),
            content_type: Some("application/x-www-form-urlencoded".into()),
            logged_out: LoggedOutSignal::Status { codes: vec![401] },
        };
        step.establish(&client, &base).await.unwrap();

        let after = client
            .execute(HttpRequest {
                method: "GET".into(),
                url: format!("{base}/secure"),
                headers: vec![],
                cookies: vec![],
                body: HttpBody::Empty,
                query_params: vec![],
            })
            .await
            .unwrap();
        assert_eq!(after.status_code, 200);
        assert!(!step.looks_logged_out(&after));
        assert!(step.looks_logged_out(&before));
    }

    #[test]
    fn login_outside_scope_is_refused() {
        let step = LoginStep {
            method: "POST".into(),
            url: "https://evil.test/login".into(),
            headers: vec![],
            body: None,
            content_type: None,
            logged_out: LoggedOutSignal::Status { codes: vec![401] },
        };
        let client = Arc::new(HttpClient::new(HttpClientConfig::default()).unwrap());
        let err = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(step.establish(&client, "https://app.test"))
            .unwrap_err();
        assert!(err.contains("outside the project scope"));
    }
}
