use std::net::SocketAddr;
use std::sync::Arc;

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::headless::{run_scan, to_sarif, ScanOptions};
use crate::network::config::HttpClientConfig;

pub struct ApiConfig {
    pub addr: SocketAddr,

    pub token: String,
}

impl ApiConfig {
    pub fn local(port: u16) -> Self {
        let token = format!(
            "{:016x}{:016x}",
            rand::random::<u64>(),
            rand::random::<u64>()
        );
        Self {
            addr: format!("127.0.0.1:{port}").parse().expect("loopback addr"),
            token,
        }
    }
}

#[derive(Debug, Deserialize)]
struct ScanBody {
    target: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    passive_only: bool,
    #[serde(default)]
    oob: bool,

    #[serde(default)]
    both_schemes: Option<bool>,
    #[serde(default)]
    login: Option<crate::scanner::auth_step::LoginStep>,

    #[serde(default)]
    rules: Option<Vec<String>>,
}

struct Request {
    method: String,
    path: String,
    authorized: bool,
    body: String,
}

pub async fn serve(config: ApiConfig) -> std::io::Result<()> {
    if !config.addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the API only binds to loopback (127.0.0.1)",
        ));
    }
    let listener = TcpListener::bind(config.addr).await?;
    let token = Arc::new(config.token);
    eprintln!("Sentinel API listening on http://{}", config.addr);
    eprintln!("Authorization: Bearer {}", token);
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            continue;
        };
        let token = token.clone();
        tokio::spawn(async move {
            match read_request(&mut sock, &token).await {
                Some(req) => {
                    let (status, body) = route(req).await;
                    let _ = sock
                        .write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
                        .await;
                }
                None => {
                    let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                }
            }
        });
    }
}

async fn read_request(sock: &mut tokio::net::TcpStream, token: &str) -> Option<Request> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut content_length = 0usize;
    let mut authorized = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let n = name.trim().to_ascii_lowercase();
            let v = value.trim();
            if n == "content-length" {
                content_length = v.parse().unwrap_or(0);
            } else if n == "authorization" {
                authorized = v
                    .strip_prefix("Bearer ")
                    .map(|t| constant_eq(t, token))
                    .unwrap_or(false);
            }
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some(Request {
        method,
        path,
        authorized,
        body: String::from_utf8_lossy(&body).to_string(),
    })
}

async fn route(req: Request) -> (&'static str, String) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => (
            "200 OK",
            serde_json::json!({ "status": "ok", "tool": "Sentinel", "version": env!("CARGO_PKG_VERSION") }).to_string(),
        ),
        ("POST", "/scan") | ("POST", "/scan/sarif") => {
            if !req.authorized {
                return ("401 Unauthorized", error_json("Provide a valid bearer token."));
            }
            let body: ScanBody = match serde_json::from_str(&req.body) {
                Ok(b) => b,
                Err(e) => return ("400 Bad Request", error_json(&format!("Invalid JSON body: {e}"))),
            };
            let opts = ScanOptions {
                target: body.target,
                scope: body.scope,
                passive_only: body.passive_only,
                oob: body.oob,
                both_schemes: body.both_schemes.unwrap_or(true),
                login: body.login,
                rules: body.rules,
                http: HttpClientConfig::default(),
            };
            match run_scan(&opts).await {
                Ok(report) => {
                    let out = if req.path.ends_with("/sarif") {
                        to_sarif(&report).to_string()
                    } else {
                        serde_json::to_string(&report).unwrap_or_else(|_| "{}".into())
                    };
                    ("200 OK", out)
                }
                Err(e) => ("422 Unprocessable Entity", error_json(&e.to_string())),
            }
        }
        _ => ("404 Not Found", error_json("Unknown route.")),
    }
}

fn error_json(message: &str) -> String {
    serde_json::json!({ "error": message }).to_string()
}

fn constant_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_eq_matches_only_equal_strings() {
        assert!(constant_eq("abc123", "abc123"));
        assert!(!constant_eq("abc123", "abc124"));
        assert!(!constant_eq("abc", "abc123"));
    }

    #[test]
    fn config_rejects_non_loopback() {
        let cfg = ApiConfig {
            addr: "0.0.0.0:0".parse().unwrap(),
            token: "t".into(),
        };
        let err = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(serve(cfg))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_needs_no_token_but_scan_does() {
        let cfg = ApiConfig::local(0);

        let listener = TcpListener::bind(cfg.addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = cfg.token.clone();
        tokio::spawn(async move {
            let t = Arc::new(token);
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let t = t.clone();
                tokio::spawn(async move {
                    if let Some(req) = read_request(&mut sock, &t).await {
                        let (status, body) = route(req).await;
                        let _ = sock.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                    }
                });
            }
        });

        let h = request(addr, "GET /health HTTP/1.1\r\nConnection: close\r\n\r\n").await;
        assert!(h.contains("200 OK") && h.contains("\"status\":\"ok\""));

        let body = "{\"target\":\"https://x.test\"}";
        let unauth = request(
            addr,
            &format!(
                "POST /scan HTTP/1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(unauth.contains("401"), "got: {unauth}");
    }

    async fn request(addr: SocketAddr, raw: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(3), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).to_string()
    }
}
