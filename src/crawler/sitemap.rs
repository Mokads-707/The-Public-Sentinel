use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use serde::Serialize;

use crate::crawler::parser::ContentParser;
use crate::network::client::HttpClient;
use crate::network::models::{HttpBody, HttpRequest};

#[derive(Debug, Clone, Serialize)]
pub struct Endpoint {
    pub url: String,
    pub method: String,
    pub status: u16,
    pub content_type: String,

    pub has_params: bool,

    pub depth: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteMap {
    pub seed: String,
    pub scope: String,
    pub pages: Vec<Endpoint>,
    pub fetched: usize,
    pub skipped_out_of_scope: usize,

    #[serde(default)]
    pub rendered: bool,
}

#[derive(Debug, Clone)]
pub struct CrawlLimits {
    pub max_pages: usize,
    pub max_depth: usize,
}

impl Default for CrawlLimits {
    fn default() -> Self {
        Self {
            max_pages: 150,
            max_depth: 4,
        }
    }
}

fn get(url: &str) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        url: url.to_string(),
        headers: vec![],
        cookies: vec![],
        body: HttpBody::Empty,
        query_params: vec![],
    }
}

pub async fn crawl(
    client: &Arc<HttpClient>,
    seed: &str,
    scope_target: &str,
    limits: &CrawlLimits,
) -> SiteMap {
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut enqueued: HashSet<String> = HashSet::new();
    let mut pages: Vec<Endpoint> = Vec::new();
    let mut fetched = 0usize;
    let mut skipped = 0usize;

    queue.push_back((seed.to_string(), 0));
    enqueued.insert(seed.to_string());

    while let Some((url, depth)) = queue.pop_front() {
        if pages.len() >= limits.max_pages {
            break;
        }
        if !crate::scope::project::url_in_scope(&url, scope_target) {
            skipped += 1;
            continue;
        }
        let Ok(resp) = client.execute(get(&url)).await else {
            continue;
        };
        fetched += 1;
        let content_type = resp
            .content_type
            .clone()
            .or_else(|| {
                resp.headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                    .map(|h| h.value.clone())
            })
            .unwrap_or_default();
        pages.push(Endpoint {
            url: url.clone(),
            method: "GET".into(),
            status: resp.status_code,
            content_type: content_type.clone(),
            has_params: url.contains('?'),
            depth,
        });

        if depth < limits.max_depth {
            let body = resp.body.as_text().unwrap_or("");
            for discovered in ContentParser::parse(body, &content_type, &url, depth) {
                if !crate::scope::project::url_in_scope(&discovered.url, scope_target) {
                    continue;
                }
                if enqueued.insert(discovered.url.clone()) {
                    queue.push_back((discovered.url, depth + 1));
                }
            }
        }
    }

    SiteMap {
        seed: seed.to_string(),
        scope: scope_target.to_string(),
        pages,
        fetched,
        skipped_out_of_scope: skipped,
        rendered: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn spawn_site() -> std::net::SocketAddr {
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
                        let path = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
                        let body = match path.as_str() {
                            "/" => "<a href=\"/about\">about</a> <a href=\"/products?id=1\">p</a> <a href=\"https://evil.test/x\">x</a>".to_string(),
                            "/about" => "<p>about</p>".to_string(),
                            _ => "<p>page</p>".to_string(),
                        };
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn crawl_stays_in_scope_and_finds_local_pages() {
        let addr = spawn_site();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = Arc::new(HttpClient::new(HttpClientConfig::default()).unwrap());
        let seed = format!("http://{addr}/");
        let map = crawl(&client, &seed, &seed, &CrawlLimits::default()).await;
        let urls: Vec<&str> = map.pages.iter().map(|p| p.url.as_str()).collect();
        assert!(
            urls.iter().any(|u| u.ends_with("/about")),
            "about not found: {urls:?}"
        );
        assert!(urls.iter().any(|u| u.contains("/products?id=1")));

        assert!(map.pages.iter().all(|p| !p.url.contains("evil.test")));

        assert!(
            map.pages
                .iter()
                .find(|p| p.url.contains("/products"))
                .unwrap()
                .has_params
        );
    }
}
