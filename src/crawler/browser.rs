use std::collections::{HashSet, VecDeque};
use std::process::Stdio;
use std::time::Duration;

use crate::crawler::parser::ContentParser;
use crate::crawler::sitemap::{CrawlLimits, Endpoint, SiteMap};

pub fn find_chrome() -> Option<String> {
    if let Ok(p) = std::env::var("SENTINEL_CHROME") {
        if !p.is_empty() && std::path::Path::new(&p).exists() {
            return Some(p);
        }
    }
    let candidates = [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    ];
    for c in candidates {
        if c.contains('/') || c.contains('\\') {
            if std::path::Path::new(c).exists() {
                return Some(c.to_string());
            }
        } else if which(c) {
            return Some(c.to_string());
        }
    }
    None
}

fn which(bin: &str) -> bool {
    let Ok(path) = std::env::var("PATH") else {
        return false;
    };
    let sep = if cfg!(windows) { ';' } else { ':' };
    path.split(sep)
        .any(|dir| std::path::Path::new(dir).join(bin).exists())
}

pub async fn render_dom(chrome: &str, url: &str, timeout: Duration) -> Option<String> {
    let tmp = std::env::temp_dir().join(format!("sentinel-chrome-{}", uuid::Uuid::new_v4()));
    let mut cmd = tokio::process::Command::new(chrome);
    cmd.arg("--headless=new")
        .arg("--disable-gpu")
        .arg("--no-sandbox")
        .arg("--disable-dev-shm-usage")
        .arg("--disable-extensions")
        .arg("--no-first-run")
        .arg(format!("--user-data-dir={}", tmp.display()))
        .arg("--virtual-time-budget=5000")
        .arg("--dump-dom")
        .arg(url)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let child = cmd.spawn().ok()?;
    let out = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        _ => {
            let _ = std::fs::remove_dir_all(&tmp);
            return None;
        }
    };
    let _ = std::fs::remove_dir_all(&tmp);
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

pub async fn crawl(chrome: &str, seed: &str, scope_target: &str, limits: &CrawlLimits) -> SiteMap {
    let per_page = Duration::from_secs(15);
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
        let Some(dom) = render_dom(chrome, &url, per_page).await else {
            continue;
        };
        fetched += 1;
        pages.push(Endpoint {
            url: url.clone(),
            method: "GET".into(),
            status: 200,
            content_type: "text/html".into(),
            has_params: url.contains('?'),
            depth,
        });

        if depth < limits.max_depth {
            for discovered in ContentParser::parse(&dom, "text/html", &url, depth) {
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
        rendered: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn renders_js_injected_dom() {
        let Some(chrome) = find_chrome() else {
            eprintln!("skipping: no Chrome found");
            return;
        };
        let dir = std::env::temp_dir().join(format!("sentinel-spa-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let page = dir.join("spa.html");
        std::fs::write(
            &page,
            r#"<!doctype html><html><body><div id="app"></div>
            <script>
              var a = document.createElement('a');
              a.href = '/api/orders?id=1';
              document.getElementById('app').appendChild(a);
            </script></body></html>"#,
        )
        .unwrap();
        let url = format!("file://{}", page.display());
        let dom = render_dom(&chrome, &url, Duration::from_secs(120)).await;
        let _ = std::fs::remove_dir_all(&dir);
        let dom = dom.expect("Chrome should render the page");
        assert!(
            dom.contains("/api/orders?id=1"),
            "the JS-injected link should be in the rendered DOM"
        );

        let found = ContentParser::parse(&dom, "text/html", "https://h.test/", 0);
        assert!(found.iter().any(|d| d.url.contains("/api/orders")));
    }
}
