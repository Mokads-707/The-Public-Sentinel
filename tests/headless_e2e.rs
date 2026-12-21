use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SAFE_HEADERS: &str = "Content-Security-Policy: default-src 'self'\r\n\
Strict-Transport-Security: max-age=31536000\r\nX-Frame-Options: DENY\r\n\
X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
Permissions-Policy: camera=()\r\nCross-Origin-Opener-Policy: same-origin\r\n\
Cross-Origin-Embedder-Policy: require-corp\r\nCross-Origin-Resource-Policy: same-origin\r\n\
Cache-Control: no-store\r\n";

fn spawn(vulnerable: bool) -> std::net::SocketAddr {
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
                    let mut buf = vec![0u8; 8192];
                    let n = match sock.read(&mut buf).await { Ok(0) | Err(_) => return, Ok(n) => n };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let target = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/").to_string();
                    let quote = target.contains("%27") || target.contains('\'');
                    let (status, body, cookie) = if vulnerable {
                        if quote {
                            ("500 Internal Server Error", "<html><body>You have an error in your SQL syntax near '1'' at line 1</body></html>", "Set-Cookie: session=abc123; Path=/\r\n")
                        } else {
                            ("200 OK", "<html><body>order 1</body></html>", "Set-Cookie: session=abc123; Path=/\r\n")
                        }
                    } else {
                        ("200 OK", "<html><body>order 1</body></html>", "Set-Cookie: session=abc123; Path=/; HttpOnly; Secure; SameSite=Strict\r\n")
                    };
                    let headers = if vulnerable { "" } else { SAFE_HEADERS };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{headers}{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
    });
    addr
}

async fn scan(addr: std::net::SocketAddr) -> sentinel::headless::ScanReport {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let opts = sentinel::headless::ScanOptions {
        target: format!("http://127.0.0.1:{}/api/orders?id=1", addr.port()),
        scope: None,
        passive_only: false,
        oob: false,
        both_schemes: false,
        login: None,
        rules: None,
        http: Default::default(),
    };
    sentinel::headless::run_scan(&opts).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broken_fixture_yields_sqli_and_cookie_findings() {
    let report = scan(spawn(true)).await;
    let titles: Vec<&str> = report.findings.iter().map(|f| f.title.as_str()).collect();
    assert!(
        titles.iter().any(|t| t.contains("SQL Injection")),
        "got {titles:?}"
    );
    assert!(
        titles.iter().any(|t| t.contains("readable by script")),
        "got {titles:?}"
    );

    assert_eq!(report.skipped_out_of_scope, 0);

    assert!(report
        .findings
        .iter()
        .all(|f| !f.reproduction.contains("abc123")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn safe_twin_yields_no_findings() {
    let report = scan(spawn(false)).await;
    assert!(
        report.findings.is_empty(),
        "false positives: {:?}",
        report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert!(report.links.is_empty());
}
