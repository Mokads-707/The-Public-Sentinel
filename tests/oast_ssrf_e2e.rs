use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use sentinel::network::client::HttpClient;
use sentinel::network::config::HttpClientConfig;
use sentinel::oast::server::start_local;
use sentinel::scanner::sdk::result::RuleStatus;

fn spawn_target(vulnerable: bool) -> std::net::SocketAddr {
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
                    let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                    if vulnerable {

                        if let Some(q) = line.split_whitespace().nth(1).and_then(|t| t.split("url=").nth(1)) {
                            let url = urldecode(q.split('&').next().unwrap_or(""));
                            if let Ok(u) = url::Url::parse(&url) {
                                if let (Some(h), Some(p)) = (u.host_str(), u.port_or_known_default()) {
                                    if let Ok(mut up) = tokio::net::TcpStream::connect((h, p)).await {
                                        let path = &u[url::Position::BeforePath..];
                                        let _ = up.write_all(format!("GET {path} HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n").as_bytes()).await;
                                        let mut _discard = Vec::new();
                                        let _ = tokio::time::timeout(Duration::from_secs(2), up.read_to_end(&mut _discard)).await;
                                    }
                                }
                            }
                        }
                    }
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                });
            }
        });
    });
    addr
}

fn urldecode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(c) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(c as char);
                i += 3;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

async fn scan(target: std::net::SocketAddr) -> Vec<sentinel::scanner::sdk::result::RuleResult> {
    let (_oast_addr, registry) = start_local().await.unwrap();
    let client = Arc::new(HttpClient::new(HttpClientConfig::default()).unwrap());
    let url = format!("http://{target}");
    sentinel::scanner::oast_scan::run(&client, &registry, &url, &url, Duration::from_millis(500))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vulnerable_target_yields_confirmed_ssrf() {
    let target = spawn_target(true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let results = scan(target).await;
    let ssrf: Vec<_> = results
        .iter()
        .filter(|r| r.rule_id == "ACTIVE-SSRF-001")
        .collect();
    assert!(!ssrf.is_empty(), "expected an SSRF finding");
    assert!(
        ssrf.iter().all(|r| r.status == RuleStatus::Confirmed),
        "OAST SSRF should be Confirmed"
    );
    assert!(ssrf[0].record.as_ref().unwrap().oob_observed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safe_target_yields_no_ssrf() {
    let target = spawn_target(false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let results = scan(target).await;
    assert!(
        results.is_empty(),
        "a target that ignores the url parameter must yield nothing, got {}",
        results.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssrf_finding_passes_the_full_gate() {
    use sentinel::scanner::sdk::record::VerificationRecord;
    let target = spawn_target(true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let results = scan(target).await;
    let ssrf = results
        .iter()
        .find(|r| r.rule_id == "ACTIVE-SSRF-001")
        .expect("an SSRF finding");
    let rec = ssrf.record.as_ref().unwrap();
    let gate = rec.derive_gate(ssrf.confidence);

    let open: Vec<_> = gate
        .iter()
        .filter(|q| format!("{:?}", q.state) != "Passed")
        .map(|q| q.question.clone())
        .collect();
    assert!(
        open.is_empty(),
        "these gate questions are not passed: {open:?}"
    );
    assert_eq!(
        VerificationRecord::gate_status(&gate, ssrf.status),
        sentinel::scanner::sdk::result::RuleStatus::Confirmed
    );
}
