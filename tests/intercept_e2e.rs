use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use sentinel::proxy::config::ProxyConfig;
use sentinel::proxy::intercept_gate::{Decision, Edit, InterceptGate};
use sentinel::proxy::server::ProxyServer;

async fn echo_upstream() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{line}",
                    line.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn proxy_with_gate(gate: Arc<InterceptGate>) -> std::net::SocketAddr {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut server = ProxyServer::new(ProxyConfig {
        listen_addr: addr,
        intercept: Some(gate),
        ..Default::default()
    })
    .unwrap();
    server.start().await.unwrap();

    Box::leak(Box::new(server));
    addr
}

async fn send_raw(
    proxy: std::net::SocketAddr,
    upstream: std::net::SocketAddr,
    path: &str,
) -> String {
    let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let req = format!(
        "GET http://{upstream}{path} HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).to_string()
}

async fn wait_held(gate: &InterceptGate) -> sentinel::proxy::intercept_gate::HeldRequest {
    for _ in 0..200 {
        if let Some(h) = gate.queue().into_iter().next() {
            return h;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nothing was held");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edited_request_reaches_upstream() {
    let upstream = echo_upstream().await;
    let gate = Arc::new(InterceptGate::default());
    gate.set_enabled(true);
    let proxy = proxy_with_gate(gate.clone()).await;

    let client = tokio::spawn(async move { send_raw(proxy, upstream, "/original").await });
    let held = wait_held(&gate).await;
    assert!(held.raw_head.contains("/original"));
    let edited = held.raw_head.replace("/original", "/edited");
    gate.decide(
        held.id,
        Decision::Forward(Some(Edit {
            head: Some(edited),
            body: None,
        })),
    )
    .unwrap();

    let resp = client.await.unwrap();
    assert!(resp.contains("/edited"), "upstream saw: {resp}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_request_never_reaches_upstream() {
    let upstream = echo_upstream().await;
    let gate = Arc::new(InterceptGate::default());
    gate.set_enabled(true);
    let proxy = proxy_with_gate(gate.clone()).await;

    let client = tokio::spawn(async move { send_raw(proxy, upstream, "/secret").await });
    let held = wait_held(&gate).await;
    gate.decide(held.id, Decision::Drop).unwrap();
    let resp = client.await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 418"), "got: {resp}");
    assert!(!resp.contains("/secret"));
}
