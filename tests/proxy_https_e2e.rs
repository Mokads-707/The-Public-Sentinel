use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    ServerConfig,
};

use sentinel::proxy::config::ProxyConfig;
use sentinel::proxy::events::ProxyEvent;
use sentinel::proxy::server::ProxyServer;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn spawn_tls_upstream() -> u16 {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let cfg = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der], key_der)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = [0u8; 8192];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-https")
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn https_through_the_proxy_is_relayed_and_captured() {
    let dir = std::env::temp_dir().join(format!("sentinel-https-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (cert_path, key_path) = (dir.join("ca.pem"), dir.join("ca.key"));

    let proxy_port = free_port();
    let mut server = ProxyServer::new(ProxyConfig {
        listen_addr: format!("127.0.0.1:{proxy_port}").parse().unwrap(),
        ca_cert_path: Some(cert_path.to_string_lossy().into_owned()),
        ca_key_path: Some(key_path.to_string_lossy().into_owned()),
        ..Default::default()
    })
    .unwrap();
    let mut rx = server.event_bus().subscribe();
    server.start().await.unwrap();
    let upstream_port = spawn_tls_upstream().await;

    let ca =
        reqwest::Certificate::from_pem(std::fs::read_to_string(&cert_path).unwrap().as_bytes())
            .unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{proxy_port}")).unwrap())
        .add_root_certificate(ca)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let resp = client
        .get(format!("https://localhost:{upstream_port}/hello"))
        .send()
        .await
        .expect("HTTPS request through the proxy failed");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.text().await.unwrap(), "hello-https");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut captured = false;
    while tokio::time::Instant::now() < deadline {
        match rx.try_recv() {
            Ok(ProxyEvent::TransactionCaptured { status, url, .. }) => {
                assert_eq!(status, 200);
                assert!(url.starts_with("https://"), "captured url was {url}");
                captured = true;
                break;
            }
            Ok(_) => continue,
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
            Err(_) => break,
        }
    }
    assert!(captured, "the HTTPS exchange was not captured");
    let _ = std::fs::remove_dir_all(&dir);
}
