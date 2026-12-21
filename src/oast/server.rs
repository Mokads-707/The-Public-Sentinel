use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::oast::registry::OastRegistry;

pub struct OastServer {
    registry: OastRegistry,
    shutdown: Option<watch::Sender<bool>>,
}

impl OastServer {
    pub fn new(registry: OastRegistry) -> Self {
        Self {
            registry,
            shutdown: None,
        }
    }

    pub fn registry(&self) -> OastRegistry {
        self.registry.clone()
    }

    pub async fn start(&mut self, addr: &str) -> std::io::Result<std::net::SocketAddr> {
        let listener = TcpListener::bind(addr).await?;
        let bound = listener.local_addr()?;
        self.registry.set_base(&bound.to_string());

        let (tx, mut rx) = watch::channel(false);
        self.shutdown = Some(tx);
        let registry = self.registry.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((mut sock, peer)) = accepted else { continue };
                        let reg = registry.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 8192];

                            let n = match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await {
                                Ok(Ok(n)) if n > 0 => n,
                                _ => return,
                            };
                            let text = String::from_utf8_lossy(&buf[..n]);
                            let request_line = text.lines().next().unwrap_or("").trim().to_string();
                            let host = text
                                .lines()
                                .skip(1)
                                .find_map(|l| l.split_once(':').filter(|(n, _)| n.trim().eq_ignore_ascii_case("host")).map(|(_, v)| v.trim().to_string()))
                                .unwrap_or_default();
                            reg.record("http", &peer.to_string(), &host, &request_line);

                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                .await;
                        });
                    }
                    _ = rx.changed() => break,
                }
            }
        });

        Ok(bound)
    }

    pub fn stop(&self) {
        if let Some(tx) = &self.shutdown {
            let _ = tx.send(true);
        }
    }
}

pub async fn start_local() -> std::io::Result<(std::net::SocketAddr, OastRegistry)> {
    let registry = OastRegistry::default();
    let mut server = OastServer::new(registry.clone());
    let addr = server.start("127.0.0.1:0").await?;

    Box::leak(Box::new(Arc::new(server)));
    Ok((addr, registry))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_to_a_minted_url_is_observed() {
        let (addr, registry) = start_local().await.unwrap();
        let handle = registry.mint();
        assert!(!handle.observed());

        let url = handle.url.clone();
        let path = url.rsplit_once('/').map(|(_, p)| p.to_string()).unwrap();
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(format!("GET /{path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut resp)).await;

        for _ in 0..50 {
            if handle.observed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(handle.observed(), "the interaction was not recorded");
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
    }
}
