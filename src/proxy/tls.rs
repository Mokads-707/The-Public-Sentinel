#![allow(dead_code)]

use std::sync::Arc;

use tokio::net::TcpStream;
use tokio_rustls::rustls::{pki_types::CertificateDer, ServerConfig};
use tokio_rustls::TlsAcceptor;

use crate::network::protocol::AlpnNegotiation;
use crate::proxy::ca::CertificateAuthority;
use crate::proxy::errors::ProxyError;

pub struct TlsManager {
    ca: Arc<CertificateAuthority>,
    alpn_protocols: Vec<String>,
}

impl TlsManager {
    pub fn new(ca: Arc<CertificateAuthority>) -> Self {
        Self {
            ca,
            alpn_protocols: vec!["h2".into(), "http/1.1".into()],
        }
    }

    pub fn with_alpn(mut self, protocols: Vec<String>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    pub fn ca(&self) -> &CertificateAuthority {
        &self.ca
    }

    pub fn alpn_protocols(&self) -> &[String] {
        &self.alpn_protocols
    }

    pub fn negotiate_alpn(&self, client_alpn: &[u8]) -> AlpnNegotiation {
        let offered = if client_alpn.is_empty() {
            Vec::new()
        } else {
            client_alpn
                .split(|b| *b == 0x2c || *b == 0x20)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).trim().to_string())
                .collect()
        };

        let selected = offered
            .iter()
            .find(|o| {
                self.alpn_protocols
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(o))
            })
            .cloned();

        AlpnNegotiation {
            offered,
            selected,
            supported: self.alpn_protocols.clone(),
        }
    }

    pub async fn accept_tls(
        &self,
        stream: TcpStream,
        hostname: &str,
    ) -> Result<tokio_rustls::server::TlsStream<TcpStream>, ProxyError> {
        self.accept_tls_alpn(stream, hostname).await.map(|(s, _)| s)
    }

    pub async fn accept_tls_alpn(
        &self,
        stream: TcpStream,
        hostname: &str,
    ) -> Result<(tokio_rustls::server::TlsStream<TcpStream>, Option<String>), ProxyError> {
        let (cert_pem, key_pem) = self.ca.generate_leaf(hostname)?;

        let certs: Vec<CertificateDer> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ProxyError::Tls(e.to_string()))?;

        let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
            .map_err(|e| ProxyError::Tls(e.to_string()))?
            .ok_or_else(|| ProxyError::Tls("No private key found".into()))?;

        let alpn: Vec<Vec<u8>> = self
            .alpn_protocols
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();

        let mut config = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(format!("Config: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ProxyError::Tls(format!("Config: {e}")))?;
        config.alpn_protocols = alpn;

        let acceptor = TlsAcceptor::from(Arc::new(config));
        let tls = acceptor
            .accept(stream)
            .await
            .map_err(|e| ProxyError::Tls(e.to_string()))?;
        let negotiated = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|a| String::from_utf8_lossy(a).to_string());
        Ok((tls, negotiated))
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig, RootCertStore};

    #[tokio::test]
    async fn browser_style_client_completes_the_handshake_against_the_proxy_leaf() {
        let ca = Arc::new(CertificateAuthority::generate().unwrap());
        let mgr = TlsManager::new(ca.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut tls = mgr.accept_tls(s, "example.com").await.unwrap();
            let mut b = [0u8; 4];
            tls.read_exact(&mut b).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
        });

        let mut roots = RootCertStore::empty();
        let ca_der = rustls_pemfile::certs(&mut ca.ca_pem().as_bytes())
            .next()
            .unwrap()
            .unwrap();
        roots.add(ca_der).unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("example.com").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        tls.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"pong");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn alpn_is_really_negotiated() {
        let ca = Arc::new(CertificateAuthority::generate().unwrap());
        let mgr = TlsManager::new(ca.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            mgr.accept_tls_alpn(s, "example.com").await.unwrap().1
        });

        let mut roots = RootCertStore::empty();
        let ca_der = rustls_pemfile::certs(&mut ca.ca_pem().as_bytes())
            .next()
            .unwrap()
            .unwrap();
        roots.add(ca_der).unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("example.com").unwrap(), tcp)
            .await
            .unwrap();

        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let negotiated = server.await.unwrap();
        assert_eq!(
            negotiated.as_deref(),
            Some("h2"),
            "the server side must report the same protocol"
        );
    }

    #[tokio::test]
    async fn a_client_without_alpn_gets_none() {
        let ca = Arc::new(CertificateAuthority::generate().unwrap());
        let mgr = TlsManager::new(ca.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            mgr.accept_tls_alpn(s, "example.com").await.unwrap().1
        });
        let mut roots = RootCertStore::empty();
        let ca_der = rustls_pemfile::certs(&mut ca.ca_pem().as_bytes())
            .next()
            .unwrap()
            .unwrap();
        roots.add(ca_der).unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _tls = connector
            .connect(ServerName::try_from("example.com").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(server.await.unwrap(), None);
    }
}
