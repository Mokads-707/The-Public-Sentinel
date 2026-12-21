use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Technique {
    ClTe,

    TeCl,
}

impl Technique {
    pub fn label(&self) -> &'static str {
        match self {
            Technique::ClTe => "CL.TE",
            Technique::TeCl => "TE.CL",
        }
    }
}

pub fn build_probe(technique: Technique, host: &str, path: &str) -> Vec<u8> {
    match technique {
        Technique::ClTe => {
            let body = "1\r\nZ\r\n";
            format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{body}"
            )
            .into_bytes()
        }
        Technique::TeCl => {
            let body = "0\r\n\r\nX";
            format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{body}"
            )
            .into_bytes()
        }
    }
}

fn build_baseline(host: &str, path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes()
}

#[derive(Debug, Clone)]
pub struct SmugglingSignal {
    pub technique: Technique,
    pub baseline: Duration,
    pub probe: Duration,
    pub timed_out: bool,
    pub suspicious: bool,
}

pub fn is_suspicious(baseline: Duration, probe: Duration, timed_out: bool) -> bool {
    if timed_out {
        return true;
    }
    probe >= baseline * 4 && probe.saturating_sub(baseline) >= Duration::from_secs(4)
}

async fn timed_send(addr: &str, bytes: &[u8], timeout: Duration) -> (Duration, bool) {
    let start = Instant::now();
    let fut = async {
        let mut sock = TcpStream::connect(addr).await.ok()?;
        sock.write_all(bytes).await.ok()?;
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf).await.ok()?;
        Some(())
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Some(())) => (start.elapsed(), false),
        Ok(None) => (start.elapsed(), false),
        Err(_) => (timeout, true),
    }
}

async fn timed_send_tls(
    addr: &str,
    host: &str,
    bytes: &[u8],
    timeout: Duration,
    insecure: bool,
) -> Option<(Duration, bool)> {
    let start = Instant::now();
    let fut = async {
        let tcp = TcpStream::connect(addr).await.ok()?;
        let name = server_name(host)?;
        let mut sock = tls_socket(tcp, name, insecure).await?;
        sock.write_all(bytes).await.ok()?;
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf).await.ok()?;
        Some(())
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Some(())) => Some((start.elapsed(), false)),
        Ok(None) => None,
        Err(_) => Some((timeout, true)),
    }
}

type TlsSock = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

fn server_name(host: &str) -> Option<tokio_rustls::rustls::pki_types::ServerName<'static>> {
    use tokio_rustls::rustls::pki_types::ServerName;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).ok()
}

async fn tls_socket(
    tcp: TcpStream,
    name: tokio_rustls::rustls::pki_types::ServerName<'static>,
    insecure: bool,
) -> Option<TlsSock> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let builder = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .ok()?;
    let cfg = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in &loaded.certs {
            let _ = roots.add(cert.clone());
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .ok()
}

#[derive(Debug)]
struct AcceptAnyCert(Arc<tokio_rustls::rustls::crypto::CryptoProvider>);

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub async fn probe(
    addr: &str,
    host: &str,
    path: &str,
    technique: Technique,
    timeout: Duration,
) -> Option<SmugglingSignal> {
    probe_transport(addr, host, path, technique, timeout, false, false).await
}

pub async fn probe_transport(
    addr: &str,
    host: &str,
    path: &str,
    technique: Technique,
    timeout: Duration,
    tls: bool,
    insecure: bool,
) -> Option<SmugglingSignal> {
    let (baseline, base_timeout) = if tls {
        match timed_send_tls(addr, host, &build_baseline(host, path), timeout, insecure).await {
            Some(x) => x,

            None => return None,
        }
    } else {
        timed_send(addr, &build_baseline(host, path), timeout).await
    };
    if base_timeout {
        return None;
    }
    let (probe_t, timed_out) = if tls {
        timed_send_tls(
            addr,
            host,
            &build_probe(technique, host, path),
            timeout,
            insecure,
        )
        .await
        .unwrap_or((start_fallback(), false))
    } else {
        timed_send(addr, &build_probe(technique, host, path), timeout).await
    };
    let suspicious = is_suspicious(baseline, probe_t, timed_out);
    Some(SmugglingSignal {
        technique,
        baseline,
        probe: probe_t,
        timed_out,
        suspicious,
    })
}

fn start_fallback() -> Duration {
    Duration::ZERO
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn clte_probe_has_both_framing_headers() {
        let p = String::from_utf8(build_probe(Technique::ClTe, "h.test", "/")).unwrap();
        assert!(p.contains("Content-Length: 4"));
        assert!(p.contains("Transfer-Encoding: chunked"));
        assert!(p.starts_with("POST / HTTP/1.1"));
    }

    #[test]
    fn tecl_probe_has_both_framing_headers() {
        let p = String::from_utf8(build_probe(Technique::TeCl, "h.test", "/x")).unwrap();
        assert!(p.contains("Content-Length: 6"));
        assert!(p.contains("Transfer-Encoding: chunked"));
    }

    #[test]
    fn timing_decision_is_conservative() {
        let ms = Duration::from_millis;

        assert!(!is_suspicious(ms(100), ms(150), false));

        assert!(!is_suspicious(ms(100), ms(500), false));

        assert!(is_suspicious(ms(100), Duration::from_secs(5), false));

        assert!(is_suspicious(ms(100), Duration::from_secs(10), true));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fast_server_is_not_flagged() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        let sig = probe(
            &addr,
            "h.test",
            "/",
            Technique::ClTe,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(
            !sig.suspicious,
            "a fast server should not look like smuggling"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_server_that_stalls_on_the_probe_is_flagged() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);

                    if req.contains("Transfer-Encoding") {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        let sig = probe(
            &addr,
            "h.test",
            "/",
            Technique::ClTe,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert!(
            sig.timed_out && sig.suspicious,
            "a stalling back-end should be flagged"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_https_target_is_probe_over_tls() {
        use crate::proxy::ca::CertificateAuthority;
        use crate::proxy::tls::TlsManager;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let ca = Arc::new(CertificateAuthority::generate().unwrap());
            let mgr = TlsManager::new(ca);
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let Ok(mut tls) = mgr.accept_tls(sock, "staging.example.test").await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("Transfer-Encoding") {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let sig = probe_transport(
            &addr,
            "staging.example.test",
            "/",
            Technique::ClTe,
            Duration::from_secs(1),
            true,
            true,
        )
        .await
        .expect("TLS baseline must succeed against a self-signed staging target");
        assert!(
            sig.timed_out && sig.suspicious,
            "the stalling TLS back-end should be flagged"
        );

        let none = probe_transport(
            &addr,
            "staging.example.test",
            "/",
            Technique::ClTe,
            Duration::from_secs(1),
            true,
            false,
        )
        .await;
        assert!(
            none.is_none(),
            "an unverifiable certificate must not be bypassed silently"
        );
    }
}
