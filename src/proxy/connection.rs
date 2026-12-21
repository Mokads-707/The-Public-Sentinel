#![allow(dead_code)]

use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::proxy::events::{EventBus, ProxyEvent};
use crate::proxy::intercept_gate::{normalize_head, Decision, InterceptGate};
use crate::proxy::match_replace::MatchReplaceRules;
use crate::proxy::socks::{connect_upstream, Upstream};
use crate::proxy::tls::TlsManager;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CAPTURE_BODY: usize = 64 * 1024;
const CHUNK_TERMINAL: &[u8] = b"0\r\n\r\n";

const MAX_INTERCEPT_BODY: u64 = 2 * 1024 * 1024;

#[allow(clippy::large_enum_variant)]
pub enum ClientStream {
    Plain(TcpStream),
    Tls(tokio_rustls::server::TlsStream<TcpStream>),
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ClientStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            ClientStream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            ClientStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            ClientStream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ClientStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            ClientStream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ClientStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            ClientStream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub enum UpStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            UpStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            UpStream::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            UpStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            UpStream::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            UpStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            UpStream::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            UpStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            UpStream::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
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

pub(crate) async fn connect_server(
    upstream: &Arc<Upstream>,
    host: &str,
    port: u16,
    https: bool,
) -> Result<UpStream, String> {
    let tcp = connect_upstream(upstream, host, port)
        .await
        .map_err(|e| e.to_string())?;
    if !https {
        return Ok(UpStream::Plain(tcp));
    }
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("bad server name {host}: {e}"))?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS handshake with {host}:{port} failed: {e}"))?;
    Ok(UpStream::Tls(Box::new(tls)))
}

#[derive(Debug, Clone)]
pub struct Capture {
    pub method: String,
    pub url: String,
    pub host: String,
    pub status: u16,
    pub protocol: String,
    pub tls_enabled: bool,
    pub request_size: u64,
    pub response_size: u64,
    pub duration_ms: u64,
    pub request_head: String,
    pub response_head: String,
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_connection(
    client: TcpStream,
    client_addr: String,
    event_bus: EventBus,
    tls: Arc<TlsManager>,
    upstream: Arc<Upstream>,
    tls_intercept: bool,
    gate: Option<Arc<InterceptGate>>,
    match_replace: Option<MatchReplaceRules>,
) {
    event_bus.emit(ProxyEvent::ClientConnected {
        client_addr: client_addr.clone(),
    });

    let mut client = client;
    let mut buf = [0u8; 8192];
    let n = match client.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => {
            event_bus.emit(ProxyEvent::ConnectionClosed {
                reason: "no data".into(),
            });
            event_bus.emit(ProxyEvent::ClientDisconnected { client_addr });
            return;
        }
    };

    let first_line = String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("")
        .to_string();

    if first_line.starts_with("CONNECT") {
        handle_connect_tunnel(
            client,
            &first_line,
            event_bus.clone(),
            tls,
            upstream,
            tls_intercept,
            gate,
            match_replace,
        )
        .await;
    } else {
        let mut pending: Vec<u8> = buf[..n].to_vec();
        relay_loop(
            &mut ClientStream::Plain(client),
            &mut pending,
            event_bus.clone(),
            &upstream,
            "http",
            gate.as_ref(),
            match_replace.as_ref(),
        )
        .await;
    }

    event_bus.emit(ProxyEvent::ClientDisconnected { client_addr });
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_tunnel(
    mut client: TcpStream,
    connect_line: &str,
    event_bus: EventBus,
    tls: Arc<TlsManager>,
    upstream: Arc<Upstream>,
    tls_intercept: bool,
    gate: Option<Arc<InterceptGate>>,
    match_replace: Option<MatchReplaceRules>,
) {
    let parts: Vec<&str> = connect_line.split_whitespace().collect();
    if parts.len() < 2 {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return;
    }

    let target = parts[1].to_string();
    let (host, port) = split_host_port(&target);

    if !tls_intercept {
        match connect_upstream(&upstream, &host, port).await {
            Ok(up) => {
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = pipe_bidirectional(client, up).await;
            }
            Err(e) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                event_bus.emit(ProxyEvent::Error {
                    message: e.to_string(),
                });
            }
        }
        return;
    }

    let _ = client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await;

    let (tls_stream, alpn) = match tls.accept_tls_alpn(client, &host).await {
        Ok(x) => x,
        Err(e) => {
            event_bus.emit(ProxyEvent::Error {
                message: format!("TLS accept failed: {e}"),
            });
            return;
        }
    };
    event_bus.emit(ProxyEvent::TlsEstablished { host: host.clone() });

    if alpn.as_deref() == Some("h2") {
        crate::proxy::h2::serve(tls_stream, host, event_bus, upstream, gate).await;
        return;
    }

    let mut pending: Vec<u8> = Vec::new();
    relay_loop(
        &mut ClientStream::Tls(tls_stream),
        &mut pending,
        event_bus.clone(),
        &upstream,
        "https",
        gate.as_ref(),
        match_replace.as_ref(),
    )
    .await;
}

fn is_websocket_upgrade(head_raw: &str) -> bool {
    let low = head_raw.to_ascii_lowercase();
    low.contains("upgrade:") && low.contains("websocket")
}

async fn ws_relay(
    client: &mut ClientStream,
    up: &mut UpStream,
    url: &str,
    event_bus: &EventBus,
    seed: Vec<u8>,
) {
    let mut buf_c = [0u8; 16384];
    let mut buf_u = [0u8; 16384];
    let mut stream_c: Vec<u8> = Vec::new();
    let mut stream_u: Vec<u8> = seed;
    let mut cdone = false;
    let mut udone = false;
    if !stream_u.is_empty() {
        drain_frames(&mut stream_u, "server", url, event_bus);
    }
    while !cdone || !udone {
        tokio::select! {
            biased;
            r = up.read(&mut buf_u), if !udone => match r {
                Ok(0) | Err(_) => udone = true,
                Ok(n) => {
                    if client.write_all(&buf_u[..n]).await.is_err() {
                        return;
                    }
                    stream_u.extend_from_slice(&buf_u[..n]);
                    drain_frames(&mut stream_u, "server", url, event_bus);
                }
            },
            r = client.read(&mut buf_c), if !cdone => match r {
                Ok(0) | Err(_) => cdone = true,
                Ok(n) => {
                    if up.write_all(&buf_c[..n]).await.is_err() {
                        return;
                    }
                    stream_c.extend_from_slice(&buf_c[..n]);
                    drain_frames(&mut stream_c, "client", url, event_bus);
                }
            },
        }
    }
    event_bus.emit(ProxyEvent::ConnectionClosed {
        reason: "websocket closed".into(),
    });
}

fn drain_frames(buf: &mut Vec<u8>, direction: &'static str, url: &str, event_bus: &EventBus) {
    use crate::websocket::models::WsDirection;
    let connection_id = uuid::Uuid::new_v4();
    let dir = if direction == "client" {
        WsDirection::ClientToServer
    } else {
        WsDirection::ServerToClient
    };
    loop {
        if crate::websocket::client::frame_len(buf) == 0 {
            break;
        }
        let Some(frame) = crate::websocket::parser::parse_frame(buf, dir, connection_id) else {
            break;
        };
        let consumed = crate::websocket::client::frame_len(buf);
        buf.drain(..consumed);
        let preview = frame
            .payload_as_text()
            .map(|t| t.chars().take(200).collect::<String>())
            .unwrap_or_else(|| {
                let hex: Vec<String> = frame
                    .payload
                    .iter()
                    .take(16)
                    .map(|b| format!("{b:02x}"))
                    .collect();
                hex.join(" ")
            });
        event_bus.emit(ProxyEvent::WsFrameCaptured {
            url: url.to_string(),
            direction,
            opcode: frame.opcode.label().to_string(),
            length: frame.payload_length,
            preview,
        });
    }
}

async fn relay_loop(
    client: &mut ClientStream,
    pending: &mut Vec<u8>,
    event_bus: EventBus,
    upstream: &Arc<Upstream>,
    scheme: &str,
    gate: Option<&Arc<InterceptGate>>,
    match_replace: Option<&MatchReplaceRules>,
) {
    loop {
        let head = match read_request_head(client, pending).await {
            Some(h) => h,
            None => return,
        };
        let (meta, _header_len) = match parse_head(&head) {
            Some(x) => x,
            None => return,
        };

        let head: Vec<u8> = match match_replace
            .and_then(|mr| mr.apply_to_request_head(&String::from_utf8_lossy(&head)))
        {
            Some(rewritten) => {
                let bytes = rewritten.into_bytes();
                match parse_head(&bytes) {
                    Some((m, _))
                        if m.content_length == meta.content_length
                            && m.is_chunked == meta.is_chunked =>
                    {
                        bytes
                    }
                    _ => {
                        event_bus.emit(ProxyEvent::Error {
                            message: "A match/replace rule changed how the body is framed; the original request was sent.".into(),
                        });
                        head
                    }
                }
            }
            None => head,
        };

        let default_port: u16 = if scheme == "https" { 443 } else { 80 };

        let (host, port, path) = if let Ok(u) = url::Url::parse(&meta.path) {
            let h = u.host_str().unwrap_or("").to_string();
            let p = u.port().unwrap_or(default_port);
            let p = if p == 0 { default_port } else { p };
            (h, p, u[url::Position::BeforePath..].to_string())
        } else {
            match &meta.host {
                Some(h) => {
                    let (h, p) = split_host_port(h);
                    let port = if p == 0 { default_port } else { p };
                    (h, port, meta.path.clone())
                }
                None => {
                    let _ = client
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }
            }
        };
        if host.is_empty() {
            return;
        }
        let url = format!("{}://{}{}", scheme, host, path);

        let (head, prebuffered_body): (Vec<u8>, Option<Vec<u8>>) = match gate {
            Some(g) if g.enabled() => {
                let buffered: Option<Vec<u8>> = match meta.content_length {
                    Some(cl) if !meta.is_chunked && cl > 0 && cl <= MAX_INTERCEPT_BODY => {
                        match read_request_body_cl(client, pending, cl).await {
                            Some(b) => Some(b),
                            None => return,
                        }
                    }
                    _ => None,
                };
                let held_body = buffered.clone().unwrap_or_default();
                let editable = buffered.is_some();
                match g
                    .hold(&meta.method, &url, &head, &held_body, editable)
                    .await
                {
                    Decision::Drop => {
                        let _ = client
                            .write_all(b"HTTP/1.1 418 Dropped by Sentinel\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    Decision::Forward(edit) => {
                        let mut fh = match edit.as_ref().and_then(|e| e.head.as_deref()) {
                            Some(h) => normalize_head(h),
                            None => head.clone(),
                        };
                        match buffered {
                            Some(orig) => {
                                let fb = match edit.as_ref().and_then(|e| e.body.as_ref()) {
                                    Some(nb) => nb.clone().into_bytes(),
                                    None => orig,
                                };
                                fh = set_content_length(&fh, fb.len());
                                (fh, Some(fb))
                            }
                            None => {
                                if edit.as_ref().and_then(|e| e.head.as_ref()).is_some() {
                                    match parse_head(&fh) {
                                        Some((m, _))
                                            if m.content_length == meta.content_length
                                                && m.is_chunked == meta.is_chunked => {}
                                        _ => {
                                            event_bus.emit(ProxyEvent::Error {
                                                message: "Intercept edit changed how the body is framed; the original request was sent.".into(),
                                            });
                                            fh = head.clone();
                                        }
                                    }
                                }
                                (fh, None)
                            }
                        }
                    }
                }
            }
            _ => (head, None),
        };
        let started = Instant::now();

        let mut up = match connect_server(upstream, &host, port, scheme == "https").await {
            Ok(s) => s,
            Err(e) => {
                event_bus.emit(ProxyEvent::Error { message: e });
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
        };

        if up.write_all(&head).await.is_err() {
            return;
        }

        match &prebuffered_body {
            Some(b) => {
                if up.write_all(b).await.is_err() {
                    return;
                }
            }
            None => {
                if !forward_request_body(client, &mut up, &meta, pending).await {
                    return;
                }
            }
        }

        event_bus.emit(ProxyEvent::RequestReceived {
            method: meta.method.clone(),
            url: url.clone(),
            host: host.clone(),
        });

        let request_size = (head.len() as u64)
            + prebuffered_body
                .as_ref()
                .map(|b| b.len() as u64)
                .unwrap_or_else(|| meta.content_length.unwrap_or(0));

        let mut resp = Vec::new();
        let mut buf = [0u8; 16384];
        let header_end;
        loop {
            match up.read(&mut buf).await {
                Ok(0) => return,
                Ok(n) => {
                    resp.extend_from_slice(&buf[..n]);
                    if let Some(p) = find_header_end(&resp) {
                        header_end = p;
                        break;
                    }
                    if resp.len() > MAX_HEADER_BYTES {
                        return;
                    }
                }
                Err(_) => return,
            }
        }

        let resp_text = String::from_utf8_lossy(&resp);
        let resp_head_raw = resp_text[..header_end].to_string();
        let status_line = resp_text.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        let mut resp_cl: Option<u64> = None;
        let mut chunked = false;
        for line in resp_text.lines().skip(1) {
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                resp_cl = v.trim().parse().ok();
            } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                chunked = true;
            }
        }

        let mut rest = resp.split_off(header_end);
        if client.write_all(&resp).await.is_err() {
            return;
        }
        let mut response_size = resp.len() as u64;
        let mut body_capture: Vec<u8> = Vec::new();
        if !rest.is_empty() {
            if client.write_all(&rest).await.is_err() {
                return;
            }
            response_size += rest.len() as u64;
            let take = rest.len().min(MAX_CAPTURE_BODY);
            body_capture.extend_from_slice(&rest[..take]);
        }

        if status == 101 && is_websocket_upgrade(&meta.head_raw) {
            ws_relay(client, &mut up, &url, &event_bus, std::mem::take(&mut rest)).await;
            return;
        }

        if chunked {
            let mut scan_from = 0usize;
            loop {
                if let Some(pos) = find_chunk_terminal(&rest[scan_from.min(rest.len())..]) {
                    let term_end = scan_from + pos + CHUNK_TERMINAL.len();
                    let after = rest.split_off(term_end);
                    pending.extend_from_slice(&after);
                    break;
                }
                scan_from = rest.len().saturating_sub(CHUNK_TERMINAL.len() - 1);
                match up.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if client.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        response_size += n as u64;
                        if body_capture.len() < MAX_CAPTURE_BODY {
                            let take = n.min(MAX_CAPTURE_BODY - body_capture.len());
                            body_capture.extend_from_slice(&buf[..take]);
                        }
                        rest.extend_from_slice(&buf[..n]);
                    }
                }
            }
        } else if let Some(cl) = resp_cl {
            let mut remaining = cl.saturating_sub(rest.len() as u64);
            while remaining > 0 {
                match up.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let take = n.min(remaining as usize);
                        if client.write_all(&buf[..take]).await.is_err() {
                            return;
                        }
                        response_size += take as u64;
                        if body_capture.len() < MAX_CAPTURE_BODY {
                            let t2 = take.min(MAX_CAPTURE_BODY - body_capture.len());
                            body_capture.extend_from_slice(&buf[..t2]);
                        }
                        remaining -= take as u64;
                    }
                }
            }
        } else {
            loop {
                match up.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if client.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        response_size += n as u64;
                        if body_capture.len() < MAX_CAPTURE_BODY {
                            let take = n.min(MAX_CAPTURE_BODY - body_capture.len());
                            body_capture.extend_from_slice(&buf[..take]);
                        }
                    }
                }
            }
            if scheme == "http" {
                return;
            }
        }

        let via = match upstream.as_ref() {
            Upstream::Direct => "direct".to_string(),
            Upstream::Socks5 { addr, .. } => format!("socks5://{addr}"),
        };

        event_bus.emit(ProxyEvent::TransactionCaptured {
            method: meta.method.clone(),
            url,
            host: host.clone(),
            port,
            status,
            protocol: "HTTP/1.1".to_string(),
            tls_enabled: scheme == "https",
            request_size,
            response_size,
            duration_ms: started.elapsed().as_millis() as u64,
            request_body: meta.head_raw.clone(),
            response_body: format!(
                "{}\n{}",
                resp_head_raw,
                String::from_utf8_lossy(&body_capture)
            )
            .chars()
            .take(MAX_CAPTURE_BODY * 2)
            .collect(),
            via_upstream: via,
        });
    }
}

async fn forward_request_body(
    client: &mut ClientStream,
    up: &mut UpStream,
    meta: &ReqMeta,
    pending: &mut Vec<u8>,
) -> bool {
    let mut buf = [0u8; 16384];

    if meta.is_chunked {
        loop {
            if let Some(pos) = find_chunk_terminal(pending) {
                let after = pending.split_off(pos + CHUNK_TERMINAL.len());
                if up.write_all(pending).await.is_err() {
                    return false;
                }
                *pending = after;
                return true;
            }

            let keep_from = pending.len().saturating_sub(CHUNK_TERMINAL.len() - 1);
            let keep: Vec<u8> = pending.split_off(keep_from);
            if up.write_all(pending).await.is_err() {
                return false;
            }
            *pending = keep;
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
            }
        }
    }

    if let Some(cl) = meta.content_length {
        if cl == 0 {
            return true;
        }
        let mut remaining = cl;

        let take = pending.len().min(remaining as usize);
        if up.write_all(&pending[..take]).await.is_err() {
            return false;
        }
        remaining -= take as u64;
        let leftover: Vec<u8> = pending.split_off(take);
        *pending = leftover;

        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            match client.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    if up.write_all(&buf[..n]).await.is_err() {
                        return false;
                    }
                    remaining -= n as u64;
                }
            }
        }
        return true;
    }

    true
}

async fn read_request_body_cl(
    client: &mut ClientStream,
    pending: &mut Vec<u8>,
    cl: u64,
) -> Option<Vec<u8>> {
    let mut body = Vec::with_capacity(cl as usize);
    let take = pending.len().min(cl as usize);
    body.extend_from_slice(&pending[..take]);
    let leftover: Vec<u8> = pending.split_off(take);
    *pending = leftover;

    let mut buf = [0u8; 16384];
    while (body.len() as u64) < cl {
        let want = (cl - body.len() as u64).min(buf.len() as u64) as usize;
        match client.read(&mut buf[..want]).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    Some(body)
}

fn set_content_length(head: &[u8], len: usize) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let text = text.trim_end_matches(['\r', '\n']);
    let mut lines: Vec<String> = Vec::new();
    let mut seen_cl = false;
    for (i, line) in text.split("\r\n").enumerate() {
        if i == 0 {
            lines.push(line.to_string());
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("content-length:") {
            lines.push(format!("Content-Length: {len}"));
            seen_cl = true;
        } else if lower.starts_with("transfer-encoding:") {
        } else {
            lines.push(line.to_string());
        }
    }
    if !seen_cl {
        lines.push(format!("Content-Length: {len}"));
    }
    let mut out = lines.join("\r\n");
    out.push_str("\r\n\r\n");
    out.into_bytes()
}

#[derive(Clone, Debug, Default)]
struct ReqMeta {
    method: String,
    path: String,
    host: Option<String>,
    content_length: Option<u64>,
    head_raw: String,
    is_chunked: bool,
}

fn parse_head(data: &[u8]) -> Option<(ReqMeta, usize)> {
    let text = String::from_utf8_lossy(data);
    let end = text.find("\r\n\r\n")? + 4;
    let head = &text[..end];
    let mut lines = head.lines();
    let start = lines.next()?;

    let mut parts = start.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut meta = ReqMeta {
        method,
        path,
        head_raw: head.to_string(),
        ..Default::default()
    };

    for line in lines {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("host:") {
            meta.host = Some(v.trim().to_string());
        } else if let Some(v) = lower.strip_prefix("content-length:") {
            meta.content_length = v.trim().parse().ok();
        } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            meta.is_chunked = true;
        }
    }

    Some((meta, end))
}

async fn read_request_head(client: &mut ClientStream, pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        if let Some(pos) = find_header_end(pending) {
            return Some(pending.drain(..pos).collect());
        }
        if pending.len() > MAX_HEADER_BYTES {
            return None;
        }
        let mut buf = [0u8; 8192];
        let n = client.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        pending.extend_from_slice(&buf[..n]);
    }
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

fn find_chunk_terminal(data: &[u8]) -> Option<usize> {
    data.windows(CHUNK_TERMINAL.len())
        .position(|w| w == CHUNK_TERMINAL)
}

fn ends_with_terminal(data: &[u8]) -> bool {
    data.len() >= CHUNK_TERMINAL.len()
        && &data[data.len() - CHUNK_TERMINAL.len()..] == CHUNK_TERMINAL
}

async fn pipe_bidirectional(a: TcpStream, b: TcpStream) -> std::io::Result<()> {
    let (a_read, a_write) = a.into_split();
    let (b_read, b_write) = b.into_split();
    let t1 = tokio::spawn(async move {
        let mut r = a_read;
        let mut w = b_write;
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    });
    let t2 = tokio::spawn(async move {
        let mut r = b_read;
        let mut w = a_write;
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    });
    let _ = t1.await;
    let _ = t2.await;
    Ok(())
}

fn split_host_port(target: &str) -> (String, u16) {
    match target.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(|c| c == '[' || c == ']').to_string(),
            p.parse().unwrap_or(0),
        ),
        None => (target.trim_matches(|c| c == '[' || c == ']').to_string(), 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_content_length_replaces_existing() {
        let head = b"POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Length: 11\r\n\r\n";
        let out = set_content_length(head, 9);
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("Content-Length: 9"));
        assert!(!s.contains("Content-Length: 11"));
        assert!(s.ends_with("\r\n\r\n"));
        assert!(s.starts_with("POST /login HTTP/1.1\r\n"));
    }

    #[test]
    fn set_content_length_adds_when_absent_and_drops_chunked() {
        let head = b"POST /u HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n";
        let out = set_content_length(head, 4);
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("Content-Length: 4"));
        assert!(!s.to_ascii_lowercase().contains("transfer-encoding"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_websocket_through_the_proxy_is_relayed_and_captured() {
        use crate::websocket::models::WsOpcode;
        use crate::websocket::parser::build_frame;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::{TcpListener, TcpStream};

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(head.to_ascii_lowercase().contains("upgrade: websocket"));
            sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: zQ reforms invalid but ignored here\r\n\r\n").await.unwrap();

            sock.write_all(&build_frame(WsOpcode::Text, b"ws hello", true, false))
                .await
                .unwrap();

            let mut acc = Vec::new();
            loop {
                let mut chunk = [0u8; 4096];
                let n = sock.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&chunk[..n]);
                if acc.len() >= 12 {
                    sock.write_all(&build_frame(WsOpcode::Text, b"origin echo", true, false))
                        .await
                        .unwrap();
                    break;
                }
            }
        });

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let bus = EventBus::new(256);
        let bus2 = bus.clone();
        let upstream = Arc::new(Upstream::Direct);
        tokio::spawn(async move {
            let (client, _) = proxy.accept().await.unwrap();
            handle_connection(
                client,
                "test".into(),
                bus2,
                Arc::new(TlsManager::new(Arc::new(
                    crate::proxy::ca::CertificateAuthority::generate().unwrap(),
                ))),
                upstream,
                false,
                None,
                None,
            )
            .await;
        });

        let mut rx = bus.subscribe();

        let mut browser = TcpStream::connect(proxy_addr).await.unwrap();
        let handshake = format!(
            "GET ws://127.0.0.1:{origin_port}/socket HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        browser.write_all(handshake.as_bytes()).await.unwrap();

        let mut buf = vec![0u8; 8192];
        let n = browser.read(&mut buf).await.unwrap();
        let mut got: Vec<u8> = Vec::new();
        let head_len = match buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            Some(p) => p + 4,
            None => panic!("no head separator in the 101 response"),
        };
        let head = String::from_utf8_lossy(&buf[..head_len]).to_string();
        assert!(
            head.starts_with("HTTP/1.1 101"),
            "the handshake must pass through: {head}"
        );
        got.extend_from_slice(&buf[head_len..n]);

        while got.len() < 10 {
            let n = browser.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        let greeting = crate::websocket::parser::parse_frame(
            &got,
            crate::websocket::models::WsDirection::ServerToClient,
            uuid::Uuid::new_v4(),
        )
        .expect("the greeting frame must parse");
        assert_eq!(
            greeting.payload_as_text(),
            Some("ws hello"),
            "the relayed greeting must be intact"
        );

        browser
            .write_all(&build_frame(WsOpcode::Text, b"from client", true, true))
            .await
            .unwrap();

        let mut events: Vec<(String, String, String)> = Vec::new();
        for _ in 0..60 {
            if let Ok(ProxyEvent::WsFrameCaptured {
                direction,
                opcode,
                preview,
                ..
            }) = rx.try_recv()
            {
                events.push((direction.to_string(), opcode, preview));
            }
            if events.len() >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        assert!(
            events
                .iter()
                .any(|(d, _, p)| d == "server" && p.contains("ws hello")),
            "the server frame is captured: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|(d, _, p)| d == "client" && p.contains("from client")),
            "the client frame is captured: {events:?}"
        );
        origin_task.abort();
    }
}
