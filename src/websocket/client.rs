use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::websocket::models::{WsConnection, WsDirection, WsFrame, WsHandshake, WsOpcode};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HEAD: usize = 64 * 1024;

trait WsStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> WsStream for T {}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let ml = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&ml.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn b64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn expected_accept(key: &str) -> String {
    b64(&sha1(format!("{key}{GUID}").as_bytes()))
}

#[derive(Debug)]
pub struct WsSession {
    pub connection_id: Uuid,
    pub url: String,
    pub handshake: WsHandshake,

    pub inbound: Arc<tokio::sync::Mutex<Vec<WsFrame>>>,

    pub outbound: mpsc::UnboundedSender<Vec<u8>>,

    pub closed: Arc<std::sync::atomic::AtomicBool>,
}

pub async fn connect(url: &str, extra_headers: &[(String, String)]) -> Result<WsSession, String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("bad url: {e}"))?;
    let (tls, default_port) = match parsed.scheme() {
        "ws" => (false, 80u16),
        "wss" => (true, 443u16),
        other => return Err(format!("unsupported scheme '{other}': use ws:// or wss://")),
    };
    let host = parsed.host_str().ok_or("url has no host")?.to_string();
    let port = parsed.port().unwrap_or(default_port);
    let path = parsed[url::Position::BeforePath..].to_string();
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };

    let key = b64(&{
        let mut k = [0u8; 16];
        use rand::Rng as _;
        rand::thread_rng().fill(&mut k);
        k
    });

    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (name, value) in extra_headers {
        if name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("sec-websocket-key")
            || name.eq_ignore_ascii_case("sec-websocket-version")
        {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");

    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;
    let socket: Box<dyn WsStream> = if tls {
        Box::new(
            tls_connector()?
                .connect(tls_name(&host)?, tcp)
                .await
                .map_err(|e| format!("tls: {e}"))?,
        )
    } else {
        Box::new(tcp)
    };
    let (mut reader, mut writer) = tokio::io::split(socket);

    writer
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("send handshake: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush handshake: {e}"))?;

    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if buf.len() > MAX_HEAD {
            return Err("handshake response too large".into());
        }
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read handshake: {e}"))?;
        if n == 0 {
            return Err("connection closed before the handshake completed".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = find_head_end(&buf) {
            break p;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("not an HTTP response: {status_line}"))?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((n, v)) = line.split_once(':') {
            headers.push((n.trim().to_string(), v.trim().to_string()));
        }
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.to_string())
    };

    if status != 101 {
        return Err(format!(
            "handshake refused: HTTP {status} {}",
            status_line.splitn(3, ' ').nth(2).unwrap_or("")
        ));
    }
    let upgrade_ok = header("upgrade")
        .map(|v| v.to_ascii_lowercase().contains("websocket"))
        .unwrap_or(false);
    if !upgrade_ok {
        return Err("handshake refused: missing Upgrade: websocket".into());
    }
    let accept =
        header("sec-websocket-accept").ok_or("handshake refused: missing Sec-WebSocket-Accept")?;
    if accept != expected_accept(&key) {
        return Err("handshake refused: Sec-WebSocket-Accept does not match the key".into());
    }

    let connection = WsConnection::new(url);
    let connection_id = connection.id;
    let mut handshake = WsHandshake::new(connection_id, "GET", url);
    handshake.request_headers = vec![
        ("Host".into(), format!("{host}:{port}")),
        ("Upgrade".into(), "websocket".into()),
        ("Sec-WebSocket-Key".into(), key.clone()),
        ("Sec-WebSocket-Version".into(), "13".into()),
    ]
    .into_iter()
    .chain(extra_headers.iter().cloned())
    .collect();
    handshake.response_status = Some(status);
    handshake.response_headers = headers.clone();
    handshake.subprotocol = header("sec-websocket-protocol");
    handshake.extensions = header("sec-websocket-extensions")
        .map(|e| vec![e])
        .unwrap_or_default();

    let inbound: Arc<tokio::sync::Mutex<Vec<WsFrame>>> =
        Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let write_task = tokio::spawn(async move {
        while let Some(bytes) = out_rx.recv().await {
            if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
    });

    let closed_reader = closed.clone();
    let inbound_reader = inbound.clone();
    let rest = buf.split_off(head_end);
    let read_task = tokio::spawn(async move {
        let mut buf: Vec<u8> = rest;
        loop {
            while let Some(frame) = crate::websocket::parser::parse_frame(
                &buf,
                WsDirection::ServerToClient,
                connection_id,
            ) {
                let consumed = frame_len(&buf);
                buf.drain(..consumed);
                let is_close = frame.opcode == WsOpcode::Close;
                inbound_reader.lock().await.push(frame);
                if is_close {
                    closed_reader.store(true, std::sync::atomic::Ordering::SeqCst);
                    return;
                }
            }
            let mut chunk = [0u8; 4096];
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        closed_reader.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    std::mem::forget((write_task, read_task));

    Ok(WsSession {
        connection_id,
        url: url.to_string(),
        handshake,
        inbound,
        outbound: out_tx,
        closed,
    })
}

pub(crate) fn frame_len(buf: &[u8]) -> usize {
    if buf.len() < 2 {
        return 0;
    }
    let mut len = (buf[1] & 0x7F) as usize;
    let mut offset = 2;
    if len == 126 {
        if buf.len() < 4 {
            return 0;
        }
        len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        offset = 4;
    } else if len == 127 {
        if buf.len() < 10 {
            return 0;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[2..10]);
        len = u64::from_be_bytes(b) as usize;
        offset = 10;
    }
    if (buf[1] & 0x80) != 0 {
        offset += 4;
    }
    (offset + len).min(buf.len())
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    if let Some(first) = loaded.errors.first() {
        return Err(format!("system certificates: {first}"));
    }
    for cert in &loaded.certs {
        let _ = roots.add(cert.clone());
    }
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

fn tls_name(host: &str) -> Result<tokio_rustls::rustls::pki_types::ServerName<'static>, String> {
    tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("bad host name: {e}"))
}

pub fn text_bytes(payload: &str) -> Vec<u8> {
    crate::websocket::parser::build_frame(WsOpcode::Text, payload.as_bytes(), true, true)
}

pub fn binary_bytes(payload: &[u8]) -> Vec<u8> {
    crate::websocket::parser::build_frame(WsOpcode::Binary, payload, true, true)
}

pub fn close_bytes(code: u16) -> Vec<u8> {
    crate::websocket::parser::build_frame(WsOpcode::Close, &code.to_be_bytes(), true, true)
}

pub fn ping_bytes() -> Vec<u8> {
    crate::websocket::parser::build_frame(WsOpcode::Ping, b"sentinel", true, true)
}

impl WsSession {
    #[cfg(test)]
    fn handshake_cookies(&self) -> usize {
        self.handshake
            .request_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn ws_server(accept_ok: bool) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let key = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string())
                .unwrap();
            let accept = if accept_ok {
                expected_accept(&key)
            } else {
                "AAAAnotvalidAAAA==".to_string()
            };
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
            if !accept_ok {
                return;
            }

            sock.write_all(&crate::websocket::parser::build_frame(
                WsOpcode::Text,
                b"hello",
                true,
                false,
            ))
            .await
            .unwrap();

            let mut acc: Vec<u8> = Vec::new();
            loop {
                let mut chunk = [0u8; 4096];
                match sock.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => acc.extend_from_slice(&chunk[..n]),
                }
                while let Some(frame) = crate::websocket::parser::parse_frame(
                    &acc,
                    WsDirection::ClientToServer,
                    Uuid::new_v4(),
                ) {
                    let consumed = frame_len(&acc);
                    acc.drain(..consumed);
                    match frame.opcode {
                        WsOpcode::Close => {
                            let _ = sock
                                .write_all(&crate::websocket::parser::build_frame(
                                    WsOpcode::Close,
                                    &frame.payload,
                                    true,
                                    false,
                                ))
                                .await;
                            return;
                        }
                        WsOpcode::Ping => {
                            let _ = sock
                                .write_all(&crate::websocket::parser::build_frame(
                                    WsOpcode::Pong,
                                    &frame.payload,
                                    true,
                                    false,
                                ))
                                .await;
                        }
                        WsOpcode::Text => {
                            let echo = format!("echo: {}", String::from_utf8_lossy(&frame.payload));
                            sock.write_all(&crate::websocket::parser::build_frame(
                                WsOpcode::Text,
                                echo.as_bytes(),
                                true,
                                false,
                            ))
                            .await
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            }
        });
        (port, task)
    }

    async fn wait_until(f: impl Fn() -> bool) -> bool {
        for _ in 0..100 {
            if f() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn connect_greeting_send_and_echo_close() {
        let (port, server) = ws_server(true).await;
        let url = format!("ws://127.0.0.1:{port}/chat?room=1");
        let session = connect(&url, &[("Cookie".into(), "sid=abc".into())])
            .await
            .unwrap();
        assert_eq!(session.handshake.response_status, Some(101));
        assert_eq!(session.handshake_cookies(), 1);

        let saw_hello = wait_until(|| {
            session
                .inbound
                .try_lock()
                .map(|f| f.iter().any(|x| x.payload_as_text() == Some("hello")))
                .unwrap_or(false)
        })
        .await;
        assert!(
            saw_hello,
            "the server's greeting must arrive in the inbound log"
        );

        session.outbound.send(text_bytes("ping-1")).unwrap();
        let echoed = wait_until(|| {
            session
                .inbound
                .try_lock()
                .map(|f| {
                    f.iter().any(|x| {
                        x.payload_as_text()
                            .map(|t| t == "echo: ping-1")
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        })
        .await;
        assert!(echoed, "the echo must come back");

        assert!(session
            .handshake
            .request_headers
            .iter()
            .any(|(n, v)| n == "Cookie" && v == "sid=abc"));

        session.outbound.send(close_bytes(1000)).unwrap();
        let closed = wait_until(|| session.closed.load(std::sync::atomic::Ordering::SeqCst)).await;
        assert!(closed, "close must end the session");
        server.abort();
    }

    #[tokio::test]
    async fn a_wrong_accept_is_rejected() {
        let (port, server) = ws_server(false).await;
        let err = connect(&format!("ws://127.0.0.1:{port}/"), &[])
            .await
            .unwrap_err();
        assert!(
            err.contains("Accept"),
            "a bad accept must be named in the error: {err}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn bad_schemes_and_hosts_are_rejected() {
        assert!(connect("https://x.invalid/", &[])
            .await
            .unwrap_err()
            .contains("unsupported scheme"));
        assert!(connect("not a url", &[])
            .await
            .unwrap_err()
            .contains("bad url"));
        assert!(connect("ws://127.0.0.1:1/", &[])
            .await
            .unwrap_err()
            .contains("connect"));
    }

    #[test]
    fn sha1_matches_the_standard_vectors() {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );

        assert_eq!(
            b64(&sha1(
                b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            )),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn frame_len_handles_all_length_forms() {
        assert_eq!(frame_len(&[0x81, 0x05, 1, 2, 3, 4, 5]), 7);
        assert_eq!(
            frame_len(&[0x81, 0x80, 1, 2, 3, 4]),
            6,
            "masked zero-length frame is complete"
        );
        assert_eq!(
            frame_len(&[0x81, 0xFE, 0, 4, 1, 2, 3, 4, 5, 6, 7, 8]),
            4 + 8,
            "16-bit length"
        );
        assert_eq!(frame_len(&[]), 0);
    }
}
