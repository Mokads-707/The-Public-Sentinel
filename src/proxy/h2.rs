use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::proxy::events::{EventBus, ProxyEvent};
use crate::proxy::socks::Upstream;

const MAX_BODY: usize = 16 * 1024 * 1024;

const HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
];

fn is_hop(name: &str) -> bool {
    HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

pub async fn serve(
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    host: String,
    event_bus: EventBus,
    upstream: Arc<Upstream>,
    gate: Option<Arc<crate::proxy::intercept_gate::InterceptGate>>,
) {
    serve_inner(stream, "https", host, event_bus, upstream, gate).await
}

async fn serve_inner<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    stream: S,
    scheme: &'static str,
    host: String,
    event_bus: EventBus,
    upstream: Arc<Upstream>,
    gate: Option<Arc<crate::proxy::intercept_gate::InterceptGate>>,
) {
    let mut conn = match h2::server::handshake(stream).await {
        Ok(c) => c,
        Err(e) => {
            event_bus.emit(ProxyEvent::Error {
                message: format!("h2 handshake: {e}"),
            });
            return;
        }
    };
    while let Some(accepted) = conn.accept().await {
        let (request, respond) = match accepted {
            Ok(x) => x,
            Err(e) => {
                event_bus.emit(ProxyEvent::Error {
                    message: format!("h2 stream: {e}"),
                });
                break;
            }
        };
        tokio::spawn(handle_stream(
            request,
            respond,
            scheme,
            host.clone(),
            event_bus.clone(),
            upstream.clone(),
            gate.clone(),
        ));
    }
}

async fn handle_stream(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    scheme: &'static str,
    sni_host: String,
    event_bus: EventBus,
    upstream: Arc<Upstream>,
    gate: Option<Arc<crate::proxy::intercept_gate::InterceptGate>>,
) {
    let started = Instant::now();
    let (parts, mut body) = request.into_parts();

    let mut method = parts.method.as_str().to_string();

    let authority = parts
        .uri
        .authority()
        .map(|a| a.to_string())
        .or_else(|| {
            parts
                .headers
                .get("host")
                .and_then(|h| h.to_str().ok().map(|s| s.to_string()))
        })
        .unwrap_or_else(|| sni_host.clone());
    let mut path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut url = format!("{scheme}://{authority}{path}");
    let mut headers: Vec<(String, String)> = Vec::new();
    for (name, value) in parts.headers.iter() {
        let Ok(v) = value.to_str() else { continue };
        if is_hop(name.as_str()) {
            continue;
        }
        headers.push((name.as_str().to_string(), v.to_string()));
    }

    let mut request_body: Vec<u8> = Vec::new();
    while let Some(chunk) = body.data().await {
        match chunk {
            Ok(bytes) => {
                if request_body.len() + bytes.len() > MAX_BODY {
                    event_bus.emit(ProxyEvent::Error {
                        message: "h2 request body too large".into(),
                    });
                    let _ = respond.send_response(
                        http::Response::builder().status(413).body(()).unwrap(),
                        true,
                    );
                    return;
                }
                let _ = body.flow_control().release_capacity(bytes.len());
                request_body.extend_from_slice(&bytes);
            }
            Err(e) => {
                event_bus.emit(ProxyEvent::Error {
                    message: format!("h2 body read: {e}"),
                });
                return;
            }
        }
    }

    if let Some(gate) = gate.as_ref().filter(|g| g.enabled()) {
        let head_raw = synthesize_head(&method, &path, &headers);
        let editable = std::str::from_utf8(&request_body).is_ok();
        let held_body = if editable {
            request_body.clone()
        } else {
            Vec::new()
        };
        match gate
            .hold(&method, &url, &head_raw, &held_body, editable)
            .await
        {
            crate::proxy::intercept_gate::Decision::Drop => {
                let response = http::Response::builder()
                    .status(418)
                    .header("content-length", "0")
                    .body(())
                    .unwrap();
                let _ = respond.send_response(response, true);
                return;
            }
            crate::proxy::intercept_gate::Decision::Forward(edit) => {
                if let Some(edit) = edit {
                    if let Some(new_head) = edit.head.as_deref() {
                        match parse_edited_head(new_head) {
                            Some((m, p, hs)) => {
                                method = m;
                                path = p;
                                headers = hs;
                                url = format!("{scheme}://{authority}{path}");
                            }
                            None => {
                                event_bus.emit(ProxyEvent::Error {
                                    message: "An intercept edit made the h2 head unparseable; the original request was sent.".into(),
                                });
                            }
                        }
                    }
                    if let Some(new_body) = edit.body.as_ref() {
                        request_body = new_body.clone().into_bytes();
                    }
                }
            }
        }
    }

    let outcome = roundtrip(
        &method,
        scheme,
        &authority,
        &path,
        &headers,
        &request_body,
        &upstream,
    )
    .await;
    let (status, response_headers, response_body) = match outcome {
        Ok(x) => x,
        Err(e) => {
            event_bus.emit(ProxyEvent::Error { message: e });
            let response = http::Response::builder().status(502).body(()).unwrap();
            let _ = respond.send_response(response, true);
            return;
        }
    };

    let mut builder = http::Response::builder()
        .status(http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::OK));
    for (name, value) in &response_headers {
        if is_hop(name) || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            name.parse::<http::HeaderName>(),
            value.parse::<http::HeaderValue>(),
        ) {
            builder = builder.header(n, v);
        }
    }
    builder = builder.header("content-length", response_body.len());
    let response = match builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            event_bus.emit(ProxyEvent::Error {
                message: format!("h2 response build: {e}"),
            });
            return;
        }
    };
    match respond.send_response(response, false) {
        Ok(mut send) => {
            if send
                .send_data(bytes::Bytes::from(response_body.clone()), true)
                .is_err()
            {
                return;
            }
        }
        Err(e) => {
            event_bus.emit(ProxyEvent::Error {
                message: format!("h2 send response: {e}"),
            });
            return;
        }
    }

    let mut req_head = format!("{method} {path} HTTP/2\r\n");
    for (n, v) in &headers {
        req_head.push_str(&format!("{n}: {v}\r\n"));
    }
    req_head.push_str("\r\n");
    let mut resp_head = format!("HTTP/2 {status}\r\n");
    for (n, v) in &response_headers {
        resp_head.push_str(&format!("{n}: {v}\r\n"));
    }
    resp_head.push_str("\r\n");
    let response_text = format!(
        "{resp_head}{}",
        String::from_utf8_lossy(&response_body[..response_body.len().min(256 * 1024)])
    )
    .chars()
    .take(512 * 1024)
    .collect::<String>();

    event_bus.emit(ProxyEvent::TransactionCaptured {
        method,
        url,
        host: authority.clone(),
        port: if scheme == "https" { 443 } else { 80 },
        status,
        protocol: "HTTP/2".into(),
        tls_enabled: scheme == "https",
        request_size: (req_head.len() + request_body.len()) as u64,
        response_size: response_body.len() as u64,
        duration_ms: started.elapsed().as_millis() as u64,
        request_body: req_head,
        response_body: response_text,
        via_upstream: match &*upstream {
            Upstream::Direct => "direct".into(),
            Upstream::Socks5 { addr, .. } => format!("socks5://{addr}"),
        },
    });
}

async fn roundtrip(
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    upstream: &Arc<Upstream>,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let https = scheme == "https";
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (
            h.to_string(),
            p.parse::<u16>().unwrap_or(if https { 443 } else { 80 }),
        ),
        _ => (authority.to_string(), if https { 443 } else { 80 }),
    };

    let mut sock = crate::proxy::connection::connect_server(upstream, &host, port, https).await?;
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
    for (name, value) in headers {
        if is_hop(name)
            || name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    sock.write_all(head.as_bytes())
        .await
        .map_err(|e| format!("origin write: {e}"))?;
    sock.write_all(body)
        .await
        .map_err(|e| format!("origin write: {e}"))?;
    sock.flush()
        .await
        .map_err(|e| format!("origin flush: {e}"))?;

    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let n = sock
            .read(&mut chunk)
            .await
            .map_err(|e| format!("origin read: {e}"))?;
        if n == 0 {
            return Err("origin closed before responding".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > MAX_BODY {
            return Err("origin response head too large".into());
        }
    };
    let head_text = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad origin response: {status_line}"))?;
    let mut response_headers: Vec<(String, String)> = Vec::new();
    let mut chunked = false;
    for line in lines {
        if let Some((n, v)) = line.split_once(':') {
            let (n, v) = (n.trim().to_string(), v.trim().to_string());
            if n.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            response_headers.push((n, v));
        }
    }

    let content_length = response_headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());
    let mut rest = buf.split_off(head_end);
    let mut body_out: Vec<u8> = Vec::new();
    if chunked {
        loop {
            while let Some(p) = find_seq(&rest, b"\r\n") {
                let size_line = String::from_utf8_lossy(&rest[..p]).to_string();
                let size_text = size_line.split(';').next().unwrap_or("").trim().to_string();
                let size = usize::from_str_radix(&size_text, 16)
                    .map_err(|_| "bad chunk size".to_string())?;
                if size == 0 {
                    return Ok((status, response_headers, body_out));
                }
                if rest.len() < p + 2 + size + 2 {
                    break;
                }
                body_out.extend_from_slice(&rest[p + 2..p + 2 + size]);
                rest.drain(..p + 2 + size + 2);
            }
            let n = sock
                .read(&mut chunk)
                .await
                .map_err(|e| format!("origin read: {e}"))?;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&chunk[..n]);
        }
    } else if let Some(len) = content_length {
        body_out = rest;
        while body_out.len() < len {
            let n = sock
                .read(&mut chunk)
                .await
                .map_err(|e| format!("origin read: {e}"))?;
            if n == 0 {
                break;
            }
            body_out.extend_from_slice(&chunk[..n]);
        }
        body_out.truncate(len);
    } else {
        body_out = rest;
        loop {
            let n = sock
                .read(&mut chunk)
                .await
                .map_err(|e| format!("origin read: {e}"))?;
            if n == 0 {
                break;
            }
            body_out.extend_from_slice(&chunk[..n]);
        }
    }
    Ok((status, response_headers, body_out))
}

fn find_seq(buf: &[u8], seq: &[u8]) -> Option<usize> {
    if seq.len() > buf.len() {
        return None;
    }
    (0..=buf.len() - seq.len()).find(|i| &buf[*i..*i + seq.len()] == seq)
}

fn synthesize_head(method: &str, path: &str, headers: &[(String, String)]) -> Vec<u8> {
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    for (n, v) in headers {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

type EditedHead = (String, String, Vec<(String, String)>);

fn parse_edited_head(raw: &str) -> Option<EditedHead> {
    let mut lines = raw
        .trim_end_matches(['\r', '\n'])
        .split("\r\n")
        .flat_map(|l| l.split('\n'));
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_uppercase();
    let target = parts.next()?;

    let path = if target.starts_with("http://") || target.starts_with("https://") {
        let u = url::Url::parse(target).ok()?;
        u[url::Position::BeforePath..].to_string()
    } else {
        target.to_string()
    };
    let mut headers = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let (n, v) = line.split_once(':')?;
        headers.push((n.trim().to_string(), v.trim().to_string()));
    }
    Some((method, path, headers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    async fn origin(responses: Vec<Vec<u8>>) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            for resp in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                sock.write_all(&resp).await.unwrap();
                sock.flush().await.unwrap();

                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        });
        (port, task)
    }

    async fn wait_for(
        rx: &mut tokio::sync::broadcast::Receiver<ProxyEvent>,
        protocol: &str,
    ) -> Option<ProxyEvent> {
        for _ in 0..50 {
            if let Ok(ev) = rx.try_recv() {
                if let ProxyEvent::TransactionCaptured { protocol: p, .. } = &ev {
                    if p == protocol {
                        return Some(ev);
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        None
    }

    #[tokio::test]
    async fn roundtrip_reads_a_content_length_body() {
        let text = "hello from the origin";
        let (port, task) = origin(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        )
        .into_bytes()])
        .await;
        let upstream = Arc::new(Upstream::Direct);
        let (status, headers, body) = roundtrip(
            "GET",
            "http",
            &format!("127.0.0.1:{port}"),
            "/index.html",
            &[("User-Agent".into(), "test".into())],
            b"",
            &upstream,
        )
        .await
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, text.as_bytes());
        assert!(headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("content-type")));
        task.abort();
    }

    #[tokio::test]
    async fn roundtrip_decodes_a_chunked_body() {
        let (port, task) = origin(vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec()]).await;
        let upstream = Arc::new(Upstream::Direct);
        let (_, _, body) = roundtrip(
            "GET",
            "http",
            &format!("127.0.0.1:{port}"),
            "/",
            &[],
            b"",
            &upstream,
        )
        .await
        .unwrap();
        assert_eq!(body, b"hello world");
        task.abort();
    }

    #[tokio::test]
    async fn an_h2_client_gets_the_origin_response_and_the_event_fires() {
        let text = "h2 through the proxy";
        let (origin_port, origin_task) = origin(vec![format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        )
        .into_bytes()])
        .await;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bus = EventBus::new(64);
        let up = Arc::new(Upstream::Direct);
        let bus2 = bus.clone();
        let spawner = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();

            serve_inner(stream, "http", "example.test".into(), bus2, up, None).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut rx = bus.subscribe();
        let mut client = client.ready().await.unwrap();
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("http://127.0.0.1:{origin_port}/page"))
            .header("user-agent", "h2-test")
            .body(())
            .unwrap();
        let (resp, _) = client.send_request(req, true).unwrap();
        let (parts, mut body) = resp.await.unwrap().into_parts();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            out.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        assert_eq!(parts.status.as_u16(), 200);
        assert_eq!(out, text.as_bytes());
        drop(client);
        spawner.abort();
        origin_task.abort();

        let ev = wait_for(&mut rx, "HTTP/2").await;
        assert!(
            ev.is_some(),
            "a TransactionCaptured with protocol HTTP/2 must be emitted"
        );
        if let Some(ProxyEvent::TransactionCaptured { url, status, .. }) = ev {
            assert_eq!(status, 200);
            assert!(url.contains(&format!("127.0.0.1:{origin_port}")));
        }
    }

    #[tokio::test]
    async fn a_dead_origin_answers_502() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = listener.local_addr().unwrap().port();
        drop(listener);
        let upstream = Arc::new(Upstream::Direct);
        let out = roundtrip(
            "GET",
            "http",
            &format!("127.0.0.1:{dead_port}"),
            "/",
            &[],
            b"",
            &upstream,
        )
        .await;
        assert!(
            out.is_err(),
            "an unreachable origin must surface as an error, which the h2 handler turns into 502"
        );
    }

    #[tokio::test]
    async fn intercept_holds_and_edits_h2_streams() {
        use crate::proxy::intercept_gate::{Decision, Edit, InterceptGate};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let echoed = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let body = format!("origin saw: {echoed}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bus = EventBus::new(64);
        let up = Arc::new(Upstream::Direct);
        let bus2 = bus.clone();
        let gate = Arc::new(InterceptGate::new(std::time::Duration::from_secs(5)));
        gate.set_enabled(true);
        let g2 = gate.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_inner(stream, "http", "example.test".into(), bus2, up, Some(g2)).await;
        });

        let decider = tokio::spawn(async move {
            loop {
                let held = gate.queue();
                if let Some(h) = held.first() {
                    let new_head = h.raw_head.replace("/original", "/edited");
                    let _ = gate.decide(
                        h.id,
                        Decision::Forward(Some(Edit {
                            head: Some(new_head),
                            body: Some("edited body".into()),
                        })),
                    );
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            }
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut client = client.ready().await.unwrap();

        let req = http::Request::builder()
            .method("POST")
            .uri(format!("http://127.0.0.1:{origin_port}/original"))
            .body(())
            .unwrap();
        let (resp, mut stream) = client.send_request(req, false).unwrap();
        stream
            .send_data(bytes::Bytes::from_static(b"original body"), true)
            .unwrap();
        let (parts, mut body) = resp.await.unwrap().into_parts();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            out.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        assert_eq!(parts.status.as_u16(), 200);
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(
            text.contains("edited body"),
            "the edited body reached the origin: {text}"
        );

        decider.abort();
    }

    #[test]
    fn parse_edited_head_round_trips_and_folds_absolute_urls() {
        let (m, p, hs) =
            parse_edited_head("PUT /new HTTP/1.1\r\nX-A: 1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(m, "PUT");
        assert_eq!(p, "/new");
        assert!(hs.iter().any(|(n, v)| n == "X-A" && v == "1"));

        let (_, p2, _) =
            parse_edited_head("GET https://other.test/path?q=1 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(p2, "/path?q=1");

        assert!(parse_edited_head("").is_none());
        assert!(
            parse_edited_head("GET").is_none(),
            "a request line with no target is rejected"
        );
        assert!(
            parse_edited_head("GET / HTTP/1.1\r\nno-colon-line\r\n").is_none(),
            "a malformed header is rejected"
        );
    }
}
