use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::oast::registry::OastRegistry;

pub struct DnsServer {
    registry: OastRegistry,
    shutdown: Option<watch::Sender<bool>>,
}

impl DnsServer {
    pub fn new(registry: OastRegistry) -> Self {
        Self {
            registry,
            shutdown: None,
        }
    }

    pub fn registry(&self) -> OastRegistry {
        self.registry.clone()
    }

    pub async fn start(&mut self, addr: &str) -> std::io::Result<SocketAddr> {
        let sock = Arc::new(UdpSocket::bind(addr).await?);
        let bound = sock.local_addr()?;
        let (tx, mut rx) = watch::channel(false);
        self.shutdown = Some(tx);
        let registry = self.registry.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                tokio::select! {
                    r = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = r else { continue };
                        let packet = &buf[..n];
                        if let Some((name, _end)) = parse_question_name(packet) {


                            registry.record("dns", &peer.to_string(), &name, &format!("DNS {name}"));
                            if let Some(resp) = build_empty_response(packet) {
                                let _ = sock.send_to(&resp, peer).await;
                            }
                        }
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

fn parse_question_name(packet: &[u8]) -> Option<(String, usize)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *packet.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }

        if len & 0xc0 != 0 {
            return None;
        }
        pos += 1;
        let end = pos.checked_add(len)?;
        let label = packet.get(pos..end)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos = end;
        if labels.len() > 127 {
            return None;
        }
    }

    let end = pos.checked_add(4)?;
    if end > packet.len() {
        return None;
    }
    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), end))
}

fn build_empty_response(query: &[u8]) -> Option<Vec<u8>> {
    let (_name, qend) = parse_question_name(query)?;
    let mut resp = query[..qend].to_vec();

    resp[2] |= 0x80;
    resp[3] = 0x00;

    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    Some(resp)
}

pub async fn start_local_dns(registry: OastRegistry) -> std::io::Result<SocketAddr> {
    let mut server = DnsServer::new(registry);
    let addr = server.start("127.0.0.1:0").await?;
    Box::leak(Box::new(Arc::new(server)));
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn query_for(name: &str) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        p
    }

    #[test]
    fn parses_the_queried_name() {
        let q = query_for("sabc123.oast.example");
        let (name, _) = parse_question_name(&q).unwrap();
        assert_eq!(name, "sabc123.oast.example");
    }

    #[test]
    fn rejects_a_short_packet() {
        assert!(parse_question_name(&[0u8; 4]).is_none());
    }

    #[test]
    fn response_is_flagged_as_answer() {
        let q = query_for("x.y");
        let r = build_empty_response(&q).unwrap();
        assert_eq!(r[0], 0x12);
        assert_eq!(r[1], 0x34);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(&r[6..8], &[0, 0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dns_lookup_of_a_minted_host_is_observed() {
        let registry = OastRegistry::new("oast.example");
        let addr = start_local_dns(registry.clone()).await.unwrap();
        let handle = registry.mint();
        assert!(!handle.observed());

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&query_for(&handle.host), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let _ = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf)).await;

        for _ in 0..50 {
            if handle.observed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(handle.observed(), "the DNS interaction was not recorded");
        let seen = registry.interactions(&handle.token);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].protocol, "dns");
    }
}
