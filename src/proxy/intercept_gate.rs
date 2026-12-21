use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct HeldRequest {
    pub id: Uuid,
    pub method: String,
    pub url: String,

    pub raw_head: String,

    pub raw_body: String,

    pub body_editable: bool,
    pub held_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Edit {
    pub head: Option<String>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Forward(Option<Edit>),

    Drop,
}

struct Held {
    info: HeldRequest,
    tx: oneshot::Sender<Decision>,
}

pub struct InterceptGate {
    enabled: AtomicBool,
    held: Mutex<Vec<Held>>,
    events: broadcast::Sender<HeldRequest>,
    hold_timeout: Duration,
}

impl std::fmt::Debug for InterceptGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterceptGate")
            .field("enabled", &self.enabled())
            .field("held", &self.held.lock().map(|h| h.len()).unwrap_or(0))
            .finish()
    }
}

impl Default for InterceptGate {
    fn default() -> Self {
        Self::new(Duration::from_secs(600))
    }
}

impl InterceptGate {
    pub fn new(hold_timeout: Duration) -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            enabled: AtomicBool::new(false),
            held: Mutex::new(Vec::new()),
            events,
            hold_timeout,
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::SeqCst);
        if !on {
            let drained: Vec<Held> = std::mem::take(&mut *self.held.lock().unwrap());
            for h in drained {
                let _ = h.tx.send(Decision::Forward(None));
            }
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<HeldRequest> {
        self.events.subscribe()
    }

    pub fn queue(&self) -> Vec<HeldRequest> {
        self.held
            .lock()
            .unwrap()
            .iter()
            .map(|h| h.info.clone())
            .collect()
    }

    pub fn decide(&self, id: Uuid, decision: Decision) -> Result<(), String> {
        let mut held = self.held.lock().unwrap();
        let pos = held
            .iter()
            .position(|h| h.info.id == id)
            .ok_or("That request is no longer held.")?;
        let h = held.remove(pos);
        h.tx.send(decision)
            .map_err(|_| "The client already closed this connection.".to_string())
    }

    pub async fn hold(
        &self,
        method: &str,
        url: &str,
        raw_head: &[u8],
        raw_body: &[u8],
        body_editable: bool,
    ) -> Decision {
        if !self.enabled() {
            return Decision::Forward(None);
        }
        let (tx, rx) = oneshot::channel();
        let info = HeldRequest {
            id: Uuid::new_v4(),
            method: method.to_string(),
            url: url.to_string(),
            raw_head: String::from_utf8_lossy(raw_head).to_string(),
            raw_body: String::from_utf8_lossy(raw_body).to_string(),
            body_editable,
            held_at: chrono::Utc::now(),
        };
        let id = info.id;
        self.held.lock().unwrap().push(Held {
            info: info.clone(),
            tx,
        });
        let _ = self.events.send(info);
        match tokio::time::timeout(self.hold_timeout, rx).await {
            Ok(Ok(d)) => d,
            _ => {
                self.held.lock().unwrap().retain(|h| h.info.id != id);
                Decision::Forward(None)
            }
        }
    }
}

pub fn normalize_head(edited: &str) -> Vec<u8> {
    let unified = edited.replace("\r\n", "\n");
    let trimmed = unified.trim_end_matches('\n');
    let mut out = trimmed.replace('\n', "\r\n");
    out.push_str("\r\n\r\n");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn off_by_default_and_passes_through() {
        let g = InterceptGate::default();
        assert_eq!(
            g.hold(
                "GET",
                "http://a.test/",
                b"GET / HTTP/1.1\r\n\r\n",
                b"",
                false
            )
            .await,
            Decision::Forward(None)
        );
    }

    #[tokio::test]
    async fn held_request_waits_for_the_tester() {
        let g = Arc::new(InterceptGate::default());
        g.set_enabled(true);
        let g2 = g.clone();
        let task = tokio::spawn(async move {
            g2.hold(
                "GET",
                "http://a.test/x",
                b"GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n",
                b"",
                false,
            )
            .await
        });
        let mut tries = 0;
        while g.queue().is_empty() && tries < 100 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            tries += 1;
        }
        let held = g.queue();
        assert_eq!(held.len(), 1);
        let edit = Edit {
            head: Some("GET /y HTTP/1.1\r\nHost: a.test\r\n\r\n".into()),
            body: None,
        };
        g.decide(held[0].id, Decision::Forward(Some(edit.clone())))
            .unwrap();
        assert_eq!(task.await.unwrap(), Decision::Forward(Some(edit)));
        assert!(g.queue().is_empty());
    }

    #[tokio::test]
    async fn a_held_body_is_carried_and_editable() {
        let g = Arc::new(InterceptGate::default());
        g.set_enabled(true);
        let g2 = g.clone();
        let task = tokio::spawn(async move {
            g2.hold(
                "POST",
                "http://a.test/login",
                b"POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Length: 11\r\n\r\n",
                b"user=admin1",
                true,
            )
            .await
        });
        let mut tries = 0;
        while g.queue().is_empty() && tries < 100 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            tries += 1;
        }
        let held = g.queue();
        assert_eq!(held.len(), 1);
        assert!(held[0].body_editable);
        assert_eq!(held[0].raw_body, "user=admin1");
        let edit = Edit {
            head: None,
            body: Some("user=root".into()),
        };
        g.decide(held[0].id, Decision::Forward(Some(edit.clone())))
            .unwrap();
        assert_eq!(task.await.unwrap(), Decision::Forward(Some(edit)));
    }

    #[tokio::test]
    async fn turning_off_releases_everything_and_timeout_forwards() {
        let g = Arc::new(InterceptGate::new(Duration::from_millis(50)));
        g.set_enabled(true);

        assert_eq!(
            g.hold("GET", "u", b"h", b"", false).await,
            Decision::Forward(None)
        );
        let g2 = g.clone();
        let t =
            tokio::spawn(
                async move { InterceptGate::hold(&g2, "GET", "u", b"h", b"", false).await },
            );
        tokio::time::sleep(Duration::from_millis(10)).await;
        g.set_enabled(false);
        assert_eq!(t.await.unwrap(), Decision::Forward(None));
    }

    #[test]
    fn edited_heads_are_normalised() {
        assert_eq!(
            normalize_head("GET / HTTP/1.1\nHost: a\n\n\n"),
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec()
        );
    }
}
