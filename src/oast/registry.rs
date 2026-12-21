use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interaction {
    pub protocol: String,

    pub source: String,

    pub detail: String,
    pub at: String,
}

#[derive(Default)]
struct Inner {
    seen: HashMap<String, Vec<Interaction>>,
}

#[derive(Clone)]
pub struct OastRegistry {
    inner: Arc<Mutex<Inner>>,
    counter: Arc<AtomicU64>,

    base: Arc<Mutex<String>>,
}

impl Default for OastRegistry {
    fn default() -> Self {
        Self::new("127.0.0.1:0")
    }
}

impl OastRegistry {
    pub fn new(base: &str) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::default())),
            counter: Arc::new(AtomicU64::new(0)),
            base: Arc::new(Mutex::new(base.to_string())),
        }
    }

    pub fn set_base(&self, base: &str) {
        *self.base.lock().unwrap() = base.to_string();
    }

    pub fn base(&self) -> String {
        self.base.lock().unwrap().clone()
    }

    pub fn mint(&self) -> OastHandle {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);

        let token = format!("s{:x}{:08x}", rand::random::<u32>(), n);
        self.inner
            .lock()
            .unwrap()
            .seen
            .entry(token.clone())
            .or_default();
        let base = self.base();
        OastHandle {
            url: format!("http://{base}/{token}"),

            host: format!("{token}.{}", base.split(':').next().unwrap_or(&base)),
            token,
            registry: self.clone(),
        }
    }

    pub fn record(&self, protocol: &str, source: &str, host: &str, detail: &str) {
        let token_from_path = detail
            .split_whitespace()
            .nth(1)
            .and_then(|p| p.trim_start_matches('/').split(['/', '?']).next())
            .unwrap_or("");
        let token_from_host = host.split('.').next().unwrap_or("");
        let mut inner = self.inner.lock().unwrap();
        for token in [token_from_path, token_from_host] {
            if !token.is_empty() {
                if let Some(list) = inner.seen.get_mut(token) {
                    list.push(Interaction {
                        protocol: protocol.to_string(),
                        source: source.to_string(),
                        detail: detail.to_string(),
                        at: chrono::Utc::now().to_rfc3339(),
                    });
                    return;
                }
            }
        }
    }

    pub fn interactions(&self, token: &str) -> Vec<Interaction> {
        self.inner
            .lock()
            .unwrap()
            .seen
            .get(token)
            .cloned()
            .unwrap_or_default()
    }

    pub fn observed(&self, token: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .seen
            .get(token)
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    }

    pub fn tokens(&self) -> Vec<(String, usize)> {
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<(String, usize)> = inner
            .seen
            .iter()
            .map(|(token, list)| (token.clone(), list.len()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn all(&self) -> Vec<(String, Interaction)> {
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<(String, Interaction)> = inner
            .seen
            .iter()
            .flat_map(|(token, list)| list.iter().cloned().map(move |i| (token.clone(), i)))
            .collect();
        out.sort_by(|a, b| a.1.at.cmp(&b.1.at));
        out
    }
}

pub struct OastHandle {
    pub token: String,

    pub url: String,

    pub host: String,
    registry: OastRegistry,
}

impl OastHandle {
    pub fn observed(&self) -> bool {
        self.registry.observed(&self.token)
    }

    pub fn interactions(&self) -> Vec<Interaction> {
        self.registry.interactions(&self.token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_only_marked_observed_after_its_own_interaction() {
        let reg = OastRegistry::new("oast.test:9000");
        let a = reg.mint();
        let b = reg.mint();
        assert!(!a.observed() && !b.observed());
        assert_ne!(a.token, b.token);

        reg.record(
            "http",
            "10.0.0.5:443",
            "oast.test",
            &format!("GET /{} HTTP/1.1", a.token),
        );
        assert!(a.observed());
        assert!(!b.observed());
        assert_eq!(a.interactions().len(), 1);
        assert_eq!(a.interactions()[0].source, "10.0.0.5:443");
    }

    #[test]
    fn host_based_interactions_match_the_first_label() {
        let reg = OastRegistry::new("oast.test:9000");
        let h = reg.mint();
        reg.record(
            "dns",
            "",
            &format!("{}.oast.test", h.token),
            &format!("{}.oast.test", h.token),
        );
        assert!(h.observed());
        assert_eq!(h.interactions()[0].protocol, "dns");
    }

    #[test]
    fn an_unknown_token_records_nothing() {
        let reg = OastRegistry::new("oast.test:9000");
        reg.record("http", "x", "oast.test", "GET /deadbeef HTTP/1.1");
        assert!(!reg.observed("deadbeef"));
    }

    #[test]
    fn listing_shows_idle_tokens_and_only_real_interactions() {
        let reg = OastRegistry::new("oast.test:9000");
        let hit = reg.mint();
        let idle = reg.mint();
        reg.record(
            "http",
            "10.0.0.9:1234",
            "oast.test",
            &format!("GET /{} HTTP/1.1", hit.token),
        );

        let tokens = reg.tokens();
        assert_eq!(tokens.len(), 2, "both minted probes must be listed");
        assert!(tokens.iter().any(|(t, n)| t == &hit.token && *n == 1));
        assert!(tokens.iter().any(|(t, n)| t == &idle.token && *n == 0));

        let all = reg.all();
        assert_eq!(all.len(), 1, "idle probes contribute no interactions");
        assert_eq!(all[0].0, hit.token);
        assert_eq!(all[0].1.source, "10.0.0.9:1234");
    }
}
