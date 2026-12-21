//! Configurable request identity (directive §6 "Request Identity").
//!
//! The identity is honest by construction:
//! * the User-Agent always begins with `Sentinel/<version>`;
//! * it never contains browser tokens (`Mozilla`, `Chrome`, ...) or the name of
//!   another security product;
//! * the optional `X-Sentinel-Mode` / `X-Sentinel-Test-ID` headers announce the
//!   tool rather than conceal it.
//!
//! The identity is data only. Applying it to a request is the caller's job
//! (see `network::config::HttpClientConfig::identity_headers`), which keeps this
//! module free of any network dependency and therefore trivially testable.

use super::PersonalityMode;
use serde::{Deserialize, Serialize};

const MODE_HEADER: &str = "X-Sentinel-Mode";
const TEST_ID_HEADER: &str = "X-Sentinel-Test-ID";

/// A reproducible request identity profile. All fields are configurable so an
/// operator can tune the announced identity without touching the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestIdentity {
    pub mode: PersonalityMode,
    pub user_agent: String,
    /// When true, emit `X-Sentinel-Mode`.
    pub emit_mode_header: bool,
    pub mode_header_value: String,
    /// When true, emit `X-Sentinel-Test-ID` (value supplied per request).
    pub emit_test_id_header: bool,
}

impl RequestIdentity {
    /// Build the default identity for a personality mode.
    pub fn for_mode(mode: PersonalityMode) -> Self {
        let version = env!("CARGO_PKG_VERSION");
        match mode {
            PersonalityMode::Professional => Self {
                mode,
                user_agent: format!("Sentinel/{version} (Authorized Security Testing)"),
                emit_mode_header: false,
                mode_header_value: "Professional".into(),
                emit_test_id_header: true,
            },
            PersonalityMode::EgyptianFranco => Self {
                mode,
                user_agent: format!(
                    "Sentinel/{version} (Egyptian Offensive Security Research; Franco Mode; Authorized Testing)"
                ),
                emit_mode_header: true,
                mode_header_value: "Egyptian-Franco".into(),
                emit_test_id_header: true,
            },
            PersonalityMode::Silent => Self {
                mode,
                user_agent: format!("Sentinel/{version}"),
                emit_mode_header: false,
                mode_header_value: "Silent".into(),
                emit_test_id_header: false,
            },
        }
    }

    /// The headers this identity contributes for a given test id. The test id is
    /// only emitted when `emit_test_id_header` is set and the id is non-empty.
    pub fn headers(&self, test_id: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if self.emit_mode_header {
            out.push((MODE_HEADER.to_string(), self.mode_header_value.clone()));
        }
        if self.emit_test_id_header && !test_id.trim().is_empty() {
            out.push((TEST_ID_HEADER.to_string(), test_id.to_string()));
        }
        out
    }

    /// Guard used by callers and tests: an identity must announce Sentinel and
    /// must not impersonate a browser or another product.
    pub fn is_honest(&self) -> bool {
        let ua = self.user_agent.to_ascii_lowercase();
        if !ua.starts_with("sentinel/") {
            return false;
        }
        const FORBIDDEN: &[&str] = &[
            "mozilla", "chrome", "safari", "firefox", "edge", "gecko", "webkit", "opera", "burp",
            "zap", "nessus", "acunetix", "nikto", "sqlmap",
        ];
        !FORBIDDEN.iter().any(|needle| ua.contains(needle))
    }
}

impl Default for RequestIdentity {
    fn default() -> Self {
        Self::for_mode(PersonalityMode::Professional)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mode_produces_an_honest_identity() {
        for mode in PersonalityMode::ALL {
            let id = RequestIdentity::for_mode(*mode);
            assert!(
                id.is_honest(),
                "identity for {mode:?} must be honest: {}",
                id.user_agent
            );
            assert!(id.user_agent.starts_with("Sentinel/"));
        }
    }

    #[test]
    fn franco_identity_emits_both_headers_with_test_id() {
        let id = RequestIdentity::for_mode(PersonalityMode::EgyptianFranco);
        let headers = id.headers("test-123");
        assert!(headers
            .iter()
            .any(|(n, v)| n == "X-Sentinel-Mode" && v == "Egyptian-Franco"));
        assert!(headers
            .iter()
            .any(|(n, v)| n == "X-Sentinel-Test-ID" && v == "test-123"));
    }

    #[test]
    fn silent_identity_emits_no_headers() {
        let id = RequestIdentity::for_mode(PersonalityMode::Silent);
        assert!(id.headers("test-123").is_empty());
    }

    #[test]
    fn test_id_header_is_omitted_when_id_is_blank() {
        let id = RequestIdentity::for_mode(PersonalityMode::Professional);
        assert!(id.headers("   ").is_empty());
        assert_eq!(id.headers("abc").len(), 1);
    }

    #[test]
    fn a_dishonest_user_agent_is_rejected() {
        let mut id = RequestIdentity::for_mode(PersonalityMode::Professional);
        id.user_agent = "Mozilla/5.0 (Windows NT 10.0)".into();
        assert!(!id.is_honest());
    }
}
