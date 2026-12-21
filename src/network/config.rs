#[allow(dead_code)]
use std::time::Duration;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    pub user_agent: String,
    pub request_timeout: Duration,
    pub connection_timeout: Duration,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub tls_verify: bool,
    pub proxy_url: Option<String>,
    pub accept_invalid_certs: bool,
    pub http2_prior_knowledge: bool,
    /// Honest identification headers applied to every request (e.g.
    /// `X-Sentinel-Mode`). Populated from a
    /// [`crate::personality::RequestIdentity`]; empty by default so behaviour is
    /// unchanged unless an operator opts in.
    pub identity_headers: Vec<(String, String)>,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            user_agent: format!("Sentinel/{}", env!("CARGO_PKG_VERSION")),
            request_timeout: Duration::from_secs(30),
            connection_timeout: Duration::from_secs(10),
            follow_redirects: true,
            max_redirects: 10,
            tls_verify: true,
            proxy_url: None,
            accept_invalid_certs: false,
            http2_prior_knowledge: false,
            identity_headers: Vec::new(),
        }
    }
}

impl HttpClientConfig {
    /// Apply a personality request identity to this config: sets the honest
    /// User-Agent and the per-engagement identification headers. The test id is
    /// optional and only emitted when the identity is configured to do so.
    pub fn with_identity(
        mut self,
        identity: &crate::personality::RequestIdentity,
        test_id: &str,
    ) -> Self {
        self.user_agent = identity.user_agent.clone();
        self.identity_headers = identity.headers(test_id);
        self
    }
}
