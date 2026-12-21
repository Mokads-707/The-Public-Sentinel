#![allow(dead_code)]

use std::sync::Arc;

use crate::network::client::HttpClient;
use crate::network::models::{HttpRequest, HttpResponse};
use crate::scope::engine::ScopeEngine;

pub struct ScanRuleContext {
    pub http_client: Arc<HttpClient>,
    pub scope: Option<Arc<ScopeEngine>>,
    pub assessment_id: Option<uuid::Uuid>,
    pub target: String,
    pub config: RuleConfig,
    pub logger: Vec<String>,

    pub baseline: Option<HttpResponse>,
}

#[derive(Debug, Clone)]
pub struct RuleConfig {
    pub max_requests: usize,
    pub request_delay_ms: u64,
    pub timeout_secs: u64,
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            max_requests: 10,
            request_delay_ms: 100,
            timeout_secs: 30,
        }
    }
}

impl ScanRuleContext {
    pub fn new(http_client: Arc<HttpClient>, target: &str) -> Self {
        Self {
            http_client,
            scope: None,
            assessment_id: None,
            target: target.to_string(),
            config: RuleConfig::default(),
            logger: Vec::new(),
            baseline: None,
        }
    }

    pub fn with_scope(mut self, scope: Arc<ScopeEngine>) -> Self {
        self.scope = Some(scope);
        self
    }
    pub fn with_assessment(mut self, id: uuid::Uuid) -> Self {
        self.assessment_id = Some(id);
        self
    }

    pub fn with_baseline(mut self, response: HttpResponse) -> Self {
        self.baseline = Some(response);
        self
    }

    pub fn resolve(&self, path: &str) -> String {
        let Ok(base) = url::Url::parse(&self.target) else {
            return format!("{}{}", self.target.trim_end_matches('/'), path);
        };
        if path.is_empty() || path == "/" {
            return base.to_string();
        }
        if let Some(extra) = path.strip_prefix("/?") {
            let mut u = base.clone();
            let mut pairs: Vec<(String, String)> = u
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            for (k, v) in url::form_urlencoded::parse(extra.as_bytes()) {
                pairs.retain(|(pk, _)| pk != k.as_ref());
                pairs.push((k.into_owned(), v.into_owned()));
            }
            u.query_pairs_mut().clear().extend_pairs(pairs);
            return u.to_string();
        }
        base.join(path)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| format!("{}{}", self.target.trim_end_matches('/'), path))
    }

    pub fn build_get(&self, path: &str) -> HttpRequest {
        let url = self.resolve(path);
        HttpRequest {
            method: "GET".to_string(),
            url,
            headers: vec![],
            cookies: vec![],
            body: crate::network::models::HttpBody::Empty,
            query_params: vec![],
        }
    }

    pub fn build_post(&self, path: &str, body: &str) -> HttpRequest {
        let url = self.resolve(path);
        HttpRequest {
            method: "POST".to_string(),
            url,
            headers: vec![],
            cookies: vec![],
            body: crate::network::models::HttpBody::Text(body.to_string()),
            query_params: vec![],
        }
    }

    pub fn log(&mut self, msg: &str) {
        self.logger.push(msg.to_string());
    }
    pub fn clear_log(&mut self) {
        self.logger.clear();
    }

    pub async fn send(
        &self,
        request: &HttpRequest,
    ) -> Result<crate::network::models::HttpResponse, crate::network::errors::NetworkError> {
        self.http_client.execute(request.clone()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;

    fn ctx(target: &str) -> ScanRuleContext {
        ScanRuleContext::new(
            Arc::new(HttpClient::new(HttpClientConfig::default()).unwrap()),
            target,
        )
    }

    #[test]
    fn root_path_keeps_the_target_path_and_query() {
        assert_eq!(
            ctx("https://h.test/api/orders?id=1").resolve("/"),
            "https://h.test/api/orders?id=1"
        );
        assert_eq!(
            ctx("http://127.0.0.1:8080").resolve("/"),
            "http://127.0.0.1:8080/"
        );
    }

    #[test]
    fn query_paths_merge_into_the_target() {
        assert_eq!(
            ctx("https://h.test/api/orders?id=1&x=2").resolve("/?id=test"),
            "https://h.test/api/orders?x=2&id=test"
        );
        assert_eq!(
            ctx("https://h.test/search").resolve("/?q=a+b"),
            "https://h.test/search?q=a+b"
        );
    }

    #[test]
    fn other_paths_resolve_from_the_origin() {
        assert_eq!(
            ctx("https://h.test/api/orders?id=1").resolve("/admin"),
            "https://h.test/admin"
        );
    }
}
