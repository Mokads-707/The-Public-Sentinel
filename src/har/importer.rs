#![allow(dead_code)]

use crate::har::errors::HarError;
use crate::har::events::{HarEvent, HarEventBus};
use crate::har::models::HarLog;
use crate::network::models::{HttpBody, HttpRequest, HttpResponse};

pub struct HarImporter {
    event_bus: HarEventBus,
}

impl Default for HarImporter {
    fn default() -> Self {
        Self::new()
    }
}

impl HarImporter {
    pub fn new() -> Self {
        Self {
            event_bus: HarEventBus::new(256),
        }
    }

    pub fn event_bus(&self) -> HarEventBus {
        self.event_bus.clone()
    }

    fn parse(&self, content: &str) -> Result<HarLog, HarError> {
        let value: serde_json::Value =
            serde_json::from_str(content).map_err(|e| HarError::Parse(e.to_string()))?;
        let inner = match value {
            serde_json::Value::Object(mut map) => {
                map.remove("log").unwrap_or(serde_json::Value::Object(map))
            }
            other => other,
        };
        let log: HarLog =
            serde_json::from_value(inner).map_err(|e| HarError::Parse(e.to_string()))?;
        if log.version != "1.2" {
            return Err(HarError::InvalidFormat(format!(
                "Version {} not supported",
                log.version
            )));
        }
        Ok(log)
    }

    pub fn import_file(&self, path: &str) -> Result<HarLog, HarError> {
        self.event_bus.emit(HarEvent::ImportStarted {
            path: path.to_string(),
        });
        let content = std::fs::read_to_string(path).map_err(|e| HarError::Import(e.to_string()))?;
        let log = self.parse(&content)?;
        self.event_bus.emit(HarEvent::ImportFinished {
            entries: log.entries.len(),
        });
        Ok(log)
    }

    pub fn import_str(&self, content: &str) -> Result<HarLog, HarError> {
        self.event_bus.emit(HarEvent::ImportStarted {
            path: "<pasted>".into(),
        });
        let log = self.parse(content)?;
        self.event_bus.emit(HarEvent::ImportFinished {
            entries: log.entries.len(),
        });
        Ok(log)
    }

    pub fn entries_to_requests(log: &HarLog) -> Vec<(HttpRequest, HttpResponse)> {
        log.entries
            .iter()
            .map(|entry| {
                let headers = entry
                    .request
                    .headers
                    .iter()
                    .map(|h| crate::network::models::HttpHeader {
                        name: h.name.clone(),
                        value: h.value.clone(),
                    })
                    .collect();
                let cookies = entry
                    .request
                    .cookies
                    .iter()
                    .map(|c| crate::network::models::HttpCookie {
                        name: c.name.clone(),
                        value: c.value.clone(),
                        domain: c.domain.clone(),
                        path: c.path.clone(),
                        secure: c.secure.unwrap_or(false),
                        http_only: c.http_only.unwrap_or(false),
                        expires: c.expires.clone(),
                    })
                    .collect();
                let query: Vec<(String, String)> = entry
                    .request
                    .query_string
                    .iter()
                    .map(|q| (q.name.clone(), q.value.clone()))
                    .collect();
                let request_body = entry
                    .request
                    .post_data
                    .as_ref()
                    .map(|p| p.text.clone())
                    .unwrap_or_default();
                let request = HttpRequest {
                    method: entry.request.method.clone(),
                    url: entry.request.url.clone(),
                    headers,
                    cookies,
                    body: if request_body.is_empty() {
                        HttpBody::Empty
                    } else {
                        HttpBody::Text(request_body)
                    },
                    query_params: query,
                };
                let resp_headers = entry
                    .response
                    .headers
                    .iter()
                    .map(|h| crate::network::models::HttpHeader {
                        name: h.name.clone(),
                        value: h.value.clone(),
                    })
                    .collect();
                let resp_cookies = entry
                    .response
                    .cookies
                    .iter()
                    .map(|c| crate::network::models::HttpCookie {
                        name: c.name.clone(),
                        value: c.value.clone(),
                        domain: c.domain.clone(),
                        path: c.path.clone(),
                        secure: c.secure.unwrap_or(false),
                        http_only: c.http_only.unwrap_or(false),
                        expires: c.expires.clone(),
                    })
                    .collect();
                let response = HttpResponse {
                    status_code: entry.response.status,
                    status_text: entry.response.status_text.clone(),
                    headers: resp_headers,
                    cookies: resp_cookies,
                    body: entry
                        .response
                        .content
                        .text
                        .clone()
                        .filter(|t| !t.is_empty())
                        .map(HttpBody::Text)
                        .unwrap_or(HttpBody::Empty),
                    protocol: entry.request.http_version.clone(),
                    content_type: Some(entry.response.content.mime_type.clone()),
                    content_length: Some(entry.response.content.size.max(0) as u64),
                    timing: Default::default(),
                    url: entry.request.url.clone(),
                };
                (request, response)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn har(version: &str) -> String {
        format!(
            r#"{{
              "log": {{
                "version": "{version}",
                "creator": {{ "name": "test", "version": "1" }},
                "pages": [],
                "entries": [{{
                  "startedDateTime": "2026-01-01T00:00:00.000Z",
                  "time": 42,
                  "request": {{
                    "method": "POST",
                    "url": "https://app.test/login?next=/home",
                    "httpVersion": "HTTP/1.1",
                    "cookies": [{{ "name": "sid", "value": "abc" }}],
                    "headers": [{{ "name": "Content-Type", "value": "application/x-www-form-urlencoded" }}],
                    "queryString": [{{ "name": "next", "value": "/home" }}],
                    "postData": {{ "mimeType": "application/x-www-form-urlencoded", "text": "user=admin", "params": [] }},
                    "headersSize": 10,
                    "bodySize": 10
                  }},
                  "response": {{
                    "status": 302,
                    "statusText": "Found",
                    "httpVersion": "HTTP/1.1",
                    "cookies": [],
                    "headers": [{{ "name": "Location", "value": "/home" }}],
                    "content": {{ "size": 5, "mimeType": "text/plain", "text": "moved" }},
                    "redirectURL": "/home",
                    "headersSize": 10,
                    "bodySize": 5
                  }},
                  "timings": {{ "blocked": 0, "dns": 1, "connect": 2, "send": 1, "wait": 30, "receive": 8, "ssl": 0 }},
                  "serverIPAddress": "127.0.0.1",
                  "connection": "1",
                  "comment": null
                }}]
              }}
            }}"#
        )
    }

    #[test]
    fn a_pasted_har_keeps_headers_cookies_and_bodies() {
        let importer = HarImporter::new();
        let log = importer.import_str(&har("1.2")).unwrap();
        let pairs = HarImporter::entries_to_requests(&log);
        assert_eq!(pairs.len(), 1);
        let (req, resp) = &pairs[0];
        assert_eq!(req.method, "POST");
        assert_eq!(req.headers.len(), 1);
        assert_eq!(req.cookies.len(), 1);
        assert_eq!(req.body.as_text(), Some("user=admin"));
        assert_eq!(resp.status_code, 302);
        assert_eq!(resp.body.as_text(), Some("moved"));
        assert_eq!(resp.content_length, Some(5));
    }

    #[test]
    fn an_unsupported_version_is_refused() {
        let importer = HarImporter::new();
        assert!(matches!(
            importer.import_str(&har("1.1")),
            Err(HarError::InvalidFormat(_))
        ));
    }

    #[test]
    fn malformed_json_is_refused() {
        let importer = HarImporter::new();
        assert!(matches!(
            importer.import_str("{not json"),
            Err(HarError::Parse(_))
        ));
    }
}
