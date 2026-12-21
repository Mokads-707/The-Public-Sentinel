use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::analyzer::engine::ResponseAnalyzer;
use crate::scanner::payload::engine::PayloadEngine;
use crate::scanner::payload::models::InsertionPoint;
use crate::scanner::rules::active::xss::techniques::{any_reflection, XssFinding, XssTechnique};
use crate::scanner::sdk::result::RuleConfidence;

pub struct UrlContextXss;

impl XssTechnique for UrlContextXss {
    fn name(&self) -> &'static str {
        "URL Context XSS"
    }
    fn description(&self) -> &'static str {
        "Detects XSS in URL context where payloads appear in href/src attributes"
    }
    fn payload_category(&self) -> &'static str {
        "XSS"
    }

    fn generate_requests(
        &self,
        engine: &PayloadEngine,
        request: &HttpRequest,
        points: &[InsertionPoint],
    ) -> Vec<(String, HttpRequest)> {
        let url_payloads = vec![
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
        ];
        let mut results = Vec::new();
        for p in &url_payloads {
            for point in points {
                results.push((p.to_string(), engine.insert_into(request, point, p)));
            }
        }
        results
    }

    fn analyze(
        &self,
        analyzer: &ResponseAnalyzer,
        request: &HttpRequest,
        response: &HttpResponse,
        payload: &str,
    ) -> Option<XssFinding> {
        let refl = any_reflection(analyzer, response, payload)?;
        let scheme_injection =
            payload.contains("javascript:") || payload.contains("data:text/html");
        if !scheme_injection {
            return None;
        }

        let body = response.body.as_text().unwrap_or("");
        if !in_url_attribute(body, payload) {
            return None;
        }
        Some(XssFinding {
            technique: self.name().to_string(),
            injection_point: request.url.clone(),
            payload: payload.to_string(),
            confidence: RuleConfidence::Medium,
            evidence: format!(
                "A URL-scheme injection payload was reflected verbatim (unescaped).\nURL: {}\nPayload: {}\nContext: {}\nStatus: Potential - manual confirmation that the value lands in a navigable URL context is required.",
                request.url, payload, refl.context
            ),
        })
    }
}

pub(crate) fn in_url_attribute(body: &str, payload: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let needle = payload.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(&needle) {
        let at = from + i;
        let before =
            lower[..at].trim_end_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace());
        if let Some(stripped) = before.strip_suffix('=') {
            let name: String = stripped
                .trim_end()
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == ':')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if matches!(
                name.as_str(),
                "href"
                    | "src"
                    | "action"
                    | "formaction"
                    | "data"
                    | "poster"
                    | "xlink:href"
                    | "srcdoc"
            ) {
                return true;
            }
        }
        from = at + needle.len();
    }
    false
}

#[cfg(test)]
mod url_context_tests {
    use super::in_url_attribute;

    #[test]
    fn only_a_url_attribute_counts() {
        assert!(in_url_attribute(
            r#"<a href="javascript:alert(1)">x</a>"#,
            "javascript:alert(1)"
        ));
        assert!(in_url_attribute(
            "<img src=javascript:alert(1)>",
            "javascript:alert(1)"
        ));
        assert!(!in_url_attribute(
            "<p>Hello javascript:alert(1)</p>",
            "javascript:alert(1)"
        ));
        assert!(!in_url_attribute(
            r#"<input value="javascript:alert(1)">"#,
            "javascript:alert(1)"
        ));
    }
}
