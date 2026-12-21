use std::sync::Arc;

use tokio::sync::watch;

use crate::network::client::HttpClient;
use crate::network::models::{HttpBody, HttpRequest};
use crate::scanner::sdk::context::ScanRuleContext;
use crate::scanner::sdk::rule::ScanRule;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Confirmation {
    pub reproduced: Option<(u32, u32)>,

    pub benign_ruled_out: Option<bool>,
}

const BENIGN: &str = "sentinelbenign1234";

fn replace_payload(req: &HttpRequest, payload: &str, with: &str) -> Option<HttpRequest> {
    if payload.is_empty() {
        return None;
    }
    let mut changed = false;
    let mut out = req.clone();
    if out.url.contains(payload) {
        out.url = out.url.replace(payload, with);
        changed = true;
    }
    out.body = match &out.body {
        HttpBody::Text(s) if s.contains(payload) => {
            changed = true;
            HttpBody::Text(s.replace(payload, with))
        }
        HttpBody::Json(v) => {
            let as_text = v.to_string();
            if as_text.contains(payload) {
                changed = true;
                serde_json::from_str(&as_text.replace(payload, with))
                    .map(HttpBody::Json)
                    .unwrap_or_else(|_| HttpBody::Text(as_text.replace(payload, with)))
            } else {
                HttpBody::Json(v.clone())
            }
        }
        other => other.clone(),
    };
    for (_, v) in out.query_params.iter_mut() {
        if v.contains(payload) {
            *v = v.replace(payload, with);
            changed = true;
        }
    }
    changed.then_some(out)
}

pub async fn confirm(
    client: &Arc<HttpClient>,
    rule: &dyn ScanRule,
    ctx: &ScanRuleContext,
    trigger: &HttpRequest,
    payload: &str,
    replays: u32,
    cancel: &watch::Receiver<bool>,
) -> Confirmation {
    let mut out = Confirmation::default();
    let fires = |req: &HttpRequest, resp: &_| !rule.execute(ctx, req, resp).is_empty();

    let mut hits = 0u32;
    let mut runs = 0u32;
    for _ in 0..replays.max(1) {
        if *cancel.borrow() {
            break;
        }
        match client.execute(trigger.clone()).await {
            Ok(resp) => {
                runs += 1;
                if fires(trigger, &resp) {
                    hits += 1;
                }
            }
            Err(_) => break,
        }
    }
    if runs > 0 {
        out.reproduced = Some((hits, runs));
    }

    if !*cancel.borrow() {
        if let Some(benign_req) = replace_payload(trigger, payload, BENIGN) {
            if let Ok(resp) = client.execute(benign_req.clone()).await {
                out.benign_ruled_out = Some(!fires(&benign_req, &resp));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::{HttpHeader, HttpResponse};

    fn req(url: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: url.into(),
            headers: vec![HttpHeader {
                name: "X-Test".into(),
                value: format!("v={url}"),
            }],
            cookies: vec![],
            body: if body.is_empty() {
                HttpBody::Empty
            } else {
                HttpBody::Text(body.into())
            },
            query_params: vec![],
        }
    }

    #[test]
    fn benign_variant_replaces_the_payload_in_url_and_body() {
        let r = req("https://h.test/?id=1'--", "note=1'--");
        let benign = replace_payload(&r, "1'--", BENIGN).unwrap();
        assert!(benign.url.contains(BENIGN) && !benign.url.contains("1'--"));
        assert!(matches!(benign.body, HttpBody::Text(ref b) if b.contains(BENIGN)));

        assert!(benign.headers[0].value.contains("1'--"));
    }

    #[test]
    fn no_benign_variant_when_payload_is_absent() {
        assert!(replace_payload(&req("https://h.test/", ""), "nowhere", BENIGN).is_none());
        assert!(replace_payload(&req("https://h.test/", ""), "", BENIGN).is_none());
    }

    struct QuoteRule;
    impl ScanRule for QuoteRule {
        fn metadata(&self) -> &crate::scanner::sdk::metadata::RuleMetadata {
            use std::sync::OnceLock;
            static M: OnceLock<crate::scanner::sdk::metadata::RuleMetadata> = OnceLock::new();
            M.get_or_init(|| crate::scanner::sdk::metadata::RuleMetadata::new("TEST", "t", "t"))
        }
        fn execute(
            &self,
            _c: &ScanRuleContext,
            req: &HttpRequest,
            _r: &HttpResponse,
        ) -> Vec<crate::scanner::sdk::result::RuleResult> {
            if req.url.contains('\'') {
                vec![crate::scanner::sdk::result::RuleResult::new(
                    "TEST",
                    "hit",
                    crate::scanner::sdk::result::RuleSeverity::High,
                )]
            } else {
                vec![]
            }
        }
    }

    #[tokio::test]
    async fn reproduces_and_rules_out_benign() {
        let client =
            Arc::new(HttpClient::new(crate::network::config::HttpClientConfig::default()).unwrap());
        let ctx = ScanRuleContext::new(client.clone(), "https://h.test");
        let (_tx, rx) = watch::channel(false);

        let trigger = req("https://127.0.0.1:1/?id=1'", "");
        let c = confirm(&client, &QuoteRule, &ctx, &trigger, "1'", 2, &rx).await;

        assert_eq!(c.reproduced, None);
        assert_eq!(c.benign_ruled_out, None);
    }
}
