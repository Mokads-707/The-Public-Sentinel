use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::comparer::{diff_headers, diff_json, diff_text, HeaderDiff, JsonDiff, TextDiff};
use crate::intruder::engine::ScopeCheck;
use crate::intruder::{AttackMode, IntruderConfig, IntruderEngine, PayloadEncoding, PayloadSet};
use crate::network::client::HttpClient;
use crate::sequencer::{analyze, TokenAnalysis, TokenClass};

#[derive(Debug, Clone, Serialize)]
pub struct CompareView {
    pub text: TextDiff,

    pub headers: Option<HeaderDiff>,

    pub json: Option<JsonDiff>,
}

fn split_message(raw: &str) -> (Vec<(String, String)>, String) {
    let norm = raw.replace("\r\n", "\n");
    let (head, body) = norm
        .split_once("\n\n")
        .map(|(h, b)| (h.to_string(), b.to_string()))
        .unwrap_or((norm.clone(), String::new()));
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|l| {
            l.split_once(':')
                .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    (headers, body)
}

fn looks_like_http(raw: &str) -> bool {
    let first = raw.lines().next().unwrap_or("");
    first.starts_with("HTTP/")
        || first
            .split_whitespace()
            .nth(2)
            .map(|v| v.starts_with("HTTP/"))
            .unwrap_or(false)
}

pub fn compare(left: &str, right: &str) -> CompareView {
    let text = diff_text(left, right);
    let (headers, json) = if looks_like_http(left) && looks_like_http(right) {
        let (lh, lb) = split_message(left);
        let (rh, rb) = split_message(right);
        let json = match (
            serde_json::from_str::<serde_json::Value>(&lb),
            serde_json::from_str::<serde_json::Value>(&rb),
        ) {
            (Ok(a), Ok(b)) => Some(diff_json(&a, &b)),
            _ => None,
        };
        (Some(diff_headers(&lh, &rh)), json)
    } else {
        let json = match (
            serde_json::from_str::<serde_json::Value>(left),
            serde_json::from_str::<serde_json::Value>(right),
        ) {
            (Ok(a), Ok(b)) => Some(diff_json(&a, &b)),
            _ => None,
        };
        (None, json)
    };
    CompareView {
        text,
        headers,
        json,
    }
}

pub fn sequencer(samples: &[String], class: &str) -> Result<TokenAnalysis, String> {
    let class = match class {
        "session" => TokenClass::Session,
        "csrf" => TokenClass::Csrf,
        "password-reset" => TokenClass::PasswordReset,
        _ => TokenClass::Generic,
    };
    let cleaned: Vec<String> = samples
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    analyze(&cleaned, class).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PayloadSpec {
    List { items: Vec<String> },
    Numeric { start: i64, end: i64, step: i64 },
}

#[derive(Debug, Clone, Deserialize)]
pub struct IntruderSpec {
    pub template: String,

    pub mode: String,

    #[serde(default)]
    pub encoding: String,
    pub sets: Vec<PayloadSpec>,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_rate")]
    pub rate_per_sec: f64,
    #[serde(default = "default_max")]
    pub max_requests: u64,
}

fn default_concurrency() -> usize {
    4
}
fn default_rate() -> f64 {
    10.0
}
fn default_max() -> u64 {
    500
}

pub const MAX_CONCURRENCY: usize = 16;
pub const MAX_RATE: f64 = 50.0;
pub const MAX_REQUESTS: u64 = 5_000;

#[derive(Debug, Clone, Serialize)]
pub struct IntruderRow {
    pub index: u64,
    pub payloads: Vec<String>,
    pub status: u16,
    pub length: usize,
    pub words: usize,
    pub lines: usize,
    pub ms: u64,
    pub anomaly: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntruderReport {
    pub rows: Vec<IntruderRow>,
    pub sent: u64,
    pub skipped_out_of_scope: u64,
    pub cancelled: bool,
    pub problems: Vec<String>,
    pub baseline_status: u16,
    pub baseline_length: usize,
    pub baseline_ms: u64,
}

pub fn config_from(
    spec: &IntruderSpec,
    default_scheme: Option<String>,
) -> Result<IntruderConfig, String> {
    let mode = match spec.mode.as_str() {
        "sniper" => AttackMode::Sniper,
        "pitchfork" => AttackMode::Pitchfork,
        "cluster-bomb" => AttackMode::ClusterBomb,
        other => return Err(format!("unknown attack mode: {other}")),
    };
    let encoding = match spec.encoding.as_str() {
        "" | "none" => PayloadEncoding::None,
        "url" => PayloadEncoding::Url,
        "base64" => PayloadEncoding::Base64,
        "hex" => PayloadEncoding::Hex,
        other => return Err(format!("unknown encoding: {other}")),
    };
    let sets = spec
        .sets
        .iter()
        .map(|s| match s {
            PayloadSpec::List { items } => PayloadSet::List(items.clone()),
            PayloadSpec::Numeric { start, end, step } => PayloadSet::Numeric {
                start: *start,
                end: *end,
                step: *step,
            },
        })
        .collect();
    Ok(IntruderConfig {
        mode,
        encoding,
        sets,
        concurrency: spec.concurrency.clamp(1, MAX_CONCURRENCY),
        rate_limit_rps: if spec.rate_per_sec <= 0.0 {
            MAX_RATE
        } else {
            spec.rate_per_sec.min(MAX_RATE)
        },
        max_requests: spec.max_requests.clamp(1, MAX_REQUESTS),
        request_timeout: Duration::from_secs(15),
        default_scheme,
    })
}

pub fn scoped_intruder(client: Arc<HttpClient>, project_target: &str) -> IntruderEngine {
    let target = project_target.to_string();
    let scope: ScopeCheck =
        Arc::new(move |url: &str| crate::scope::project::url_in_scope(url, &target));
    IntruderEngine::with_scope(client, scope)
}

pub fn scheme_of(project_target: &str) -> String {
    if project_target
        .trim()
        .to_ascii_lowercase()
        .starts_with("http://")
    {
        "http".into()
    } else {
        "https".into()
    }
}

pub async fn run_intruder(
    engine: &IntruderEngine,
    spec: &IntruderSpec,
    project_target: &str,
) -> Result<IntruderReport, String> {
    let cfg = config_from(spec, Some(scheme_of(project_target)))?;
    let summary = engine
        .run(&spec.template, &cfg)
        .await
        .map_err(|e| e.to_string())?;
    let b = summary.baseline.clone();
    Ok(IntruderReport {
        rows: summary
            .results
            .into_iter()
            .map(|r| IntruderRow {
                index: r.index,
                payloads: r.payloads,
                status: r.metrics.status_code,
                length: r.metrics.body_length,
                words: r.metrics.word_count,
                lines: r.metrics.line_count,
                ms: r.metrics.duration.as_millis() as u64,
                anomaly: r.anomaly,
                error: r.error,
            })
            .collect(),
        sent: summary.sent,
        skipped_out_of_scope: summary.skipped_scope,
        cancelled: summary.cancelled,
        problems: summary.parse_errors,
        baseline_status: b.as_ref().map(|b| b.median_status).unwrap_or(0),
        baseline_length: b.as_ref().map(|b| b.median_length).unwrap_or(0),
        baseline_ms: b.as_ref().map(|b| b.median_duration_ms).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::config::HttpClientConfig;

    #[test]
    fn compare_finds_header_and_json_changes() {
        let a = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-A: 1\r\n\r\n{\"id\":1,\"role\":\"user\"}";
        let b = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-A: 2\r\n\r\n{\"id\":1,\"role\":\"admin\"}";
        let v = compare(a, b);
        assert!(!v.text.identical);
        assert!(v.headers.as_ref().is_some_and(|h| !h.identical));
        assert!(v
            .json
            .as_ref()
            .is_some_and(|j| j.changes.iter().any(|c| c.path.contains("role"))));
    }

    #[test]
    fn sequencer_needs_enough_samples() {
        assert!(sequencer(&["a".into(), "b".into()], "session").is_err());
        let samples: Vec<String> = (0..40)
            .map(|i| format!("{:032x}", (i as u128) * 0x9E3779B97F4A7C15u128))
            .collect();
        let r = sequencer(&samples, "session").unwrap();
        assert_eq!(r.sample_count, 40);
    }

    #[test]
    fn config_is_clamped_to_desktop_ceilings() {
        let spec = IntruderSpec {
            template: String::new(),
            mode: "sniper".into(),
            encoding: "none".into(),
            sets: vec![PayloadSpec::List {
                items: vec!["a".into()],
            }],
            concurrency: 500,
            rate_per_sec: 10_000.0,
            max_requests: 10_000_000,
        };
        let c = config_from(&spec, Some("https".into())).unwrap();
        assert_eq!(c.concurrency, MAX_CONCURRENCY);
        assert_eq!(c.rate_limit_rps, MAX_RATE);
        assert_eq!(c.max_requests, MAX_REQUESTS);
        assert!(config_from(
            &IntruderSpec {
                mode: "bogus".into(),
                ..spec
            },
            None
        )
        .is_err());
    }

    #[tokio::test]
    async fn intruder_refuses_hosts_outside_the_project() {
        let client = Arc::new(HttpClient::new(HttpClientConfig::default()).unwrap());
        let engine = scoped_intruder(client, "https://portal.example.test");
        let spec = IntruderSpec {
            template: "GET /?q=\u{a7}x\u{a7} HTTP/1.1\r\nHost: other.example.test\r\n\r\n".into(),
            mode: "sniper".into(),
            encoding: String::new(),
            sets: vec![PayloadSpec::List {
                items: vec!["1".into(), "2".into()],
            }],
            concurrency: 2,
            rate_per_sec: 10.0,
            max_requests: 10,
        };
        let r = run_intruder(&engine, &spec, "https://portal.example.test")
            .await
            .unwrap();
        assert_eq!(r.sent, 0);
        assert_eq!(r.skipped_out_of_scope, 2);
    }

    #[allow(dead_code)]
    fn desktop_futures_are_send(
        engine: &IntruderEngine,
        spec: &IntruderSpec,
        opts: &crate::headless::ScanOptions,
    ) {
        fn is_send<T: Send>(_: &T) {}
        is_send(&run_intruder(engine, spec, ""));
        is_send(&crate::headless::run_scan(opts));
    }
}
