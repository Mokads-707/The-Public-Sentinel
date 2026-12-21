use serde::{Deserialize, Serialize};

use crate::network::models::{HttpBody, HttpRequest, HttpResponse};

use super::result::{RuleConfidence, RuleStatus};

pub const BODY_LIMIT: usize = 4096;

pub const GATE_QUESTIONS: [&str; 9] = [
    "What is the baseline?",
    "What exactly changed?",
    "Why does the change indicate a vulnerability?",
    "Can it be reproduced?",
    "Can it be independently verified?",
    "Is there a plausible benign explanation?",
    "What evidence supports the conclusion?",
    "What is the confidence?",
    "Can another tester reproduce it?",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GateState {
    Passed,
    Failed,
    Open,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateAnswer {
    pub question: String,
    pub answer: String,
    pub state: GateState,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationRecord {
    pub technique: String,
    pub parameter: String,
    pub payload: String,

    pub endpoint: String,

    pub baseline: Option<String>,

    pub observed: String,

    pub delta: String,

    pub reproduction: String,

    #[serde(default)]
    pub corroborated_by: Vec<String>,

    #[serde(default)]
    pub reproduction_runs: Option<(u32, u32)>,

    #[serde(default)]
    pub benign_ruled_out: Option<bool>,

    #[serde(default)]
    pub oob_observed: bool,
}

impl VerificationRecord {
    pub fn capture(
        technique: &str,
        parameter: &str,
        payload: &str,
        request: &HttpRequest,
        baseline: Option<&HttpResponse>,
        observed: &HttpResponse,
        delta: &str,
    ) -> Self {
        Self {
            technique: technique.to_string(),
            parameter: parameter.to_string(),
            payload: payload.to_string(),
            endpoint: endpoint_of(request),
            baseline: baseline.map(|b| redact(&raw_response(b))),
            observed: redact(&raw_response(observed)),
            delta: delta.to_string(),
            reproduction: redact(&raw_request(request)),
            corroborated_by: Vec::new(),
            reproduction_runs: None,
            benign_ruled_out: None,
            oob_observed: false,
        }
    }

    pub fn derive_gate(&self, confidence: RuleConfidence) -> Vec<GateAnswer> {
        let mut out = Vec::with_capacity(9);
        let mut push = |i: usize, answer: String, state: GateState| {
            out.push(GateAnswer {
                question: GATE_QUESTIONS[i].to_string(),
                answer,
                state,
            });
        };

        match (&self.baseline, self.oob_observed) {
            (Some(b), _) => push(0, format!("Captured before testing: {}.", first_line(b)), GateState::Passed),
            (None, true) => push(0, "No in-band baseline is needed: the finding rests on an out-of-band interaction, not a change in the response.".into(), GateState::Passed),
            (None, false) => push(0, "No baseline response was captured, so nothing can be compared.".into(), GateState::Failed),
        }

        let observed_line = first_line(&self.observed);
        if self.delta.trim().is_empty() {
            push(
                1,
                format!(
                    "Observed {observed_line}, but the technique recorded no specific difference."
                ),
                GateState::Open,
            );
        } else {
            push(
                1,
                format!("Observed {observed_line}. {}", self.delta.trim()),
                GateState::Passed,
            );
        }

        if self.technique.is_empty() {
            push(
                2,
                "No detection technique was recorded.".into(),
                GateState::Open,
            );
        } else {
            let param = if self.parameter.is_empty() {
                String::new()
            } else {
                format!(" in parameter '{}'", self.parameter)
            };
            push(
                2,
                format!(
                    "The {} check matched{param} with payload {}.",
                    self.technique,
                    quote(&self.payload)
                ),
                GateState::Passed,
            );
        }

        match self.reproduction_runs {
            Some((hits, runs)) if runs > 0 && hits == runs => {
                push(3, format!("Replayed {runs} more time{}; the signal appeared every time.", if runs == 1 { "" } else { "s" }), GateState::Passed)
            }
            Some((hits, runs)) if runs > 0 => {
                push(3, format!("Replayed {runs} times; the signal appeared {hits} of them, so it is not reliable."), GateState::Open)
            }
            _ => push(3, "Not replayed. The engine sent this payload once.".into(), GateState::Open),
        }

        if self.oob_observed {
            push(
                4,
                "An out-of-band interaction reached the address minted for this injection.".into(),
                GateState::Passed,
            );
        } else if self.corroborated_by.is_empty() {
            push(
                4,
                "No second technique confirmed this parameter.".into(),
                GateState::Open,
            );
        } else {
            push(
                4,
                format!("Also flagged by: {}.", self.corroborated_by.join(", ")),
                GateState::Passed,
            );
        }

        match self.benign_ruled_out {
            Some(true) => push(5, "A harmless value in the same position did not trigger it, so ordinary input is not the cause.".into(), GateState::Passed),
            Some(false) => push(5, "A harmless value triggered the same signal, so the payload is probably not the cause.".into(), GateState::Failed),
            None => push(5, "Not tested. No benign control ran for this result.".into(), GateState::Open),
        }

        if self.oob_observed {
            push(
                6,
                "The triggering request and the out-of-band interaction it caused are stored."
                    .into(),
                GateState::Passed,
            );
        } else if self.baseline.is_some() {
            push(
                6,
                "Baseline response, observed response and the triggering request are stored."
                    .into(),
                GateState::Passed,
            );
        } else {
            push(
                6,
                "Observed response and the triggering request are stored. No baseline.".into(),
                GateState::Open,
            );
        }

        let strong = matches!(confidence, RuleConfidence::Confirmed | RuleConfidence::High);
        push(
            7,
            format!("{} as reported by the technique.", confidence.label()),
            if strong {
                GateState::Passed
            } else {
                GateState::Open
            },
        );

        if self.reproduction.trim().is_empty() {
            push(
                8,
                "The triggering request was not captured.".into(),
                GateState::Failed,
            );
        } else {
            push(
                8,
                "Yes. The exact request is attached.".into(),
                GateState::Passed,
            );
        }

        out
    }

    pub fn gate_status(gate: &[GateAnswer], rule_status: RuleStatus) -> RuleStatus {
        if !gate.is_empty() && gate.iter().all(|g| g.state == GateState::Passed) {
            RuleStatus::Confirmed
        } else if rule_status == RuleStatus::Confirmed {
            RuleStatus::Potential
        } else {
            rule_status
        }
    }
}

pub fn corroborate(results: &mut [super::result::RuleResult]) {
    let keys: Vec<(String, String, String, String)> = results
        .iter()
        .filter_map(|r| {
            r.record.as_ref().map(|rec| {
                (
                    r.rule_id.clone(),
                    rec.parameter.clone(),
                    rec.technique.clone(),
                    rec.reproduction.clone(),
                )
            })
        })
        .collect();
    for r in results.iter_mut() {
        let rule_id = r.rule_id.clone();
        if let Some(rec) = r.record.as_mut() {
            let mut others: Vec<String> = keys
                .iter()
                .filter(|(rid, p, t, repro)| {
                    *rid == rule_id
                        && !p.is_empty()
                        && *p == rec.parameter
                        && *t != rec.technique
                        && *repro != rec.reproduction
                })
                .map(|(_, _, t, _)| t.clone())
                .collect();
            others.sort();
            others.dedup();
            rec.corroborated_by = others;
        }
    }
}

const SECRET_HEADERS: [&str; 7] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
];

pub fn redact(raw: &str) -> String {
    let (head, body) = match raw.find("\r\n\r\n") {
        Some(i) => (&raw[..i], &raw[i..]),
        None => (raw, ""),
    };
    let lines: Vec<String> = head
        .split("\r\n")
        .enumerate()
        .map(|(i, line)| {
            if i == 0 {
                return line.to_string();
            }
            let Some((name, value)) = line.split_once(':') else {
                return line.to_string();
            };
            let lname = name.trim().to_ascii_lowercase();
            if !SECRET_HEADERS.contains(&lname.as_str()) {
                return line.to_string();
            }
            let redacted = match lname.as_str() {
                "cookie" => value
                    .split(';')
                    .map(|c| match c.split_once('=') {
                        Some((k, _)) => format!("{}=<redacted>", k.trim()),
                        None => c.trim().to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join("; "),
                "set-cookie" => {
                    let mut parts = value.split(';');
                    let first = parts.next().unwrap_or("");
                    let name_only = first
                        .split_once('=')
                        .map(|(k, _)| k.trim())
                        .unwrap_or(first.trim());
                    std::iter::once(format!("{name_only}=<redacted>"))
                        .chain(parts.map(|p| p.trim().to_string()))
                        .collect::<Vec<_>>()
                        .join("; ")
                }
                "authorization" | "proxy-authorization" => match value.trim().split_once(' ') {
                    Some((scheme, _)) => format!("{scheme} <redacted>"),
                    None => "<redacted>".into(),
                },
                _ => "<redacted>".into(),
            };
            format!("{}: {}", name.trim(), redacted)
        })
        .collect();
    format!("{}{}", lines.join("\r\n"), body)
}

fn endpoint_of(req: &HttpRequest) -> String {
    let path = url::Url::parse(&req.url)
        .map(|u| match u.query() {
            Some(q) => format!("{}?{}", u.path(), q),
            None => u.path().to_string(),
        })
        .unwrap_or_else(|_| req.url.clone());
    format!("{} {}", req.method, path)
}

fn host_of(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| {
            u.host_str().map(|h| match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_string(),
            })
        })
        .unwrap_or_default()
}

fn body_text(body: &HttpBody) -> String {
    let text = match body {
        HttpBody::Text(s) => s.clone(),
        HttpBody::Bytes(b) => String::from_utf8_lossy(b).to_string(),
        HttpBody::Json(v) => v.to_string(),
        _ => String::new(),
    };
    if text.len() > BODY_LIMIT {
        let mut cut = BODY_LIMIT;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}\n[truncated, {} bytes total]", &text[..cut], text.len())
    } else {
        text
    }
}

pub fn raw_request(req: &HttpRequest) -> String {
    let (_, path) = endpoint_of(req)
        .split_once(' ')
        .map(|(m, p)| (m.to_string(), p.to_string()))
        .unwrap_or_default();
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {}",
        req.method,
        if path.is_empty() { "/" } else { &path },
        host_of(&req.url)
    );
    for h in &req.headers {
        if !h.name.eq_ignore_ascii_case("host") {
            out.push_str(&format!("\r\n{}: {}", h.name, h.value));
        }
    }
    let body = body_text(&req.body);
    out.push_str("\r\n\r\n");
    out.push_str(&body);
    out
}

pub fn raw_response(resp: &HttpResponse) -> String {
    let proto = if resp.protocol.is_empty() {
        "HTTP/1.1"
    } else {
        resp.protocol.as_str()
    };
    let mut out = format!("{} {} {}", proto, resp.status_code, resp.status_text)
        .trim_end()
        .to_string();
    for h in &resp.headers {
        out.push_str(&format!("\r\n{}: {}", h.name, h.value));
    }
    out.push_str("\r\n\r\n");
    out.push_str(&body_text(&resp.body));
    out
}

fn first_line(raw: &str) -> String {
    raw.lines().next().unwrap_or("").trim().to_string()
}

fn quote(s: &str) -> String {
    if s.is_empty() {
        "(none)".into()
    } else {
        format!("'{s}'")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(baseline: bool, corroborated: bool) -> VerificationRecord {
        VerificationRecord {
            technique: "error-based".into(),
            parameter: "id".into(),
            payload: "1'".into(),
            endpoint: "GET /api/orders?id=1'".into(),
            baseline: baseline.then(|| "HTTP/1.1 200 OK\r\n\r\n{}".to_string()),
            observed: "HTTP/1.1 500 Internal Server Error\r\n\r\nsyntax error".into(),
            delta: "new database error versus baseline".into(),
            reproduction: "GET /api/orders?id=1' HTTP/1.1\r\nHost: t.test\r\n\r\n".into(),
            corroborated_by: if corroborated {
                vec!["boolean-based".into()]
            } else {
                vec![]
            },
            reproduction_runs: None,
            benign_ruled_out: None,
            oob_observed: false,
        }
    }

    #[test]
    fn gate_has_nine_answers_in_order() {
        let g = record(true, false).derive_gate(RuleConfidence::High);
        assert_eq!(g.len(), 9);
        for (i, a) in g.iter().enumerate() {
            assert_eq!(a.question, GATE_QUESTIONS[i]);
        }
    }

    #[test]
    fn untested_questions_are_never_passed() {
        let g = record(true, true).derive_gate(RuleConfidence::Confirmed);

        assert_eq!(g[3].state, GateState::Open);
        assert_eq!(g[5].state, GateState::Open);
    }

    #[test]
    fn without_confirmation_a_finding_stays_potential() {
        let g = record(true, true).derive_gate(RuleConfidence::Confirmed);
        assert_eq!(
            VerificationRecord::gate_status(&g, RuleStatus::Confirmed),
            RuleStatus::Potential
        );
        assert_eq!(
            VerificationRecord::gate_status(&g, RuleStatus::Potential),
            RuleStatus::Potential
        );
    }

    #[test]
    fn confirmation_pass_lets_a_finding_reach_confirmed() {
        let mut rec = record(true, true);

        rec.reproduction_runs = Some((2, 2));
        rec.benign_ruled_out = Some(true);
        let g = rec.derive_gate(RuleConfidence::High);
        assert!(
            g.iter().all(|q| q.state == GateState::Passed),
            "still open: {:?}",
            g.iter()
                .filter(|q| q.state != GateState::Passed)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            VerificationRecord::gate_status(&g, RuleStatus::Potential),
            RuleStatus::Confirmed
        );
    }

    #[test]
    fn a_benign_value_that_also_triggers_fails_the_gate() {
        let mut rec = record(true, true);
        rec.reproduction_runs = Some((2, 2));
        rec.benign_ruled_out = Some(false);
        let g = rec.derive_gate(RuleConfidence::High);
        assert_eq!(g[5].state, GateState::Failed);
        assert_eq!(
            VerificationRecord::gate_status(&g, RuleStatus::Potential),
            RuleStatus::Potential
        );
    }

    #[test]
    fn an_out_of_band_hit_passes_independent_verification() {
        let mut rec = record(true, false);
        rec.oob_observed = true;
        let g = rec.derive_gate(RuleConfidence::High);
        assert_eq!(g[4].state, GateState::Passed);
    }

    #[test]
    fn missing_baseline_fails_question_one() {
        let g = record(false, false).derive_gate(RuleConfidence::High);
        assert_eq!(g[0].state, GateState::Failed);
        assert_eq!(g[6].state, GateState::Open);
    }

    #[test]
    fn corroboration_passes_independent_verification() {
        assert_eq!(
            record(true, false).derive_gate(RuleConfidence::High)[4].state,
            GateState::Open
        );
        assert_eq!(
            record(true, true).derive_gate(RuleConfidence::High)[4].state,
            GateState::Passed
        );
    }

    #[test]
    fn low_confidence_is_not_passed() {
        assert_eq!(
            record(true, false).derive_gate(RuleConfidence::Low)[7].state,
            GateState::Open
        );
    }

    #[test]
    fn all_passed_gate_is_confirmed() {
        let all: Vec<GateAnswer> = GATE_QUESTIONS
            .iter()
            .map(|q| GateAnswer {
                question: q.to_string(),
                answer: String::new(),
                state: GateState::Passed,
            })
            .collect();
        assert_eq!(
            VerificationRecord::gate_status(&all, RuleStatus::Potential),
            RuleStatus::Confirmed
        );
    }

    #[test]
    fn record_round_trips_as_json() {
        let r = record(true, true);
        let json = serde_json::to_string(&r).unwrap();
        let back: VerificationRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(r, back);
    }

    #[test]
    fn long_bodies_are_truncated_on_a_char_boundary() {
        let body = "é".repeat(BODY_LIMIT);
        let out = body_text(&HttpBody::Text(body));
        assert!(out.contains("[truncated,"));
    }

    fn result(technique: &str, reproduction: &str) -> super::super::result::RuleResult {
        use super::super::result::{RuleResult, RuleSeverity};
        let mut rec = record(true, false);
        rec.technique = technique.into();
        rec.parameter = "id".into();
        rec.reproduction = reproduction.into();
        RuleResult::new("ACTIVE-SQLI-001", technique, RuleSeverity::High).with_record(rec)
    }

    #[test]
    fn techniques_reading_the_same_response_do_not_corroborate() {
        let mut rs = vec![
            result("error-based", "GET /?id=' HTTP/1.1"),
            result("boolean-based", "GET /?id=' HTTP/1.1"),
        ];
        corroborate(&mut rs);
        assert!(rs
            .iter()
            .all(|r| r.record.as_ref().unwrap().corroborated_by.is_empty()));
    }

    #[test]
    fn techniques_from_separate_requests_corroborate() {
        let mut rs = vec![
            result("error-based", "GET /?id=' HTTP/1.1"),
            result("boolean-based", "GET /?id=1 AND 1=2 HTTP/1.1"),
        ];
        corroborate(&mut rs);
        assert_eq!(
            rs[0].record.as_ref().unwrap().corroborated_by,
            vec!["boolean-based".to_string()]
        );
    }

    #[test]
    fn credentials_are_redacted_but_names_and_bodies_kept() {
        let raw = "GET /a HTTP/1.1\r\nHost: h.test\r\nCookie: session=abc; theme=dark\r\nAuthorization: Bearer eyJx.y.z\r\nX-Api-Key: k123\r\nAccept: */*\r\n\r\nCookie: in-body-stays";
        let out = redact(raw);
        assert!(out.contains("Cookie: session=<redacted>; theme=<redacted>"));
        assert!(out.contains("Authorization: Bearer <redacted>"));
        assert!(out.contains("X-Api-Key: <redacted>"));
        assert!(out.contains("Accept: */*"));
        assert!(out.ends_with("Cookie: in-body-stays"));
        assert!(!out.contains("abc") && !out.contains("eyJx") && !out.contains("k123"));
    }

    #[test]
    fn set_cookie_keeps_attributes() {
        let raw = "HTTP/1.1 200 OK\r\nSet-Cookie: session=s3cr3t; Path=/; Secure\r\n\r\n";
        let out = redact(raw);
        assert!(out.contains("Set-Cookie: session=<redacted>; Path=/; Secure"));
        assert!(!out.contains("s3cr3t"));
    }
}
