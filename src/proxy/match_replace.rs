use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchReplaceRule {
    pub id: String,
    pub enabled: bool,

    pub name: String,

    pub match_text: String,

    pub replace_with: String,
    pub is_regex: bool,
}

impl MatchReplaceRule {
    fn apply(&self, head: &str) -> Option<String> {
        if !self.enabled || self.match_text.is_empty() {
            return None;
        }
        if self.is_regex {
            let re = regex::Regex::new(&self.match_text).ok()?;
            Some(
                re.replace_all(head, self.replace_with.as_str())
                    .into_owned(),
            )
        } else if head.contains(&self.match_text) {
            Some(head.replace(&self.match_text, &self.replace_with))
        } else {
            None
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct MatchReplaceRules {
    rules: Arc<Mutex<Vec<MatchReplaceRule>>>,
}

impl MatchReplaceRules {
    pub fn set(&self, rules: Vec<MatchReplaceRule>) {
        *self.rules.lock().unwrap() = rules;
    }

    pub fn get(&self) -> Vec<MatchReplaceRule> {
        self.rules.lock().unwrap().clone()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.lock().unwrap().iter().all(|r| !r.enabled)
    }

    pub fn apply_to_request_head(&self, head: &str) -> Option<String> {
        let rules = self.rules.lock().unwrap();
        let mut current = head.to_string();
        let mut changed = false;
        for rule in rules.iter() {
            if let Some(next) = rule.apply(&current) {
                if next != current {
                    current = next;
                    changed = true;
                }
            }
        }
        changed.then_some(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, m: &str, r: &str, regex: bool) -> MatchReplaceRule {
        MatchReplaceRule {
            id: name.into(),
            enabled: true,
            name: name.into(),
            match_text: m.into(),
            replace_with: r.into(),
            is_regex: regex,
        }
    }

    #[test]
    fn literal_header_rewrite() {
        let rules = MatchReplaceRules::default();
        rules.set(vec![rule(
            "ua",
            "User-Agent: curl/8.0",
            "User-Agent: Sentinel",
            false,
        )]);
        let head = "GET / HTTP/1.1\r\nHost: h.test\r\nUser-Agent: curl/8.0\r\n\r\n";
        let out = rules.apply_to_request_head(head).unwrap();
        assert!(out.contains("User-Agent: Sentinel"));
    }

    #[test]
    fn regex_path_rewrite_with_capture() {
        let rules = MatchReplaceRules::default();
        rules.set(vec![rule(
            "v",
            r"GET /api/v1/(\S+)",
            "GET /api/v2/$1",
            true,
        )]);
        let head = "GET /api/v1/orders HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let out = rules.apply_to_request_head(head).unwrap();
        assert!(out.starts_with("GET /api/v2/orders HTTP/1.1"));
    }

    #[test]
    fn no_match_returns_none_and_disabled_rules_are_skipped() {
        let rules = MatchReplaceRules::default();
        rules.set(vec![
            rule("x", "nowhere", "y", false),
            MatchReplaceRule {
                enabled: false,
                ..rule("off", "Host", "Evil", false)
            },
        ]);
        let head = "GET / HTTP/1.1\r\nHost: h.test\r\n\r\n";
        assert!(rules.apply_to_request_head(head).is_none());
    }

    #[test]
    fn a_bad_regex_does_not_break_traffic() {
        let rules = MatchReplaceRules::default();
        rules.set(vec![rule("bad", "(", "x", true)]);
        let head = "GET / HTTP/1.1\r\n\r\n";
        assert!(rules.apply_to_request_head(head).is_none());
    }
}
