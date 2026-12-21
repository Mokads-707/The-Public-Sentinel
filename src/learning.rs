use serde::{Deserialize, Serialize};

pub const DATASET_VERSION: &str = "learning-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Confirmed,
    FalsePositive,
    AcceptedRisk,
    NeedsManualVerification,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::FalsePositive => "false_positive",
            Self::AcceptedRisk => "accepted_risk",
            Self::NeedsManualVerification => "needs_manual_verification",
        }
    }

    pub fn from_status_label(label: &str) -> Option<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "verified" | "confirmed" => Some(Self::Confirmed),
            "false positive" => Some(Self::FalsePositive),
            "accepted risk" => Some(Self::AcceptedRisk),
            "needs manual verification" => Some(Self::NeedsManualVerification),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeedbackEvent {
    pub id: String,
    pub rule_id: String,
    pub category: String,
    pub endpoint: String,
    pub parameter: String,
    pub verdict: Verdict,
    /// "gate" when the verification engine decided, "manual" when the tester did.
    pub source: String,
    pub rule_version: String,
    pub recorded_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FamilySummary {
    pub rule_id: String,
    pub confirmed: u64,
    pub false_positives: u64,
    pub other: u64,
}

impl FamilySummary {
    pub fn precision_hint(&self) -> Option<f64> {
        let total = self.confirmed + self.false_positives;
        if total == 0 {
            None
        } else {
            Some(self.confirmed as f64 / total as f64)
        }
    }
}

pub fn summarize(events: &[FeedbackEvent]) -> Vec<FamilySummary> {
    let mut order: Vec<String> = Vec::new();
    let mut sums: BTreeMap<String, FamilySummary> = BTreeMap::new();
    for e in events {
        let key = e.rule_id.clone();
        let entry = sums.entry(key.clone()).or_insert_with(|| {
            order.push(key.clone());
            FamilySummary {
                rule_id: key,
                ..Default::default()
            }
        });
        match e.verdict {
            Verdict::Confirmed => entry.confirmed += 1,
            Verdict::FalsePositive => entry.false_positives += 1,
            _ => entry.other += 1,
        }
    }
    order.into_iter().filter_map(|k| sums.remove(&k)).collect()
}

use std::collections::BTreeMap;

#[cfg(test)]
mod tests {
    use super::*;

    fn event(rule: &str, verdict: Verdict) -> FeedbackEvent {
        FeedbackEvent {
            id: uuid::Uuid::new_v4().to_string(),
            rule_id: rule.to_string(),
            category: "SQL injection".into(),
            endpoint: "https://x.test/api".into(),
            parameter: "userId".into(),
            verdict,
            source: "manual".to_string(),
            rule_version: DATASET_VERSION.into(),
            recorded_at: "2026-12-14T00:00:00Z".into(),
        }
    }

    #[test]
    fn summaries_count_by_family_in_first_seen_order() {
        let events = vec![
            event("ACTIVE-SQLI-001", Verdict::Confirmed),
            event("ACTIVE-SQLI-001", Verdict::FalsePositive),
            event("ACTIVE-XSS-001", Verdict::Confirmed),
            event("ACTIVE-SQLI-001", Verdict::Confirmed),
        ];
        let out = summarize(&events);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].rule_id, "ACTIVE-SQLI-001");
        assert_eq!(out[0].confirmed, 2);
        assert_eq!(out[0].false_positives, 1);
        assert_eq!(out[1].rule_id, "ACTIVE-XSS-001");
    }

    #[test]
    fn precision_hint_needs_conflicting_labels() {
        let mut s = FamilySummary {
            rule_id: "r".into(),
            confirmed: 3,
            false_positives: 1,
            other: 5,
        };
        assert_eq!(s.precision_hint(), Some(0.75));
        s.false_positives = 0;
        assert_eq!(s.precision_hint(), Some(1.0));
        let empty = FamilySummary::default();
        assert_eq!(empty.precision_hint(), None);
    }

    #[test]
    fn verdict_labels_map_from_finding_status() {
        assert_eq!(
            Verdict::from_status_label("Verified"),
            Some(Verdict::Confirmed)
        );
        assert_eq!(
            Verdict::from_status_label("false positive"),
            Some(Verdict::FalsePositive)
        );
        assert_eq!(
            Verdict::from_status_label("Accepted Risk"),
            Some(Verdict::AcceptedRisk)
        );
        assert_eq!(Verdict::from_status_label("Draft"), None);
    }
}
