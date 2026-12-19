//! Audit rule manager. Port of `common/rule/rule.go`.

use crate::api::{DetectResult, DetectRule};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

#[derive(Default)]
pub struct RuleManager {
    rules: Mutex<HashMap<String, Vec<DetectRule>>>,
    results: Mutex<HashMap<String, HashSet<DetectResult>>>,
}

impl RuleManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update_rule(&self, tag: &str, new_rules: Vec<DetectRule>) {
        let mut rules = self.rules.lock().unwrap();
        let changed = match rules.get(tag) {
            Some(old) => old != &new_rules,
            None => true,
        };
        if changed {
            rules.insert(tag.to_string(), new_rules);
        }
    }

    /// Drain the recorded violations for an inbound tag (mirrors `GetDetectResult`).
    pub fn get_detect_result(&self, tag: &str) -> Vec<DetectResult> {
        match self.results.lock().unwrap().remove(tag) {
            Some(set) => set.into_iter().collect(),
            None => Vec::new(),
        }
    }

    /// Check whether `destination` hits a rule for the inbound. On a hit, record `(uid, rule_id)`
    /// for later reporting and return `true`.
    pub fn detect(&self, tag: &str, destination: &str, email: &str) -> bool {
        let rules = self.rules.lock().unwrap();
        let Some(list) = rules.get(tag) else {
            return false;
        };
        let mut hit_rule_id: Option<i32> = None;
        for r in list {
            if r.matches(destination) {
                hit_rule_id = Some(r.id);
                break;
            }
        }
        let Some(rule_id) = hit_rule_id else {
            return false;
        };
        let uid = email.rsplit('|').next().and_then(|s| s.parse::<i64>().ok());
        match uid {
            Some(uid) => {
                self.results
                    .lock()
                    .unwrap()
                    .entry(tag.to_string())
                    .or_default()
                    .insert(DetectResult { uid, rule_id });
            }
            // `email` comes from an access-log line and may be an old raw credential or malformed.
            // Never echo it. A well-formed bound label always ends in its numeric uid and never
            // reaches this branch.
            None => tracing::debug!(inbound_tag = %tag, "Record illegal behavior failed: kernel identity has no numeric uid suffix"),
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_and_drain_results() {
        let m = RuleManager::new();
        let rules = vec![
            DetectRule::new(7, r"(?i)torrent").unwrap(),
            DetectRule::new(9, r"example\.com").unwrap(),
        ];
        m.update_rule("tag1", rules);
        assert!(!m.detect("tag1", "tcp:safe.org:443", "tag1|u@x.com|5"));
        assert!(m.detect("tag1", "tcp:tracker.torrent.org:80", "tag1|u@x.com|5"));
        assert!(m.detect("tag1", "tcp:example.com:443", "tag1|u@x.com|5"));
        // Duplicate hits collapse into a set
        assert!(m.detect("tag1", "tcp:example.com:443", "tag1|u@x.com|5"));
        // Unknown inbound never matches
        assert!(!m.detect("tag2", "tcp:example.com:443", "tag2|u@x.com|5"));

        let mut results = m.get_detect_result("tag1");
        results.sort_by_key(|r| r.rule_id);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0], DetectResult { uid: 5, rule_id: 7 });
        assert_eq!(results[1], DetectResult { uid: 5, rule_id: 9 });
        // Drained
        assert!(m.get_detect_result("tag1").is_empty());
    }

    #[test]
    fn update_rule_replaces_old_rules() {
        let m = RuleManager::new();
        m.update_rule("t", vec![DetectRule::new(1, "abc").unwrap()]);
        assert!(m.detect("t", "xabcx", "t|e|1"));
        m.update_rule("t", vec![DetectRule::new(2, "zzz").unwrap()]);
        assert!(!m.detect("t", "xabcx", "t|e|1"));
        assert!(m.detect("t", "zzz", "t|e|1"));
    }
}
