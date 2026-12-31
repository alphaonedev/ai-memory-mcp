// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure data contract for enterprise-federation boot-posture evaluation.
//!
//! Separates the collected posture facts (`L1 security`) from the composite
//! runtime evaluator (`L5b daemon_runtime`), enabling `3A-2c` to sever upward
//! `enterprise_federation_posture -> {daemon_runtime, federation, handlers, cli}`
//! edges without altering check semantics.

// Staged for Phase 3A wave `3A-2c`; stays crate-private in W3A-0 prep.
#![allow(dead_code)]

use super::PostureCheck;

/// Pre-collected posture facts handed to the composite evaluator.
#[derive(Debug, Clone, Default)]
pub struct PostureFacts {
    /// Checks evaluated from environment, store, federation, and TLS posture.
    pub checks: Vec<PostureCheck>,
}

impl PostureFacts {
    /// Wrap a collected set of posture check outcomes.
    #[must_use]
    pub fn new(checks: Vec<PostureCheck>) -> Self {
        Self { checks }
    }

    /// True iff every collected check passed.
    #[must_use]
    pub fn all_pass(&self) -> bool {
        self.checks.iter().all(|c| c.pass)
    }

    /// Number of failing checks.
    #[must_use]
    pub fn failing_count(&self) -> usize {
        self.checks.iter().filter(|c| !c.pass).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posture_facts_new_all_pass_and_failing_count_cov() {
        let empty = PostureFacts::default();
        assert!(empty.all_pass());
        assert_eq!(empty.failing_count(), 0);

        let all_ok = PostureFacts::new(vec![PostureCheck {
            control: "tls".into(),
            required: "on".into(),
            actual: "on".into(),
            pass: true,
            remediation: String::new(),
        }]);
        assert!(all_ok.all_pass());
        assert_eq!(all_ok.failing_count(), 0);

        let mixed = PostureFacts::new(vec![
            PostureCheck {
                control: "tls".into(),
                required: "on".into(),
                actual: "on".into(),
                pass: true,
                remediation: String::new(),
            },
            PostureCheck {
                control: "quorum".into(),
                required: ">=2".into(),
                actual: "0".into(),
                pass: false,
                remediation: "configure peers".into(),
            },
        ]);
        assert!(!mixed.all_pass());
        assert_eq!(mixed.failing_count(), 1);
    }
}
