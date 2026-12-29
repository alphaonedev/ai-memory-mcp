// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10835`) — first-class per-record falsifier fields (`Memory::falsifiers`)
//! and evidence-bound `source_ref` staleness evaluation.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum number of falsifiers permitted on a single [`super::Memory`].
pub const MAX_FALSIFIERS_PER_MEMORY: usize = 16;

/// Maximum UTF-8 byte length of [`Falsifier::condition`].
pub const MAX_FALSIFIER_CONDITION_BYTES: usize = 1024;

/// Maximum UTF-8 byte length of [`Falsifier::evidence_kind`].
pub const MAX_FALSIFIER_EVIDENCE_KIND_BYTES: usize = 64;

/// Maximum UTF-8 byte length of [`Falsifier::source_ref`].
pub const MAX_FALSIFIER_SOURCE_REF_BYTES: usize = 256;

/// Maximum UTF-8 byte length of [`Falsifier::check_uri`].
pub const MAX_FALSIFIER_CHECK_URI_BYTES: usize = 4_096;

/// Lifecycle state of one structured [`Falsifier`] attached to a memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FalsifierStatus {
    /// Disconfirming condition is currently monitored and has not fired.
    #[default]
    Active,
    /// Disconfirming evidence has been observed; the parent claim is falsified.
    Triggered,
    /// Condition is no longer applicable (e.g. superseded claim or obsolete check).
    Retired,
    /// Bound `source_ref` changed relative to the active codebase/artifact version.
    NeedsRecheck,
}

impl FalsifierStatus {
    /// Exhaustive list of all variants.
    pub const ALL: [Self; 4] = [
        Self::Active,
        Self::Triggered,
        Self::Retired,
        Self::NeedsRecheck,
    ];

    /// Stable wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Triggered => "triggered",
            Self::Retired => "retired",
            Self::NeedsRecheck => "needs_recheck",
        }
    }

    /// Strict wire token parser.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "triggered" => Some(Self::Triggered),
            "retired" => Some(Self::Retired),
            "needs_recheck" => Some(Self::NeedsRecheck),
            _ => None,
        }
    }
}

impl std::fmt::Display for FalsifierStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One structured disconfirming condition attached to a [`super::Memory`].
///
/// Declares what observable evidence or state change would falsify the memory's
/// claim, optionally bound to an artifact/code version via `source_ref`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Falsifier {
    /// Explicit observable condition that would disconfirm the claim.
    pub condition: String,
    /// Optional classification of the evidence channel (e.g. `test`, `metric`, `schema`, `benchmark`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_kind: Option<String>,
    /// Optional URI pointer to an automated check, test, or reference artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_uri: Option<String>,
    /// Current lifecycle status of this falsifier (defaults to `active`).
    #[serde(default)]
    pub status: FalsifierStatus,
    /// Optional evidence-bound reference (commit SHA, binary version, file path+hash,
    /// or query fingerprint). When the active reference diverges from this value,
    /// the falsifier transitions to `needs_recheck` at read/verify time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

impl Falsifier {
    /// Returns `true` when this falsifier is `Active` and its `source_ref`
    /// differs from `active_source_ref`.
    #[must_use]
    pub fn is_stale_against(&self, active_source_ref: &str) -> bool {
        if self.status != FalsifierStatus::Active {
            return false;
        }
        self.source_ref
            .as_deref()
            .is_some_and(|bound| bound != active_source_ref)
    }

    /// Evaluate effective [`FalsifierStatus`] against a map of active source refs.
    ///
    /// Lookup precedence for a bound `source_ref`:
    /// 1. If `source_ref` has a `<scope>:<value>` prefix (e.g. `git:abc123`,
    ///    `binary:v1.0.5`, `file:src/lib.rs@sha256:...`), looks up `<scope>`
    ///    (and for `file:<path>@<hash>`, looks up `file:<path>`) in `current_refs`.
    /// 2. Falls back to the `"*"` wildcard key in `current_refs` if present.
    ///
    /// If a matching current ref exists and differs from the bound `source_ref`,
    /// an `Active` falsifier evaluates to [`FalsifierStatus::NeedsRecheck`].
    #[must_use]
    pub fn effective_status(&self, current_refs: &BTreeMap<String, String>) -> FalsifierStatus {
        if self.status != FalsifierStatus::Active {
            return self.status;
        }
        let Some(bound) = self.source_ref.as_deref() else {
            return self.status;
        };
        if let Some((prefix, _rest)) = bound.split_once('@')
            && let Some(active) = current_refs.get(prefix)
        {
            return if active == bound {
                FalsifierStatus::Active
            } else {
                FalsifierStatus::NeedsRecheck
            };
        }
        if let Some((scheme, _val)) = bound.split_once(':')
            && let Some(active) = current_refs.get(scheme)
        {
            return if active == bound {
                FalsifierStatus::Active
            } else {
                FalsifierStatus::NeedsRecheck
            };
        }
        if let Some(active) = current_refs.get("*") {
            return if active == bound {
                FalsifierStatus::Active
            } else {
                FalsifierStatus::NeedsRecheck
            };
        }
        self.status
    }
}

/// Summary of falsifier states for a single memory (for recall/verify surfaces).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct FalsifierSummary {
    pub total: usize,
    pub active: usize,
    pub triggered: usize,
    pub retired: usize,
    pub needs_recheck: usize,
    /// Indices into `Memory::falsifiers` whose `source_ref` diverged from `current_refs`
    /// or whose stored status is already `NeedsRecheck`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_indices: Vec<usize>,
}

/// Evaluate all falsifiers on a memory against `current_refs`.
#[must_use]
pub fn evaluate_falsifiers(
    falsifiers: &[Falsifier],
    current_refs: &BTreeMap<String, String>,
) -> FalsifierSummary {
    let mut summary = FalsifierSummary {
        total: falsifiers.len(),
        ..FalsifierSummary::default()
    };
    for (idx, f) in falsifiers.iter().enumerate() {
        match f.effective_status(current_refs) {
            FalsifierStatus::Active => summary.active += 1,
            FalsifierStatus::Triggered => summary.triggered += 1,
            FalsifierStatus::Retired => summary.retired += 1,
            FalsifierStatus::NeedsRecheck => {
                summary.needs_recheck += 1;
                summary.stale_indices.push(idx);
            }
        }
    }
    summary
}

/// Deterministic SHA-256 digest of a memory's `falsifiers` slice for inclusion
/// in cryptographic write envelopes (`SignableWriteV2Attrs`).
#[must_use]
pub fn canonical_falsifiers_sha256(falsifiers: &[Falsifier]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ai-memory/falsifiers/v1\0");
    let canonical = serde_json::to_vec(falsifiers).unwrap_or_default();
    hasher.update(&canonical);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrip_exhaustive() {
        for status in FalsifierStatus::ALL {
            let s = status.as_str();
            assert_eq!(FalsifierStatus::parse_str(s), Some(status));
            assert_eq!(status.to_string(), s);
            let json = serde_json::to_string(&status).expect("serialize");
            let back: FalsifierStatus = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, status);
        }
        assert_eq!(FalsifierStatus::default(), FalsifierStatus::Active);
        assert!(FalsifierStatus::parse_str("unknown").is_none());
    }

    #[test]
    fn source_ref_staleness_flags_needs_recheck() {
        let f_git = Falsifier {
            condition: "Benchmark p99 exceeds 10ms".to_string(),
            evidence_kind: Some("benchmark".to_string()),
            check_uri: Some("doc:bench-suite".to_string()),
            status: FalsifierStatus::Active,
            source_ref: Some("git:abc1234".to_string()),
        };
        let f_file = Falsifier {
            condition: "Schema file hash changes".to_string(),
            evidence_kind: Some("schema".to_string()),
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("file:src/schema.rs@sha256:1111".to_string()),
        };
        let f_triggered = Falsifier {
            condition: "Already falsified".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Triggered,
            source_ref: Some("git:abc1234".to_string()),
        };

        assert!(!f_git.is_stale_against("git:abc1234"));
        assert!(f_git.is_stale_against("git:def5678"));
        assert!(!f_triggered.is_stale_against("git:def5678"));

        let mut refs = BTreeMap::new();
        refs.insert("git".to_string(), "git:def5678".to_string());
        refs.insert(
            "file:src/schema.rs".to_string(),
            "file:src/schema.rs@sha256:1111".to_string(),
        );

        let summary = evaluate_falsifiers(&[f_git.clone(), f_file, f_triggered], &refs);
        assert_eq!(summary.total, 3);
        assert_eq!(summary.active, 1);
        assert_eq!(summary.triggered, 1);
        assert_eq!(summary.needs_recheck, 1);
        assert_eq!(summary.stale_indices, vec![0]);

        // Digest changes whenever any field changes.
        let h1 = canonical_falsifiers_sha256(std::slice::from_ref(&f_git));
        let mut f_git_mod = f_git;
        f_git_mod.source_ref = Some("git:def5678".to_string());
        let h2 = canonical_falsifiers_sha256(&[f_git_mod]);
        assert_ne!(h1, h2);
    }
}
