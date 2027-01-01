// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Public-key encoding and advisory [`LineageCheck`] verdict helpers for
//! [`crate::identity::lineage`].

use super::record::CustodyClass;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;

/// Convenience: URL-safe-no-pad base64 of a verifying key (the wire
/// form every pubkey column in this module uses).
#[must_use]
pub fn pubkey_b64(key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes())
}

/// v0.9.0 G13 (#1828) — verdict of the identity-lineage check, surfaced
/// by `verify-audit-trail` on BOTH backends. Mirrors
/// [`crate::signed_events::RoleSeparationCheck`] (G9): additive/opt-in,
/// withhold-by-default, require-flag to fail closed.
///
/// - [`Unknown`](LineageCheck::Unknown) — no agent has an enrolled
///   lineage (default posture): verdict withheld, byte-identical
///   legacy report.
/// - [`NotDetected`](LineageCheck::NotDetected) — every enrolled
///   lineage walks genesis→head cleanly.
/// - [`Forged`](LineageCheck::Forged) — an enrolled chain failed
///   [`verify_lineage`] (any [`LineageError`]). Hard-dirty.
/// - [`Revoked`](LineageCheck::Revoked) — an enrolled chain VERIFIES but
///   carries a [`LineageReason::Revocation`] (v1.0.0 #1949). NOT dirty —
///   the head key is authoritative; entries in the Suspect window are
///   surfaced, never cryptographically un-verified (R13).
/// - [`Missing`](LineageCheck::Missing) — require-mode
///   (`AI_MEMORY_REQUIRE_IDENTITY_LINEAGE`) is on but no lineage is
///   enrolled: fail-closed (dirty).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LineageCheck {
    /// No lineage enrolled — verdict withheld (default posture).
    Unknown,
    /// Every enrolled chain holds genesis→head.
    NotDetected,
    /// An enrolled chain failed verification.
    Forged {
        /// Human-readable reason (for the CLI/JSON surface).
        detail: String,
    },
    /// v1.0.0 #1949 — an enrolled chain verifies but has been revoked.
    /// Chain integrity holds (NOT dirty); the readout names the Suspect
    /// window + head custody class.
    Revoked {
        /// The `signed_events` witness SEQUENCE the compromise is dated
        /// from — entries in `[from_seq, revocation)` are SUSPECT.
        from_seq: u64,
        /// Human-readable readout (agent, Suspect window, custody).
        detail: String,
    },
    /// Require-mode on but no enrolled lineage (fail-closed).
    Missing,
}

/// v1.0.0 #1949 — one enrolled agent's genesis→head walk outcome, fed to
/// [`compute_lineage_check`]. An owned struct (not a tuple) so both
/// backends' verdict assemblies stay legible as the readout grows.
/// SHARED by the sqlite + postgres `verify_audit_trail` twins so the
/// verdict is IDENTICAL (K3 parity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageWalkOutcome {
    /// The agent whose chain this outcome describes.
    pub agent_id: String,
    /// `Some(detail)` = the walk's first failure (a rendered
    /// [`LineageError`], or an infra read failure — both fail-closed once
    /// lineage is known to exist); `None` = a clean walk.
    pub failure: Option<String>,
    /// `Some(from_seq)` = the clean chain carries a revocation dated from
    /// this witness sequence; `None` = no revocation.
    pub revoked_from_seq: Option<u64>,
    /// Custody class of the verified head key (surfaced in the verdict;
    /// ESTIMABLE — never a cross-host trust input). Ignored when
    /// [`failure`](Self::failure) is `Some`.
    pub head_custody_class: CustodyClass,
}

/// Compute the [`LineageCheck`] verdict from per-agent walk outcomes.
///
/// `outcomes` carries one [`LineageWalkOutcome`] per agent that HAS
/// lineage records. Verdict precedence (fail-closed / dirty first):
/// any failed walk → [`Forged`](LineageCheck::Forged); else any clean
/// chain carrying a revocation → [`Revoked`](LineageCheck::Revoked)
/// (verdict-surface, NOT dirty — #1949 R13); else
/// [`NotDetected`](LineageCheck::NotDetected). An empty set → `Unknown`
/// (or `Missing` under require-mode). SHARED by both backends
/// (`verify_audit_trail` sqlite + postgres twins) so the verdict is
/// IDENTICAL — the K3-parity discipline of G5b/G9.
#[must_use]
pub fn compute_lineage_check(outcomes: &[LineageWalkOutcome], require: bool) -> LineageCheck {
    use ai_memory_core::trust_kernel::identity_spine::{
        LineageVerdictKind, evaluate_lineage_precedence,
    };
    let first_forged = outcomes.iter().find(|o| o.failure.is_some());
    let first_revoked = outcomes.iter().find(|o| o.revoked_from_seq.is_some());
    match evaluate_lineage_precedence(
        outcomes.is_empty(),
        require,
        first_forged.is_some(),
        first_revoked.is_some(),
    ) {
        LineageVerdictKind::Missing => LineageCheck::Missing,
        LineageVerdictKind::Unknown => LineageCheck::Unknown,
        LineageVerdictKind::Forged => {
            let o = first_forged.expect("forged verdict implies at least one forged walk");
            let detail = o.failure.as_deref().unwrap_or("unknown");
            LineageCheck::Forged {
                detail: format!("agent '{}': {detail}", o.agent_id),
            }
        }
        LineageVerdictKind::Revoked => {
            let o = first_revoked.expect("revoked verdict implies at least one revoked walk");
            let from_seq = o.revoked_from_seq.unwrap_or(0);
            LineageCheck::Revoked {
                from_seq,
                detail: format!(
                    "agent '{}': chain revoked — entries from witness sequence {from_seq} \
                     are SUSPECT (custody: {})",
                    o.agent_id,
                    o.head_custody_class.as_str()
                ),
            }
        }
        LineageVerdictKind::NotDetected => LineageCheck::NotDetected,
    }
}
