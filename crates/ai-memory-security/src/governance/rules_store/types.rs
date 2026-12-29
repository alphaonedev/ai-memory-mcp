// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core rule record types, enforcement verdict enum, and attestation constants.

use serde::{Deserialize, Serialize};

/// `attest_level` value carried by operator-signed governance rules —
/// shared with `governance install-defaults` (#1558 batch 6).
pub const ATTEST_OPERATOR_SIGNED: &str = "operator_signed";

/// v1.1.0 (#10837) — sane hard safety cap on unconditionally returned
/// operator-signed pinned rules in `memory_session_start`. When exceeded,
/// the response surfaces `pinned_rules_truncated: true` + an explicit warning.
pub const PINNED_RULES_HARD_CAP: usize = 100;

/// One row of `governance_rules`. Field order matches the SQL column
/// order so projection / debugging is symmetric.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub kind: String,
    pub matcher: String,
    pub severity: String,
    pub reason: String,
    pub namespace: String,
    pub created_by: String,
    pub created_at: i64,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Vec<u8>>,
    pub attest_level: String,
    /// v1.1.0 (#10837) — when `true`, `memory_session_start` loads this active
    /// rule unconditionally (zero semantic ranking, zero top-K cutoff) and
    /// surfaces its cryptographic `operator_verified` status.
    #[serde(default)]
    pub pinned: bool,
}

/// v1.0.0 #3430 — the REAL enforcement state of one `governance_rules`
/// row, derived from `enabled` AND the L1-6 signature gate.
///
/// Before #3430 every status surface (`governance install-defaults`
/// output, `ai-memory rules list`, MCP `memory_rule_list`, `ai-memory
/// doctor`) rendered the RAW `enabled` column and told the operator a
/// rule was on while the engine silently dropped it at load time. This
/// enum is the single source of truth those surfaces project, computed
/// by the SAME predicate the engine applies in
/// [`crate::governance::rules_store::enforced_rule_passes`] — so "what the CLI says" and "what the
/// engine enforces" cannot diverge again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleEnforcement {
    /// `enabled = 0` — the operator has not activated the rule. The
    /// SQL filter in [`crate::governance::rules_store::list_enabled_by_kind`] never loads it.
    Disabled,
    /// Enabled AND admitted by the L1-6 gate: the engine evaluates it.
    Enforced,
    /// Enabled, an operator pubkey is resolved, but `attest_level` is
    /// not `operator_signed`. Skipped at load time — enforces NOTHING.
    SkippedUnsigned,
    /// Enabled and `attest_level = operator_signed`, but the recorded
    /// signature does NOT verify over the row's canonical bytes. This
    /// is the #3430 shape: a raw `UPDATE ... SET enabled = 1` after
    /// `rules sign-seed` mutates a field the signature commits to.
    /// Skipped at load time — enforces NOTHING.
    SkippedSignatureInvalid,
}

impl RuleEnforcement {
    /// Stable wire token for JSON / doctor projections. Never
    /// renamed without a lockstep surface sweep.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Enforced => "enforced",
            Self::SkippedUnsigned => "skipped_unsigned",
            Self::SkippedSignatureInvalid => "skipped_signature_invalid",
        }
    }

    /// `true` only when the engine will actually evaluate this rule.
    #[must_use]
    pub fn is_enforced(self) -> bool {
        matches!(self, Self::Enforced)
    }
}

impl std::fmt::Display for RuleEnforcement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Base64url-no-pad (or standard) encoded verifying key written by
/// `ai-memory rules keygen` (Layout 2 in
/// [`crate::cli::rules::load_operator_signing_key_from_dir`]).
pub const OPERATOR_PUBKEY_KEYGEN_FILE: &str = "operator.key.pub";
/// Raw 32-byte verifying key written by the legacy `kp::save` keypair
/// layout (Layout 1 — pairs with `operator.priv`).
pub const OPERATOR_PUBKEY_LEGACY_FILE: &str = "operator.pub";

/// `attest_level` stamped on operator-signed governance rows AND on the
/// `signed_events` audit emissions that record their lifecycle.
///
/// Single source of truth for the `"operator_signed"` attestation
/// string — the CLI re-exports it as
/// [`crate::cli::rules::OPERATOR_SIGNED_LEVEL`] so the rules table
/// (`update_signature`) and the audit chain (`remove_signed`) cannot
/// drift apart on the literal.
pub const OPERATOR_SIGNED_ATTEST_LEVEL: &str = "operator_signed";
