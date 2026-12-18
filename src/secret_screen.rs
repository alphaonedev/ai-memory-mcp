// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.1 W1 / gap G29 — pre-write credential screening.
//!
//! Every store surface (`memory_store` MCP, `POST /api/v1/memories`, CLI)
//! historically accepted caller content with **zero credential screening**:
//! `validate::validate_content` checks shape + length only, so a pasted
//! private key / API token / passphrase was persisted, FTS-indexed,
//! embedded, federated, and surfaced verbatim on recall + forensic export.
//! This module is the **best-effort** screen that closes that leak on the
//! write path (and, via [`crate::secret_screen`] callers, at egress).
//!
//! # Design (5-agent crossroads vote `4d3ea1c5`)
//!
//! * **Anchored structural detectors first; entropy is only a TIEBREAK.**
//!   Shannon entropy alone cannot tell a base64 image thumbnail, a 40-hex
//!   git SHA, or a dashed UUID from a credential, so this module NEVER
//!   refuses on entropy alone. Each detector is a named, anchored pattern
//!   (a vendor/format prefix + a charset + a length floor); entropy is
//!   consulted only to confirm a prefix match is high-density enough to be
//!   a real secret (so `sk-example` / `ghp_REDACTED_in_docs` do not trip).
//!   Benign high-entropy content (UUID / hex hash / base64 blob) passes by
//!   construction — it matches no anchored prefix.
//!
//! * **Origin-aware disposition is the CALLER's choice, not this module's.**
//!   This module reports WHAT it found ([`ScreenOutcome`]); the SAL write
//!   sites decide REFUSE (caller-origin writes) vs REDACT (federation
//!   receive / L2 recovery / internal re-store, where a refusal would break
//!   CRDT convergence or the capture-first guarantee). See
//!   [`SecretScreenMode`].
//!
//! * **Credential forms without a vendor prefix (#8855).** The submodule
//!   `credential_forms` adds four single-pass detectors run after the
//!   prefix table: a URL userinfo password for database and broker schemes
//!   (`postgres://user:pass@host`), a `password` / `passwd` / `pwd`
//!   assignment (`:`, `=`, `:=`, `=>`), a Slack `xox[abprs]-` token and a
//!   Stripe `sk_live_` / `rk_live_` key. Placeholders, type annotations,
//!   environment lookups and comparisons are accepted by named shape only.
//!
//! The patterns are named consts (pm-v3.1: no scattered magic literals).
//! This file is on the `check-vendor-literals.sh` allow-list because the
//! detector table legitimately names vendor token prefixes (`xai-`, `sk-`,
//! `ghp_`) — they are the routing key of a credential pattern, exactly the
//! `src/mine.rs::Format::Claude` precedent.

use std::sync::OnceLock;

/// Per-write screening disposition.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Deserialize,
    serde::Serialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SecretScreenMode {
    /// No screening — byte-identical to the pre-W1 write path. The explicit
    /// opt-out (mirrors the secure-default convention of
    /// `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`).
    Off,
    /// Store the row but replace each detected credential span with a
    /// redaction placeholder; emit a `secret.redacted` audit row. The
    /// forced mode on federation-receive / recovery / internal re-store
    /// paths (a refusal there would break convergence / capture-first).
    Redact,
    /// Refuse the write with a typed error; emit a `secret.refused` audit
    /// row. The secure default for caller-origin writes.
    #[default]
    Refuse,
}

impl SecretScreenMode {
    /// Parse the `AI_MEMORY_SECRET_SCREEN_MODE` token (case-insensitive,
    /// trimmed). Unrecognized → `None` so the resolver can fall through to
    /// the next precedence layer.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "redact" => Some(Self::Redact),
            "refuse" => Some(Self::Refuse),
            _ => None,
        }
    }

    /// The canonical lowercase token (for config echo / audit).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Redact => "redact",
            Self::Refuse => "refuse",
        }
    }

    /// Strictness ordering for signed-store reconciliation (#9555):
    /// `Off (0) < Redact (1) < Refuse (2)`.
    #[must_use]
    pub const fn strictness(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Redact => 1,
            Self::Refuse => 2,
        }
    }
}

/// The result of screening one content string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScreenOutcome {
    /// No credential pattern detected — store the content unchanged.
    Clean,
    /// One or more credential patterns detected.
    Hit {
        /// The distinct detector kinds that fired (sorted, deduped) — for
        /// the audit row + the refusal reason.
        kinds: Vec<&'static str>,
        /// The content with every detected span replaced by
        /// [`REDACTION_PLACEHOLDER`] (used by REDACT mode).
        redacted: String,
    },
}

/// The span replacement used in REDACT mode.
pub const REDACTION_PLACEHOLDER: &str = "[REDACTED:secret]";

mod credential_forms;
mod detectors;
mod structured;
mod views;

#[cfg(test)]
mod screen_tests;

pub use structured::{
    redact_checkpoint_for_storage, redact_memory_for_receive, redact_memory_for_receive_checked,
    redact_memory_for_storage, redact_memory_for_storage_checked, redact_memory_for_storage_forced,
    redact_metadata_values, redact_pending_action_for_storage, redact_signal_for_storage,
    screen_json_field_for_caller, screen_text_field_for_caller,
};

#[cfg(test)]
use detectors::DottedRun;
use detectors::{
    redact_aws_keys, redact_jwts, redact_pem_blocks, redact_prefixed_tokens, token_at,
};
use structured::{CarveOutMode, carveout_string_is_attestation_leaf};

pub use views::{
    KIND_DEPTH_BOUND, KIND_RESIDUAL, KIND_SIZE_BOUND, MAX_NESTED_SCREEN_DEPTH,
    MAX_VIEW_SCREEN_BYTES,
};

/// #8855 round 2 (ruling (e)) — a write funnel's refusal of a row whose
/// redacted copy still screens as a hit ([`KIND_RESIDUAL`]). No row is
/// stored from such a copy; the [`std::fmt::Display`] text is the exact
/// reason the funnels return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidualRefusal {
    /// The sorted, deduplicated kinds of every residual field.
    pub kinds: Vec<&'static str>,
}

impl std::fmt::Display for ResidualRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "content rejected: credential material remains after redaction ({}); \
             the write is refused and no row is stored",
            self.kinds.join(", ")
        )
    }
}

impl std::error::Error for ResidualRefusal {}

// ── Detector kind tags (named; surfaced in the audit row + refusal) ──────
const KIND_PEM_PRIVATE_KEY: &str = "pem_private_key";
const KIND_AWS_ACCESS_KEY: &str = "aws_access_key_id";
const KIND_GITHUB_TOKEN: &str = "github_token";
const KIND_OPENAI_KEY: &str = "openai_style_key";
const KIND_XAI_KEY: &str = "xai_key";
const KIND_JWT: &str = "jwt";
const KIND_BEARER_TOKEN: &str = "bearer_token";

// ── Anchored markers (named consts — pm-v3.1) ────────────────────────────
const PEM_BEGIN_MARKER: &str = "-----BEGIN";
const PEM_PRIVATE_KEY_MARKER: &str = "PRIVATE KEY-----";
const AWS_AKIA_PREFIX: &str = "AKIA";
const GITHUB_PAT_PREFIX: &str = "ghp_";
const GITHUB_FINEGRAINED_PREFIX: &str = "github_pat_";
const OPENAI_KEY_PREFIX: &str = "sk-";
const XAI_KEY_PREFIX: &str = "xai-";
const BEARER_PREFIX: &str = "Bearer ";

/// Minimum token length after a `sk-` / `xai-` / `ghp_` / `Bearer ` prefix
/// for it to be considered a real secret (filters short doc placeholders).
const MIN_PREFIXED_TOKEN_LEN: usize = 20;
/// Shannon-entropy floor (bits/char) a prefixed token must clear to count
/// as a real secret. ~3.5 keeps base64/hex tokens in while rejecting
/// `sk-example_placeholder_value` style low-entropy fillers.
const MIN_TOKEN_ENTROPY_BITS: f64 = 3.5;
/// AWS access-key id is exactly `AKIA` + 16 uppercase-alnum chars.
const AWS_KEY_BODY_LEN: usize = 16;
/// One histogram bin per byte value (the entropy confirmation's table).
const BYTE_VALUE_BINS: usize = 256;

/// Screen a content string for embedded credentials.
///
/// Anchored detectors run first; for prefix-based detectors a Shannon
/// entropy + length check confirms the candidate is a real secret (entropy
/// is never a standalone trigger). Returns [`ScreenOutcome::Clean`] when
/// nothing fires.
///
/// #8855 round 2: fail closed by construction. The redacted copy and its
/// decoded views (escapes, invisible characters, fullwidth / homoglyph
/// letters, `%XX`) are screened again (see [`views`]); a copy that still
/// screens as a hit is reported with [`KIND_RESIDUAL`] and becomes the
/// placeholder whole, and the write funnels refuse it
/// ([`ResidualRefusal`]).
#[must_use]
pub fn screen(content: &str) -> ScreenOutcome {
    let (kinds, redacted) = views::screen_with_views(content, screen_once);
    if kinds.is_empty() {
        ScreenOutcome::Clean
    } else {
        ScreenOutcome::Hit { kinds, redacted }
    }
}

/// One pass of every detector over `content`: the kinds found (unsorted)
/// and the redacted copy.
fn screen_once(content: &str) -> (Vec<&'static str>, String) {
    let mut kinds: Vec<&'static str> = Vec::new();
    let mut redacted = content.to_string();

    // 1. PEM private key block (any algorithm) — structural, no entropy gate.
    // Two `contains` passes over the input (#9599 meter).
    charge_scan(content.len().saturating_mul(2));
    if content.contains(PEM_BEGIN_MARKER) && content.contains(PEM_PRIVATE_KEY_MARKER) {
        kinds.push(KIND_PEM_PRIVATE_KEY);
        redacted = redact_pem_blocks(&redacted);
    }

    // 2. Prefix-anchored token detectors (each entropy+length confirmed).
    let prefix_detectors: [(&str, &'static str); 5] = [
        (GITHUB_FINEGRAINED_PREFIX, KIND_GITHUB_TOKEN),
        (GITHUB_PAT_PREFIX, KIND_GITHUB_TOKEN),
        (OPENAI_KEY_PREFIX, KIND_OPENAI_KEY),
        (XAI_KEY_PREFIX, KIND_XAI_KEY),
        (BEARER_PREFIX, KIND_BEARER_TOKEN),
    ];
    for (prefix, kind) in prefix_detectors {
        if let Some(redacted_after) = redact_prefixed_tokens(&redacted, prefix, kind, &mut kinds) {
            redacted = redacted_after;
        }
    }

    // 3. AWS access-key id: AKIA + exactly 16 uppercase-alnum chars.
    if let Some(after) = redact_aws_keys(&redacted, &mut kinds) {
        redacted = after;
    }

    // 4. #8855 credential forms: URL userinfo password, password
    //    assignment, Slack token, Stripe live key (single-pass scans).
    //    Runs before `redact_jwts` so Slack/Stripe tokens placed inside
    //    fake 3-segment `eyJ...` runs are recorded in `kinds` before
    //    `redact_jwts` masks dotted runs (#9362).
    if let Some(after) = credential_forms::redact_credential_forms(&redacted, &mut kinds) {
        redacted = after;
    }

    // 5. JWT: three base64url segments separated by dots, each long enough.
    if let Some(after) = redact_jwts(&redacted, &mut kinds) {
        redacted = after;
    }

    (kinds, redacted)
}

/// #9599 — test-only cost meter for the detectors. Every detector reports
/// the bytes it examines through [`charge_scan`]; a lib test arms a budget
/// and reads the total, which turns "no screened input takes more than
/// linear time" into a deterministic op-count assertion. Release builds
/// compile [`charge_scan`] to nothing.
#[cfg(test)]
pub(crate) mod scan_meter {
    use std::cell::Cell;

    /// The panic text the meter raises when an armed budget is exceeded.
    pub(crate) const BUDGET_EXCEEDED: &str = "secret-screen scan budget exceeded (#9599)";

    thread_local! {
        static COST: Cell<u64> = const { Cell::new(0) };
        static BUDGET: Cell<u64> = const { Cell::new(u64::MAX) };
    }

    /// Add `bytes` examined bytes; panics with [`BUDGET_EXCEEDED`] once the
    /// armed budget is passed so a super-linear detector fails fast.
    pub(crate) fn charge(bytes: usize) {
        let add = u64::try_from(bytes).unwrap_or(u64::MAX);
        let total = COST.with(|c| {
            let v = c.get().saturating_add(add);
            c.set(v);
            v
        });
        if total > BUDGET.with(Cell::get) {
            panic!("{BUDGET_EXCEEDED}");
        }
    }

    /// Reset the counter and arm `budget` for this thread.
    pub(crate) fn arm(budget: u64) {
        COST.with(|c| c.set(0));
        BUDGET.with(|b| b.set(budget));
    }

    /// Disarm the budget and return the cost charged since [`arm`].
    pub(crate) fn disarm() -> u64 {
        BUDGET.with(|b| b.set(u64::MAX));
        COST.with(Cell::get)
    }
}

/// Report `bytes` examined bytes to the #9599 test meter (no-op outside
/// tests).
#[inline]
fn charge_scan(bytes: usize) {
    #[cfg(test)]
    scan_meter::charge(bytes);
    #[cfg(not(test))]
    let _ = bytes;
}

/// The process-wide resolved [`SecretScreenMode`], seeded once at boot from
/// `AppConfig::resolve_secret_screen_mode()` (env > `[security]` > compiled
/// `Refuse`). UNSEEDED it reads as [`SecretScreenMode::Off`] — a raw library
/// embedder that writes via `db::insert` without booting through the config
/// path gets NO surprise content mutation; every real daemon / CLI boots
/// through `daemon_runtime::run`, which seeds the resolved mode (default
/// `Refuse`). Mirrors the `set_db_mmap_size` / `set_age_projection_mode`
/// process-wide-knob pattern.
static SCREEN_MODE: OnceLock<SecretScreenMode> = OnceLock::new();

/// Seed the process-wide screen mode (idempotent — first writer wins, like
/// the other boot-seeded knobs).
pub fn set_screen_mode(mode: SecretScreenMode) {
    let _ = SCREEN_MODE.set(mode);
}

/// The resolved process-wide screen mode (`EffectivePolicy` when installed, else
/// `SCREEN_MODE` fallback / `Off` until seeded).
#[must_use]
pub fn screen_mode() -> SecretScreenMode {
    if let Some(mode) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.secret_screen_mode)
    {
        return mode;
    }
    SCREEN_MODE.get().copied().unwrap_or(SecretScreenMode::Off)
}

/// A caller-origin write refused because it carried credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRefusal {
    /// The detector kinds that fired (sorted, deduped).
    pub kinds: Vec<&'static str>,
}

impl std::fmt::Display for SecretRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "content rejected: appears to contain credential material ({}); \
             set AI_MEMORY_SECRET_SCREEN_MODE=redact to store a masked copy, \
             or =off to disable screening",
            self.kinds.join(", ")
        )
    }
}

impl std::error::Error for SecretRefusal {}

/// CALLER-origin screen (HTTP / MCP / CLI store + update, via
/// `validate::validate_content`). Refuses the write ONLY under
/// [`SecretScreenMode::Refuse`]; `Redact`/`Off` return `Ok` (a `Redact`
/// caller write is masked at the storage funnel, not refused here).
///
/// # Errors
/// [`SecretRefusal`] when the mode is `Refuse` and a credential is detected.
pub fn screen_for_caller(content: &str) -> Result<(), SecretRefusal> {
    if screen_mode() != SecretScreenMode::Refuse {
        return Ok(());
    }
    match screen(content) {
        ScreenOutcome::Clean => Ok(()),
        ScreenOutcome::Hit { kinds, .. } => {
            tracing::warn!(
                target: "secret.refused",
                kinds = ?kinds,
                "refused a caller write that appears to carry credential material"
            );
            Err(SecretRefusal { kinds })
        }
    }
}

/// STORAGE-funnel screen for ONE string. When the mode is not `Off` and a
/// credential is detected, returns the REDACTED content to persist instead —
/// NEVER refuses, so federation-receive / recovery / internal re-store paths
/// preserve CRDT convergence + the capture-first guarantee (the 5-agent
/// vote's killer objection). Returns `None` when the content is clean or
/// screening is `Off`.
///
/// # What is (and is not) wired to this function — #3049 claims-truth fix
///
/// This is the per-STRING primitive, NOT the memory-row funnel. The
/// origin-blind backstop the memory lane runs is the whole-row wrapper
/// [`redact_memory_for_storage`], which is what is actually wired into
/// `db::insert` (`storage::insert_inner`), `db::insert_if_newer`,
/// `storage::merge_inbound`, the postgres store path
/// (`store::postgres::screen_storage_memory`), and the forensic bundle.
/// Before #3049 this doc claimed THIS function was "wired into `db::insert` /
/// `db::insert_if_newer` and the postgres store path", which is false and
/// invited the reading that any surface reaching a `db::*` insert inherits a
/// string-level screen. Its own direct non-test callers are the entity-alias
/// canonicalization (`storage::entity_register` on both backends), the
/// forensic bundle's decrypted-content arm, the whole-row / metadata
/// recursions in this module, and the coordination helpers at the bottom of
/// this file. Everything else screens through one of those wrappers or is
/// NOT screened at all — the coordination plane (#2994 caller arm, #3049
/// federation-receive arm) is screened only because it calls the helpers
/// below explicitly.
#[must_use]
pub fn redact_for_storage(content: &str) -> Option<String> {
    redact_string_noting(content, &mut Vec::new())
}

fn redact_string_always(content: &str, residual: &mut Vec<&'static str>) -> Option<String> {
    match screen(content) {
        ScreenOutcome::Clean => None,
        ScreenOutcome::Hit { kinds, redacted } => {
            if kinds.contains(&KIND_RESIDUAL) {
                residual.extend(kinds.iter().copied());
            }
            tracing::warn!(
                target: "secret.redacted",
                kinds = ?kinds,
                "redacted credential material from stored content (origin-blind funnel)"
            );
            Some(redacted)
        }
    }
}

/// [`redact_for_storage`], noting the kinds of a residual hit (one that
/// carries [`KIND_RESIDUAL`]) in `residual` for the checked funnels.
fn redact_string_noting(content: &str, residual: &mut Vec<&'static str>) -> Option<String> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_string_always(content, residual)
}

// ── #1844 (CWE-312) — title / tags / metadata screening ──────────────────
//
// G29 (above) closed the leak on memory `content` only. Finding #1844 is
// that `title`, `tags`, and `metadata` are equally stored cleartext, FTS-
// indexed, federated, and forensic-exported — so a credential pasted into
// any of them leaks exactly the way a content-credential did pre-G29. The
// 5-agent vote (`4d3ea1c5`) chose OPTION C: extend the SAME screen to those
// fields, with ONE structural carve-out so the legitimate base64 Ed25519
// signatures / attestation JWTs / pubkeys that the #626 / #1464 attestation
// machinery writes into `metadata` are NOT false-refused or mangled (which
// would break federation convergence + the signed-write contract).

/// Metadata keys eligible for the #1844 / #9362 attestation string-leaf
/// carve-out — the canonical crypto/system field set.
///
/// #9362: the former wildcard `_b64` suffix exemption is REMOVED. Only keys on
/// the exact closed allowlist ([`METADATA_SCREEN_CARVE_OUT_KEYS`] plus
/// [`METADATA_SCREEN_ATTESTATION_B64_KEYS`]) may be exempted, and ONLY for
/// flat leaf string values matching the canonical attestation shape
/// ([`carveout_string_is_attestation_leaf`]). Nested objects/arrays and
/// arbitrary caller-chosen `*_b64` keys are ALWAYS screened and redacted.
pub const METADATA_SCREEN_CARVE_OUT_KEYS: &[&str] = &[
    "write_signature",
    "host_signature_b64",
    "host_pubkey_b64",
    "agent_pubkey",
    "agent_id",
    "signature",
    "citations",
    // Reference the canonical metadata-key const (SSOT) rather than re-scatter
    // the literal — keeps the no-hardcoded-literals gate green (pm-v3.1).
    crate::META_KEY_CONSOLIDATED_FROM_AGENTS,
    "imported_from_agent_id",
    "model_family",
];

/// #9362 — closed exact allowlist of system `*_b64` attestation metadata keys
/// outside [`METADATA_SCREEN_CARVE_OUT_KEYS`]. Replaces the former wildcard
/// `_b64` suffix rule (`CARVE_OUT_B64_SUFFIX`).
pub const METADATA_SCREEN_ATTESTATION_B64_KEYS: &[&str] = &["attestation_b64"];

/// #9362 — exact closed subset of allowlisted keys that may legitimately carry
/// a compact JWS (`eyJ...`) attestation token. All other allowlisted keys
/// (including Ed25519 signature fields like `write_signature`, `signature`,
/// `host_signature_b64`, which carry raw base64/hex signatures, not JWTs) only
/// pass when [`screen`] reports [`ScreenOutcome::Clean`].
const ATTESTATION_JWT_CARVE_OUT_KEYS: &[&str] = &["attestation_b64"];

/// #9362 — maximum base64url byte length accepted for segment 1 (JOSE header)
/// of an allowlisted attestation JWT leaf (decodes to ≤ 3 KiB, strictly ≤ 4 KiB).
const ATTESTATION_JWT_MAX_HEADER_B64_LEN: usize = 4096;

/// #9362 — maximum base64url byte length accepted for segment 2 (JWT payload)
/// of an allowlisted attestation JWT leaf (decodes to ≤ 48 KiB, strictly ≤ 64 KiB).
const ATTESTATION_JWT_MAX_PAYLOAD_B64_LEN: usize = 65_536;

/// True iff `key` is on the exact closed attestation carve-out allowlist
/// ([`METADATA_SCREEN_CARVE_OUT_KEYS`] or [`METADATA_SCREEN_ATTESTATION_B64_KEYS`]).
/// Never matches arbitrary `*_b64` caller keys (#9362).
#[must_use]
fn metadata_key_is_carved_out(key: &str) -> bool {
    METADATA_SCREEN_CARVE_OUT_KEYS.contains(&key)
        || METADATA_SCREEN_ATTESTATION_B64_KEYS.contains(&key)
}

/// CALLER-origin metadata screen (#1844 / #9362): recurses the structured
/// value and runs [`screen_for_caller`] on every STRING LEAF except flat
/// leaf strings under the closed attestation allowlist that match the
/// canonical attestation shape ([`carveout_string_is_attestation_leaf`]).
/// Nested objects/arrays under ANY key (including allowlisted keys) are
/// always screened with zero carve-outs. Refuses ONLY under
/// [`SecretScreenMode::Refuse`].
///
/// # Errors
/// [`SecretRefusal`] for the first unexempted string leaf that, under `Refuse`
/// mode, carries credential material.
pub fn screen_metadata_values_for_caller(meta: &serde_json::Value) -> Result<(), SecretRefusal> {
    if screen_mode() != SecretScreenMode::Refuse {
        return Ok(());
    }
    screen_value_leaves(meta)
}

/// Recursive worker for [`screen_metadata_values_for_caller`].
fn screen_value_leaves(val: &serde_json::Value) -> Result<(), SecretRefusal> {
    screen_value_leaves_with_mode(val, CarveOutMode::AttestationLeaves)
}

/// Mode-aware caller-screen recursion mirroring [`redact_value_leaves_noting`]:
/// only TOP-LEVEL flat leaf string values under an exact closed-allowlist key
/// matching [`carveout_string_is_attestation_leaf`] are exempted; every child
/// descent into a nested object or array unconditionally switches to
/// [`CarveOutMode::ScreenAll`].
fn screen_value_leaves_with_mode(
    val: &serde_json::Value,
    mode: CarveOutMode,
) -> Result<(), SecretRefusal> {
    match val {
        serde_json::Value::String(s) => screen_for_caller(s),
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let carved = metadata_key_is_carved_out(k);
                let exempt = match mode {
                    CarveOutMode::AttestationLeaves
                        if carved
                            && v.as_str()
                                .is_some_and(|s| carveout_string_is_attestation_leaf(k, s)) =>
                    {
                        true
                    }
                    CarveOutMode::AttestationLeaves | CarveOutMode::ScreenAll => false,
                };
                if exempt {
                    continue;
                }
                screen_value_leaves_with_mode(v, CarveOutMode::ScreenAll)?;
            }
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                screen_value_leaves_with_mode(v, CarveOutMode::ScreenAll)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "secret_screen_linear_9599_tests.rs"]
mod linear_9599_tests;
