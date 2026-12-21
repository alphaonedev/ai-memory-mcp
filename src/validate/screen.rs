// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 (`ai-memory-core`) pre-write credential screening engine lifted from
//! `crate::secret_screen` (#1821 / #1844 / #8855 / #9362 / #9599 / #10749).
//!
//! Kept in L0 under `crate::validate::screen` so L0 `validate` enforces the
//! exact fail-closed caller credential screen directly with ZERO bypass window
//! and ZERO upward `validate -> secret_screen` dependency. `crate::secret_screen`
//! re-exports every public symbol verbatim.

use std::sync::atomic::{AtomicU8, Ordering};

use crate::validate::{KIND_OPENAI_KEY, KIND_XAI_KEY, XAI_KEY_PREFIX};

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

pub(crate) mod credential_forms;
pub(crate) mod detectors;
mod structured;
pub(crate) mod views;

pub use structured::{
    redact_checkpoint_for_storage, redact_memory_for_receive, redact_memory_for_receive_checked,
    redact_memory_for_storage, redact_memory_for_storage_checked, redact_memory_for_storage_forced,
    redact_metadata_values, redact_pending_action_for_storage, redact_signal_for_storage,
    screen_json_field_for_caller, screen_text_field_for_caller,
};

#[cfg(not(test))]
use detectors::redact_jwts;
#[cfg(test)]
pub(crate) use detectors::{DottedRun, redact_jwts};
use detectors::{redact_aws_keys, redact_pem_blocks, redact_prefixed_tokens, token_at};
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
pub(crate) const KIND_PEM_PRIVATE_KEY: &str = "pem_private_key";
pub(crate) const KIND_AWS_ACCESS_KEY: &str = "aws_access_key_id";
pub(crate) const KIND_GITHUB_TOKEN: &str = "github_token";
pub(crate) const KIND_JWT: &str = "jwt";
pub(crate) const KIND_BEARER_TOKEN: &str = "bearer_token";

// ── Anchored markers (named consts — pm-v3.1) ────────────────────────────
pub(crate) const PEM_BEGIN_MARKER: &str = "-----BEGIN";
pub(crate) const PEM_PRIVATE_KEY_MARKER: &str = "PRIVATE KEY-----";
pub(crate) const AWS_AKIA_PREFIX: &str = "AKIA";
pub(crate) const GITHUB_PAT_PREFIX: &str = "ghp_";
pub(crate) const GITHUB_FINEGRAINED_PREFIX: &str = "github_pat_";
pub(crate) const OPENAI_KEY_PREFIX: &str = "sk-";
pub(crate) const BEARER_PREFIX: &str = "Bearer ";

/// Minimum token length after a `sk-` / `xai-` / `ghp_` / `Bearer ` prefix
/// for it to be considered a real secret (filters short doc placeholders).
pub(crate) const MIN_PREFIXED_TOKEN_LEN: usize = 20;
/// Shannon-entropy floor (bits/char) a prefixed token must clear to count
/// as a real secret. ~3.5 keeps base64/hex tokens in while rejecting
/// `sk-example_placeholder_value` style low-entropy fillers.
pub(crate) const MIN_TOKEN_ENTROPY_BITS: f64 = 3.5;
/// AWS access-key id is exactly `AKIA` + 16 uppercase-alnum chars.
pub(crate) const AWS_KEY_BODY_LEN: usize = 16;
/// One histogram bin per byte value (the entropy confirmation's table).
const BYTE_VALUE_BINS: usize = 256;

/// Screen a content string for embedded credentials.
///
/// Anchored detectors run first; for prefix-based detectors a Shannon
/// entropy + length check confirms the candidate is a real secret (entropy
/// is never a standalone trigger). Returns [`ScreenOutcome::Clean`] when
/// nothing fires.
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
    if let Some(after) = credential_forms::redact_credential_forms(&redacted, &mut kinds) {
        redacted = after;
    }

    // 5. JWT: three base64url segments separated by dots, each long enough.
    if let Some(after) = redact_jwts(&redacted, &mut kinds) {
        redacted = after;
    }

    (kinds, redacted)
}

/// Report `bytes` examined bytes to the #9599 test meter (no-op outside tests).
#[inline]
fn charge_scan(bytes: usize) {
    #[cfg(test)]
    scan_meter::charge(bytes);
    #[cfg(not(test))]
    let _ = bytes;
}

const fn encode_mode(mode: SecretScreenMode) -> u8 {
    match mode {
        SecretScreenMode::Off => 1,
        SecretScreenMode::Redact => 2,
        SecretScreenMode::Refuse => 3,
    }
}

const fn decode_mode(code: u8) -> Option<SecretScreenMode> {
    match code {
        1 => Some(SecretScreenMode::Off),
        2 => Some(SecretScreenMode::Redact),
        3 => Some(SecretScreenMode::Refuse),
        _ => None,
    }
}

/// Packed write-once screen-mode slots: low nibble (`0x0F`) holds the legacy
/// `set_screen_mode` slot; high nibble (`0xF0`) holds the boot-installed
/// `EffectivePolicy::secret_screen_mode` mirror (which takes precedence over
/// the legacy slot). Each nibble transitions `0 -> encoded` at most once
/// (first-writer-wins). Unseeded reads as [`SecretScreenMode::Off`].
static SCREEN_MODE: AtomicU8 = AtomicU8::new(0);

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    static THREAD_SCREEN_MODE_OVERRIDE: std::cell::Cell<Option<SecretScreenMode>> =
        const { std::cell::Cell::new(None) };
}

/// Seed the process-wide screen mode (idempotent — first writer wins).
pub fn set_screen_mode(mode: SecretScreenMode) {
    let encoded = encode_mode(mode);
    let _ = SCREEN_MODE.try_update(Ordering::Release, Ordering::Acquire, |cur| {
        if cur & 0x0F == 0 {
            Some(cur | encoded)
        } else {
            None
        }
    });
}

/// Install the boot-resolved `EffectivePolicy::secret_screen_mode` mirror
/// (called solely by `EffectivePolicy::install_global`; first writer wins).
pub(crate) fn install_policy_screen_mode(mode: SecretScreenMode) {
    let encoded = encode_mode(mode) << 4;
    let _ = SCREEN_MODE.try_update(Ordering::Release, Ordering::Acquire, |cur| {
        if cur & 0xF0 == 0 {
            Some(cur | encoded)
        } else {
            None
        }
    });
}

/// Swap the thread-local test `EffectivePolicy` screen-mode override in lockstep
/// with `effective_policy::with_effective_policy`.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn swap_thread_screen_mode_override(
    mode: Option<SecretScreenMode>,
) -> Option<SecretScreenMode> {
    THREAD_SCREEN_MODE_OVERRIDE.with(|slot| slot.replace(mode))
}

/// The resolved process-wide screen mode (`EffectivePolicy` when installed, else
/// `SCREEN_MODE` fallback / `Off` until seeded).
#[must_use]
pub fn screen_mode() -> SecretScreenMode {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(mode) = THREAD_SCREEN_MODE_OVERRIDE.with(std::cell::Cell::get) {
        return mode;
    }
    let packed = SCREEN_MODE.load(Ordering::Acquire);
    if let Some(mode) = decode_mode(packed >> 4) {
        return mode;
    }
    decode_mode(packed & 0x0F).unwrap_or(SecretScreenMode::Off)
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
/// [`SecretScreenMode::Refuse`]; `Redact`/`Off` return `Ok`.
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

/// STORAGE-funnel screen for ONE string. Returns the REDACTED content when the
/// mode is not `Off` and a credential is detected, or `None` otherwise.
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

/// [`redact_for_storage`], noting the kinds of a residual hit in `residual`.
fn redact_string_noting(content: &str, residual: &mut Vec<&'static str>) -> Option<String> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_string_always(content, residual)
}

/// Metadata keys eligible for the #1844 / #9362 attestation string-leaf
/// carve-out — the canonical crypto/system field set.
pub const METADATA_SCREEN_CARVE_OUT_KEYS: &[&str] = &[
    "write_signature",
    "host_signature_b64",
    "host_pubkey_b64",
    "agent_pubkey",
    "agent_id",
    "signature",
    "citations",
    crate::META_KEY_CONSOLIDATED_FROM_AGENTS,
    "imported_from_agent_id",
    "model_family",
];

/// #9362 — closed exact allowlist of system `*_b64` attestation metadata keys
/// outside [`METADATA_SCREEN_CARVE_OUT_KEYS`].
pub const METADATA_SCREEN_ATTESTATION_B64_KEYS: &[&str] = &["attestation_b64"];

/// #9362 — exact closed subset of allowlisted keys that may legitimately carry
/// a compact JWS (`eyJ...`) attestation token.
const ATTESTATION_JWT_CARVE_OUT_KEYS: &[&str] = &["attestation_b64"];

/// #9362 — maximum base64url byte length accepted for segment 1 (JOSE header).
const ATTESTATION_JWT_MAX_HEADER_B64_LEN: usize = 4096;

/// #9362 — maximum base64url byte length accepted for segment 2 (JWT payload).
const ATTESTATION_JWT_MAX_PAYLOAD_B64_LEN: usize = 65_536;

/// True iff `key` is on the exact closed attestation carve-out allowlist.
#[must_use]
fn metadata_key_is_carved_out(key: &str) -> bool {
    METADATA_SCREEN_CARVE_OUT_KEYS.contains(&key)
        || METADATA_SCREEN_ATTESTATION_B64_KEYS.contains(&key)
}

/// CALLER-origin metadata screen (#1844 / #9362): recurses the structured
/// value and runs [`screen_for_caller`] on every STRING LEAF except flat
/// leaf strings under the closed attestation allowlist that match the
/// canonical attestation shape.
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

/// Mode-aware caller-screen recursion mirroring `redact_value_leaves_noting`.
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

/// #9599 — test-only cost meter for the detectors.
#[cfg(test)]
pub(crate) mod scan_meter {
    use std::cell::Cell;

    /// The panic text the meter raises when an armed budget is exceeded.
    pub(crate) const BUDGET_EXCEEDED: &str = "secret-screen scan budget exceeded (#9599)";

    thread_local! {
        static METER: Cell<(u64, u64)> = const { Cell::new((0, u64::MAX)) };
    }

    /// Add `bytes` examined bytes; panics with [`BUDGET_EXCEEDED`] once the
    /// armed budget is passed so a super-linear detector fails fast.
    pub(crate) fn charge(bytes: usize) {
        let add = u64::try_from(bytes).unwrap_or(u64::MAX);
        let (total, budget) = METER.with(|m| {
            let (cost, budget) = m.get();
            let next = cost.saturating_add(add);
            m.set((next, budget));
            (next, budget)
        });
        if total > budget {
            panic!("{BUDGET_EXCEEDED}");
        }
    }

    /// Reset the counter and arm `budget` for this thread.
    pub(crate) fn arm(budget: u64) {
        METER.with(|m| m.set((0, budget)));
    }

    /// Disarm the budget and return the cost charged since [`arm`].
    pub(crate) fn disarm() -> u64 {
        METER.with(|m| {
            let (cost, _) = m.get();
            m.set((cost, u64::MAX));
            cost
        })
    }
}

#[cfg(test)]
mod screen_tests;
