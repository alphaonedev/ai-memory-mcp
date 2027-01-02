// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 17 (`#10874` / `#3167` / `#3200` / `#2477` / spec §2.3, §5.2, §5.3):
//! Pure Identity Cryptographic Spine (Byzantine Equivocation Safety,
//! Principal-Root -> Subkey Delegation Validity Window, PQ Checkpoint Re-Anchor)
//! & Live `asi-hard` Boot-Floor Byte Grammar Kernel.
//!
//! Called directly by `ai-memory-security::identity::{equivocation, subkey_cert, re_anchor}`
//! and `ai-memory-security::security_profile::floors`.

/// Pure outcome of verifying a Byzantine equivocation proof (`spec §5.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EquivocationDecisionKind {
    /// Confirmed genuine Byzantine double-signing (NEVER a false accusation!).
    Equivocation,
    /// Sound cryptographic divergence, but lineage epoch is unresolvable (withheld!).
    Indeterminate,
    /// Invalid signature on A or B.
    SignatureInvalid,
    /// Attestations name different subjects.
    SubjectMismatch,
    /// Attestations are in different epochs.
    EpochMismatch,
    /// Attestations are at different head sequences.
    SequenceMismatch,
    /// Same head hash (agreement, not equivocation).
    SameHash,
}

/// Pure `spec §5.2` Byzantine equivocation gate:
/// - Cryptographic signatures (`sigs_valid`) checked FIRST.
/// - Exact divergence key `(subject_match && epoch_match && seq_match && hash_differs)`.
/// - `Equivocation` returned ONLY when ALL cryptographic + divergence checks pass
///   AND `epoch_confirmed == true`; an unresolvable epoch ALWAYS yields
///   `Indeterminate` (zero false accusations!).
#[must_use]
pub const fn evaluate_equivocation_verdict(
    sigs_valid: bool,
    subject_match: bool,
    epoch_match: bool,
    seq_match: bool,
    hash_differs: bool,
    epoch_confirmed: bool,
) -> EquivocationDecisionKind {
    if !sigs_valid {
        return EquivocationDecisionKind::SignatureInvalid;
    }
    if !subject_match {
        return EquivocationDecisionKind::SubjectMismatch;
    }
    if !epoch_match {
        return EquivocationDecisionKind::EpochMismatch;
    }
    if !seq_match {
        return EquivocationDecisionKind::SequenceMismatch;
    }
    if !hash_differs {
        return EquivocationDecisionKind::SameHash;
    }
    if epoch_confirmed {
        EquivocationDecisionKind::Equivocation
    } else {
        EquivocationDecisionKind::Indeterminate
    }
}

/// Pure `spec §2.3` subkey-certificate validity window check:
/// - Unparseable timestamp (`!all_parsed`) ALWAYS fails closed (`false`).
/// - Admits iff `now_secs >= not_before_secs && now_secs <= not_after_secs`
///   (inverted windows `not_before > not_after` are structurally impossible to satisfy).
#[must_use]
pub const fn evaluate_subkey_validity_window(
    all_parsed: bool,
    now_secs: i64,
    not_before_secs: i64,
    not_after_secs: i64,
) -> bool {
    all_parsed && now_secs >= not_before_secs && now_secs <= not_after_secs
}

/// Pure `spec §5.3` PQ checkpoint re-anchor verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReAnchorStepOutcome {
    /// Suite bound, signature well-formed, and strict cryptographic check passed.
    Valid,
    /// Advisory `new_suite_tag` failed binding against enrolled suite (checked FIRST!).
    SuiteError,
    /// Signature length invalid for enrolled suite.
    MalformedSignature,
    /// Cryptographic countersignature verification failed.
    SignatureInvalid,
}

/// Pure `spec §5.3` re-anchor gate enforcing strict check ordering:
/// suite cross-check FIRST -> signature length -> cryptographic verification.
#[must_use]
pub const fn evaluate_re_anchor_step(
    suite_ok: bool,
    sig_len_ok: bool,
    sig_valid: bool,
) -> ReAnchorStepOutcome {
    if !suite_ok {
        return ReAnchorStepOutcome::SuiteError;
    }
    if !sig_len_ok {
        return ReAnchorStepOutcome::MalformedSignature;
    }
    if !sig_valid {
        return ReAnchorStepOutcome::SignatureInvalid;
    }
    ReAnchorStepOutcome::Valid
}

/// Trim leading/trailing 4-byte ASCII whitespace (`SP | HTAB | CR | LF`,
/// excluding form-feed `0x0C` for exact parity with Lean 4 `String.trimAscii`).
const fn trim_ascii_bounds(raw: &[u8]) -> (usize, usize) {
    let mut s = 0;
    let mut e = raw.len();
    while s < e && matches!(raw[s], b' ' | b'\t' | b'\r' | b'\n') {
        s += 1;
    }
    while e > s && matches!(raw[e - 1], b' ' | b'\t' | b'\r' | b'\n') {
        e -= 1;
    }
    (s, e)
}

const fn eq_icase_slice(buf: &[u8], start: usize, end: usize, lit_lower: &[u8]) -> bool {
    let len = end - start;
    if len != lit_lower.len() {
        return false;
    }
    let mut i = 0;
    while i < len {
        if buf[start + i].to_ascii_lowercase() != lit_lower[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// House truthy env grammar (`1` / `true` / `yes` / `on`, ASCII case-insensitive,
/// trimmed) — `#3167` SSOT called directly by `security_profile::floors::is_truthy`.
#[must_use]
pub const fn is_truthy_env_bytes(raw: &[u8]) -> bool {
    let (s, e) = trim_ascii_bounds(raw);
    eq_icase_slice(raw, s, e, b"1")
        || eq_icase_slice(raw, s, e, b"true")
        || eq_icase_slice(raw, s, e, b"yes")
        || eq_icase_slice(raw, s, e, b"on")
}

/// House falsy env grammar (`0` / `false` / `no` / `off`, ASCII case-insensitive,
/// trimmed) — `#3200` SSOT called directly by `security_profile::floors::is_falsy`.
/// Disjoint from [`is_truthy_env_bytes`] for ALL byte slices.
#[must_use]
pub const fn is_falsy_env_bytes(raw: &[u8]) -> bool {
    let (s, e) = trim_ascii_bounds(raw);
    eq_icase_slice(raw, s, e, b"0")
        || eq_icase_slice(raw, s, e, b"false")
        || eq_icase_slice(raw, s, e, b"no")
        || eq_icase_slice(raw, s, e, b"off")
}

/// `AI_MEMORY_SECRET_SCREEN_MODE` `asi-hard` floor: ONLY `"refuse"` (trimmed, ci).
#[must_use]
pub const fn secret_screen_refuse_bytes(raw: &[u8]) -> bool {
    let (s, e) = trim_ascii_bounds(raw);
    eq_icase_slice(raw, s, e, b"refuse")
}

/// `#2477` `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS` `asi-hard` floor: safe iff
/// NOT truthy (`!is_truthy_env_bytes(raw)`).
#[must_use]
pub const fn plaintext_peers_hatch_safe_bytes(raw: &[u8]) -> bool {
    !is_truthy_env_bytes(raw)
}
