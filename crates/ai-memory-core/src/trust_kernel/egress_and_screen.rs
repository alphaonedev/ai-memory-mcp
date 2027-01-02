// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 15 (`#10874` / `#3823`): Pure Inference Egress SSRF / Plaintext
//! Off-Host Admission & Inbound Secret-Screening Attestation-Drop Kernel.
//!
//! Called directly by `ai-memory-security::egress::admission` and
//! `ai-memory-security::secret_screen`.

/// Inference egress policy mode mirroring `egress::InferenceEgressMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressPolicyMode {
    /// Allow HTTPS off-host and loopback endpoints; STILL refuse plaintext off-host HTTP (`#3823`).
    Allow,
    /// Refuse ALL inference egress unconditionally.
    Deny,
    /// Permit ONLY verified loopback endpoints; refuse every non-loopback host.
    LoopbackOnly,
}

/// Pure `#3823` inference-plane egress admission gate:
/// - `Deny` -> ALWAYS `false`.
/// - `LoopbackOnly` -> `is_loopback` ONLY.
/// - `Allow` -> `!(is_plaintext_http && !is_loopback)` (off-host plaintext HTTP
///   is ALWAYS refused even under `Allow`!).
#[must_use]
pub const fn evaluate_egress_policy(
    mode: EgressPolicyMode,
    is_plaintext_http: bool,
    is_loopback: bool,
) -> bool {
    match mode {
        EgressPolicyMode::Deny => false,
        EgressPolicyMode::LoopbackOnly => is_loopback,
        EgressPolicyMode::Allow => !(is_plaintext_http && !is_loopback),
    }
}

/// Pure secret-screening write-signature invalidation predicate:
/// whenever inbound secret redaction mutates memory content (`was_redacted == true`),
/// any caller-supplied `write_signature` MUST be dropped (`true`) so redacted
/// content can never carry a mismatched signature over pre-redaction bytes.
#[must_use]
pub const fn should_drop_write_signature_after_screen(was_redacted: bool) -> bool {
    was_redacted
}
