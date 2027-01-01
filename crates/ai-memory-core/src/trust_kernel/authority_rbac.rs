// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 10 (`#10874` / `#8494` / `#8574` / `#3289`): Pure HTTP/MCP Caller
//! Authority, Key-Bound Admin Role & mTLS Agent-Binding Mode Kernel.
//!
//! Called directly by `ai-memory-http::admin_role` and
//! `ai-memory-security::mtls_agent_binding` so the exact Kani/Lean-proved
//! admission predicates govern credential mutations and mTLS binding resolution.

/// Outcome of deciding whether a credential-mutating admin principal is admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PubkeyBindOutcome {
    /// Admitted via enrolled per-agent key / signature attestation, OR keyless
    /// bootstrap with explicit operator header-trust opt-in and verified empty registry.
    Admit,
    /// Refused: caller is only a header claim and header-trust is not enabled.
    RefuseClaimedAdmin,
    /// Refused: operator enabled header-trust, but at least one key is enrolled
    /// in the authoritative registry (enrolled registry is the backstop, `#8574`).
    RefuseRegistryEnrolled,
    /// Refused fail-closed: authoritative registry could not be read (`#8574`).
    RefuseRegistryUnreadable,
}

/// Pure `#8494` / `#8574` credential-mutation admin admission gate:
/// 1. Key-bound (`KeyAuthenticated` / `SignatureAttested`) is ALWAYS admitted.
/// 2. Non-key-bound without `header_trust_opt_in` is ALWAYS refused (`RefuseClaimedAdmin`).
/// 3. Non-key-bound WITH `header_trust_opt_in`:
///    - If `!registry_readable` -> ALWAYS fails closed (`RefuseRegistryUnreadable`).
///    - If `registry_has_keys` -> ALWAYS fails closed (`RefuseRegistryEnrolled`).
///    - Only an explicitly verified-empty readable registry permits bootstrap (`Admit`).
#[must_use]
pub const fn evaluate_pubkey_bind_admission(
    is_key_bound: bool,
    header_trust_opt_in: bool,
    registry_readable: bool,
    registry_has_keys: bool,
) -> PubkeyBindOutcome {
    if is_key_bound {
        return PubkeyBindOutcome::Admit;
    }
    if !header_trust_opt_in {
        return PubkeyBindOutcome::RefuseClaimedAdmin;
    }
    if !registry_readable {
        return PubkeyBindOutcome::RefuseRegistryUnreadable;
    }
    if registry_has_keys {
        return PubkeyBindOutcome::RefuseRegistryEnrolled;
    }
    PubkeyBindOutcome::Admit
}

/// Pure mTLS agent-binding mode mirroring `mtls_agent_binding::AgentBindingMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtlsBindingModeKind {
    /// Disabled.
    Off,
    /// Log mismatches, do not reject.
    Warn,
    /// Fail closed on missing/mismatched client certificate pin.
    Enforce,
}

/// Pure `#3289` mTLS agent-binding mode resolver over raw ASCII bytes:
/// - Unset (`!has_raw`): `Enforce` when `map_configured`, else `Off`.
/// - Set (`has_raw`): case-insensitive ASCII `"off"`, `"warn"`, `"enforce"`
///   (trimmed of ASCII whitespace); ANY empty or unknown token returns `None`
///   (fail closed, never silent fallback).
#[must_use]
pub const fn resolve_mtls_binding_mode_bytes(
    has_raw: bool,
    raw: &[u8],
    map_configured: bool,
) -> Option<MtlsBindingModeKind> {
    if !has_raw {
        return Some(if map_configured {
            MtlsBindingModeKind::Enforce
        } else {
            MtlsBindingModeKind::Off
        });
    }
    let mut start = 0;
    let mut end = raw.len();
    while start < end && matches!(raw[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    while end > start && matches!(raw[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    let len = end - start;
    const fn eq_icase(buf: &[u8], start: usize, len: usize, lit: &[u8]) -> bool {
        if len != lit.len() {
            return false;
        }
        let mut i = 0;
        while i < len {
            if buf[start + i].to_ascii_lowercase() != lit[i] {
                return false;
            }
            i += 1;
        }
        true
    }
    if eq_icase(raw, start, len, b"off") {
        Some(MtlsBindingModeKind::Off)
    } else if eq_icase(raw, start, len, b"warn") {
        Some(MtlsBindingModeKind::Warn)
    } else if eq_icase(raw, start, len, b"enforce") {
        Some(MtlsBindingModeKind::Enforce)
    } else {
        None
    }
}
