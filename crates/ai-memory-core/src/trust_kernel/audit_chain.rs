// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 6 (`#10874` / `#10830 S3-P0-1` / `#1930`): Pure Tamper-Evident
//! Signed Audit Chain Verifier Step, Irreversible v1->v2 Ratchet, and
//! Length-Prefixed Canonical Framing Kernel.

/// Domain-separation prefix for transitive v2 `signed_events` chain-hash bytes.
pub const AUDIT_CHAIN_V2_DOMAIN: &[u8] = b"ai-memory/signed-events/chain-v2\0";

/// Pure policy decision for `signed_events::canonical::chain_hash_v2_enabled`:
/// under `asi-hard`, `AI_MEMORY_CHAIN_HASH_V1_COMPAT` is ALWAYS refused so a
/// hardened node can never downgrade its audit chain to non-transitive v1.
#[must_use]
pub const fn chain_hash_v2_enabled_policy(compat_requested: bool, is_asi_hard: bool) -> bool {
    if !compat_requested {
        return true;
    }
    is_asi_hard
}

/// Outcome of verifying one row's sequence contiguity & `prev_hash` linkage
/// inside `signed_events::chain_verify::verify_chain_with_keyring`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditChainStepOutcome {
    /// `true` iff sequence contiguity held (`seq > 0 && seq == expected_seq`).
    pub seq_ok: bool,
    /// `true` iff `prev_hash` linkage held without v2->v1 downgrade.
    pub link_ok: bool,
    /// Monotonically latched `seen_v2_link` after this row (once `true`, NEVER
    /// reverts to `false`).
    pub next_seen_v2_link: bool,
}

/// Pure single-row audit chain step matching `verify_chain_with_keyring`.
///
/// Guarantees:
/// 1. Non-positive (`seq <= 0`) or non-contiguous (`seq != expected_seq`)
///    rows ALWAYS set `seq_ok = false`.
/// 2. Any `prev_hash_len != 32` ALWAYS sets `link_ok = false`.
/// 3. Genesis row (`seq == 1 && lower == 0`) requires `prev_hash == ZERO_HASH`.
/// 4. Transitive v2 match latches `next_seen_v2_link = true` permanently.
/// 5. Once `seen_v2_link == true`, a v1-only match (`!matches_v2 && matches_v1`)
///    ALWAYS fails closed (`link_ok = false`), making the v1 -> v2 upgrade
///    ratchet irreversible.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_audit_chain_step(
    seq: i64,
    expected_seq: i64,
    lower: i64,
    prev_hash_len: usize,
    prev_hash_is_zero: bool,
    matches_v2_hash: bool,
    matches_v1_hash: bool,
    seen_v2_link: bool,
) -> AuditChainStepOutcome {
    let seq_ok = seq > 0 && seq == expected_seq;
    let (link_ok, next_seen_v2_link) = if prev_hash_len != 32 {
        (false, seen_v2_link)
    } else if seq == 1 && lower == 0 {
        (prev_hash_is_zero, seen_v2_link)
    } else if matches_v2_hash {
        (true, true)
    } else {
        (!seen_v2_link && matches_v1_hash, seen_v2_link)
    };
    AuditChainStepOutcome {
        seq_ok,
        link_ok,
        next_seen_v2_link,
    }
}

/// Append a big-endian `u64` length-prefixed field (`#1930` injective framing)
/// so no data byte inside any field can collide with field boundaries.
pub fn push_lp_u64_be(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Real production v1 canonical audit chain-hash bytes (`#1930`), called
/// directly by `ai-memory-security::signed_events::canonical::canonical_chain_bytes`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn canonical_audit_frame_v1(
    id: &[u8],
    agent_id: &[u8],
    event_type: &[u8],
    payload_hash: &[u8],
    signature: &[u8],
    attest_level: &[u8],
    timestamp: &[u8],
    sequence: i64,
    cause_hash: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        id.len()
            + agent_id.len()
            + event_type.len()
            + payload_hash.len()
            + signature.len()
            + attest_level.len()
            + timestamp.len()
            + 8
            + 8 * 8
            + 1
            + cause_hash.map_or(0, |c| 8 + c.len()),
    );
    push_lp_u64_be(&mut out, id);
    push_lp_u64_be(&mut out, agent_id);
    push_lp_u64_be(&mut out, event_type);
    push_lp_u64_be(&mut out, payload_hash);
    push_lp_u64_be(&mut out, signature);
    push_lp_u64_be(&mut out, attest_level);
    push_lp_u64_be(&mut out, timestamp);
    out.extend_from_slice(&sequence.to_be_bytes());
    match cause_hash {
        Some(cause) => {
            out.push(1);
            push_lp_u64_be(&mut out, cause);
        }
        None => out.push(0),
    }
    out
}

/// Real production v2 transitive canonical audit chain-hash bytes (`#10830`),
/// prepending [`AUDIT_CHAIN_V2_DOMAIN`] and appending length-prefixed `prev_hash`.
/// Called directly by `ai-memory-security::signed_events::canonical::canonical_chain_bytes_v2`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn canonical_audit_frame_v2(
    id: &[u8],
    agent_id: &[u8],
    event_type: &[u8],
    payload_hash: &[u8],
    signature: &[u8],
    attest_level: &[u8],
    timestamp: &[u8],
    sequence: i64,
    cause_hash: Option<&[u8]>,
    prev_hash: &[u8],
) -> Vec<u8> {
    let body = canonical_audit_frame_v1(
        id,
        agent_id,
        event_type,
        payload_hash,
        signature,
        attest_level,
        timestamp,
        sequence,
        cause_hash,
    );
    let mut out =
        Vec::with_capacity(AUDIT_CHAIN_V2_DOMAIN.len() + body.len() + 8 + prev_hash.len());
    out.extend_from_slice(AUDIT_CHAIN_V2_DOMAIN);
    out.extend_from_slice(&body);
    push_lp_u64_be(&mut out, prev_hash);
    out
}
