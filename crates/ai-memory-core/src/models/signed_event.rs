// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 audit-chain row DTO (`SignedEvent`).
//!
//! Lifted out of `crate::signed_events::canonical` into L0 so
//! `crate::models::capture_turn` can carry `SignedEvent` without an upward
//! edge to L1. Re-exported verbatim by `crate::signed_events`, where the
//! signing and canonical-framing impls remain.

/// One row of the `signed_events` audit table.
///
/// `id` is a UUIDv4 minted by the writer; `payload_hash` is the
/// 32-byte SHA-256 over the canonical-CBOR bytes that H2 hashed for
/// the original signature; `signature` mirrors the source row's
/// `memory_links.signature` (NULL when the source write was
/// unsigned).
///
/// `prev_hash` and `sequence` are populated by
/// `crate::signed_events::append_signed_event` (writer fills them from the
/// current chain head — callers MUST NOT set them) and by `row_to_event` on
/// read (selecting back rows from the table).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignedEvent {
    pub id: String,
    pub agent_id: String,
    pub event_type: String,
    pub payload_hash: Vec<u8>,
    pub signature: Option<Vec<u8>>,
    pub attest_level: String,
    pub timestamp: String,
    /// v34 — SHA-256 (32 bytes) over the canonical-bytes encoding of
    /// the preceding row, or 32 zero bytes for the first row. Filled
    /// by `crate::signed_events::append_signed_event` at insert time; callers
    /// MUST NOT pre-populate this field — any value set by the caller is
    /// ignored. Use `..SignedEvent::default()` at the struct-literal
    /// tail to leave this empty.
    pub prev_hash: Vec<u8>,
    /// v34 — monotonically-increasing chain rank starting at 1.
    /// Filled by `crate::signed_events::append_signed_event` at insert time;
    /// callers MUST NOT pre-populate this field — any value set by the caller
    /// is ignored. Use `..SignedEvent::default()` at the struct-literal
    /// tail to leave this zero.
    pub sequence: i64,
    /// v73 (#1822, v0.9.0 G5a) — audit cause-binding. When `Some`, a
    /// 32-byte SHA-256 over the screened, identity-only pre-image of
    /// the TRIGGERING CAUSE of this write (see `compute_cause_hash`).
    /// `None` when no cause is bound (additive — not every event needs
    /// one yet). Present-only in the chain: a `None` cause contributes
    /// ZERO bytes and ZERO separators to `canonical_chain_bytes`, so
    /// legacy rows hash byte-identically to pre-v73. When present it is
    /// ALSO folded into the per-row Ed25519 signing input, so tampering
    /// the cause is caught by BOTH the next row's `prev_hash` link and
    /// this row's own signature. Set explicitly (or left `None` via
    /// `..SignedEvent::default()`); unlike `prev_hash`/`sequence` this
    /// IS a caller-supplied field carried verbatim into the row.
    pub cause_hash: Option<Vec<u8>>,
    /// #10830 (`NHI-P1-5`) — optional verifying-key identifier
    /// (`key_id_of(&vk)`, 64 lowercase hex SHA-256 of the 32-byte Ed25519
    /// public key) that signed this row. Enables multi-year daemon, recorder,
    /// and operator key rotation without breaking verification of historical
    /// rows. `None` for legacy pre-v1.0.5 rows or unsigned rows.
    pub key_id: Option<String>,
    /// #10521 (`PQC-P1-3`) — algorithm-suite identifier for this row's
    /// signature (`0` = Ed25519-SHA256, `1` = reserved ML-DSA-65, `2` =
    /// reserved Hybrid Ed25519+ML-DSA-65). Defaults to `0` for legacy rows.
    pub suite_id: i32,
}
