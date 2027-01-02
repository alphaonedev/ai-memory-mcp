// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 11 (`#10874` / `#1956` / `#10521`): Pure At-Rest PQC Envelope v3
//! (`0x06`), AAD Binding & Crypto-Erase (`0x04`) Dispatch Kernel.
//!
//! Called directly by `ai-memory-security::encryption::{seal, envelope_v3}` so
//! every at-rest envelope version byte, crypto-erase marker, unbound-open refusal,
//! and ML-KEM-1024 header length check executes the exact Kani/Lean-proved logic.

/// Wire version byte for legacy per-agent AEAD envelopes (`0x02`).
pub const WIRE_VER_LEGACY_AGENT: u8 = 0x02;
/// Wire version byte for per-record DEK-wrapped AES-256-GCM envelopes (`0x03`).
pub const WIRE_VER_PER_RECORD: u8 = 0x03;
/// Wire version byte for crypto-erased (destroyed key) tombstone envelopes (`0x04`, `#1956`).
pub const WIRE_VER_ERASED: u8 = 0x04;
/// Wire version byte for scope-bound envelopes requiring `(agent_id, memory_id)` AAD (`0x05`).
pub const WIRE_VER_SCOPE_BOUND: u8 = 0x05;
/// Wire version byte for CNSA 2.0 Envelope v3 (ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM, `0x06`).
pub const WIRE_VER_PQC_V3: u8 = 0x06;
/// Wire version byte reserved for future PQC scope-bound envelopes (fail closed, `0x07`).
pub const WIRE_VER_RESERVED_PQC: u8 = 0x07;
/// Active Envelope v3 suite identifier (`ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM`).
pub const V3_SUITE_MLKEM1024_AES256GCM: u8 = 0x01;
/// Exact FIPS 203 ML-KEM-1024 ciphertext length in bytes.
pub const V3_MLKEM1024_CT_LEN: u16 = 1568;
/// Minimum total wire bytes for a valid Envelope v3 (`4 + 1568 + 12 + 48 + 12 + 16 = 1660`).
pub const V3_MIN_WIRE_BYTES: usize = 4 + 1568 + 12 + 48 + 12 + 16;

/// Classification of the leading scheme-version byte of an `encrypted_envelope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeVersionDispatch {
    /// `0x02`: legacy per-agent AEAD envelope.
    LegacyAgent,
    /// `0x03`: per-record DEK-wrapped AEAD envelope.
    PerRecord,
    /// `0x04`: crypto-erased; unrecoverable fail-closed on every read path.
    Erased,
    /// `0x05`: scope-bound AEAD envelope (requires bound AAD).
    ScopeBound,
    /// `0x06`: PQC Envelope v3 (requires bound `(agent_id, memory_id)` AAD).
    PqcV3,
    /// `0x07`: reserved future PQC envelope (always fail closed).
    ReservedPqc,
    /// Any other byte or empty slice (fail closed).
    Unknown,
}

/// Classify an at-rest envelope's leading version byte.
#[must_use]
pub const fn classify_envelope_version(first_byte: Option<u8>) -> EnvelopeVersionDispatch {
    match first_byte {
        Some(WIRE_VER_LEGACY_AGENT) => EnvelopeVersionDispatch::LegacyAgent,
        Some(WIRE_VER_PER_RECORD) => EnvelopeVersionDispatch::PerRecord,
        Some(WIRE_VER_ERASED) => EnvelopeVersionDispatch::Erased,
        Some(WIRE_VER_SCOPE_BOUND) => EnvelopeVersionDispatch::ScopeBound,
        Some(WIRE_VER_PQC_V3) => EnvelopeVersionDispatch::PqcV3,
        Some(WIRE_VER_RESERVED_PQC) => EnvelopeVersionDispatch::ReservedPqc,
        _ => EnvelopeVersionDispatch::Unknown,
    }
}

/// Whether an unbound `open_content` call (missing `(agent_id, memory_id)` AAD
/// binding) may proceed on `dispatch`: ONLY `LegacyAgent` (`0x02`) or `PerRecord`
/// (`0x03`). `Erased` (`0x04`), `ScopeBound` (`0x05`), `PqcV3` (`0x06`),
/// `ReservedPqc` (`0x07`), and `Unknown` ALL fail closed.
#[must_use]
pub const fn unbound_open_admitted(dispatch: EnvelopeVersionDispatch) -> bool {
    matches!(
        dispatch,
        EnvelopeVersionDispatch::LegacyAgent | EnvelopeVersionDispatch::PerRecord
    )
}

/// Whether a bound `open_content_bound` call may attempt decryption on `dispatch`:
/// NEVER `Erased` (`0x04`), NEVER `ReservedPqc` (`0x07`), NEVER `Unknown`.
#[must_use]
pub const fn bound_open_admitted(dispatch: EnvelopeVersionDispatch) -> bool {
    matches!(
        dispatch,
        EnvelopeVersionDispatch::LegacyAgent
            | EnvelopeVersionDispatch::PerRecord
            | EnvelopeVersionDispatch::ScopeBound
            | EnvelopeVersionDispatch::PqcV3
    )
}

/// Outcome of validating an Envelope v3 wire header (`0x06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeV3HeaderOutcome {
    /// Valid header & minimum payload length (`>= 1660` bytes).
    Valid,
    /// Buffer shorter than 4-byte prefix.
    TooShortPrefix,
    /// Leading version byte is not `0x06`.
    WrongVersion,
    /// Suite byte is not `0x01` (ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM).
    UnsupportedSuite,
    /// Embedded `kem_len` does not equal `1568` (ML-KEM-1024).
    InvalidKemLen,
    /// Total buffer length is shorter than `1660` bytes (truncated wrap/nonce/tag).
    TruncatedBody,
}

/// Pure Envelope v3 wire-header validator called directly by `EnvelopeV3::from_bytes`.
#[must_use]
pub const fn validate_envelope_v3_header(
    total_len: usize,
    version: u8,
    suite_id: u8,
    kem_len: u16,
) -> EnvelopeV3HeaderOutcome {
    if total_len < 4 {
        return EnvelopeV3HeaderOutcome::TooShortPrefix;
    }
    if version != WIRE_VER_PQC_V3 {
        return EnvelopeV3HeaderOutcome::WrongVersion;
    }
    if suite_id != V3_SUITE_MLKEM1024_AES256GCM {
        return EnvelopeV3HeaderOutcome::UnsupportedSuite;
    }
    if kem_len != V3_MLKEM1024_CT_LEN {
        return EnvelopeV3HeaderOutcome::InvalidKemLen;
    }
    if total_len < V3_MIN_WIRE_BYTES {
        return EnvelopeV3HeaderOutcome::TruncatedBody;
    }
    EnvelopeV3HeaderOutcome::Valid
}
