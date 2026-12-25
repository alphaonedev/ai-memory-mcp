// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 DTOs for versioned agent public-key history.

/// One versioned row from `agent_pubkey_history`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPubkeyVersion {
    pub agent_id: String,
    pub version: i64,
    pub pubkey_b64: String,
    pub bind_authority: String,
    pub proof_nonce: Option<String>,
    pub bound_at: String,
    pub superseded_at: Option<String>,
    /// NHI-P0-2 (#10830) — RFC3339 instant this key was revoked, if any.
    /// A revoked key MUST NEVER mint new `agent_attested` writes (even with
    /// backdated `created_at` timestamps inside its historical window).
    pub revoked_at: Option<String>,
    /// NHI-P0-2 (#10830) — optional RFC3339 instant from which compromise is
    /// suspected (`LineageReason::Revocation` provenance).
    pub compromised_from: Option<String>,
    /// #10521 (`PQC-P1-1`) — algorithm-suite tag for `pubkey_b64` (`0` =
    /// Ed25519, `1` = reserved ML-DSA-65, `2` = reserved Hybrid
    /// Ed25519+ML-DSA-65). Defaults to `0` for classical Ed25519 keys.
    pub suite_id: i32,
}

/// Timestamp-eligible historical public-key candidates for attestation verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPubkeyAt {
    pub candidate_pubkeys_b64: Vec<String>,
    pub history_exists: bool,
    /// NHI-P0-2 (#10830) — public keys covering the queried timestamp (or
    /// agent lineage) that have been REVOKED. Kept separate from
    /// `candidate_pubkeys_b64` so write/ingest paths can distinguish "signed
    /// by a revoked key" (hard refusal / quarantine) from "unenrolled".
    pub revoked_pubkeys_b64: Vec<String>,
}
