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
}

/// Timestamp-eligible historical public-key candidates for attestation verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPubkeyAt {
    pub candidate_pubkeys_b64: Vec<String>,
    pub history_exists: bool,
}
