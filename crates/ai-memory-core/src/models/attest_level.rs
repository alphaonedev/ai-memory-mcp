// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 write-attestation level enum (`AttestLevel`).
//!
//! Lifted out of `crate::identity::verify` into L0 so `crate::models::crdt_merge`
//! can rank and stamp write-attestation metadata without upward edges to L1.
//! Re-exported verbatim by `crate::identity::verify::AttestLevel`.

/// Attestation level resolved for a store-path write.
///
/// Stamped into the stored row's metadata so downstream readers can tell a
/// bare `agent_id` claim apart from one cryptographically attested by a
/// holder of the agent's bound private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestLevel {
    /// The write asserted an `agent_id` with no verified signature — a
    /// bare claim. The permissive default for unsigned writes (or writes
    /// whose agent has no bound key) when attestation is not required.
    Claimed,
    /// The write carried an Ed25519 signature that verified against the
    /// `agent_id`'s bound public key — the `agent_id` is attested.
    AgentAttested,
}

impl AttestLevel {
    /// Stable wire string for the `metadata.attest_level` field.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::AgentAttested => "agent_attested",
        }
    }

    /// Monotonic trust rank for the #1719 item-3a attested-identity LWW
    /// tiebreak: a strictly-higher rank wins a same-`updated_at` CRDT
    /// merge tiebreak ahead of the lexical-`id` fallback. `Claimed` (an
    /// unsigned bare claim) is the floor; `AgentAttested` (a verified
    /// signature against the bound key) outranks it.
    ///
    /// Resolved via an explicit method rather than a derived `Ord` so the
    /// wire enum stays non-comparable (the #970 enum-discipline convention
    /// `Tier` follows) — the rank is a merge-policy concern, not an
    /// intrinsic ordering of the variants.
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Claimed => 0,
            Self::AgentAttested => 1,
        }
    }
}
