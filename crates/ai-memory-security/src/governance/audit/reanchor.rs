// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Crypto-agility re-anchor ceremony checkpoint builder and verifier.

use anyhow::Result;
use ed25519_dalek::VerifyingKey;

pub use super::reanchor_suite::{
    build_signed_reanchor_checkpoint_with_signer, build_signed_reanchor_checkpoint_with_suite,
    verify_reanchor_checkpoint_with_suite, verify_reanchor_checkpoint_with_verifier,
};

// ---------------------------------------------------------------------------
// v1.0.0 #2004 (R75 · spec §5.3 · vote `4d3ea1c5`) — RE-ANCHOR CEREMONY ANCHOR
// ---------------------------------------------------------------------------
//
// Crypto-agility bridge: per-record PQ signatures are forbidden (spec §2.4),
// so post-quantum strength binds at CHECKPOINT granularity via a re-anchor
// ceremony — the new-suite key countersigns "seen prior chain head H @ seq N"
// under a new suite ([`crate::identity::re_anchor`], FROZEN §5.3 format). This
// block WIRES that frozen primitive into the same off-daemon-custody,
// K1-pinnable `checkpoints`-row persistence the #1822 audit-head witness uses:
// the ceremony record's canonical CBOR + its detached countersignature ride in
// a signed [`crate::models::ConditionType::ReAnchor`] checkpoint resolution,
// so the anchor is loadable + verifiable exactly like a witness anchor. The
// re-anchor signer is the SAME distinct off-daemon audit-witness custody key
// (a separate PQ-capable key becomes its own enrolment lever at the v1.x
// suite flip; the universal per-class `suite_tag` stays v1.x-deferred).

/// Reserved `checkpoints.namespace` the re-anchor ceremony anchors live in.
/// Distinct so an operator can grep the crypto-agility bridge records apart
/// from coordination checkpoints and the witness anchors (the
/// [`WITNESS_CHECKPOINT_NAMESPACE`] precedent).
pub const REANCHOR_CHECKPOINT_NAMESPACE: &str = "_reanchor_ceremony";

/// `checkpoints.title` stamped on every re-anchor ceremony anchor.
pub(super) const REANCHOR_CHECKPOINT_TITLE: &str = "crypto-agility re-anchor";

/// `checkpoints.created_by` / `resolved_by` pseudo-actor for re-anchor anchors.
pub const REANCHOR_RESOLVED_BY: &str = "audit:reanchor";

/// Schema version embedded in the re-anchor `resolution` JSON (`"v": N`).
pub(super) const REANCHOR_RESOLUTION_VERSION: i64 = 1;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct ReAnchorResolutionWire {
    /// Resolution schema version (`REANCHOR_RESOLUTION_VERSION`).
    pub(super) v: i64,
    /// Base64 (STANDARD) of [`crate::identity::re_anchor::canonical_cbor_re_anchor_v1`]
    /// — the exact pre-image the detached signature is computed over.
    pub(super) re_anchor_cbor: String,
    /// Base64 (STANDARD) of the detached `re-anchor/v1` countersignature.
    pub(super) re_anchor_sig: String,
}

/// Build + SIGN a resolved [`crate::models::ConditionType::ReAnchor`] checkpoint
/// countersigning the prior-suite chain head (`prior_head_hash` @
/// `prior_head_sequence`) at wall-clock `now` (epoch seconds) / `anchored_at`
/// (RFC3339), using [`SuiteId::Ed25519Sha256`] via
/// [`build_signed_reanchor_checkpoint_with_suite`].
///
/// # Errors
/// - `keypair` is public-only (cannot produce the detached countersignature).
/// - Propagates the [`crate::identity::checkpoint_attest::sign_resolution_into`] envelope error.
pub fn build_signed_reanchor_checkpoint(
    prior_head_hash: &[u8],
    prior_head_sequence: u64,
    anchored_at: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    build_signed_reanchor_checkpoint_with_suite(
        prior_head_hash,
        prior_head_sequence,
        anchored_at,
        now,
        keypair,
        crate::identity::suite::SuiteId::Ed25519Sha256,
    )
}

/// Why a [`verify_reanchor_checkpoint`] read-back was refused (spec §5.3).
///
/// Fail-closed: every non-`Ok` disposition is a rejection. The distinct
/// variants are for logs / audit envelopes, mirroring
/// [`crate::identity::re_anchor::ReAnchorError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReAnchorCheckpointError {
    /// The checkpoint is not a [`crate::models::ConditionType::ReAnchor`] anchor.
    NotReAnchor,
    /// The `resolver_pubkey` did not equal the ENROLLED witness key (K1 pin).
    PubkeyNotEnrolled,
    /// The checkpoint envelope signature did not validate over its resolution.
    EnvelopeInvalid,
    /// The `resolution` was absent, not the expected schema version, or its
    /// base64 CBOR / signature fields did not decode.
    MalformedResolution,
    /// The embedded CBOR failed the frozen `re-anchor/v1` structural decode.
    DecodeFailed(crate::identity::re_anchor::ReAnchorDecodeError),
    /// The detached countersignature (or its suite cross-check) failed.
    CountersignatureInvalid(crate::identity::re_anchor::ReAnchorError),
}

impl ReAnchorCheckpointError {
    /// Stable machine-readable tag for logs + JSON error envelopes.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::NotReAnchor => "reanchor_checkpoint_not_reanchor",
            Self::PubkeyNotEnrolled => "reanchor_checkpoint_pubkey_not_enrolled",
            Self::EnvelopeInvalid => "reanchor_checkpoint_envelope_invalid",
            Self::MalformedResolution => "reanchor_checkpoint_malformed_resolution",
            Self::DecodeFailed(e) => e.tag(),
            Self::CountersignatureInvalid(e) => e.tag(),
        }
    }
}

impl std::fmt::Display for ReAnchorCheckpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.tag())
    }
}

impl std::error::Error for ReAnchorCheckpointError {}

/// Verify a re-anchor ceremony checkpoint read back from either backend
/// (spec §5.3 / §2.4), K1-pinned to the OUT-OF-BAND `enrolled_witness_vk`.
///
/// The check order is deliberate and fail-closed:
/// 1. the anchor is a [`crate::models::ConditionType::ReAnchor`];
/// 2. K1 pin — `resolver_pubkey` equals the enrolled witness key (the anchor
///    never self-describes its trust root);
/// 3. the checkpoint ENVELOPE signature validates over the resolution
///    ([`crate::checkpoints::verify`]);
/// 4. the embedded CBOR passes the FROZEN `re-anchor/v1` structural decode
///    ([`crate::identity::re_anchor::decode_re_anchor_v1`]) — the persisted
///    bytes are decoded, never a re-derived projection;
/// 5. the detached countersignature validates under the enrolled key + the
///    §2.4 suite cross-check ([`crate::identity::re_anchor::verify_re_anchor`]).
///
/// # Errors
/// A [`ReAnchorCheckpointError`] describing the first failing step.
pub fn verify_reanchor_checkpoint(
    cp: &crate::models::Checkpoint,
    enrolled_witness_vk: &VerifyingKey,
) -> Result<crate::identity::re_anchor::ReAnchorRecord, ReAnchorCheckpointError> {
    verify_reanchor_checkpoint_with_suite(
        cp,
        enrolled_witness_vk,
        crate::identity::suite::SuiteId::Ed25519Sha256,
    )
}
