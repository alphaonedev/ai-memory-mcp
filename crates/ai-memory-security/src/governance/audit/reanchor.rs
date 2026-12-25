// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Crypto-agility re-anchor ceremony checkpoint builder and verifier.

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::VerifyingKey;

// v1.0.0 #2004 (R75 · spec §5.3) + #10521 (PQC-P1-3) — re-anchor ceremony
// checkpoint builder & verifier, parameterized over `SuiteId`/`SuiteVerifier`.

/// Reserved `checkpoints.namespace` for re-anchor ceremony anchors.
pub const REANCHOR_CHECKPOINT_NAMESPACE: &str = "_reanchor_ceremony";

/// `checkpoints.title` stamped on every re-anchor ceremony anchor.
const REANCHOR_CHECKPOINT_TITLE: &str = "crypto-agility re-anchor";

/// `checkpoints.created_by` / `resolved_by` pseudo-actor for re-anchor anchors.
pub const REANCHOR_RESOLVED_BY: &str = "audit:reanchor";

/// Schema version embedded in the re-anchor `resolution` JSON (`"v": N`).
const REANCHOR_RESOLUTION_VERSION: i64 = 1;

/// The signed `resolution` payload of a [`crate::models::ConditionType::ReAnchor`]
/// checkpoint (spec §5.3). Carries the FROZEN ceremony artifact — the canonical
/// `re-anchor/v1` CBOR pre-image + its detached new-suite countersignature —
/// base64 (STANDARD) encoded. The authoritative signed bytes are the CBOR (a
/// verifier `decode_re_anchor_v1`s it, NEVER trusts a re-derived projection);
/// the enclosing checkpoint envelope signature then binds this whole payload
/// into the K1-pinnable row.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ReAnchorResolutionWire {
    /// Resolution schema version (`REANCHOR_RESOLUTION_VERSION`).
    v: i64,
    /// Base64 (STANDARD) of canonical `re-anchor/v1` CBOR pre-image.
    re_anchor_cbor: String,
    /// Base64 (STANDARD) of detached `re-anchor/v1` countersignature.
    re_anchor_sig: String,
    /// Advisory suite tag (#10521, PQC-P1-3); defaults to 0 (Ed25519) for v1.0.0 rows.
    #[serde(default)]
    suite_id: u64,
}

/// Build + sign a `ConditionType::ReAnchor` checkpoint for `SuiteId::Ed25519Sha256`.
///
/// # Errors
/// Propagates [`build_signed_reanchor_checkpoint_for_suite`].
pub fn build_signed_reanchor_checkpoint(
    prior_head_hash: &[u8],
    prior_head_sequence: u64,
    anchored_at: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    build_signed_reanchor_checkpoint_for_suite(
        prior_head_hash,
        prior_head_sequence,
        crate::identity::suite::SuiteId::Ed25519Sha256,
        anchored_at,
        now,
        keypair,
    )
}

/// Parameterized re-anchor checkpoint builder for an explicit enrolled [`SuiteId`] (#10521).
///
/// # Errors
/// Fails if `keypair` is public-only or checkpoint resolution signing fails.
pub fn build_signed_reanchor_checkpoint_for_suite(
    prior_head_hash: &[u8],
    prior_head_sequence: u64,
    new_suite: crate::identity::suite::SuiteId,
    anchored_at: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    use crate::identity::re_anchor::{
        SignableReAnchorV1, canonical_cbor_re_anchor_v1, sign_re_anchor,
    };
    use crate::models::{CheckpointState, ConditionType};

    let signing_key = keypair.private.as_ref().ok_or_else(|| {
        anyhow!("re-anchor ceremony requires a private witness key (public-only)")
    })?;

    let signable = SignableReAnchorV1 {
        prior_chain_head_hash: prior_head_hash,
        prior_head_sequence,
        new_suite_tag: new_suite.tag(),
        anchored_at,
    };
    let cbor = canonical_cbor_re_anchor_v1(&signable);
    let sig = sign_re_anchor(signing_key, &signable);

    let wire = ReAnchorResolutionWire {
        v: REANCHOR_RESOLUTION_VERSION,
        re_anchor_cbor: B64.encode(&cbor),
        re_anchor_sig: B64.encode(sig),
        suite_id: new_suite.tag(),
    };
    // to_string on this fixed-shape struct is infallible in practice; still
    // propagate rather than persist a signed-but-empty resolution (which a
    // read-back would reject as MalformedResolution) — degrade-never-corrupt.
    let resolution =
        serde_json::to_string(&wire).context("serialize re-anchor ceremony resolution")?;

    let mut cp = crate::models::Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: REANCHOR_CHECKPOINT_NAMESPACE.to_string(),
        title: REANCHOR_CHECKPOINT_TITLE.to_string(),
        condition_type: ConditionType::ReAnchor,
        condition: serde_json::Value::Null,
        state: CheckpointState::Resolved,
        created_by: REANCHOR_RESOLVED_BY.to_string(),
        resolved_by: Some(REANCHOR_RESOLVED_BY.to_string()),
        resolution: Some(resolution),
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: Some(now),
        metadata: serde_json::Value::Null,
    };
    crate::identity::checkpoint_attest::sign_resolution_into(&mut cp, keypair)
        .context("sign re-anchor ceremony resolution")?;
    Ok(cp)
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

/// Verify a re-anchor ceremony checkpoint K1-pinned to `enrolled_witness_vk`.
///
/// # Errors
/// A [`ReAnchorCheckpointError`] describing the first failing step.
pub fn verify_reanchor_checkpoint(
    cp: &crate::models::Checkpoint,
    enrolled_witness_vk: &VerifyingKey,
) -> Result<crate::identity::re_anchor::ReAnchorRecord, ReAnchorCheckpointError> {
    verify_reanchor_checkpoint_with_verifier(
        cp,
        enrolled_witness_vk,
        crate::identity::suite::verifier_for_suite(crate::identity::suite::SuiteId::Ed25519Sha256),
    )
}

/// Verify a re-anchor ceremony checkpoint through an explicit [`SuiteVerifier`] (#10521).
///
/// # Errors
/// A [`ReAnchorCheckpointError`] describing the first failing step.
pub fn verify_reanchor_checkpoint_with_verifier(
    cp: &crate::models::Checkpoint,
    enrolled_witness_vk: &VerifyingKey,
    verifier: &dyn crate::identity::suite::SuiteVerifier,
) -> Result<crate::identity::re_anchor::ReAnchorRecord, ReAnchorCheckpointError> {
    use crate::identity::re_anchor::{decode_re_anchor_v1, verify_re_anchor_with_verifier};
    use crate::identity::suite::verify_suite_binding;
    use crate::models::ConditionType;

    if cp.condition_type != ConditionType::ReAnchor {
        return Err(ReAnchorCheckpointError::NotReAnchor);
    }
    if cp.resolver_pubkey.as_slice() != enrolled_witness_vk.to_bytes().as_slice() {
        return Err(ReAnchorCheckpointError::PubkeyNotEnrolled);
    }
    if !crate::identity::checkpoint_attest::verify(cp) {
        return Err(ReAnchorCheckpointError::EnvelopeInvalid);
    }
    let res = cp
        .resolution
        .as_deref()
        .ok_or(ReAnchorCheckpointError::MalformedResolution)?;
    let wire: ReAnchorResolutionWire =
        serde_json::from_str(res).map_err(|_| ReAnchorCheckpointError::MalformedResolution)?;
    if wire.v != REANCHOR_RESOLUTION_VERSION {
        return Err(ReAnchorCheckpointError::MalformedResolution);
    }
    verify_suite_binding(verifier.suite_id(), wire.suite_id)
        .map_err(|e| ReAnchorCheckpointError::CountersignatureInvalid(e.into()))?;
    let cbor = B64
        .decode(wire.re_anchor_cbor.as_bytes())
        .map_err(|_| ReAnchorCheckpointError::MalformedResolution)?;
    let sig = B64
        .decode(wire.re_anchor_sig.as_bytes())
        .map_err(|_| ReAnchorCheckpointError::MalformedResolution)?;

    let record = decode_re_anchor_v1(&cbor).map_err(ReAnchorCheckpointError::DecodeFailed)?;
    verify_re_anchor_with_verifier(
        &enrolled_witness_vk.to_bytes(),
        verifier,
        &record.as_signable(),
        &sig,
    )
    .map_err(ReAnchorCheckpointError::CountersignatureInvalid)?;
    Ok(record)
}
