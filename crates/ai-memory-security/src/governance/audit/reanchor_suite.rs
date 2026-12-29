// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`SEC-P3-2` / `#10521`) — suite-parameterized and generic
//! detached-signer/verifier entry points for crypto-agility re-anchor
//! checkpoints, split out of `reanchor.rs` to stay under QUAL-10 ceilings.

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::VerifyingKey;

use super::reanchor::{
    REANCHOR_CHECKPOINT_NAMESPACE, REANCHOR_CHECKPOINT_TITLE, REANCHOR_RESOLUTION_VERSION,
    REANCHOR_RESOLVED_BY, ReAnchorCheckpointError, ReAnchorResolutionWire,
};

/// `#10830` (`SEC-P3-2` / `#10521`) — suite-parameterized sibling of
/// [`super::reanchor::build_signed_reanchor_checkpoint`]. Binds `new_suite.tag()`
/// inside the frozen `re-anchor/v1` CBOR pre-image and delegates signing to
/// [`build_signed_reanchor_checkpoint_with_signer`] so future PQC suites
/// (ML-DSA-65 / hybrid) plug directly into the same checkpoint envelope.
///
/// # Errors
/// - `keypair` is public-only.
/// - Propagates CBOR / envelope signing errors.
pub fn build_signed_reanchor_checkpoint_with_suite(
    prior_head_hash: &[u8],
    prior_head_sequence: u64,
    anchored_at: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
    new_suite: crate::identity::suite::SuiteId,
) -> Result<crate::models::Checkpoint> {
    if new_suite != crate::identity::suite::SuiteId::Ed25519Sha256 {
        anyhow::bail!(
            "suite {} requires ML-DSA-87 key material; use build_signed_reanchor_checkpoint_with_pqc",
            new_suite.as_str()
        );
    }
    use ed25519_dalek::Signer as _;
    let signing_key = keypair.private.as_ref().ok_or_else(|| {
        anyhow!("re-anchor ceremony requires a private witness key (public-only)")
    })?;
    build_signed_reanchor_checkpoint_with_signer(
        prior_head_hash,
        prior_head_sequence,
        new_suite.tag(),
        anchored_at,
        now,
        keypair,
        |cbor| Ok(signing_key.sign(cbor).to_bytes().to_vec()),
    )
}

/// `#10521` Phase 3 — build + sign a `re-anchor/v1` ceremony checkpoint for
/// ANY active [`crate::identity::suite::SuiteId`] (`Ed25519Sha256`, `MlDsa87`,
/// or `HybridEd25519MlDsa87`).
///
/// Zero silent fallback: requesting `MlDsa87` or `HybridEd25519MlDsa87` without
/// a signing-capable `pq_keypair` fails closed.
///
/// # Errors
/// Fails if required classical or post-quantum private keys are absent or signing fails.
pub fn build_signed_reanchor_checkpoint_with_pqc(
    prior_head_hash: &[u8],
    prior_head_sequence: u64,
    new_suite: crate::identity::suite::SuiteId,
    anchored_at: &str,
    now: i64,
    envelope_keypair: &crate::identity::keypair::AgentKeypair,
    pq_keypair: Option<&crate::identity::mldsa87::MlDsa87Keypair>,
) -> Result<crate::models::Checkpoint> {
    use crate::identity::suite::SuiteId;
    use ed25519_dalek::Signer as _;
    match new_suite {
        SuiteId::Ed25519Sha256 => {
            let signing_key = envelope_keypair.private.as_ref().ok_or_else(|| {
                anyhow!("re-anchor ceremony requires a private witness key (public-only)")
            })?;
            build_signed_reanchor_checkpoint_with_signer(
                prior_head_hash,
                prior_head_sequence,
                new_suite.tag(),
                anchored_at,
                now,
                envelope_keypair,
                |cbor| Ok(signing_key.sign(cbor).to_bytes().to_vec()),
            )
        }
        SuiteId::MlDsa87 => {
            let pq = pq_keypair.ok_or_else(|| {
                anyhow!("re-anchor ceremony for mldsa87 requires an ML-DSA-87 witness keypair")
            })?;
            build_signed_reanchor_checkpoint_with_signer(
                prior_head_hash,
                prior_head_sequence,
                new_suite.tag(),
                anchored_at,
                now,
                envelope_keypair,
                |cbor| pq.sign(cbor),
            )
        }
        SuiteId::HybridEd25519MlDsa87 => {
            let ed_sk = envelope_keypair.private.as_ref().ok_or_else(|| {
                anyhow!("re-anchor ceremony for hybrid suite requires private Ed25519 witness key")
            })?;
            let pq = pq_keypair.ok_or_else(|| {
                anyhow!(
                    "re-anchor ceremony for hybrid-ed25519-mldsa87 requires an ML-DSA-87 witness keypair"
                )
            })?;
            build_signed_reanchor_checkpoint_with_signer(
                prior_head_hash,
                prior_head_sequence,
                new_suite.tag(),
                anchored_at,
                now,
                envelope_keypair,
                |cbor| crate::identity::mldsa87::hybrid_sign(ed_sk, pq, cbor),
            )
        }
    }
}

/// `#10521` Phase 3 — verify a persisted `re-anchor/v1` checkpoint against an
/// enrolled [`crate::identity::suite::SuiteId`] (`Ed25519Sha256`, `MlDsa87`,
/// or `HybridEd25519MlDsa87`) and its enrolled public key(s).
///
/// Enforces K1 Ed25519 envelope pin, wire `suite_id` + CBOR `new_suite_tag`
/// cross-check, and cryptographic verification strictly through the enrolled
/// suite's [`crate::identity::suite::SuiteVerifier`].
///
/// # Errors
/// Fails closed on any envelope, suite-binding, missing-PQ-key, or signature error.
pub fn verify_reanchor_checkpoint_with_pqc(
    cp: &crate::models::Checkpoint,
    enrolled_witness_vk: &VerifyingKey,
    enrolled_suite: crate::identity::suite::SuiteId,
    enrolled_pq_pubkey: Option<&[u8]>,
) -> Result<crate::identity::re_anchor::ReAnchorRecord, ReAnchorCheckpointError> {
    use crate::identity::re_anchor::{ReAnchorError, verify_re_anchor_with_verifier};
    use crate::identity::suite::{SuiteId, verifier_for_suite};

    let verify_pubkey: Vec<u8> = match enrolled_suite {
        SuiteId::Ed25519Sha256 => enrolled_witness_vk.to_bytes().to_vec(),
        SuiteId::MlDsa87 => {
            let pq_pk = enrolled_pq_pubkey.ok_or(ReAnchorCheckpointError::PubkeyNotEnrolled)?;
            pq_pk.to_vec()
        }
        SuiteId::HybridEd25519MlDsa87 => {
            let pq_pk = enrolled_pq_pubkey.ok_or(ReAnchorCheckpointError::PubkeyNotEnrolled)?;
            crate::identity::mldsa87::combine_hybrid_public_key(enrolled_witness_vk, pq_pk)
        }
    };
    let verifier = verifier_for_suite(enrolled_suite);
    verify_reanchor_checkpoint_with_detached_verifier(
        cp,
        enrolled_witness_vk,
        enrolled_suite.tag(),
        |record, _cbor, sig| {
            verify_re_anchor_with_verifier(&verify_pubkey, verifier, &record.as_signable(), sig)
                .map_err(|e| match e {
                    ReAnchorError::Suite(se) => ReAnchorError::Suite(se),
                    ReAnchorError::MalformedSignature => ReAnchorError::MalformedSignature,
                    ReAnchorError::SignatureInvalid => ReAnchorError::SignatureInvalid,
                })
        },
    )
}

/// Parse the declared [`crate::identity::suite::SuiteId`] from a persisted
/// `ReAnchor` checkpoint's resolution JSON (`None` if malformed or unknown).
#[must_use]
pub fn extract_reanchor_suite_id(
    cp: &crate::models::Checkpoint,
) -> Option<crate::identity::suite::SuiteId> {
    if cp.condition_type != crate::models::ConditionType::ReAnchor {
        return None;
    }
    let res = cp.resolution.as_deref()?;
    let wire: ReAnchorResolutionWire = serde_json::from_str(res).ok()?;
    crate::identity::suite::SuiteId::from_tag(wire.suite_id)
}

/// `#10830` (`SEC-P3-2` / `#10521`) — generic detached-signer builder for PQC
/// re-anchor ceremonies: encodes the frozen `re-anchor/v1` CBOR with
/// `new_suite_tag`, invokes `sign_detached(&cbor)` (allowing ML-DSA-65 or
/// hybrid signers without modifying this module), and seals the wire payload
/// inside the witness-signed checkpoint envelope.
///
/// # Errors
/// Propagates `sign_detached` or checkpoint envelope signing errors.
pub fn build_signed_reanchor_checkpoint_with_signer<F>(
    prior_head_hash: &[u8],
    prior_head_sequence: u64,
    new_suite_tag: u64,
    anchored_at: &str,
    now: i64,
    envelope_keypair: &crate::identity::keypair::AgentKeypair,
    sign_detached: F,
) -> Result<crate::models::Checkpoint>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>>,
{
    use crate::identity::re_anchor::{SignableReAnchorV1, canonical_cbor_re_anchor_v1};
    use crate::models::{CheckpointState, ConditionType};

    let signable = SignableReAnchorV1 {
        prior_chain_head_hash: prior_head_hash,
        prior_head_sequence,
        new_suite_tag,
        anchored_at,
    };
    let cbor = canonical_cbor_re_anchor_v1(&signable);
    let sig = sign_detached(&cbor).context("detached re-anchor countersignature")?;

    let wire = ReAnchorResolutionWire {
        v: REANCHOR_RESOLUTION_VERSION,
        re_anchor_cbor: B64.encode(&cbor),
        re_anchor_sig: B64.encode(&sig),
        suite_id: new_suite_tag,
    };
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
    crate::identity::checkpoint_attest::sign_resolution_into(&mut cp, envelope_keypair)
        .context("sign re-anchor ceremony resolution")?;
    Ok(cp)
}

/// `#10830` (`SEC-P3-2` / `#10521`) — suite-parameterized sibling of
/// [`super::reanchor::verify_reanchor_checkpoint`]. Enforces `enrolled_suite`
/// via [`crate::identity::re_anchor::verify_re_anchor`] instead of hardcoding
/// `SuiteId::Ed25519Sha256`.
///
/// # Errors
/// A [`ReAnchorCheckpointError`] describing the first failing step.
pub fn verify_reanchor_checkpoint_with_suite(
    cp: &crate::models::Checkpoint,
    enrolled_witness_vk: &VerifyingKey,
    enrolled_suite: crate::identity::suite::SuiteId,
) -> Result<crate::identity::re_anchor::ReAnchorRecord, ReAnchorCheckpointError> {
    use crate::identity::re_anchor::verify_re_anchor;
    verify_reanchor_checkpoint_with_detached_verifier(
        cp,
        enrolled_witness_vk,
        enrolled_suite.tag(),
        |record, _cbor, sig| {
            verify_re_anchor(
                enrolled_witness_vk,
                enrolled_suite,
                &record.as_signable(),
                sig,
            )
        },
    )
}

/// `#10830` (`SEC-P3-2` / `#10521`) — generic detached-verifier entry point
/// for PQC re-anchor checkpoints: enforces K1 witness pin, checkpoint envelope
/// verification, wire `suite_id` binding, frozen `re-anchor/v1` structural
/// decode, enrolled-suite-tag cross-check
/// (`record.new_suite_tag == expected_suite_tag`), and calls
/// `verify_detached(&record, &cbor, &sig)`.
///
/// # Errors
/// A [`ReAnchorCheckpointError`] describing the first failing step.
pub fn verify_reanchor_checkpoint_with_detached_verifier<F>(
    cp: &crate::models::Checkpoint,
    enrolled_witness_vk: &VerifyingKey,
    expected_suite_tag: u64,
    verify_detached: F,
) -> Result<crate::identity::re_anchor::ReAnchorRecord, ReAnchorCheckpointError>
where
    F: FnOnce(
        &crate::identity::re_anchor::ReAnchorRecord,
        &[u8],
        &[u8],
    ) -> Result<(), crate::identity::re_anchor::ReAnchorError>,
{
    use crate::identity::re_anchor::decode_re_anchor_v1;
    use crate::identity::suite::SuiteError;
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
    if wire.suite_id != expected_suite_tag {
        return Err(ReAnchorCheckpointError::CountersignatureInvalid(
            crate::identity::re_anchor::ReAnchorError::Suite(SuiteError::TagMismatch {
                enrolled: expected_suite_tag,
                wire: wire.suite_id,
            }),
        ));
    }
    let cbor = B64
        .decode(wire.re_anchor_cbor.as_bytes())
        .map_err(|_| ReAnchorCheckpointError::MalformedResolution)?;
    let sig = B64
        .decode(wire.re_anchor_sig.as_bytes())
        .map_err(|_| ReAnchorCheckpointError::MalformedResolution)?;

    let record = decode_re_anchor_v1(&cbor).map_err(ReAnchorCheckpointError::DecodeFailed)?;
    if record.new_suite_tag != expected_suite_tag {
        return Err(ReAnchorCheckpointError::CountersignatureInvalid(
            crate::identity::re_anchor::ReAnchorError::Suite(SuiteError::TagMismatch {
                enrolled: expected_suite_tag,
                wire: record.new_suite_tag,
            }),
        ));
    }
    verify_detached(&record, &cbor, &sig)
        .map_err(ReAnchorCheckpointError::CountersignatureInvalid)?;
    Ok(record)
}
