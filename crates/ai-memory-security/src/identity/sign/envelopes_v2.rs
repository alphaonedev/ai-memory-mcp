// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`S3-P2-2`, `S3-P2-4`) — version-2 canonical CBOR envelopes and
//! Ed25519 signing helpers (`SignableLinkV2`, `SignableSignalV2`,
//! `SignableCheckpointResolutionV2`).
//!
//! Split into a dedicated sibling module to keep `sign.rs` and `envelopes.rs`
//! under the QUAL-10 module-size ceiling while reusing their shared field-key
//! constants.

use anyhow::{Context, Result};
use ed25519_dalek::Signer;

use super::envelopes::{
    KEY_FROM_AGENT, KEY_IN_REPLY_TO, KEY_RESOLUTION, KEY_RESOLVED_BY, KEY_SIGNAL_TYPE,
    SignableCheckpointResolution, SignableSignal,
};
use super::primitives::{canonical_cbor_map, domain_separation_pair, domain_tags, text_or_null};
use super::{KEY_DST_ID, KEY_RELATION, KEY_SRC_ID, SignableLink};
use crate::identity::keypair::AgentKeypair;
use crate::models::field_names;

fn int_or_null(opt: Option<i64>) -> ciborium::Value {
    match opt {
        Some(n) => ciborium::Value::Integer(ciborium::value::Integer::from(n)),
        None => ciborium::Value::Null,
    }
}

fn canonicalize_json(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: std::collections::BTreeMap<&str, serde_json::Value> =
                std::collections::BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

fn canonical_json_sha256(domain: &[u8], val: &serde_json::Value) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let canon = canonicalize_json(val);
    let bytes = serde_json::to_vec(&canon).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(&bytes);
    hasher.finalize().into()
}

/// `#10830` (`S3-P2-4`) — `SignableLink` v2 envelope (`_dst = "ai-memory/link/v2"`),
/// committing `source_cid` and `target_cid` alongside the 7 v1 link fields so
/// lineage-DAG CID mirrors are cryptographically attested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableLinkV2<'a> {
    pub v1: SignableLink<'a>,
    pub source_cid: Option<&'a str>,
    pub target_cid: Option<&'a str>,
}

/// RFC 8949 §4.2.1 deterministic CBOR encoding of [`SignableLinkV2`] under
/// `_dst = "ai-memory/link/v2"`.
///
/// # Errors
/// Propagates a CBOR serialization error.
pub fn canonical_cbor_link_v2(link: &SignableLinkV2<'_>) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        domain_separation_pair(domain_tags::LINK_V2),
        (
            KEY_SRC_ID,
            ciborium::Value::Text(link.v1.src_id.to_string()),
        ),
        (
            KEY_DST_ID,
            ciborium::Value::Text(link.v1.dst_id.to_string()),
        ),
        (
            KEY_RELATION,
            ciborium::Value::Text(link.v1.relation.to_string()),
        ),
        (field_names::OBSERVED_BY, text_or_null(link.v1.observed_by)),
        (field_names::CREATED_AT, text_or_null(link.v1.created_at)),
        (field_names::VALID_FROM, text_or_null(link.v1.valid_from)),
        (field_names::VALID_UNTIL, text_or_null(link.v1.valid_until)),
        (field_names::SOURCE_CID, text_or_null(link.source_cid)),
        (field_names::TARGET_CID, text_or_null(link.target_cid)),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(192);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableLinkV2")?;
    Ok(out)
}

/// Sign `link` using [`canonical_cbor_link_v2`] (`_dst = "ai-memory/link/v2"`).
///
/// # Errors
/// Fails when `keypair` has no private key or CBOR encoding fails.
pub fn sign_link_v2(keypair: &AgentKeypair, link: &SignableLinkV2<'_>) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign link v2",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_link_v2(link)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

/// `#10830` (`S3-P2-2`) — domain-separated canonical JSON SHA-256 over a
/// signal's `reference_ids` JSON value for [`SignableSignalV2`].
#[must_use]
pub fn signal_reference_ids_sha256(reference_ids: &serde_json::Value) -> [u8; 32] {
    canonical_json_sha256(b"ai-memory/signal-reference-ids/v2\0", reference_ids)
}

/// `#10830` (`S3-P2-2`) — `SignableSignal` v2 envelope (`_dst = "ai-memory/signal/v2"`),
/// committing `reference_ids_sha256` and `expires_at` alongside all v1 fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableSignalV2<'a> {
    pub v1: SignableSignal<'a>,
    /// Canonical JSON SHA-256 over `Signal::reference_ids`.
    pub reference_ids_sha256: &'a [u8; 32],
    /// Optional expiry timestamp (`Signal::expires_at`).
    pub expires_at: Option<i64>,
}

/// RFC 8949 §4.2.1 canonical CBOR encoding of [`SignableSignalV2`] under
/// `_dst = "ai-memory/signal/v2"`.
///
/// # Errors
/// Propagates a CBOR serialization error.
pub fn canonical_cbor_signal_v2(s: &SignableSignalV2<'_>) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        domain_separation_pair(domain_tags::SIGNAL_V2),
        ("id", ciborium::Value::Text(s.v1.id.to_string())),
        (
            "namespace",
            ciborium::Value::Text(s.v1.namespace.to_string()),
        ),
        (
            KEY_FROM_AGENT,
            ciborium::Value::Text(s.v1.from_agent.to_string()),
        ),
        ("to_agent", text_or_null(s.v1.to_agent)),
        ("subject", ciborium::Value::Text(s.v1.subject.to_string())),
        (
            "body_sha256",
            ciborium::Value::Bytes(s.v1.body_sha256.to_vec()),
        ),
        (
            KEY_SIGNAL_TYPE,
            ciborium::Value::Text(s.v1.signal_type.to_string()),
        ),
        (KEY_IN_REPLY_TO, text_or_null(s.v1.in_reply_to)),
        (
            field_names::CORRELATION_ID,
            text_or_null(s.v1.correlation_id),
        ),
        (
            field_names::CREATED_AT,
            ciborium::Value::Integer(ciborium::value::Integer::from(s.v1.created_at)),
        ),
        (
            "reference_ids_sha256",
            ciborium::Value::Bytes(s.reference_ids_sha256.to_vec()),
        ),
        (field_names::EXPIRES_AT, int_or_null(s.expires_at)),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(320);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableSignalV2")?;
    Ok(out)
}

/// Sign `signal` using [`canonical_cbor_signal_v2`] (`_dst = "ai-memory/signal/v2"`).
///
/// # Errors
/// Fails when `keypair` has no private key or CBOR encoding fails.
pub fn sign_signal_v2(keypair: &AgentKeypair, signal: &SignableSignalV2<'_>) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign signal v2",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_signal_v2(signal)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

/// `#10830` (`S3-P2-2`) — domain-separated canonical JSON SHA-256 over a
/// checkpoint's `condition` JSON value for [`SignableCheckpointResolutionV2`].
#[must_use]
pub fn checkpoint_condition_sha256(condition: &serde_json::Value) -> [u8; 32] {
    canonical_json_sha256(b"ai-memory/checkpoint-condition/v2\0", condition)
}

/// `#10830` (`S3-P2-2`) — `SignableCheckpointResolution` v2 envelope
/// (`_dst = "ai-memory/checkpoint-resolution/v2"`), committing
/// `condition_sha256` and `resolution_note` alongside all v1 fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableCheckpointResolutionV2<'a> {
    pub v1: SignableCheckpointResolution<'a>,
    /// Canonical JSON SHA-256 over `Checkpoint::condition`.
    pub condition_sha256: &'a [u8; 32],
    /// Optional resolution note (`Checkpoint::resolution_note`).
    pub resolution_note: Option<&'a str>,
}

/// RFC 8949 §4.2.1 canonical CBOR encoding of [`SignableCheckpointResolutionV2`]
/// under `_dst = "ai-memory/checkpoint-resolution/v2"`.
///
/// # Errors
/// Propagates a CBOR serialization error.
pub fn canonical_cbor_checkpoint_resolution_v2(
    r: &SignableCheckpointResolutionV2<'_>,
) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        domain_separation_pair(domain_tags::CHECKPOINT_RESOLUTION_V2),
        (
            "checkpoint_id",
            ciborium::Value::Text(r.v1.checkpoint_id.to_string()),
        ),
        (
            "namespace",
            ciborium::Value::Text(r.v1.namespace.to_string()),
        ),
        ("state", ciborium::Value::Text(r.v1.state.to_string())),
        (
            KEY_RESOLVED_BY,
            ciborium::Value::Text(r.v1.resolved_by.to_string()),
        ),
        (KEY_RESOLUTION, text_or_null(r.v1.resolution)),
        (
            field_names::RESOLVED_AT,
            ciborium::Value::Integer(ciborium::value::Integer::from(r.v1.resolved_at)),
        ),
        (
            "condition_sha256",
            ciborium::Value::Bytes(r.condition_sha256.to_vec()),
        ),
        ("resolution_note", text_or_null(r.resolution_note)),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(320);
    ciborium::ser::into_writer(&value, &mut out)
        .context("CBOR encode SignableCheckpointResolutionV2")?;
    Ok(out)
}

/// Sign `resolution` using [`canonical_cbor_checkpoint_resolution_v2`]
/// (`_dst = "ai-memory/checkpoint-resolution/v2"`).
///
/// # Errors
/// Fails when `keypair` has no private key or CBOR encoding fails.
pub fn sign_checkpoint_resolution_v2(
    keypair: &AgentKeypair,
    resolution: &SignableCheckpointResolutionV2<'_>,
) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign checkpoint resolution v2",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_checkpoint_resolution_v2(resolution)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}
