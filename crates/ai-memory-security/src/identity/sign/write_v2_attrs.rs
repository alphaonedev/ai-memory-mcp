// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! S3-P0-3 (`#10830`) — `SignableWrite` v2 full security-critical attribute
//! envelope (`_dst = "ai-memory/write/v2"`).

use anyhow::{Context, Result};
use ed25519_dalek::Signer;

use super::primitives::{canonical_cbor_map, domain_separation_pair, domain_tags, text_or_null};
use crate::identity::keypair::AgentKeypair;
use crate::models::field_names;

/// Substrate-managed envelope / transport / sync metadata keys EXCLUDED from
/// [`canonical_user_metadata_sha256`] because they are stamped after signing
/// (e.g. `attest_level`, `write_signature`) or mutated by federation/sync
/// envelopes without changing user-authored semantics.
///
/// Crucially, `scope` and ALL user-supplied metadata keys ARE INCLUDED in
/// [`canonical_user_metadata_sha256`] (and `scope` is also explicitly bound in
/// [`SignableWriteV2Attrs`]).
const SUBSTRATE_ENVELOPE_METADATA_KEYS: &[&str] = &[
    field_names::ATTEST_LEVEL,
    field_names::WRITE_SIGNATURE,
    field_names::AGENT_PUBKEY,
    field_names::PUBKEY_BOUND_AT,
    field_names::ATTESTATION_DOWNGRADED,
    field_names::FORGED_SIGNATURE_SKIPPED,
    field_names::ATTEST_RESET_REASON,
    field_names::SUPERSEDED_ID,
    "agent_id",
    "version_vector",
    "crdt_clock",
    "synced_at",
    "origin_node",
    "replica_origin",
    "source_node",
    "sync_epoch",
    "federation_hop",
    "received_from",
    "content_principal",
    crate::models::mcp_names::EDIT_SOURCE,
    "quarantine_reason",
    "quarantined_at",
    "quarantined_by",
    "redacted",
    "secret_screened",
    "redacted_fields",
    "model_family_attest",
    "corroboration",
    crate::models::METADATA_KIND_PROVENANCE_KEY,
    "contamination",
    "contaminated_from",
    "peer_origin",
    "original_depth",
    field_names::LOCAL_RESTORED_AT,
];

/// Canonical IEEE-754 bit pattern for a memory `confidence` value: normalizes
/// `-0.0` to `+0.0` and all NaNs to a single canonical NaN so CBOR encoding is
/// deterministic across platforms and storage round-trips.
#[must_use]
pub fn canonical_confidence_bits(confidence: f64) -> u64 {
    if confidence == 0.0 {
        0.0_f64.to_bits()
    } else if confidence.is_nan() {
        f64::NAN.to_bits()
    } else {
        confidence.to_bits()
    }
}

fn canonicalize_json_value(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: std::collections::BTreeMap<&str, serde_json::Value> =
                std::collections::BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

/// S3-P0-3 (`#10830`) — SHA-256 over the canonical (recursively key-sorted) JSON
/// of all user-controlled metadata keys (INCLUDING `scope`), excluding only
/// substrate-managed attestation/sync transport keys stamped after signing.
#[must_use]
pub fn canonical_user_metadata_sha256(metadata: &serde_json::Value) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let filtered = match metadata {
        serde_json::Value::Object(map) => {
            let mut sorted: std::collections::BTreeMap<&str, serde_json::Value> =
                std::collections::BTreeMap::new();
            for (k, v) in map {
                if !SUBSTRATE_ENVELOPE_METADATA_KEYS.contains(&k.as_str()) {
                    sorted.insert(k.as_str(), canonicalize_json_value(v));
                }
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            serde_json::Value::Object(out)
        }
        other => canonicalize_json_value(other),
    };
    let bytes = serde_json::to_vec(&filtered).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"ai-memory/user-metadata/v1\0");
    hasher.update(&bytes);
    hasher.finalize().into()
}

/// S3-P0-3 (`#10830`) — the full security-critical `SignableWrite` v2 envelope
/// (`_dst = "ai-memory/write/v2"`). Commits to all six v1 identity fields PLUS
/// `scope`, `tier`, `priority`, `confidence`, `tags`,
/// `canonical_user_metadata_sha256` (including `scope`), `expires_at`,
/// `source_uri`, `valid_from`, `valid_until`, and `lifecycle_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableWriteV2Attrs<'a> {
    pub agent_id: &'a str,
    pub namespace: &'a str,
    pub title: &'a str,
    pub kind: &'a str,
    pub created_at: &'a str,
    pub content_sha256: &'a [u8; 32],
    pub scope: Option<&'a str>,
    pub tier: &'a str,
    pub priority: i32,
    pub confidence_bits: u64,
    pub tags: &'a [String],
    pub user_metadata_sha256: &'a [u8; 32],
    pub expires_at: Option<&'a str>,
    pub source_uri: Option<&'a str>,
    pub valid_from: Option<&'a str>,
    pub valid_until: Option<&'a str>,
    pub lifecycle_state: &'a str,
    /// v1.1.0 (#10838) — present iff `authority_origin != AgentInference`
    /// (injective extension preserving 100% legacy v2 verification bytes).
    pub authority_origin: Option<&'a str>,
    /// v1.1.0 (#10835) — present iff `!falsifiers.is_empty()` (injective
    /// extension preserving 100% legacy v2 verification bytes).
    pub falsifiers_sha256: Option<&'a [u8; 32]>,
}

/// S3-P0-3 (`#10830`) — RFC 8949 §4.2.1 deterministic CBOR encoding of
/// [`SignableWriteV2Attrs`] under `_dst = "ai-memory/write/v2"`.
///
/// # Errors
/// Returns an error only if CBOR serialization fails.
pub fn canonical_cbor_write_v2_attrs(w: &SignableWriteV2Attrs<'_>) -> Result<Vec<u8>> {
    let tags_val = ciborium::Value::Array(
        w.tags
            .iter()
            .map(|t| ciborium::Value::Text(t.clone()))
            .collect(),
    );
    let mut pairs = vec![
        domain_separation_pair(domain_tags::WRITE_V2),
        ("agent_id", ciborium::Value::Text(w.agent_id.to_string())),
        ("namespace", ciborium::Value::Text(w.namespace.to_string())),
        ("title", ciborium::Value::Text(w.title.to_string())),
        ("kind", ciborium::Value::Text(w.kind.to_string())),
        (
            field_names::CREATED_AT,
            ciborium::Value::Text(w.created_at.to_string()),
        ),
        (
            field_names::CONTENT_SHA256,
            ciborium::Value::Bytes(w.content_sha256.to_vec()),
        ),
        ("scope", text_or_null(w.scope)),
        ("tier", ciborium::Value::Text(w.tier.to_string())),
        (
            "priority",
            ciborium::Value::Integer(ciborium::value::Integer::from(w.priority)),
        ),
        (
            "confidence_bits",
            ciborium::Value::Bytes(w.confidence_bits.to_be_bytes().to_vec()),
        ),
        ("tags", tags_val),
        (
            "user_metadata_sha256",
            ciborium::Value::Bytes(w.user_metadata_sha256.to_vec()),
        ),
        (field_names::EXPIRES_AT, text_or_null(w.expires_at)),
        (field_names::SOURCE_URI, text_or_null(w.source_uri)),
        (field_names::VALID_FROM, text_or_null(w.valid_from)),
        (field_names::VALID_UNTIL, text_or_null(w.valid_until)),
        (
            field_names::LIFECYCLE_STATE,
            ciborium::Value::Text(w.lifecycle_state.to_string()),
        ),
    ];
    if let Some(origin) = w.authority_origin {
        pairs.push((
            field_names::AUTHORITY_ORIGIN,
            ciborium::Value::Text(origin.to_string()),
        ));
    }
    if let Some(falsifiers_hash) = w.falsifiers_sha256 {
        pairs.push((
            "falsifiers_sha256",
            ciborium::Value::Bytes(falsifiers_hash.to_vec()),
        ));
    }
    let value = canonical_cbor_map(pairs);
    let mut out: Vec<u8> = Vec::with_capacity(512);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableWriteV2Attrs")?;
    Ok(out)
}

/// Sign a [`SignableWriteV2Attrs`] envelope with `keypair`'s private key.
///
/// # Errors
/// Fails when `keypair` has no private key or CBOR encoding fails.
pub fn sign_write_v2(keypair: &AgentKeypair, write: &SignableWriteV2Attrs<'_>) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign write v2",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_write_v2_attrs(write)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}
