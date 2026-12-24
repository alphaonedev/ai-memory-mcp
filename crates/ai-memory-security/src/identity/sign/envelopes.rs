// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Canonical CBOR encoders and Ed25519 signing helpers for persona, write,
//! signal, transition, checkpoint-resolution, epoch-manifest, and
//! routine-freeze envelopes.

use super::primitives::{canonical_cbor_map, domain_separation_pair, domain_tags, text_or_null};
use crate::identity::keypair::AgentKeypair;
use crate::models::field_names;
use anyhow::{Context, Result};
use ed25519_dalek::Signer;

// ---------------------------------------------------------------------------
// v0.7.0 issue #812 / #813 — SignablePersona + sign_persona
// ---------------------------------------------------------------------------
//
// Mirrors the `SignableLink` shape: a single, audited surface for the
// seven fields the persona signature commits to, encoded via RFC 8949
// §4.2.1 deterministic CBOR. The body of the persona Markdown is
// hashed (SHA-256) BEFORE entering the signed envelope so the payload
// stays bounded (32 bytes) regardless of body length — Ed25519 over
// kilobytes of prose would still work, but the bounded shape lets the
// `signed_events` row carry the same `payload_hash` cheaply.

/// The seven fields the persona signature commits to.
///
/// `body_md_sha256` is the SHA-256 of the UTF-8 bytes of the rendered
/// persona Markdown body (the same string that lands in
/// `memories.content`). Hashing it before signing keeps the canonical
/// payload bounded at ~200 bytes regardless of body length — a 300-500
/// word persona body would otherwise dominate the signed envelope and
/// inflate every `signed_events.payload_hash` recomputation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignablePersona<'a> {
    /// The Persona memory's id (UUIDv4). Stable per (entity_id,
    /// namespace, version) tuple — `PersonaGenerator::generate` mints
    /// it before computing the signature.
    pub persona_id: &'a str,
    /// Subject the persona distils. Mirrors `Persona::entity_id`.
    pub entity_id: &'a str,
    /// Namespace the persona was minted under.
    pub namespace: &'a str,
    /// Monotonic version counter — `1` on the first generation, then
    /// `prev + 1` per regeneration. Pinned in the signature so a
    /// regeneration cannot replay an earlier version's signed bytes.
    pub version: i32,
    /// RFC3339 generation timestamp pinned in `metadata.persona.generated_at`.
    pub generated_at: &'a str,
    /// Source reflection ids — one `derives_from` edge per element.
    /// Order matters at the byte level (the CBOR encoder preserves the
    /// slice order); the writer pins the order to match
    /// `metadata.persona.sources`.
    pub sources: &'a [String],
    /// SHA-256 (32 bytes) over the rendered persona Markdown body's
    /// UTF-8 bytes. Bounds the signed payload size.
    pub body_md_sha256: &'a [u8; 32],
}

/// RFC 8949 §4.2.1 deterministic CBOR encoding of the seven signable
/// persona fields.
///
/// The encoded shape is a CBOR map with seven entries keyed by the
/// field names below. Map keys are emitted in sort order (per RFC 8949
/// §4.2.1 "Core Deterministic Encoding"), integers use the shortest
/// form, the body hash is encoded as CBOR `bytes`, and the source-id
/// list is encoded as an ordered CBOR array (slice order preserved).
/// Encoding the same `SignablePersona` twice (or on a different host)
/// produces identical bytes — the precondition Ed25519 needs.
///
/// # Errors
///
/// Returns an error only when CBOR serialization fails — in practice
/// unreachable for the fixed-shape input above, but surfaced as a
/// `Result` so callers don't have to choose between panicking and
/// silently signing a truncated payload.
pub fn canonical_cbor_persona(p: &SignablePersona<'_>) -> Result<Vec<u8>> {
    let sources_val = ciborium::Value::Array(
        p.sources
            .iter()
            .map(|s| ciborium::Value::Text(s.clone()))
            .collect(),
    );
    let value = canonical_cbor_map(vec![
        domain_separation_pair(domain_tags::PERSONA),
        (
            "persona_id",
            ciborium::Value::Text(p.persona_id.to_string()),
        ),
        ("entity_id", ciborium::Value::Text(p.entity_id.to_string())),
        ("namespace", ciborium::Value::Text(p.namespace.to_string())),
        (
            "version",
            ciborium::Value::Integer(ciborium::value::Integer::from(p.version)),
        ),
        (
            field_names::GENERATED_AT,
            ciborium::Value::Text(p.generated_at.to_string()),
        ),
        ("sources", sources_val),
        (
            "body_md_sha256",
            ciborium::Value::Bytes(p.body_md_sha256.to_vec()),
        ),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignablePersona")?;
    Ok(out)
}

/// Sign `persona` with `keypair`'s private key.
///
/// Encodes the persona via [`canonical_cbor_persona`], then runs
/// Ed25519 over the resulting bytes. Returns the 64-byte signature,
/// ready to drop into the `metadata.persona.signature` base64 field on
/// the persona memory and into the `signature` BLOB column on the
/// corresponding `signed_events` row.
///
/// # Errors
///
/// - `keypair.private` is `None` (public-only handle — verification
///   only).
/// - The CBOR encoding step fails (in practice unreachable; surfaced
///   for completeness).
pub fn sign_persona(keypair: &AgentKeypair, persona: &SignablePersona<'_>) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign persona",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_persona(persona)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// v0.7.0 #626 Layer-3 (Task 1.3) — SignableWrite + sign_write
// ---------------------------------------------------------------------------
//
// Closes the claimed→attested agent_id gap on the *store* path. A bare
// `store` request asserts `agent_id` as a free-text claim — anyone can
// type any id. Layer-3 lets a holder of the agent's private key sign the
// write so the verifier can re-derive these bytes from the stored row and
// confirm the `agent_id` was *attested* (the signer held the key bound to
// that id), not merely claimed.
//
// Mirrors `SignableLink` / `SignablePersona`: a single audited surface for
// the six fields the write signature commits to, encoded via RFC 8949
// §4.2.1 deterministic CBOR. The memory body is hashed (SHA-256) BEFORE
// entering the envelope so the signed payload stays bounded (~200 bytes)
// regardless of content length — the same bound `SignablePersona` uses.

/// The six fields the store-path write signature commits to.
///
/// Decoupled from [`crate::models::Memory`] on purpose: the signed bundle
/// pins exactly the identity-bearing surface of a write (who, where, what
/// title, what content, what kind, when) without dragging the full
/// `Memory` shape — so the verifier can re-derive the bytes directly from
/// the persisted row, and the canonical encoder has a single, audited
/// shape to commit to.
///
/// `content_sha256` is the SHA-256 of the UTF-8 bytes of the memory
/// content (the same string that lands in `memories.content`). Hashing it
/// before signing keeps the canonical payload bounded regardless of body
/// length — a multi-kilobyte memory would otherwise dominate the signed
/// envelope and inflate every `signed_events.payload_hash` recomputation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableWrite<'a> {
    /// The claiming agent's id. This is the field the attestation gate
    /// exists to bind: the signature proves the signer held the keypair
    /// registered to this id, upgrading the write from *claimed* to
    /// *attested*.
    pub agent_id: &'a str,
    /// Namespace the write targets.
    pub namespace: &'a str,
    /// Memory title (the `(title, namespace)` pair is the upsert key, so
    /// it is identity-bearing and must be inside the signed surface).
    pub title: &'a str,
    /// Memory kind discriminant (e.g. `"fact"`, `"plan"`). Pinned so a
    /// signature minted for one kind cannot be replayed onto another.
    pub kind: &'a str,
    /// RFC3339 creation timestamp pinned at insert time. Inside the
    /// signed surface so a captured signature cannot be replayed to
    /// back- or forward-date a write.
    pub created_at: &'a str,
    /// SHA-256 (32 bytes) over the rendered memory content's UTF-8 bytes.
    /// Bounds the signed payload size.
    pub content_sha256: &'a [u8; 32],
}

/// RFC 8949 §4.2.1 deterministic CBOR encoding of the six signable write
/// fields.
///
/// The encoded shape is a CBOR map with six entries keyed by the field
/// names below. Map keys are emitted in sort order (per RFC 8949 §4.2.1
/// "Core Deterministic Encoding"), the content hash is encoded as CBOR
/// `bytes`, and all other fields as CBOR `text`. Encoding the same
/// `SignableWrite` twice (or on a different host) produces identical
/// bytes — the precondition Ed25519 needs.
///
/// # Errors
///
/// Returns an error only when CBOR serialization fails — in practice
/// unreachable for the fixed-shape input above, but surfaced as a
/// `Result` so callers don't have to choose between panicking and
/// silently signing a truncated payload.
pub fn canonical_cbor_write(w: &SignableWrite<'_>) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        domain_separation_pair(domain_tags::WRITE),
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
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableWrite")?;
    Ok(out)
}

/// Sign `write` with `keypair`'s private key.
///
/// Encodes the write via [`canonical_cbor_write`], then runs Ed25519 over
/// the resulting bytes. Returns the 64-byte signature, ready to drop into
/// the store-path signature wire field and the `signed_events` row.
///
/// # Errors
///
/// - `keypair.private` is `None` (public-only handle — verification
///   only).
/// - The CBOR encoding step fails (in practice unreachable; surfaced for
///   completeness).
pub fn sign_write(keypair: &AgentKeypair, write: &SignableWrite<'_>) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign write",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_write(write)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// S3-P0-3 (#10830) — SignableWrite v2 (full security-critical attributes)
// ---------------------------------------------------------------------------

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
    "edit_source",
    "quarantine_reason",
    "quarantined_at",
    "quarantined_by",
    "redacted",
    "secret_screened",
    "redacted_fields",
    "model_family_attest",
    "contamination",
    "contaminated_from",
    "peer_origin",
    "original_depth",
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

/// S3-P0-3 (#10830) — SHA-256 over the canonical (recursively key-sorted) JSON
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

/// S3-P0-3 (#10830) — the full security-critical `SignableWrite` v2 envelope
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
}

/// S3-P0-3 (#10830) — RFC 8949 §4.2.1 deterministic CBOR encoding of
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
    let value = canonical_cbor_map(vec![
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
        ("expires_at", text_or_null(w.expires_at)),
        ("source_uri", text_or_null(w.source_uri)),
        (field_names::VALID_FROM, text_or_null(w.valid_from)),
        (field_names::VALID_UNTIL, text_or_null(w.valid_until)),
        (
            "lifecycle_state",
            ciborium::Value::Text(w.lifecycle_state.to_string()),
        ),
    ]);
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

// ---------------------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — SignableSignal + sign_signal
// ---------------------------------------------------------------------------
//
// Mirrors the `SignableLink` / `SignablePersona` / `SignableWrite` shapes: a
// single, audited surface for the IMMUTABLE fields a signal signature commits
// to, encoded via RFC 8949 §4.2.1 deterministic CBOR. The mutable lifecycle
// columns (`delivered_at`, `read_at`, `acknowledged_at`, `expires_at`) are
// deliberately EXCLUDED — they are stamped after the signal is sent, so
// committing to them would invalidate the signature on first delivery. The
// JSON body is hashed (SHA-256) BEFORE entering the envelope so the signed
// payload stays bounded (32 bytes) regardless of body length — the same bound
// `SignablePersona` / `SignableWrite` use for `body_md_sha256` /
// `content_sha256`.

/// The immutable fields a signal signature commits to.
///
/// Decoupled from [`crate::models::Signal`] on purpose: the signed bundle pins
/// exactly the identity-bearing surface of a signal (who, where, what subject,
/// what payload, what type, what threading, when) WITHOUT the mutable delivery
/// lifecycle columns — so the verifier can re-derive the bytes directly from a
/// persisted row at any lifecycle stage, and the canonical encoder has a
/// single audited shape to commit to.
///
/// `body_sha256` is the SHA-256 of the UTF-8 bytes of the signal body's
/// canonical JSON string (`Signal::body.to_string()`). Hashing it before
/// signing keeps the canonical payload bounded regardless of body length — a
/// multi-kilobyte JSON payload would otherwise dominate the signed envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableSignal<'a> {
    /// The signal's id (UUIDv4). Pinned so a signature minted for one signal
    /// cannot be replayed onto another.
    pub id: &'a str,
    /// Namespace the signal was sent within.
    pub namespace: &'a str,
    /// Sending agent. The identity-bearing field the signature attests: the
    /// signer held the keypair bound to this `from_agent`.
    pub from_agent: &'a str,
    /// Recipient agent, or `None` for a namespace broadcast.
    pub to_agent: Option<&'a str>,
    /// Free-text subject line.
    pub subject: &'a str,
    /// SHA-256 (32 bytes) over the signal body's canonical JSON string's
    /// UTF-8 bytes. Bounds the signed payload size.
    pub body_sha256: &'a [u8; 32],
    /// Canonical signal-type spelling (`SignalType::as_str`). Pinned so a
    /// signature minted for one type cannot be replayed onto another.
    pub signal_type: &'a str,
    /// Threads a `response` back onto its `request`, or `None`.
    pub in_reply_to: Option<&'a str>,
    /// Groups a signal into a conversation thread, or `None`.
    pub correlation_id: Option<&'a str>,
    /// Epoch-seconds creation timestamp. Inside the signed surface so a
    /// captured signature cannot be replayed to back- or forward-date a
    /// signal.
    pub created_at: i64,
}

/// RFC 8949 §4.2.1 deterministic CBOR encoding of the signable signal fields.
///
/// The encoded shape is a CBOR map keyed by the field names below. Map keys
/// are emitted in sort order (per RFC 8949 §4.2.1 "Core Deterministic
/// Encoding"), `Option::None` is encoded as CBOR `null`, `created_at` as a
/// CBOR integer, and the body hash as CBOR `bytes`. Encoding the same
/// `SignableSignal` twice (or on a different host) produces identical bytes —
/// the precondition Ed25519 needs.
///
/// # Errors
///
/// Returns an error only when CBOR serialization fails — in practice
/// unreachable for the fixed-shape input above, but surfaced as a `Result` so
/// callers don't have to choose between panicking and silently signing a
/// truncated payload.
pub fn canonical_cbor_signal(s: &SignableSignal<'_>) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        // #3204 item 2 — the #1931 domain tag this context was missing. A
        // signal signature can no longer be reinterpreted as any other
        // attestation, and NOTHING minted before this tag verifies here (the
        // #1931 fail-closed posture: no untagged fallback, because the
        // untagged bytes ARE the cross-context-ambiguous shape).
        domain_separation_pair(domain_tags::SIGNAL),
        ("id", ciborium::Value::Text(s.id.to_string())),
        ("namespace", ciborium::Value::Text(s.namespace.to_string())),
        (
            "from_agent",
            ciborium::Value::Text(s.from_agent.to_string()),
        ),
        ("to_agent", text_or_null(s.to_agent)),
        ("subject", ciborium::Value::Text(s.subject.to_string())),
        (
            "body_sha256",
            ciborium::Value::Bytes(s.body_sha256.to_vec()),
        ),
        (
            "signal_type",
            ciborium::Value::Text(s.signal_type.to_string()),
        ),
        ("in_reply_to", text_or_null(s.in_reply_to)),
        (field_names::CORRELATION_ID, text_or_null(s.correlation_id)),
        (
            field_names::CREATED_AT,
            ciborium::Value::Integer(ciborium::value::Integer::from(s.created_at)),
        ),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableSignal")?;
    Ok(out)
}

/// Sign `signal` with `keypair`'s private key.
///
/// Encodes the signal via [`canonical_cbor_signal`], then runs Ed25519 over the
/// resulting bytes. Returns the 64-byte signature, ready to drop into the
/// `signature` BLOB column on the `signals` table.
///
/// # Errors
///
/// - `keypair.private` is `None` (public-only handle — verification only).
/// - The CBOR encoding step fails (in practice unreachable; surfaced for
///   completeness).
pub fn sign_signal(keypair: &AgentKeypair, signal: &SignableSignal<'_>) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign signal",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_signal(signal)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// v0.8.0 Pillar-1 (#1718) — SignableTransition + sign_transition
// (end-to-end author attestation for FEDERATED action-state transitions)
// ---------------------------------------------------------------------------

/// The fields a federated action-state TRANSITION signature commits to — the
/// end-to-end author attestation answering "which attested actor drove THIS
/// action from `from_state` to `to_state`, with what nonce, when" (#1718 H2).
///
/// Decoupled from [`crate::models::Action`] on purpose (same rationale as
/// [`SignableSignal`] / [`SignableCheckpointResolution`]): the full `Action`
/// carries mutable columns (`title`, `payload`, `priority`, `metadata`,
/// `vector_clock`) the transition attestation deliberately does NOT bind. The
/// signature commits to the immutable transition surface only, so a captured
/// signature cannot be replayed onto a different action, edge, actor, or
/// timestamp, and the receiver can re-derive the bytes from the wire op
/// without the full `Action` shape. `nonce` binds the signature to a single
/// delivery so a captured `(bytes, sig)` pair cannot be replayed under a fresh
/// nonce without the private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableTransition<'a> {
    /// The action's id (UUIDv4). Pinned so a signature minted for one action
    /// cannot be replayed onto another.
    pub action_id: &'a str,
    /// Namespace the action lives in.
    pub namespace: &'a str,
    /// Expected current state (canonical `ActionState::as_str`). Pinned so a
    /// signature for one edge (e.g. `pending -> claimed`) cannot be replayed as
    /// a different edge.
    pub from_state: &'a str,
    /// Target state (canonical `ActionState::as_str`).
    pub to_state: &'a str,
    /// The attested actor the transition claims (e.g. the lease holder), or
    /// `None`. The receiver persists THIS attested value, never a peer-supplied
    /// claimed field.
    pub claimed_by: Option<&'a str>,
    /// Per-delivery anti-replay nonce.
    pub nonce: &'a [u8],
    /// Epoch seconds of the transition.
    pub created_at: i64,
}

/// Canonical CBOR bytes for a [`SignableTransition`]. Keys are emitted in true
/// RFC-8949 §4.2.1 canonical order via [`canonical_cbor_map`] (length-first,
/// then bytewise over the encoded keys — same determinism contract as
/// [`canonical_cbor_signal`]), so producer and verifier commit to byte-identical
/// bytes regardless of struct-literal field order.
///
/// #3616 — includes `_dst = "ai-memory/transition/v1"`. Verification rejects
/// legacy untagged signatures with no fallback; federated peers must upgrade
/// in lockstep before exchanging newly signed transitions.
///
/// # Errors
/// Returns the `ciborium` encode error on a pathological serialization
/// failure.
pub fn canonical_cbor_transition(t: &SignableTransition<'_>) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        domain_separation_pair(domain_tags::TRANSITION),
        ("action_id", ciborium::Value::Text(t.action_id.to_string())),
        ("namespace", ciborium::Value::Text(t.namespace.to_string())),
        (
            "from_state",
            ciborium::Value::Text(t.from_state.to_string()),
        ),
        ("to_state", ciborium::Value::Text(t.to_state.to_string())),
        (
            crate::models::mcp_names::CLAIMED_BY,
            text_or_null(t.claimed_by),
        ),
        ("nonce", ciborium::Value::Bytes(t.nonce.to_vec())),
        (
            field_names::CREATED_AT,
            ciborium::Value::Integer(ciborium::value::Integer::from(t.created_at)),
        ),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableTransition")?;
    Ok(out)
}

/// Sign a [`SignableTransition`] with `keypair`'s private key, returning the
/// 64-byte Ed25519 signature. Verified inbound by
/// [`crate::identity::verify::verify_transition`].
///
/// # Errors
/// Returns an error when `keypair` is public-only (`can_sign() == false`) or
/// the CBOR encode fails.
pub fn sign_transition(
    keypair: &AgentKeypair,
    transition: &SignableTransition<'_>,
) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign transition",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_transition(transition)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — SignableCheckpointResolution + sign_checkpoint_resolution
// ---------------------------------------------------------------------------

/// The fields a checkpoint *resolution* signature commits to — the
/// separation-of-duties attestation answering "who resolved this checkpoint,
/// to what, when".
///
/// Decoupled from [`crate::models::Checkpoint`] on purpose (same rationale as
/// [`SignableSignal`] / [`SignableLink`]): the full `Checkpoint` carries
/// mutable-before-resolution columns (`condition`, `metadata`, `deadline_at`,
/// …) that the resolution attestation deliberately does NOT bind. The
/// signature commits to the *immutable-once-resolved* surface only, so a
/// verifier can re-derive the bytes from a resolved row without dragging the
/// entire `Checkpoint` shape, and a captured signature cannot be replayed onto
/// a different checkpoint, resolver, verdict, or timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableCheckpointResolution<'a> {
    /// The checkpoint's id (UUIDv4). Pinned so a signature minted for one
    /// checkpoint cannot be replayed onto another.
    pub checkpoint_id: &'a str,
    /// Namespace the checkpoint was created within.
    pub namespace: &'a str,
    /// The resolved lifecycle state spelling (`CheckpointState::as_str` — e.g.
    /// `"resolved"` / `"rejected"`). Pinned so a signature minted for one
    /// verdict cannot be replayed onto another.
    pub state: &'a str,
    /// The resolving agent — the identity-bearing field the signature attests:
    /// the signer held the keypair bound to this `resolved_by`.
    pub resolved_by: &'a str,
    /// Free-text resolution verdict, or `None`.
    pub resolution: Option<&'a str>,
    /// Epoch-seconds resolution timestamp. Inside the signed surface so a
    /// captured signature cannot be replayed to back- or forward-date a
    /// resolution.
    pub resolved_at: i64,
}

/// RFC 8949 §4.2.1 deterministic CBOR encoding of the signable
/// checkpoint-resolution fields.
///
/// Same construction discipline as [`canonical_cbor_signal`]: keys emitted in
/// true RFC-8949 §4.2.1 canonical order via [`canonical_cbor_map`]
/// (length-first, then bytewise over the encoded keys), `Option` lifted via
/// [`text_or_null`] so the key set is fixed across rows, and `resolved_at`
/// encoded as a CBOR `Integer`.
///
/// # Errors
/// Returns an error only when CBOR serialization fails — in practice
/// unreachable for the fixed-shape input above, surfaced as a `Result` so
/// callers don't have to choose between panicking and silently signing a
/// truncated payload.
pub fn canonical_cbor_checkpoint_resolution(
    r: &SignableCheckpointResolution<'_>,
) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        // #3204 item 2 — see `canonical_cbor_signal`: the freeze anchor
        // commits its own domain tag; pre-tag resolutions do not re-verify
        // (a transient K1 `Forged`/withheld window until the next anchor is
        // emitted under the tagged encoding — the #1930 precedent).
        domain_separation_pair(domain_tags::CHECKPOINT_RESOLUTION),
        (
            "checkpoint_id",
            ciborium::Value::Text(r.checkpoint_id.to_string()),
        ),
        ("namespace", ciborium::Value::Text(r.namespace.to_string())),
        ("state", ciborium::Value::Text(r.state.to_string())),
        (
            "resolved_by",
            ciborium::Value::Text(r.resolved_by.to_string()),
        ),
        ("resolution", text_or_null(r.resolution)),
        (
            "resolved_at",
            ciborium::Value::Integer(ciborium::value::Integer::from(r.resolved_at)),
        ),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out)
        .context("CBOR encode SignableCheckpointResolution")?;
    Ok(out)
}

/// Sign a checkpoint resolution with `keypair`'s private key.
///
/// Encodes the resolution via [`canonical_cbor_checkpoint_resolution`], then
/// runs Ed25519 over the resulting bytes. Returns the 64-byte signature, ready
/// to drop into the `signature` BLOB column on `checkpoints`.
///
/// # Errors
/// - `keypair.private` is `None` (public-only handle — verification only).
/// - The CBOR encoding step fails (in practice unreachable; surfaced for
///   completeness).
pub fn sign_checkpoint_resolution(
    keypair: &AgentKeypair,
    resolution: &SignableCheckpointResolution<'_>,
) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign checkpoint resolution",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_checkpoint_resolution(resolution)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

/// v0.9.0 §25.3 S5 (RQ-10, #1853) — the signable surface of an epoch
/// manifest (the monotonic panel/utility-weight freeze for one epoch).
/// The operator signs the canonical CBOR of THESE fields, so a captured
/// signature cannot be replayed onto a different epoch, prior link,
/// governance policy binding, content, or timestamp. Mirrors
/// [`SignableCheckpointResolution`]'s replay-pinning discipline.
///
/// `content_sha256` is the SHA-256 over the manifest file's canonical
/// JSON bytes — a bounded fingerprint so the signed payload stays small
/// (the `SignableWrite` discipline) while binding the full document.
///
/// The type name is deliberately `SignableEpochManifest` (no underscore
/// between `Epoch` and `Manifest`) so it is L3-boundary-gate clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableEpochManifest<'a> {
    /// Monotonic epoch sequence (`prior + 1`).
    pub epoch_seq: i64,
    /// The id of the epoch this one succeeds (`""` for the genesis epoch).
    pub prior_epoch_id: &'a str,
    /// The governance policy sequence this manifest binds to. `epoch-apply`
    /// refuses a manifest whose `(policy_seq, policy_digest_hex)` does not
    /// match the live `current_policy_version()` (stale-policy manifests
    /// are dead on arrival).
    pub policy_seq: i64,
    /// Lowercase-hex whole-ruleset governance policy digest at freeze time.
    pub policy_digest_hex: &'a str,
    /// SHA-256 over the manifest file's canonical JSON bytes.
    pub content_sha256: &'a [u8; 32],
    /// RFC3339 creation instant, inside the signed surface so a captured
    /// signature cannot back- or forward-date the epoch.
    pub created_at: &'a str,
}

/// RFC 8949 §4.2.1 deterministic CBOR encoding of the signable epoch
/// manifest fields. Same canonical-key-order discipline as
/// [`canonical_cbor_checkpoint_resolution`]: keys emitted length-first, then
/// bytewise via [`canonical_cbor_map`].
///
/// The function name is deliberately shortened to `canonical_cbor_epoch`
/// so it stays clean under the L3-boundary gate (see ROADMAP §25.2/§25.3).
///
/// # Errors
/// Returns an error only when CBOR serialization fails (unreachable for
/// the fixed-shape input; surfaced as a `Result` for parity).
pub fn canonical_cbor_epoch(m: &SignableEpochManifest<'_>) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        (
            "epoch_seq",
            ciborium::Value::Integer(ciborium::value::Integer::from(m.epoch_seq)),
        ),
        (
            "prior_epoch_id",
            ciborium::Value::Text(m.prior_epoch_id.to_string()),
        ),
        (
            "policy_seq",
            ciborium::Value::Integer(ciborium::value::Integer::from(m.policy_seq)),
        ),
        (
            "policy_digest_hex",
            ciborium::Value::Text(m.policy_digest_hex.to_string()),
        ),
        (
            "content_sha256",
            ciborium::Value::Bytes(m.content_sha256.to_vec()),
        ),
        (
            crate::models::field_names::CREATED_AT,
            ciborium::Value::Text(m.created_at.to_string()),
        ),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableEpochManifest")?;
    Ok(out)
}

/// Sign an epoch manifest with `keypair`'s private key over the canonical
/// CBOR of [`SignableEpochManifest`]. Returns the 64-byte signature.
///
/// Named `sign_epoch` (not the longer form) to stay L3-boundary clean.
///
/// # Errors
/// - `keypair.private` is `None` (public-only handle).
/// - CBOR encoding fails (unreachable; surfaced for parity).
pub fn sign_epoch(keypair: &AgentKeypair, manifest: &SignableEpochManifest<'_>) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign epoch manifest",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_epoch(manifest)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

/// Verify an epoch-manifest signature against `operator_pubkey` over the
/// canonical CBOR of `manifest`. Returns `Ok(())` on a valid signature.
///
/// Named `verify_epoch` (not the longer form) to stay L3-boundary clean.
///
/// # Errors
/// - CBOR encoding fails (unreachable; surfaced for parity).
/// - The Ed25519 verification fails (tampered manifest / wrong key /
///   replayed signature).
pub fn verify_epoch(
    operator_pubkey: &ed25519_dalek::VerifyingKey,
    manifest: &SignableEpochManifest<'_>,
    signature: &[u8],
) -> Result<()> {
    use ed25519_dalek::Verifier;
    if signature.len() != ed25519_dalek::SIGNATURE_LENGTH {
        anyhow::bail!(
            "epoch manifest signature is not {} bytes",
            ed25519_dalek::SIGNATURE_LENGTH
        );
    }
    let mut arr = [0u8; ed25519_dalek::SIGNATURE_LENGTH];
    arr.copy_from_slice(signature);
    let sig = ed25519_dalek::Signature::from_bytes(&arr);
    let bytes = canonical_cbor_epoch(manifest)?;
    operator_pubkey
        .verify(&bytes, &sig)
        .context("epoch manifest signature verification failed")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — SignableRoutineFreeze + sign_routine_freeze
// ---------------------------------------------------------------------------

/// The fields a routine *freeze* signature commits to — the regulatory-hold
/// FREEZE-ATTESTATION answering "this exact immutable template was frozen by X
/// at T".
///
/// Decoupled from [`crate::models::Routine`] on purpose (same rationale as
/// [`SignableSignal`] / [`SignableCheckpointResolution`]): a frozen routine is
/// immutable, so the signature commits to the *frozen* surface only — the
/// routine's identity (`routine_id` / `namespace` / `name`), the content of its
/// template + parameters (each hashed to 32 bytes so the signed payload stays
/// bounded regardless of JSON length — the same bound `SignableSignal` uses for
/// `body_sha256`), and the freeze timestamp. The mutable lifecycle column
/// `state` is excluded because the freeze attestation is meaningful only for a
/// `frozen` row. A captured signature cannot be replayed onto a different
/// routine, a tampered template, or a back-/forward-dated freeze.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableRoutineFreeze<'a> {
    /// The routine's id (UUIDv4). Pinned so a signature minted for one routine
    /// cannot be replayed onto another.
    pub routine_id: &'a str,
    /// Namespace the routine lives within.
    pub namespace: &'a str,
    /// The routine's name.
    pub name: &'a str,
    /// SHA-256 (32 bytes) over the canonical template JSON string's UTF-8
    /// bytes. Bounds the signed payload size and binds the exact frozen
    /// template — any template tamper after freeze breaks verification.
    pub template_sha256: &'a [u8; 32],
    /// SHA-256 (32 bytes) over the canonical parameters JSON string's UTF-8
    /// bytes. Binds the exact frozen parameter set.
    pub parameters_sha256: &'a [u8; 32],
    /// Epoch-seconds freeze timestamp. Inside the signed surface so a captured
    /// signature cannot be replayed to back- or forward-date a freeze.
    pub frozen_at: i64,
}

/// RFC 8949 §4.2.1 deterministic CBOR encoding of the signable routine-freeze
/// fields.
///
/// Same construction discipline as [`canonical_cbor_signal`]: keys emitted in
/// true RFC-8949 §4.2.1 canonical order via [`canonical_cbor_map`]
/// (length-first, then bytewise over the encoded keys), both SHA-256 hashes
/// encode as CBOR `bytes`, and `frozen_at` encodes as a CBOR integer. Encoding
/// the same `SignableRoutineFreeze` twice (or on a different host) produces
/// identical bytes — the precondition Ed25519 needs.
///
/// #3616 — includes `_dst = "ai-memory/routine-freeze/v1"`. Legacy untagged
/// signatures fail verification without fallback. Re-freeze persisted routines
/// with a signing key to refresh their attestations.
///
/// # Errors
///
/// Returns an error only when CBOR serialization fails — in practice
/// unreachable for the fixed-shape input above, surfaced as a `Result` so
/// callers don't have to choose between panicking and silently signing a
/// truncated payload.
pub fn canonical_cbor_routine_freeze(r: &SignableRoutineFreeze<'_>) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        domain_separation_pair(domain_tags::ROUTINE_FREEZE),
        (
            "routine_id",
            ciborium::Value::Text(r.routine_id.to_string()),
        ),
        ("namespace", ciborium::Value::Text(r.namespace.to_string())),
        ("name", ciborium::Value::Text(r.name.to_string())),
        (
            "template_sha256",
            ciborium::Value::Bytes(r.template_sha256.to_vec()),
        ),
        (
            "parameters_sha256",
            ciborium::Value::Bytes(r.parameters_sha256.to_vec()),
        ),
        (
            "frozen_at",
            ciborium::Value::Integer(ciborium::value::Integer::from(r.frozen_at)),
        ),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableRoutineFreeze")?;
    Ok(out)
}

/// Sign a routine freeze with `keypair`'s private key.
///
/// Encodes the freeze attestation via [`canonical_cbor_routine_freeze`], then
/// runs Ed25519 over the resulting bytes. Returns the 64-byte signature, ready
/// to drop into the `signature` BLOB column on the `routines` table.
///
/// # Errors
/// - `keypair.private` is `None` (public-only handle — verification only).
/// - The CBOR encoding step fails (in practice unreachable; surfaced for
///   completeness).
pub fn sign_routine_freeze(
    keypair: &AgentKeypair,
    freeze: &SignableRoutineFreeze<'_>,
) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign routine freeze",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor_routine_freeze(freeze)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}
