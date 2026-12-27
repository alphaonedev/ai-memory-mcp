// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared RFC 8949 §4.2.1 canonical CBOR encoding helpers and domain tags
//! for [`crate::identity::sign`].

/// #1931 (CWE-347) — per-context domain-separation tags. Each signing surface
/// commits a UNIQUE, versioned tag into its canonical CBOR map so a signature
/// minted in one context (a link attestation) cannot be reinterpreted as
/// another (a write / persona attestation) even if two payload shapes ever
/// converge. Explicit context separation, replacing reliance on the incidental
/// structural difference between the CBOR shapes. Versioned so a future shape
/// change is a distinct domain rather than a silent collision.
pub(super) mod domain_tags {
    /// `memory_link` attestation (link `attest_level`, legacy v1 7-field map).
    pub const LINK: &str = "ai-memory/link/v1";
    /// `#10830` (`S3-P2-4`) — `memory_link` attestation v2 committing
    /// `source_cid` and `target_cid` alongside the 7 v1 fields.
    pub const LINK_V2: &str = "ai-memory/link/v2";
    /// Signed-write attestation (write `attest_level`, legacy v1 6-field map).
    pub const WRITE: &str = "ai-memory/write/v1";
    /// S3-P0-3 (#10830) — signed-write attestation v2 covering all
    /// security-critical memory attributes (`scope`, `tier`, `priority`,
    /// `confidence`, `tags`, canonical user `metadata` hash, `expires_at`,
    /// `source_uri`, `valid_from`, `valid_until`, `lifecycle_state`).
    pub const WRITE_V2: &str = "ai-memory/write/v2";
    /// Persona-provenance attestation.
    pub const PERSONA: &str = "ai-memory/persona/v1";
    /// #3204 item 2 — signed inter-agent signal (`signals.signature`, v1).
    pub const SIGNAL: &str = "ai-memory/signal/v1";
    /// `#10830` (`S3-P2-2`) — signed inter-agent signal v2 committing
    /// `reference_ids_sha256` and `expires_at` alongside the v1 fields.
    pub const SIGNAL_V2: &str = "ai-memory/signal/v2";
    /// #3204 item 2 — attested checkpoint resolution (`checkpoints.signature`, v1).
    pub const CHECKPOINT_RESOLUTION: &str = "ai-memory/checkpoint-resolution/v1";
    /// `#10830` (`S3-P2-2`) — attested checkpoint resolution v2 committing
    /// `condition_sha256` and `resolution_note` alongside the v1 fields.
    pub const CHECKPOINT_RESOLUTION_V2: &str = "ai-memory/checkpoint-resolution/v2";
    /// `#10830` (`S3-P2-1`) — domain-separated epoch attestation v2 (short
    /// identifier stays clean under `check-l3-boundary.sh`).
    pub const EPOCH_V2: &str = "ai-memory/epoch-manifest/v2";
    /// #3616 — federated action-state transition attestation.
    pub const TRANSITION: &str = "ai-memory/transition/v1";
    /// #3616 — persisted, re-signable routine freeze attestation.
    pub const ROUTINE_FREEZE: &str = "ai-memory/routine-freeze/v1";
}

/// #1931 — the map key carrying the [`domain_tags`] value. Distinct from every
/// payload field name (note: NOT `dst_id`); adding it never reorders the
/// existing keys because the verifier re-derives through the same encoder.
pub(super) const DOMAIN_SEP_KEY: &str = "_dst";

/// #1931 — build the `(key, value)` pair that stamps a context's
/// domain-separation tag into a [`canonical_cbor_map`]. The verifier re-derives
/// bytes through the SAME encoder, so the tag is enforced on both sides with no
/// separate verifier edit.
pub(super) fn domain_separation_pair(tag: &'static str) -> (&'static str, ciborium::Value) {
    (DOMAIN_SEP_KEY, ciborium::Value::Text(tag.to_string()))
}

/// Helper: lift `Option<&str>` into a CBOR `Text` or `Null`. Encoding
/// `None` as `null` (rather than dropping the key) keeps the map's key
/// set fixed across rows — H3's verifier can re-derive the bytes
/// without branching on which optional fields were present.
pub(super) fn text_or_null(opt: Option<&str>) -> ciborium::Value {
    match opt {
        Some(s) => ciborium::Value::Text(s.to_string()),
        None => ciborium::Value::Null,
    }
}

/// Assemble a CBOR map whose entries obey RFC 8949 §4.2.1 Core Deterministic
/// Encoding: keys ordered by the **bytewise order of their encoded form**
/// (for the text-string keys used here, that is length-first, then bytewise) —
/// NOT the string-lexicographic order a `BTreeMap<&str>` yields, which diverges
/// for keys of unequal length (#1897 — e.g. `observed_by` sorts BEFORE
/// `relation` lexicographically but AFTER it in canonical order, since
/// `relation` is shorter). ciborium preserves the entry order we supply, so
/// pre-sorting here is what makes the encoding genuinely RFC-canonical and
/// interoperable with any conformant CBOR verifier — the cross-implementation
/// guarantee this module documents.
pub(super) fn canonical_cbor_map(pairs: Vec<(&str, ciborium::Value)>) -> ciborium::Value {
    let mut keyed: Vec<(Vec<u8>, ciborium::Value, ciborium::Value)> = pairs
        .into_iter()
        .map(|(k, v)| {
            let key = ciborium::Value::Text(k.to_string());
            let mut enc = Vec::with_capacity(k.len() + 1);
            ciborium::ser::into_writer(&key, &mut enc)
                .expect("encoding a CBOR text-string key is infallible");
            (enc, key, v)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    ciborium::Value::Map(keyed.into_iter().map(|(_, k, v)| (k, v)).collect())
}
