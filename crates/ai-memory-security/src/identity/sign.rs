// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Outbound Ed25519 signing for `memory_links` (Track H, Task H2).
//!
//! Builds on H1 ([`crate::identity::keypair`]) — the per-agent
//! [`AgentKeypair`] is the signing key. This module provides the two
//! pieces H2 ships:
//!
//! 1. [`canonical_cbor`] — RFC 8949 §4.2.1 deterministic CBOR encoding
//!    of the seven link fields the signature commits to:
//!    `src_id`, `dst_id`, `relation`, `observed_by`, `created_at`,
//!    `valid_from`, `valid_until`. Same bytes on every host, every
//!    architecture, every endianness — the precondition for
//!    round-tripping a signature through the federation wire.
//! 2. [`sign`] — wraps `canonical_cbor` + Ed25519 over the resulting
//!    bytes. Returns the 64-byte signature ready to drop into the
//!    `signature` BLOB column on `memory_links`.
//!
//! H3 will mirror [`canonical_cbor`] on the inbound path so verification
//! re-derives the same bytes from the inbound row before checking the
//! signature against the peer's public key.
//!
//! # Why CBOR?
//!
//! CBOR is the RustCrypto / IETF default for signed payloads (COSE
//! lives on top of CBOR). RFC 8949 §4.2.1 defines a *deterministic*
//! encoding: map keys sort by the **bytewise order of their encoded
//! form** (for text-string keys: length-first, then bytewise — NOT plain
//! string-lexicographic order), integers use the smallest length, no
//! indefinite-length items, no semantic tags we don't need. That gives
//! us byte-stable input to Ed25519 without writing a custom binary
//! format and without depending on `serde_json`'s key-ordering quirks
//! (which are not part of its public contract). The link/persona/write
//! encoders route their keys through [`canonical_cbor_map`], which
//! enforces exactly this canonical ordering (#1897).
//!
//! # Out of scope here
//!
//! - Inbound verification (H3).
//! - `attest_level` enum + `memory_verify` MCP tool (H4).
//! - `signed_events` audit table (H5).

use crate::models::field_names;
use anyhow::{Context, Result};
use ed25519_dalek::Signer;

use crate::identity::keypair::AgentKeypair;

/// The seven fields the link signature commits to.
///
/// Decoupled from [`crate::models::MemoryLink`] on purpose: that struct
/// is the public wire shape for `get_links` (4 columns), while the
/// signed bundle includes the temporal-validity columns (`valid_from`,
/// `valid_until`, `observed_by`) added in v0.6.3 schema v15 plus
/// `created_at` (#3291 — caller-supplied after #3178, previously
/// unsigned so a self-signed edge did not attest its own timestamp).
/// Keeping `SignableLink` separate means H3's verifier can deserialize
/// directly from a row without dragging the entire `MemoryLink` shape
/// — and it gives the canonical encoder a single, audited shape to
/// commit to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableLink<'a> {
    pub src_id: &'a str,
    pub dst_id: &'a str,
    pub relation: &'a str,
    /// Agent that observed / asserted this link. `None` when the link
    /// was created by an unidentified caller (rare on the signing path
    /// — the keypair's owner is normally the observer).
    pub observed_by: Option<&'a str>,
    /// RFC3339 instant the edge was recorded. Caller-supplied after
    /// #3178; attested as of #3291 so a forged timestamp fails verify.
    pub created_at: Option<&'a str>,
    /// RFC3339 instant the link became true. Caller-supplied after
    /// #3178 (the insert funnel persists the presented value; it is
    /// NOT overwritten with "now"). `None` is a legitimate unbounded
    /// start.
    pub valid_from: Option<&'a str>,
    /// RFC3339 instant the link was invalidated, or `None` if still
    /// valid. Almost always `None` at insert time; set later by
    /// `db::invalidate_link`.
    pub valid_until: Option<&'a str>,
}

mod envelopes;
mod envelopes_v2;
mod primitives;
mod write_v2_attrs;

pub(super) const KEY_SRC_ID: &str = "src_id";
pub(super) const KEY_DST_ID: &str = "dst_id";
pub(super) const KEY_RELATION: &str = "relation";

pub use envelopes::{
    SignableCheckpointResolution, SignableEpochManifest, SignablePersona, SignableRoutineFreeze,
    SignableSignal, SignableTransition, SignableWrite, canonical_cbor_checkpoint_resolution,
    canonical_cbor_epoch, canonical_cbor_persona, canonical_cbor_routine_freeze,
    canonical_cbor_signal, canonical_cbor_transition, canonical_cbor_write,
    sign_checkpoint_resolution, sign_epoch, sign_persona, sign_routine_freeze, sign_signal,
    sign_transition, sign_write, verify_epoch,
};
pub use envelopes_v2::{
    SignableCheckpointResolutionV2, SignableLinkV2, SignableSignalV2,
    canonical_cbor_checkpoint_resolution_v2, canonical_cbor_link_v2, canonical_cbor_signal_v2,
    checkpoint_condition_sha256, sign_checkpoint_resolution_v2, sign_link_v2, sign_signal_v2,
    signal_reference_ids_sha256,
};
use primitives::{canonical_cbor_map, domain_separation_pair, domain_tags, text_or_null};
pub use write_v2_attrs::{
    SignableWriteV2Attrs, canonical_cbor_write_v2_attrs, canonical_confidence_bits,
    canonical_user_metadata_sha256, sign_write_v2,
};

/// RFC 8949 §4.2.1 deterministic CBOR encoding of the seven signable
/// link fields.
///
/// The encoded shape is a CBOR map with 8 entries (7 payload fields +
/// the #1931 `_dst` domain tag) keyed by the field names below. Map
/// keys are emitted in sort order (per RFC 8949 §4.2.1 "Core
/// Deterministic Encoding"), integers use the shortest form, and
/// `Option::None` is encoded as CBOR `null`. Encoding the same
/// `SignableLink` twice (or on a different host) produces identical
/// bytes — the precondition Ed25519 needs.
///
/// Keys are emitted in true RFC-8949 canonical order via
/// [`canonical_cbor_map`] (length-first, then bytewise over the encoded
/// keys) so the bytes match what any conformant CBOR verifier re-derives —
/// for the link keys that order is `_dst, dst_id, src_id, relation,
/// created_at, valid_from, observed_by, valid_until` (#1897, `created_at`
/// added #3291; domain tag stays `ai-memory/link/v1` — a tag bump plus a
/// field add would be a double forensic break).
///
/// # Errors
///
/// Returns an error only when CBOR serialization fails — in practice
/// unreachable for the fixed-shape input above, but surfaced as a
/// `Result` so callers don't have to choose between panicking and
/// silently signing a truncated payload.
pub fn canonical_cbor(link: &SignableLink<'_>) -> Result<Vec<u8>> {
    let value = canonical_cbor_map(vec![
        domain_separation_pair(domain_tags::LINK),
        (KEY_SRC_ID, ciborium::Value::Text(link.src_id.to_string())),
        (KEY_DST_ID, ciborium::Value::Text(link.dst_id.to_string())),
        (
            KEY_RELATION,
            ciborium::Value::Text(link.relation.to_string()),
        ),
        (field_names::OBSERVED_BY, text_or_null(link.observed_by)),
        (field_names::CREATED_AT, text_or_null(link.created_at)),
        (field_names::VALID_FROM, text_or_null(link.valid_from)),
        (field_names::VALID_UNTIL, text_or_null(link.valid_until)),
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(128);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableLink")?;
    Ok(out)
}

/// Sign `link` with `keypair`'s private key.
///
/// Encodes the link via [`canonical_cbor`], then runs Ed25519 over the
/// resulting bytes. Returns the 64-byte signature, ready to drop into
/// the `signature` BLOB column on `memory_links`.
///
/// # Errors
///
/// - `keypair.private` is `None` (public-only handle — verification
///   only).
/// - The CBOR encoding step fails (in practice unreachable; surfaced
///   for completeness).
pub fn sign(keypair: &AgentKeypair, link: &SignableLink<'_>) -> Result<Vec<u8>> {
    let signing = keypair.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign",
            keypair.agent_id
        )
    })?;
    let bytes = canonical_cbor(link)?;
    let sig = signing.sign(&bytes);
    Ok(sig.to_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// v0.9.0 G13 (#1828) — SignableSuccession + sign_succession
// (identity-lineage rotation-survival core)
// ---------------------------------------------------------------------------

/// Domain-separation prefix for the identity-lineage succession signing
/// input (#1828 G13). NUL-terminated + versioned, mirroring
/// [`crate::identity::cid::CID_DOMAIN`] and `signed_events`'
/// `CAUSE_PREIMAGE_DOMAIN`.
///
/// This prefix is LOAD-BEARING: succession signs this prefix followed by
/// its canonical CBOR body. Preserve these frozen v1 bytes. The explicit
/// persisted-version migration for epoch manifests and successions is tracked
/// in #3644 (split from #3616); it must retain v1 verification and select v2
/// from an explicit version discriminator, never from payload shape or tag
/// presence. Other tagged maps in this module use [`domain_tags`].
// M-DOCUMENTED-MAGIC: versioned (`-v1`) so a future pre-image change is
// a distinct domain rather than a silent collision.
pub const LINEAGE_DOMAIN: &[u8] = b"agent-lineage-succession-v1\0";

/// The eight fields an identity-lineage succession signature commits to
/// (#1828 G13).
///
/// Decoupled from `crate::identity::lineage::LineageRecord` (the owned
/// storage shape) on purpose, mirroring the [`SignableLink`] /
/// [`SignableWrite`] convention: a single audited borrowed surface the
/// canonical encoder commits to, so the verifier can re-derive the
/// bytes from a persisted `agent_lineage` row without dragging the
/// owned record shape.
///
/// `recovery_pubkey` is carried NOW for forward-compatibility (the
/// recovery VERIFY path lands in v1.0) so enrolling a cold recovery key
/// never requires a record-format change. `prev_record_hash` is the
/// SHA-256 over the canonical bytes of the PRIOR record (32 zero bytes
/// for genesis), which chains the records against splicing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignableSuccession<'a> {
    /// The identity that persists across the key handoff.
    pub agent_id: &'a str,
    /// Genesis = 0, +1 per record. Total order / anti-reorder.
    pub epoch: u64,
    /// Wire slug: `"genesis"` | `"rotation"` | `"recovery"`.
    pub reason: &'a str,
    /// URL-safe-no-pad base64 of the key that SIGNS this record
    /// (`K_old`); equals `successor_pubkey` for genesis.
    pub predecessor_pubkey: &'a str,
    /// URL-safe-no-pad base64 of the key handed off (`K_new`); equals
    /// `predecessor_pubkey` for genesis.
    pub successor_pubkey: &'a str,
    /// Optional pre-registered cold recovery key (base64). Committed
    /// inside the signed bytes NOW; the recovery VERIFY path is v1.0.
    pub recovery_pubkey: Option<&'a str>,
    /// RFC3339 instant the successor becomes authoritative; monotonic
    /// non-decreasing up the chain.
    pub not_before: &'a str,
    /// SHA-256 (32 bytes) over the canonical CBOR of the prior record;
    /// 32 zero bytes for genesis.
    pub prev_record_hash: &'a [u8],
    /// v1.0.0 #1949 — custody-class slug of `successor_pubkey` (spec §3).
    /// The frozen default `"software-file"`
    /// ([`CUSTODY_CLASS_SOFTWARE_FILE`
    /// ](crate::identity::lineage::CUSTODY_CLASS_SOFTWARE_FILE)) is
    /// OMITTED from the canonical CBOR so every legacy v76 record (which
    /// predates the field) re-encodes byte-identically and its signature
    /// keeps verifying; a non-default class is committed as a text field.
    pub custody_class: &'a str,
    /// v1.0.0 #1949 — for a `"revocation"` record ONLY, the
    /// `signed_events` witness SEQUENCE high-water the compromise is
    /// dated from (the ordering authority — never wall-clock). `None`
    /// (genesis/rotation) is OMITTED from the canonical CBOR (legacy
    /// byte-compat); `Some(seq)` is committed as a CBOR integer.
    pub suspected_compromise_from_seq: Option<u64>,
    /// v1.0.0 #1831 (G17) — for a `"recovery"` record ONLY, the SHA-256
    /// digest over the SORTED enrolled recovery-guardian public keys that
    /// the recovery quorum was minted against (the committed trust-anchor
    /// so a persisted recovery is re-verified against the guardian set at
    /// MINT time, NOT the verifier's current env — the #1831 ratification
    /// killer-finding fix). `None` (every non-recovery record) is OMITTED
    /// from the canonical CBOR so legacy v76/v80 records re-encode
    /// byte-identically; `Some(digest)` is committed as CBOR `bytes`.
    pub guardian_set_id: Option<&'a [u8]>,
    /// v1.0.0 #1831 (G17) — for a `"recovery"` record ONLY, the M-of-N
    /// threshold the quorum was minted against, committed so the verifier
    /// enforces the THRESHOLD-AT-MINT (never a later-lowered env value).
    /// `None` (every non-recovery record) is OMITTED from the canonical
    /// CBOR (legacy byte-compat); `Some(m)` is committed as a CBOR integer.
    pub recovery_threshold: Option<u64>,
}

/// RFC 8949 §4.2.1 deterministic CBOR encoding of the eight signable
/// succession fields (#1828 G13).
///
/// Same construction discipline as [`canonical_cbor`]: keys emitted in
/// true RFC-8949 §4.2.1 canonical order via [`canonical_cbor_map`]
/// (length-first, then bytewise over the encoded keys),
/// `recovery_pubkey` lifted via [`text_or_null`] so the key
/// set is fixed across records, `epoch` as a CBOR integer and
/// `prev_record_hash` as CBOR `bytes`. Encoding the same
/// `SignableSuccession` twice (or on a different host) produces
/// identical bytes — the precondition Ed25519 needs.
///
/// NB: these are the canonical *body* bytes. The Ed25519 signing input
/// additionally prefixes [`LINEAGE_DOMAIN`] — see
/// [`lineage_signing_input`] / [`sign_succession`].
///
/// # Errors
///
/// Returns an error only when CBOR serialization fails — in practice
/// unreachable for the fixed-shape input above, surfaced as a `Result`
/// so callers don't have to choose between panicking and silently
/// signing a truncated payload.
pub fn canonical_cbor_succession(s: &SignableSuccession<'_>) -> Result<Vec<u8>> {
    // The eight v76 fields — ALWAYS emitted, in the historical key set.
    let mut entries = vec![
        ("agent_id", ciborium::Value::Text(s.agent_id.to_string())),
        (
            "epoch",
            ciborium::Value::Integer(ciborium::value::Integer::from(s.epoch)),
        ),
        ("reason", ciborium::Value::Text(s.reason.to_string())),
        (
            "predecessor_pubkey",
            ciborium::Value::Text(s.predecessor_pubkey.to_string()),
        ),
        (
            "successor_pubkey",
            ciborium::Value::Text(s.successor_pubkey.to_string()),
        ),
        ("recovery_pubkey", text_or_null(s.recovery_pubkey)),
        (
            "not_before",
            ciborium::Value::Text(s.not_before.to_string()),
        ),
        (
            "prev_record_hash",
            ciborium::Value::Bytes(s.prev_record_hash.to_vec()),
        ),
    ];
    // v1.0.0 #1949 — ADDITIVE fields, committed ONLY when non-default so
    // legacy v76 records (software-file custody, no revocation) re-encode
    // byte-identically and keep verifying. `canonical_cbor_map` sorts the
    // full key set into RFC 8949 §4.2.1 order, so append order is
    // irrelevant to the output bytes.
    if s.custody_class != crate::identity::lineage::CUSTODY_CLASS_SOFTWARE_FILE {
        entries.push((
            "custody_class",
            ciborium::Value::Text(s.custody_class.to_string()),
        ));
    }
    if let Some(seq) = s.suspected_compromise_from_seq {
        entries.push((
            "suspected_compromise_from_seq",
            ciborium::Value::Integer(ciborium::value::Integer::from(seq)),
        ));
    }
    // v1.0.0 #1831 (G17) — recovery-only trust-anchor commitment. Present
    // ONLY on a recovery record (None on every other reason → OMITTED →
    // legacy byte-compat). `canonical_cbor_map` re-sorts the full key set,
    // so append order is irrelevant to the output bytes.
    if let Some(gid) = s.guardian_set_id {
        entries.push(("guardian_set_id", ciborium::Value::Bytes(gid.to_vec())));
    }
    if let Some(m) = s.recovery_threshold {
        entries.push((
            "recovery_threshold",
            ciborium::Value::Integer(ciborium::value::Integer::from(m)),
        ));
    }
    let value = canonical_cbor_map(entries);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out).context("CBOR encode SignableSuccession")?;
    Ok(out)
}

/// The exact bytes a succession signature is minted (and verified)
/// over: `LINEAGE_DOMAIN ∥ canonical_body_bytes`.
///
/// Shared by [`sign_succession`] (signing) and
/// `crate::identity::lineage::verify_succession` (verification) so the
/// two can never drift; the `signed_events` witness `payload_hash` is
/// the SHA-256 over exactly these bytes (C1).
#[must_use]
pub fn lineage_signing_input(canonical_body: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(LINEAGE_DOMAIN.len() + canonical_body.len());
    input.extend_from_slice(LINEAGE_DOMAIN);
    input.extend_from_slice(canonical_body);
    input
}

/// Sign a succession record with `k_old`'s private key (#1828 G13).
///
/// Encodes via [`canonical_cbor_succession`], prefixes
/// [`LINEAGE_DOMAIN`], then runs Ed25519 over the domain-tagged bytes.
/// Returns the 64-byte signature ready for the `agent_lineage.signature`
/// column and the `signed_events` witness row.
///
/// The signer MUST be the record's `predecessor_pubkey` holder (`K_old`
/// for a rotation; `K0` self-signing genesis) — the verify walk rejects
/// anything else with `SignatureInvalid`.
///
/// # Errors
///
/// - `k_old.private` is `None` (public-only handle — verification only).
/// - The CBOR encoding step fails (in practice unreachable; surfaced
///   for completeness).
pub fn sign_succession(
    k_old: &AgentKeypair,
    succession: &SignableSuccession<'_>,
) -> Result<Vec<u8>> {
    let signing = k_old.private.as_ref().with_context(|| {
        format!(
            "AgentKeypair for {} has no private key — cannot sign succession",
            k_old.agent_id
        )
    })?;
    let body = canonical_cbor_succession(succession)?;
    let sig = signing.sign(&lineage_signing_input(&body));
    Ok(sig.to_bytes().to_vec())
}

#[cfg(test)]
use primitives::DOMAIN_SEP_KEY;

#[cfg(test)]
mod tests {
    use super::test_fixtures::{
        body_hash_fixture, resolution_fixture, routine_freeze_fixture, signal_fixture,
        write_fixture,
    };
    use super::*;
    use crate::identity::keypair;
    use ed25519_dalek::Verifier;

    // Re-encode a canonical map with an absent or substituted domain tag.
    fn issue_3616_retag(bytes: &[u8], tag: Option<&str>) -> Result<Vec<u8>> {
        let value: ciborium::Value = ciborium::de::from_reader(bytes)?;
        let ciborium::Value::Map(mut entries) = value else {
            anyhow::bail!("expected canonical map");
        };
        entries.retain(|(key, _)| key.as_text() != Some(DOMAIN_SEP_KEY));
        if let Some(tag) = tag {
            entries.insert(
                0,
                (
                    ciborium::Value::Text(DOMAIN_SEP_KEY.into()),
                    ciborium::Value::Text(tag.into()),
                ),
            );
        }
        let mut out = Vec::new();
        ciborium::ser::into_writer(&ciborium::Value::Map(entries), &mut out)?;
        Ok(out)
    }

    /// DENIED: legacy bare maps and another context's tag, even with the
    /// genuine key. ALLOWED: new signatures over the exact versioned tag.
    #[test]
    fn issue_3616_transition_domain_tag_denied_and_allowed() -> Result<()> {
        use crate::identity::verify::verify_transition;
        let transition = SignableTransition {
            action_id: "act-001",
            namespace: "team/alpha",
            from_state: "pending",
            to_state: "claimed",
            claimed_by: Some("ai:worker"),
            nonce: &[0xAB, 0xCD, 0xEF],
            created_at: 1_700_000_000,
        };
        let kp = keypair::generate("alice")?;
        let private = kp.private.as_ref().context("test signing key")?;
        let pk = kp.public.to_bytes();
        let bytes = canonical_cbor_transition(&transition)?;
        for tag in [None, Some("ai-memory/routine-freeze/v1")] {
            let sig = private.sign(&issue_3616_retag(&bytes, tag)?).to_bytes();
            assert!(
                !verify_transition(&transition, &sig, &pk),
                "legacy or wrong-domain transition must be denied"
            );
        }
        assert_eq!(
            bytes,
            issue_3616_retag(&bytes, Some("ai-memory/transition/v1"))?
        );
        assert!(
            verify_transition(&transition, &sign_transition(&kp, &transition)?, &pk),
            "tagged transition must be allowed"
        );
        Ok(())
    }

    #[test]
    fn issue_3616_routine_freeze_domain_tag_denied_and_allowed() -> Result<()> {
        use crate::identity::verify::verify_routine_freeze;
        let template = [0x33; 32];
        let parameters = [0x44; 32];
        let freeze = routine_freeze_fixture(&template, &parameters);
        let kp = keypair::generate("alice")?;
        let private = kp.private.as_ref().context("test signing key")?;
        let pk = kp.public.to_bytes();
        let bytes = canonical_cbor_routine_freeze(&freeze)?;
        for tag in [None, Some("ai-memory/transition/v1")] {
            let sig = private.sign(&issue_3616_retag(&bytes, tag)?).to_bytes();
            assert!(
                !verify_routine_freeze(&freeze, &sig, &pk),
                "legacy or wrong-domain freeze must be denied"
            );
        }
        assert_eq!(
            bytes,
            issue_3616_retag(&bytes, Some("ai-memory/routine-freeze/v1"))?
        );
        assert!(
            verify_routine_freeze(&freeze, &sign_routine_freeze(&kp, &freeze)?, &pk),
            "tagged freeze must be allowed"
        );
        Ok(())
    }

    fn link_fixture() -> SignableLink<'static> {
        SignableLink {
            src_id: "src-001",
            dst_id: "dst-002",
            relation: "related_to",
            observed_by: Some("alice"),
            created_at: Some("2026-05-04T12:00:00+00:00"),
            valid_from: Some("2026-05-05T00:00:00+00:00"),
            valid_until: None,
        }
    }

    /// #1931 (CWE-347) — ADVERSARIAL: each signing context now commits a UNIQUE
    /// versioned domain tag, so a signature minted for one purpose cannot be
    /// reinterpreted as another even if two payload shapes ever coincided.
    /// Pre-#1931 the canonical bytes carried NO context marker — safety rested
    /// only on incidental structural difference. Positive round-trip proves the
    /// change is additive (the verifier re-derives through the same encoder).
    #[test]
    fn issue_1931_domain_separation_tags_committed() {
        fn contains(hay: &[u8], needle: &[u8]) -> bool {
            !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
        }
        let body = [0u8; 32];
        let link_bytes = canonical_cbor(&link_fixture()).expect("encode link");
        let write_bytes = canonical_cbor_write(&write_fixture(&body)).expect("encode write");

        assert!(
            contains(&link_bytes, domain_tags::LINK.as_bytes()),
            "link signing bytes must commit the link domain tag (#1931)"
        );
        assert!(
            !contains(&link_bytes, domain_tags::WRITE.as_bytes()),
            "link bytes must NOT carry the write tag"
        );
        assert!(
            contains(&write_bytes, domain_tags::WRITE.as_bytes()),
            "write signing bytes must commit the write domain tag (#1931)"
        );
        // The two contexts never share signing bytes.
        assert_ne!(link_bytes, write_bytes);

        // Positive: a genuine link signature still verifies end-to-end.
        let kp = keypair::generate("alice").expect("generate");
        let sig_bytes = sign(&kp, &link_fixture()).expect("sign");
        let payload = canonical_cbor(&link_fixture()).expect("re-encode");
        let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().expect("64-byte sig");
        kp.public
            .verify(&payload, &ed25519_dalek::Signature::from_bytes(&sig_arr))
            .expect("genuine link signature must still verify (#1931 additive)");
    }

    /// #3204 item 2 (CWE-347) — the two Pillar-1 contexts #1931 left untagged.
    /// DENIED: a signature over the LEGACY untagged map (byte-identical to the
    /// pre-#3204 encoding) does NOT verify under either verifier — there is no
    /// fallback, because the untagged bytes are the cross-context-ambiguous
    /// shape the tag exists to retire. ALLOWED: a freshly signed signal /
    /// resolution verifies, and neither context's bytes carry the other's tag.
    #[test]
    fn issue_3204_signal_and_checkpoint_domain_tags_committed() {
        use crate::identity::verify::{verify_checkpoint_resolution, verify_signal};
        fn contains(hay: &[u8], needle: &[u8]) -> bool {
            !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
        }
        let body = body_hash_fixture(0x3a);
        let signal = signal_fixture(&body);
        let resolution = resolution_fixture();
        let signal_bytes = canonical_cbor_signal(&signal).expect("encode signal");
        let cp_bytes = canonical_cbor_checkpoint_resolution(&resolution).expect("encode cp");
        assert!(contains(&signal_bytes, domain_tags::SIGNAL.as_bytes()));
        assert!(!contains(
            &signal_bytes,
            domain_tags::CHECKPOINT_RESOLUTION.as_bytes()
        ));
        assert!(contains(
            &cp_bytes,
            domain_tags::CHECKPOINT_RESOLUTION.as_bytes()
        ));
        assert!(!contains(&cp_bytes, domain_tags::SIGNAL.as_bytes()));
        for tag in [domain_tags::LINK, domain_tags::WRITE, domain_tags::PERSONA] {
            assert!(
                !contains(&signal_bytes, tag.as_bytes()),
                "signal must not carry {tag}"
            );
            assert!(
                !contains(&cp_bytes, tag.as_bytes()),
                "resolution must not carry {tag}"
            );
        }

        let kp = keypair::generate("ai:curator").expect("generate");
        let signing = kp.private.as_ref().expect("private key");
        let pk = kp.public.to_bytes();

        // ALLOWED — the tagged round trip.
        let sig = sign_signal(&kp, &signal).expect("sign signal");
        assert!(
            verify_signal(&signal, &sig, &pk),
            "tagged signal must verify"
        );
        let sig = sign_checkpoint_resolution(&kp, &resolution).expect("sign resolution");
        assert!(
            verify_checkpoint_resolution(&resolution, &sig, &pk),
            "tagged resolution must verify"
        );

        // DENIED — the legacy (pre-#3204) untagged maps, re-derived here
        // byte-for-byte, signed by the SAME genuine key.
        let legacy_signal = canonical_cbor_map(vec![
            ("id", ciborium::Value::Text(signal.id.to_string())),
            (
                "namespace",
                ciborium::Value::Text(signal.namespace.to_string()),
            ),
            (
                "from_agent",
                ciborium::Value::Text(signal.from_agent.to_string()),
            ),
            ("to_agent", text_or_null(signal.to_agent)),
            ("subject", ciborium::Value::Text(signal.subject.to_string())),
            (
                "body_sha256",
                ciborium::Value::Bytes(signal.body_sha256.to_vec()),
            ),
            (
                "signal_type",
                ciborium::Value::Text(signal.signal_type.to_string()),
            ),
            ("in_reply_to", text_or_null(signal.in_reply_to)),
            (
                field_names::CORRELATION_ID,
                text_or_null(signal.correlation_id),
            ),
            (
                field_names::CREATED_AT,
                ciborium::Value::Integer(ciborium::value::Integer::from(signal.created_at)),
            ),
        ]);
        let mut legacy_signal_bytes = Vec::new();
        ciborium::ser::into_writer(&legacy_signal, &mut legacy_signal_bytes).expect("encode");
        assert_ne!(
            legacy_signal_bytes, signal_bytes,
            "the tag must change the bytes"
        );
        let legacy_sig = ed25519_dalek::Signer::sign(signing, &legacy_signal_bytes).to_bytes();
        assert!(
            !verify_signal(&signal, &legacy_sig, &pk),
            "a pre-#3204 untagged signal signature must NOT verify (no legacy fallback)"
        );

        let legacy_cp = canonical_cbor_map(vec![
            (
                "checkpoint_id",
                ciborium::Value::Text(resolution.checkpoint_id.to_string()),
            ),
            (
                "namespace",
                ciborium::Value::Text(resolution.namespace.to_string()),
            ),
            ("state", ciborium::Value::Text(resolution.state.to_string())),
            (
                "resolved_by",
                ciborium::Value::Text(resolution.resolved_by.to_string()),
            ),
            ("resolution", text_or_null(resolution.resolution)),
            (
                "resolved_at",
                ciborium::Value::Integer(ciborium::value::Integer::from(resolution.resolved_at)),
            ),
        ]);
        let mut legacy_cp_bytes = Vec::new();
        ciborium::ser::into_writer(&legacy_cp, &mut legacy_cp_bytes).expect("encode");
        assert_ne!(legacy_cp_bytes, cp_bytes, "the tag must change the bytes");
        let legacy_sig = ed25519_dalek::Signer::sign(signing, &legacy_cp_bytes).to_bytes();
        assert!(
            !verify_checkpoint_resolution(&resolution, &legacy_sig, &pk),
            "a pre-#3204 untagged resolution signature must NOT verify (no legacy fallback)"
        );
    }

    #[test]
    fn canonical_cbor_is_deterministic() {
        // RFC 8949 §4.2.1 — encoding the same logical input three times
        // (in three *different* logical map-key orderings) must produce
        // identical bytes. This is the round-trip precondition for
        // Ed25519 signing AND a regression guard against an encoder
        // upgrade silently switching iteration order.
        //
        // M2 (v0.7.0 round-2): the encoder reads from a `BTreeMap<&str,
        // ...>` which is sorted by construction, so the bytes only ever
        // come out one way regardless of insertion order. We exercise
        // that property explicitly by inserting the seven fields in three
        // distinct permutations and asserting all three encodes match.
        // If a future ciborium upgrade changes ordering semantics (or
        // someone swaps the `BTreeMap` for a `HashMap`), this test
        // fires and the maintainer revisits the canonicalisation
        // surface before signatures silently break across versions.

        // The shared field values — same payload, different insertion
        // orders below.
        let src_id = "src-001";
        let dst_id = "dst-002";
        let relation = "related_to";
        let observed_by = Some("alice");
        let created_at = Some("2026-05-04T12:00:00+00:00");
        let valid_from = Some("2026-05-05T00:00:00+00:00");
        let valid_until: Option<&str> = None;

        // Helper: encode by inserting into a *non*-canonical map first
        // (`HashMap`) in a chosen visit order, then producing a
        // canonical `BTreeMap` and round-tripping through
        // `canonical_cbor`.  We can't easily inject our own non-canonical
        // CBOR here without re-writing `canonical_cbor`'s body, but we
        // CAN prove that constructing the same logical input via three
        // distinct intermediate orderings collapses to identical bytes
        // because `canonical_cbor` itself enforces the sort.

        // Permutation 1: declared order (alphabetic-by-construction).
        let perm1 = SignableLink {
            src_id,
            dst_id,
            relation,
            observed_by,
            created_at,
            valid_from,
            valid_until,
        };

        // Permutation 2: same logical link, constructed via field
        // reassignment in a different visual order. Rust struct literal
        // field order is purely syntactic; the binary representation
        // is the same. The encoder must still sort by name.
        let perm2 = SignableLink {
            valid_until,
            valid_from,
            created_at,
            observed_by,
            relation,
            dst_id,
            src_id,
        };

        // Permutation 3: interleaved order.
        let perm3 = SignableLink {
            relation,
            src_id,
            valid_from,
            created_at,
            dst_id,
            valid_until,
            observed_by,
        };

        let bytes1 = canonical_cbor(&perm1).expect("encode perm1");
        let bytes2 = canonical_cbor(&perm2).expect("encode perm2");
        let bytes3 = canonical_cbor(&perm3).expect("encode perm3");

        assert_eq!(
            bytes1, bytes2,
            "field-order permutation 2 must produce identical CBOR (BTreeMap key sort)"
        );
        assert_eq!(
            bytes2, bytes3,
            "field-order permutation 3 must produce identical CBOR (BTreeMap key sort)"
        );

        // Also exercise byte-stability across repeated encodes of the
        // same instance — the property that's load-bearing for sign +
        // verify across hosts.
        let again = canonical_cbor(&perm1).expect("re-encode perm1");
        assert_eq!(bytes1, again, "deterministic CBOR must be byte-stable");
    }

    #[test]
    fn canonical_cbor_differs_on_field_change() {
        // Sanity-check that the encoder isn't flattening fields. Any
        // change in the signed surface should change the byte output.
        let base = link_fixture();
        let mut altered = base.clone();
        altered.relation = "supersedes";
        let a = canonical_cbor(&base).expect("encode base");
        let b = canonical_cbor(&altered).expect("encode altered");
        assert_ne!(a, b, "different relation must produce different bytes");
    }

    /// #3291 — `created_at` is in the attested pre-image, so changing it
    /// MUST change the canonical bytes (otherwise a forged timestamp
    /// would still verify).
    #[test]
    fn canonical_cbor_differs_on_created_at_change_3291() {
        let base = link_fixture();
        let mut altered = base.clone();
        altered.created_at = Some("2026-05-06T00:00:00+00:00");
        let a = canonical_cbor(&base).expect("encode base");
        let b = canonical_cbor(&altered).expect("encode altered");
        assert_ne!(a, b, "different created_at must produce different bytes");
    }

    /// #3291 — a signature over one `created_at` must fail verify when
    /// the verifier re-derives bytes from a different timestamp.
    #[test]
    fn tampered_created_at_fails_verify_3291() {
        let kp = keypair::generate("alice").expect("generate");
        let link = link_fixture();
        let sig = sign(&kp, &link).expect("sign");
        let mut tampered = link.clone();
        tampered.created_at = Some("2099-01-01T00:00:00+00:00");
        let err = crate::identity::verify::verify(&kp.public, &tampered, &sig)
            .expect_err("tampered created_at must fail verify");
        assert_eq!(err, crate::identity::verify::VerifyError::Tampered);
    }

    /// #1897 — the encoder must emit keys in TRUE RFC 8949 §4.2.1 canonical
    /// order (length-first, then bytewise over the ENCODED keys), NOT the
    /// `BTreeMap<&str>` string-lexicographic order. For the link key set the
    /// canonical order is `_dst, dst_id, src_id, relation, created_at,
    /// valid_from, observed_by, valid_until` (#3291 added `created_at`).
    /// The old BTreeMap order wrongly placed `observed_by` before `relation`
    /// (lexicographic `o` < `r`), so any conformant CBOR verifier would
    /// re-derive different bytes and reject the signature.
    #[test]
    fn canonical_cbor_uses_rfc8949_key_order() {
        let bytes = canonical_cbor(&link_fixture()).expect("encode");

        // Exact header + first key: since #1931 the map carries the domain
        // tag under key "_dst" (a 4-byte text string, 0x64 '_' 'd' 's' 't')
        // which sorts FIRST under length-first canonical ordering (4 < 6).
        // #3291 adds `created_at` so the map is 8 entries: 0xA8 then "_dst".
        assert_eq!(
            &bytes[0..6],
            &[0xA8, 0x64, b'_', b'd', b's', b't'],
            "canonical map must open with 8 entries and the #1931 domain tag key _dst"
        );

        let pos = |needle: &str| {
            bytes
                .windows(needle.len())
                .position(|w| w == needle.as_bytes())
                .unwrap_or_else(|| panic!("key {needle} not found in encoding"))
        };
        let order = [
            "_dst",
            "dst_id",
            "src_id",
            "relation",
            "created_at",
            "valid_from",
            "observed_by",
            "valid_until",
        ];
        let positions: Vec<usize> = order.iter().map(|k| pos(k)).collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "keys must be in RFC-8949 canonical order {order:?}; got byte positions {positions:?}"
        );
        // The exact inversion the old BTreeMap ordering got wrong:
        assert!(
            pos("relation") < pos("observed_by"),
            "shorter key 'relation' must precede longer 'observed_by'"
        );
        // #3291 — equal-length `created_at` / `valid_from` (both 10) sort
        // bytewise: 'c' < 'v'.
        assert!(
            pos("created_at") < pos("valid_from"),
            "equal-length 'created_at' must precede 'valid_from' ('c' < 'v')"
        );
    }

    /// Byte offset of a text-string KEY's canonical CBOR encoding
    /// (`0x60+len` head byte ∥ UTF-8 name) inside `bytes`. Matching the
    #[test]
    fn canonical_cbor_handles_all_optionals_none() {
        let link = SignableLink {
            src_id: "s",
            dst_id: "d",
            relation: "r",
            observed_by: None,
            created_at: None,
            valid_from: None,
            valid_until: None,
        };
        let bytes = canonical_cbor(&link).expect("encode");
        assert!(!bytes.is_empty());
        // Two encodes still match.
        assert_eq!(bytes, canonical_cbor(&link).expect("re-encode"));
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let kp = keypair::generate("alice").expect("generate");
        let link = link_fixture();
        let sig_bytes = sign(&kp, &link).expect("sign");
        assert_eq!(sig_bytes.len(), 64, "Ed25519 signatures are 64 bytes");

        // Re-derive the canonical bytes and verify with the public key.
        let payload = canonical_cbor(&link).expect("encode");
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        kp.public.verify(&payload, &sig).expect("verify");
    }

    #[test]
    fn sign_refuses_public_only_keypair() {
        // Public-only handles (load() with no .priv on disk, or list())
        // must not be silently treated as zero-byte signatures — the
        // caller has to fall back to the unsigned path explicitly.
        let kp = keypair::generate("alice").unwrap();
        let pub_only = AgentKeypair {
            agent_id: "alice".to_string(),
            public: kp.public,
            private: None,
        };
        let err = sign(&pub_only, &link_fixture()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("no private key"), "got: {msg}");
    }

    #[test]
    fn sign_differs_for_different_keys() {
        // Two keypairs over the same link produce different signatures
        // (nondeterministic randomness, plus distinct keys).
        let alice = keypair::generate("alice").unwrap();
        let bob = keypair::generate("bob").unwrap();
        let link = link_fixture();
        let sig_a = sign(&alice, &link).unwrap();
        let sig_b = sign(&bob, &link).unwrap();
        assert_ne!(sig_a, sig_b);
    }

    #[test]
    fn signature_does_not_verify_against_other_pub() {
        let alice = keypair::generate("alice").unwrap();
        let bob = keypair::generate("bob").unwrap();
        let link = link_fixture();
        let sig_bytes = sign(&alice, &link).unwrap();
        let payload = canonical_cbor(&link).unwrap();
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        // Alice's signature must not verify under Bob's public key.
        assert!(bob.public.verify(&payload, &sig).is_err());
    }
}

#[cfg(test)]
mod envelope_tests;
#[cfg(test)]
mod lineage_tests;
#[cfg(test)]
mod test_fixtures;
