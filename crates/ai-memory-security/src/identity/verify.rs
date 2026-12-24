// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Inbound Ed25519 verification for federated `memory_links` (Track H,
//! Task H3).
//!
//! Builds on H1 ([`crate::identity::keypair`]) and H2
//! ([`crate::identity::sign`]). H2 sealed the canonical CBOR encoding and
//! the outbound signing path; this module is the mirror — when a link
//! arrives from a peer over `sync_push`, we re-derive the same canonical
//! CBOR bytes and verify the 64-byte signature against the public key
//! associated with the link's `observed_by` claim.
//!
//! # Trust model
//!
//! - The peer's public key is read from the *receiver's* on-disk key
//!   directory ([`crate::identity::keypair::default_key_dir`]) — i.e. the
//!   peer was previously enrolled (`identity import` or `identity
//!   generate` for a peer agent_id) by this host's operator. This keeps
//!   the trust root local: a peer cannot upgrade its own attest_level by
//!   sending us a fresh public key.
//! - If `observed_by` has no enrolled key on this host, the link is still
//!   accepted (`attest_level = "unsigned"`) so federation back-compat
//!   holds for peers that haven't enrolled yet. This degraded posture is
//!   intentional — H3 brings opt-in attestation, not a hard cutover.
//! - If the peer *is* enrolled and the signature does not verify, the
//!   link is rejected with a `tracing::warn!` log line. Tampered or
//!   forged inbound links never land in the receiver's `memory_links`
//!   table.
//!
//! # Out of scope here
//!
//! - `attest_level` enum + `memory_verify` MCP tool (H4). H3 stays on
//!   the existing TEXT column with the literal `"peer_attested"` /
//!   `"unsigned"` strings already documented in [`crate::db`].
//! - `signed_events` audit table (H5).
//! - End-to-end federation integration test (H6).

use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};

use crate::identity::keypair;
use crate::identity::sign::{
    SignableCheckpointResolution, SignableLink, SignableRoutineFreeze, SignableSignal,
    SignableTransition, SignableWrite, SignableWriteV2Attrs, canonical_cbor,
    canonical_cbor_checkpoint_resolution, canonical_cbor_routine_freeze, canonical_cbor_signal,
    canonical_cbor_transition, canonical_cbor_write, canonical_cbor_write_v2_attrs,
};

/// Length of an Ed25519 signature in bytes. Mirrors the constant
/// [`ed25519_dalek::SIGNATURE_LENGTH`] but pinned locally so the verify
/// path doesn't pull a pub-use dependency on the crate's surface.
pub const SIGNATURE_LEN: usize = ed25519_dalek::SIGNATURE_LENGTH;

/// Outcome of an inbound verify attempt.
///
/// Hand-rolled `Display` + `Error` (no `thiserror`) per repo convention:
/// the OSS substrate keeps its dependency surface deliberately small so
/// the AgenticMem commercial layer can lift the same error shape without
/// re-vendoring proc-macros.
#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Signature did not validate against the supplied public key over
    /// the link's canonical CBOR. Either the link content was tampered
    /// with in flight, the signature bytes themselves were flipped, or
    /// the wrong public key was supplied for `observed_by`.
    Tampered,
    /// `lookup_peer_public_key` returned `None` — the receiver has no
    /// enrolled key for `observed_by`. Callers may choose to treat this
    /// as accept-and-flag-as-unsigned (the federation inbound path) or
    /// as a hard reject (a future strict-mode operator opt-in).
    NoPublicKey,
    /// The supplied signature blob was not exactly 64 bytes — Ed25519
    /// signatures are fixed-length, so any other length is structurally
    /// invalid before we even try the verify.
    MalformedSignature,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tampered => f.write_str(
                "Ed25519 signature did not validate against the supplied public key — \
                 link content or signature bytes do not match what observed_by signed",
            ),
            Self::NoPublicKey => {
                f.write_str("no public key enrolled for observed_by — receiver cannot verify")
            }
            Self::MalformedSignature => f.write_str(
                "signature is not exactly 64 bytes — not a well-formed Ed25519 signature",
            ),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verify `signature` over the canonical CBOR encoding of `link` using
/// `public`.
///
/// The verifier re-derives the exact byte sequence H2's
/// [`crate::identity::sign::sign`] hashed before signing. Any divergence
/// between the inbound link content and what the peer originally signed
/// — even a single byte flip in `relation`, `observed_by`, etc. —
/// changes the CBOR output and makes Ed25519 reject the signature.
///
/// # Errors
///
/// - [`VerifyError::MalformedSignature`] — `signature.len() != 64`.
/// - [`VerifyError::Tampered`] — signature does not validate against
///   `public` over the canonical CBOR. Same variant covers all
///   "validation failed" cases (wrong key, flipped sig byte, mutated
///   link field) on purpose: the inbound posture is "reject" regardless
///   of *which* of those happened, and surfacing the distinction would
///   leak verification-side timing/structure to a misbehaving peer.
pub fn verify(
    public: &VerifyingKey,
    link: &SignableLink<'_>,
    signature: &[u8],
) -> Result<(), VerifyError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(VerifyError::MalformedSignature);
    }
    let mut sig_arr = [0u8; SIGNATURE_LEN];
    sig_arr.copy_from_slice(signature);
    let sig = Signature::from_bytes(&sig_arr);

    // CBOR encode failures are surfaced as Tampered too — the only way
    // canonical_cbor errors today is a serialization bug, which from the
    // verifier's perspective is functionally equivalent to "we cannot
    // re-derive the bytes the peer signed, so we cannot trust this link".
    let payload = canonical_cbor(link).map_err(|_| VerifyError::Tampered)?;

    // #1808 — strict verification rejects malleable / non-canonical Ed25519
    // signatures, matching the v0.8.0 Pillar-1 verifiers + `forensic/bundle.rs`.
    public
        .verify_strict(&payload, &sig)
        .map_err(|_| VerifyError::Tampered)
}

// ---------------------------------------------------------------------------
// #626 Layer-3 (Task 1.3 / C4) — store-path write attestation
// ---------------------------------------------------------------------------
//
// The link verifier above reads the peer key from the on-disk key store
// (federation trust root). The WRITE attestation path is different: the
// trust anchor is the key BOUND into the agent's registration row by C3
// (`db::bind_agent_pubkey` / `MemoryStore::agent_pubkey`). A write that
// claims `agent_id` is upgraded from *claimed* to *attested* only when its
// Ed25519 signature verifies under that bound key.

pub use crate::models::attest_level::AttestLevel;

/// #3548 — the CLOSED set of values a memory row's top-level
/// `metadata.attest_level` may carry. THIS MODULE OWNS IT.
///
/// Measured writers (2026-09-14, the whole tree):
/// - the identity / store paths stamp [`AttestLevel`] (`claimed`,
///   `agent_attested`): `identity::attest::stamp_attestation` for every
///   MCP / HTTP / CLI store, `handlers::federation_receive` and
///   `handlers::consolidate_federation` for federation-applied rows,
///   `storage::mod` / `store::postgres` re-stamps, `cli::io` import, and
///   `models::crdt_merge`;
/// - the L4 capture channel (`mcp::tools::capture_turn`) stamps the two
///   L4 members of the LINK vocabulary, `self_signed` (the channel attests
///   itself, no host key) and `signed_by_peer` (a HOST key verified) —
///   different keys and different assurance from `agent_attested` (the
///   AGENT's bound key), and the same values its `signed_events` row and
///   response envelope carry under the #1414 contract, so they are kept
///   verbatim rather than collapsed.
///
/// NOT this field, measured: `operator_signed` is the governance RULES
/// table's own column; `loader_observed` lives on
/// `metadata.model_family_attest`; persona snapshots stamp the NESTED
/// `metadata.persona.attest_level`.
///
/// `memory_recall`'s `content_attestation` is a verbatim pass-through of
/// this field. A fifth value is a contract change: it must be added here,
/// with its writer, and the exact-set pin in `tests/` and the docs list
/// bound to this constant both fail until it is. Folding the L4 pair into
/// one owned enum is #3736 (v1.0.1).
pub const ATTEST_LEVEL_MEMORY_STAMP_VALUES: [&str; 4] = [
    AttestLevel::Claimed.as_str(),
    AttestLevel::AgentAttested.as_str(),
    crate::models::link::AttestLevel::SelfSigned.as_str(),
    crate::models::link::AttestLevel::SignedByPeer.as_str(),
];

/// #3548 — the ONE gate every writer of a memory's top-level
/// `metadata.attest_level` passes its value through: returns the canonical
/// `&'static str` for a member of [`ATTEST_LEVEL_MEMORY_STAMP_VALUES`], or
/// an error naming the value and the owner. A writer cannot stamp a fifth
/// value by accident; it has to widen the set here, on purpose.
///
/// # Errors
/// The value is not a member of the closed set.
pub fn memory_stamp_value(candidate: &str) -> Result<&'static str, String> {
    ATTEST_LEVEL_MEMORY_STAMP_VALUES
        .iter()
        .copied()
        .find(|v| *v == candidate)
        .ok_or_else(|| {
            format!(
                "attest_level {candidate:?} is not in the closed memory stamp set \
                 {ATTEST_LEVEL_MEMORY_STAMP_VALUES:?} owned by identity::verify (#3548)"
            )
        })
}

/// Reason a store-path write was refused (or could not be attested) by
/// [`attest_write`].
#[derive(Debug, PartialEq, Eq)]
pub enum AttestError {
    /// A signature was presented and a bound key exists, but the signature
    /// did not verify — tampered payload, flipped signature byte, or a
    /// signature minted under a different key. ALWAYS a hard reject,
    /// regardless of the require-attestation posture: a presented-but-bad
    /// signature is never silently downgraded to a claim.
    Forged,
    /// Attestation is required (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION`) but
    /// the write could not be attested — no signature was presented, or
    /// the agent has no bound key to verify against.
    AttestationRequired,
    /// The agent's bound public key could not be decoded — the
    /// registration metadata holds a corrupt `agent_pubkey`. Fail-closed
    /// (we cannot attest against a key we cannot parse).
    BadBoundKey,
    /// The presented signature blob was not exactly 64 bytes.
    MalformedSignature,
}

impl std::fmt::Display for AttestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forged => f.write_str(
                "write signature did not verify against the agent's bound public key — \
                 payload or signature bytes do not match what the agent signed",
            ),
            // #1984 — name the concrete remediation paths so a refused user
            // can self-serve. #3024 — the trailing posture clause is now
            // conditional on the RESOLVED tri-state: under explicit
            // global-strict (`=1`/`=true`) attestation is required on EVERY
            // surface, so the old "MCP and CLI writes do not" clause
            // contradicted the posture on the very surface it just refused.
            Self::AttestationRequired => {
                let base = "agent attestation is required but this write is unsigned or the \
                     agent has no bound public key. To resolve: sign the write \
                     (`ai-memory store --sign`, with a keypair bound via \
                     `ai-memory agents bind-key`), or set \
                     `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` to restore the permissive \
                     posture. ";
                let posture = if crate::identity::attest::global_strict_attestation_enabled() {
                    "AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 requires attestation on every \
                         write surface (HTTP, MCP, and CLI)"
                } else {
                    "HTTP direct-writes (POST /api/v1/memories) require attestation by \
                         default; MCP and CLI writes do not"
                };
                write!(f, "{base}{posture}")
            }
            Self::BadBoundKey => f.write_str(
                "the agent's bound public key is malformed and cannot be used to verify",
            ),
            Self::MalformedSignature => f.write_str(
                "signature is not exactly 64 bytes — not a well-formed Ed25519 signature",
            ),
        }
    }
}

impl std::error::Error for AttestError {}

/// Verify `signature` over the canonical CBOR encoding of `write` using
/// `public`.
///
/// Mirror of [`verify`] for the store path: re-derives the exact bytes
/// [`crate::identity::sign::sign_write`] signed and checks the 64-byte
/// Ed25519 signature. Any divergence between the stored write fields and
/// what the agent signed makes the verify fail.
///
/// # Errors
///
/// - [`VerifyError::MalformedSignature`] — `signature.len() != 64`.
/// - [`VerifyError::Tampered`] — signature does not validate against
///   `public` over the canonical CBOR (wrong key, flipped byte, or mutated
///   write field).
pub fn verify_write(
    public: &VerifyingKey,
    write: &SignableWrite<'_>,
    signature: &[u8],
) -> Result<(), VerifyError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(VerifyError::MalformedSignature);
    }
    let mut sig_arr = [0u8; SIGNATURE_LEN];
    sig_arr.copy_from_slice(signature);
    let sig = Signature::from_bytes(&sig_arr);

    let payload = canonical_cbor_write(write).map_err(|_| VerifyError::Tampered)?;
    // #1808 — strict verification (see `verify`); the #1464 content-attestation
    // lane must reject non-canonical signatures like the Pillar-1 verifiers.
    public
        .verify_strict(&payload, &sig)
        .map_err(|_| VerifyError::Tampered)
}

/// S3-P0-3 (#10830) — verify `signature` over the full security-critical
/// `SignableWrite` v2 CBOR map (`_dst = "ai-memory/write/v2"`) using
/// `verify_strict`.
///
/// # Errors
/// - [`VerifyError::MalformedSignature`] when `signature.len() != 64`.
/// - [`VerifyError::Tampered`] when verification fails.
pub fn verify_write_v2(
    public: &VerifyingKey,
    write: &SignableWriteV2Attrs<'_>,
    signature: &[u8],
) -> Result<(), VerifyError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(VerifyError::MalformedSignature);
    }
    let mut sig_arr = [0u8; SIGNATURE_LEN];
    sig_arr.copy_from_slice(signature);
    let sig = Signature::from_bytes(&sig_arr);

    let payload = canonical_cbor_write_v2_attrs(write).map_err(|_| VerifyError::Tampered)?;
    public
        .verify_strict(&payload, &sig)
        .map_err(|_| VerifyError::Tampered)
}

/// S3-P0-3 (#10830) — rolling-upgrade write attestation gate: verifies the full
/// security-critical `SignableWrite` v2 envelope (`_dst = "ai-memory/write/v2"`)
/// first, and falls back to the legacy v1 6-field envelope
/// (`_dst = "ai-memory/write/v1"`) so v1.0.4 SDKs/peers continue verifying
/// cleanly during rolling upgrades. Because the two envelopes carry distinct
/// `_dst` tags, a v2 signature can NEVER verify as v1 — mutating any of the 11
/// newly covered attributes fails closed with [`AttestError::Forged`].
///
/// # Errors
/// [`AttestError::Forged`], [`AttestError::AttestationRequired`],
/// [`AttestError::BadBoundKey`], or [`AttestError::MalformedSignature`].
pub fn attest_write_v2(
    write_v2: &SignableWriteV2Attrs<'_>,
    write_v1: &SignableWrite<'_>,
    bound_pubkey_b64: Option<&str>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel, AttestError> {
    match (signature, bound_pubkey_b64) {
        (Some(sig), Some(pk_b64)) => {
            let public =
                keypair::decode_public_base64(pk_b64).map_err(|_| AttestError::BadBoundKey)?;
            match verify_write_v2(&public, write_v2, sig) {
                Ok(()) => Ok(AttestLevel::AgentAttested),
                Err(VerifyError::MalformedSignature) => Err(AttestError::MalformedSignature),
                Err(VerifyError::Tampered | VerifyError::NoPublicKey) => {
                    verify_write(&public, write_v1, sig).map_err(|e| match e {
                        VerifyError::MalformedSignature => AttestError::MalformedSignature,
                        VerifyError::Tampered | VerifyError::NoPublicKey => AttestError::Forged,
                    })?;
                    Ok(AttestLevel::AgentAttested)
                }
            }
        }
        _ => {
            if require {
                Err(AttestError::AttestationRequired)
            } else {
                Ok(AttestLevel::Claimed)
            }
        }
    }
}

/// Resolve the [`AttestLevel`] for a store-path write — the C4 gate.
///
/// Decision table (`require` = `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`):
///
/// | signature | bound key | verify | require=false | require=true |
/// |-----------|-----------|--------|---------------|--------------|
/// | present   | present   | ok     | `AgentAttested` | `AgentAttested` |
/// | present   | present   | fail   | `Err(Forged)`   | `Err(Forged)`   |
/// | present   | absent    | —      | `Claimed`       | `Err(Required)` |
/// | absent    | any       | —      | `Claimed`       | `Err(Required)` |
///
/// The load-bearing invariant: a *presented* signature that fails to
/// verify is ALWAYS rejected (`Forged`), never downgraded to `Claimed` —
/// so an attacker cannot strip attestation by sending a deliberately bad
/// signature. Only the *absence* of a signature (or of a bound key) maps
/// to the permissive `Claimed` posture, and only when `require` is unset.
///
/// # Errors
///
/// See the table — [`AttestError::Forged`], [`AttestError::AttestationRequired`],
/// [`AttestError::BadBoundKey`], or [`AttestError::MalformedSignature`].
pub fn attest_write(
    write: &SignableWrite<'_>,
    bound_pubkey_b64: Option<&str>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel, AttestError> {
    match (signature, bound_pubkey_b64) {
        (Some(sig), Some(pk_b64)) => {
            let public =
                keypair::decode_public_base64(pk_b64).map_err(|_| AttestError::BadBoundKey)?;
            verify_write(&public, write, sig).map_err(|e| match e {
                VerifyError::MalformedSignature => AttestError::MalformedSignature,
                // Tampered / wrong-key both collapse to Forged on the
                // write path — same fail-closed posture as the link verifier.
                VerifyError::Tampered | VerifyError::NoPublicKey => AttestError::Forged,
            })?;
            Ok(AttestLevel::AgentAttested)
        }
        // Either no signature, or a signature with no key to check it
        // against. Both are "cannot attest": permissive → Claimed,
        // strict → reject.
        _ => {
            if require {
                Err(AttestError::AttestationRequired)
            } else {
                Ok(AttestLevel::Claimed)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — signed-signal verification
// ---------------------------------------------------------------------------

/// Verify `signature` over the canonical CBOR encoding of `signable` using the
/// raw 32-byte `sender_pubkey`.
///
/// Mirror of [`verify`] / [`verify_write`] for the signed-signal path:
/// rebuilds the [`VerifyingKey`] from the 32-byte `sender_pubkey`, re-derives
/// the exact bytes [`crate::identity::sign::sign_signal`] signed, and checks
/// the 64-byte Ed25519 signature. Any divergence between the persisted signal
/// fields and what the sender signed makes the verify fail.
///
/// Returns `false` — never panics — on ANY error: a `sender_pubkey` that is
/// not exactly 32 bytes or does not decode to a valid point, a `signature`
/// that is not exactly 64 bytes, a CBOR-encode failure, or a signature that
/// does not validate. The boolean contract matches the inbound posture
/// "either it verifies or we treat it as unsigned/untrusted" without leaking
/// which failure occurred.
#[must_use]
pub fn verify_signal(
    signable: &SignableSignal<'_>,
    signature: &[u8],
    sender_pubkey: &[u8],
) -> bool {
    let Ok(pk_arr): Result<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH], _> = sender_pubkey.try_into()
    else {
        return false;
    };
    let Ok(public) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; SIGNATURE_LEN], _> = signature.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);

    let Ok(payload) = canonical_cbor_signal(signable) else {
        return false;
    };
    public.verify_strict(&payload, &sig).is_ok()
}

/// Verify a federated action-state transition's Ed25519 signature (#1718 H2).
///
/// Mirror of [`verify_signal`]: rebuilds the [`VerifyingKey`] from the 32-byte
/// `signer_pubkey`, re-derives the exact bytes
/// [`crate::identity::sign::sign_transition`] signed, and checks the 64-byte
/// signature. Any divergence between the wire transition fields and what the
/// signer committed to makes the verify fail. The CALLER must additionally
/// bind `signer_pubkey` to an enrolled identity (the #1718 H2 "attested-not-
/// claimed" gate) — this function only proves the holder of `signer_pubkey`
/// signed exactly these transition fields.
///
/// Returns `false` — never panics — on ANY error: a `signer_pubkey` not
/// exactly 32 bytes or not a valid point, a `signature` not exactly 64 bytes,
/// a CBOR-encode failure, or a signature that does not validate.
#[must_use]
pub fn verify_transition(
    signable: &SignableTransition<'_>,
    signature: &[u8],
    signer_pubkey: &[u8],
) -> bool {
    let Ok(pk_arr): Result<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH], _> = signer_pubkey.try_into()
    else {
        return false;
    };
    let Ok(public) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; SIGNATURE_LEN], _> = signature.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);

    let Ok(payload) = canonical_cbor_transition(signable) else {
        return false;
    };
    public.verify_strict(&payload, &sig).is_ok()
}

// ---------------------------------------------------------------------------
// v0.8.0 Pillar-1 (#1709) — attested-checkpoint-resolution verification
// ---------------------------------------------------------------------------

/// Verify `signature` over the canonical CBOR encoding of `signable` using the
/// raw 32-byte `resolver_pubkey`.
///
/// Mirror of [`verify_signal`] for the attested-checkpoint-resolution path:
/// rebuilds the [`VerifyingKey`] from the 32-byte `resolver_pubkey`, re-derives
/// the exact bytes [`crate::identity::sign::sign_checkpoint_resolution`]
/// signed, and checks the 64-byte Ed25519 signature. Any divergence between
/// the persisted resolution fields and what the resolver signed makes the
/// verify fail — the separation-of-duties attestation cannot be replayed onto
/// a different checkpoint, resolver, verdict, or timestamp.
///
/// Returns `false` — never panics — on ANY error: a `resolver_pubkey` that is
/// not exactly 32 bytes or does not decode to a valid point, a `signature`
/// that is not exactly 64 bytes, a CBOR-encode failure, or a signature that
/// does not validate.
#[must_use]
pub fn verify_checkpoint_resolution(
    signable: &SignableCheckpointResolution<'_>,
    signature: &[u8],
    resolver_pubkey: &[u8],
) -> bool {
    let Ok(pk_arr): Result<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH], _> = resolver_pubkey.try_into()
    else {
        return false;
    };
    let Ok(public) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; SIGNATURE_LEN], _> = signature.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);

    let Ok(payload) = canonical_cbor_checkpoint_resolution(signable) else {
        return false;
    };
    public.verify_strict(&payload, &sig).is_ok()
}

/// Verify a routine's Ed25519 FREEZE-ATTESTATION signature against its raw
/// 32-byte `signer_pubkey`.
///
/// Mirror of [`verify_checkpoint_resolution`] for the frozen-routine path:
/// rebuilds the [`VerifyingKey`] from the 32-byte `signer_pubkey`, re-derives
/// the exact bytes [`crate::identity::sign::sign_routine_freeze`] signed, and
/// checks the 64-byte Ed25519 signature. Any divergence between the persisted
/// frozen fields and what the freezer signed makes the verify fail — the
/// regulatory-hold attestation cannot be replayed onto a different routine, a
/// tampered template, or a back-/forward-dated freeze.
///
/// Returns `false` — never panics — on ANY error: a `signer_pubkey` that is not
/// exactly 32 bytes or does not decode to a valid point, a `signature` that is
/// not exactly 64 bytes, a CBOR-encode failure, or a signature that does not
/// validate.
#[must_use]
pub fn verify_routine_freeze(
    signable: &SignableRoutineFreeze<'_>,
    signature: &[u8],
    signer_pubkey: &[u8],
) -> bool {
    let Ok(pk_arr): Result<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH], _> = signer_pubkey.try_into()
    else {
        return false;
    };
    let Ok(public) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; SIGNATURE_LEN], _> = signature.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);

    let Ok(payload) = canonical_cbor_routine_freeze(signable) else {
        return false;
    };
    public.verify_strict(&payload, &sig).is_ok()
}

/// Look up the public key associated with `observed_by` on this host's
/// on-disk key store.
///
/// Reuses the H1 [`keypair::load`] loader (same path layout: `<key_dir>/
/// <agent_id>.pub`). The loader will succeed for any `agent_id` whose
/// public-key file is present — it does not require the `.priv` file
/// (this host has no reason to hold a peer's private key, only the
/// matching public key it received via `identity import`).
///
/// Returns `None` when:
/// - `observed_by` is the empty string,
/// - the key directory cannot be resolved (extremely rare; only when the
///   OS does not advertise a config dir),
/// - no `<observed_by>.pub` file exists under the key directory,
/// - the on-disk file is malformed (length mismatch, etc.).
///
/// In every `None` case the caller should fall back to the
/// accept-and-flag-as-unsigned posture rather than rejecting the link.
///
/// #3229 — this lookup is verify-only: it must never open the sibling
/// `.priv`. [`keypair::load`] refuses a loose-mode private file (S4-LOW1),
/// and the previous `.ok()` collapse treated that as *unenrolled*, so a
/// forged inbound link from that peer landed `unsigned` instead of being
/// signature-rejected. [`keypair::load_public`] reads only `<id>.pub`.
#[must_use]
pub fn lookup_peer_public_key(observed_by: &str) -> Option<VerifyingKey> {
    if observed_by.is_empty() {
        return None;
    }
    let dir = keypair::default_key_dir().ok()?;
    lookup_peer_public_key_in(observed_by, &dir)
}

/// Variant of [`lookup_peer_public_key`] that takes an explicit key
/// directory. Used by tests so we can populate a tempdir with peer
/// public keys without touching the operator's real `~/.config/ai-memory`.
/// Callers in production code should prefer [`lookup_peer_public_key`]
/// so the storage location stays uniform across `keypair`, `sign`, and
/// `verify`.
#[must_use]
pub fn lookup_peer_public_key_in(observed_by: &str, dir: &Path) -> Option<VerifyingKey> {
    if observed_by.is_empty() {
        return None;
    }
    // #3229 — `load_public` never opens `.priv`. A missing `.pub` is the
    // only silent `None` (unenrolled). Any other load fault is logged so
    // it is not indistinguishable from "no key enrolled" (#3051).
    match keypair::load_public(observed_by, dir) {
        Ok(vk) => Some(vk),
        Err(e) if keypair::is_key_absent_error(&e) => None,
        Err(e) => {
            tracing::warn!(
                observed_by = %observed_by,
                error = %e,
                "peer public key is present but unloadable — not treating as unenrolled (#3229)"
            );
            None
        }
    }
}

/// Parse an RFC3339 timestamp string into Unix epoch seconds for history-aware
/// key lookup ([`lookup_verifying_keys_at`]). Returns `None` on malformed input.
#[must_use]
pub fn parse_rfc3339_unix_secs(ts: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.timestamp())
}

/// NHI-P0-3 (#10830) — unified history-aware verifying-key lookup across all
/// non-memory verification surfaces (links, bundles, skills, checkpoints,
/// signals, transitions, offloads, rewind intents).
///
/// Combines:
/// 1. The currently active `<agent_id>.pub` in the default key directory, AND
/// 2. Archived rotated public keys `<agent_id>.pub.<unix_secs>` whose archive
///    timestamp covers `at_ts` (i.e. `at_ts <= archive_ts + ATTEST_CREATED_AT_SKEW_SECS`,
///    or all archived keys when `at_ts` is `None`).
///
/// Returned newest-first and deduplicated by raw 32-byte key. Callers with a
/// DB handle should prefer [`lookup_verifying_keys_at_with_history`] to also
/// consult `agent_pubkey_history` (and exclude revoked keys per NHI-P0-2).
#[must_use]
pub fn lookup_verifying_keys_at(agent_id: &str, at_ts: Option<i64>) -> Vec<VerifyingKey> {
    if agent_id.is_empty() {
        return Vec::new();
    }
    let Ok(dir) = keypair::default_key_dir() else {
        return Vec::new();
    };
    lookup_verifying_keys_at_in(agent_id, at_ts, &dir)
}

/// Explicit-directory twin of [`lookup_verifying_keys_at`].
#[must_use]
pub fn lookup_verifying_keys_at_in(
    agent_id: &str,
    at_ts: Option<i64>,
    dir: &Path,
) -> Vec<VerifyingKey> {
    lookup_verifying_keys_at_with_history(agent_id, at_ts, Some(dir), None)
}

/// NHI-P0-3 + NHI-P0-2 (#10830) — history-aware verifying-key lookup backed by
/// BOTH `agent_pubkey_history` (when provided by a DB-backed caller) AND
/// on-disk active + archived `<agent_id>.pub.<ts>` keys.
///
/// Any key marked revoked in `history` (`revoked_at.is_some()`) is excluded
/// from both the history results AND the on-disk results so revoked keys
/// cannot verify newly minted artifacts.
#[must_use]
pub fn lookup_verifying_keys_at_with_history(
    agent_id: &str,
    at_ts: Option<i64>,
    dir: Option<&Path>,
    history: Option<&[crate::models::pubkey_history::AgentPubkeyVersion]>,
) -> Vec<VerifyingKey> {
    if agent_id.is_empty() {
        return Vec::new();
    }
    let skew = crate::identity::attest::ATTEST_CREATED_AT_SKEW_SECS;
    let mut revoked_raw: Vec<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH]> = Vec::new();
    let mut keys: Vec<VerifyingKey> = Vec::new();
    let mut push_unique = |vk: VerifyingKey, revoked: &[[u8; 32]]| {
        let raw = vk.to_bytes();
        if revoked.contains(&raw) || keys.iter().any(|k| k.to_bytes() == raw) {
            return;
        }
        keys.push(vk);
    };

    // 1. Collect revoked keys from DB history first so they filter disk keys too.
    if let Some(versions) = history {
        for row in versions {
            if row.revoked_at.is_some()
                && let Ok(vk) = keypair::decode_public_base64(&row.pubkey_b64)
            {
                revoked_raw.push(vk.to_bytes());
            }
        }
        // Include non-revoked history keys covering `at_ts` (newest-first).
        let mut eligible: Vec<&crate::models::pubkey_history::AgentPubkeyVersion> =
            if let Some(ts) = at_ts {
                versions
                    .iter()
                    .filter(|row| {
                        if row.revoked_at.is_some() {
                            return false;
                        }
                        let bound_ts = parse_rfc3339_unix_secs(&row.bound_at);
                        let end_ts = row
                            .superseded_at
                            .as_deref()
                            .and_then(parse_rfc3339_unix_secs);
                        let after_start = bound_ts.is_none_or(|b| b.saturating_sub(skew) <= ts);
                        let before_end = end_ts.is_none_or(|e| ts <= e.saturating_add(skew));
                        after_start && before_end
                    })
                    .collect()
            } else {
                versions
                    .iter()
                    .filter(|row| row.revoked_at.is_none())
                    .collect()
            };
        eligible.sort_by(|a, b| b.version.cmp(&a.version));
        for row in eligible {
            if let Ok(vk) = keypair::decode_public_base64(&row.pubkey_b64) {
                push_unique(vk, &revoked_raw);
            }
        }
    }

    // 2. Active + archived on-disk keys (`<id>.pub` and `<id>.pub.<ts>`).
    let owned_dir;
    let resolved_dir: Option<&Path> = match dir {
        Some(d) => Some(d),
        None => match keypair::default_key_dir() {
            Ok(d) => {
                owned_dir = d;
                Some(owned_dir.as_path())
            }
            Err(_) => None,
        },
    };
    if let Some(d) = resolved_dir {
        if let Some(active) = lookup_peer_public_key_in(agent_id, d) {
            push_unique(active, &revoked_raw);
        }
        if let Ok(archived) = keypair::load_archived_public_keys(agent_id, d) {
            for (archive_ts, vk) in archived {
                let covers = match at_ts {
                    Some(ts) => ts <= archive_ts.saturating_add(skew),
                    None => true,
                };
                if covers {
                    push_unique(vk, &revoked_raw);
                }
            }
        }
    }

    keys
}

/// NHI-P0-3 (#10830) — verify a [`SignableLink`] signature against a slice of
/// candidate keys (using `verify_strict` via [`verify`]), returning the key
/// that verified.
///
/// # Errors
/// - [`VerifyError::MalformedSignature`] if `signature.len() != 64`.
/// - [`VerifyError::NoPublicKey`] if `keys` is empty.
/// - [`VerifyError::Tampered`] if no key in `keys` verified `signature`.
pub fn verify_link_with_any_key(
    keys: &[VerifyingKey],
    link: &SignableLink<'_>,
    signature: &[u8],
) -> Result<VerifyingKey, VerifyError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(VerifyError::MalformedSignature);
    }
    if keys.is_empty() {
        return Err(VerifyError::NoPublicKey);
    }
    for key in keys {
        if verify(key, link, signature).is_ok() {
            return Ok(*key);
        }
    }
    Err(VerifyError::Tampered)
}

/// NHI-P0-3 (#10830) — verify raw `signature` over `message` against any
/// candidate key in `keys` using `verify_strict`, returning the matching key.
#[must_use]
pub fn verify_strict_with_any_key(
    keys: &[VerifyingKey],
    message: &[u8],
    signature: &[u8],
) -> Option<VerifyingKey> {
    let sig_arr: [u8; SIGNATURE_LEN] = signature.try_into().ok()?;
    let sig = Signature::from_bytes(&sig_arr);
    keys.iter()
        .find(|key| key.verify_strict(message, &sig).is_ok())
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::keypair as kp_mod;
    use crate::identity::sign;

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

    #[test]
    fn lookup_peer_public_key_in_returns_none_for_unknown() {
        let dir = crate::identity::test_key_dir::private_tempdir();
        // Empty key dir → no enrolled peer.
        assert!(lookup_peer_public_key_in("alice", dir.path()).is_none());
    }

    #[test]
    fn lookup_peer_public_key_in_returns_none_for_empty_id() {
        let dir = crate::identity::test_key_dir::private_tempdir();
        assert!(lookup_peer_public_key_in("", dir.path()).is_none());
    }

    #[test]
    fn lookup_peer_public_key_in_finds_enrolled_pubkey() {
        // Mirror an `identity import` for a peer: write only the .pub
        // file under the key dir. lookup must return the same key.
        let dir = crate::identity::test_key_dir::private_tempdir();
        let alice = kp_mod::generate("alice").unwrap();
        let pub_only = kp_mod::AgentKeypair {
            agent_id: "alice".to_string(),
            public: alice.public,
            private: None,
        };
        kp_mod::save_public_only(&pub_only, dir.path()).unwrap();
        let found = lookup_peer_public_key_in("alice", dir.path()).expect("lookup hit");
        assert_eq!(found.to_bytes(), alice.public.to_bytes());
    }

    #[test]
    fn lookup_peer_public_key_in_finds_full_keypair_pub() {
        // A self-generated agent (with both .pub and .priv on disk) is
        // also a valid lookup target — useful in single-host loopback
        // tests where the same agent both signs and verifies.
        let dir = crate::identity::test_key_dir::private_tempdir();
        let alice = kp_mod::generate("alice").unwrap();
        kp_mod::save(&alice, dir.path()).unwrap();
        let found = lookup_peer_public_key_in("alice", dir.path()).expect("lookup hit");
        assert_eq!(found.to_bytes(), alice.public.to_bytes());
    }

    #[test]
    fn lookup_peer_public_key_in_skips_invalid_agent_id() {
        // `keypair::load_public` validates the agent_id; lookup should not
        // panic and should report `None` for invalid input.
        let dir = crate::identity::test_key_dir::private_tempdir();
        assert!(lookup_peer_public_key_in("has space", dir.path()).is_none());
        assert!(lookup_peer_public_key_in("has\0null", dir.path()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn forged_link_skipped_when_peer_priv_mode_loose() {
        // #3229 — a peer whose `.priv` was chmod-loosened after `save`
        // must still be *enrolled* for verify. Pre-fix `keypair::load`
        // refused the loose `.priv` and `.ok()` made lookup return None,
        // so a forged signature landed unsigned instead of Tampered.
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::identity::test_key_dir::private_tempdir();
        let alice = kp_mod::generate("alice").unwrap();
        kp_mod::save(&alice, dir.path()).unwrap();
        let priv_path = dir.path().join("alice.priv");
        std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o644))
            .expect("widen priv mode");

        let found = lookup_peer_public_key_in("alice", dir.path())
            .expect("loose .priv must not unenroll the .pub");
        assert_eq!(found.to_bytes(), alice.public.to_bytes());

        let link = link_fixture();
        let mut sig = sign::sign(&alice, &link).unwrap();
        sig[0] ^= 0x01;
        let err = verify(&found, &link, &sig).unwrap_err();
        assert_eq!(
            err,
            VerifyError::Tampered,
            "forged signature against an enrolled (pub-only-loadable) peer must reject, not land unsigned"
        );
    }

    #[test]
    fn end_to_end_peer_a_signs_peer_b_verifies() {
        // Two-host simulation: alice signs on host A; host B has only
        // alice.pub enrolled (no .priv). Host B looks up alice's pubkey
        // and verifies — passes.
        let host_b_keys = crate::identity::test_key_dir::private_tempdir();
        let alice = kp_mod::generate("alice").unwrap();

        // Host B operator imports alice's public key.
        let alice_pub_for_b = kp_mod::AgentKeypair {
            agent_id: "alice".to_string(),
            public: alice.public,
            private: None,
        };
        kp_mod::save_public_only(&alice_pub_for_b, host_b_keys.path()).unwrap();

        // Alice signs a link on host A.
        let link = link_fixture();
        let sig = sign::sign(&alice, &link).unwrap();

        // Host B receives the link, looks up alice's pubkey, verifies.
        let key_on_b =
            lookup_peer_public_key_in("alice", host_b_keys.path()).expect("alice enrolled on B");
        verify(&key_on_b, &link, &sig).expect("cross-host verify must succeed");
    }

    #[test]
    fn end_to_end_no_pubkey_returns_none_for_caller_to_handle() {
        // Host B has no key enrolled for alice → lookup returns None.
        // The caller (federation inbound) is responsible for the
        // accept-and-flag-as-unsigned posture; verify() is not invoked.
        let host_b_keys = crate::identity::test_key_dir::private_tempdir();
        assert!(lookup_peer_public_key_in("alice", host_b_keys.path()).is_none());
    }

    #[test]
    fn nhi_p0_3_rotated_key_verifies_historical_link_and_blocks_post_retirement() {
        let dir = crate::identity::test_key_dir::private_tempdir();
        let old_kp = kp_mod::generate("alice").unwrap();
        kp_mod::save(&old_kp, dir.path()).unwrap();

        let link = link_fixture();
        let sig_old = sign::sign(&old_kp, &link).unwrap();
        let link_ts = parse_rfc3339_unix_secs(link.created_at.unwrap()).unwrap();

        // Rotate alice's key -> archives old pubkey as `alice.pub.<now>` and
        // overwrites `alice.pub` with a fresh keypair.
        let outcome = kp_mod::rotate("alice", dir.path()).unwrap();
        assert!(outcome.archived_pub.exists());

        // Single-key lookup now returns ONLY the new key, so verifying the
        // historical link against it fails.
        let current = lookup_peer_public_key_in("alice", dir.path()).unwrap();
        assert_ne!(current.to_bytes(), old_kp.public.to_bytes());
        assert_eq!(
            verify(&current, &link, &sig_old),
            Err(VerifyError::Tampered)
        );

        // History-aware lookup at `link_ts` (before rotation) returns BOTH the
        // active key and the archived historical key -> verifies cleanly!
        let keys_at_historical = lookup_verifying_keys_at_in("alice", Some(link_ts), dir.path());
        assert!(keys_at_historical.len() >= 2);
        let matched = verify_link_with_any_key(&keys_at_historical, &link, &sig_old)
            .expect("NHI-P0-3: historical link must verify after key rotation");
        assert_eq!(matched.to_bytes(), old_kp.public.to_bytes());

        // A future timestamp well past archive_ts + skew must NOT return the
        // retired key.
        let far_future = chrono::Utc::now().timestamp()
            + crate::identity::attest::ATTEST_CREATED_AT_SKEW_SECS
            + 3600;
        let keys_future = lookup_verifying_keys_at_in("alice", Some(far_future), dir.path());
        assert_eq!(keys_future.len(), 1);
        assert_eq!(keys_future[0].to_bytes(), current.to_bytes());
    }
}

#[cfg(test)]
mod verify_tests;
