// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.9.0 G13 (#1828) — identity lineage: signed key-succession chains
//! (single-node ROTATION-survival core).
//!
//! Today an identity IS `metadata.agent_pubkey` — one key. Rotating it
//! leaves the new key with no cryptographic tie to the old, so every
//! `signed_events` row and attested write authored under `K_old` is
//! orphaned. This module adds an **opt-in, additive signed lineage
//! chain** so `agent_id A` names a *sequence of keys* `K0 → K1 → … →
//! Kn` linked by succession records signed by each predecessor: a
//! verifier walks **genesis → head** and trusts `Kn` via an unbroken
//! Ed25519 chain rooted at `K0`.
//!
//! # Honest scope (C7 — read before citing this module)
//!
//! - **Single-node key-ROTATION survival only.** This is NOT key-LOSS
//!   resilience: losing `K_current` with no chance to sign a handoff
//!   still orphans the identity this train. The record format carries
//!   `recovery_pubkey` for forward-compat, but the recovery VERIFY
//!   path (and its same-epoch fork tie-break) lands in v1.0 —
//!   [`verify_lineage`] fail-closes on any `reason = recovery` record.
//! - **Invisible cross-host.** Federation peers resolve identities via
//!   the on-disk key store
//!   ([`crate::identity::verify::lookup_peer_public_key`]), NOT the
//!   `_agents` registry this chain hangs off, so a rotation survived
//!   locally is still a fresh unknown key to a peer until re-enrolled.
//!   Lineage federation is deferred.
//! - **Advisory / verdict-only (C6).** [`current_authoritative_key`
//!   ](crate::storage::current_authoritative_key) feeds the
//!   [`LineageCheck`] verdict surface and the CLI — the `attest_write`
//!   enforcement hot path is UNTOUCHED and keeps reading the flat
//!   `metadata.agent_pubkey` (which every lineage append keeps in
//!   sync). Gap G13 stays OPEN until the v1.0 recovery path lands.
//!
//! # Trust anchoring (C1/C3 — why the walk beats the flat key)
//!
//! The `_agents` registration row is mutable, crypto-unauthenticated
//! metadata (`bind_agent_pubkey` ignores `CallerContext`), so a
//! self-signed chain stored there alone would be forgeable by
//! wholesale substitution under an attacker `K0'`. The verifier
//! therefore cross-anchors every record to the **append-only
//! `signed_events` witness** written in the same transaction as the
//! record body (C4):
//!
//! - each record's witness `payload_hash` = SHA-256 over the exact
//!   domain-tagged bytes the predecessor signed
//!   ([`LineageRecord::witness_payload_hash`]); a record with no
//!   matching witness is [`LineageError::WitnessMismatch`] (C1 — this
//!   pins genesis at enroll-time);
//! - the witness rows for an agent must correspond 1:1 with the stored
//!   records; leftover witnesses mean the newest record(s) were rolled
//!   back → [`LineageError::Truncated`] (C3 — the table carries no
//!   head/length commitment of its own).
//!
//! Every design element mirrors a shipped v0.9.0 gate: the
//! [`LineageCheck`] verdict enum clones `RoleSeparationCheck` (G9),
//! the [`LINEAGE_DOMAIN`](crate::identity::sign::LINEAGE_DOMAIN)
//! prefix clones `CID_DOMAIN` (G8), and the single-transaction append
//! clones `capture_turn_idempotent` (L4).

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::identity::keypair;
use crate::identity::verify::SIGNATURE_LEN;

mod check;
mod record;
mod verify_suite;
mod wire;

pub use check::{LineageCheck, LineageWalkOutcome, compute_lineage_check, pubkey_b64};
pub use record::{
    CUSTODY_CLASS_KMS, CUSTODY_CLASS_PKCS11_HSM, CUSTODY_CLASS_SECURE_ENCLAVE,
    CUSTODY_CLASS_SOFTWARE_FILE, CUSTODY_CLASS_TPM2, CustodyClass, CustodyMintRefused,
    LINEAGE_REASON_GENESIS, LINEAGE_REASON_RECOVERY, LINEAGE_REASON_REVOCATION,
    LINEAGE_REASON_ROTATION, LineageError, LineageReason, LineageRecord, VerifiedLineage,
    ZERO_PREV_HASH, verify_succession,
};
pub use wire::{InboundLineageOutcome, WireLineageRecord, sort_wire_lineage_records};

/// Env flag (`AI_MEMORY_REQUIRE_IDENTITY_LINEAGE`) that flips the
/// [`LineageCheck`] verdict to FAIL-CLOSED require-mode: with no
/// enrolled lineage the verdict becomes [`LineageCheck::Missing`]
/// (dirty) instead of withholding ([`LineageCheck::Unknown`]).
/// Default off ⇒ `Unknown` ⇒ byte-identical legacy posture. Mirrors
/// `AI_MEMORY_REQUIRE_ROLE_SEPARATION` / `AI_MEMORY_REQUIRE_WITNESS`.
pub const REQUIRE_IDENTITY_LINEAGE_ENV: &str = "AI_MEMORY_REQUIRE_IDENTITY_LINEAGE";

/// `true` when [`REQUIRE_IDENTITY_LINEAGE_ENV`] is set truthy
/// (`1`/`true`/`yes`/`on`). Clone of the
/// `governance::audit::env_flag_enabled` truthy set so require-mode
/// spelling is uniform across the K2-style gates.
#[must_use]
pub fn require_identity_lineage_enabled() -> bool {
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.require_identity_lineage)
    {
        return enabled;
    }
    std::env::var(REQUIRE_IDENTITY_LINEAGE_ENV)
        .map(|v| {
            let v = v.trim();
            v == "1"
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes")
                || v.eq_ignore_ascii_case("on")
        })
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// v1.0.0 #1831 (G17) — M-of-N threshold key recovery.
//
// The key-LOSS half of gap G13 (v0.9.0 shipped only key-ROTATION survival).
// Losing the current head key no longer orphans the identity: a quorum of
// M-of-N enrolled recovery GUARDIAN keys can attest a `recovery` succession
// record that mints a FRESH primary key on the same v76 lineage chain, and
// `verify_lineage_with_recovery` accepts a head reachable via that valid
// quorum.
//
// # Honest scope boundary (label ATTESTABLE vs ESTIMABLE)
//
// - **ATTESTABLE** — the M-of-N recovery-quorum Ed25519 signatures over the
//   domain-tagged succession bytes ([`crate::identity::sign::LINEAGE_DOMAIN`])
//   + the append-only `signed_events` witness anchor (C1) + the hash-linked
//   chain (C3/C5). A recovery head that verifies is cryptographically bound
//   to a threshold of the enrolled guardian set.
// - **ESTIMABLE / operational** — WHO the guardians are (custody + enrollment
//   of `AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS`) is an operational trust input,
//   NOT a cryptographic one, exactly like the #1957 approver-quorum
//   (`AI_MEMORY_APPROVER_PUBKEYS`) and the operator-key custody. An adversary
//   who controls the guardian env AND holds M guardian private keys AND has
//   DB-write access can mint a recovery to a key they hold — a full
//   single-node custody compromise, out of scope for the single-node threat
//   model.
//
// SINGLE-NODE only: like the rest of the lineage layer, a recovery survived
// locally is invisible cross-host (federation peers resolve via
// `lookup_peer_public_key`, not this chain). Cross-host recovery propagation
// stays deferred.

/// Env var holding the comma-separated base64 (standard OR url-safe-no-pad)
/// Ed25519 PUBLIC keys enrolled as M-of-N recovery guardians (#1831 G17).
/// Mirrors the #1957 [`crate::approvals::signed::APPROVER_PUBKEYS_ENV`]
/// enrollment shape.
pub const RECOVERY_GUARDIAN_PUBKEYS_ENV: &str = "AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS";

/// Env var holding the M-of-N recovery threshold — the minimum count of
/// DISTINCT valid enrolled guardian signatures a recovery record must carry
/// (#1831 G17). Consulted ONLY when MINTING a recovery; it has NO default
/// (ratification delta C — a key-takeover primitive never silently defaults
/// to `M = 1`), so a mint with guardians enrolled but this var unset is
/// REFUSED. Verification uses the value COMMITTED in the record, never this.
pub const RECOVERY_THRESHOLD_ENV: &str = "AI_MEMORY_RECOVERY_THRESHOLD";

/// v1.0.0 #1831 (G17) — the leading integer version element of the
/// recovery-quorum CBOR blob (ratification delta B). Committed so the
/// attestation wire format can evolve past `2-of-N Ed25519` after records
/// exist on disk — a `decode` of an unknown version fails closed.
// M-DOCUMENTED-MAGIC: versioned so a future quorum-suite change is a
// distinct format rather than a silent reinterpretation.
pub const RECOVERY_QUORUM_FORMAT_V1: u64 = 1;

/// One guardian's detached attestation over a recovery record's signing
/// input (`LINEAGE_DOMAIN ∥ canonical_bytes`), stored inside the recovery
/// record's `signature` blob as a version-tagged CBOR array (#1831 G17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAttestation {
    /// URL-safe-no-pad base64 of the guardian's Ed25519 PUBLIC key.
    pub guardian_pubkey_b64: String,
    /// The 64-byte Ed25519 signature over the recovery signing input.
    pub signature: Vec<u8>,
}

/// The DISTINCT-signer count + guardian-set-drift flag returned by a
/// successful [`verify_recovery_record`] (#1831 G17 ratification delta A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryVerification {
    /// Distinct valid enrolled guardian signers that satisfied the
    /// COMMITTED threshold.
    pub distinct_signers: usize,
    /// `true` when the record's COMMITTED `guardian_set_id` differs from a
    /// digest over the verifier's CURRENTLY-enrolled guardian set — the
    /// guardian roster drifted since mint. The recovery still VERIFIES (the
    /// committed threshold was met by currently-enrolled valid signers);
    /// drift is surfaced as an advisory, never a silent re-derivation of
    /// the trust bar from the verifier's env.
    pub guardian_set_drift: bool,
}

/// The resolved M-of-N recovery policy: the enrolled guardian KEY MATERIAL
/// and the MINT-time threshold (#1831 G17). A pure carrier so
/// [`verify_lineage_with_recovery`] stays env-free and unit-testable;
/// [`RecoveryPolicy::from_env`] resolves it at the storage boundary.
///
/// The guardians here are the verifier's KEY-MATERIAL source (used to
/// verify each attestation signature); the TRUST BAR (threshold +
/// guardian-set identity) a persisted recovery is judged against is the
/// value COMMITTED in the signed record, NOT `threshold` here — `threshold`
/// is consulted ONLY when MINTING (ratification delta A/C).
#[derive(Debug, Clone)]
pub struct RecoveryPolicy {
    /// The enrolled recovery guardian PUBLIC keys (verification key
    /// material + the mint-time `guardian_set_id` pre-image).
    pub guardians: Vec<VerifyingKey>,
    /// The M-of-N threshold to MINT with — `None` when
    /// [`RECOVERY_THRESHOLD_ENV`] is unset (a mint is then REFUSED; a
    /// key-takeover primitive never silently defaults to `M = 1`,
    /// ratification delta C). Ignored at verification time (the committed
    /// threshold rules there).
    pub threshold: Option<usize>,
}

impl RecoveryPolicy {
    /// Resolve the recovery policy from the environment (#1831 G17):
    /// [`RECOVERY_GUARDIAN_PUBKEYS_ENV`] (key material) +
    /// [`RECOVERY_THRESHOLD_ENV`] (mint threshold; `None` when unset).
    ///
    /// Returns `None` when NO guardians are enrolled — the fail-closed
    /// signal that a recovery record cannot be verified (there is no
    /// key material to check its quorum against).
    #[must_use]
    pub fn from_env() -> Option<Self> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(overridden) = TEST_RECOVERY_POLICY_OVERRIDE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return overridden;
        }
        let guardians = enrolled_recovery_guardians();
        if guardians.is_empty() {
            return None;
        }
        Some(Self {
            guardians,
            threshold: recovery_threshold_explicit(),
        })
    }

    /// The SHA-256 digest over this policy's SORTED guardian public keys —
    /// the value a recovery mints into `guardian_set_id`, and the value a
    /// verifier compares the committed digest against to detect drift.
    #[must_use]
    pub fn guardian_set_id(&self) -> Vec<u8> {
        guardian_set_id_digest(&self.guardians)
    }
}

/// SHA-256 over the SORTED raw bytes of `guardians` (#1831 G17). Sorting
/// makes the digest order-independent so the same guardian SET always mints
/// the same id regardless of enrollment order.
// M-STRONG-TYPES-GUARD: the digest is the committed trust anchor that guards
// "this recovery was minted against exactly this guardian set".
#[must_use]
pub fn guardian_set_id_digest(guardians: &[VerifyingKey]) -> Vec<u8> {
    let mut keys: Vec<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH]> =
        guardians.iter().map(VerifyingKey::to_bytes).collect();
    keys.sort_unstable();
    let mut hasher = Sha256::new();
    for k in &keys {
        hasher.update(k);
    }
    hasher.finalize().to_vec()
}

/// Resolve the enrolled recovery-guardian key set from
/// [`RECOVERY_GUARDIAN_PUBKEYS_ENV`] (#1831 G17). Duplicate keys collapse;
/// un-decodable tokens are skipped with a WARN. Mirrors
/// [`crate::approvals::signed::enrolled_approver_keys`].
#[must_use]
pub fn enrolled_recovery_guardians() -> Vec<VerifyingKey> {
    let mut keys: Vec<VerifyingKey> = Vec::new();
    let mut seen: std::collections::HashSet<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH]> =
        std::collections::HashSet::new();
    if let Ok(v) = std::env::var(RECOVERY_GUARDIAN_PUBKEYS_ENV) {
        for tok in v.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            match keypair::decode_public_base64(tok) {
                Ok(pk) => {
                    if seen.insert(pk.to_bytes()) {
                        keys.push(pk);
                    }
                }
                Err(_) => tracing::warn!(
                    target: "identity.lineage.recovery",
                    "ignoring un-decodable recovery guardian pubkey in {RECOVERY_GUARDIAN_PUBKEYS_ENV}"
                ),
            }
        }
    }
    keys
}

/// Resolve the EXPLICIT M-of-N recovery threshold from
/// [`RECOVERY_THRESHOLD_ENV`] (#1831 G17 ratification delta C). Returns
/// `None` when the var is unset / unparseable / below `1` — a recovery mint
/// then REFUSES rather than silently defaulting a key-takeover primitive to
/// `M = 1`. (Verification never consults this — the committed threshold
/// rules there.)
#[must_use]
pub fn recovery_threshold_explicit() -> Option<usize> {
    std::env::var(RECOVERY_THRESHOLD_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n >= 1)
}

/// Encode an M-of-N recovery quorum as the version-tagged CBOR blob stored
/// in a recovery record's `signature` column (#1831 G17): the CBOR array
/// `[RECOVERY_QUORUM_FORMAT_V1, [[guardian_pubkey_b64, signature_bytes], …]]`.
///
/// # Errors
/// CBOR-encode failure (in practice unreachable for the fixed shape).
pub fn encode_recovery_quorum(quorum: &[RecoveryAttestation]) -> anyhow::Result<Vec<u8>> {
    let pairs = ciborium::Value::Array(
        quorum
            .iter()
            .map(|att| {
                ciborium::Value::Array(vec![
                    ciborium::Value::Text(att.guardian_pubkey_b64.clone()),
                    ciborium::Value::Bytes(att.signature.clone()),
                ])
            })
            .collect(),
    );
    let value = ciborium::Value::Array(vec![
        ciborium::Value::Integer(ciborium::value::Integer::from(RECOVERY_QUORUM_FORMAT_V1)),
        pairs,
    ]);
    let mut out: Vec<u8> = Vec::with_capacity(128 * quorum.len().max(1));
    ciborium::ser::into_writer(&value, &mut out)
        .map_err(|e| anyhow::anyhow!("CBOR encode recovery quorum: {e}"))?;
    Ok(out)
}

/// Decode the version-tagged recovery-quorum CBOR blob (#1831 G17). `None`
/// on any malformed shape OR an unrecognised leading format version
/// (fail-closed so a future format is never mis-read as v1).
#[must_use]
pub fn decode_recovery_quorum(blob: &[u8]) -> Option<Vec<RecoveryAttestation>> {
    let value: ciborium::Value = ciborium::de::from_reader(blob).ok()?;
    let mut outer = value.into_array().ok()?;
    if outer.len() != 2 {
        return None;
    }
    let pairs = outer.pop()?.into_array().ok()?;
    let version = u64::try_from(outer.pop()?.into_integer().ok()?).ok()?;
    if version != RECOVERY_QUORUM_FORMAT_V1 {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for entry in pairs {
        let mut pair = entry.into_array().ok()?;
        if pair.len() != 2 {
            return None;
        }
        // pair = [Text pubkey_b64, Bytes signature]
        let sig = pair.pop()?.into_bytes().ok()?;
        let pubkey_b64 = pair.pop()?.into_text().ok()?;
        out.push(RecoveryAttestation {
            guardian_pubkey_b64: pubkey_b64,
            signature: sig,
        });
    }
    Some(out)
}

/// Verify ONE recovery record against its COMMITTED trust bar (#1831 G17
/// ratification delta A). Shared by the storage append pre-flight and the
/// [`verify_lineage_with_recovery`] walk so the two can never drift.
///
/// The threshold + guardian-set identity are read from the record's SIGNED
/// body (`recovery_threshold` + `guardian_set_id`), NOT re-derived from
/// `policy` — so rotating a guardian env or lowering the env threshold can
/// never retroactively re-judge a persisted recovery's trust bar. `policy`
/// supplies only the guardian KEY MATERIAL used to verify each signature; a
/// mismatch between the committed `guardian_set_id` and a digest over the
/// currently-enrolled set is FLAGGED (`guardian_set_drift`), not silently
/// substituted.
///
/// Signature counting is skip-tolerant (aligns with the #1957 approver
/// discipline): an attestation whose signer is not currently enrolled, or
/// whose signature does not verify, is SKIPPED (not a hard failure) — only
/// DISTINCT enrolled-and-valid signers count toward the committed threshold.
///
/// # Errors
///
/// [`LineageError::RecoveryQuorumInvalid`] (malformed / unversioned blob, or
/// a recovery record missing its committed threshold / guardian-set id) or
/// [`LineageError::RecoveryQuorumNotMet`] (fewer distinct enrolled-valid
/// signers than the COMMITTED threshold).
pub fn verify_recovery_record(
    record: &LineageRecord,
    quorum_blob: &[u8],
    policy: &RecoveryPolicy,
) -> Result<RecoveryVerification, LineageError> {
    verify_suite::ensure_record_suite(record, crate::identity::cbor_array::SUITE_ED25519_SHA256)?;
    let epoch = record.epoch;
    let invalid = || LineageError::RecoveryQuorumInvalid { epoch };

    // The trust bar comes from the SIGNED body, never the verifier's env.
    let committed_threshold =
        usize::try_from(record.recovery_threshold.ok_or_else(invalid)?).map_err(|_| invalid())?;
    if committed_threshold < 1 {
        return Err(invalid());
    }
    let committed_gid = record.guardian_set_id.as_deref().ok_or_else(invalid)?;
    let current_gid = policy.guardian_set_id();
    let guardian_set_drift = committed_gid != current_gid.as_slice();

    let quorum = decode_recovery_quorum(quorum_blob).ok_or_else(invalid)?;
    let signing_input = record.signing_input().map_err(|_| invalid())?;
    let enrolled: std::collections::HashSet<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH]> = policy
        .guardians
        .iter()
        .map(VerifyingKey::to_bytes)
        .collect();
    let mut distinct: std::collections::BTreeSet<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH]> =
        std::collections::BTreeSet::new();
    for att in &quorum {
        // Skip-tolerant: an un-decodable / unenrolled / non-verifying
        // attestation simply does not count (it never hard-fails the walk).
        let Ok(pk) = keypair::decode_public_base64(&att.guardian_pubkey_b64) else {
            continue;
        };
        if !enrolled.contains(&pk.to_bytes()) {
            continue;
        }
        let Ok(sig_arr) = <[u8; SIGNATURE_LEN]>::try_from(att.signature.as_slice()) else {
            continue;
        };
        let sig = Signature::from_bytes(&sig_arr);
        if pk.verify_strict(&signing_input, &sig).is_ok() {
            distinct.insert(pk.to_bytes());
        }
    }
    if distinct.len() < committed_threshold {
        return Err(LineageError::RecoveryQuorumNotMet {
            epoch,
            distinct: distinct.len(),
            threshold: committed_threshold,
        });
    }
    Ok(RecoveryVerification {
        distinct_signers: distinct.len(),
        guardian_set_drift,
    })
}

/// Walk genesis → head and return the authoritative head key.
///
/// `records` are `(record, signature)` pairs in ascending-epoch order
/// (the `read_lineage` contract). `witness_hashes` are the
/// `signed_events` `payload_hash` blobs of every `identity.lineage.*`
/// row for this agent — the C1/C3 append-only anchor. `bound_pubkey_b64`
/// is the flat `metadata.agent_pubkey` the head is cross-checked
/// against.
///
/// The walk enforces, per record: epoch contiguity, the
/// `prev_record_hash` anti-splice link, `not_before` monotonicity,
/// authorized-predecessor (rotation: `predecessor == prior.successor`;
/// recovery: fail-closed this train), the per-record witness anchor
/// (C1), and a strict Ed25519 signature under the predecessor key.
/// After the walk: leftover witnesses → [`LineageError::Truncated`]
/// (C3), then head vs bound-key ([`LineageError::HeadKeyMismatch`]).
///
/// # Errors
///
/// The first [`LineageError`] encountered — the walk is fail-closed
/// and never "falls back" to a partially-verified head.
pub fn verify_lineage(
    records: &[(LineageRecord, Vec<u8>)],
    witness_hashes: &[Vec<u8>],
    bound_pubkey_b64: Option<&str>,
) -> Result<VerifiedLineage, LineageError> {
    // No recovery policy → a `recovery` record is fail-closed (its quorum
    // can never be checked). The OBSERVABLE verdict is preserved vs v0.9.0
    // (a recovery chain is rejected, an enrolled non-recovery chain verifies
    // identically) — NOT byte-identical output: the no-policy recovery
    // rejection is now the specific `RecoveryNotEnrolled` where v0.9.0
    // produced `PredecessorMismatch` (its unit test was updated). That
    // difference is unobservable in practice only because v0.9.0 could never
    // PERSIST a recovery record (`append_lineage_record` bailed on it), so no
    // v0.9.0 chain carries one to re-verify.
    verify_lineage_with_recovery(records, witness_hashes, bound_pubkey_b64, None)
}

/// v1.0.0 #1831 (G17) — the recovery-aware genesis → head walk.
///
/// Identical to [`verify_lineage`] for genesis / rotation / revocation
/// records; additionally, when `recovery_policy` is `Some`, a
/// [`LineageReason::Recovery`] record verifies iff a valid M-of-N recovery
/// quorum ([`verify_recovery_record`]) attests it (the key-LOSS half of
/// G13). When `recovery_policy` is `None`, a recovery record is
/// [`LineageError::RecoveryNotEnrolled`] (fail-closed — no guardian set to
/// check against), preserving the v0.9.0 behaviour.
///
/// # Errors
///
/// The first [`LineageError`] encountered — fail-closed, never a fallback
/// to a partially-verified head.
pub fn verify_lineage_with_recovery(
    records: &[(LineageRecord, Vec<u8>)],
    witness_hashes: &[Vec<u8>],
    bound_pubkey_b64: Option<&str>,
    recovery_policy: Option<&RecoveryPolicy>,
) -> Result<VerifiedLineage, LineageError> {
    verify_lineage_with_recovery_and_verifier(
        records,
        witness_hashes,
        bound_pubkey_b64,
        recovery_policy,
        &crate::identity::suite::ED25519_SUITE_VERIFIER,
    )
}

/// #10521 (`PQC-P1-3`) — algorithm-agile twin of [`verify_lineage_with_recovery`]
/// verifying every non-recovery lineage record through an enrolled [`crate::identity::suite::SuiteVerifier`].
///
/// # Errors
/// Returns [`LineageError`] fail-closed, including [`LineageError::UnsupportedSuite`] on suite mismatch.
pub fn verify_lineage_with_recovery_and_verifier(
    records: &[(LineageRecord, Vec<u8>)],
    witness_hashes: &[Vec<u8>],
    bound_pubkey_b64: Option<&str>,
    recovery_policy: Option<&RecoveryPolicy>,
    verifier: &dyn crate::identity::suite::SuiteVerifier,
) -> Result<VerifiedLineage, LineageError> {
    // Genesis shape — epoch 0, self-anchored, zero prev-hash.
    let Some((genesis, _)) = records.first() else {
        return Err(LineageError::NoGenesis);
    };
    if genesis.epoch != 0
        || genesis.reason != LineageReason::Genesis
        || genesis.predecessor_pubkey_b64 != genesis.successor_pubkey_b64
        || genesis.prev_record_hash != ZERO_PREV_HASH
    {
        return Err(LineageError::NoGenesis);
    }

    // C1/C3 witness multiset — consumed one entry per verified record.
    let mut witnesses: std::collections::HashMap<&[u8], u64> = std::collections::HashMap::new();
    for w in witness_hashes {
        *witnesses.entry(w.as_slice()).or_insert(0) += 1;
    }
    let mut consume_witness = |record: &LineageRecord| -> Result<(), LineageError> {
        let mismatch = || LineageError::WitnessMismatch {
            epoch: record.epoch,
        };
        let hash = record.witness_payload_hash().map_err(|_| mismatch())?;
        match witnesses.get_mut(hash.as_slice()) {
            Some(count) if *count > 0 => {
                *count -= 1;
                Ok(())
            }
            _ => Err(mismatch()),
        }
    };

    let mut prev: Option<&LineageRecord> = None;
    // v1.0.0 #1949 — the newest revocation's compromise-from sequence
    // (verdict-surface-only; the chain still verifies past a revocation).
    // A #1831 recovery that carries `suspected_compromise_from_seq` doubles
    // as a revocation and feeds this window too.
    let mut revoked_from_seq: Option<u64> = None;
    // v1.0.0 #1831 — epoch of the newest recovery on the chain + whether any
    // verified recovery was minted against a since-drifted guardian roster.
    let mut recovered_at_epoch: Option<u64> = None;
    let mut recovery_guardian_set_drift = false;
    // #10112 R-2 / #10159 — once a verified Recovery commits a guardian set and
    // threshold, no later Recovery on the same chain may weaken or switch it.
    let mut committed_recovery_quorum: Option<(&[u8], u64)> = None;
    for (record, signature) in records {
        if let Some(prior) = prev {
            // Contiguity (anti-reorder / anti-drop).
            if record.epoch != prior.epoch + 1 {
                return Err(LineageError::EpochGap {
                    epoch: record.epoch,
                });
            }
            // Anti-splice hash link to the prior record's exact bytes.
            let expected = prior.record_hash().map_err(|_| LineageError::BrokenLink {
                epoch: record.epoch,
            })?;
            if record.prev_record_hash != expected {
                return Err(LineageError::BrokenLink {
                    epoch: record.epoch,
                });
            }
            // Monotonic not_before (parse-validated RFC3339).
            let parse = |s: &str| chrono::DateTime::parse_from_rfc3339(s);
            match (parse(&prior.not_before), parse(&record.not_before)) {
                (Ok(a), Ok(b)) if b >= a => {}
                _ => {
                    return Err(LineageError::NonMonotonicTime {
                        epoch: record.epoch,
                    });
                }
            }
            // Authorized predecessor. Rotation AND Revocation (#1949) both
            // hand off from the prior head key under a single predecessor
            // signature. Recovery (#1831 G17) also names the prior head as
            // `predecessor` (the LOST key it recovers FROM) but is attested
            // by the M-of-N guardian quorum instead — its cryptographic
            // check runs in the signature branch below.
            let hands_off_from_head = record.predecessor_pubkey_b64 == prior.successor_pubkey_b64;
            match record.reason {
                LineageReason::Rotation | LineageReason::Revocation => {
                    if !hands_off_from_head {
                        return Err(LineageError::PredecessorMismatch {
                            epoch: record.epoch,
                        });
                    }
                }
                LineageReason::Recovery => {
                    if !hands_off_from_head {
                        return Err(LineageError::PredecessorMismatch {
                            epoch: record.epoch,
                        });
                    }
                    // Fail-closed with no enrolled guardian set — the
                    // v0.9.0 posture is preserved when no policy is passed.
                    if recovery_policy.is_none() {
                        return Err(LineageError::RecoveryNotEnrolled {
                            epoch: record.epoch,
                        });
                    }
                }
                // Genesis is only valid at epoch 0 (the prev == None path).
                LineageReason::Genesis => {
                    return Err(LineageError::PredecessorMismatch {
                        epoch: record.epoch,
                    });
                }
            }
        }

        // v1.0.0 #1949/#1831 — a revocation OR a recovery may carry the
        // compromise-from witness sequence forward; the newest wins the
        // Suspect-window report.
        if matches!(
            record.reason,
            LineageReason::Revocation | LineageReason::Recovery
        ) {
            if let Some(from_seq) = record.suspected_compromise_from_seq {
                revoked_from_seq = Some(from_seq);
            }
        }

        // C1 — every record (genesis included) must be anchored to its
        // append-only witness before its signature buys any trust.
        consume_witness(record)?;

        verify_suite::ensure_record_suite(record, verifier.suite_id().tag())?;
        match record.reason {
            LineageReason::Recovery => {
                // The M-of-N guardian quorum (against the COMMITTED threshold
                // + guardian-set id) authorizes the fresh head. `prev` is
                // Some here: a recovery is never the genesis record (genesis
                // fixes epoch 0 / reason Genesis above).
                let policy = recovery_policy.ok_or(LineageError::RecoveryNotEnrolled {
                    epoch: record.epoch,
                })?;
                let verified = verify_recovery_record(record, signature, policy)?;
                if let Some((prior_gid, prior_thr)) = committed_recovery_quorum {
                    if record.guardian_set_id.as_deref() != Some(prior_gid)
                        || record.recovery_threshold.is_none_or(|t| t < prior_thr)
                    {
                        return Err(LineageError::RecoveryQuorumInvalid {
                            epoch: record.epoch,
                        });
                    }
                } else if let (Some(gid), Some(thr)) =
                    (record.guardian_set_id.as_deref(), record.recovery_threshold)
                {
                    committed_recovery_quorum = Some((gid, thr));
                }
                recovered_at_epoch = Some(record.epoch);
                recovery_guardian_set_drift |= verified.guardian_set_drift;
            }
            _ => {
                verify_suite::verify_record_with_suite_verifier(record, signature, verifier)?;
            }
        }

        prev = Some(record);
    }

    // C3 — leftover witnesses mean the table lost its newest record(s).
    let leftover: u64 = witnesses.values().sum();
    if leftover > 0 {
        return Err(LineageError::Truncated {
            records: u64::try_from(records.len()).unwrap_or(u64::MAX),
            witnesses: u64::try_from(witness_hashes.len()).unwrap_or(u64::MAX),
        });
    }

    // prev is Some — records is non-empty past the genesis gate.
    let head = prev.ok_or(LineageError::NoGenesis)?;

    // Head cross-check against the flat binding (tamper indicator).
    let head_b64 = &head.successor_pubkey_b64;
    let matches_bound = bound_pubkey_b64.is_some_and(|bound| {
        // Compare decoded key BYTES, not strings, so padded-vs-unpadded
        // base64 spellings of the same key never false-mismatch.
        match (
            keypair::decode_public_base64(bound),
            keypair::decode_public_base64(head_b64),
        ) {
            (Ok(b), Ok(h)) => b.to_bytes() == h.to_bytes(),
            _ => false,
        }
    });
    if !matches_bound {
        return Err(LineageError::HeadKeyMismatch);
    }

    let head_key = keypair::decode_public_base64(head_b64)
        .map_err(|_| LineageError::SignatureInvalid { epoch: head.epoch })?;
    Ok(VerifiedLineage {
        head_key,
        epoch: head.epoch,
        records_checked: u64::try_from(records.len()).unwrap_or(u64::MAX),
        head_custody_class: head.custody_class,
        revoked_from_seq,
        recovered_at_epoch,
        recovery_guardian_set_drift,
        verified_records: records.iter().map(|(r, _)| r.clone()).collect(),
    })
}

#[cfg(any(test, feature = "test-support"))]
static TEST_RECOVERY_POLICY_OVERRIDE: std::sync::Mutex<Option<Option<RecoveryPolicy>>> =
    std::sync::Mutex::new(None);

/// Test-only in-process override for [`RecoveryPolicy::from_env`] (#10027 /
/// `#3475`): avoids mutating process env vars inside `cargo test --lib`.
/// `None` disables the override (reads real process env); `Some(policy)`
/// forces `from_env()` to return `policy`.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[allow(dead_code)]
pub fn set_test_recovery_policy_override(override_val: Option<Option<RecoveryPolicy>>) {
    *TEST_RECOVERY_POLICY_OVERRIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = override_val;
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    #[test]
    fn recovery_threshold_explicit_is_none_when_unset() {
        // Ratification delta C — a mint refuses to default M to 1; the
        // resolver returns None when the var is unset / below 1.
        let _guard = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: test-only env mutation serialised by the lock above.
        unsafe { std::env::remove_var(RECOVERY_THRESHOLD_ENV) };
        assert_eq!(recovery_threshold_explicit(), None);
        // SAFETY: test-only env mutation serialised by the lock above.
        unsafe { std::env::set_var(RECOVERY_THRESHOLD_ENV, "0") };
        assert_eq!(recovery_threshold_explicit(), None, "0 is below the floor");
        // SAFETY: test-only env mutation serialised by the lock above.
        unsafe { std::env::set_var(RECOVERY_THRESHOLD_ENV, "3") };
        assert_eq!(recovery_threshold_explicit(), Some(3));
        // SAFETY: test-only env mutation serialised by the lock above.
        unsafe { std::env::remove_var(RECOVERY_THRESHOLD_ENV) };
    }

    #[test]
    fn require_flag_parses_truthy_spellings() {
        // Env-var mutation: serialise via the keypair test lock (shared
        // process-global env discipline).
        let _guard = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (val, expected) in [
            ("1", true),
            ("true", true),
            ("YES", true),
            ("on", true),
            ("0", false),
            ("off", false),
            ("", false),
        ] {
            // SAFETY: test-only env mutation serialised by the lock above.
            unsafe { std::env::set_var(REQUIRE_IDENTITY_LINEAGE_ENV, val) };
            assert_eq!(
                require_identity_lineage_enabled(),
                expected,
                "value {val:?}"
            );
        }
        // SAFETY: test-only env mutation serialised by the lock above.
        unsafe { std::env::remove_var(REQUIRE_IDENTITY_LINEAGE_ENV) };
        assert!(!require_identity_lineage_enabled());
    }
}

#[cfg(test)]
#[allow(unsafe_code)]
mod record_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod recovery_tests;
