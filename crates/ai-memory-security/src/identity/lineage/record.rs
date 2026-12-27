// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Lineage records, custody classes, error taxonomy, and predecessor-signed
//! succession verification for [`crate::identity::lineage`].

use crate::identity::keypair;
use crate::identity::sign::{SignableSuccession, canonical_cbor_succession, lineage_signing_input};
use crate::identity::verify::SIGNATURE_LEN;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// `prev_record_hash` of the genesis record — 32 zero bytes (the chain
/// has no predecessor to hash). Mirrors `signed_events::ZERO_HASH`.
pub const ZERO_PREV_HASH: [u8; 32] = [0u8; 32];

/// Why a lineage record exists. Wire slugs are the lowercase names
/// (`"genesis"` / `"rotation"` / `"recovery"`), stored in the
/// `agent_lineage.reason` column and committed inside the signed bytes
/// (so a rotation signature can never be replayed as a recovery).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageReason {
    /// Epoch-0 self-signed anchor: `predecessor == successor == K0`.
    Genesis,
    /// `K_old` hands off to `K_new`; signed by `K_old`.
    Rotation,
    /// Pre-registered cold recovery key mints a fresh head. The wire
    /// slug + witness event type exist NOW for forward-compat, but the
    /// VERIFY path is deferred to v1.0 (same-epoch fork tie-break is
    /// under-specified) — [`verify_lineage`] fail-closes on it and the
    /// append paths refuse to mint it.
    Recovery,
    /// v1.0.0 #1949 (R13) + NHI-P0-2 (#10830) — the current head signs a record
    /// at epoch N+1 that REVOKES the chain from a suspected-compromise witness
    /// SEQUENCE high-water mark ([`LineageRecord::suspected_compromise_from_seq`]).
    /// Rides the same chain (`LINEAGE_DOMAIN`, C1/C3/C5, single
    /// [`verify_lineage`] walk) as a rotation — the successor is the
    /// fresh post-revocation head. Enforced on the write/ingest path: revoked
    /// keys are stamped in `agent_pubkey_history.revoked_at` and cross-checked
    /// in `agent_pubkey_for_attestation_at`, blocking backdated `agent_attested`
    /// writes signed by revoked keys.
    Revocation,
}

impl LineageReason {
    /// Canonical wire slug (also the `agent_lineage.reason` column
    /// value and the CBOR `reason` field).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Genesis => LINEAGE_REASON_GENESIS,
            Self::Rotation => LINEAGE_REASON_ROTATION,
            Self::Recovery => LINEAGE_REASON_RECOVERY,
            Self::Revocation => LINEAGE_REASON_REVOCATION,
        }
    }

    /// Parse the stored column form. `None` for unknown slugs so the
    /// reader fail-closes rather than guessing.
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            LINEAGE_REASON_GENESIS => Some(Self::Genesis),
            LINEAGE_REASON_ROTATION => Some(Self::Rotation),
            LINEAGE_REASON_RECOVERY => Some(Self::Recovery),
            LINEAGE_REASON_REVOCATION => Some(Self::Revocation),
            _ => None,
        }
    }
}

/// Wire slug for [`LineageReason::Genesis`] — the `agent_lineage.reason`
/// column value and the committed CBOR `reason` field.
pub const LINEAGE_REASON_GENESIS: &str = "genesis";
/// Wire slug for [`LineageReason::Rotation`].
pub const LINEAGE_REASON_ROTATION: &str = "rotation";
/// Wire slug for [`LineageReason::Recovery`].
pub const LINEAGE_REASON_RECOVERY: &str = "recovery";
/// Wire slug for [`LineageReason::Revocation`] (v1.0.0 #1949).
pub const LINEAGE_REASON_REVOCATION: &str = "revocation";

/// Wire slug for [`CustodyClass::SoftwareFile`] — the ONLY class the OSS
/// build will mint. It is the frozen DEFAULT: a record whose custody is
/// `software-file` omits the field from the signed CBOR entirely, so
/// every legacy v76 succession record (which predates the field) stays
/// byte-identical and its Ed25519 signature keeps verifying.
pub const CUSTODY_CLASS_SOFTWARE_FILE: &str = "software-file";
/// Wire slug for [`CustodyClass::Tpm2`] (RESERVED — never OSS-mintable).
pub const CUSTODY_CLASS_TPM2: &str = "tpm2";
/// Wire slug for [`CustodyClass::Pkcs11Hsm`] (RESERVED — never OSS-mintable).
pub const CUSTODY_CLASS_PKCS11_HSM: &str = "pkcs11-hsm";
/// Wire slug for [`CustodyClass::SecureEnclave`] (RESERVED — never OSS-mintable).
pub const CUSTODY_CLASS_SECURE_ENCLAVE: &str = "secure-enclave";
/// Wire slug for [`CustodyClass::Kms`] (RESERVED — never OSS-mintable).
pub const CUSTODY_CLASS_KMS: &str = "kms";

/// v1.0.0 #1949 (spec §3, `da9eeb26`) — the custody environment a
/// lineage key is held in, committed INSIDE the predecessor-signed
/// [`SignableSuccession`](crate::identity::sign::SignableSuccession)
/// bytes (never a bare crypto-unauthenticated column).
///
/// A CLOSED named-const value set: [`SoftwareFile`](Self::SoftwareFile)
/// is the only class the OSS build mints; `{tpm2, pkcs11-hsm,
/// secure-enclave, kms}` are RESERVED for a future commercial /
/// hardware-attesting build. [`from_str`](Self::from_str) fail-closes
/// (`None`) on any unknown slug, and [`ensure_oss_mintable`
/// ](Self::ensure_oss_mintable) is the CODE refuse-guard (not docs)
/// that structurally refuses to mint any non-`software-file` slug.
///
/// # ⚠️ ESTIMABLE, not ATTESTABLE (spec §3 verbatim)
///
/// `custody_class` is **attested-by-OSS-refusal-and-custody-separation,
/// NOT attested-by-hardware.** It **MUST NOT be a cross-host trust
/// input** — a peer never grants a `tpm2`-claiming key more authority
/// than `software-file` — until a reserved inner hardware-attestation
/// blob (TPM quote / PKCS#11 cert chain) lands. Local provenance marker
/// + refuse-guard only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CustodyClass {
    /// Key material is an on-disk software file. The frozen DEFAULT and
    /// the ONLY OSS-mintable class. Omitted from the signed CBOR for
    /// legacy byte-compat.
    #[default]
    SoftwareFile,
    /// RESERVED — TPM 2.0. Verifiable-only this train (never minted).
    Tpm2,
    /// RESERVED — PKCS#11 HSM. Verifiable-only this train.
    Pkcs11Hsm,
    /// RESERVED — secure enclave. Verifiable-only this train.
    SecureEnclave,
    /// RESERVED — cloud KMS. Verifiable-only this train.
    Kms,
}

/// Returned by [`CustodyClass::ensure_oss_mintable`] when a mint path is
/// asked to stamp a non-`software-file` custody class in the OSS build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyMintRefused {
    /// The refused (non-`software-file`) slug.
    pub slug: &'static str,
}

impl std::fmt::Display for CustodyMintRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "custody_class '{}' cannot be minted by the OSS build — only '{}' is mintable \
             (hardware-attesting custody classes are RESERVED for a future build)",
            self.slug, CUSTODY_CLASS_SOFTWARE_FILE
        )
    }
}

impl std::error::Error for CustodyMintRefused {}

impl CustodyClass {
    /// Canonical wire slug (the `agent_lineage.custody_class` column
    /// value and the committed CBOR field).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoftwareFile => CUSTODY_CLASS_SOFTWARE_FILE,
            Self::Tpm2 => CUSTODY_CLASS_TPM2,
            Self::Pkcs11Hsm => CUSTODY_CLASS_PKCS11_HSM,
            Self::SecureEnclave => CUSTODY_CLASS_SECURE_ENCLAVE,
            Self::Kms => CUSTODY_CLASS_KMS,
        }
    }

    /// Parse the stored / wire slug. `None` (FAIL-CLOSED) on any unknown
    /// slug so a forged or future value is never silently trusted.
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            CUSTODY_CLASS_SOFTWARE_FILE => Some(Self::SoftwareFile),
            CUSTODY_CLASS_TPM2 => Some(Self::Tpm2),
            CUSTODY_CLASS_PKCS11_HSM => Some(Self::Pkcs11Hsm),
            CUSTODY_CLASS_SECURE_ENCLAVE => Some(Self::SecureEnclave),
            CUSTODY_CLASS_KMS => Some(Self::Kms),
            _ => None,
        }
    }

    /// Resolve a nullable stored column into a class — a NULL / absent
    /// value is a legacy row that predates the field, which is
    /// definitionally [`SoftwareFile`](Self::SoftwareFile). `None` (the
    /// input `Option`) → default; `Some(unknown_slug)` → `None` return
    /// (fail-closed, surfaced by the caller).
    #[must_use]
    pub fn from_stored(slug: Option<&str>) -> Option<Self> {
        match slug {
            None => Some(Self::default()),
            Some(s) => Self::from_str(s),
        }
    }

    /// `true` for the sole OSS-mintable class.
    #[must_use]
    pub const fn is_software_file(self) -> bool {
        matches!(self, Self::SoftwareFile)
    }

    /// The CODE refuse-guard (spec §3: "the refuse-guard is code, not
    /// docs"). The OSS build STRUCTURALLY REFUSES to mint any
    /// non-`software-file` custody class — every mint path
    /// ([`crate::storage::append_lineage_record`] and its postgres twin)
    /// calls this before persisting.
    ///
    /// # Errors
    ///
    /// [`CustodyMintRefused`] for every RESERVED (hardware) class.
    pub fn ensure_oss_mintable(self) -> Result<Self, CustodyMintRefused> {
        if self.is_software_file() {
            Ok(self)
        } else {
            Err(CustodyMintRefused {
                slug: self.as_str(),
            })
        }
    }
}

/// One signed identity-lineage record (the owned storage shape backing
/// one `agent_lineage` row). The Ed25519 signature by
/// `predecessor_pubkey_b64` is stored ALONGSIDE (not signed-in) — see
/// [`crate::identity::sign::sign_succession`] for the exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageRecord {
    /// The identity that persists across key handoffs.
    pub agent_id: String,
    /// Genesis = 0, +1 per record (total order, anti-reorder).
    pub epoch: u64,
    /// Genesis / Rotation / Recovery.
    pub reason: LineageReason,
    /// base64 (URL-safe-no-pad) of the key that SIGNS this record.
    pub predecessor_pubkey_b64: String,
    /// base64 of the key handed off; == predecessor for genesis.
    pub successor_pubkey_b64: String,
    /// Optional pre-registered cold recovery key (v1.0 verify path).
    pub recovery_pubkey_b64: Option<String>,
    /// RFC3339; monotonic non-decreasing up the chain.
    pub not_before: String,
    /// SHA-256 over the canonical bytes of the prior record;
    /// [`ZERO_PREV_HASH`] for genesis.
    pub prev_record_hash: Vec<u8>,
    /// v1.0.0 #1949 — custody environment of `successor_pubkey_b64`.
    /// Committed inside the signed bytes; [`CustodyClass::SoftwareFile`]
    /// (the default) is OMITTED from the canonical CBOR so legacy v76
    /// records stay byte-identical and keep verifying.
    pub custody_class: CustodyClass,
    /// v1.0.0 #1949 — for a [`LineageReason::Revocation`] record ONLY,
    /// the `signed_events` witness SEQUENCE high-water mark from which a
    /// suspected key compromise is dated. `None` for genesis/rotation
    /// (omitted from the canonical CBOR → legacy byte-compat). The
    /// ordering authority for the Suspect window (never wall-clock).
    pub suspected_compromise_from_seq: Option<u64>,
    /// v1.0.0 #1831 (G17) — for a [`LineageReason::Recovery`] record ONLY,
    /// the SHA-256 digest over the SORTED enrolled recovery-guardian public
    /// keys the quorum was minted against. Committed inside the signed
    /// bytes so the verifier re-checks against the guardian set AT MINT
    /// time (never its own current env). `None` for every non-recovery
    /// record (omitted from the canonical CBOR → legacy byte-compat).
    pub guardian_set_id: Option<Vec<u8>>,
    /// v1.0.0 #1831 (G17) — for a [`LineageReason::Recovery`] record ONLY,
    /// the M-of-N threshold the quorum was minted against, committed so
    /// verification enforces the threshold-at-mint (never a later-lowered
    /// env value). `None` for every non-recovery record (omitted → legacy
    /// byte-compat).
    pub recovery_threshold: Option<u64>,
    /// #10521 (`PQC-P1-3`) — algorithm-suite tag (`0` = Ed25519-SHA256).
    /// Cross-checked against the enrolled [`crate::identity::suite::SuiteVerifier`]
    /// during lineage verification; defaults to `0` for legacy v76..v109 rows.
    pub suite_id: u64,
}

impl LineageRecord {
    /// Mint the epoch-0 self-signed genesis shape for `k0_pub_b64`
    /// (the currently-bound key). `predecessor == successor == K0`,
    /// `prev_record_hash == ZERO`.
    #[must_use]
    pub fn genesis(
        agent_id: &str,
        k0_pub_b64: &str,
        recovery_pubkey_b64: Option<String>,
        not_before: &str,
    ) -> Self {
        Self {
            agent_id: agent_id.to_string(),
            epoch: 0,
            reason: LineageReason::Genesis,
            predecessor_pubkey_b64: k0_pub_b64.to_string(),
            successor_pubkey_b64: k0_pub_b64.to_string(),
            recovery_pubkey_b64,
            not_before: not_before.to_string(),
            prev_record_hash: ZERO_PREV_HASH.to_vec(),
            custody_class: CustodyClass::SoftwareFile,
            suspected_compromise_from_seq: None,
            guardian_set_id: None,
            recovery_threshold: None,
            suite_id: crate::identity::suite::SUITE_TAG_ED25519_SHA256,
        }
    }

    /// Mint the rotation shape that succeeds `prev` with
    /// `successor_pubkey_b64`. Epoch increments, the predecessor is
    /// pinned to `prev`'s successor, and `prev_record_hash` links to
    /// `prev`'s canonical bytes. `not_before` is clamped to be
    /// non-decreasing against `prev.not_before` so a slewed clock can
    /// never mint a record the verifier's monotonicity check rejects.
    ///
    /// # Errors
    ///
    /// Propagates the (in practice unreachable) CBOR-encode failure
    /// from hashing `prev`.
    pub fn rotation(
        prev: &LineageRecord,
        successor_pubkey_b64: &str,
        recovery_pubkey_b64: Option<String>,
        not_before: &str,
    ) -> anyhow::Result<Self> {
        let clamped = if not_before < prev.not_before.as_str() {
            prev.not_before.clone()
        } else {
            not_before.to_string()
        };
        Ok(Self {
            agent_id: prev.agent_id.clone(),
            epoch: prev.epoch + 1,
            reason: LineageReason::Rotation,
            predecessor_pubkey_b64: prev.successor_pubkey_b64.clone(),
            successor_pubkey_b64: successor_pubkey_b64.to_string(),
            recovery_pubkey_b64,
            not_before: clamped,
            prev_record_hash: prev.record_hash()?.to_vec(),
            custody_class: CustodyClass::SoftwareFile,
            suspected_compromise_from_seq: None,
            guardian_set_id: None,
            recovery_threshold: None,
            suite_id: crate::identity::suite::SUITE_TAG_ED25519_SHA256,
        })
    }

    /// v1.0.0 #1949 — mint a [`LineageReason::Revocation`] record that
    /// succeeds `prev` and hands off to `successor_pubkey_b64` (the fresh
    /// post-revocation head), committing `suspected_compromise_from_seq`
    /// (the `signed_events` witness SEQUENCE high-water from which the
    /// compromise is dated — the ordering authority, never wall-clock)
    /// inside the signed bytes. Chains exactly like a rotation
    /// (epoch +1, `predecessor == prev.successor`, hash-linked, clamped
    /// monotonic `not_before`) so the single [`verify_lineage`] walk
    /// chains exactly like a rotation
    /// (epoch +1, `predecessor == prev.successor`, hash-linked, clamped
    /// monotonic `not_before`) so the single [`verify_lineage`] walk
    /// carries it. Enforced on the write path (NHI-P0-2, `#10830`): any
    /// newly-ingested or backdated write signed by the revoked key is refused
    /// from landing as `agent_attested`.
    ///
    /// # Errors
    ///
    /// Propagates the (in practice unreachable) CBOR-encode failure from
    /// hashing `prev`.
    pub fn revocation(
        prev: &LineageRecord,
        successor_pubkey_b64: &str,
        suspected_compromise_from_seq: u64,
        recovery_pubkey_b64: Option<String>,
        not_before: &str,
    ) -> anyhow::Result<Self> {
        let clamped = if not_before < prev.not_before.as_str() {
            prev.not_before.clone()
        } else {
            not_before.to_string()
        };
        Ok(Self {
            agent_id: prev.agent_id.clone(),
            epoch: prev.epoch + 1,
            reason: LineageReason::Revocation,
            predecessor_pubkey_b64: prev.successor_pubkey_b64.clone(),
            successor_pubkey_b64: successor_pubkey_b64.to_string(),
            recovery_pubkey_b64,
            not_before: clamped,
            prev_record_hash: prev.record_hash()?.to_vec(),
            custody_class: CustodyClass::SoftwareFile,
            suspected_compromise_from_seq: Some(suspected_compromise_from_seq),
            guardian_set_id: None,
            recovery_threshold: None,
            suite_id: crate::identity::suite::SUITE_TAG_ED25519_SHA256,
        })
    }

    /// v1.0.0 #1831 (G17) — mint a [`LineageReason::Recovery`] record that
    /// succeeds `prev` and hands off to `successor_pubkey_b64` (a FRESH
    /// primary key), attested NOT by the prior head key (which is LOST)
    /// but by an M-of-N quorum of enrolled recovery guardians
    /// ([`RecoveryPolicy`]). This is the key-LOSS half of G13: losing the
    /// primary key no longer orphans the identity — a guardian quorum can
    /// mint a fresh head.
    ///
    /// `predecessor_pubkey` is pinned to `prev.successor` (the LOST head)
    /// so the record still names the key it recovers FROM and the single
    /// [`verify_lineage`] walk keeps its contiguity + hash-link
    /// invariants; the difference from a rotation is that the stored
    /// `signature` blob is a quorum attestation
    /// ([`encode_recovery_quorum`]) verified against the guardian set, not
    /// a single predecessor Ed25519 signature.
    ///
    /// `suspected_compromise_from_seq` doubles the recovery as a
    /// revocation — this is the OPT-IN "recovery signs both fresh head +
    /// revocation" path (#1831 ratification delta F): when `Some(seq)`,
    /// entries in `[seq, recovery)` are surfaced as SUSPECT (the lost key
    /// may have been stolen AND lost); when `None` the recovery is PURE and
    /// the predecessor's prior entries stay fully trusted. Callers that
    /// suspect the lost key was compromised MUST pass `Some(seq)`.
    ///
    /// `guardian_set_id` + `recovery_threshold` are the committed trust
    /// anchor (#1831 ratification delta A): the SHA-256 over the SORTED
    /// enrolled guardian pubkeys and the M-of-N threshold the quorum was
    /// minted against. They ride the signed CBOR body so a persisted
    /// recovery is re-verified against the guardian set + threshold AT MINT
    /// time, never the verifier's later env.
    ///
    /// # Errors
    ///
    /// Propagates the (in practice unreachable) CBOR-encode failure from
    /// hashing `prev`.
    pub fn recovery(
        prev: &LineageRecord,
        successor_pubkey_b64: &str,
        suspected_compromise_from_seq: Option<u64>,
        recovery_pubkey_b64: Option<String>,
        guardian_set_id: Vec<u8>,
        recovery_threshold: u64,
        not_before: &str,
    ) -> anyhow::Result<Self> {
        let clamped = if not_before < prev.not_before.as_str() {
            prev.not_before.clone()
        } else {
            not_before.to_string()
        };
        Ok(Self {
            agent_id: prev.agent_id.clone(),
            epoch: prev.epoch + 1,
            reason: LineageReason::Recovery,
            predecessor_pubkey_b64: prev.successor_pubkey_b64.clone(),
            successor_pubkey_b64: successor_pubkey_b64.to_string(),
            recovery_pubkey_b64,
            not_before: clamped,
            prev_record_hash: prev.record_hash()?.to_vec(),
            custody_class: CustodyClass::SoftwareFile,
            suspected_compromise_from_seq,
            guardian_set_id: Some(guardian_set_id),
            recovery_threshold: Some(recovery_threshold),
            suite_id: crate::identity::suite::SUITE_TAG_ED25519_SHA256,
        })
    }

    /// Borrowed signable view — the audited canonical-encoder surface.
    #[must_use]
    pub fn to_signable(&self) -> SignableSuccession<'_> {
        SignableSuccession {
            agent_id: &self.agent_id,
            epoch: self.epoch,
            reason: self.reason.as_str(),
            predecessor_pubkey: &self.predecessor_pubkey_b64,
            successor_pubkey: &self.successor_pubkey_b64,
            recovery_pubkey: self.recovery_pubkey_b64.as_deref(),
            not_before: &self.not_before,
            prev_record_hash: &self.prev_record_hash,
            custody_class: self.custody_class.as_str(),
            suspected_compromise_from_seq: self.suspected_compromise_from_seq,
            guardian_set_id: self.guardian_set_id.as_deref(),
            recovery_threshold: self.recovery_threshold,
        }
    }

    /// Canonical RFC 8949 body bytes (WITHOUT the domain tag).
    ///
    /// # Errors
    /// CBOR-encode failure (in practice unreachable).
    pub fn canonical_bytes(&self) -> anyhow::Result<Vec<u8>> {
        canonical_cbor_succession(&self.to_signable())
    }

    /// The exact bytes the predecessor signs:
    /// `LINEAGE_DOMAIN ∥ canonical_bytes`.
    ///
    /// # Errors
    /// CBOR-encode failure (in practice unreachable).
    pub fn signing_input(&self) -> anyhow::Result<Vec<u8>> {
        Ok(lineage_signing_input(&self.canonical_bytes()?))
    }

    /// SHA-256 over the canonical body bytes — the value the NEXT
    /// record's `prev_record_hash` must carry (anti-splice link).
    ///
    /// # Errors
    /// CBOR-encode failure (in practice unreachable).
    pub fn record_hash(&self) -> anyhow::Result<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(self.canonical_bytes()?);
        Ok(hasher.finalize().into())
    }

    /// SHA-256 over the domain-tagged signing input — the
    /// `signed_events` witness `payload_hash` for this record (C1).
    ///
    /// # Errors
    /// CBOR-encode failure (in practice unreachable).
    pub fn witness_payload_hash(&self) -> anyhow::Result<Vec<u8>> {
        let mut hasher = Sha256::new();
        hasher.update(self.signing_input()?);
        Ok(hasher.finalize().to_vec())
    }
}

/// Why a lineage chain failed verification. Hand-rolled `Display` +
/// `Error` (no `thiserror`) per the repo convention
/// ([`crate::identity::verify::VerifyError`] precedent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineageError {
    /// Empty chain, or record 0 is not a well-formed self-anchored
    /// genesis (`epoch 0`, `reason genesis`, `predecessor == successor`,
    /// zero `prev_record_hash`).
    NoGenesis,
    /// `epoch != prior_epoch + 1` — a record was reordered, dropped,
    /// or duplicated.
    EpochGap {
        /// Epoch of the offending record.
        epoch: u64,
    },
    /// The record's claimed predecessor is not the key the prior
    /// record handed off to (or the record is an unverifiable-this-train
    /// `recovery`). No path exists for a key outside the chain to
    /// become head.
    PredecessorMismatch {
        /// Epoch of the offending record.
        epoch: u64,
    },
    /// `prev_record_hash` does not match SHA-256 over the prior
    /// record's canonical bytes — anti-splice link broken.
    BrokenLink {
        /// Epoch of the offending record.
        epoch: u64,
    },
    /// The Ed25519 signature does not `verify_strict` under the
    /// record's predecessor key over the domain-tagged bytes (or the
    /// predecessor key / signature blob is malformed).
    SignatureInvalid {
        /// Epoch of the offending record.
        epoch: u64,
    },
    /// `not_before` decreased relative to the prior record (or is not
    /// parseable RFC3339).
    NonMonotonicTime {
        /// Epoch of the offending record.
        epoch: u64,
    },
    /// The chain verified but its head successor is not the key bound
    /// at `metadata.agent_pubkey` — the flat binding was tampered or
    /// desynced.
    HeadKeyMismatch,
    /// C1 — the record has no matching append-only `signed_events`
    /// witness (`payload_hash` over its exact signed bytes). A chain
    /// substituted/rewritten in the mutable table cannot fabricate the
    /// witness row, so this is the anchor that makes the walk add
    /// trust over the flat key.
    WitnessMismatch {
        /// Epoch of the offending record.
        epoch: u64,
    },
    /// C3 — more lineage witnesses exist in `signed_events` than
    /// records in the table: the newest record(s) were rolled back to
    /// resurrect a burned key.
    Truncated {
        /// Records present in the `agent_lineage` table.
        records: u64,
        /// Lineage witness rows present in `signed_events`.
        witnesses: u64,
    },
    /// v1.0.0 #1831 (G17) — a [`LineageReason::Recovery`] record was
    /// encountered but no [`RecoveryPolicy`] was supplied (no recovery
    /// guardians enrolled), so the M-of-N recovery quorum can never be
    /// checked. Fail-closed: a recovery is trusted ONLY under an enrolled
    /// guardian set. (`verify_lineage` with no policy always lands here.)
    RecoveryNotEnrolled {
        /// Epoch of the offending recovery record.
        epoch: u64,
    },
    /// v1.0.0 #1831 (G17) — a [`LineageReason::Recovery`] record's stored
    /// quorum attestation is malformed / undecodable, or a presented
    /// guardian signature did not `verify_strict` (or the signer is not an
    /// enrolled guardian). The recovery is not cryptographically
    /// authorized.
    RecoveryQuorumInvalid {
        /// Epoch of the offending recovery record.
        epoch: u64,
    },
    /// v1.0.0 #1831 (G17) — a [`LineageReason::Recovery`] record's quorum
    /// carried fewer DISTINCT valid enrolled guardian signatures than the
    /// configured threshold `M`. The recovery is under-attested.
    RecoveryQuorumNotMet {
        /// Epoch of the offending recovery record.
        epoch: u64,
        /// Distinct valid enrolled guardian signers presented.
        distinct: usize,
        /// The M-of-N threshold in force.
        threshold: usize,
    },
    /// #10521 (`PQC-P1-3`) — the record declared an unsupported or mismatched
    /// algorithm suite tag.
    UnsupportedSuite {
        /// Epoch of the offending record.
        epoch: u64,
        /// Offending suite tag.
        suite_id: u64,
    },
}

impl std::fmt::Display for LineageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoGenesis => {
                f.write_str("lineage has no well-formed epoch-0 self-signed genesis record")
            }
            Self::EpochGap { epoch } => {
                write!(f, "epoch {epoch} is not contiguous with its predecessor")
            }
            Self::PredecessorMismatch { epoch } => write!(
                f,
                "record at epoch {epoch} claims a predecessor the chain never authorized \
                 (or is a recovery record, whose verify path lands in v1.0)"
            ),
            Self::BrokenLink { epoch } => write!(
                f,
                "record at epoch {epoch} does not hash-link to its predecessor (tampered body)"
            ),
            Self::SignatureInvalid { epoch } => write!(
                f,
                "record at epoch {epoch} signature does not verify under its predecessor key"
            ),
            Self::NonMonotonicTime { epoch } => write!(
                f,
                "record at epoch {epoch} not_before precedes its predecessor's (or is malformed)"
            ),
            Self::HeadKeyMismatch => {
                f.write_str("verified head key does not match the bound metadata.agent_pubkey")
            }
            Self::WitnessMismatch { epoch } => write!(
                f,
                "record at epoch {epoch} has no matching append-only signed_events witness (C1)"
            ),
            Self::Truncated { records, witnesses } => write!(
                f,
                "lineage truncation/rollback: {records} stored record(s) but {witnesses} \
                 append-only witness row(s) (C3)"
            ),
            Self::RecoveryNotEnrolled { epoch } => write!(
                f,
                "recovery record at epoch {epoch} cannot be verified — no recovery guardians \
                 are enrolled (set AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS)"
            ),
            Self::RecoveryQuorumInvalid { epoch } => write!(
                f,
                "recovery record at epoch {epoch} carries a malformed or unverifiable \
                 guardian-quorum attestation"
            ),
            Self::RecoveryQuorumNotMet {
                epoch,
                distinct,
                threshold,
            } => write!(
                f,
                "recovery record at epoch {epoch} met only {distinct} of {threshold} distinct \
                 enrolled recovery guardians"
            ),
            Self::UnsupportedSuite { epoch, suite_id } => write!(
                f,
                "record at epoch {epoch} uses unsupported algorithm suite {suite_id}"
            ),
        }
    }
}

impl std::error::Error for LineageError {}

/// Successful outcome of a genesis→head walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLineage {
    /// The authoritative head key (highest-epoch successor).
    pub head_key: VerifyingKey,
    /// Epoch of the head record.
    pub epoch: u64,
    /// Records the walk verified (== chain length).
    pub records_checked: u64,
    /// v1.0.0 #1949 — custody class of the head key (surfaced in the
    /// verdict; ESTIMABLE, never a cross-host trust input).
    pub head_custody_class: CustodyClass,
    /// v1.0.0 #1949 — `suspected_compromise_from_seq` of the most-recent
    /// [`LineageReason::Revocation`] on the chain, or `None` if the chain
    /// carries no revocation. When `Some(from_seq)`, entries in
    /// `[from_seq, revocation)` are SUSPECT (R13) — surfaced as
    /// [`LineageCheck::Revoked`], the chain itself still verifies.
    pub revoked_from_seq: Option<u64>,
    /// v1.0.0 #1831 (G17) — epoch of the most-recent
    /// [`LineageReason::Recovery`] record on the chain, or `None` if the
    /// chain carries no recovery. When `Some(epoch)`, the head at (or
    /// after) that epoch is authoritative BECAUSE a valid M-of-N recovery
    /// quorum ([`RecoveryPolicy`]) attested it — the key-LOSS half of G13
    /// (a lost primary key was replaced by a fresh one via a guardian
    /// quorum, not a predecessor signature).
    pub recovered_at_epoch: Option<u64>,
    /// v1.0.0 #1831 (G17) — `true` when a verified recovery on the chain
    /// was minted against a guardian set whose committed `guardian_set_id`
    /// differs from a digest over the verifier's CURRENTLY-enrolled set (the
    /// roster drifted since mint). Advisory only — the chain still verifies
    /// (the COMMITTED threshold was met by currently-enrolled valid
    /// signers); surfaced so an operator notices roster drift.
    pub recovery_guardian_set_drift: bool,
    /// #10112 / #10159 — parent-module-only verified chain records. Keeping
    /// this field `pub(super)` guarantees [`VerifiedLineage`] can ONLY be
    /// constructed by [`verify_lineage_with_recovery`] in the parent module,
    /// making it the sole type-enforced source of authority for committed
    /// quorum, resume head, and anchor reachability checks.
    pub(super) verified_records: Vec<LineageRecord>,
}

impl VerifiedLineage {
    /// Every cryptographically verified record on this chain in ascending-epoch
    /// order (non-empty: epoch 0 is always genesis).
    #[must_use]
    pub fn records(&self) -> &[LineageRecord] {
        &self.verified_records
    }

    /// The highest-epoch verified record on this chain.
    #[must_use]
    pub fn head_record(&self) -> &LineageRecord {
        self.verified_records
            .last()
            .expect("VerifiedLineage is non-empty past the genesis gate")
    }

    /// #10112 R-2 / #10159 — `(guardian_set_id, recovery_threshold)` committed
    /// on the most recent cryptographically verified `Recovery` record, if any.
    #[must_use]
    pub fn committed_quorum(&self) -> Option<(&[u8], u64)> {
        self.verified_records.iter().rev().find_map(|rec| {
            if rec.reason != LineageReason::Recovery {
                return None;
            }
            match (rec.guardian_set_id.as_deref(), rec.recovery_threshold) {
                (Some(gid), Some(thr)) => Some((gid, thr)),
                _ => None,
            }
        })
    }

    /// #10112 R-7 — `true` iff `key_id` (hex SHA-256 of raw Ed25519 verifying
    /// key bytes) matches the predecessor or successor key of any verified
    /// record on this chain.
    #[must_use]
    pub fn contains_key_id(&self, key_id: &str) -> bool {
        self.verified_records.iter().any(|rec| {
            [&rec.predecessor_pubkey_b64, &rec.successor_pubkey_b64]
                .into_iter()
                .any(|b64| {
                    keypair::decode_public_base64(b64).is_ok_and(|vk| {
                        crate::identity::row_attest_anchor::key_id_of(&vk) == key_id
                    })
                })
        })
    }
}

/// Verify ONE succession record's Ed25519 signature under
/// `predecessor` over the domain-tagged canonical bytes.
///
/// # Errors
///
/// [`LineageError::SignatureInvalid`] on a malformed (non-64-byte)
/// signature blob, an unencodable record, or a failed `verify_strict`.
pub fn verify_succession(
    record: &LineageRecord,
    signature: &[u8],
    predecessor: &VerifyingKey,
) -> Result<(), LineageError> {
    if record.suite_id != crate::identity::cbor_array::SUITE_ED25519_SHA256 {
        return Err(LineageError::UnsupportedSuite {
            epoch: record.epoch,
            suite_id: record.suite_id,
        });
    }
    let invalid = || LineageError::SignatureInvalid {
        epoch: record.epoch,
    };
    let sig_arr: [u8; SIGNATURE_LEN] = signature.try_into().map_err(|_| invalid())?;
    let sig = Signature::from_bytes(&sig_arr);
    let input = record.signing_input().map_err(|_| invalid())?;
    // #1808 — strict verification rejects malleable / non-canonical
    // signatures, matching every other v0.9.0 verifier.
    predecessor
        .verify_strict(&input, &sig)
        .map_err(|_| invalid())
}
