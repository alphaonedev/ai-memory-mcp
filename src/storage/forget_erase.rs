// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1832 (TRACT-gap G18) — a read-only projection of a persisted v71
/// `forget_tombstones` row: the SIGNED ERASURE ATTESTATION the substrate
/// ALREADY computes at forget time (`purge_and_tombstone_forget`) and stores,
/// surfaced so the requester can actually RECEIVE their proof-of-erasure.
///
/// # This is a receipt, NOT covenant enforcement
///
/// This is deliberately narrow: a right-to-be-forgotten RECEIPT (proof that a
/// forget was RECORDED), **not** an assertion that the TRACT human↔AI covenant
/// is enforced (its other clauses — a mandatory `why_trace` write-gate,
/// immutable-authorship enforcement, permanent-dissent conservation — are
/// UNIMPLEMENTED; see `docs/spec/TRACT-L1-CLAIM-CONTRACT.md` §8). The receipt is
/// never re-signed here — it projects the bytes signed once at forget time.
///
/// The signature commits ONLY to `{memory_id, namespace, forgotten_at}` (the
/// [`forget_tombstone_signable_bytes`] pre-image) — NEVER content (a content
/// fingerprint would re-leak the erased row). [`signed`](Self::signed) is
/// `false` on an unsigned daemon (no enrolled audit key — a common posture),
/// in which case the receipt carries identity + time but NO cryptographic
/// proof: read `signed` BEFORE trusting `signature`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ForgetReceipt {
    /// The forgotten memory's id (a `forget_tombstones` row exists for it).
    pub memory_id: String,
    /// The namespace the forgotten memory lived in.
    pub namespace: String,
    /// RFC3339 instant the forget was recorded (`forgotten_at`).
    pub forgotten_at: String,
    /// The forgotten row's owner `agent_id`, when it carried one. This is the
    /// VICTIM's owner, NOT the signer (the signer is always the daemon audit
    /// key).
    pub agent_id: Option<String>,
    /// The daemon-audit-key Ed25519 signature over
    /// [`forget_tombstone_signable_bytes`], when the daemon had an enrolled
    /// key at forget time. `None` on an unsigned daemon.
    pub signature: Option<Vec<u8>>,
    /// `true` iff [`signature`](Self::signature) is present. A convenience
    /// mirror so a consumer never mistakes an unsigned receipt for a proof.
    pub signed: bool,
}

/// #1832 — the verdict of verifying a [`ForgetReceipt`] against a daemon audit
/// verifying key. An UNSIGNED receipt is [`Unsigned`](Self::Unsigned) — never
/// [`Valid`](Self::Valid): a missing signature is the absence of proof, not
/// proof of anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgetReceiptVerdict {
    /// The signature verified against the supplied key over the receipt's own
    /// recomputed signable bytes.
    Valid,
    /// A signature is present but did not verify (wrong key, tampered receipt,
    /// or malformed signature).
    Invalid,
    /// No signature on the receipt — the forget was recorded on an unsigned
    /// daemon, so there is nothing to verify.
    Unsigned,
}

/// #1832 — read the [`ForgetReceipt`] for an already-forgotten `memory_id`, or
/// `Ok(None)` when no `forget_tombstones` row exists for it. A pure read
/// projection of the v71 columns — it neither forgets nor re-signs.
///
/// # Errors
/// - The underlying `SELECT` fails (I/O / corruption).
pub fn get_forget_tombstone(conn: &Connection, memory_id: &str) -> Result<Option<ForgetReceipt>> {
    use rusqlite::OptionalExtension;
    let row = conn
        .query_row(
            "SELECT memory_id, namespace, forgotten_at, agent_id, signature \
             FROM forget_tombstones WHERE memory_id = ?1",
            params![memory_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                ))
            },
        )
        .optional()?;
    Ok(row.map(
        |(memory_id, namespace, forgotten_at, agent_id, signature)| {
            let signed = signature.is_some();
            ForgetReceipt {
                memory_id,
                namespace,
                forgotten_at,
                agent_id,
                signature,
                signed,
            }
        },
    ))
}

/// #1832 — verify a [`ForgetReceipt`]'s signature against a daemon audit
/// `verifying_key`, RECOMPUTING the canonical signable bytes from the receipt's
/// OWN `{memory_id, namespace, forgotten_at}` (never a presented digest — the
/// #1464 / #626 discipline). Reuses the already-public
/// [`forget_tombstone_signable_bytes`] pre-image + Ed25519 `verify_strict`, so
/// this adds no new crypto contract — only exposes the one the forget path
/// already froze at schema v71.
#[must_use]
pub fn verify_forget_receipt(
    receipt: &ForgetReceipt,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> ForgetReceiptVerdict {
    use ed25519_dalek::Signature;
    let Some(sig_bytes) = receipt.signature.as_deref() else {
        return ForgetReceiptVerdict::Unsigned;
    };
    let Ok(sig) = Signature::from_slice(sig_bytes) else {
        return ForgetReceiptVerdict::Invalid;
    };
    let signable = forget_tombstone_signable_bytes(
        &receipt.memory_id,
        &receipt.namespace,
        &receipt.forgotten_at,
    );
    match verifying_key.verify_strict(&signable, &sig) {
        Ok(()) => ForgetReceiptVerdict::Valid,
        Err(_) => ForgetReceiptVerdict::Invalid,
    }
}

/// v0.9.0 G8 (#1825) — read a row's storage-internal `cid_genesis`
/// pre-image on demand (it is deliberately NOT a [`Memory`] field). The
/// verify path uses it to recompute + check the BLAKE3 address. Returns
/// `Ok(None)` when the row is missing, the column is absent (pre-v74), or
/// `cid_genesis IS NULL` (a forgotten row's erased pre-image).
///
/// # Errors
///
/// A missing row / NULL map to `Ok(None)`; a query or decode error is
/// propagated (#9435), never folded into "no genesis". A schema older
/// than v74 (no column) is a named `Err` carrying the remedy.
pub fn read_cid_genesis(conn: &Connection, id: &str) -> Result<Option<Vec<u8>>> {
    use rusqlite::OptionalExtension;
    let genesis = conn
        .query_row(
            "SELECT cid_genesis FROM memories WHERE id = ?1",
            params![id],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()
        .map_err(|e| schema_guard::classify_provenance_read_error(conn, e, "cid_genesis"))?
        .flatten();
    Ok(genesis)
}

/// v0.9.0 G8 (#1825) T7 — the erasure invariant primitive: NULL a live
/// row's `cid_genesis` pre-image while RETAINING its `cid` address. The
/// stored genesis pre-image ends in `SHA256(screen(content))`; dropping it
/// on erasure removes any confirmation-oracle for the erased content, but
/// the `cid` string (a public-ish content-address / G13 lineage node id)
/// is kept. `WHERE cid_genesis IS NOT NULL` keeps it idempotent.
///
/// # Errors
///
/// Propagates the UPDATE error.
pub fn forget_scrub_cid_genesis(conn: &Connection, id: &str) -> Result<()> {
    conn.execute(
        "UPDATE memories SET cid_genesis = NULL WHERE id = ?1 AND cid_genesis IS NOT NULL",
        params![id],
    )?;
    Ok(())
}

/// v1.0.0 (#1956 [P1][R56]) — the kind of erasure an erasure attestation
/// commits to, and the honest crypto-erase-vs-delete boundary.
///
/// * [`KeyDestroyed`](ErasureKind::KeyDestroyed) — the row carried an
///   crypto-erasable envelope (`0x03` per-record or `0x05` scope, the SSOT
///   `crate::encryption::CRYPTO_ERASABLE_ENVELOPE_VERSIONS`) whose wrapped DEK was DESTROYED
///   before deletion, so the ciphertext is cryptographically unrecoverable
///   even by a holder of the master KEK. This is the ATTESTABLE guarantee
///   (conditional on at-rest encryption having been enabled when the row was
///   written) — labelled ESTIMABLE at the operational level because it
///   depends on master-key custody being the trust root.
/// * [`RowDeletedTombstoned`](ErasureKind::RowDeletedTombstoned) — the row was
///   plaintext-at-rest (or a legacy `0x02` per-agent envelope with no
///   per-record key to destroy), so it could only be ROW-DELETED + tombstoned.
///   NOT crypto-erased — the honest limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErasureKind {
    /// Encrypted per-record row: the envelope key was destroyed.
    KeyDestroyed,
    /// Plaintext / legacy-encrypted row: row-deleted + tombstoned only.
    RowDeletedTombstoned,
}

impl ErasureKind {
    /// The canonical wire/attestation string for this erasure kind.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyDestroyed => "key-destroyed",
            Self::RowDeletedTombstoned => "row-deleted-tombstoned",
        }
    }
}

/// #1956 [R56] — actor recorded on an erasure attestation when an autonomous
/// substrate eviction (TTL / byte-cap) drove the delete, with no human/agent
/// caller in scope.
pub const CRYPTO_ERASE_ACTOR_SUBSTRATE: &str = "substrate:eviction";

/// #1956 [R56] — actor recorded on an erasure attestation for a `forget` with
/// no identifiable caller/owner (both backends share this fallback).
pub const CRYPTO_ERASE_ACTOR_FORGET: &str = "substrate:forget";

/// #3192 — actor recorded on an erasure attestation for a single-row
/// `delete` (MCP / HTTP / CLI / inbound `deletions[]`) when the victim
/// row has no owner `agent_id`. Postgres twin uses the same string.
pub const CRYPTO_ERASE_ACTOR_DELETE: &str = "substrate:delete";

/// #1956 [R56] — canonical signable bytes for a `substrate.crypto_erase`
/// erasure attestation. Identity + erasure-kind + actor + time ONLY (NEVER
/// content — a content fingerprint would re-leak the erased row). Versioned
/// domain-separation prefix so a future shape change cannot collide with v1.
#[must_use]
pub fn crypto_erase_signable_bytes(
    memory_id: &str,
    kind: ErasureKind,
    actor: &str,
    erased_at: &str,
) -> Vec<u8> {
    const DOMAIN: &[u8] = b"crypto-erase-v1\x00";
    let kind_str = kind.as_str();
    let mut bytes = Vec::with_capacity(
        DOMAIN.len() + memory_id.len() + kind_str.len() + actor.len() + erased_at.len() + 3,
    );
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(memory_id.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(kind_str.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(actor.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(erased_at.as_bytes());
    bytes
}

/// #1956 [R56] — CRYPTO-ERASE an encrypted record's per-record envelope key.
///
/// Reads the row's `encrypted_envelope`; when it is a crypto-erasable envelope
/// (`0x03` per-record or `0x05` scope, the SSOT
/// `crate::encryption::CRYPTO_ERASABLE_ENVELOPE_VERSIONS`), OVERWRITES it with the destroy marker (`crate::encryption::crypto_erase_marker`),
/// destroying the embedded wrapped DEK so the ciphertext is permanently
/// unrecoverable. Returns `true` when a key was destroyed, `false` when the
/// row is plaintext (NULL envelope) or a legacy `0x02` per-agent envelope
/// (no per-record key to destroy — the honest limit). Idempotent: an
/// already-erased (`0x04`) row returns `false`.
///
/// MUST run BEFORE the row's `DELETE` (belt-and-suspenders: the erasure
/// propagates to replicas / WAL as an UPDATE before the tombstoning delete).
///
/// # Errors
///
/// Propagates the SELECT / UPDATE error.
pub fn crypto_erase_record_envelope(conn: &Connection, id: &str) -> Result<bool> {
    use rusqlite::OptionalExtension;
    let env: Option<Vec<u8>> = conn
        .query_row(
            "SELECT encrypted_envelope FROM memories WHERE id = ?1",
            params![id],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten();
    if let Some(bytes) = env {
        if crate::encryption::envelope_is_crypto_erasable(&bytes) {
            conn.execute(
                "UPDATE memories SET encrypted_envelope = ?2 WHERE id = ?1",
                params![id, crate::encryption::crypto_erase_marker()],
            )?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// #1956 [R56] — emit a signed `substrate.crypto_erase` erasure attestation
/// on the append-only `signed_events` chain, using the caller's already-open
/// transaction. Commits `{id, erasure-kind, actor, timestamp}`. Signed with
/// the daemon audit key when installed (unsigned otherwise — same posture as
/// every other `signed_events` writer). Chained + verified by
/// `verify_audit_trail`.
///
/// # Errors
///
/// Propagates the chain-append error (callers MUST rollback their tx).
pub fn emit_crypto_erase_attestation(
    conn: &Connection,
    memory_id: &str,
    kind: ErasureKind,
    actor: &str,
    erased_at: &str,
) -> Result<()> {
    let signable = crypto_erase_signable_bytes(memory_id, kind, actor, erased_at);
    let payload_hash = crate::signed_events::payload_hash(&signable);
    let event = crate::signed_events::SignedEvent::with_daemon_signature(
        payload_hash,
        actor.to_string(),
        crate::signed_events::event_types::SUBSTRATE_CRYPTO_ERASE.to_string(),
        erased_at.to_string(),
        None,
    );
    // #7241 - runs inside the caller's transaction: its owner emits the anchor.
    let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)?;
    escalation_deferral::defer_audit_anchor(conn, anchor);
    Ok(())
}

/// #1956 [R56] — the combined erase primitive every hard-delete path runs
/// per victim BEFORE the `DELETE`: crypto-erase the per-record envelope key
/// (when encrypted), classify the [`ErasureKind`], and emit the signed
/// erasure attestation. Returns the classified kind. Runs inside the caller's
/// transaction so the erase + attestation + delete commit or roll back atomically.
///
/// # Errors
///
/// Propagates the crypto-erase UPDATE or the attestation-append error.
pub fn crypto_erase_and_attest(
    conn: &Connection,
    id: &str,
    actor: &str,
    now: &str,
) -> Result<ErasureKind> {
    let key_destroyed = crypto_erase_record_envelope(conn, id)?;
    let kind = if key_destroyed {
        ErasureKind::KeyDestroyed
    } else {
        ErasureKind::RowDeletedTombstoned
    };
    emit_crypto_erase_attestation(conn, id, kind, actor, now)?;
    Ok(kind)
}

/// #1956 [R56] / #3192 — record a mandatory tombstone for a HARD-DELETED row
/// (TTL / byte-cap eviction via [`gc`] / [`size_gc`], AND the single-row
/// [`delete`] funnel) and emit its crypto-erase attestation, inside the
/// caller's transaction, BEFORE the `DELETE`. Reuses the v71
/// `forget_tombstones` machinery so an erased row cannot be resurrected via
/// federation LWW. Forget paths already tombstone via
/// [`purge_and_tombstone_forget`]; `delete` previously did not (#3192).
///
/// `INSERT OR IGNORE` keeps it idempotent. The tombstone carries identity +
/// time + owner ONLY (never content). The erasure attestation records whether
/// the row was crypto-erased (encrypted) or merely deleted (plaintext).
///
/// # Errors
///
/// Propagates the crypto-erase / tombstone-insert / attestation error.
pub fn evict_tombstone_and_erase(
    conn: &Connection,
    id: &str,
    namespace: &str,
    agent_id: Option<&str>,
    now: &str,
) -> Result<()> {
    tombstone_and_erase(
        conn,
        id,
        namespace,
        agent_id,
        now,
        CRYPTO_ERASE_ACTOR_SUBSTRATE,
    )
}

/// Shared hard-delete tombstone + crypto-erase (ERRORS-09: one primitive,
/// not a forked copy per funnel). [`evict_tombstone_and_erase`] and
/// [`delete_inner`] both land here so a future change cannot make one
/// path skip the resurrection guard.
pub(super) fn tombstone_and_erase(
    conn: &Connection,
    id: &str,
    namespace: &str,
    agent_id: Option<&str>,
    now: &str,
    fallback_actor: &str,
) -> Result<()> {
    // Crypto-erase the per-record key (if encrypted) + classify + attest.
    let actor = agent_id.filter(|s| !s.is_empty()).unwrap_or(fallback_actor);
    crypto_erase_and_attest(conn, id, actor, now)?;
    // Mandatory signed tombstone (federation resurrection guard).
    let signable = forget_tombstone_signing_body(id, namespace, now);
    let signature: Option<Vec<u8>> = crate::governance::daemon_signer::sign(
        crate::governance::daemon_signer::DaemonDomain::Tombstone,
        &signable,
    )
    .map(|(sig, _)| sig);
    conn.execute(
        "INSERT OR IGNORE INTO forget_tombstones \
             (memory_id, namespace, forgotten_at, agent_id, signature) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, namespace, now, agent_id, signature],
    )?;
    // Erasure invariant: scrub the cid_genesis pre-image (parity with forget).
    forget_scrub_cid_genesis(conn, id)?;
    // #3286 — purge the two NON-cascaded crypto-erase remanence tables in the
    // SHARED primitive so no hard-delete funnel can leave them behind. Prior to
    // #3286 this lived in `delete_inner` only, so `gc`/`size_gc` eviction (which
    // reaches here via `evict_tombstone_and_erase`) left a TTL/byte-cap-evicted
    // encrypted row's `federation_push_dlq` cleartext + `transcript_line_dedup`
    // content-hash oracle intact AFTER the "crypto-erase".
    conn.execute(SQL_DELETE_DLQ_BY_MEMORY_ID, params![id])?;
    conn.execute(SQL_DELETE_DEDUP_BY_MEMORY_ID, params![id])?;
    conn.execute(notify_dedup::SQL_DELETE_BY_MEMORY_ID, params![id])?;
    Ok(())
}
