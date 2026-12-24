// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Insert a directional `(source_id, target_id, relation)` link.
///
/// Backward-compat shim around [`create_link_signed`] with no active
/// keypair — every call here writes `signature = NULL` and
/// `attest_level = "unsigned"`. New code that wants signing should
/// route through [`create_link_signed`] directly.
pub fn create_link(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
) -> Result<()> {
    create_link_signed(conn, source_id, target_id, relation, None).map(|_| ())
}

/// #10816 / #8913 — Atomically insert `winner supersedes loser`, demote loser
/// (`priority = 1`, `confidence = 0.1`), and refresh winner's TTL inside a
/// single `BEGIN IMMEDIATE` write transaction so a demotion or touch failure
/// rolls back the `supersedes` edge completely.
///
/// # Errors
///
/// Returns any error raised by the link insert, loser demotion, winner TTL
/// touch, or transaction commit after rolling back the transaction.
pub fn resolve_link_atomic(
    conn: &Connection,
    winner_id: &str,
    loser_id: &str,
    short_extend: i64,
    mid_extend: i64,
) -> Result<()> {
    let owns_tx = conn.is_autocommit();
    let write_txn = if owns_tx {
        Some(connection::WriteTxn::begin(conn)?)
    } else {
        None
    };
    let result = (|| -> Result<()> {
        create_link(
            conn,
            winner_id,
            loser_id,
            crate::models::MemoryLinkRelation::Supersedes.as_str(),
        )?;
        let _ = update(
            conn,
            loser_id,
            None,
            None,
            None,
            None,
            None,
            Some(1),
            Some(0.1),
            None,
            None,
        )?;
        touch(conn, winner_id, short_extend, mid_extend)?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            if let Some(txn) = write_txn {
                txn.commit()?;
            }
            Ok(())
        }
        Err(e) => {
            if let Some(txn) = write_txn {
                txn.rollback();
            }
            Err(e)
        }
    }
}

/// v0.7 H2 — link write that optionally signs with the active agent's
/// Ed25519 keypair.
///
/// When `keypair` carries a private key, the seven signable fields
/// (`src_id`, `dst_id`, `relation`, `observed_by`, `created_at`,
/// `valid_from`, `valid_until`) are encoded to deterministic CBOR per RFC 8949
/// §4.2.1, signed, and the 64-byte signature is persisted in the
/// existing `signature` BLOB column with `attest_level = "self_signed"`.
///
/// When `keypair` is `None` or carries only a public key, the row is
/// written with `signature = NULL` and `attest_level = "unsigned"` —
/// preserving v0.6.4 behaviour for callers that haven't generated a
/// keypair yet.
///
/// `observed_by` on the signed payload is set to the keypair's
/// `agent_id` when a keypair is present (the writer is, by definition,
/// the observer). The `observed_by` *column* itself is intentionally
/// left at the v0.6.3 default (NULL on this insert path) so existing
/// KG queries that join on `observed_by` keep their current shape; H4's
/// `memory_verify` will surface the signing identity from the keypair
/// + signature, not from this column.
///
/// Returns the attest level the row ACTUALLY carries, so callers
/// (HTTP/MCP wrappers) can surface it in the wire response. On the
/// normal insert path that is the level just computed and written; on
/// the `INSERT OR IGNORE` no-op path (the `(source_id, target_id,
/// relation)` edge already existed) it is the level read back off the
/// stored row — see `stored_link_attest_level` (v1.0.0 #3051).
pub fn create_link_signed(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<&'static str> {
    // #3178 — the historical entry point: no caller-supplied temporal claim,
    // so `created_at = valid_from = now` and `valid_until` is open-ended. The
    // signature and the row are produced by the SAME core as the windowed
    // form, so the two can never sign different bytes.
    create_link_signed_with_window(
        conn,
        source_id,
        target_id,
        relation,
        keypair,
        LinkClaimWindow::UNCLAIMED,
    )
}

/// #3178 — the caller's TEMPORAL CLAIM over a link, threaded into
/// [`create_link_signed_with_window`] as one named value rather than three
/// bare `Option<&str>` positional arguments (rust-1.98 API-09: a descriptive
/// type, not an anonymous tuple of look-alike options that are trivially
/// transposed at a call site — `valid_from` and `valid_until` have identical
/// types and opposite meanings).
///
/// Every field is `None`-or-empty ⇒ "no claim", which resolves to wall-clock
/// `now` for `created_at`/`valid_from` and SQL NULL for `valid_until` — the
/// pre-#3178 shape, so [`LinkClaimWindow::UNCLAIMED`] is byte-identical to the
/// legacy behaviour.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkClaimWindow<'a> {
    /// RFC3339 instant the edge was recorded.
    pub created_at: Option<&'a str>,
    /// RFC3339 instant the edge became true.
    pub valid_from: Option<&'a str>,
    /// RFC3339 instant the edge stopped being true; `None` = open-ended.
    pub valid_until: Option<&'a str>,
}

impl<'a> LinkClaimWindow<'a> {
    /// No caller-supplied claim — the historical [`create_link`] /
    /// [`create_link_signed`] shape.
    pub const UNCLAIMED: Self = Self {
        created_at: None,
        valid_from: None,
        valid_until: None,
    };

    /// Read the claim off a wire/SAL [`MemoryLink`] record.
    #[must_use]
    pub fn from_link(link: &'a MemoryLink) -> Self {
        Self {
            created_at: Some(link.created_at.as_str()),
            valid_from: link.valid_from.as_deref(),
            valid_until: link.valid_until.as_deref(),
        }
    }
}

/// #3178 — [`create_link_signed`] that HONOURS the caller's temporal claim
/// (`created_at` / `valid_from` / `valid_until`), the sqlite twin of
/// `PostgresStore::link_internal`.
///
/// Pre-fix the sqlite SAL adapter passed only `(source_id, target_id,
/// relation)` and this funnel had no `valid_until` in its INSERT at all: a
/// caller-supplied claim window was SILENTLY DISCARDED, `created_at` and
/// `valid_from` were both forced to wall-clock `now`, and — worse — the
/// Ed25519 pre-image signed `valid_from: Some(now), valid_until: None`, i.e.
/// a window the caller never supplied. The same
/// `MemoryStore::link_signed(link)` therefore produced DIFFERENT durable rows
/// AND different signature pre-images per backend, so a link minted on one
/// backend could not verify on the other.
///
/// Semantics mirror the postgres twin exactly:
/// * `created_at` / `valid_from` — `None` or empty ⇒ wall-clock now.
/// * `valid_until` — `None` or empty ⇒ SQL NULL (open-ended).
/// * All three are truncated to MICROSECOND precision before they are both
///   signed and persisted (v0.7.0 H6 / G3): postgres' `TIMESTAMPTZ`
///   quantises at microseconds, so a nanosecond-precision string would sign
///   bytes the postgres round-trip can never reproduce. SQLite stores
///   RFC3339 TEXT losslessly, so truncating here is what makes the
///   sign/verify CBOR byte-stable ACROSS the storage boundary.
/// * A malformed timestamp is a hard error, never a silent substitution of
///   `now` — silently re-writing an attested claim is the defect this closes.
///
/// Returns the attest level the row ACTUALLY carries (v1.0.0 #3051). On the
/// insert path that is the level just computed and written; on the
/// `INSERT OR IGNORE` no-op path it is the level read back off the stored
/// row via `stored_link_attest_level` — never the stronger computed one.
///
/// # Errors
///
/// Every error [`create_link_signed`] returns, plus an
/// [`anyhow::Error`] when any supplied timestamp is not valid RFC3339.
pub fn create_link_signed_with_window(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    keypair: Option<&crate::identity::keypair::AgentKeypair>,
    window: LinkClaimWindow<'_>,
) -> Result<&'static str> {
    // #1955 R45 — record-stop fence for the link funnel (every caller —
    // MCP, HTTP, SAL, federation — reaches this one primitive).
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — gates that were
    // previously enforced only at `src/mcp/tools/link.rs::handle_link`
    // now run here so EVERY caller (MCP, HTTP, SAL, federation) hits
    // them. The agent_id used for the K9 evaluation is the keypair's
    // claim when present (the writer is by definition the actor);
    // when no keypair is configured we fall back to "system" — the
    // unified evaluator's `agent_pattern` defaults to `*`, so an
    // operator who has not authored agent-narrow rules sees no
    // behaviour change. The MCP path runs its own evaluate BEFORE
    // calling here (it needs Ask-channel handling we can't surface
    // from storage); the second evaluation here is idempotent under
    // the registry's deny-first semantics.
    let agent_id_for_eval = keypair
        .as_ref()
        .map(|kp| kp.agent_id.as_str())
        .unwrap_or("system");
    validate_link_pre_create(
        conn,
        source_id,
        target_id,
        relation,
        agent_id_for_eval,
        false,
        // Outbound local write — the lineage acyclicity guard applies.
        false,
    )?;
    // Verify both IDs exist before creating link
    let source_exists: bool = conn
        .query_row(SQL_MEMORY_EXISTS, params![source_id], |r| r.get(0))
        .unwrap_or(false);
    if !source_exists {
        // #962 typed envelope — MemoryNotFound{role=Source}.
        return Err(anyhow::Error::new(StorageError::MemoryNotFound {
            id: source_id.to_string(),
            role: Some(LinkEnd::Source),
        }));
    }
    let target_exists: bool = conn
        .query_row(SQL_MEMORY_EXISTS, params![target_id], |r| r.get(0))
        .unwrap_or(false);
    if !target_exists {
        // #962 typed envelope — MemoryNotFound{role=Target}.
        return Err(anyhow::Error::new(StorageError::MemoryNotFound {
            id: target_id.to_string(),
            role: Some(LinkEnd::Target),
        }));
    }
    // Schema v15 (Pillar 2 / Stream B) added `valid_from` for temporal
    // KG queries. Backfill on migration handled legacy rows; here we
    // populate it on the insert path so newly created links are
    // visible to `memory_kg_timeline` without a downstream backfill.
    //
    // v0.7.0 H6 (round-2): mirror the postgres G3 fix at
    // `store/postgres.rs:3539` — truncate the timestamp to microsecond
    // precision BEFORE we both sign over it and persist it. SQLite
    // stores RFC3339 TEXT and round-trips losslessly so this is a
    // no-op for SQLite reads, BUT a link created on the SQLite path
    // and later re-verified on the postgres path (or vice versa)
    // must commit to the same canonical RFC3339 string on both
    // sides. Postgres's `TIMESTAMPTZ` quantises at microsecond
    // resolution, so sub-microsecond digits silently disappear on
    // round-trip and break the Ed25519 signature. Truncating here
    // makes the sign/verify CBOR byte-stable across the storage
    // boundary regardless of which adapter wrote the row originally.
    // #3178 — resolve the caller's temporal claim. `None`/empty falls back to
    // wall-clock now (the historical shape); a SUPPLIED value is honoured and
    // a malformed one is refused outright rather than silently replaced.
    // Every value is truncated to microseconds BEFORE it is signed or
    // persisted (see the H6/G3 rationale above and on this function's
    // docblock) so the CBOR pre-image survives a postgres round-trip.
    let now_clock = crate::models::write_clock::WriteClock::now()?;
    // Field labels come from the `field_names` SSOT (pm-v3.1 no-scattered-
    // literal rule) so a refusal names the same spelling the column does.
    let created_at_str = match window.created_at {
        Some(raw) if !raw.is_empty() => crate::models::write_clock::WriteClock::from_caller(
            crate::models::field_names::CREATED_AT,
            raw,
        )?
        .canonical(),
        _ => now_clock.canonical(),
    };
    let valid_from_str = match window.valid_from {
        Some(raw) if !raw.is_empty() => crate::models::write_clock::WriteClock::from_caller(
            crate::models::field_names::VALID_FROM,
            raw,
        )?
        .canonical(),
        _ => now_clock.canonical(),
    };
    let valid_until_str = match window.valid_until {
        Some(raw) if !raw.is_empty() => Some(
            crate::models::write_clock::WriteClock::from_caller(
                crate::models::field_names::VALID_UNTIL,
                raw,
            )?
            .canonical(),
        ),
        _ => None,
    };

    // v0.7 H2 — sign if we have a private key. We compute the signature
    // BEFORE issuing INSERT so a CBOR/sign failure surfaces as an
    // outright write error (vs. a silent partial-write). The signed
    // payload includes `valid_from = now` and matching `observed_by`
    // so H3's verifier can re-derive the same bytes from the row.
    //
    // v0.7 H3 follow-up: the `observed_by` *column* is now populated
    // from the keypair's `agent_id` on signed inserts so federation
    // export (`export_links`) ships the same claim the signature
    // commits to. Receivers re-derive `SignableLink` from the wire
    // record (see `verify::verify`); without populating the column,
    // verification would always fail with `Tampered` because the
    // sender signed `Some(agent_id)` but exported `None`.
    let (signature, attest_level, observed_by_col): (Option<Vec<u8>>, &'static str, Option<&str>) =
        match keypair {
            Some(kp) if kp.can_sign() => {
                let link = crate::identity::sign::SignableLink {
                    src_id: source_id,
                    dst_id: target_id,
                    relation,
                    observed_by: Some(kp.agent_id.as_str()),
                    // #3291 — attest the recorded-at stamp the row carries.
                    created_at: Some(created_at_str.as_str()),
                    // #3178 — sign the window that is actually PERSISTED.
                    // Pre-fix this signed `valid_from: Some(now),
                    // valid_until: None` regardless of what the caller
                    // supplied, so the signature committed to a claim the row
                    // never carried (and postgres signed a different one).
                    valid_from: Some(valid_from_str.as_str()),
                    valid_until: valid_until_str.as_deref(),
                };
                let sig = crate::identity::sign::sign(kp, &link)?;
                (
                    Some(sig),
                    crate::models::AttestLevel::SelfSigned.as_str(),
                    Some(kp.agent_id.as_str()),
                )
            }
            _ => (None, crate::models::AttestLevel::Unsigned.as_str(), None),
        };

    // v0.9.0 G13-mem (#1859) — populate the lineage-DAG cid mirror columns
    // (`source_cid` / `target_cid`) with each endpoint's schema-v74
    // `memories.cid` AT LINK-CREATION TIME so a lineage traversal resolves
    // stable node identity even after a source is tombstoned. Gated on
    // `lineage_dag_enabled()`: when OFF the pair binds NULL, so the row is
    // BYTE-IDENTICAL to the legacy shape. NULL is also bound when an
    // endpoint carries no cid (legacy / pre-v74 rows) — the query layer
    // LEFT JOINs `memories.cid` as the fallback there. The cids are NOT in
    // the Ed25519 `SignableLink` preimage (byte-compat with every shipped
    // signature + federated peer): they are advisory-resolution columns,
    // not attested claims (COND 2).
    let (source_cid, target_cid): (Option<String>, Option<String>) =
        if crate::config::lineage_dag_enabled() {
            (
                read_memory_cid(conn, source_id)?,
                read_memory_cid(conn, target_id)?,
            )
        } else {
            (None, None)
        };
    // #3178 — `valid_until` is now IN the column list (pre-fix it was absent
    // entirely, so a caller-supplied expiry could never land), and
    // `created_at` / `valid_from` bind SEPARATE parameters instead of sharing
    // `?4` — the postgres twin has always bound all three independently.
    // #7095 + #7559 — the link row and its `memory_link.created` audit row
    // commit together under one write transaction + savepoint.
    let inserted = in_write_txn(conn, || {
        let savepoint = link_savepoint::LinkSavepoint::open(conn)?; // #7559
        let inserted = conn
            .execute(
        "INSERT OR IGNORE INTO memory_links \
            (source_id, target_id, relation, created_at, valid_from, valid_until, signature, attest_level, observed_by, source_cid, target_cid) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            source_id,
            target_id,
            relation,
            created_at_str,
            valid_from_str,
            valid_until_str,
            signature,
            attest_level,
            observed_by_col,
            source_cid,
            target_cid
        ],
    )
    .map_err(|e| savepoint.abort(e))?;

        // Fail closed (#7095 + #7559): the append runs inside the SAME
        // transaction + savepoint as the INSERT, so an encode or append error
        // rolls the link back and is returned. The audit anchor is handed to
        // the transaction owner, which records it after COMMIT (#7241).
        if inserted > 0 {
            let agent_for_event = observed_by_col
                .map(str::to_string)
                .unwrap_or_else(|| "unknown".to_string());
            let signable = crate::identity::sign::SignableLink {
                src_id: source_id,
                dst_id: target_id,
                relation,
                observed_by: observed_by_col,
                created_at: Some(created_at_str.as_str()),
                // #3178 — the audit pre-image must be re-derivable from the ROW,
                // so it commits to the persisted window, not to `now`/`None`.
                valid_from: Some(valid_from_str.as_str()),
                valid_until: valid_until_str.as_deref(),
            };
            let cbor =
                link_savepoint::encode_audit_preimage(&signable).map_err(|e| savepoint.abort(e))?;
            let event = crate::signed_events::SignedEvent {
                id: uuid::Uuid::new_v4().to_string(),
                agent_id: agent_for_event,
                event_type: crate::signed_events::event_types::MEMORY_LINK_CREATED.to_string(),
                payload_hash: crate::signed_events::payload_hash(&cbor),
                signature: signature.clone(),
                attest_level: attest_level.to_string(),
                timestamp: crate::models::write_clock::WriteClock::now()?.canonical(),
                ..crate::signed_events::SignedEvent::default()
            };
            let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)
                .context("append memory_link.created audit row")
                .map_err(|e| savepoint.abort(e))?;
            crate::storage::escalation_deferral::defer_audit_anchor(conn, anchor);
        }
        savepoint.release()?;
        Ok(inserted)
    })?;

    // v1.0.0 #3051 (R-405) — `INSERT OR IGNORE` wrote NOTHING when the
    // `(source_id, target_id, relation)` edge already existed, yet we were
    // still returning the freshly COMPUTED `attest_level`. That describes a
    // signature the substrate never persisted: re-running `ai-memory link`
    // over a pre-existing legacy `unsigned` edge left the row untouched and
    // told the operator `(self_signed)`. An attestation label the durable row
    // does not carry is an integrity overclaim, so on the no-op branch report
    // what is ACTUALLY STORED instead. Fail closed: an unreadable, missing, or
    // unrecognised column reports `unsigned` — the weakest honest claim — and
    // never the stronger computed one.
    if inserted == 0 {
        return Ok(stored_link_attest_level(
            conn, source_id, target_id, relation,
        ));
    }
    Ok(attest_level)
}

/// v1.0.0 #3051 — read the `attest_level` PERSISTED on an existing
/// `memory_links` row, for the `INSERT OR IGNORE` no-op branch of
/// [`create_link_signed`].
///
/// Fail-closed by construction: a query error, an absent row, a NULL column,
/// or a value outside [`crate::models::AttestLevel`]'s known set all collapse
/// to `"unsigned"`. Reporting a weaker level than the row holds costs a caller
/// nothing; reporting a stronger one would be an unbacked attestation claim.
fn stored_link_attest_level(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
) -> &'static str {
    conn.query_row(
        "SELECT attest_level FROM memory_links \
         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
        params![source_id, target_id, relation],
        |r| r.get::<_, Option<String>>(0),
    )
    .ok()
    .flatten()
    .and_then(|level| crate::models::AttestLevel::from_str(&level))
    .map_or(crate::models::AttestLevel::Unsigned.as_str(), |lvl| {
        lvl.as_str()
    })
}

/// v0.7.0 issue #812 / #813 — return the strongest `attest_level`
/// label across every outbound link rooted at `source_id`.
///
/// Strength ladder (highest first):
///
///   `peer_attested` > `self_signed` > `unsigned`
///
/// The persona-signing path (`PersonaGenerator::generate`) uses this
/// to stamp the Persona's own `attest_level` metadata so the
/// downstream `memory_persona` / `memory_persona_generate` wire
/// response carries the same attestation level the substrate's
/// `derives_from` edges actually hold — a Persona whose source
/// links are all signed is itself self-signed, whereas a Persona
/// whose source links are unsigned cannot truthfully claim
/// `self_signed` no matter what label the curator stamps on it.
///
/// Returns `"unsigned"` for a source with no outbound links — the
/// only honest default for a row whose attestation surface is
/// empty.
///
/// # Errors
///
/// Bubbles up `rusqlite` errors from the SELECT.
pub fn strongest_attest_level_for_source(conn: &Connection, source_id: &str) -> Result<String> {
    let mut stmt = conn.prepare(
        "SELECT attest_level FROM memory_links \
         WHERE source_id = ?1",
    )?;
    let rows = stmt.query_map(params![source_id], |r| r.get::<_, String>(0))?;
    let unsigned = crate::models::AttestLevel::Unsigned.as_str();
    let self_signed = crate::models::AttestLevel::SelfSigned.as_str();
    let peer_attested = crate::models::AttestLevel::PeerAttested.as_str();
    let mut strongest = unsigned;
    for row in rows {
        let level = row?;
        if level == peer_attested {
            return Ok(peer_attested.to_string());
        }
        if level == self_signed && strongest == unsigned {
            strongest = self_signed;
        }
    }
    Ok(strongest.to_string())
}

/// v0.7 H3 — insert an inbound (federation-replicated) link with a
/// pre-computed signature and attest level.
///
/// Distinct from [`create_link_signed`] because the receiver is *not*
/// the signer: it must persist whatever bytes the peer signed
/// (signature + observed_by + valid_from + valid_until) verbatim, so a
/// later `memory_verify` (H4) can re-derive the same canonical CBOR
/// from the stored row and re-check against the peer's public key. We
/// can't re-sign on the receiver — we don't hold the peer's private
/// key, by design.
///
/// The caller (federation `sync_push` link loop) is responsible for:
/// 1. Looking up the peer's public key via
///    [`crate::identity::verify::lookup_peer_public_key`].
/// 2. Calling [`crate::identity::verify::verify`] when a public key is
///    known, and rejecting the link when verification fails.
/// 3. Choosing the `attest_level` literal:
///    - `"peer_attested"` — verified successfully against an enrolled key,
///    - `"unsigned"` — no public key enrolled for `observed_by`, or the
///      sender shipped no signature (legacy peer).
///
/// Idempotent on the unique `(source_id, target_id, relation)` index —
/// duplicate inbound replays collapse to a no-op without error.
///
/// Both `source_id` and `target_id` must already exist locally; the
/// receiver is expected to apply incoming `memories` *before* incoming
/// `links` in the same `sync_push` request, which the existing handler
/// already does.
///
/// `valid_from` defaults to "now" only when the inbound row carries
/// `None` (legacy peer that never populated the column); otherwise the
/// peer's value is preserved so the signature still verifies.
///
/// # Errors
///
/// Bubbles up the same DB / FK errors as `create_link_signed`. Pre-flight
/// existence checks mirror the outbound path so the receiver fails loud
/// on missing memories rather than silently dropping the link.
pub fn create_link_inbound(conn: &Connection, link: &MemoryLink, attest_level: &str) -> Result<()> {
    // v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — defense-in-depth at
    // the receiver. The cycle check ALWAYS runs even on inbound peer
    // writes: a peer should not be able to extend a `reflects_on`
    // cycle on the receiver any more than a local caller can. The K9
    // permission gate is BYPASSED only when the inbound link is
    // `peer_attested` (the peer's signature was cryptographically
    // verified against an enrolled public key in
    // `handlers::federation_receive::sync_push` before this call). For
    // every other attest_level — including `"unsigned"`, which covers
    // legacy peers AND peers whose public key we have not enrolled —
    // the local K9 rules enforce. This is the design choice documented
    // in #690: mTLS + Ed25519 sig verification is the federation's
    // attestation layer; once that passes, namespace governance is the
    // peer's local responsibility, not the receiver's. The
    // `observed_by` claim becomes the `agent_id` for the K9 evaluation
    // when not bypassed — that's the peer's claimed writer and matches
    // what the rule matcher already uses for outbound links.
    let skip_governance = attest_level == crate::models::AttestLevel::PeerAttested.as_str();
    let peer_agent_id = link.observed_by.as_deref().unwrap_or("system");
    validate_link_pre_create(
        conn,
        &link.source_id,
        &link.target_id,
        link.relation.as_str(),
        peer_agent_id,
        skip_governance,
        // Federation-imported edge — BYPASS the wall-clock acyclicity guard
        // (cross-node clock skew); traversal cycle-detection is the backstop.
        true,
    )?;
    // Same FK guard as create_link_signed — a missing memory means the
    // peer raced ahead of us; we surface that to the caller's warn log
    // rather than papering over with INSERT OR IGNORE silently.
    let source_exists: bool = conn
        .query_row(SQL_MEMORY_EXISTS, params![link.source_id], |r| r.get(0))
        .unwrap_or(false);
    if !source_exists {
        // #962 typed envelope — MemoryNotFound{role=Source}.
        return Err(anyhow::Error::new(StorageError::MemoryNotFound {
            id: link.source_id.clone(),
            role: Some(LinkEnd::Source),
        }));
    }
    let target_exists: bool = conn
        .query_row(SQL_MEMORY_EXISTS, params![link.target_id], |r| r.get(0))
        .unwrap_or(false);
    if !target_exists {
        // #962 typed envelope — MemoryNotFound{role=Target}.
        return Err(anyhow::Error::new(StorageError::MemoryNotFound {
            id: link.target_id.clone(),
            role: Some(LinkEnd::Target),
        }));
    }

    // #3204 item 3 — TRUNCATE the receiver-side substitute to microseconds.
    // `Utc::now().to_rfc3339()` renders NANOSECONDS, but every outbound
    // signer truncates first (`create_link_signed_with_window`, v0.7.0 H6/G3)
    // because postgres `TIMESTAMPTZ` quantises at microseconds. Persisting an
    // untruncated substitute meant a genuinely `peer_attested` edge whose peer
    // sent `valid_from: None` could NEVER re-verify locally — `memory_verify`
    // re-derives the pre-image from the stored row and reported `Tampered`
    // (fail-closed, but FALSE). A peer-SUPPLIED value is still preserved
    // byte-identical below: the receiver must never rewrite an attested claim.
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    // #10430 / W1-M1 — fail closed on empty, unparseable, overlong, or
    // out-of-range peer timestamps while preserving valid peer-supplied bytes
    // verbatim so `memory_verify` (H4) can re-derive the signed payload from the row.
    crate::models::write_clock::WriteClock::from_caller(
        crate::models::field_names::CREATED_AT,
        &link.created_at,
    )?;
    if let Some(vf) = link.valid_from.as_deref() {
        crate::models::write_clock::WriteClock::from_caller(
            crate::models::field_names::VALID_FROM,
            vf,
        )?;
    }
    if let Some(vu) = link.valid_until.as_deref() {
        crate::models::write_clock::WriteClock::from_caller(
            crate::models::field_names::VALID_UNTIL,
            vu,
        )?;
    }
    // Preserve peer's `valid_from` byte-identical so `memory_verify`
    // (H4) can re-derive the signed payload from the stored row.
    let valid_from = link.valid_from.clone().unwrap_or_else(|| now.clone());
    let created_at = link.created_at.clone();

    let inserted = conn.execute(
        "INSERT OR IGNORE INTO memory_links \
            (source_id, target_id, relation, created_at, valid_from, valid_until, \
             signature, attest_level, observed_by) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            link.source_id,
            link.target_id,
            link.relation.as_str(),
            created_at,
            valid_from,
            link.valid_until,
            link.signature,
            attest_level,
            link.observed_by,
        ],
    )?;

    // v0.7.0 S4-INFO2 — append a `memory_link.created` row to
    // `signed_events` for inbound replicated links too. The audit
    // ledger should reflect every new link visible locally, not just
    // outbound writes. `payload_hash` binds to the canonical CBOR
    // re-derived from the wire-shape link the peer signed, so an
    // auditor can replay the exact bytes that were verified at
    // ingress.
    //
    // Best-effort: a failure logs a warn but does NOT roll back the
    // link insert (same discipline as the outbound path above and as
    // `invalidate_link`'s emit).
    //
    // Only emit when the INSERT actually wrote a row (idempotent
    // sync replays must not generate duplicate-create events).
    if inserted > 0 {
        let agent_for_event = link
            .observed_by
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        let signable = crate::identity::sign::SignableLink {
            src_id: link.source_id.as_str(),
            dst_id: link.target_id.as_str(),
            relation: link.relation.as_str(),
            observed_by: link.observed_by.as_deref(),
            created_at: Some(created_at.as_str()),
            valid_from: Some(valid_from.as_str()),
            valid_until: link.valid_until.as_deref(),
        };
        match crate::identity::sign::canonical_cbor(&signable) {
            Ok(cbor) => {
                let event = crate::signed_events::SignedEvent {
                    id: uuid::Uuid::new_v4().to_string(),
                    agent_id: agent_for_event,
                    event_type: crate::signed_events::event_types::MEMORY_LINK_CREATED.to_string(),
                    payload_hash: crate::signed_events::payload_hash(&cbor),
                    signature: link.signature.clone(),
                    attest_level: attest_level.to_string(),
                    timestamp: crate::models::write_clock::WriteClock::now()?.canonical(),
                    ..crate::signed_events::SignedEvent::default()
                };
                if let Err(e) = crate::signed_events::append_signed_event(conn, &event) {
                    tracing::warn!(
                        target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                        source_id = %link.source_id,
                        target_id = %link.target_id,
                        relation = %link.relation,
                        "failed to append memory_link.created audit row (inbound): {e}"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                    source_id = %link.source_id,
                    target_id = %link.target_id,
                    relation = %link.relation,
                    "failed to encode canonical CBOR for inbound memory_link.created audit: {e}"
                );
            }
        }
    }

    Ok(())
}

pub fn get_links(conn: &Connection, id: &str) -> Result<Vec<MemoryLink>> {
    // v0.7.0 issue #860 — the `memory_get_links` MCP tool's docstring
    // promises attestation level + temporal-validity columns
    // (`valid_from`, `valid_until`, `observed_by`, `attest_level`) per
    // link. The pre-fix SELECT only pulled 4 columns and hard-coded the
    // optional fields to `None`, so the promised columns never reached
    // the caller. Expand the SELECT to the full row projection that
    // the docs commit to. `signature` is intentionally NOT surfaced —
    // it is the verification surface owned by the `memory_verify` tool
    // (`LinkVerifyRecord` below), not the read-only graph view.
    let mut stmt = conn.prepare(
        "SELECT source_id, target_id, relation, created_at, \
                valid_from, valid_until, observed_by, \
                COALESCE(attest_level, 'unsigned') \
         FROM memory_links \
         WHERE source_id = ?1 OR target_id = ?1",
    )?;
    let rows = stmt.query_map(params![id], |row| {
        let relation_str: String = row.get(2)?;
        Ok(MemoryLink {
            source_id: row.get(0)?,
            target_id: row.get(1)?,
            // v0.7.0 fix campaign R1-M4 — parse the TEXT column into the
            // typed `MemoryLinkRelation` closed set. Unknown values (only
            // possible from pre-CHECK rows or a buggy direct-SQL writer)
            // fall back to the canonical default so the read-side never
            // panics; the SQL CHECK on the write side prevents new bad
            // rows from landing.
            relation: crate::models::MemoryLinkRelation::from_str(&relation_str)
                .unwrap_or_default(),
            created_at: row.get(3)?,
            // v0.7.0 #860 — temporal-validity + attestation columns
            // promised by the `memory_get_links` docstring. `signature`
            // stays `None`: that bytes-on-the-wire surface is the
            // verifier's concern (`LinkVerifyRecord`), and exposing it
            // here would force the JSON response to carry a base64 blob
            // every existing caller would have to ignore.
            signature: None,
            valid_from: row.get::<_, Option<String>>(4)?,
            valid_until: canonical_valid_until_on_read(row.get::<_, Option<String>>(5)?),
            observed_by: row.get::<_, Option<String>>(6)?,
            // #3171 — COALESCE to `unsigned` in the SQL above. `attest_level`
            // is nullable (`memory_links.attest_level TEXT`, no NOT NULL / no
            // DEFAULT) and the field is `skip_serializing_if = "Option::is_none"`,
            // so a NULL row made the key VANISH from the response — while the
            // tool docs promise every link carries an attest_level. A missing
            // trust field is the worst possible ambiguity on a provenance
            // surface, so report the fail-closed value the row actually
            // deserves. Same COALESCE the reflection-export projection uses.
            attest_level: row.get::<_, Option<String>>(7)?,
            // #2215 — the `memory_get_links` graph view is a selective
            // projection (it also leaves `signature` `None`); the lineage
            // cid mirror is not part of its promised shape, so `None`.
            source_cid: None,
            target_cid: None,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

#[allow(dead_code)]
pub fn delete_link(conn: &Connection, source_id: &str, target_id: &str) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let changed = conn.execute(
        "DELETE FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
        params![source_id, target_id],
    )?;
    Ok(changed > 0)
}

/// v0.7 H4 — full row-projection used by the `memory_verify` MCP tool.
///
/// `get_links` (above) was deliberately scoped to the four columns the
/// graph-traversal callers care about; H4 needs the *signed bundle* —
/// the raw signature blob, the agent_id that signed (`observed_by`),
/// and the temporal-validity columns the signature commits to. Splitting
/// it from `get_links` keeps the existing read path's wire shape
/// unchanged (and its column-count tested by callers).
///
/// Returns `Ok(None)` when the row is absent so the caller can shape a
/// "not found" response instead of bubbling up a generic SQL error.
#[derive(Debug, Clone)]
pub struct LinkVerifyRecord {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    pub signature: Option<Vec<u8>>,
    pub observed_by: Option<String>,
    /// #3291 — recorded-at stamp; part of the SignableLink pre-image.
    pub created_at: Option<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    /// Raw column value as stored by H2/H3 (`"unsigned"`, `"self_signed"`,
    /// `"peer_attested"`, or rarely `NULL` for very old rows that
    /// pre-date the H2 `attest_level` column). H4's MCP handler
    /// normalises a `NULL` to the `Unsigned` enum variant.
    pub attest_level: Option<String>,
}

/// Fetch the single link identified by the `(source_id, target_id, relation)`
/// composite primary key — the only unique identifier `memory_links`
/// exposes today.
///
/// Used by the H4 `memory_verify` MCP tool to re-derive the canonical
/// CBOR payload from the stored row before re-checking the signature.
///
/// # Errors
///
/// Bubbles up rusqlite errors. Returns `Ok(None)` when the row is
/// absent — this is the load-bearing distinction `memory_verify` needs
/// to surface a structured "link not found" response to its caller.
pub fn get_link_for_verify(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
) -> Result<Option<LinkVerifyRecord>> {
    let mut stmt = conn.prepare(
        "SELECT source_id, target_id, relation, signature, observed_by, \
                created_at, valid_from, valid_until, attest_level \
         FROM memory_links \
         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
    )?;
    let mut rows = stmt.query(params![source_id, target_id, relation])?;
    if let Some(row) = rows.next()? {
        Ok(Some(LinkVerifyRecord {
            source_id: row.get(0)?,
            target_id: row.get(1)?,
            relation: row.get(2)?,
            signature: row.get::<_, Option<Vec<u8>>>(3)?,
            observed_by: row.get::<_, Option<String>>(4)?,
            created_at: row.get::<_, Option<String>>(5)?,
            valid_from: row.get::<_, Option<String>>(6)?,
            valid_until: row.get::<_, Option<String>>(7)?,
            attest_level: row.get::<_, Option<String>>(8)?,
        }))
    } else {
        Ok(None)
    }
}

// --- Consolidation ---

#[cfg(test)]
mod write_clock_10430_tests {
    use super::*;

    fn fresh_conn(tag: &str) -> (tempfile::TempDir, Connection) {
        let root = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(".local-runs")
            .join("w1-write-clock-10430");
        std::fs::create_dir_all(&root).ok();
        let dir = tempfile::Builder::new()
            .prefix(tag)
            .tempdir_in(&root)
            .expect("tempdir");
        let conn = crate::storage::connection::open(&dir.path().join("db.sqlite")).expect("open");
        for id in ["src-10430", "dst-10430"] {
            let mem = crate::models::Memory {
                id: id.into(),
                namespace: "global".into(),
                title: id.into(),
                content: "body".into(),
                created_at: "2026-07-14T00:00:00+00:00".into(),
                updated_at: "2026-07-14T00:00:00+00:00".into(),
                ..crate::models::Memory::default()
            };
            crate::storage::insert(&conn, &mem).expect("insert endpoint");
        }
        (dir, conn)
    }

    #[test]
    fn signed_link_folds_leap_second_and_refuses_bad_clocks_10430() {
        let (_dir, conn) = fresh_conn("signed-");
        let overlong = "9".repeat(crate::models::write_clock::MAX_CLOCK_TEXT_BYTES + 1);
        for bad in [
            "not-a-timestamp",
            "10000-01-01T00:00:00Z",
            overlong.as_str(),
        ] {
            let err = create_link_signed_with_window(
                &conn,
                "src-10430",
                "dst-10430",
                "related_to",
                None,
                LinkClaimWindow {
                    created_at: Some(bad),
                    valid_from: None,
                    valid_until: None,
                },
            )
            .expect_err("bad created_at must be refused");
            assert!(
                crate::models::write_clock::is_write_clock_refusal_detail(&err.to_string()),
                "unexpected error for {bad}: {err}"
            );
        }

        create_link_signed_with_window(
            &conn,
            "src-10430",
            "dst-10430",
            "related_to",
            None,
            LinkClaimWindow {
                created_at: Some("2016-12-31T23:59:60.123456789Z"),
                valid_from: Some("2016-12-31T23:59:60Z"),
                valid_until: Some("2027-01-01T02:00:00+02:00"),
            },
        )
        .expect("leap second link should fold cleanly");

        let (c, vf, vu): (String, String, Option<String>) = conn
            .query_row(
                "SELECT created_at, valid_from, valid_until FROM memory_links
                 WHERE source_id = 'src-10430' AND target_id = 'dst-10430' AND relation = 'related_to'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("select link");
        assert_eq!(c, "2017-01-01T00:00:00.123456+00:00");
        assert_eq!(vf, "2017-01-01T00:00:00+00:00");
        assert_eq!(vu.as_deref(), Some("2027-01-01T00:00:00+00:00"));
    }

    #[test]
    fn inbound_link_refuses_bad_clocks_and_keeps_valid_legacy_bytes_10430() {
        let (_dir, conn) = fresh_conn("inbound-");
        let base = crate::models::MemoryLink {
            source_id: "src-10430".into(),
            target_id: "dst-10430".into(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: "2026-07-14T00:00:00Z".into(),
            signature: None,
            observed_by: None,
            valid_from: Some("2026-07-14T00:00:00Z".into()),
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };

        let mut bad_vf = base.clone();
        bad_vf.valid_from = Some("not-a-date".into());
        assert!(create_link_inbound(&conn, &bad_vf, "unsigned").is_err());

        let mut bad_vu = base.clone();
        bad_vu.valid_until = Some("9".repeat(65));
        assert!(create_link_inbound(&conn, &bad_vu, "unsigned").is_err());

        let mut bad_ca = base.clone();
        bad_ca.created_at = "garbage".into();
        assert!(create_link_inbound(&conn, &bad_ca, "unsigned").is_err());

        let mut empty_ca = base.clone();
        empty_ca.created_at = String::new();
        assert!(create_link_inbound(&conn, &empty_ca, "unsigned").is_err());

        create_link_inbound(&conn, &base, "unsigned").expect("valid legacy Z bytes allowed");
        let (c, vf): (String, String) = conn
            .query_row(
                "SELECT created_at, valid_from FROM memory_links
                 WHERE source_id = 'src-10430' AND target_id = 'dst-10430' AND relation = 'related_to'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("select inbound link");
        assert_eq!(c, "2026-07-14T00:00:00Z");
        assert_eq!(vf, "2026-07-14T00:00:00Z");
    }

    #[test]
    fn resolve_link_atomic_rolls_back_supersedes_edge_on_demotion_failure_10816() {
        let (_dir, conn) = fresh_conn("resolve-10816-");

        let winner = crate::models::Memory {
            id: "win-10816".into(),
            namespace: "global".into(),
            title: "winner".into(),
            content: "new truth".into(),
            tier: crate::models::Tier::Mid,
            created_at: "2026-07-14T00:00:00+00:00".into(),
            updated_at: "2026-07-14T00:00:00+00:00".into(),
            ..crate::models::Memory::default()
        };
        let loser = crate::models::Memory {
            id: "lose-10816".into(),
            namespace: "global".into(),
            title: "loser".into(),
            content: "old truth".into(),
            tier: crate::models::Tier::Mid,
            priority: 3,
            confidence: 0.9,
            created_at: "2026-07-14T00:00:00+00:00".into(),
            updated_at: "2026-07-14T00:00:00+00:00".into(),
            ..crate::models::Memory::default()
        };
        crate::storage::insert(&conn, &winner).expect("insert winner");
        crate::storage::insert(&conn, &loser).expect("insert loser");

        // Fault injection: abort the loser demotion UPDATE inside the transaction.
        conn.execute_batch(
            "CREATE TRIGGER fail_loser_demote_10816
             BEFORE UPDATE ON memories
             WHEN NEW.id = 'lose-10816'
             BEGIN
                 SELECT RAISE(ABORT, 'injected demotion failure');
             END;",
        )
        .expect("install fault trigger");

        let err = resolve_link_atomic(&conn, "win-10816", "lose-10816", 3600, 86400)
            .expect_err("demotion failure must fail resolve_link_atomic");
        assert!(
            err.to_string().contains("constraint violation"),
            "unexpected error: {err}"
        );

        let edge_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memory_links
                 WHERE source_id = 'win-10816' AND target_id = 'lose-10816'
                   AND relation = 'supersedes'",
                [],
                |r| r.get(0),
            )
            .expect("count edges");
        assert_eq!(
            edge_count, 0,
            "dangling supersedes edge must be rolled back"
        );

        let loser_after = crate::storage::get(&conn, "lose-10816")
            .expect("get loser")
            .expect("loser present");
        assert_eq!(loser_after.priority, 3);
        assert!((loser_after.confidence - 0.9).abs() < 1e-9);

        let winner_after = crate::storage::get(&conn, "win-10816")
            .expect("get winner")
            .expect("winner present");
        assert_eq!(winner_after.access_count, 0);

        // Drop the trigger and prove the happy path commits all three mutations.
        conn.execute_batch("DROP TRIGGER fail_loser_demote_10816;")
            .expect("drop trigger");
        resolve_link_atomic(&conn, "win-10816", "lose-10816", 3600, 86400)
            .expect("atomic resolve succeeds");

        let edge_count_ok: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memory_links
                 WHERE source_id = 'win-10816' AND target_id = 'lose-10816'
                   AND relation = 'supersedes'",
                [],
                |r| r.get(0),
            )
            .expect("count edges after ok");
        assert_eq!(edge_count_ok, 1);

        let loser_demoted = crate::storage::get(&conn, "lose-10816")
            .expect("get loser")
            .expect("loser present");
        assert_eq!(loser_demoted.priority, 1);
        assert!((loser_demoted.confidence - 0.1).abs() < 1e-9);

        let winner_touched = crate::storage::get(&conn, "win-10816")
            .expect("get winner")
            .expect("winner present");
        assert_eq!(winner_touched.access_count, 1);
    }
}
