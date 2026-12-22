// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #3192 — destroy the per-record envelope key for one crypto-erasable row.
/// `$3` binds [`crate::encryption::crypto_erasable_envelope_version_codes`]
/// (`0x03` and `0x05`, #8278 R16), the codes of
/// `crate::encryption::CRYPTO_ERASABLE_ENVELOPE_VERSIONS`, the SSOT the
/// SQLite twin also reads.
pub(super) const SQL_CRYPTO_ERASE_ENVELOPE_BY_ID: &str = "UPDATE memories SET encrypted_envelope = $2 \
     WHERE id = $1 AND encrypted_envelope IS NOT NULL \
       AND get_byte(encrypted_envelope, 0) = ANY($3::int[]) \
     RETURNING id";

/// Caller-supplied IDENTITY-ONLY fields for
/// [`pg_append_revision_leaf_in_tx`]. Bundled in a struct (like
/// [`PgSignedEventInsert`]) so the helper stays under the
/// `clippy::too_many_arguments` ceiling. NEVER carries content.
///
/// v0.9.0 G6 step 1 (#1823): defined + wired to the table but NOT yet
/// called from a mutation path — that is step 2+.
#[allow(dead_code)]
pub(super) struct PgRevisionLeafInsert<'a> {
    pub(super) id: &'a str,
    pub(super) memory_id: &'a str,
    pub(super) kind: ai_memory_security::revisions::RecordKind,
    pub(super) prior_version: Option<i64>,
    pub(super) namespace: &'a str,
    pub(super) agent_id: Option<&'a str>,
    pub(super) created_at: &'a str,
    pub(super) signature: Option<&'a [u8]>,
}

/// v0.9.0 G6 (#1823) — postgres twin of
/// [`crate::revisions::append_revision_leaf`]. Computes the
/// `memory_revisions` chain head and INSERTs ONE signed identity-only leaf
/// against a caller-owned transaction, so the leaf lands in the SAME
/// transaction as the data mutation it records (the chain never lags the
/// data; a rollback discards both). Mirrors
/// [`pg_append_signed_event_with_chain_in_tx`]. The caller owns
/// BEGIN/COMMIT.
///
/// STEP 1 (foundation): defined but NOT yet called from a mutation path —
/// site conversion is step 2+.
#[allow(dead_code)]
pub(super) async fn pg_append_revision_leaf_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: PgRevisionLeafInsert<'_>,
) -> Result<(), sqlx::Error> {
    // v1.0.0 #3527 — the `memory_revisions` chain allocates its `sequence`
    // with the SAME read-then-insert shape as the `signed_events` chain and is
    // protected by the SAME kind of UNIQUE index
    // (`memory_revisions_sequence_idx`), so it carried the identical
    // lost-update race. It therefore runs through the identical funnel: one
    // attempt = one fresh head read + one arbiter-scoped INSERT, and a lost
    // race re-derives rather than replays. A duplicate leaf `id` stays
    // permanent (primary key, not the arbiter).
    chain_append::append_revision_leaf_row(tx, row).await
}

/// #3290 — postgres twin of the sqlite [`crate::storage::sever_namespace_standards`]:
/// SEVER (`standard_id = NULL`) every `namespace_meta` binding that points at
/// the memory `id` being reaped/archived, and emit the SAME governance-visible
/// evidence the sqlite funnel does — a `TRACE_TARGET_STANDARD_SEVERED` WARN and
/// a signed `SUBSTRATE_NAMESPACE_STANDARD_SEVERED` audit-chain event.
///
/// Before #3290 both postgres sever sites (`pg_hard_delete_in_tx` and the
/// `archive_by_ids` per-batch loop) ran a bare UPDATE with NO pre-read, NO WARN,
/// and NO signed event, so a governance-significant sever left no operator
/// signal and no tamper-evident record on a pg deployment — a silent parity gap
/// with the sqlite twin.
///
/// Semantics mirror the sqlite twin exactly:
/// - the affected namespaces are read BEFORE the UPDATE (afterwards the
///   `standard_id = $1` predicate matches nothing);
/// - when nothing points here it is a pure no-op — no UPDATE, no WARN, no event
///   — byte-identical to the pre-#2503 delete-of-a-non-standard-memory;
/// - the payload is hashed from the SHARED
///   [`crate::storage::namespace_standard_severed_signable_bytes`] so the event
///   verifies identically to a sqlite-emitted one, and it is composed through
///   the SAME [`crate::signed_events::SignedEvent::with_daemon_signature`] +
///   chain-append path every other pg audit event uses (no re-implemented
///   signing).
///
/// Runs INSIDE the caller's transaction so the sever, its audit event, and the
/// reap/archive it accompanies commit or roll back atomically. Unlike the
/// sqlite twin — where a best-effort swallow is safe because sqlite leaves the
/// connection usable after a failed statement — the append propagates here: a
/// failed statement poisons a postgres transaction (25P02), so swallowing would
/// only fail the tx's next statement or its commit anyway. Propagating is
/// fail-closed (the reap will not commit without its tamper-evident record) and
/// matches the established pg convention in `pg_tombstone_and_erase_in_tx`. The
/// WARN is logged before the append, so the operator signal survives even when
/// the append aborts the tx. Returns the UPDATE's `rows_affected`.
pub(super) async fn pg_sever_namespace_standards_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
) -> Result<
    (
        u64,
        ai_memory_security::governance::audit::PendingAuditAnchor,
    ),
    sqlx::Error,
> {
    // Name the affected namespaces BEFORE the UPDATE — afterwards the
    // `standard_id = $1` predicate matches nothing and the evidence is gone.
    let severed: Vec<String> = sqlx::query_scalar(SQL_SELECT_NAMESPACES_BY_STANDARD_ID)
        .bind(id)
        .fetch_all(&mut **tx)
        .await?;
    if severed.is_empty() {
        // The overwhelmingly common case: the reaped memory is nobody's
        // standard. Byte-identical to the pre-#2503 no-op DELETE — no UPDATE,
        // no WARN, no signed event, no extra write.
        return Ok((
            0,
            ai_memory_security::governance::audit::PendingAuditAnchor::none(),
        ));
    }
    let now = chrono::Utc::now();
    let now_str = now.to_rfc3339();
    let changed = sqlx::query(SQL_SEVER_NAMESPACE_META_BY_STANDARD_ID)
        .bind(id)
        .execute(&mut **tx)
        .await?
        .rows_affected();

    tracing::warn!(
        target: ai_memory_core::models::vocab::TRACE_TARGET_STANDARD_SEVERED,
        standard_id = %id,
        namespaces = %severed.join(","),
        count = changed,
        "reaping this memory SEVERED the governance-standard binding of the \
         listed namespace(s); their policy is unrecoverable and they now \
         resolve to the severed floor (write/promote/delete >= owner) instead \
         of allow-on-silence. Re-point with `memory_namespace_set_standard`, \
         or clear deliberately with `memory_namespace_clear_standard`."
    );

    // Signed, tamper-evident audit row. The payload is the SHARED canonical
    // bytes (sorted namespaces) so a pg-emitted event hashes identically to a
    // sqlite-emitted one, and it is composed through the same daemon-signature
    // + chain-append path every other pg audit event uses.
    let signable = ai_memory_core::models::sal_pure::namespace_standard_severed_signable_bytes(
        id, &severed, &now_str,
    );
    let payload_hash = ai_memory_security::signed_events::payload_hash(&signable);
    let event = ai_memory_security::signed_events::with_daemon_signature(
        payload_hash,
        ai_memory_security::identity::sentinels::DAEMON_PRINCIPAL.to_string(),
        ai_memory_security::signed_events::event_types::SUBSTRATE_NAMESPACE_STANDARD_SEVERED
            .to_string(),
        now_str,
        None,
    );
    // #7241 - the caller emits the anchor after its COMMIT.
    let anchor = pg_append_signed_event_with_chain_in_tx(
        tx,
        PgSignedEventInsert {
            id: &event.id,
            agent_id: &event.agent_id,
            event_type: &event.event_type,
            payload_hash: &event.payload_hash,
            signature: event.signature.as_deref(),
            attest_level: &event.attest_level,
            timestamp: now,
            cause_hash: None,
        },
    )
    .await?;
    Ok((changed, anchor))
}

/// #3192 — sqlite [`crate::storage::evict_tombstone_and_erase`] /
/// `delete_inner` parity: namespace-meta SEVER + forget-tombstone +
/// crypto-erase + optional G6 TOMBSTONE leaf + DELETE, inside the
/// caller's transaction. Shared by [`PostgresStore::delete`] and
/// [`PostgresStore::apply_remote_deletion`] so the two funnels cannot
/// drift (the #2493 class). Returns `rows_affected` of the DELETE.
pub(super) async fn pg_hard_delete_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
) -> Result<
    (
        u64,
        ai_memory_security::governance::audit::PendingAuditAnchor,
    ),
    sqlx::Error,
> {
    // #1642 / #2493 / #2503 / #3272 C-1 — SEVER `namespace_meta`
    // UNCONDITIONALLY, BEFORE (and regardless of) the row-existence probe. An
    // inbound federated `deletions[]` (via `apply_remote_deletion`) naming an
    // id whose live row is already gone locally but whose
    // `namespace_meta.standard_id` still dangles at it (#1642) MUST reach the
    // #2503 severed floor, or `resolve_governance_policy` reads
    // allow-on-silence instead. The sever is an idempotent no-op when nothing
    // points here, so it never fabricates state for a delete that did not
    // happen — ONLY the forget-tombstone / crypto-erase below stays gated on
    // the row existing (a missing row writes no forget-tombstone: no namespace
    // to bind here; the federated `apply_remote_deletion` lane records the
    // unheld id itself, #8744).
    // Pre-#3253 this sever ran pool-direct before the existence check; #3253
    // regressed it behind the leaf probe, contradicting the contract
    // `apply_remote_deletion` still documents — the #3272 audit reinstates it.
    //
    // #3290 — route through the shared helper so this reap funnel emits the
    // WARN + signed `SUBSTRATE_NAMESPACE_STANDARD_SEVERED` event, at parity with
    // the sqlite `sever_namespace_standards` twin (previously a bare, silent
    // UPDATE).
    // #7241 - both audit anchors are returned for emission after the COMMIT.
    let (_, sever_anchor) = pg_sever_namespace_standards_in_tx(tx, id).await?;
    let leaf = pg_tombstone_and_erase_in_tx(tx, id).await?;
    let Some((ref ns, ver, erase_anchor)) = leaf else {
        return Ok((0, sever_anchor));
    };
    // No-op when the append-only spine is OFF (the helper itself gates).
    pg_emit_revision_leaf_if_enabled(
        tx,
        id,
        ai_memory_security::revisions::RecordKind::Tombstone,
        Some(ver),
        ns,
        None,
        &chrono::Utc::now().to_rfc3339(),
    )
    .await?;
    let rows = sqlx::query(SQL_DELETE_MEMORY_BY_ID)
        .bind(id)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    Ok((rows, sever_anchor.merge(erase_anchor)))
}

/// #3192 — sqlite `tombstone_and_erase` parity for one live row: crypto-erase
/// the per-record envelope (when 0x03 or 0x05, the SSOT
/// `crate::encryption::CRYPTO_ERASABLE_ENVELOPE_VERSIONS`), INSERT the forget tombstone, scrub
/// `cid_genesis`, purge DLQ/dedup remanence, emit the signed erasure
/// attestation. Returns `Some((namespace, version))` when the row existed
/// (so the caller can emit the G6 leaf); `None` when already gone.
pub(super) async fn pg_tombstone_and_erase_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
) -> Result<
    Option<(
        String,
        i64,
        ai_memory_security::governance::audit::PendingAuditAnchor,
    )>,
    sqlx::Error,
> {
    // v1.0.0 #4029 — the erasure side of the admission protocol, taken
    // BEFORE the row is read.
    tombstone_serial_4029::lock_erasure(tx, std::slice::from_ref(&id.to_owned())).await?;
    let row: Option<(String, i64, Option<String>)> =
        sqlx::query_as(SQL_SELECT_NS_VERSION_AGENT_BY_ID)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some((ns, ver, agent_id)) = row else {
        return Ok(None);
    };
    let now = chrono::Utc::now();
    let now_str = now.to_rfc3339();

    let erased: Option<(String,)> = sqlx::query_as(SQL_CRYPTO_ERASE_ENVELOPE_BY_ID)
        .bind(id)
        .bind(ai_memory_security::encryption::crypto_erase_marker())
        .bind(ai_memory_security::encryption::crypto_erasable_envelope_version_codes())
        .fetch_optional(&mut **tx)
        .await?;
    sqlx::query(SQL_SCRUB_CID_GENESIS_BY_ID)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    // #3286 — DLQ/dedup remanence purge via the shared SSOT so every
    // hard-delete funnel (delete here, evict, forget) purges identically.
    let purge_victim = [id.to_owned()];
    pg_purge_dlq_dedup_in_tx(tx, &purge_victim).await?;

    let signable =
        ai_memory_core::models::sal_pure::forget_tombstone_signing_body(id, &ns, &now_str);
    let signature: Option<Vec<u8>> = ai_memory_security::governance::daemon_signer::sign(
        ai_memory_security::governance::daemon_signer::DaemonDomain::Tombstone,
        &signable,
    )
    .map(|(s, _)| s);
    sqlx::query(SQL_INSERT_FORGET_TOMBSTONE)
        .bind(id)
        .bind(&ns)
        .bind(&now_str)
        .bind(&agent_id)
        .bind(&signature)
        .execute(&mut **tx)
        .await?;

    let kind = if erased.is_some() {
        ai_memory_sal::sal_types::ErasureKind::KeyDestroyed
    } else {
        ai_memory_sal::sal_types::ErasureKind::RowDeletedTombstoned
    };
    let actor = agent_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(ai_memory_core::models::vocab::CRYPTO_ERASE_ACTOR_DELETE);
    let erase_signable =
        ai_memory_sal::sal_types::crypto_erase_signable_bytes(id, kind, actor, &now_str);
    let ph = ai_memory_security::signed_events::payload_hash(&erase_signable);
    let event = ai_memory_security::signed_events::with_daemon_signature(
        ph,
        actor.to_string(),
        ai_memory_security::signed_events::event_types::SUBSTRATE_CRYPTO_ERASE.to_string(),
        now_str.clone(),
        None,
    );
    // #7241 - the caller emits the anchor after its COMMIT.
    let anchor = pg_append_signed_event_with_chain_in_tx(
        tx,
        PgSignedEventInsert {
            id: &event.id,
            agent_id: &event.agent_id,
            event_type: &event.event_type,
            payload_hash: &event.payload_hash,
            signature: event.signature.as_deref(),
            attest_level: &event.attest_level,
            timestamp: now,
            cause_hash: None,
        },
    )
    .await?;
    Ok(Some((ns, ver, anchor)))
}

/// #3286 — purge the two NON-cascaded crypto-erase remanence tables
/// (`federation_push_dlq` cleartext + `transcript_line_dedup` content-hash
/// oracle) for `ids`, inside the caller's transaction. The SINGLE SSOT every
/// postgres hard-delete funnel routes through — `pg_tombstone_and_erase_in_tx`
/// (the `delete` / `apply_remote_deletion` primitive),
/// [`crate::store::postgres_parity::evict_tombstone_and_erase_in_tx`]
/// (TTL/byte-cap eviction), and the `forget`-by-pattern reap — so no funnel
/// can leave the remanence behind after a "crypto-erase" (#3286: eviction
/// previously did). Empty slice is a no-op.
///
/// # Errors
///
/// Propagates the DELETE error.
pub(crate) async fn pg_purge_dlq_dedup_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ids: &[String],
) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(SQL_DELETE_DLQ_BY_MEMORY_IDS)
        .bind(ids)
        .execute(&mut **tx)
        .await?;
    sqlx::query(SQL_DELETE_DEDUP_BY_MEMORY_IDS)
        .bind(ids)
        .execute(&mut **tx)
        .await?;
    // #8487 — the notify idempotency row names the erased inbox row and its
    // content digest: same remanence class.
    sqlx::query(SQL_DELETE_NOTIFY_DEDUP_BY_MEMORY_IDS)
        .bind(ids)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// v0.9.0 G6 (#1823) STEP 2 — the gated postgres convenience used by every
/// sanctioned mutation primitive (the async twin of
/// [`crate::revisions::emit_revision_leaf_if_enabled`]). When the
/// append-only spine is OFF (the default) this is a NO-OP, so the legacy
/// mutation path stays BYTE-IDENTICAL. When ON it signs the identity-only
/// bytes with the daemon audit key and appends ONE leaf in the caller's
/// transaction via [`pg_append_revision_leaf_in_tx`].
///
/// The caller owns BEGIN/COMMIT and MUST emit the leaf in the SAME tx as
/// the mutation it records (capture-then-compact for a delete; alongside
/// the in-place UPDATE for a COW supersede). Content is NEVER carried.
pub(super) async fn pg_emit_revision_leaf_if_enabled(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    memory_id: &str,
    kind: ai_memory_security::revisions::RecordKind,
    prior_version: Option<i64>,
    namespace: &str,
    agent_id: Option<&str>,
    created_at: &str,
) -> Result<(), sqlx::Error> {
    if !ai_memory_security::config::append_only_enabled() {
        return Ok(());
    }
    let signable = ai_memory_security::revisions::revision_leaf_signing_body(
        memory_id,
        kind,
        prior_version,
        namespace,
        agent_id,
        created_at,
    );
    let signature = ai_memory_security::governance::daemon_signer::sign(
        ai_memory_security::governance::daemon_signer::DaemonDomain::RevisionLeaf,
        &signable,
    )
    .map(|(sig, _)| sig);
    let id = uuid::Uuid::new_v4().to_string();
    pg_append_revision_leaf_in_tx(
        tx,
        PgRevisionLeafInsert {
            id: &id,
            memory_id,
            kind,
            prior_version,
            namespace,
            agent_id,
            created_at,
            signature: signature.as_deref(),
        },
    )
    .await
}
