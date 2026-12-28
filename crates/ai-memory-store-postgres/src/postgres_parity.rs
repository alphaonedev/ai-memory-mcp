// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres twins of sqlite-SSOT storage invariants (SAL parity cluster
//! #3174 / #3175 / #3177 / #3180).
//!
//! # Why a sibling module
//!
//! `src/store/postgres.rs` is ~34.5k lines and sits against its QUAL-10
//! module-size ceiling. Every helper here is a *free* function over a
//! `PgPool` / `Transaction`, so it needs nothing from `PostgresStore`'s
//! private state and can live outside that file. The four helpers are the
//! backend twins of storage-layer functions that the postgres adapter had
//! never grown:
//!
//! * [`export_memories_keyset`] — the uncapped admin-export reader
//!   (`crate::storage::export_all` twin) that #3174 needed because the
//!   pg export delegated to `list`, whose `LIST_MAX_LIMIT` clamp silently
//!   truncated a "complete" backup bundle at 1000 rows.
//! * [`evict_tombstone_and_erase_in_tx`] —
//!   [`crate::storage::evict_tombstone_and_erase`] twin (#3177): the
//!   mandatory forget-tombstone + crypto-erase that a TTL/byte-cap
//!   HARD eviction must leave behind so a federated peer cannot resurrect
//!   the evicted row via LWW.
//! * [`archive_links_for_memory_in_tx`] —
//!   `crate::storage::archive_links_for_memory` twin (#3177): the edge
//!   snapshot an ARCHIVING eviction must take before the cascade delete.
//! * [`emit_pending_action_event_in_tx`] —
//!   `crate::storage::emit_pending_action_event` twin (#3180 / #3175): the
//!   governance-decision audit row, with a **byte-identical** canonical
//!   CBOR payload so the two backends commit the same `payload_hash` for
//!   the same decision.

use std::collections::{HashSet, VecDeque};

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};

use crate::postgres::{
    MEMORY_READ_COLUMNS, PgSignedEventInsert, READ_ATTEST_LEVEL, READ_CREATED_AT, READ_TARGET_ID,
    pg_append_signed_event_with_chain_in_tx, pg_purge_dlq_dedup_in_tx, to_store_err,
};
use ai_memory_core::models::{Memory, MemoryKind, MemoryLinkRelation, field_names};
use ai_memory_sal::sal_transcript::{Transcript, ZSTD_LEVEL, zstd_compress, zstd_decompress};
use ai_memory_sal::{
    BoxBackendError, CallerContext, OutboundReflectsOn, ReflectionExportBundle,
    ReplayTranscriptEntry, StoreError, StoreResult,
};

type PgTx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

/// Rows fetched per keyset page by [`export_memories_keyset`]. Equal to
/// [`crate::storage::LIST_MAX_LIMIT`] so one page is exactly the window the
/// tenant `list` surface would have returned — the page size is a *pacing*
/// knob (bounded memory + bounded statement time per round-trip), never a
/// cap: the walk continues until the corpus is exhausted.
fn export_page_rows() -> i64 {
    i64::try_from(ai_memory_core::models::vocab::LIST_MAX_LIMIT).unwrap_or(1_000)
}

/// #3174 — clamp a caller-supplied page limit to
/// [`crate::storage::LIST_MAX_LIMIT`] and **say so** when the clamp actually
/// bites.
///
/// The cap itself is the tenant-facing page cap and stays: raising it would
/// widen every tenant read. What #3174 established is that applying it in
/// SILENCE is the defect — an internal caller that asked for 100_000 rows (the
/// admin export) or 10_000 (the entity-register scan) got a truncated result
/// set with no error, no warning and no truncation flag, so a PARTIAL answer
/// was indistinguishable from a COMPLETE one and shipped as a backup. A caller
/// that genuinely needs the whole set must page (see
/// [`export_memories_keyset`] for the pattern); this WARN is how the next such
/// caller finds out before it ships a lossy read.
///
/// `fallback` is the surface's own documented fallback for the (unreachable in
/// practice — the clamp bounds the value to `LIST_MAX_LIMIT`) `usize -> i64`
/// conversion failure, kept per-surface so this refactor changes no behaviour
/// beyond adding the WARN.
pub(crate) fn clamp_caller_limit(surface: &str, requested: usize, fallback: i64) -> i64 {
    if requested > ai_memory_core::models::vocab::LIST_MAX_LIMIT {
        tracing::warn!(
            surface,
            requested,
            cap = ai_memory_core::models::vocab::LIST_MAX_LIMIT,
            "caller limit clamped to LIST_MAX_LIMIT — this result set is TRUNCATED, not complete; page for the full set"
        );
    }
    i64::try_from(requested.clamp(1, ai_memory_core::models::vocab::LIST_MAX_LIMIT))
        .unwrap_or(fallback)
}

/// #3174 — UNCAPPED keyset-paged read of the exportable corpus.
///
/// Postgres twin of the sqlite `crate::storage::export_all`
/// (`SELECT * … ORDER BY created_at ASC`, no LIMIT). Applies the SAME two
/// egress predicates as the sqlite reference — the expiry filter and the
/// #1948 fail-closed [`crate::models::lifecycle_visible_clause`]
/// allow-list — and NO visibility filter, matching the admin-export
/// contract (`export_memories` is reachable only from the `require_admin`
/// HTTP route).
///
/// # Why keyset, not OFFSET
///
/// `LIMIT/OFFSET` paging over a moving corpus skips and duplicates rows
/// (a concurrent insert before the cursor shifts every later page). The
/// `(created_at, id)` keyset cursor is a strict total order — `id` is the
/// `TEXT PRIMARY KEY`, so the pair is unique and the walk terminates —
/// and each page resumes exactly after the previous page's last row.
/// `id COLLATE "C"` pins the tiebreak to byte order so the cursor
/// comparison and the `ORDER BY` agree under any server collation (the
/// #1724 lesson: a non-"C" collation makes byte-range predicates drop
/// rows).
///
/// `map_row` is passed as a function pointer so the caller supplies the
/// adapter's own row projection without this module needing access to
/// `PostgresStore`'s private associated functions.
///
/// # Errors
///
/// Propagates the page-query error and any error `map_row` returns.
pub(crate) async fn export_memories_keyset(
    pool: &sqlx::PgPool,
    map_row: fn(&sqlx::postgres::PgRow) -> StoreResult<Option<Memory>>,
) -> StoreResult<Vec<Memory>> {
    let sql = format!(
        "SELECT {cols} FROM memories \
         WHERE (expires_at IS NULL OR expires_at > $4) \
           AND ($1::timestamptz IS NULL \
                OR created_at > $1 \
                OR (created_at = $1 AND id COLLATE \"C\" > $2::text)) \
           {lifecycle_vis} \
         ORDER BY created_at ASC, id COLLATE \"C\" ASC \
         LIMIT $3",
        cols = MEMORY_READ_COLUMNS,
        lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause(""),
    );
    // The expiry cutoff is captured ONCE and bound to every page, never
    // re-evaluated as `NOW()` per statement. The sqlite reference takes its
    // `now` once for a single one-shot query; a multi-statement walk that let
    // the cutoff drift would apply a DIFFERENT retention boundary to page 1
    // than to page 40, so a row that expired mid-walk would vanish from a
    // bundle whose earlier pages were read under a boundary that included it.
    // One cutoff for the whole walk keeps the bundle internally consistent.
    let as_of = chrono::Utc::now();
    let page_rows = export_page_rows();
    let mut out: Vec<Memory> = Vec::new();
    let mut cursor: Option<(chrono::DateTime<chrono::Utc>, String)> = None;
    let mut skipped = 0_usize;
    let mut guard = ai_memory_security::export_sealed::SealedRowGuard::new(
        ai_memory_security::export_sealed::tables::MEMORIES,
    );
    loop {
        let rows = sqlx::query(&sql)
            .bind(cursor.as_ref().map(|(ts, _)| *ts))
            .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
            .bind(page_rows)
            .bind(as_of)
            .fetch_all(pool)
            .await
            .map_err(|e| to_store_err("export_memories keyset page", e))?;
        let Some(last) = rows.last() else {
            break;
        };
        // Advance the cursor from the RAW last row BEFORE projection: a row
        // the projection skips (undecryptable under the #2383 discovery-scan
        // policy) must still move the cursor, or the walk would re-fetch the
        // same page forever.
        let last_created: chrono::DateTime<chrono::Utc> = last
            .try_get(ai_memory_core::models::field_names::CREATED_AT)
            .map_err(|e| to_store_err("export_memories cursor created_at", e))?;
        let last_id: String = last
            .try_get("id")
            .map_err(|e| to_store_err("export_memories cursor id", e))?;
        cursor = Some((last_created, last_id));
        let page_len = rows.len();
        for r in &rows {
            // #10033 — classify from the envelope column BEFORE the
            // projection decrypts: a sealed row refuses the export.
            let Some(row) = guard.take(classify_pg_row(r, map_row)?) else {
                continue;
            };
            match row {
                Some(m) => out.push(m),
                None => skipped += 1,
            }
        }
        if i64::try_from(page_len).unwrap_or(i64::MAX) < page_rows {
            break;
        }
    }
    guard.finish().map_err(StoreError::SealedExportRefused)?;
    if skipped > 0 {
        // Honesty over silence: the bundle is INCOMPLETE by exactly this many
        // rows. The projection's skip-row policy is deliberate (one
        // undecryptable row must not deny the whole scan), but an export that
        // drops rows without saying so is the #3174 defect class.
        tracing::warn!(
            skipped,
            exported = out.len(),
            "export_memories: skipped undecryptable rows — the bundle is NOT the full corpus"
        );
    }
    Ok(out)
}

/// Visibility probe over non-sealed PostgreSQL columns (`id`, `namespace`,
/// `metadata`, `lifecycle_state`) BEFORE inspecting `encrypted_envelope` or
/// running any decryption (#10142, parity with SQLite
/// `classify_visible_sealed_state` / #10064). Unparsable metadata fails closed.
fn is_pg_reflection_member_visible(
    row: &sqlx::postgres::PgRow,
    ctx: &CallerContext,
) -> StoreResult<bool> {
    let row_id: String = row
        .try_get("id")
        .map_err(|e| to_store_err("reflection export id", e))?;
    let namespace: String = row
        .try_get("namespace")
        .map_err(|e| to_store_err("reflection export namespace", e))?;
    let Ok(metadata) = row.try_get::<serde_json::Value, _>("metadata") else {
        return Ok(false);
    };
    let lifecycle_state = row
        .try_get::<String, _>(field_names::LIFECYCLE_STATE)
        .ok()
        .and_then(|s| ai_memory_core::models::LifecycleState::from_str(&s))
        .unwrap_or_default();
    let probe = Memory {
        id: row_id,
        namespace,
        metadata,
        lifecycle_state,
        ..Default::default()
    };
    let read_caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal());
    Ok(probe.lifecycle_state.is_recall_visible()
        && ai_memory_core::visibility::is_readable_on_query(&probe, read_caller, None))
}

/// Classify and project ONE PostgreSQL reflection member inside the caller's
/// `REPEATABLE READ, READ ONLY` transaction: checks visibility first (hidden
/// plain OR sealed rows return `StoreError::NotFound` keyed to `reflection_id`,
/// preventing any sealed-or-not oracle), then classifies `encrypted_envelope`
/// BEFORE projection (`classify_pg_row`) so a visible sealed row refuses with
/// `StoreError::SealedExportRefused` without ever decrypting (#10142).
async fn read_unsealed_pg_reflection_member(
    tx: &mut PgTx<'_>,
    select_sql: &str,
    member_id: &str,
    reflection_id: &str,
    ctx: &CallerContext,
    map_row: fn(&sqlx::postgres::PgRow) -> StoreResult<Memory>,
) -> StoreResult<Memory> {
    let Some(row) = sqlx::query(select_sql)
        .bind(member_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("reflection export member", e))?
    else {
        return Err(StoreError::NotFound {
            id: reflection_id.to_string(),
        });
    };
    if !is_pg_reflection_member_visible(&row, ctx)? {
        return Err(StoreError::NotFound {
            id: reflection_id.to_string(),
        });
    }
    let mem = match classify_pg_row(&row, map_row)? {
        ai_memory_security::export_sealed::ExportRow::Sealed { id } => {
            return Err(StoreError::SealedExportRefused(
                ai_memory_security::export_sealed::SealedExportRefused {
                    table: ai_memory_security::export_sealed::tables::MEMORIES,
                    count: 1,
                    first_id: id,
                },
            ));
        }
        ai_memory_security::export_sealed::ExportRow::Plain(mem) => mem,
    };
    if mem.id != member_id {
        return Err(StoreError::InvalidInput {
            detail: format!(
                "reflection export row identity mismatch: requested {member_id}, got {}",
                mem.id
            ),
        });
    }
    Ok(mem)
}

/// #10142 — PostgreSQL twin of `export_reflection::load_reflection_bundle_sqlite`.
///
/// Runs inside ONE `REPEATABLE READ, READ ONLY` transaction so the reflection
/// row, its outbound `reflects_on` edges, and every referenced source row are
/// read from a single frozen MVCC snapshot with zero possibility of writes or
/// mid-walk seal skew. Visible sealed reflections or sources refuse with
/// [`StoreError::SealedExportRefused`] BEFORE any decryption; hidden sealed
/// rows return [`StoreError::NotFound`] keyed to `memory_id`.
pub(crate) async fn load_reflection_for_export(
    pool: &PgPool,
    ctx: &CallerContext,
    memory_id: &str,
    map_row: fn(&sqlx::postgres::PgRow) -> StoreResult<Memory>,
) -> StoreResult<ReflectionExportBundle> {
    let select_sql = format!("SELECT {MEMORY_READ_COLUMNS} FROM memories WHERE id = $1");
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| to_store_err("begin reflection export tx", e))?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("set reflection export isolation", e))?;

    let reflection = read_unsealed_pg_reflection_member(
        &mut tx,
        &select_sql,
        memory_id,
        memory_id,
        ctx,
        map_row,
    )
    .await?;
    if !matches!(reflection.memory_kind, MemoryKind::Reflection) {
        const NOT_A_REFLECTION_PREFIX: &str = "memory is not a reflection: ";
        return Err(StoreError::InvalidInput {
            detail: format!("{NOT_A_REFLECTION_PREFIX}{memory_id}"),
        });
    }

    let unsigned = ai_memory_core::models::AttestLevel::Unsigned.as_str();
    let edge_rows = sqlx::query(
        "SELECT target_id, COALESCE(attest_level, $3) AS attest_level, created_at \
         FROM memory_links \
         WHERE source_id = $1 AND relation = $2 \
         ORDER BY created_at ASC",
    )
    .bind(memory_id)
    .bind(MemoryLinkRelation::ReflectsOn.as_str())
    .bind(unsigned)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| to_store_err("reflection export edges", e))?;

    let mut edges = Vec::with_capacity(edge_rows.len());
    for row in edge_rows {
        let created_at: DateTime<Utc> = row
            .try_get(field_names::CREATED_AT)
            .map_err(|e| to_store_err(READ_CREATED_AT, e))?;
        edges.push(OutboundReflectsOn {
            target_id: row
                .try_get("target_id")
                .map_err(|e| to_store_err(READ_TARGET_ID, e))?,
            attest_level: row
                .try_get(field_names::ATTEST_LEVEL)
                .map_err(|e| to_store_err(READ_ATTEST_LEVEL, e))?,
            created_at: ai_memory_core::validate::render_canonical_utc(created_at),
        });
    }

    for edge in &edges {
        let _verified_source = read_unsealed_pg_reflection_member(
            &mut tx,
            &select_sql,
            &edge.target_id,
            memory_id,
            ctx,
            map_row,
        )
        .await?;
    }

    tx.commit()
        .await
        .map_err(|e| to_store_err("commit reflection export tx", e))?;
    Ok(ReflectionExportBundle { reflection, edges })
}

/// #3177 / #1956 [R56] — postgres twin of
/// [`crate::storage::evict_tombstone_and_erase`].
///
/// Runs INSIDE the caller's transaction, BEFORE the eviction `DELETE`, so
/// the erase + attestation + tombstone + delete commit or roll back as one
/// unit. For each victim it:
///
/// 1. **crypto-erases** the per-record envelope key of every envelope whose
///    version is in `crate::encryption::CRYPTO_ERASABLE_ENVELOPE_VERSIONS`
///    (`0x03` and `0x05` today, #8278), making the ciphertext unrecoverable
///    even by a holder of the master KEK or the namespace scope key. Legacy
///    `0x02` per-agent rows have no per-record key — the honest limit,
///    recorded as `RowDeletedTombstoned` rather than `KeyDestroyed`.
/// 2. **scrubs the `cid_genesis` pre-image** (erasure invariant parity with
///    `forget`).
/// 2b. #3286 — **purges the non-cascaded remanence** (`federation_push_dlq`
///    cleartext + `transcript_line_dedup` content-hash oracle) via the shared
///    [`crate::store::postgres::pg_purge_dlq_dedup_in_tx`] SSOT, so an evicted
///    encrypted row keeps neither oracle after crypto-erase (parity with the
///    `delete` / `forget` funnels, which already purged).
/// 3. appends a signed `substrate.crypto_erase` **erasure attestation**
///    committing `{id, erasure-kind, actor, timestamp}`.
/// 4. inserts the mandatory signed **forget tombstone** — the federation
///    resurrection guard. Without it, `apply_remote_memory` on this node
///    accepts a peer's copy of the evicted row back via LWW while the
///    sqlite twin refuses it.
///
/// Deliberately **ungated** by `append_only_enabled()`: the revision leaf
/// is an optional ledger, the tombstone + erase is the retention contract.
/// The sqlite twin is likewise unconditional.
///
/// `victims` is `(id, namespace, metadata.agent_id)`; an empty slice is a
/// no-op. Idempotent — the tombstone insert is `ON CONFLICT DO NOTHING`.
///
/// # Errors
///
/// Propagates the crypto-erase / scrub / attestation-append / tombstone
/// insert error.
pub(crate) async fn evict_tombstone_and_erase_in_tx(
    tx: &mut PgTx<'_>,
    victims: &[(String, String, Option<String>)],
    now: chrono::DateTime<chrono::Utc>,
) -> StoreResult<ai_memory_security::governance::audit::PendingAuditAnchor> {
    // #7241 - the returned anchor is emitted by the caller after its COMMIT.
    let mut anchor = ai_memory_security::governance::audit::PendingAuditAnchor::none();
    if victims.is_empty() {
        return Ok(anchor);
    }
    let ids: Vec<String> = victims.iter().map(|(id, _, _)| id.clone()).collect();

    // (0) v1.0.0 #4029 — the erasure side of the admission-vs-erasure
    // advisory-lock protocol, before this transaction's tombstones commit, so
    // a concurrent federation admission can never land a live row beside one.
    crate::postgres::tombstone_serial_4029::lock_erasure(tx, &ids)
        .await
        .map_err(|e| to_store_err("evict erasure lock", e))?;

    // (1) Crypto-erase the per-record envelope keys. `get_byte(...,0) =
    // ANY($3)` selects the crypto-erasable versions (0x03 and 0x05, the
    // #8278 R16 SSOT; mirrors the `forget` twin).
    // RETURNING id so each victim's erasure KIND is known below.
    let erased_rows: Vec<(String,)> = sqlx::query_as(
        "UPDATE memories SET encrypted_envelope = $2 \
         WHERE id = ANY($1) \
           AND encrypted_envelope IS NOT NULL \
           AND get_byte(encrypted_envelope, 0) = ANY($3::int[]) \
         RETURNING id",
    )
    .bind(&ids)
    .bind(ai_memory_security::encryption::crypto_erase_marker())
    .bind(ai_memory_security::encryption::crypto_erasable_envelope_version_codes())
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| to_store_err("evict crypto-erase envelope", e))?;
    let erased: HashSet<String> = erased_rows.into_iter().map(|(id,)| id).collect();

    // (2) Erasure invariant — scrub the cid pre-image (parity with forget).
    sqlx::query(
        "UPDATE memories SET cid_genesis = NULL WHERE cid_genesis IS NOT NULL AND id = ANY($1)",
    )
    .bind(&ids)
    .execute(&mut **tx)
    .await
    .map_err(|e| to_store_err("evict scrub cid_genesis", e))?;

    // (2b) #3286 — purge the two NON-cascaded crypto-erase remanence tables
    // (`federation_push_dlq` cleartext + `transcript_line_dedup` content-hash
    // oracle) via the shared SSOT. The `delete` twin
    // (`pg_tombstone_and_erase_in_tx`) and the `forget` reap already do this;
    // eviction previously did NOT, so a TTL/byte-cap-evicted encrypted row kept
    // its content-hash oracle and any undelivered DLQ cleartext after the
    // "crypto-erase". Same tx as the erase + tombstone below.
    pg_purge_dlq_dedup_in_tx(tx, &ids)
        .await
        .map_err(|e| to_store_err("evict purge dlq/dedup remanence", e))?;

    // (3) Signed erasure attestation per victim.
    let ts = now.to_rfc3339();
    for (id, _ns, agent) in victims {
        let kind = if erased.contains(id) {
            ai_memory_sal::sal_types::ErasureKind::KeyDestroyed
        } else {
            ai_memory_sal::sal_types::ErasureKind::RowDeletedTombstoned
        };
        let actor = agent
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(ai_memory_core::models::vocab::CRYPTO_ERASE_ACTOR_SUBSTRATE);
        let signable = ai_memory_sal::sal_types::crypto_erase_signable_bytes(id, kind, actor, &ts);
        let event = ai_memory_security::signed_events::with_daemon_signature(
            ai_memory_security::signed_events::payload_hash(&signable),
            actor.to_string(),
            ai_memory_security::signed_events::event_types::SUBSTRATE_CRYPTO_ERASE.to_string(),
            ts.clone(),
            None,
        );
        let appended = pg_append_signed_event_with_chain_in_tx(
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
        .await
        .map_err(|e| to_store_err("evict crypto_erase attestation", e))?;
        anchor = anchor.merge(appended);
    }

    // (4) Mandatory signed tombstone — identity + time + owner ONLY, never
    // content. Bulk UNNEST insert (parity with the `forget` twin).
    let namespaces: Vec<String> = victims.iter().map(|(_, ns, _)| ns.clone()).collect();
    let agents: Vec<Option<String>> = victims.iter().map(|(_, _, a)| a.clone()).collect();
    let forgotten: Vec<String> = vec![ts.clone(); victims.len()];
    let signatures: Vec<Option<Vec<u8>>> = victims
        .iter()
        .map(|(id, ns, _)| {
            let signable =
                ai_memory_core::models::sal_pure::forget_tombstone_signing_body(id, ns, &ts);
            ai_memory_security::governance::daemon_signer::sign(
                ai_memory_security::governance::daemon_signer::DaemonDomain::Tombstone,
                &signable,
            )
            .map(|(s, _)| s)
        })
        .collect();
    sqlx::query(
        "INSERT INTO forget_tombstones \
             (memory_id, namespace, forgotten_at, agent_id, signature) \
         SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::bytea[]) \
         ON CONFLICT (memory_id) DO NOTHING",
    )
    .bind(&ids)
    .bind(&namespaces)
    .bind(&forgotten)
    .bind(&agents)
    .bind(&signatures)
    .execute(&mut **tx)
    .await
    .map_err(|e| to_store_err("evict record tombstones", e))?;

    Ok(anchor)
}

/// #3177 / #1771 — postgres twin of
/// `crate::storage::archive_links_for_memory`: snapshot one memory's
/// `memory_links` into `archived_memory_links` BEFORE the same-tx cascade
/// `DELETE` reaps them (FK `ON DELETE CASCADE`), so `archive_restore` can
/// re-insert the edge graph. Idempotent via the PK `ON CONFLICT`.
///
/// Identical statement to the one `archive_by_ids` already runs — hoisted
/// here so the eviction archive path (`size_gc(archive = true)`) reuses it
/// instead of leaving an archived row with no edges.
///
/// # Errors
///
/// Propagates the snapshot-insert error.
pub(crate) async fn archive_links_for_memory_in_tx(tx: &mut PgTx<'_>, id: &str) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO archived_memory_links (
             source_id, target_id, relation, created_at, valid_from,
             valid_until, observed_by, signature, attest_level, archived_at,
             source_cid, target_cid
         )
         SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                ml.valid_from, ml.valid_until, ml.observed_by,
                ml.signature, ml.attest_level, now(),
                ml.source_cid, ml.target_cid
         FROM memory_links ml
         WHERE ml.source_id = $1 OR ml.target_id = $1
         ON CONFLICT (source_id, target_id, relation) DO NOTHING",
    )
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(|e| to_store_err("archive links for memory", e))?;
    Ok(())
}

/// #3180 / #3175 (v0.7.0 S5-M1/M2/H4) — postgres twin of
/// `crate::storage::emit_pending_action_event`: append a
/// `pending_action.<state>` row to the signed-events chain so a governance
/// decision transition is provable.
///
/// `event_type` is one of `pending_action.approved` /
/// `pending_action.denied` / `pending_action.refused_agent_id_mismatch`
/// (the timeout emit stays on the sqlite sweeper — see the #3180 residual
/// note in the PR).
///
/// # Canonical-payload parity
///
/// The CBOR map is built key-sorted through a [`std::collections::BTreeMap`]
/// over the SAME seven fields, in the SAME order, with the SAME
/// `field_names` constants as the sqlite writer, and hashed with the SAME
/// [`crate::signed_events::payload_hash`]. So for one decision the two
/// backends commit a byte-identical `payload_hash` — an auditor comparing a
/// sqlite and a postgres node's chains sees the same commitment, and the
/// parity is provable by assertion rather than inspection.
///
/// Unlike the sqlite twin (which is best-effort/warn-only on a bare
/// `Connection`), this runs inside the caller's transaction: the postgres
/// chain append MUST be transactional to compute `sequence`/`prev_hash`
/// atomically. Callers choose the disposition — `pending_decide` propagates
/// (fail closed: no unaudited deny), the post-execute `approved` emit warns.
///
/// # Errors
///
/// Returns [`StoreError::IntegrityFailed`] if the canonical CBOR cannot be
/// encoded, else propagates the chain-append error. The returned audit anchor
/// is emitted by the caller after its COMMIT (#7241).
pub(crate) async fn emit_pending_action_event_in_tx(
    tx: &mut PgTx<'_>,
    pa: &ai_memory_core::models::PendingAction,
    event_type: &str,
    decided_by_override: Option<&str>,
) -> StoreResult<ai_memory_security::governance::audit::PendingAuditAnchor> {
    use ai_memory_core::models::field_names;
    use std::collections::BTreeMap;

    let decided_by = decided_by_override
        .map(str::to_string)
        .or_else(|| pa.decided_by.clone())
        .unwrap_or_default();
    let now = chrono::Utc::now();
    let timestamp = now.to_rfc3339();
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert(
        field_names::PENDING_ID,
        ciborium::Value::Text(pa.id.clone()),
    );
    map.insert(
        field_names::ACTION_TYPE,
        ciborium::Value::Text(pa.action_type.clone()),
    );
    map.insert("namespace", ciborium::Value::Text(pa.namespace.clone()));
    map.insert(
        field_names::REQUESTED_BY,
        ciborium::Value::Text(pa.requested_by.clone()),
    );
    map.insert(
        field_names::DECIDED_BY,
        ciborium::Value::Text(decided_by.clone()),
    );
    map.insert("status", ciborium::Value::Text(pa.status.clone()));
    map.insert("timestamp", ciborium::Value::Text(timestamp.clone()));
    let entries: Vec<(ciborium::Value, ciborium::Value)> = map
        .into_iter()
        .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
        .collect();
    let mut cbor: Vec<u8> = Vec::with_capacity(128);
    ciborium::ser::into_writer(&ciborium::Value::Map(entries), &mut cbor).map_err(|e| {
        StoreError::IntegrityFailed {
            detail: format!("encode canonical CBOR for {event_type}: {e}"),
        }
    })?;

    // The audit row's `agent_id` is the decision ACTOR. (The sqlite twin
    // additionally maps the requester-less `pending_action.timed_out` path to
    // the requester; that emit has no postgres caller yet.)
    let event = ai_memory_security::signed_events::with_daemon_signature(
        ai_memory_security::signed_events::payload_hash(&cbor),
        decided_by,
        event_type.to_string(),
        timestamp,
        None,
    );
    pg_append_signed_event_with_chain_in_tx(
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
    .await
    .map_err(|e| to_store_err("append pending_action audit row", e))
}

/// #3064 batch D — postgres twin of sqlite
/// [`crate::transcripts::replay::replay_transcript_union`]. Same BFS
/// over `reflects_on`, first-seen transcript-id wins, chronological
/// sort. Missing root → empty vec (I4 handler decides not-found).
pub(crate) async fn replay_transcript_union(
    pool: &PgPool,
    memory_id: &str,
    depth: Option<u32>,
) -> StoreResult<Vec<ReplayTranscriptEntry>> {
    let kind: Option<String> = sqlx::query_scalar("SELECT memory_kind FROM memories WHERE id = $1")
        .bind(memory_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| to_store_err("replay root memory_kind", e))?;
    let Some(kind) = kind else {
        return Ok(Vec::new());
    };

    let mut visited: HashSet<String> = HashSet::new();
    let mut frontier: VecDeque<(String, u32)> = VecDeque::new();
    let mut union_memory_ids: Vec<String> = Vec::new();
    visited.insert(memory_id.to_string());
    union_memory_ids.push(memory_id.to_string());
    frontier.push_back((memory_id.to_string(), 0));

    let walk = kind == MemoryKind::Reflection.as_str() && depth.is_none_or(|d| d >= 1);
    if walk {
        while let Some((current, hop)) = frontier.pop_front() {
            if depth.is_some_and(|cap| hop >= cap) {
                continue;
            }
            for next in fetch_reflects_on_targets(pool, &current).await? {
                if visited.insert(next.clone()) {
                    union_memory_ids.push(next.clone());
                    frontier.push_back((next, hop + 1));
                }
            }
        }
    }

    let mut entries: Vec<ReplayTranscriptEntry> = Vec::new();
    let mut seen_transcripts: HashSet<String> = HashSet::new();
    for mid in &union_memory_ids {
        let rows = sqlx::query(
            "SELECT l.transcript_id, l.span_start, l.span_end, \
                    t.namespace, t.created_at, t.compressed_size, t.original_size \
             FROM memory_transcript_links l \
             JOIN memory_transcripts t ON t.id = l.transcript_id \
             WHERE l.memory_id = $1 \
             ORDER BY l.transcript_id",
        )
        .bind(mid)
        .fetch_all(pool)
        .await
        .map_err(|e| to_store_err("replay transcripts_for_memory", e))?;
        for row in rows {
            let transcript_id: String = row
                .try_get(ai_memory_core::models::field_names::TRANSCRIPT_ID)
                .map_err(|e| to_store_err("read transcript_id", e))?;
            if !seen_transcripts.insert(transcript_id.clone()) {
                continue;
            }
            let created_at: DateTime<Utc> = row
                .try_get(ai_memory_core::models::field_names::CREATED_AT)
                .map_err(|e| to_store_err("read transcript created_at", e))?;
            entries.push(ReplayTranscriptEntry {
                memory_id: mid.clone(),
                transcript_id,
                namespace: row
                    .try_get("namespace")
                    .map_err(|e| to_store_err("read transcript namespace", e))?,
                // sqlite `transcripts::store` writes `DateTime::to_rfc3339`
                // (`+00:00`). Match that encoding; do not use
                // `render_canonical_utc` (Z) here — created_at is
                // intentionally non-canonical on both backends (#2515).
                created_at: created_at.to_rfc3339(),
                compressed_size: row
                    .try_get(ai_memory_core::models::field_names::COMPRESSED_SIZE)
                    .map_err(|e| to_store_err("read compressed_size", e))?,
                original_size: row
                    .try_get(ai_memory_core::models::field_names::ORIGINAL_SIZE)
                    .map_err(|e| to_store_err("read original_size", e))?,
                span_start: row
                    .try_get(ai_memory_core::models::field_names::SPAN_START)
                    .map_err(|e| to_store_err("read span_start", e))?,
                span_end: row
                    .try_get(ai_memory_core::models::field_names::SPAN_END)
                    .map_err(|e| to_store_err("read span_end", e))?,
            });
        }
    }
    entries.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.transcript_id.cmp(&b.transcript_id))
    });
    Ok(entries)
}

async fn fetch_reflects_on_targets(pool: &PgPool, source_id: &str) -> StoreResult<Vec<String>> {
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT target_id FROM memory_links \
         WHERE source_id = $1 AND relation = $2 \
         ORDER BY target_id",
    )
    .bind(source_id)
    .bind(MemoryLinkRelation::ReflectsOn.as_str())
    .fetch_all(pool)
    .await
    .map_err(|e| to_store_err("replay reflects_on targets", e))?;
    Ok(rows)
}

/// Postgres twin of [`crate::transcripts::storage::fetch`].
pub(crate) async fn fetch_transcript_content(
    pool: &PgPool,
    transcript_id: &str,
) -> StoreResult<Option<String>> {
    let blob: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT content_blob FROM memory_transcripts WHERE id = $1")
            .bind(transcript_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| to_store_err("fetch transcript blob", e))?;
    let Some(blob) = blob else {
        return Ok(None);
    };
    let bytes = zstd_decompress(&blob)
        .map_err(|e| StoreError::Backend(BoxBackendError::new(e.to_string())))?;
    let text = String::from_utf8(bytes)
        .map_err(|e| StoreError::Backend(BoxBackendError::new(e.to_string())))?;
    Ok(Some(text))
}

/// Postgres twin of [`crate::transcripts::storage::store`] (`ttl = None`).
pub(crate) async fn store_transcript(
    pool: &PgPool,
    namespace: &str,
    content: &str,
    ra_rt: Option<&crate::postgres::row_attest_pg::PgRowAttestRuntime>,
) -> StoreResult<Transcript> {
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now();
    let created_at = now.to_rfc3339();
    let original_size = i64::try_from(content.len()).map_err(|e| StoreError::InvalidInput {
        detail: format!("transcript content length overflows i64: {e}"),
    })?;
    let blob = zstd_compress(content.as_bytes())
        .map_err(|e| StoreError::Backend(BoxBackendError::new(e.to_string())))?;
    let compressed_size = i64::try_from(blob.len()).map_err(|e| StoreError::InvalidInput {
        detail: format!("compressed transcript length overflows i64: {e}"),
    })?;
    if let Some(rt) = ra_rt {
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| to_store_err("insert memory_transcripts begin", e))?;
        crate::postgres::PostgresStore::mark_tx_row_attest_armed(&mut tx).await?;
        sqlx::query(
            "INSERT INTO memory_transcripts (
                id, namespace, created_at, expires_at,
                compressed_size, original_size, zstd_level, content_blob
             ) VALUES ($1, $2, $3, NULL, $4, $5, $6, $7)",
        )
        .bind(&id)
        .bind(namespace)
        .bind(now)
        .bind(compressed_size)
        .bind(original_size)
        .bind(ZSTD_LEVEL)
        .bind(&blob)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("insert memory_transcripts", e))?;
        crate::postgres::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
            rt,
            &mut tx,
            crate::postgres::row_attest_pg_helpers::TABLE_MEMORY_TRANSCRIPTS,
            None,
            &[&id],
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("insert memory_transcripts commit", e))?;
    } else {
        sqlx::query(
            "INSERT INTO memory_transcripts (
                id, namespace, created_at, expires_at,
                compressed_size, original_size, zstd_level, content_blob
             ) VALUES ($1, $2, $3, NULL, $4, $5, $6, $7)",
        )
        .bind(&id)
        .bind(namespace)
        .bind(now)
        .bind(compressed_size)
        .bind(original_size)
        .bind(ZSTD_LEVEL)
        .bind(&blob)
        .execute(pool)
        .await
        .map_err(|e| to_store_err("insert memory_transcripts", e))?;
    }
    Ok(Transcript {
        id,
        namespace: namespace.to_string(),
        created_at,
        expires_at: None,
        compressed_size,
        original_size,
    })
}

/// Postgres twin of [`crate::transcripts::storage::link_transcript`].
pub(crate) async fn link_memory_transcript(
    pool: &PgPool,
    memory_id: &str,
    transcript_id: &str,
    span_start: Option<i64>,
    span_end: Option<i64>,
    ra_rt: Option<&crate::postgres::row_attest_pg::PgRowAttestRuntime>,
) -> StoreResult<()> {
    if let Some(rt) = ra_rt {
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| to_store_err("insert memory_transcript_links begin", e))?;
        crate::postgres::PostgresStore::mark_tx_row_attest_armed(&mut tx).await?;
        let old_row = crate::postgres::row_attest_pg::read_pg_row_by_text_pk_in_tx(
            &mut tx,
            ai_memory_sal::row_attest::TABLE_MEMORY_TRANSCRIPT_LINKS,
            &[memory_id, transcript_id],
        )
        .await?;
        sqlx::query(
            "INSERT INTO memory_transcript_links (
                memory_id, transcript_id, span_start, span_end
             ) VALUES ($1, $2, $3, $4)
             ON CONFLICT (memory_id, transcript_id) DO UPDATE SET
                span_start = EXCLUDED.span_start,
                span_end = EXCLUDED.span_end",
        )
        .bind(memory_id)
        .bind(transcript_id)
        .bind(span_start)
        .bind(span_end)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("insert memory_transcript_links", e))?;
        crate::postgres::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
            rt,
            &mut tx,
            ai_memory_sal::row_attest::TABLE_MEMORY_TRANSCRIPT_LINKS,
            old_row,
            &[memory_id, transcript_id],
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("insert memory_transcript_links commit", e))?;
    } else {
        sqlx::query(
            "INSERT INTO memory_transcript_links (
                memory_id, transcript_id, span_start, span_end
             ) VALUES ($1, $2, $3, $4)
             ON CONFLICT (memory_id, transcript_id) DO UPDATE SET
                span_start = EXCLUDED.span_start,
                span_end = EXCLUDED.span_end",
        )
        .bind(memory_id)
        .bind(transcript_id)
        .bind(span_start)
        .bind(span_end)
        .execute(pool)
        .await
        .map_err(|e| to_store_err("insert memory_transcript_links", e))?;
    }
    Ok(())
}

/// Classify a PostgreSQL row by its `encrypted_envelope` column, BEFORE the
/// projection decrypts; `project` runs only for a row with no envelope.
/// Moved from `export_sealed` (L1) into `store` (L3) (`#10749` Wave 4) so L1
/// never imports upward into `store`.
///
/// # Errors
///
/// The column is missing from the row, or the projection fails.
pub(super) fn classify_pg_row<T>(
    row: &sqlx::postgres::PgRow,
    project: impl FnOnce(&sqlx::postgres::PgRow) -> StoreResult<T>,
) -> StoreResult<ai_memory_security::export_sealed::ExportRow<T>> {
    use sqlx::{Row as _, ValueRef as _};
    let raw = row
        .try_get_raw(ai_memory_security::export_sealed::ENVELOPE_COLUMN)
        .map_err(|e| {
            StoreError::Backend(ai_memory_sal::BoxBackendError::new(format!(
                "export envelope column: {e}"
            )))
        })?;
    if raw.is_null() {
        return Ok(ai_memory_security::export_sealed::ExportRow::Plain(
            project(row)?,
        ));
    }
    let id: String = row.try_get("id").map_err(|e| {
        StoreError::Backend(ai_memory_sal::BoxBackendError::new(format!(
            "export sealed row id: {e}"
        )))
    })?;
    Ok(ai_memory_security::export_sealed::ExportRow::Sealed { id })
}
