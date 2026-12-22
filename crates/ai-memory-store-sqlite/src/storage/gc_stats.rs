// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub fn stats(conn: &Connection, db_path: &Path) -> Result<Stats> {
    let total: usize = conn.query_row(crate::SQL_COUNT_MEMORIES, [], |r| r.get(0))?;

    // v1.0.0 #2334 (FBL-15) — reconcile the three 'total' predicates: boot
    // counts LIVE (non-expired) rows, export filters expiry + lifecycle,
    // while `total` above is the raw physical count. Surface the LIVE
    // count (expiry + the fail-closed lifecycle allow-list — the
    // boot/export definition) and the expired-awaiting-GC remainder so
    // agents reconciling boot vs stats stop seeing phantom rows.
    let now_live = crate::models::write_clock::WriteClock::now()?.canonical();
    let live: usize = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM memories \
             WHERE (expires_at IS NULL OR expires_at > ?1) {}",
            crate::models::lifecycle_visible_clause("")
        ),
        params![now_live],
        |r| r.get(0),
    )?;
    let expired_pending_gc: usize = conn.query_row(
        "SELECT COUNT(*) FROM memories \
         WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        params![now_live],
        |r| r.get(0),
    )?;

    // v1.0.0 #3345 — how much of `total` is substrate bookkeeping. Reported
    // alongside the physical count (never subtracted from it — see the field
    // doc) so an operator can read the real corpus size at a glance instead of
    // mistaking 24,930 curator self-reports for their own memories.
    let substrate: usize = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM memories WHERE {}",
            *crate::visibility::SQL_IS_SUBSTRATE
        ),
        [],
        |r| r.get(0),
    )?;

    let mut stmt =
        conn.prepare("SELECT tier, COUNT(*) FROM memories GROUP BY tier ORDER BY COUNT(*) DESC")?;
    let by_tier = stmt
        .query_map([], |row| {
            Ok(TierCount {
                tier: row.get(0)?,
                count: row.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut stmt = conn.prepare(
        "SELECT namespace, COUNT(*) FROM memories GROUP BY namespace ORDER BY COUNT(*) DESC",
    )?;
    let by_namespace = stmt
        .query_map([], |row| {
            Ok(NamespaceCount {
                namespace: row.get(0)?,
                count: row.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let one_hour = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let expiring_soon: usize = conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE expires_at IS NOT NULL AND expires_at > ?1 AND expires_at <= ?2",
        params![now, one_hour], |r| r.get(0),
    )?;

    let links_count: usize = conn
        .query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
        .unwrap_or(0);
    let db_size_bytes = std::fs::metadata(db_path).map_or(0, |m| m.len());
    // v0.6.3.1 P2 (G4) — surface mixed-dim corruption to operators. Best-effort:
    // any error here returns 0 rather than failing the stats endpoint.
    let dim_violations = dim_violations(conn).unwrap_or(0);

    // v0.6.3.1 (P3, G2): cumulative HNSW eviction count is process-local
    // state — read from the static counter in src/hnsw.rs. Surfacing it in
    // `stats` lets `memory_stats` callers and `ai-memory doctor` (P7) flag
    // operators who are sustaining at the index cap.
    let index_evictions_total = crate::hnsw::index_evictions_total();
    // #4024 — durable federated-transition identities (never pruned below the
    // replay window); a pre-v101 database reports an honest 0.
    let action_transition_nonces = crate::actions::count_transition_nonces(conn)?;

    Ok(Stats {
        total,
        live,
        expired_pending_gc,
        substrate,
        by_tier,
        by_namespace,
        expiring_soon,
        links_count,
        db_size_bytes,
        dim_violations,
        index_evictions_total,
        action_transition_nonces,
    })
}

/// Run GC if there are any expired memories. Lightweight check first.
///
/// #2308 (FBL-04) — fold-before-gc holds on this path STRUCTURALLY:
/// eviction only ever happens through [`gc`], which folds pending
/// recall-access TTL extensions first. A row whose base TTL lapsed but
/// whose folded expiry lies in the future trips the `has_expired`
/// probe below (its stale `expires_at` is in the past), so [`gc`] runs,
/// folds, extends the row, and reaps nothing — the row survives. The
/// fold is deliberately NOT run unconditionally here: this function
/// sits on the MCP/CLI recall + store hot paths, and an unconditional
/// fold would re-introduce recall-time write bursts (the exact
/// behavior #1869 pure-recall removed; pinned by
/// `tests/recall_purity_p01.rs`).
pub fn gc_if_needed(conn: &Connection, archive: bool) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let has_expired: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM memories WHERE expires_at IS NOT NULL AND expires_at < ?1)",
            params![now],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if has_expired {
        gc(conn, archive)
    } else {
        Ok(0)
    }
}

/// The maintenance loop's archive retention pass (#9945): with a bound,
/// delete only rows archived strictly more than that many days ago; with
/// `None` (an unset or invalid `archive_max_days`, see
/// [`crate::validate::RetentionDays::from_config`]) delete nothing.
pub fn auto_purge_archive(
    conn: &Connection,
    max_days: Option<crate::validate::RetentionDays>,
) -> Result<usize> {
    max_days.map_or(Ok(0), |days| {
        purge_archive(conn, crate::validate::ArchivePurgeBound::OlderThan(days))
    })
}

/// #1579 B6 (F5.7) — expired rows reaped per GC transaction.
///
/// The pre-fix `gc` ran ONE `BEGIN IMMEDIATE` covering an archive
/// `INSERT … SELECT` + `DELETE` over the entire expired set, holding
/// the sqlite write lock for the whole sweep (seconds on a 100k-row
/// expiry backlog, during which every concurrent writer queues behind
/// `busy_timeout`). Chunking bounds the lock-hold per transaction to
/// this many rows; the loop in [`gc`] re-runs until the backlog drains.
/// 500 keeps each archive-copy + delete transaction in the
/// single-digit-millisecond band on the P1 audit corpus while still
/// amortising the per-transaction fsync across a useful batch.
const GC_CHUNK_ROWS: usize = 500;

/// Subquery selecting one bounded chunk of expired row ids. Shared by
/// the archive `INSERT … SELECT` and the `DELETE` inside the same
/// `BEGIN IMMEDIATE` transaction; `ORDER BY rowid` makes the selection
/// fully deterministic, so both statements — which run against the
/// identical snapshot because the transaction holds the write lock —
/// target the exact same rows and the archive-before-delete invariant
/// is preserved chunk by chunk.
/// #3383 — shared expiry/owner predicate for GC preview, governance and writes.
/// Ownership matches `purge_archive_for_caller`; NULL selects the admin sweep.
pub const SQL_GC_EXPIRED_WHERE: &str = "expires_at IS NOT NULL AND expires_at < ?1 \
     AND (?2 IS NULL OR json_extract(metadata, '$.agent_id') = ?2 \
          OR json_extract(metadata, '$.target_agent_id') = ?2)";

pub fn gc(conn: &Connection, archive: bool) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    gc_for_caller(conn, archive, None)
}

/// #3383 — caller-scoped MCP collection. `None` is the operator/admin sweep.
/// Every archive, link snapshot, revision, erasure and delete uses the same
/// owner-filtered chunk under the write transaction. Like archive purge, a
/// caller can collect rows they authored or received, never unowned rows.
///
/// # Errors
/// Propagates record-stop, SQLite, revision and erasure failures.
pub fn gc_for_caller(conn: &Connection, archive: bool, caller: Option<&str>) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // #2308 (FBL-04) — fold-before-gc at the eviction chokepoint. With
    // recall pure (#1869), a recalled row's TTL floor-extension lives
    // in unfolded `recall_observations` rows until a fold applies it,
    // and MCP stdio spawns no fold loop — so an MCP-driven eviction
    // (`memory_gc`, or any of the `gc_if_needed` hot-path sites) could
    // reap a hot short/mid row whose REAL expiry was already extended
    // (silent crypto-erasure when `archive` is false). Every eviction
    // path funnels through THIS function, so fold FIRST, before any
    // expiry evaluation. Best-effort (WARN, never abort the sweep):
    // a failed fold degrades to the pre-fold posture — fewer
    // extensions applied — and never corrupts. Callers that already
    // folded (daemon gc tick, CLI `gc`, HTTP admin) hit the
    // has-unfolded fast path, so this costs one indexed probe and
    // never double-applies ladders (consumed rows are marked
    // `folded = 1`). The compiled default extend windows (1h short /
    // 1d mid) mirror the SAL `SqliteStore::fold_recall_accesses`
    // delegate.
    if let Err(e) = fold_recall_accesses(conn, crate::SECS_PER_HOUR, crate::SECS_PER_DAY) {
        tracing::warn!("recall-access fold failed (pre-gc): {e}");
    }
    if caller.is_none() {
        // #2358 — prune the `recall_observations` ledger from THIS chokepoint
        // too, not only the serve daemon's dedicated gc loop
        // (`spawn_gc_loop_with_shadow_retention_tracked`). MCP-stdio and
        // CLI-only topologies never run that background loop, so without this
        // call the ledger grows unbounded off the serve daemon, making the
        // documented `AI_MEMORY_OBSERVATIONS_TTL_DAYS` contract false on those
        // topologies. Best-effort (WARN, never abort the sweep): a failed
        // prune degrades to "ledger grows one more sweep", never corrupts —
        // mirrors the fold-before-gc posture immediately above.
        if let Err(e) = crate::observations::gc::prune(conn) {
            tracing::warn!("recall_observations prune failed (in gc): {e}");
        }
        // #3011 — prune caller-declared-ephemeral (expired) coordination signals
        // from this same chokepoint so every gc topology (serve / MCP stdio / CLI)
        // honors `signals.expires_at`. Best-effort (WARN, never abort the sweep) —
        // mirrors the observations prune posture immediately above.
        if let Err(e) = crate::signals::prune_expired(conn, Utc::now().timestamp()) {
            tracing::warn!("expired-signal prune failed (in gc): {e}");
        }
        // v1.0.0 #3464 — reap expired proof-of-possession bind challenges from the
        // same chokepoint, so `agent_pubkey_challenges` is bounded by the challenge
        // TTL rather than by history on every gc topology (serve / MCP stdio /
        // CLI). Best-effort (WARN, never abort the sweep) — mirrors the
        // observations / signals prune posture above. An unreaped expired row is
        // inert, never admissible: the consuming UPDATE tests `expires_at` itself.
        match reap_expired_pubkey_bind_challenges(conn) {
            Ok(n) if n > 0 => {
                tracing::debug!("reaped {n} expired agent pubkey bind challenge(s) (in gc)");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("expired bind-challenge reap failed (in gc): {e}"),
        }
    }
    let now_clock = crate::models::write_clock::WriteClock::now()?;
    let cutoff = crate::eval_clock::at(now_clock.instant()).to_rfc3339();
    let now = now_clock.canonical();
    let expired_chunk_ids =
        format!("SELECT id FROM memories WHERE {SQL_GC_EXPIRED_WHERE} ORDER BY rowid LIMIT ?3");
    // #1579 B6 (F5.7) — bounded-lock-hold chunked sweep. Each loop
    // iteration archives + deletes at most GC_CHUNK_ROWS expired rows
    // inside its own BEGIN IMMEDIATE transaction, so concurrent
    // writers interleave between chunks instead of stalling behind one
    // giant sweep transaction. Archive semantics are preserved: within
    // a chunk the archive INSERT and the DELETE address the same
    // deterministic id set (see expired_chunk_ids), and a
    // failure rolls back only the in-flight chunk (already-committed
    // chunks remain reaped — same observable contract as repeated
    // smaller gc calls).
    let mut total = 0usize;
    loop {
        let write_txn = connection::WriteTxn::begin(conn)?;
        let result = (|| -> Result<usize> {
            if archive {
                // v0.6.3.1 P2 (G5) — preserve embedding + tier + expiry on GC archive.
                let mut archive_stmt = conn.prepare_cached(&format!(
                    "INSERT OR REPLACE INTO archived_memories
                     (id, tier, namespace, title, content, tags, priority, confidence,
                      source, access_count, created_at, updated_at, last_accessed_at,
                      expires_at, archived_at, archive_reason, metadata,
                      embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                      reflection_depth, atomised_into, atom_of, memory_kind,
                      entity_id, persona_version, citations, source_uri, source_span,
                      confidence_source, confidence_signals, confidence_decayed_at,
                      mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until,
              -- v1.0.0 #2385 — the v74 GENESIS content-id travels WITH the row
              -- into cold storage so archive→restore CARRIES the address instead
              -- of re-minting it (see `restore_archived` / the v90 ladder arm).
              cid, cid_genesis)
                     SELECT id, tier, namespace, title, content, tags, priority, confidence,
                            source, access_count, created_at, updated_at, last_accessed_at,
                            expires_at, ?4, 'ttl_expired', metadata,
                            embedding, embedding_dim, embedding_space, tier, expires_at,
                            reflection_depth, atomised_into, atom_of, memory_kind,
                            entity_id, persona_version, citations, source_uri, source_span,
                            confidence_source, confidence_signals, confidence_decayed_at,
                            mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until,
                    cid, cid_genesis
                     FROM memories
                     WHERE id IN ({expired_chunk_ids})"
                ))?;
                archive_stmt.execute(params![cutoff, caller, GC_CHUNK_ROWS, now])?;
                // #3161 (v1.0.0) — DATA-LOSS CLOSE. The archive copy above
                // moves only the memory ROW; `memory_links` carries an
                // `ON DELETE CASCADE` FK on both endpoints, so the DELETE at
                // the bottom of this same transaction reaps every edge of every
                // doomed row. Pre-#3161 the gc archive path never snapshotted
                // them, so `restore_archived` brought the row back with an EMPTY
                // edge graph — while `forget(archive=true)` /
                // `archive_memory_no_tx` / `archive_by_ids` (which DO call
                // `archive_links_for_memory`) preserved it. Whether a memory
                // kept its edges across archive→restore therefore depended on
                // WHICH path archived it, an asymmetry no operator could see.
                // Snapshot here, BEFORE the cascade, over the SAME
                // deterministic chunk subquery (`expired_chunk_ids`,
                // `ORDER BY rowid LIMIT ?3`) that the archive copy above and
                // the `DELETE` below both target — so the three statements
                // provably pin to the identical row set inside this
                // `BEGIN IMMEDIATE`, with no materialized id list to drift.
                // The edge's `archived_at` binds `?4`, the same real stamp the
                // memory row's archive copy takes, so a row and its edges
                // carry ONE archive timestamp.
                //
                // SET-BASED deliberately (North Star: manageable at scale).
                // The single-row funnels call `archive_links_for_memory`, but
                // gc reaps up to `GC_CHUNK_ROWS` (500) rows per chunk on a
                // 30-minute timer across a fleet, and a per-victim call would
                // put 500 statements inside the eviction transaction — the
                // same set-based shape `forget` uses and the postgres `run_gc`
                // twin lands in this change. `INSERT OR IGNORE` on the
                // `(source_id, target_id, relation)` PK makes it idempotent,
                // so an edge already snapshotted by another funnel (or by an
                // earlier chunk that shared an endpoint) is left untouched.
                let mut links_stmt = conn.prepare_cached(&format!(
                    "INSERT OR IGNORE INTO archived_memory_links
                         (source_id, target_id, relation, created_at, valid_from,
                          valid_until, observed_by, signature, attest_level, archived_at,
                          source_cid, target_cid)
                     SELECT source_id, target_id, relation, created_at, valid_from,
                            valid_until, observed_by, signature, attest_level, ?4,
                            source_cid, target_cid
                     FROM memory_links
                     WHERE source_id IN ({expired_chunk_ids})
                        OR target_id IN ({expired_chunk_ids})"
                ))?;
                links_stmt.execute(params![cutoff, caller, GC_CHUNK_ROWS, now])?;
            }
            // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact:
            // append ONE identity-only EXPIRE leaf per doomed row IN THIS
            // tx BEFORE the delete. The id set is the SAME deterministic
            // chunk (expired_chunk_ids) the DELETE targets. Gated so
            // flag-OFF runs neither the select nor the append (byte-identical).
            if crate::config::append_only_enabled() {
                let mut leaf_stmt = conn.prepare_cached(&format!(
                    "SELECT id, namespace, version FROM memories \
                     WHERE id IN ({expired_chunk_ids})"
                ))?;
                let doomed: Vec<(String, String, i64)> = leaf_stmt
                    .query_map(params![cutoff, caller, GC_CHUNK_ROWS], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                for (mid, ns, ver) in &doomed {
                    crate::revisions::emit_revision_leaf_if_enabled(
                        conn,
                        mid,
                        crate::revisions::RecordKind::Expire,
                        Some(*ver),
                        ns,
                        None,
                        &now,
                    )?;
                }
            }
            // #1956 [R56] — mandatory tombstone + crypto-erase on the HARD-DELETE
            // (non-archive) eviction path, BEFORE the DELETE. When `archive` is
            // true the row is copied to `archived_memories` (recoverable — a
            // MOVE, not an erasure), so no tombstone/erase there; the archive
            // reaper is the erasure point for archived rows. A hard delete that
            // left no tombstone was the #1956 defect on this path — close it.
            if !archive {
                let mut evict_stmt = conn.prepare_cached(&format!(
                    "SELECT id, namespace, json_extract(metadata,'$.agent_id') \
                     FROM memories WHERE id IN ({expired_chunk_ids})"
                ))?;
                let evicted: Vec<(String, String, Option<String>)> = evict_stmt
                    .query_map(params![cutoff, caller, GC_CHUNK_ROWS], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                for (eid, ens, eagent) in &evicted {
                    evict_tombstone_and_erase(conn, eid, ens, eagent.as_deref(), &now)?;
                }
            }
            let mut delete_stmt = conn.prepare_cached(&format!(
                "DELETE FROM memories WHERE id IN ({expired_chunk_ids})"
            ))?;
            let deleted = delete_stmt.execute(params![cutoff, caller, GC_CHUNK_ROWS])?;
            Ok(deleted)
        })();
        match result {
            Ok(n) => {
                write_txn.commit()?;
                total = total.checked_add(n).context("gc count overflow")?;
                if n < GC_CHUNK_ROWS {
                    break;
                }
            }
            Err(e) => {
                write_txn.rollback();
                return Err(e);
            }
        }
    }
    // HEAL namespace_meta rows pointing to deleted memories.
    // #1579 B6 — correlated NOT EXISTS instead of the former
    // `standard_id NOT IN (SELECT id FROM memories)`, which
    // materialised the full id set on every sweep; the rewrite is one
    // primary-key probe per namespace_meta row (a small table — one
    // row per namespace standard).
    //
    // #2503 — this sweep used to DELETE the dangling row, which made it the
    // BACK DOOR onto the confinement the reap funnels now enforce: a severance
    // the delete path deliberately preserved would be destroyed by the next gc
    // tick, ~30 minutes later, silently restoring allow-on-silence. It now
    // performs the SAME sever the reap funnels do, so a legacy dangling
    // pointer is HEALED into the severed state rather than erased, and every
    // path converges on one rule — a dangle always becomes SEVERED, never
    // ABSENT.
    //
    // Two guards matter. `standard_id IS NOT NULL` is load-bearing on sqlite
    // in a way it is not on postgres: `NOT EXISTS (… id = NULL)` is TRUE, so
    // the pre-#2503 predicate matched ALREADY-SEVERED rows and would have
    // deleted every one of them on the next tick (postgres' `NOT IN` form
    // evaluates to NULL on a NULL left side and never matched them — the two
    // backends were already divergent here). It also makes the sweep MONOTONE:
    // each dangling row heals exactly once and leaves the matching set, so
    // there is no per-tick `updated_at` churn and no federation-fanout storm.
    if caller.is_none() {
        let _ = conn.execute(
            SQL_HEAL_DANGLING_NAMESPACE_META,
            params![crate::models::write_clock::WriteClock::now()?.canonical()],
        );
    }
    Ok(total)
}

/// v0.8.0 Pillar-2.5 (#1709) — corpus byte-cap eviction (size-GC).
///
/// The byte-pressure sibling of [`gc`] (which evicts on TTL expiry).
/// When a namespace's LIVE corpus byte size exceeds `max_corpus_bytes`,
/// this evicts the lowest-value memories one at a time — archiving each
/// (restorable, via [`archive_memory_no_tx`]) when `archive` is true, or
/// hard-deleting it otherwise — until the running corpus total is back at
/// or under the cap. Returns the count evicted. Deterministic and
/// LLM-free: victim order is a pure SQL ranking, so the same corpus +
/// cap always evicts the same rows.
///
/// **Corpus byte definition.** Mirrors the K8 quota accounting
/// (`src/quotas.rs`): the per-row payload size is
/// `length(title) + length(content) + length(metadata)`, summed over the
/// non-archived rows in `namespace`. Distinct from
/// [`crate::quotas::DEFAULT_MAX_STORAGE_BYTES`], which is the per-agent
/// WRITE quota — this cap is an eviction trigger on the namespace corpus.
///
/// **Eviction order (victim = evicted FIRST).** Least-durable tier first,
/// then lowest value: `tier` (short → mid → long), then `priority` ASC,
/// then `access_count` ASC, then `last_accessed_at` ASC. So a high-value
/// long-tier frequently-accessed row is evicted LAST — only if the corpus
/// is still over cap after every cheaper victim is gone.
///
/// **Disabled-cap contract.** A non-positive `max_corpus_bytes` is treated
/// as "disabled" — the function early-returns `Ok(0)` without scanning.
/// Callers (the curator) gate on `Option<i64>::is_some()`, so a disabled
/// namespace never reaches this with a positive cap.
///
/// Each archive+delete (or delete) is its own step that re-reads the
/// running total, matching how [`gc`] bounds its lock-hold per victim;
/// the FTS-trigger sync that the archive / delete primitives already
/// perform is preserved.
pub fn size_gc(
    conn: &Connection,
    namespace: &str,
    max_corpus_bytes: i64,
    archive: bool,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // Disabled-cap guard: a non-positive cap is a no-op. The curator
    // gates on `Option::is_some`, so this only fires on a misconfigured
    // explicit `<= 0` cap — fail safe (evict nothing) rather than panic.
    if max_corpus_bytes <= 0 {
        return Ok(0);
    }

    use rusqlite::OptionalExtension;

    let mut corpus = namespace_corpus_bytes(conn, namespace)?;
    if corpus <= max_corpus_bytes {
        return Ok(0);
    }

    let mut evicted = 0usize;
    // Evict one victim at a time, re-reading the running total after each,
    // until the corpus is back at/under cap or the namespace is drained.
    while corpus > max_corpus_bytes {
        // Lowest-value victim: least-durable tier first, then lowest
        // priority / access_count / last_accessed_at.
        let victim: Option<(String, i64)> = conn
            .query_row(SQL_SIZE_GC_NEXT_VICTIM, params![namespace], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .optional()?;
        let Some((id, row_bytes)) = victim else {
            // No live rows left in the namespace — cannot get under cap.
            break;
        };

        // #1782 — wrap each victim's archive+delete in ONE `BEGIN IMMEDIATE`.
        // `archive_memory_no_tx` does an archive INSERT followed by a DELETE and
        // its contract REQUIRES the caller to already hold a transaction; pre-fix
        // `size_gc` opened none, so each victim's INSERT + DELETE ran as two
        // autocommit statements → a crash between them left that victim both
        // archived AND live (duplicate). Per-victim tx bounds the lock-hold
        // (mirrors `gc`'s chunked sweep) while making each eviction atomic.
        let write_txn = connection::WriteTxn::begin(conn)?;
        let victim_result = (|| -> Result<()> {
            if archive {
                // Restorable eviction: archive-before-delete in one step,
                // reusing the same primitive the supersede / GC paths use.
                archive_memory_no_tx(conn, &id, Some(SIZE_GC_ARCHIVE_REASON))?;
            } else {
                // #2503 — SEVER, never DELETE (see `sever_namespace_standards`).
                sever_namespace_standards(conn, &id)?;
                // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact:
                // append ONE identity-only EVICT leaf IN THIS tx BEFORE the
                // non-archiving delete (the archive branch above routes
                // through archive_memory_no_tx, which leaves its own leaf).
                // Gated → flag-OFF unchanged.
                if crate::config::append_only_enabled()
                    && let Some(ver) = conn
                        .query_row(
                            "SELECT version FROM memories WHERE id = ?1",
                            params![id],
                            |r| r.get::<_, i64>(0),
                        )
                        .optional()?
                {
                    crate::revisions::emit_revision_leaf_if_enabled(
                        conn,
                        &id,
                        crate::revisions::RecordKind::Evict,
                        Some(ver),
                        namespace,
                        None,
                        &crate::models::write_clock::WriteClock::now()?.canonical(),
                    )?;
                }
                // #1956 [R56] — mandatory tombstone + crypto-erase on the
                // byte-cap HARD-DELETE eviction, BEFORE the DELETE. (The
                // `archive` branch above routes through archive_memory_no_tx,
                // a recoverable MOVE — no tombstone there.) Closes the
                // "delete with no tombstone" defect on size_gc.
                let evict_agent: Option<String> = conn
                    .query_row(
                        "SELECT json_extract(metadata,'$.agent_id') FROM memories WHERE id = ?1",
                        params![id],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .optional()?
                    .flatten();
                let evict_now = crate::models::write_clock::WriteClock::now()?.canonical();
                evict_tombstone_and_erase(
                    conn,
                    &id,
                    namespace,
                    evict_agent.as_deref(),
                    &evict_now,
                )?;
                conn.execute(SQL_DELETE_MEMORY_BY_ID, params![id])?;
            }
            Ok(())
        })();
        match victim_result {
            Ok(()) => write_txn.commit()?,
            Err(e) => {
                write_txn.rollback();
                return Err(e);
            }
        }

        evicted += 1;
        corpus -= row_bytes;
    }

    Ok(evicted)
}

/// Live corpus byte size for `namespace` — `SUM(length(title) +
/// length(content) + length(metadata))` over the non-archived rows.
/// Mirrors the K8 quota byte definition (`src/quotas.rs`). Shared by
/// [`size_gc`] and its unit tests so the cap check and the eviction loop
/// agree on the metric.
pub fn namespace_corpus_bytes(conn: &Connection, namespace: &str) -> Result<i64> {
    let bytes: i64 =
        conn.query_row(SQL_NAMESPACE_CORPUS_BYTES, params![namespace], |r| r.get(0))?;
    Ok(bytes)
}

/// `archive_reason` stamped on rows evicted by [`size_gc`], distinct from
/// the `ttl_expired` reason [`gc`] uses so an operator can tell byte-cap
/// eviction apart from TTL expiry in the archive.
const SIZE_GC_ARCHIVE_REASON: &str = "size_gc";

/// Live-corpus byte-size aggregate for one namespace. `COALESCE` guards
/// the all-NULL empty-namespace case (`SUM` over zero rows is NULL).
const SQL_NAMESPACE_CORPUS_BYTES: &str = "SELECT COALESCE(SUM(\
     length(title) + length(content) + length(metadata)), 0) \
     FROM memories WHERE namespace = ?1";

/// Next size-GC victim id + its payload byte size. Lowest-value first:
/// least-durable tier (short → mid → long), then lowest priority /
/// access_count / last_accessed_at. NULL `last_accessed_at` sorts first
/// (never-accessed rows are the cheapest to evict).
pub(super) const SQL_SIZE_GC_NEXT_VICTIM: &str = "SELECT id, \
     length(title) + length(content) + length(metadata) \
     FROM memories WHERE namespace = ?1 \
     ORDER BY CASE tier \
         WHEN 'short' THEN 0 WHEN 'mid' THEN 1 WHEN 'long' THEN 2 ELSE 3 END ASC, \
     priority ASC, access_count ASC, last_accessed_at ASC \
     LIMIT 1";

// ---------------------------------------------------------------------------
// Archive operations
// ---------------------------------------------------------------------------

pub(super) const ARCHIVED_TOTAL_KEY: &str = "archived_total";

/// v1.0.0 #3382 — the column projection shared by every `archived_memories`
/// listing shape. Single-sourced so the caller-scoped and unscoped variants
/// cannot drift in what they return (the #1637 v49-column carry lives here).
pub(super) const SQL_ARCHIVE_LIST_PROJECTION: &str = "SELECT id, tier, namespace, title, content, tags, priority, confidence, \
     source, access_count, created_at, updated_at, last_accessed_at, \
     expires_at, archived_at, archive_reason, metadata, \
     reflection_depth, memory_kind, entity_id, persona_version, \
     citations, source_uri, source_span, confidence_source, \
     confidence_signals, confidence_decayed_at, version, \
     atomised_into, atom_of, mentioned_entity_id \
     FROM archived_memories";

/// v1.0.0 #3124 — the archive ownership prefilter for the RESTORE mutation.
/// Under `AI_MEMORY_UNSTAMPED_MUTATION=warn` it is byte-identical to the
/// read-side [`archive_owner_scope_clause`] (the pre-#3124 contract); under
/// `refuse` it drops the unstamped arms and confines the inbox arm to a
/// STAMPED row (an unstamped row is not an addressed inbox row), so the
/// prefilter agrees with the ONE Rust predicate the restore re-checks.
pub(super) fn archive_owner_mutation_clause(
    idx: usize,
    mode: crate::identity::owner_stamp::UnstampedMutationMode,
) -> String {
    if !mode.refuses() {
        return archive_owner_scope_clause(idx);
    }
    let unstamped = crate::identity::owner_stamp::sqlite_unstamped_predicate("metadata");
    format!(
        "(json_extract(metadata, '$.agent_id') = ?{idx} OR \
          (json_extract(metadata, '$.target_agent_id') = ?{idx} AND NOT {unstamped}))"
    )
}

/// #3382 archive ownership SQL prefilter; the final read decision also
/// applies canonical query visibility before pagination or aggregation.
pub(super) fn archive_owner_scope_clause(idx: usize) -> String {
    format!(
        "(json_extract(metadata, '$.agent_id') = ?{idx} OR \
          json_extract(metadata, '$.target_agent_id') = ?{idx} OR \
          json_extract(metadata, '$.agent_id') IS NULL OR \
          json_extract(metadata, '$.agent_id') = '')"
    )
}
