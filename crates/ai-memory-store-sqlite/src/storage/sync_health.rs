// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Tracing target and message for incomplete WAL TRUNCATE checkpoints (#10830 SRE-P0-1).
const T_SYNC_HEALTH: &str = "ai_memory::storage::sync_health";
const M_WAL_CKPT_INCOMPLETE: &str =
    "WAL TRUNCATE checkpoint incomplete (active reader or lock prevented full truncation)";

/// Checkpoint WAL (`TRUNCATE`) for clean shutdown and verify completion.
///
/// Queries `(busy, log, checkpointed)` from `PRAGMA wal_checkpoint(TRUNCATE)`
/// instead of discarding the result row via `pragma_update`. Returns an error
/// (and emits a `WARN`) if `busy != 0 || checkpointed < log`, ensuring shutdown
/// certification never falsely claims a clean checkpoint while active readers
/// pin WAL frames. Non-WAL databases return `(0, -1, -1)`, which passes.
///
/// # Errors
///
/// Propagates any SQLite error or returns an error when WAL truncation is
/// incomplete (`busy != 0 || checkpointed < log`).
pub fn checkpoint(conn: &Connection) -> Result<()> {
    use anyhow::Context as _;
    let (busy, log, checkpointed): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .context("PRAGMA wal_checkpoint(TRUNCATE) failed")?;
    if busy != 0 || checkpointed < log {
        tracing::warn!(target: T_SYNC_HEALTH, busy, log, checkpointed, "{M_WAL_CKPT_INCOMPLETE}");
        anyhow::bail!(
            "WAL TRUNCATE checkpoint incomplete (busy={busy}, log={log}, checkpointed={checkpointed})"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Phase 3 foundation (issue #224) — sync_state helpers.
//
// These are additive: they do not change how the existing `ai-memory sync`
// command behaves in v0.6.0 GA. They exist so HTTP sync endpoints and the
// CRDT-lite merge follow-up can durably track "last updated_at seen from
// peer X" per local agent.
// ---------------------------------------------------------------------------

/// Record the latest `updated_at` this local agent has observed from `peer_id`.
/// Monotonic by timestamp — older writes do not overwrite newer ones.
/// Lazily creates the row on first observation.
pub fn sync_state_observe(
    conn: &Connection,
    agent_id: &str,
    peer_id: &str,
    seen_at: &str,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
         VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(agent_id, peer_id) DO UPDATE SET \
            last_seen_at = CASE WHEN excluded.last_seen_at > last_seen_at \
                                THEN excluded.last_seen_at \
                                ELSE last_seen_at END, \
            last_pulled_at = excluded.last_pulled_at",
        params![agent_id, peer_id, seen_at, now],
    )?;
    Ok(())
}

/// v0.8.0 Pillar-3 (#1709) / #224 Task 3a.1 — CRDT-lite merge: fold an
/// `incoming` peer vector clock into `agent_id`'s persisted sync-state
/// via pointwise max. Each `(peer, last_seen_at)` entry is applied
/// through the same monotonic [`sync_state_observe`] upsert, so an older
/// incoming timestamp never regresses a newer stored entry, and peers
/// the receiver had not yet seen are added.
///
/// Additive over [`sync_state_observe`]: where `observe` advances ONE
/// `(peer, ts)` entry, this enriches the stored receiver clock with
/// EVERY peer the sender has observed, so the receiver's vector clock
/// reflects the full transitive set of peer timestamps — the
/// reconciliation foundation for redundant-push short-circuiting.
pub fn sync_state_merge(
    conn: &Connection,
    agent_id: &str,
    incoming: &crate::models::VectorClock,
) -> Result<()> {
    for (peer_id, seen_at) in &incoming.entries {
        sync_state_observe(conn, agent_id, peer_id, seen_at)?;
    }
    Ok(())
}

/// v1.0.0 #2718 / CB-14 (relates #2670) — per-key-AUTHORIZED CRDT-lite
/// fold. The un-gated [`sync_state_merge`] folds EVERY entry a sender
/// puts in its `sender_clock`, which lets a hostile / buggy peer A
/// inject an arbitrarily-high timestamp for peer B's key and permanently
/// PIN B's cursor (every later pull from B then returns zero rows and
/// nothing can lower it without a manual DB edit — the #2670 class of
/// cursor poisoning).
///
/// This variant gates each entry: it folds ONLY the entry keyed by
/// `authorized_peer` — the OWN key of the peer that sent the push — so a
/// peer can advance its own clock entry and NOTHING ELSE. Peer A's push
/// can never move peer B's clock entry. Entries for any other key are
/// dropped (a peer is not authorized to advance a key that is not its
/// own). Monotonic via [`sync_state_observe`]: an older incoming
/// timestamp still never regresses the stored entry.
pub fn sync_state_merge_authorized(
    conn: &Connection,
    agent_id: &str,
    authorized_peer: &str,
    incoming: &crate::models::VectorClock,
) -> Result<()> {
    if let Some(seen_at) = incoming.entries.get(authorized_peer) {
        sync_state_observe(conn, agent_id, authorized_peer, seen_at)?;
    }
    Ok(())
}

/// Load the full vector clock for `agent_id` — the set of
/// (`peer_id` -> `last_seen_at`) this local agent tracks.
pub fn sync_state_load(conn: &Connection, agent_id: &str) -> Result<crate::models::VectorClock> {
    let mut stmt =
        conn.prepare("SELECT peer_id, last_seen_at FROM sync_state WHERE agent_id = ?1")?;
    let rows = stmt.query_map(params![agent_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut clock = crate::models::VectorClock::default();
    for row in rows {
        let (peer, at) = row?;
        clock.entries.insert(peer, at);
    }
    Ok(clock)
}

/// Look up this peer's last-push watermark for `peer_id`. Returns `None`
/// if we've never successfully pushed to them (foundation-era rows also
/// return `None` because the column was added in schema v12).
#[must_use]
#[allow(dead_code)] // called via lib crate (daemon_runtime); bin sees it as unused
pub fn sync_state_last_pushed(conn: &Connection, agent_id: &str, peer_id: &str) -> Option<String> {
    conn.query_row(
        "SELECT last_pushed_at FROM sync_state WHERE agent_id = ?1 AND peer_id = ?2",
        params![agent_id, peer_id],
        |r| r.get::<_, Option<String>>(0),
    )
    .ok()
    .flatten()
}

/// v1.0.0 #3655 — record that `peer_id` ANSWERED a pull just now, apart
/// from any data watermark. Called on every 2xx pull with a parseable
/// envelope — empty window included — so a quiet, reachable peer is never
/// mistaken for a stale one. `catchup_interval_secs` is the cadence of the
/// loop that pulled (`None` when the writer did not know it; stored as NULL,
/// never as a default), so an offline reader can apply the SAME reachability
/// window the live daemon uses (#3654). Monotonic: an older stamp never
/// regresses a newer one.
///
/// # Errors
///
/// Propagates the underlying `rusqlite` error.
pub fn sync_peer_record_contact(
    conn: &Connection,
    agent_id: &str,
    peer_id: &str,
    catchup_interval_secs: Option<u64>,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    let cadence: Option<i64> = catchup_interval_secs.map(|s| i64::try_from(s).unwrap_or(i64::MAX));
    conn.execute(
        "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, catchup_interval_secs) \
         VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(agent_id, peer_id) DO UPDATE SET \
            last_contact_at = CASE WHEN excluded.last_contact_at > last_contact_at \
                                   THEN excluded.last_contact_at \
                                   ELSE last_contact_at END, \
            catchup_interval_secs = COALESCE(excluded.catchup_interval_secs, catchup_interval_secs)",
        params![agent_id, peer_id, now, cadence],
    )?;
    Ok(())
}

/// #8743 — the pull cursor a row created by the PUSH half carries: the RFC
/// 3339 floor, lexically below every real stamp, so it claims no pull progress.
pub const SYNC_STATE_NO_PULL_CURSOR: &str = "0001-01-01T00:00:00Z";

/// Record that local memories up to `updated_at = pushed_at` have been
/// accepted by `peer_id`. Creates the row if it doesn't exist; monotonic.
/// #8743 — a created row's pull cursor is [`SYNC_STATE_NO_PULL_CURSOR`],
/// never `now`: a push must not move the pull past rows not yet received.
#[allow(dead_code)] // called via lib crate (daemon_runtime); bin sees it as unused
pub fn sync_state_record_push(
    conn: &Connection,
    agent_id: &str,
    peer_id: &str,
    pushed_at: &str,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at, last_pushed_at) \
         VALUES (?1, ?2, ?5, ?3, ?4) \
         ON CONFLICT(agent_id, peer_id) DO UPDATE SET \
            last_pushed_at = CASE \
                WHEN excluded.last_pushed_at IS NULL THEN last_pushed_at \
                WHEN last_pushed_at IS NULL THEN excluded.last_pushed_at \
                WHEN excluded.last_pushed_at > last_pushed_at THEN excluded.last_pushed_at \
                ELSE last_pushed_at END",
        params![agent_id, peer_id, now, pushed_at, SYNC_STATE_NO_PULL_CURSOR],
    )?;
    Ok(())
}

/// Return memories whose `updated_at > since`, ordered by `updated_at`
/// ascending. Used by `GET /api/v1/sync/since` to stream incremental
/// updates to a peer. Caps at `limit` rows (caller-chosen pagination).
pub fn memories_updated_since(
    conn: &Connection,
    since: Option<&str>,
    limit: usize,
) -> Result<Vec<Memory>> {
    Ok(memories_updated_since_counted(conn, since, limit)?.0)
}

/// v1.0.0 #2718 / CB-14 / F7 — the tie-group-safe sibling of
/// [`memories_updated_since`]: returns the projected `Vec<Memory>` PLUS
/// the RAW pre-drop SQL row count — the number of rows the `LIMIT`
/// returned BEFORE undecryptable rows were dropped by the #2383
/// `flatten` below.
///
/// `GET /api/v1/sync/since`'s `next_since_watermark` truncation
/// detection MUST compare THIS raw count against `limit`, never the
/// post-drop `Vec` length: one undecryptable row in an otherwise-full
/// page makes the post-drop length look short, which advances the pull
/// watermark over a straddling tie group and silently drops the rows
/// that share the boundary timestamp beyond the `LIMIT` — a data-loss
/// bug. The raw count is the honest "was this page truncated?" signal.
pub fn memories_updated_since_counted(
    conn: &Connection,
    since: Option<&str>,
    limit: usize,
) -> Result<(Vec<Memory>, usize)> {
    memories_updated_since_cursor_counted(conn, since, None, limit)
}

/// #9600 — composite `(updated_at, id)` cursor sibling of
/// [`memories_updated_since_counted`]. Orders deterministically by
/// `updated_at ASC, id ASC` and, when `after_id` is `Some` alongside
/// `since = Some(ts)`, continues within the boundary tie group via the
/// sargable predicate `updated_at >= ?1 AND (updated_at > ?1 OR id > ?2)`
/// so a tie group spanning `limit` drains completely without skipping rows.
pub fn memories_updated_since_cursor_counted(
    conn: &Connection,
    since: Option<&str>,
    after_id: Option<&str>,
    limit: usize,
) -> Result<(Vec<Memory>, usize)> {
    // #1028 (HIGH, 2026-05-21) — REVERTED 2026-05-21 via QC pass-2.
    // The first-pass fix added a SAL-level
    // `COALESCE(scope, 'private') <> 'private'` filter here on the
    // grounds of "defense-in-depth". That was wrong: the federation
    // visibility gate (federation_legacy_row_visibility_978 + the
    // dispatch logic in src/federation/) is a RICHER contract than
    // pure scope=private — it handles owner-signed-private projection
    // back to the owner peer, inbox-target private projection, and
    // federation_share opt-in on legacy rows. The SAL-level filter
    // bypassed those branches and broke 5 federation tests. The
    // visibility gate runs DOWNSTREAM of this method and already
    // refuses to project rows that shouldn't federate. The proper
    // fix would belong in the federation handler (or the visibility
    // gate audit) — tracked under follow-up rather than at the SAL.
    // #1476 — sargable split, mirrors src/store/postgres.rs. The former
    // `(?1 IS NULL OR updated_at > ?1)` predicate is non-sargable: SQLite
    // cannot use `idx_memories_updated_at` to satisfy an OR-NULL branch,
    // so it falls back to a full table scan. Splitting on `since` lets
    // the None path read in index order (no predicate) and the Some path
    // use the index as a range bound (`updated_at > ?1`), each with
    // early-stop under the LIMIT.
    // #228 Commit B — `encrypted_envelope` is included so `row_to_memory`
    // decrypts at-rest content on this federation catch-up outbound path
    // (the receiver re-seals under its own local key via `insert_if_newer`).
    // Omitting it would let the column read as NULL and serve the empty
    // placeholder as the peer's content. `row_to_memory` reads every
    // column BY NAME, never by ordinal, so this list's ORDER is free but
    // its MEMBERSHIP is load-bearing (see the #2384 note below).
    //
    // #2303 — this decrypt is LOAD-BEARING for `apply_remote_memory`
    // receive-seal safety: a sealed row's `content` column is a `""`
    // sentinel (see `encryption::seal_content`), and if this send path
    // ever shipped that placeholder instead of decrypted plaintext, the
    // receiver would re-seal an empty string under its own key —
    // content='' + a fresh envelope, an unrecoverable silent content
    // loss with no error anywhere in the pipe. Do not remove this
    // decrypt or narrow the projection so that `encrypted_envelope` stops
    // being selected. Pinned by
    // `tests/encryption_at_rest.rs::federation_send_list_updated_since_decrypts_2303`.
    //
    // v1.0.0 #2384 (N2) — this list MUST name EVERY column `row_to_memory`
    // reads. Pre-#2384 it named only 16 of them; the mapper reads BY NAME,
    // so every unnamed column silently resolved to its Rust-side DEFAULT
    // and the receiving peer then DURABLY PERSISTED those defaults via
    // `apply_remote_memory` → `insert_if_newer`. A `Decision`-kind row with
    // a bitemporal validity window crossed the node boundary as an
    // `Observation` with valid_from/valid_until stripped, `version` reset to
    // 1, and cid / lifecycle_state / source_uri / citations / source_span /
    // entity_id / persona_version / reflection_depth / confidence_* all
    // defaulted — silent, durable, cross-node corruption of the
    // source-of-truth metadata. The postgres twin
    // (`PostgresStore::list_memories_updated_since`) selects `*` and never
    // had the defect, so a MIXED fleet corrupted rows only on the sqlite hop.
    //
    // Why an explicit list and not `*`: `memories` carries 39 columns, 8 of
    // which the mapper never reads — including `embedding` (up to 3072xf32 =
    // 12 KiB/row). `SELECT *` makes SQLite decode all 39 per row on a
    // LIMIT-bounded catch-up page for no gain; measured on a 2000-row corpus
    // with a 12 KiB embedding on every row, 20x1000-row pages:
    // `*` = 1160-1218 ms vs this list = 1011-1018 ms (~+14%, ~+7 us/row).
    // Federation catch-up is exactly the path that accumulates corpus-scale
    // backlogs (#1578/#1579 B5), so that cost is not academic. Excluding the
    // embedding columns is also CORRECT, not merely cheap: per #2167 a vector
    // from the SENDER's embedding space must never be adopted by a receiver
    // on a different space — the receiver re-derives its own from the durable
    // TEXT, the North-Star "derived artifacts are disposable + regenerable"
    // rule. The other exclusions are storage-internal (`cid_genesis`,
    // `atom_of`, `atomised_into`, `mentioned_entity_id`) or denormalised from
    // a projected carrier (`kind_provenance`, whose durable home is
    // `metadata`); none is a `Memory` field, so none can cross the wire
    // regardless of the projection.
    //
    // The list cannot silently drift back, which is what made the hand-list
    // safe to keep. Three guards in
    // `tests/federation_catchup_column_fidelity_2384.rs` fail CLOSED:
    //   * a full-field parity test — the SEND path must return a `Memory`
    //     identical to the targeted `SELECT *` read of a row whose every
    //     field holds a non-default value (drops ANY column named here);
    //   * a column census — every `memories` column must be classified as
    //     projected-here or documented-derived, so a future migration's
    //     column cannot escape the decision;
    //   * a `Memory::FIELD_COUNT` pin — a new struct field forces the
    //     fixture to cover it.
    // #3404-AMEND F1 — one derivation, no shadow list: this SELECT projects
    // the ONE canonical list via `memory_row_columns("")`, so dropping a
    // column from `Memory::READ_COLUMNS` changes this query too (seam-mutated
    // in the amend report). No alias in the projection → unqualified column.
    let cols = memory_row_columns("");
    let base = format!("SELECT {cols} FROM memories ");
    // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list. A
    // Tombstoned/Quarantined row must not relay onward on this federation
    // catch-up outbound path (honest caveat: quarantined rows black-hole
    // until dequarantine). No alias in the projection → unqualified column.
    let lifecycle_vis = crate::models::lifecycle_visible_clause("");
    let rows = match (since, after_id) {
        (None, _) => {
            let mut stmt = conn.prepare(&format!(
                "{base} WHERE 1=1 {lifecycle_vis} ORDER BY updated_at ASC, id ASC LIMIT ?1"
            ))?;
            stmt.query_map(params![limit], row_to_memory_scan)?
                .collect::<rusqlite::Result<Vec<_>>>()
        }
        (Some(s), None) => {
            let mut stmt = conn.prepare(&format!(
                "{base} WHERE updated_at > ?1 {lifecycle_vis} ORDER BY updated_at ASC, id ASC LIMIT ?2"
            ))?;
            stmt.query_map(params![s, limit], row_to_memory_scan)?
                .collect::<rusqlite::Result<Vec<_>>>()
        }
        (Some(s), Some(id)) => {
            let mut stmt = conn.prepare(&format!(
                "{base} WHERE updated_at >= ?1 AND (updated_at > ?1 OR id > ?2) {lifecycle_vis} \
                 ORDER BY updated_at ASC, id ASC LIMIT ?3"
            ))?;
            stmt.query_map(params![s, id, limit], row_to_memory_scan)?
                .collect::<rusqlite::Result<Vec<_>>>()
        }
    };
    // v1.0.0 #2383 (N1) — a row this node cannot decrypt cannot be relayed
    // (the send path MUST ship plaintext, see the projection note above), so it is
    // SKIPPED with a WARN instead of failing the entire catch-up batch. It
    // stays on disk and replicates as soon as its keypair is restored.
    //
    // #2718 / F7 — `raw_count` is the number of SQL rows the `LIMIT`
    // returned BEFORE the drop below. The tie-group truncation guard in
    // `next_since_watermark` keys off THIS value, never the post-`flatten`
    // length, so one undecryptable row can no longer make a full page look
    // short and advance the watermark over a straddling tie group.
    let rows = rows?;
    let raw_count = rows.len();
    let mems: Vec<Memory> = rows.into_iter().flatten().collect();
    Ok((mems, raw_count))
}

/// v1.0.0 #2579 — the FTS5 external-content integrity-check command.
/// DELIBERATELY not on any per-request path: it re-tokenizes every row of
/// `memories` and is prepared as a WRITER, so it holds the WAL write lock
/// for its whole O(corpus) duration. Reached only from
/// [`crate::background::fts_integrity`] (paced) and the doctor's Index
/// section on a writable connection. The `ai-memory doctor` verb opens the
/// database read-only (#3434), so it reports `not_observed` for this check
/// and never runs it.
///
/// #4036 / #9128: `rank = 1` makes FTS5 compare every posting with the
/// external `memories` content. The default form (no rank) only checks the
/// internal index structure and certifies stale, missing or ghost postings
/// as healthy, so the paced worker and the `/health` and
/// `/monitoring/status` surfaces that read its cached verdict reported "ok"
/// while a live memory was absent from the index. The check holds the
/// writer lock for a time linear in the corpus with no runtime cap
/// (PRE-EXISTING #9181).
const SQL_FTS_INTEGRITY_CHECK: &str =
    "INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1)";

/// A term deliberately absent from any real corpus, so the liveness probe
/// below is a single miss in the FTS5 segment index rather than a doclist walk.
const FTS_LIVENESS_PROBE_TERM: &str = "aimemoryftslivenessprobe";

/// v1.0.0 #2579 — the O(1) FTS5 REACHABILITY probe.
const SQL_FTS_LIVENESS_PROBE: &str =
    "SELECT rowid FROM memories_fts WHERE memories_fts MATCH ?1 LIMIT 1";

/// v1.0.0 #2579 — O(1) connection probe: prove the handle answers SQL at all.
///
/// # Errors
///
/// Propagates the rusqlite error when the connection is unusable.
pub fn ping(conn: &Connection) -> Result<()> {
    let _: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
    Ok(())
}

/// v1.0.0 #2579 — O(1) FTS5 REACHABILITY probe.
///
/// A `MATCH` for a term that is not in the vocabulary resolves to one lookup
/// in the segment b-tree: it proves the `fts5` module is registered and the
/// shadow tables (`memories_fts_data` / `_idx` / `_config`) are readable,
/// which can expose missing shadow tables. It does not inspect sync triggers
/// or detect stale postings. This `SELECT` takes no write lock; its cost
/// is independent of corpus size (measured <0.1 ms warm at both 8k and 130k
/// rows).
///
/// It proves the index is REACHABLE. It does NOT prove the index AGREES with
/// the `memories` table — that is [`fts_integrity_check`], and `/health`
/// reports its cached verdict separately so the two are never conflated.
///
/// # Errors
///
/// Propagates the rusqlite error when the FTS5 index cannot be queried.
pub fn fts_probe(conn: &Connection) -> Result<()> {
    use rusqlite::OptionalExtension;
    let _: Option<i64> = conn
        .query_row(
            SQL_FTS_LIVENESS_PROBE,
            params![FTS_LIVENESS_PROBE_TERM],
            |r| r.get(0),
        )
        .optional()?;
    Ok(())
}

/// LIVENESS probe — O(1), fixed statement set, no write lock.
///
/// v1.0.0 #2579: this used to run `SELECT COUNT(*) FROM memories` plus the
/// full FTS5 `'integrity-check'`, i.e. O(corpus) work on the endpoint
/// Kubernetes/systemd scrape on a fixed interval — 69.6 ms at 7.9k rows,
/// extrapolating to seconds at 1M, at which point the orchestrator kills
/// HEALTHY pods on exactly the largest nodes. The deep check now runs on a
/// paced background cadence ([`crate::background::fts_integrity`]) and
/// `/health` renders its CACHED verdict, so the fail-closed contract is
/// preserved while the probe itself is constant-time.
///
/// # Errors
///
/// Propagates the rusqlite error when either probe fails.
pub fn health_check(conn: &Connection) -> Result<bool> {
    ping(conn)?;
    fts_probe(conn)?;
    Ok(true)
}

/// DEEP check — verify the FTS5 index against its content table.
///
/// O(corpus) by construction, and a WRITER. Callers must be paced and
/// off the request path; see [`SQL_FTS_INTEGRITY_CHECK`].
///
/// # Errors
///
/// Propagates the rusqlite error. A `SQLITE_CORRUPT` / `SQLITE_CORRUPT_VTAB`
/// code means the index disagrees with `memories`; anything else is
/// operational (lock contention, an unopenable file) and callers MUST NOT
/// treat it as a corruption verdict.
pub fn fts_integrity_check(conn: &Connection) -> Result<()> {
    conn.execute(SQL_FTS_INTEGRITY_CHECK, [])?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Namespace standards
// ---------------------------------------------------------------------------

#[cfg(test)]
mod wal_checkpoint_10830_tests {
    use super::*;

    /// SRE-P0-1 (#10830): `checkpoint` must inspect `(busy, log, checkpointed)`
    /// from `PRAGMA wal_checkpoint(TRUNCATE)` and return `Err` when an active
    /// reader blocks WAL truncation (`busy != 0 || checkpointed < log`).
    #[test]
    fn checkpoint_errors_when_active_reader_blocks_wal_truncation_10830() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("temp db");
        let writer = crate::storage::open(tmp.path()).expect("open writer");
        let now = Utc::now().to_rfc3339();
        writer
            .execute(
                "INSERT INTO memories \
                 (id, tier, namespace, title, content, tags, priority, confidence, \
                  source, access_count, created_at, updated_at, metadata, reflection_depth) \
                 VALUES ('ckpt-1', 'mid', 'ns', 't', 'c', '[]', 5, 1.0, 's', 0, ?1, ?1, '{}', 0)",
                params![now],
            )
            .expect("seed memory");

        // Open a read-only connection and hold an active read transaction so
        // SQLite cannot truncate the WAL while this reader holds a read-mark.
        let reader = crate::storage::open_read_only(tmp.path()).expect("open reader");
        reader
            .execute_batch("BEGIN DEFERRED;")
            .expect("begin read txn");
        let count: i64 = reader
            .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .expect("reader count");
        assert_eq!(count, 1);

        // Insert a second frame so the WAL has frames ahead of the reader's
        // snapshot and TRUNCATE cannot complete.
        writer
            .execute(
                "INSERT INTO memories \
                 (id, tier, namespace, title, content, tags, priority, confidence, \
                  source, access_count, created_at, updated_at, metadata, reflection_depth) \
                 VALUES ('ckpt-2', 'mid', 'ns', 't2', 'c2', '[]', 5, 1.0, 's', 0, ?1, ?1, '{}', 0)",
                params![now],
            )
            .expect("seed second memory");

        let err = checkpoint(&writer)
            .expect_err("checkpoint must fail when an active reader blocks WAL truncation");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("busy=") && msg.contains("log=") && msg.contains("checkpointed="),
            "error must report (busy, log, checkpointed), got: {msg}"
        );

        // Once the reader ends its transaction, TRUNCATE must succeed cleanly.
        reader.execute_batch("COMMIT;").expect("end read txn");
        drop(reader);
        checkpoint(&writer).expect("checkpoint must succeed after reader releases WAL");
    }

    /// Non-WAL (in-memory) DB returns `(0, -1, -1)` from `PRAGMA wal_checkpoint`;
    /// `checkpoint` must treat `(busy=0, log=-1, checkpointed=-1)` as clean.
    #[test]
    fn checkpoint_succeeds_on_non_wal_in_memory_db_10830() {
        let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open :memory:");
        checkpoint(&conn).expect("in-memory non-WAL checkpoint must succeed");
    }
}
