// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub const ERR_MEMORY_INSERT: &str = "MEMORY_INSERT_FAILED";
const ERR_DEDUP_INSERT: &str = "DEDUP_INSERT_FAILED";
const ERR_DEDUP_BUILD: &str = "DEDUP_BUILD_FAILED";

/// v0.7.0 #1416 / RFC-0001 — sqlite SSOT for the L4 layered-capture
/// idempotent write. Both the MCP `memory_capture_turn` handler (which
/// holds a raw `&rusqlite::Connection`) and `SqliteStore::
/// capture_turn_idempotent` (the SAL trait surface) call through here,
/// so the dedup-lookup + atomic three-row insert exists in exactly one
/// place on the sqlite path.
///
/// Mirrors the original inline handler transaction verbatim:
/// 1. dedup SELECT on `(host_session_id, host_turn_index)` (the
///    `IS NOT NULL` predicate pins the partial index from schema v52).
/// 2. On hit → return the existing id with `dedup_hit: true`, no write.
/// 3. On miss → `BEGIN IMMEDIATE` → `insert` (merge upsert) →
///    `transcript_line_dedup` INSERT → `signed_events` chain row →
///    COMMIT; any failure rolls all three rows back atomically.
///
/// # Covenant clause 1 (#2121)
///
/// `substrate_authored` keys the `metadata.why_trace` substrate stamp on the
/// write's AUTHENTICATED ORIGIN, exactly like `SqliteStore::store`/`reflect`
/// key on `CallerContext::bypass_visibility`. `memory_capture_turn` is an
/// ordinary tenant-callable MCP/HTTP tool that stores VERBATIM caller
/// content, so an unconditional stamp here let a zero-privilege tenant
/// defeat `AI_MEMORY_REQUIRE_WHY_TRACE=1` by routing writes through this
/// funnel (the #2110 kind-forge bypass re-committed on a different funnel —
/// #2121 HIGH). Only the authenticated internal principal
/// (`ctx.bypass_visibility`) may pass `true`; a tenant capture with no
/// caller-supplied `metadata.why_trace` is REFUSED under enforce by the
/// `insert` gate (`MEMORY_INSERT_FAILED`). Callers CAN satisfy the gate by
/// supplying `why_trace` in the request `metadata`.
///
/// # Errors
///
/// String-stable codes per the MCP error convention: `DEDUP_QUERY_FAILED`,
/// `TX_BEGIN_FAILED`, `MEMORY_INSERT_FAILED`, `DEDUP_INSERT_FAILED`,
/// `SIGNED_EVENTS_APPEND_FAILED`, `TX_COMMIT_FAILED`.
pub fn capture_turn_idempotent(
    conn: &Connection,
    write: &crate::models::CaptureTurnWrite,
    substrate_authored: bool,
) -> std::result::Result<crate::models::CaptureTurnResult, String> {
    use rusqlite::OptionalExtension;

    // #1579 B6 — the dedup probe fires on EVERY captured turn before
    // any write; `prepare_cached` keeps the per-turn cost at bind+step.
    let existing: Option<String> = conn
        .prepare_cached(
            "SELECT memory_id FROM transcript_line_dedup \
             WHERE host_session_id IS NOT NULL \
               AND host_session_id = ?1 \
               AND host_turn_index = ?2",
        )
        .and_then(|mut stmt| {
            stmt.query_row(
                params![&write.host_session_id, write.host_turn_index],
                |row| row.get(0),
            )
            .optional()
        })
        .map_err(|e| idempotent_err(ERR_DEDUP_QUERY, e))?;

    if let Some(memory_id) = existing {
        return Ok(crate::models::CaptureTurnResult {
            memory_id,
            dedup_hit: true,
        });
    }

    let write_txn =
        connection::WriteTxn::begin(conn).map_err(|e| idempotent_err(ERR_TX_BEGIN, e))?;

    // #3231 — in-tx re-probe. BEGIN IMMEDIATE serializes writers, so a
    // racing first-capture that committed while we waited is now visible.
    // Returning here is first-write-wins: no memory INSERT, no LWW overwrite
    // of the surviving (title, namespace) row. Postgres twin takes a
    // transaction-scoped advisory lock then the same re-probe.
    let existing_in_tx: Option<String> = conn
        .prepare_cached(
            "SELECT memory_id FROM transcript_line_dedup \
             WHERE host_session_id IS NOT NULL \
               AND host_session_id = ?1 \
               AND host_turn_index = ?2",
        )
        .and_then(|mut stmt| {
            stmt.query_row(
                params![&write.host_session_id, write.host_turn_index],
                |row| row.get(0),
            )
            .optional()
        })
        .map_err(|e| idempotent_err(ERR_DEDUP_QUERY, e))?;
    if let Some(memory_id) = existing_in_tx {
        write_txn.commit().map_err(tx_commit_failed)?;
        return Ok(crate::models::CaptureTurnResult {
            memory_id,
            dedup_hit: true,
        });
    }

    let tx_result = (|| -> std::result::Result<String, String> {
        // #2121 (supersedes the #2110/#2113 unconditional stamp) — the
        // substrate why_trace is recorded ONLY for the authenticated internal
        // origin (`substrate_authored` ⟸ `ctx.bypass_visibility`). A tenant
        // capture routes through `insert`, whose why_trace gate REFUSES a
        // why_trace-less turn under AI_MEMORY_REQUIRE_WHY_TRACE=1 — the
        // caller supplies `metadata.why_trace` to clear it. Stamp is
        // idempotent + non-clobbering (a caller-supplied rationale wins).
        let mut captured = write.memory.clone();
        if substrate_authored {
            stamp_substrate_why_trace(&mut captured.metadata);
        }
        // `capture_turn_idempotent` emits its own `memory.capture_turn`
        // signed_event in this same transaction (PG parity), so suppress the
        // generic `memory.stored` audit row inside `insert_inner_with_audit`.
        let inserted_id = insert_core::insert_inner_with_audit(
            conn,
            &captured,
            VvMode::LocalDerived,
            InsertConflictArm::Merge,
            None,
            false,
        )
        .map_err(|e| idempotent_err(ERR_MEMORY_INSERT, e))?;

        conn.prepare_cached(
            "INSERT INTO transcript_line_dedup \
             (sha256, memory_id, host_kind, transcript_path, \
              host_session_id, host_turn_index, recovered_at) \
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6)",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                write.sha256,
                inserted_id,
                write.host_kind,
                write.host_session_id,
                write.host_turn_index,
                write.recovered_at_ms,
            ])
        })
        .map_err(|e| idempotent_err(ERR_DEDUP_INSERT, e))?;

        // #7029 (H1) — test-only fault point between the memories INSERT and
        // the signed-event append; the closure's Err rolls the whole tx back.
        #[cfg(test)]
        if crate::durability::test_faults::fail_before_signed_commit_decision(&inserted_id) {
            return Err(format!(
                "SIGNED_EVENTS_APPEND_FAILED: {}",
                crate::durability::test_faults::INJECTED_BEFORE_SIGNED_COMMIT_MSG
            ));
        }
        #[cfg(all(not(test), feature = "test-support"))]
        if crate::test_hooks::fail_before_signed_commit_decision(&inserted_id) {
            return Err(format!(
                "SIGNED_EVENTS_APPEND_FAILED: {}",
                crate::test_hooks::injected_before_signed_commit_msg()
            ));
        }
        // #7241 - the anchor is emitted when `write_txn` commits.
        let anchor = crate::signed_events::append_signed_event_no_tx(conn, &write.signed_event)
            .map_err(|e| format!("SIGNED_EVENTS_APPEND_FAILED: {e}"))?;
        escalation_deferral::defer_audit_anchor(conn, anchor);

        Ok(inserted_id)
    })();

    match tx_result {
        Ok(memory_id) => {
            write_txn.commit().map_err(tx_commit_failed)?;
            Ok(crate::models::CaptureTurnResult {
                memory_id,
                dedup_hit: false,
            })
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

/// v1.0.0 #3587 U4 — auto-index L4 capture for the CLI `capture-turn`
/// twin and the Claude Code `Stop` hook.
///
/// The Claude Code `Stop` payload carries `last_assistant_message` but
/// no turn index (audit-3587 F8), so the CLI passes
/// `--host-turn-index auto`. This entry point derives the next index
/// for `host_session_id` INSIDE the same `BEGIN IMMEDIATE` transaction
/// that writes the rows, so two Stop hooks racing on one session get
/// distinct indices instead of one turn being swallowed by a
/// same-index dedup hit.
///
/// Two in-transaction dedup guards:
/// 1. **content guard** — the session's LATEST stored turn
///    (`ORDER BY host_turn_index DESC LIMIT 1`) is compared against the
///    incoming content in its STORAGE form: a host re-delivery of the
///    same turn is a `dedup_hit` iff the stored `memories.content`
///    equals the raw incoming text OR its redacted twin
///    ([`crate::secret_screen::redact_for_storage`], which `insert`
///    applies under `AI_MEMORY_SECRET_SCREEN_MODE=redact`). Comparing
///    only the raw text would never match a redacted turn, and scanning
///    every historical row (rather than just the latest) would swallow a
///    legitimate A,B,A turn sequence as two memories;
/// 2. the derived index is `MAX(host_turn_index) + 1` for the session,
///    so it cannot collide with an existing row.
///
/// `build` receives the derived index and returns the fully-prepared
/// write (signature verification + canonical hashing already done by
/// the caller), keeping the verification single-sourced in
/// `prepare_capture_turn`.
///
/// # Errors
///
/// Same string-stable codes as [`capture_turn_idempotent`], plus
/// `DEDUP_BUILD_FAILED` when `build` refuses.
pub fn capture_turn_idempotent_auto<F>(
    conn: &Connection,
    host_session_id: &str,
    content: &str,
    substrate_authored: bool,
    build: F,
) -> std::result::Result<crate::models::CaptureTurnResult, String>
where
    F: FnOnce(i64) -> std::result::Result<crate::models::CaptureTurnWrite, String>,
{
    use rusqlite::OptionalExtension;

    let write_txn =
        connection::WriteTxn::begin(conn).map_err(|e| idempotent_err(ERR_TX_BEGIN, e))?;

    // Guard 1 — the session's LATEST turn (MAX host_turn_index) is the
    // one a host re-delivery repeats. Compare its STORED content against
    // the incoming text both raw and in the storage form `insert` applies
    // (`redact_memory_for_storage` ⇒ `redact_for_storage` under any
    // non-`Off` screen mode): a redacted turn never equals its raw input,
    // so a raw-only compare would re-capture it on every re-delivery.
    // Limiting to the latest row (not every historical row) keeps a
    // legitimate A,B,A sequence as three distinct turns.
    let latest: Option<(String, String)> = conn
        .prepare_cached(
            "SELECT d.memory_id, m.content FROM transcript_line_dedup d \
             JOIN memories m ON m.id = d.memory_id \
             WHERE d.host_session_id IS NOT NULL \
               AND d.host_session_id = ?1 \
             ORDER BY d.host_turn_index DESC \
             LIMIT 1",
        )
        .and_then(|mut stmt| {
            stmt.query_row(params![host_session_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .optional()
        })
        .map_err(|e| idempotent_err(ERR_DEDUP_QUERY, e))?;
    if let Some((memory_id, stored)) = latest {
        // `stored == raw || stored == redacted(raw)`: the raw compare runs
        // first so a clean re-delivery never pays for the screen pass.
        let matches = stored == content
            || crate::secret_screen::redact_for_storage(content)
                .is_some_and(|redacted| redacted == stored);
        if matches {
            write_txn.commit().map_err(tx_commit_failed)?;
            return Ok(crate::models::CaptureTurnResult {
                memory_id,
                dedup_hit: true,
            });
        }
    }

    // Guard 2 — derive the next per-session index in-tx (race-free).
    let next_index: i64 = conn
        .prepare_cached(
            "SELECT COALESCE(MAX(host_turn_index), -1) + 1 FROM transcript_line_dedup \
             WHERE host_session_id IS NOT NULL AND host_session_id = ?1",
        )
        .and_then(|mut stmt| stmt.query_row(params![host_session_id], |row| row.get(0)))
        .map_err(|e| idempotent_err(ERR_DEDUP_QUERY, e))?;

    let write = build(next_index).map_err(|e| idempotent_err(ERR_DEDUP_BUILD, e))?;

    let tx_result = (|| -> std::result::Result<String, String> {
        let mut captured = write.memory.clone();
        if substrate_authored {
            stamp_substrate_why_trace(&mut captured.metadata);
        }
        // `capture_turn_idempotent` emits its own `memory.capture_turn`
        // signed_event in this same transaction (PG parity), so suppress the
        // generic `memory.stored` audit row inside `insert_inner_with_audit`.
        let inserted_id = insert_core::insert_inner_with_audit(
            conn,
            &captured,
            VvMode::LocalDerived,
            InsertConflictArm::Merge,
            None,
            false,
        )
        .map_err(|e| idempotent_err(ERR_MEMORY_INSERT, e))?;

        conn.prepare_cached(
            "INSERT INTO transcript_line_dedup \
             (sha256, memory_id, host_kind, transcript_path, \
              host_session_id, host_turn_index, recovered_at) \
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6)",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                write.sha256,
                inserted_id,
                write.host_kind,
                write.host_session_id,
                write.host_turn_index,
                write.recovered_at_ms,
            ])
        })
        .map_err(|e| idempotent_err(ERR_DEDUP_INSERT, e))?;

        // #7029 (H1) — test-only fault point between the memories INSERT and
        // the signed-event append; the closure's Err rolls the whole tx back.
        #[cfg(test)]
        if crate::durability::test_faults::fail_before_signed_commit_decision(&inserted_id) {
            return Err(format!(
                "SIGNED_EVENTS_APPEND_FAILED: {}",
                crate::durability::test_faults::INJECTED_BEFORE_SIGNED_COMMIT_MSG
            ));
        }
        #[cfg(all(not(test), feature = "test-support"))]
        if crate::test_hooks::fail_before_signed_commit_decision(&inserted_id) {
            return Err(format!(
                "SIGNED_EVENTS_APPEND_FAILED: {}",
                crate::test_hooks::injected_before_signed_commit_msg()
            ));
        }
        // #7241 - the anchor is emitted when `write_txn` commits.
        let anchor = crate::signed_events::append_signed_event_no_tx(conn, &write.signed_event)
            .map_err(|e| format!("SIGNED_EVENTS_APPEND_FAILED: {e}"))?;
        escalation_deferral::defer_audit_anchor(conn, anchor);

        Ok(inserted_id)
    })();

    match tx_result {
        Ok(memory_id) => {
            write_txn.commit().map_err(tx_commit_failed)?;
            Ok(crate::models::CaptureTurnResult {
                memory_id,
                dedup_hit: false,
            })
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

/// #1693 — L2 transcript-recovery idempotent write (sqlite SSOT). The L2
/// sibling of [`capture_turn_idempotent`]: dedup-probe → `BEGIN IMMEDIATE`
/// → insert memory + `transcript_line_dedup` row → `COMMIT`. Differs from
/// the L4 path in two ways: L2 is an unsigned backstop so it appends NO
/// `signed_events` audit row, and it dedups on a DUAL key — the canonical
/// `(host_session_id, host_turn_index)` when the host format provides both
/// (bridging to L4 capture rows for the same turn), OR the content sha
/// (normalized + raw-line, so a host re-serialization can't re-recover an
/// already-captured turn). Reached directly by the sync recover path and via
/// `SqliteStore::recover_turn_idempotent` through the SAL trait (#1693 gives
/// postgres-backed daemons a callable L2 surface).
///
/// # Covenant clause 1 (#2121)
///
/// `substrate_authored` keys the `metadata.why_trace` substrate stamp on the
/// write's AUTHENTICATED ORIGIN (see [`capture_turn_idempotent`]). The
/// in-process L2 recovery walker (`crate::recover`) reads host transcripts
/// off the local disk and passes `true` (a genuine substrate re-store, env
/// #95: never lose a recovered turn); the SAL trait surface threads
/// `ctx.bypass_visibility`, so a tenant-context recover write with no
/// `metadata.why_trace` is REFUSED under enforce by the `insert` gate.
///
/// # Errors
///
/// Returns a stringified failure label (`DEDUP_QUERY_FAILED` /
/// `TX_BEGIN_FAILED` / `MEMORY_INSERT_FAILED` / `DEDUP_INSERT_FAILED` /
/// `TX_COMMIT_FAILED`); the transaction rolls back so an orphaned memory can
/// never exist without its dedup row.
pub fn recover_turn_idempotent(
    conn: &Connection,
    write: &crate::models::RecoverTurnWrite,
    substrate_authored: bool,
) -> std::result::Result<crate::models::RecoverTurnResult, String> {
    use rusqlite::OptionalExtension;

    // Dedup probe 1 — canonical (host_session_id, host_turn_index), when the
    // host format provides both (also bridges to L4 `capture_turn` rows).
    if let (Some(sid), Some(tix)) = (write.host_session_id.as_deref(), write.host_turn_index) {
        let hit: Option<String> = conn
            .prepare_cached(
                "SELECT memory_id FROM transcript_line_dedup \
                 WHERE host_session_id = ?1 AND host_turn_index = ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_row(params![sid, tix], |row| row.get(0))
                    .optional()
            })
            .map_err(|e| format!("DEDUP_SIDTIX_QUERY_FAILED: {e}"))?;
        if let Some(memory_id) = hit {
            return Ok(crate::models::RecoverTurnResult {
                memory_id,
                dedup_hit: true,
            });
        }
    }
    // Dedup probe 2 — content sha (normalized this version writes + raw-line
    // pre-#1573 recoveries wrote).
    let sha_hit: Option<String> = conn
        .prepare_cached("SELECT memory_id FROM transcript_line_dedup WHERE sha256 IN (?1, ?2)")
        .and_then(|mut stmt| {
            stmt.query_row(params![write.normalized_sha256, write.raw_sha256], |row| {
                row.get(0)
            })
            .optional()
        })
        .map_err(|e| format!("DEDUP_SHA_QUERY_FAILED: {e}"))?;
    if let Some(memory_id) = sha_hit {
        return Ok(crate::models::RecoverTurnResult {
            memory_id,
            dedup_hit: true,
        });
    }

    let write_txn =
        connection::WriteTxn::begin(conn).map_err(|e| idempotent_err(ERR_TX_BEGIN, e))?;

    let tx_result = (|| -> std::result::Result<String, String> {
        // #2121 (supersedes the #2110/#2113 unconditional stamp) — stamp the
        // substrate rationale ONLY for the authenticated internal origin; a
        // tenant-context recover write is gated by `insert` under enforce.
        let mut recovered = write.memory.clone();
        if substrate_authored {
            stamp_substrate_why_trace(&mut recovered.metadata);
        }
        // `recover_turn_idempotent` emits its own `memory.capture_turn`
        // signed_event in this same transaction (PG parity).
        let inserted_id = insert_core::insert_inner_with_audit(
            conn,
            &recovered,
            VvMode::LocalDerived,
            InsertConflictArm::Merge,
            None,
            false,
        )
        .map_err(|e| idempotent_err(ERR_MEMORY_INSERT, e))?;
        conn.prepare_cached(
            "INSERT INTO transcript_line_dedup \
             (sha256, memory_id, host_kind, transcript_path, \
              host_session_id, host_turn_index, recovered_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                write.normalized_sha256,
                inserted_id,
                write.host_kind,
                write.transcript_path,
                write.host_session_id,
                write.host_turn_index,
                write.recovered_at_ms,
            ])
        })
        .map_err(|e| idempotent_err(ERR_DEDUP_INSERT, e))?;
        Ok(inserted_id)
    })();

    match tx_result {
        Ok(memory_id) => {
            write_txn.commit().map_err(tx_commit_failed)?;
            Ok(crate::models::RecoverTurnResult {
                memory_id,
                dedup_hit: false,
            })
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

pub(super) fn insert_with_conflict_inner(
    conn: &Connection,
    mem: &Memory,
    mode: ConflictMode,
    vv_mode: VvMode<'_>,
) -> Result<String> {
    // #1955 R45 — record-stop fence (covers the Error / Version branches
    // that do not route through `insert`).
    crate::storage::record_stop::gate_storage_conn(conn)?;
    match mode {
        ConflictMode::Merge => insert_inner(conn, mem, vv_mode, InsertConflictArm::Merge, None),
        ConflictMode::Error => {
            // #10403 — this branch issues its own INSERT (it bypasses
            // `insert`), so it normalises the write clocks itself: the same
            // canonical form and the same refusals as every other funnel.
            let clocked = crate::models::write_clock::canonical_memory_clocks(mem)?;
            let mem = clocked.as_ref().unwrap_or(mem);
            // v0.7.0 L1-6 Deliverable E — fire the pre-write governance
            // hook BEFORE the existence-check `SELECT`. The Merge and
            // Version branches reach the hook via the `insert(..)`
            // tail call below; the `Error` branch needs its own gate
            // because it bypasses `insert` to issue the unannotated
            // INSERT itself. Refusal here returns no row written and
            // no SELECT performed — symmetric with the Merge path.
            consult_governance_pre_write(mem)?;
            // #2059/#2102 — TRACT covenant clause 1: the ConflictMode::Error
            // funnel is the UNCONDITIONAL path used by `db::reflect` (every
            // `memory_reflect` write) + CLI `--on-conflict error` import, so
            // it must consult the why_trace gate exactly like `insert` does.
            // #2110 — the exemption keys on AUTHENTICATED ORIGIN, NOT on the
            // caller-controlled kind: a substrate-internal reflect goes through
            // `SqliteStore::reflect` under `bypass_visibility`, which stamps
            // metadata.why_trace so the write clears this gate; an external
            // `memory_reflect` (tenant ctx) is NOT stamped and IS gated here.
            consult_why_trace_gate(mem)?;
            // #9405 - the ledger projection, the existence check and the
            // INSERT are ONE write transaction (BEGIN IMMEDIATE when the
            // caller holds none): a bind / rebind / revoke cannot commit
            // between the projection read and the row write, so the v102
            // guard never aborts a legitimate write on a stale projection.
            // decision: project inside the transaction over retrying on
            // guard abort, because the retry hides the race and the
            // invariant is one transaction.
            connection::in_write_txn(conn, || -> Result<String> {
                // #8341 - the ledger projection, read inside the row's txn.
                let projected = agent_projection::projected(conn, mem)?;
                let mem = projected.as_ref().unwrap_or(mem);
                // Existence check + INSERT must be atomic against
                // concurrent writers. We rely on the (title, namespace)
                // UNIQUE index — issue a plain INSERT WITHOUT the upsert
                // tail, let SQLite enforce the constraint, and translate
                // the constraint violation into a typed error.
                //
                // The SELECT before INSERT is kept as an up-front read so the
                // typed error message can carry the existing row's id. #9405:
                // it runs inside the same write transaction as the projection
                // and the INSERT, so no other writer slots in between; the
                // UNIQUE translation below stays as the belt for a caller that
                // joined a deferred transaction.
                if let Some(existing_id) =
                    find_by_title_namespace(conn, &mem.title, &mem.namespace, None)?
                {
                    return Err(ConflictError {
                        existing_id,
                        title: mem.title.clone(),
                        namespace: mem.namespace.clone(),
                    }
                    .into());
                }
                let tags_json = serde_json::to_string(&mem.tags)?;
                // #10391 / #10397 — derive local `version_vector` on
                // `ConflictMode::Error` (dropping forged caller entries and
                // clamping far-future clocks, parity with `insert_inner`).
                let stamped_metadata = version_vector_10397::derive_insert_metadata(
                    conn,
                    mem,
                    vv_mode,
                    InsertConflictArm::Refuse,
                )?;
                let metadata_json = serde_json::to_string(&stamped_metadata)?;
                // v0.7.0 Form 4 — encode citations + source_span for the
                // schema v38 TEXT columns. Mirrors the encode in
                // `insert(...)` above; the ConflictMode::Error path lands
                // here on the first-write happy path and must persist the
                // provenance columns the caller supplied.
                let citations_json = serde_json::to_string(&mem.citations)?;
                let source_span_json = match mem.source_span {
                    Some(span) => Some(serde_json::to_string(&span)?),
                    None => None,
                };
                // v0.7.0 Form 5 — encode confidence-provenance fields for
                // the schema v39 TEXT columns. Mirrors the encode in
                // `insert(...)` above.
                let confidence_signals_json = match &mem.confidence_signals {
                    Some(s) => Some(serde_json::to_string(s)?),
                    None => None,
                };
                // v0.7.0 polish PERF-8 (#781) — same denormalised mention
                // tag wired here so the ConflictMode::Error path (used by
                // `storage::reflect`) populates the indexed column on the
                // first-write happy path; otherwise the auto-persona matcher
                // would miss every reflection minted via reflect.
                let mentioned_entity_id = extract_mentioned_entity_id(mem);
                // #228 Commit B — at-rest content encryption on the
                // ConflictMode::Error first-write path (used by db::reflect).
                // Mirrors `insert`: seal content to the per-agent key when
                // enabled, store the placeholder + envelope; None (default)
                // stores plaintext verbatim with a NULL envelope.
                //
                // v1.0.0 #2383 (N1) — DELIBERATELY still the INCOMING agent id,
                // NOT `seal_content_for_upsert`. This statement has NO `ON
                // CONFLICT` arm: it REFUSES a `(title, namespace)` duplicate
                // outright, so the row it writes is always a fresh genesis row
                // whose retained `agent_id` IS the incoming one. There is no
                // existing-wins overlay here and therefore no identity to
                // reconcile against — adding the pre-read would be a pure cost.
                let agent_id = memory_agent_id(mem);
                let sealed = seal_content_guarded_bound(conn, &mem.content, agent_id, &mem.id)?;
                let content_to_store = sealed
                    .as_ref()
                    .map_or(mem.content.as_str(), |(_, ph)| ph.as_str());
                let encrypted_envelope: Option<&[u8]> =
                    sealed.as_ref().map(|(env, _)| env.as_slice());
                // v0.9.0 G8 (#1825) — stamp the content-id from the PLAINTEXT
                // genesis identity (never the ciphertext placeholder). This is
                // a genesis INSERT (refuses duplicates), so the pair always
                // lands.
                let cid_stamp = crate::identity::cid::stamp_memory_cid(mem);
                // v0.7.0 L1-1 wave merge — include the `memory_kind` column.
                // This INSERT path was added by the fix-campaign R1-M3
                // (ConflictMode::Error refuses duplicates) and originally
                // omitted the new L1-1 column because L1-1 was authored
                // against the pre-fix-campaign storage layer. Without
                // memory_kind here, a `db::reflect` call (which uses
                // `insert_with_conflict(.., ConflictMode::Error)`) loses
                // its `MemoryKind::Reflection` typing and the stored row
                // falls back to the column DEFAULT 'observation'.
                let actual_id: String = returning_drain_10607::insert_conflict_error_row(
                    conn,
                    mem,
                    content_to_store,
                    &tags_json,
                    &metadata_json,
                    &citations_json,
                    source_span_json.as_deref(),
                    confidence_signals_json.as_deref(),
                    mentioned_entity_id.as_deref(),
                    encrypted_envelope,
                    &cid_stamp,
                )
                .map_err(|e| {
                    // Translate a UNIQUE constraint violation that
                    // raced past the SELECT into the typed error so
                    // callers see the same shape on TOCTOU as on the
                    // happy path.
                    let msg = e.to_string();
                    if msg.contains("UNIQUE constraint failed") {
                        anyhow::Error::new(ConflictError {
                            existing_id: String::new(),
                            title: mem.title.clone(),
                            namespace: mem.namespace.clone(),
                        })
                    } else {
                        e.into()
                    }
                })?;
                Ok(actual_id)
            })
        }
        ConflictMode::Version => {
            let resolved_title = next_versioned_title(conn, &mem.title, &mem.namespace)?;
            let mut versioned = mem.clone();
            versioned.title = resolved_title;
            // The chosen title is fresh — fall into the plain insert
            // path (which still calls into the upsert SQL, but the
            // upsert branch is unreachable for a fresh title).
            insert_inner(conn, &versioned, vv_mode, InsertConflictArm::Merge, None)
        }
    }
}
