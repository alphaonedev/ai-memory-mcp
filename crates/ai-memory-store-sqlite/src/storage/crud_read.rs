// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub fn get(conn: &Connection, id: &str) -> Result<Option<Memory>> {
    let mut stmt = conn.prepare_cached(SQL_SELECT_MEMORY_ROW_BY_ID)?;
    let mut rows = stmt.query_map(params![id], row_to_memory)?;
    match rows.next() {
        // Ordinary read lane: hide system-only states (quarantined /
        // tombstoned). The shared SQL stays unfiltered so update() can
        // still see those rows (#2402).
        Some(Ok(m)) => Ok(m.lifecycle_state.is_recall_visible().then_some(m)),
        Some(Err(e)) => Err(e.into()),
        None => Ok(None),
    }
}

/// v1.0.0 #3270 — UNFILTERED single-row read for AUTHZ decisions.
///
/// Identical to [`get`] except it does NOT fold non-recall-visible
/// lifecycle states (`Quarantined` / `Tombstoned`) into `Ok(None)`: it
/// returns the raw row whatever its lifecycle state, or `Ok(None)` only
/// when the id genuinely has no row.
///
/// This exists because #3235 made [`get`] hide tombstoned/quarantined rows
/// (correctly, for the recall lane). The caller-owns gates in front of the
/// lineage / find_paths / kg_timeline traversals must decide ownership over
/// the ROW THAT EXISTS — a hidden row still has an owner and its ancestry
/// must not leak cross-principal. Reading through [`get`] there let a hidden
/// row's `Ok(None)` short-circuit the gate, so a non-owner walked it. Gates
/// must run their ownership predicate on this unfiltered read and refuse a
/// non-owner regardless of lifecycle state, while the owner keeps access to
/// their own tombstoned row's conserved lineage (the point of the walk).
///
/// This is an authz-precondition read ONLY. It is NOT a recall/list/get
/// surface — never route caller-facing content reads through it, or hidden
/// rows would leak back into the read lanes #3235 closed.
pub fn get_any(conn: &Connection, id: &str) -> Result<Option<Memory>> {
    let mut stmt = conn.prepare_cached(SQL_SELECT_MEMORY_ROW_BY_ID)?;
    let mut rows = stmt.query_map(params![id], row_to_memory)?;
    match rows.next() {
        Some(Ok(m)) => Ok(Some(m)),
        Some(Err(e)) => Err(e.into()),
        None => Ok(None),
    }
}

/// Batch-fetch memories by ID. Mirrors [`get`] but issues a single
/// `WHERE id IN (?, ?, ...)` SELECT instead of N per-id round-trips.
///
/// v0.7.0 #981 — used by the HNSW [`semantic_phase`] recall branch
/// where ANN-hit batches of 50–250 IDs need to materialise as
/// `Memory` rows; the per-id `get` loop was 5–10× slower on a warm
/// cache and extended the DB-mutex hold (which compounds the
/// single-connection serialization the daemon ships with on sqlite).
///
/// Returns a `HashMap<String, Memory>` keyed by id so the caller can
/// re-apply the original hit ordering via the HNSW hit list.
///
/// Chunks ids into batches of 500 to stay well under SQLite's default
/// `SQLITE_LIMIT_VARIABLE_NUMBER = 999` regardless of how the operator
/// has compiled their sqlite (Debian ships 999, Alpine ships 250000;
/// 500 is a safe middle ground that also keeps the prepared-statement
/// plan reusable across calls).
///
/// Empty `ids` short-circuits to an empty map without touching the
/// connection. Missing rows are silently skipped — the caller can
/// observe via `fetched.get(&id).is_none()` and fall through to
/// whatever default the original per-id path would have produced.
pub fn get_many(conn: &Connection, ids: &[String]) -> Result<HashMap<String, Memory>> {
    let mut out: HashMap<String, Memory> = HashMap::with_capacity(ids.len());
    if ids.is_empty() {
        return Ok(out);
    }
    const CHUNK: usize = 500;
    for chunk in ids.chunks(CHUNK) {
        let placeholders = std::iter::repeat("?")
            .take(chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!("SELECT * FROM memories WHERE id IN ({placeholders})");
        let mut stmt = conn.prepare(&sql)?;
        // v1.0.0 #2383 (N1) — bulk fetch is a discovery scan: an
        // undecryptable row is omitted (WARN + metric) rather than failing
        // the whole batch. Callers already treat a missing id as "not
        // fetched" (see the doc comment above).
        let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), row_to_memory_scan)?;
        for r in rows {
            let Some(mem) = r? else { continue };
            out.insert(mem.id.clone(), mem);
        }
    }
    Ok(out)
}

/// Look up a memory by ID prefix. Returns the memory if exactly one match is found.
/// Returns `Ok(None)` if no matches. Returns an error if the prefix is ambiguous (>1 match).
pub fn get_by_prefix(conn: &Connection, prefix: &str) -> Result<Option<Memory>> {
    // Escape SQL LIKE wildcards in the prefix to prevent % and _ from matching broadly
    let escaped = prefix.replace('%', "\\%").replace('_', "\\_");
    let pattern = format!("{escaped}%");
    let mut stmt = conn.prepare("SELECT * FROM memories WHERE id LIKE ?1 ESCAPE '\\'")?;
    // #228 Commit B — collect with `?` (not `.filter_map(Result::ok)`) so a
    // row whose `encrypted_envelope` fails to decrypt surfaces the
    // fail-closed FromSqlConversionFailure from `row_to_memory` instead of
    // being silently dropped from the match set (which would mask key loss
    // / corruption AND could flip an ambiguous prefix to a false single hit).
    let rows: Vec<Memory> = stmt
        .query_map(params![pattern], row_to_memory)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    match rows.len() {
        0 => Ok(None),
        1 => Ok(Some(rows.into_iter().next().expect("len checked"))),
        _ => {
            let ids: Vec<String> = rows.iter().map(|m| m.id.clone()).collect();
            // #962 — typed envelope; handler downcasts via
            // `MemoryError::from(anyhow::Error)` to map to 400 BAD_REQUEST.
            // The match-count is preserved in `candidates.len()` so the
            // Display format ("ambiguous ID prefix 'X': N matches\n…")
            // stays byte-identical to the legacy bail!() string.
            Err(anyhow::Error::new(StorageError::AmbiguousIdPrefix {
                prefix: prefix.to_string(),
                candidates: ids,
            }))
        }
    }
}

/// Resolve an ID that may be a prefix. Tries exact match first, then prefix match.
pub fn resolve_id(conn: &Connection, id: &str) -> Result<Option<Memory>> {
    if let Some(mem) = get(conn, id)? {
        return Ok(Some(mem));
    }
    get_by_prefix(conn, id)
}

/// `#10830` (`SEC-P2-4`) — visibility-scoped twin of [`resolve_id`] for HTTP
/// SQLite handlers: filters exact AND prefix candidates through
/// `is_readable_on_query` before deciding `None` / `Some` / `AmbiguousIdPrefix`
/// so probing an exact ID or short prefix of another agent's `scope=private`
/// memories never produces a `400 AmbiguousIdPrefix` or `403` existence oracle.
pub fn resolve_id_for_caller(conn: &Connection, id: &str, caller: &str) -> Result<Option<Memory>> {
    let is_daemon = caller == crate::identity::sentinels::DAEMON_PRINCIPAL;
    let visible = |m: &Memory| {
        is_daemon || crate::visibility::is_readable_on_query(m, Some(caller), Some(&m.namespace))
    };
    if let Some(mem) = get(conn, id)?
        && visible(&mem)
    {
        return Ok(Some(mem));
    }
    let escaped = id.replace('%', "\\%").replace('_', "\\_");
    let pattern = format!("{escaped}%");
    let mut stmt = conn.prepare("SELECT * FROM memories WHERE id LIKE ?1 ESCAPE '\\'")?;
    let rows: Vec<Memory> = stmt
        .query_map(params![pattern], row_to_memory)?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .filter(|m| m.lifecycle_state.is_recall_visible() && visible(m))
        .collect();
    match rows.len() {
        0 => Ok(None),
        1 => Ok(Some(rows.into_iter().next().expect("len checked"))),
        _ => {
            let ids: Vec<String> = rows.iter().map(|m| m.id.clone()).collect();
            Err(anyhow::Error::new(StorageError::AmbiguousIdPrefix {
                prefix: id.to_string(),
                candidates: ids,
            }))
        }
    }
}

/// Bump access count and extend the per-tier TTL floor — atomic via
/// transaction. v1.0.0 Boids item 1 (5-agent vote 4d3ea1c5): this recall
/// MAINTENANCE verb no longer auto-promotes or bumps priority.
pub fn touch(conn: &Connection, id: &str, short_extend: i64, mid_extend: i64) -> Result<()> {
    let now_clock = crate::models::write_clock::WriteClock::now()?;
    let now = now_clock.instant();
    let now_str = now_clock.canonical();
    // v1.0.0 #2418 (L-EXPIRY-CANON) — the extension floors are WRITES into
    // `expires_at`, so they must render the ONE canonical fixed-UTC form
    // (`validate::render_canonical_utc`) the #2332 create/update funnels and
    // the v87 heal established. A bare `to_rfc3339()` here re-injected the
    // `+00:00` / AutoSi-fraction rendering into the live column on every
    // touch, re-opening the ingress v87 had closed.
    let short_expires =
        crate::validate::render_canonical_utc(now + chrono::Duration::seconds(short_extend));
    let mid_expires =
        crate::validate::render_canonical_utc(now + chrono::Duration::seconds(mid_extend));

    let owns_tx = conn.is_autocommit();
    let write_txn = if owns_tx {
        Some(connection::WriteTxn::begin(conn)?)
    } else {
        None
    };

    let result = (|| -> Result<()> {
        // #1596 — the per-access TTL window is an extension FLOOR, not a
        // replacement. `MAX(expires_at, ?N)` keeps whichever expiry is
        // later, so a fresh mid-tier row carrying its create-time +7d
        // backstop is no longer pulled IN to now+1d on first recall
        // (lived evidence: row 4c7e7cc1 went 2026-06-18 → 2026-06-12).
        // Both operands are UTC RFC3339 strings, so SQLite's scalar
        // MAX() lexicographic comparison is chronological. Long-tier
        // (NULL expiry) rows stay NULL via the first CASE arm.
        conn.execute(
            "UPDATE memories SET
                access_count = MIN(access_count + 1, 1000000),
                last_accessed_at = ?1,
                expires_at = CASE
                    WHEN tier = 'long' THEN expires_at
                    WHEN tier = 'short' AND expires_at IS NOT NULL THEN MAX(expires_at, ?2)
                    WHEN tier = 'mid' AND expires_at IS NOT NULL THEN MAX(expires_at, ?3)
                    ELSE expires_at
                END
             WHERE id = ?4",
            params![now_str, short_expires, mid_expires, id],
        )?;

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

/// Cluster-F PERF-6 — batched touch.
///
/// Equivalent to invoking [`touch`] K times in sequence, but
/// collapses the per-row `BEGIN IMMEDIATE` … `COMMIT` cycle into a
/// SINGLE outer transaction so a K-row batch pays the SQLite
/// write-lock + commit cost ONCE instead of K times. The three
/// per-row UPDATE now applies only the access bump + per-tier TTL
/// floor-extend; v1.0.0 Boids item 1 (5-agent vote 4d3ea1c5) removed
/// the mid→long promotion and the priority decade ladder from this
/// recall MAINTENANCE verb (`memory_promote` is the sole tier-raising
/// verb). Only the transaction framing differs from [`touch`].
///
/// v0.9.0 P0-1 (#1869) — this is the EXPLICIT touch verb and stays
/// ungated. v1.0.0 (#1953): the RECALL paths no longer call it at
/// all — recall is unconditionally pure now that the deprecated
/// `AI_MEMORY_RECALL_TOUCH_SYNC` legacy flag was removed. The
/// pure-default access signal flows through the `recall_observations`
/// ledger and is applied by [`fold_recall_accesses`].
///
/// A failure mid-batch rolls back the entire transaction (no partial
/// touches survive) and surfaces a single error to the caller — which
/// matches the existing behaviour where any failed touch surfaces
/// to the recall log path.
///
/// Returns the number of rows successfully touched (always equal to
/// `ids.len()` on success).
pub fn touch_many(
    conn: &Connection,
    ids: &[&str],
    short_extend: i64,
    mid_extend: i64,
) -> Result<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    // #1580 — the WAL read-pool opens its connections with
    // `PRAGMA query_only = ON`. `touch_many` is best-effort access
    // bookkeeping (access_count bump / TTL extend / promotion), so on a
    // read-only pool connection it no-ops. v1.0.0 (#1953) note: recall
    // paths never reach this function at all now (the sync-touch
    // opt-back-in was removed) — this guard remains for the EXPLICIT
    // touch verb's own callers, which may legitimately run against a
    // read-pool connection. The pragma read is one cheap round-trip;
    // on the writer connection `query_only` is `0` and the touch
    // proceeds normally.
    let query_only: i64 = conn
        .query_row("PRAGMA query_only", [], |r| r.get(0))
        .unwrap_or(0);
    if query_only != 0 {
        return Ok(0);
    }
    let now_clock = crate::models::write_clock::WriteClock::now()?;
    let now = now_clock.instant();
    let now_str = now_clock.canonical();
    // v1.0.0 #2418 — canonical rendering on the write, as in `touch`.
    let short_expires =
        crate::validate::render_canonical_utc(now + chrono::Duration::seconds(short_extend));
    let mid_expires =
        crate::validate::render_canonical_utc(now + chrono::Duration::seconds(mid_extend));

    let write_txn = connection::WriteTxn::begin(conn)?;

    let result = (|| -> Result<()> {
        // Cache the three prepared statements once for the whole
        // batch; each `execute` reuses the cached query plan instead
        // of re-parsing per row.
        // #1596 — extension-floor semantics, mirroring [`touch`]: the
        // per-access window only ever EXTENDS expiry (MAX over the
        // existing column), never shortens it. One batched UPDATE per
        // row is preserved.
        let mut bump_stmt = conn.prepare_cached(
            "UPDATE memories SET
                access_count = MIN(access_count + 1, 1000000),
                last_accessed_at = ?1,
                expires_at = CASE
                    WHEN tier = 'long' THEN expires_at
                    WHEN tier = 'short' AND expires_at IS NOT NULL THEN MAX(expires_at, ?2)
                    WHEN tier = 'mid' AND expires_at IS NOT NULL THEN MAX(expires_at, ?3)
                    ELSE expires_at
                END
             WHERE id = ?4",
        )?;
        for id in ids {
            bump_stmt.execute(params![now_str, short_expires, mid_expires, id])?;
        }
        Ok(())
    })();

    match result {
        Ok(()) => {
            write_txn.commit()?;
            Ok(ids.len())
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

/// #1869 — fold-transaction chunk bound: at most this many distinct
/// memories' worth of unfolded ledger rows are applied per
/// `BEGIN IMMEDIATE` transaction, so the fold never concentrates an
/// unbounded write burst on the sqlite writer mutex (vote condition 4).
pub use crate::models::vocab::FOLD_CHUNK_MEMORIES;

#[allow(clippy::too_many_arguments)]
/// Update a memory by ID. Returns (found, `content_changed`) so callers can
/// re-generate embeddings when the searchable text has changed.
/// v0.7.0 Provenance Gap 1 (issue #884) — typed optimistic-concurrency
/// error returned by [`update_with_expected_version`] when the caller
/// passed `expected_version` and the stored row's current `version`
/// has drifted. Carries both expected + current so the caller can
/// surface a useful diagnostic and choose between re-read+re-apply
/// or bubbling CONFLICT upstream.
pub use crate::errors::version_conflict::VersionConflict;

pub use crate::store::sal_types::{InvalidTransition, consolidate_source_hidden};

/// v1.0.0 [#2402] — the operator INSPECTION half of the quarantine route-OUT
/// contract: list the rows currently held in
/// [`crate::models::LifecycleState::Quarantined`].
///
/// # Why a dedicated read
///
/// Quarantine hides a row from EVERY ordinary lane — `get`, `list`, `recall`,
/// federation relay — via [`crate::models::lifecycle_visible_clause`]. That is
/// correct as a containment posture and fatal as a permanent one: under
/// `asi-hard`, `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` is PINNED on, so an
/// unattributed inbound memory is quarantined and then invisible to the very
/// operator who is supposed to adjudicate it. #1948 advertised "operator
/// dequarantine" as the route OUT, but the primitive had no caller, so in
/// practice there was neither a way to SEE what was held nor a way to release
/// it. This is the see half; [`dequarantine`] is the release half.
///
/// # What it returns, and what it deliberately does not
///
/// Plaintext IDENTIFYING metadata only — never `content`. A quarantined row is
/// by definition untrusted input, and its content may additionally be sealed
/// at rest (`encrypted_envelope`), where the `content` column holds an empty
/// sentinel rather than text. Projecting it here would either leak untrusted
/// bytes into a new lane or, worse, render the sentinel as though it were the
/// memory. The operator decides from the identifying metadata, releases, and
/// then reads the row through the ordinary (decrypting, governed) lanes.
///
/// `namespace` narrows the listing; `None` lists across namespaces. `limit`
/// bounds the page — a quarantine backlog under a federation storm can be
/// large, and an unbounded operator read is its own availability hazard.
///
/// [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
///
/// # Errors
///
/// Propagates the rusqlite query error.
pub fn list_quarantined(
    conn: &Connection,
    namespace: Option<&str>,
    limit: i64,
) -> Result<Vec<crate::models::QuarantinedMemory>> {
    list_quarantined_by_state(conn, namespace, None, limit)
}

/// #3945 / #10646 G-14 — list held (`quarantined` and/or `contaminated`) rows
/// with optional SQL-level `state` filter applied BEFORE `LIMIT`.
pub fn list_quarantined_by_state(
    conn: &Connection,
    namespace: Option<&str>,
    state: Option<&str>,
    limit: i64,
) -> Result<Vec<crate::models::QuarantinedMemory>> {
    let normalized_state = state
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let quarantined = crate::models::LifecycleState::Quarantined.as_str();
    let contaminated = crate::models::LifecycleState::Contaminated.as_str();
    let (s1, s2): (&str, &str) = match normalized_state.as_deref() {
        Some(s) if s == quarantined => (quarantined, quarantined),
        Some(s) if s == contaminated => (contaminated, contaminated),
        Some(_) => return Ok(Vec::new()),
        None => (quarantined, contaminated),
    };
    let sql = format!(
        "SELECT id, namespace, title, source, memory_kind, created_at, updated_at, lifecycle_state \
           FROM memories WHERE lifecycle_state IN (?1, ?2){} \
          ORDER BY updated_at DESC LIMIT ?3",
        if namespace.is_some() {
            " AND namespace = ?4"
        } else {
            ""
        }
    );
    let mut stmt = conn.prepare(&sql)?;
    let map = |row: &rusqlite::Row<'_>| -> rusqlite::Result<crate::models::QuarantinedMemory> {
        Ok(crate::models::QuarantinedMemory {
            id: row.get(0)?,
            namespace: row.get(1)?,
            title: row.get(2)?,
            source: row.get(3)?,
            memory_kind: row.get(4)?,
            created_at: row.get(5)?,
            updated_at: row.get(6)?,
            lifecycle_state: row.get(7)?,
        })
    };
    let rows = match namespace {
        Some(ns) => stmt
            .query_map(params![s1, s2, limit, ns], map)?
            .collect::<rusqlite::Result<Vec<_>>>(),
        None => stmt
            .query_map(params![s1, s2, limit], map)?
            .collect::<rusqlite::Result<Vec<_>>>(),
    };
    Ok(rows?)
}

/// v1.0.0 [#2402] — the AUDITED OPERATOR release: clear a quarantined row AND
/// append a `memory.dequarantined` signed-chain row in ONE transaction.
///
/// The sqlite half of the operator route-OUT that #1948 advertised and never
/// exposed. It is deliberately SEPARATE from [`dequarantine`]:
///
/// * [`dequarantine`] is the SYSTEM path (dequarantine-on-attest) — the
///   substrate re-deciding when a later write from the author's now-enrolled
///   key verifies. Nothing is being overridden, so no operator attribution
///   exists to record.
/// * This is a HUMAN overriding a containment decision. Under `asi-hard` the
///   quarantine knob is pinned on and this is the only lever that exists, so
///   WHO released WHAT must land in the append-only chain — and it must land
///   ATOMICALLY with the state change, or a crash between the two leaves a
///   released row with no trace (the #1552 audit-lags-the-write class).
///
/// `agent_id` is the recorded actor and MUST be the authenticated principal
/// (the CLI's resolved identity, or the HTTP admin caller's key-derived
/// principal) — never a self-asserted request field.
///
/// The `WHERE lifecycle_state = 'quarantined'` guard makes it idempotent: a
/// row that is not quarantined is a strict no-op that returns `false` and
/// writes NO audit row, so a released row cannot be re-released and a
/// tombstoned row cannot be revived.
///
/// Boids item 3 R2.5 (#3266): a CONTAMINATED row is decontaminated by the
/// same call (see [`decontaminate`]); the state read under the lock decides.
///
/// [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
///
/// # Errors
///
/// Propagates the rusqlite transaction / update / audit-append error. A
/// failure to append the audit row ROLLS BACK the release — the release is
/// not worth having without its trace.
pub fn operator_dequarantine(conn: &mut Connection, id: &str, agent_id: &str) -> Result<bool> {
    decontaminate::operator_dequarantine_with_key_sqlite(conn, id, agent_id, None)
}
