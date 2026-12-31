// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v0.7.0 fold-A2A1.3 (#700) — AGE-side runtime failure classifier.
///
/// Decides whether a `StoreError` returned from one of the
/// `*_cypher` methods is an *AGE substrate* failure that should fall
/// through to the CTE branch, vs an upstream concern that the caller
/// must see (invalid input, integrity error, etc.).
///
/// We treat every `BackendUnavailable` from an AGE method as a
/// runtime AGE failure: the cypher path's call sites (`LOAD 'age'`,
/// `SET search_path`, the `cypher()` SRF) all funnel their errors
/// through [`to_store_err`] which maps to `BackendUnavailable`, so
/// any of these failing — extension dropped, projection missing,
/// connection killed mid-tx — counts. `InvalidInput`,
/// `IntegrityFailed`, `NotFound`, `Conflict`, `PermissionDenied`,
/// `UnsupportedCapability` and `Backend` all bubble up unchanged
/// because they reflect either caller bugs or non-AGE issues the
/// CTE branch can't paper over.
pub(super) fn is_age_runtime_failure(err: &StoreError) -> bool {
    matches!(err, StoreError::BackendUnavailable { .. })
}

/// #2511 — `reason` field value for a fallback caused by an unreachable
/// AGE substrate (extension dropped, `LOAD` refused, projection gone).
/// Transient / operator-actionable.
pub(super) const AGE_FALLBACK_REASON_UNREACHABLE: &str = "age_substrate_unreachable";

/// #2511 — `reason` field value for a fallback caused by AGE REJECTING a
/// statement this adapter built. Permanent / developer-actionable.
pub(super) const AGE_FALLBACK_REASON_STATEMENT_DEFECT: &str = "adapter_statement_rejected";

/// #2511 — substrings that identify an AGE failure as a MALFORMED
/// STATEMENT built by this adapter rather than an unreachable substrate.
///
/// `to_store_err` collapses every sqlx failure into
/// `StoreError::BackendUnavailable`, dropping the SQLSTATE, so
/// [`is_age_runtime_failure`] cannot tell "AGE is gone" (transient,
/// operator-actionable, correctly reported as a degradation) apart from
/// "AGE refused the SQL we generated" (permanent, developer-actionable,
/// and MIS-reported as a degradation for every request on every AGE
/// deployment — the #2511 data-honesty defect). Classifying on the
/// message text is the only signal left at this layer.
///
/// Deliberately narrow: each entry is a shape only AGE's own parser /
/// analyzer emits for a statement we constructed. An unrecognised error
/// falls through to the substrate-unreachable arm, so the classifier can
/// only ever UNDER-report the defect class — never mislabel a genuine
/// outage as a code bug. Degrade, never corrupt.
pub(super) const AGE_STATEMENT_DEFECT_SIGNATURES: &[&str] = &[
    // `convert_cypher_to_subquery` rejecting a non-`Param` third
    // argument — the #2511 defect verified on AGE 1.6.0 and 1.7.0.
    "third argument of cypher function must be a parameter",
    // AGE requires the `AS (col agtype)` column definition list.
    "a column definition list is required",
    // The cypher body itself failed to parse.
    "syntax error at or near",
];

/// #2511 — true when an AGE-side failure is a statement this adapter
/// built wrong. See [`AGE_STATEMENT_DEFECT_SIGNATURES`].
pub(super) fn is_age_adapter_statement_defect(err: &StoreError) -> bool {
    let StoreError::BackendUnavailable { detail, .. } = err else {
        return false;
    };
    let lowered = detail.to_ascii_lowercase();
    AGE_STATEMENT_DEFECT_SIGNATURES
        .iter()
        .any(|sig| lowered.contains(sig))
}

/// v0.7.0 fold-A2A1.3 (#700) — structured warning emitted when a
/// single-source KG operation falls back from AGE to the relational
/// CTE at runtime. Operators monitoring the daemon's `tracing`
/// stream see the per-request degradation event with enough
/// structured fields to grep for: which KG op fired, which source
/// id, and the underlying AGE error string.
///
/// The matching operator-side surface is documented in
/// `docs/kg-backend-fallback.md`.
pub(super) fn warn_age_fallback(op: &str, source_id: &str, err: &StoreError) {
    // #3883 — the THIRD reason class: an orphaned AGE graph (schema present,
    // ag_catalog.ag_graph row absent). STRUCTURAL, not transient — so the read
    // consumers (kg_query / kg_timeline / find_paths) stop calling it transient.
    if is_age_graph_orphan(err) {
        tracing::warn!(
            target: TRACE_TARGET_KG_ADAPTER_DEFECT,
            op = op,
            source_id = source_id,
            backend = "age",
            fallback = "cte",
            reason = AGE_FALLBACK_REASON_GRAPH_ORPHAN,
            error = %err,
            "AGE graph ORPHANED (memory_graph schema present, ag_catalog.ag_graph registry row absent): kg_{op}=<{source_id}> served by the relational CTE. STRUCTURAL fault — create_graph cannot succeed against an orphan schema, so this is NOT a transient outage. Repair the AGE registry (see docs/kg-backend-fallback.md)."
        );
        return;
    }
    if is_age_adapter_statement_defect(err) {
        tracing::warn!(
            target: TRACE_TARGET_KG_ADAPTER_DEFECT,
            op = op,
            source_id = source_id,
            backend = "age",
            fallback = "cte",
            reason = AGE_FALLBACK_REASON_STATEMENT_DEFECT,
            error = %err,
            "AGE REJECTED THE STATEMENT THIS ADAPTER BUILT (AGE is reachable \
             — this is NOT a substrate outage): kg_{op}=<{source_id}> was \
             served by the relational CTE while the reported kg_backend \
             stays `age`. Permanent adapter defect, not a transient \
             degradation — report it with the error text (#2511)."
        );
        return;
    }
    tracing::warn!(
        target: TRACE_TARGET_KG,
        op = op,
        source_id = source_id,
        backend = "age",
        fallback = "cte",
        reason = AGE_FALLBACK_REASON_UNREACHABLE,
        error = %err,
        "AGE backend unreachable; falling back to CTE for kg_{op}=<{source_id}>"
    );
}

/// v0.7.0 fold-A2A1.3 (#700) — variant of [`warn_age_fallback`] for
/// the two-id `find_paths` operation, where the structured event
/// needs both `source_id` and `target_id`.
#[cfg(test)]
pub(super) fn warn_age_fallback_pair(op: &str, source_id: &str, target_id: &str, err: &StoreError) {
    // #3883 — the THIRD reason class, two-id variant (find_paths).
    if is_age_graph_orphan(err) {
        tracing::warn!(
            target: TRACE_TARGET_KG_ADAPTER_DEFECT,
            op = op,
            source_id = source_id,
            target_id = target_id,
            backend = "age",
            fallback = "cte",
            reason = AGE_FALLBACK_REASON_GRAPH_ORPHAN,
            error = %err,
            "AGE graph ORPHANED (memory_graph schema present, ag_catalog.ag_graph registry row absent): kg_{op}=<{source_id}->{target_id}> served by the relational CTE. STRUCTURAL fault — create_graph cannot succeed against an orphan schema, NOT a transient outage. Repair the AGE registry (see docs/kg-backend-fallback.md)."
        );
        return;
    }
    if is_age_adapter_statement_defect(err) {
        tracing::warn!(
            target: TRACE_TARGET_KG_ADAPTER_DEFECT,
            op = op,
            source_id = source_id,
            target_id = target_id,
            backend = "age",
            fallback = "cte",
            reason = AGE_FALLBACK_REASON_STATEMENT_DEFECT,
            error = %err,
            "AGE REJECTED THE STATEMENT THIS ADAPTER BUILT (AGE is reachable \
             — this is NOT a substrate outage): \
             kg_{op}=<{source_id}->{target_id}> was served by the relational \
             CTE while the reported kg_backend stays `age`. Permanent adapter \
             defect, not a transient degradation — report it with the error \
             text (#2511)."
        );
        return;
    }
    tracing::warn!(
        target: TRACE_TARGET_KG,
        op = op,
        source_id = source_id,
        target_id = target_id,
        backend = "age",
        fallback = "cte",
        reason = AGE_FALLBACK_REASON_UNREACHABLE,
        error = %err,
        "AGE backend unreachable; falling back to CTE for kg_{op}=<{source_id}->{target_id}>"
    );
}

// ---------------------------------------------------------------------------
// #3883 — AGE orphaned-graph structural classification (5-agent vote 4d3ea1c5,
// option A). An ORPHANED graph is a `memory_graph` SCHEMA that exists with NO
// `ag_catalog.ag_graph` registry row (the 42P06 `schema "memory_graph" already
// exists` shape — e.g. after `DROP EXTENSION age CASCADE` leaves the plain
// schema behind). `create_graph` can NEVER succeed against it and every MERGE
// fails, so it is a STRUCTURAL fault: reported honestly and quarantined
// immediately, never retried MAX transient-sounding times. REPORT, never
// repair. See docs/kg-backend-fallback.md.
// ---------------------------------------------------------------------------

/// #3883 — `reason` field value for a fallback caused by an ORPHANED AGE graph
/// (schema present, `ag_catalog.ag_graph` registry row absent). A THIRD reason
/// class beside [`AGE_FALLBACK_REASON_UNREACHABLE`] /
/// [`AGE_FALLBACK_REASON_STATEMENT_DEFECT`] — STRUCTURAL, not transient; never
/// folded into either (the #2511 "classifier may only under-report" rule).
pub(super) const AGE_FALLBACK_REASON_GRAPH_ORPHAN: &str = "age_graph_orphan";

/// #3883 — `last_error` prefix stamped on a `kg_projection_outbox` row parked
/// (quarantined at `attempt_count = MAX`) because the AGE graph is orphaned.
/// DISTINCT so the drainer self-heal targets exactly these rows: once the
/// registry row reappears their `attempt_count` is reset and they drain.
pub(super) const AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX: &str = "age_graph_orphan:";

/// #3883 — true when an AGE fallback was classified as an ORPHANED graph by
/// the AGE projection A2 probe (the [`AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX`]
/// carried in the error detail). Sub-classification of `BackendUnavailable`,
/// mirroring [`is_age_adapter_statement_defect`].
pub(super) fn is_age_graph_orphan(err: &StoreError) -> bool {
    let StoreError::BackendUnavailable { detail, .. } = err else {
        return false;
    };
    detail.contains(AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX)
}

/// #3883 — probe `ag_catalog.ag_graph` for the `memory_graph` registry row
/// INSIDE an open transaction (the [`project_link_into_age`] A2 path). Wrapped
/// in a SAVEPOINT so a probe error (permission blip / conn drop) leaves the
/// caller's tx healthy for the transient fall-through — the probe NEVER
/// quarantines on its own failure. Ok(true) when registered.
pub(super) async fn age_graph_registry_present_tx_for(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    graph_name: &str,
) -> StoreResult<bool> {
    sqlx::query("SAVEPOINT age_orphan_probe")
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("savepoint age_orphan_probe", e))?;
    match sqlx::query_as::<_, (i64,)>("SELECT count(*) FROM ag_catalog.ag_graph WHERE name = $1")
        .bind(graph_name)
        .fetch_one(&mut **tx)
        .await
    {
        Ok((n,)) => {
            sqlx::query("RELEASE SAVEPOINT age_orphan_probe")
                .execute(&mut **tx)
                .await
                .map_err(|e| to_store_err("release savepoint age_orphan_probe", e))?;
            Ok(n > 0)
        }
        Err(e) => {
            sqlx::query("ROLLBACK TO SAVEPOINT age_orphan_probe")
                .execute(&mut **tx)
                .await
                .map_err(|e2| to_store_err("rollback savepoint age_orphan_probe", e2))?;
            sqlx::query("RELEASE SAVEPOINT age_orphan_probe")
                .execute(&mut **tx)
                .await
                .map_err(|e2| to_store_err("release savepoint age_orphan_probe (err)", e2))?;
            Err(to_store_err("probe ag_catalog.ag_graph (orphan check)", e))
        }
    }
}

#[allow(dead_code)]
pub(super) async fn age_graph_registry_present_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> StoreResult<bool> {
    age_graph_registry_present_tx_for(tx, perf_10730_10732::DEFAULT_AGE_GRAPH_NAME).await
}

/// #3883 / #10830 (`DR-P2-2`) — pool-level probe of `graph_name` in `ag_catalog.ag_graph`.
pub async fn age_graph_registry_present_pool_for(
    pool: &PgPool,
    graph_name: &str,
) -> StoreResult<bool> {
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM ag_catalog.ag_graph WHERE name = $1")
        .bind(graph_name)
        .fetch_one(pool)
        .await
        .map_err(|e| to_store_err("probe ag_catalog.ag_graph (registered?)", e))?;
    Ok(n > 0)
}

/// #3883 — pool-level probe of the `memory_graph` registry row. Used by the
/// drainer's orphan self-heal (A3) and the `doctor` `ag_graph_registered` fact
/// (A5). Same SSOT SQL as [`age_graph_registry_present_tx`].
pub async fn age_graph_registry_present_pool(pool: &PgPool) -> StoreResult<bool> {
    age_graph_registry_present_pool_for(pool, perf_10730_10732::DEFAULT_AGE_GRAPH_NAME).await
}

/// #3883 (A1/A3) — record an unreconciled inline (sync-mode) AGE projection in
/// `kg_projection_outbox`, classifying ORPHAN vs transient. The caller has
/// already rolled back to its projection SAVEPOINT and the relational
/// `memory_links` row is committing in the SAME tx (the source of truth).
///
/// * ORPHAN ([`is_age_graph_orphan`]) — enqueue already QUARANTINED
///   (`attempt_count = MAX`, [`AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX`] `last_error`)
///   so the drainer does NOT burn MAX transient retries; tick
///   `age_projection_quarantined_total` ONCE. Self-heals via the drainer once
///   the registry is repaired.
/// * transient — enqueue pending (`attempt_count = 0`); tick
///   `age_projection_failed_total`.
///
/// Emits the structured WARN carrying the `reason` field (A5). Shared by all
/// four inline absorb sites so their disposition cannot drift.
pub(super) async fn record_failed_age_projection(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    op: &str,
    source_id: &str,
    target_id: &str,
    relation: &str,
    err: &StoreError,
) -> StoreResult<()> {
    let metrics = ai_memory_security::metrics::registry();
    if is_age_graph_orphan(err) {
        sqlx::query(SQL_ENQUEUE_KG_PROJECTION_QUARANTINED)
            .bind(source_id)
            .bind(target_id)
            .bind(relation)
            .bind(PostgresStore::MAX_AGE_PROJECTION_ATTEMPTS)
            .bind(format!("{AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX} {err}"))
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("enqueue quarantined kg_projection_outbox (orphan)", e))?;
        metrics.age_projection_quarantined_total.inc();
        tracing::warn!(
            target: TRACE_TARGET_KG,
            op = op,
            source_id = %source_id,
            target_id = %target_id,
            relation = %relation,
            reason = AGE_FALLBACK_REASON_GRAPH_ORPHAN,
            error = %err,
            "AGE graph ORPHANED (memory_graph schema present, ag_catalog.ag_graph \
             registry row absent) on {op}: the relational memory_links row \
             committed; the projection is enqueued QUARANTINED — a STRUCTURAL \
             fault, not a transient one (no retry storm) — and self-heals once the \
             AGE registry is repaired. Readers stay correct via the relational \
             CTE. Operator action required (see docs/kg-backend-fallback.md)."
        );
    } else {
        sqlx::query(SQL_ENQUEUE_KG_PROJECTION)
            .bind(source_id)
            .bind(target_id)
            .bind(relation)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("record unreconciled kg projection", e))?;
        metrics.age_projection_failed_total.inc();
        tracing::warn!(
            target: TRACE_TARGET_KG,
            op = op,
            source_id = %source_id,
            target_id = %target_id,
            relation = %relation,
            reason = AGE_FALLBACK_REASON_UNREACHABLE,
            error = %err,
            "AGE projection deferred on {op} (runtime failure): relational \
             memory_links row committed and the pending projection was RECORDED in \
             kg_projection_outbox for reconciliation by the drainer. kg_query / \
             kg_timeline over this edge may lag until it drains; find_paths reads \
             memory_links via the CTE and stays correct."
        );
    }
    Ok(())
}

/// v0.7.0.1 G4 — bootstrap the `memory_graph` AGE projection.
///
/// Idempotent: AGE returns "graph already exists" / SQLSTATE `42P07`
/// when the projection is present. Both shapes collapse to a clean
/// success because the only states we care about are "graph exists"
/// vs "graph cannot be created" (the latter being an actual operator
/// problem worth surfacing). Called from [`PostgresStore::connect`]
/// when the resolved [`KgBackend`] is [`KgBackend::Age`] so every
/// link write that follows can `MERGE` directly into the projection
/// without racing a separate bootstrap step.
/// v1.0.0 #3055 — reorder a session `search_path` so the first REAL app schema
/// deterministically wins the unqualified-CREATE target, independent of AGE's
/// `ag_catalog` and Postgres's `"$user"` conventions. Returns the rewritten
/// path, or `None` when it is already in order.
///
/// This is the pure core of the `after_connect` fix. AGE's recommended setup
/// pins the database default `search_path` to `ag_catalog, "$user", public`, so
/// an UNQUALIFIED `CREATE TABLE memories ...` lands in `ag_catalog` (the first
/// entry is the create target) — entangling app data with the AGE extension
/// catalog. Merely demoting a LEADING `ag_catalog` is NOT enough: that leaves
/// `"$user"` in front of `public`, and on a CVE-2018-1058-hardened deployment
/// (per-role schemas — the very reason `"$user"` is in the default) a schema
/// named after the connecting role captures every unqualified CREATE, so the
/// 37 app tables bootstrap into `$user` instead of `public` → split-brain vs a
/// different-role reader. A non-leading `ag_catalog` that still precedes
/// `public` (`"$user", ag_catalog, public`) is the same hazard.
///
/// The rule (closes both): drop EVERY `"$user"` and `ag_catalog` entry, keep
/// the remaining real schemas in their original order (so the first real schema
/// wins), then re-append a single `ag_catalog` at the END iff one was present
/// (kept for AGE type resolution — cypher/graph paths still `SET LOCAL
/// search_path = ag_catalog, ...` per transaction). It NEVER hard-codes
/// `public`: a caller who pinned its own schema first — e.g. the #1381
/// per-test-schema isolation harness's `-c search_path=<test_schema>,public`
/// (no `"$user"`, no `ag_catalog`) — is returned unchanged, so test isolation
/// is preserved. When no real schema remains (a degenerate all-special path),
/// `public` is used as the target.
///
/// Examples: `ag_catalog, "$user", public` → `public, ag_catalog`;
/// `"$user", ag_catalog, public` → `public, ag_catalog`;
/// `<test>, public` → unchanged; `public, ag_catalog` → unchanged.
pub(super) fn normalize_app_search_path(search_path: &str) -> Option<String> {
    let entries: Vec<&str> = search_path
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return None; // truly-empty / unset path — nothing to normalize
    }
    let is_ag = |s: &str| s == "ag_catalog" || s == "\"ag_catalog\"";
    let is_user = |s: &str| s == "\"$user\"" || s == "$user";
    let had_ag = entries.iter().any(|s| is_ag(s));

    let mut app: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|s| !is_ag(s) && !is_user(s))
        .collect();
    if app.is_empty() {
        app.push("public");
    }
    if had_ag {
        app.push("ag_catalog");
    }
    let result = app.join(", ");

    // `None` when already in order (compare against the whitespace-normalized
    // original so cosmetic spacing never forces a redundant SET).
    if result == entries.join(", ") {
        None
    } else {
        Some(result)
    }
}

/// v1.0.0 #3055 — relocate ai-memory app tables out of the AGE `ag_catalog`
/// schema and into `public`, PRE-BOOTSTRAP.
///
/// The `after_connect` [`normalize_app_search_path`] hook prevents NEW creates
/// from landing in `ag_catalog`; this repairs an ALREADY-affected installed
/// base whose tables were physically created in `ag_catalog` before the fix.
///
/// ## Why the probe is `ag_catalog`-only (not `"$user"`)
///
/// The probe/relocation deliberately scan only `ag_catalog`, not the per-role
/// `"$user"` schema. A `"$user"`-mislanded installed base cannot exist: every
/// binary that ever shipped resolves the AGE-default `ag_catalog, "$user",
/// public` with `ag_catalog` FIRST, so its unqualified creates land in
/// `ag_catalog` (covered here) — never `"$user"`. `"$user"` landing was only
/// reachable through an intermediate demotion revision that left `"$user"`
/// leading; that revision never shipped, and [`normalize_app_search_path`] now
/// STRUCTURALLY prevents any future `"$user"` landing by demoting `"$user"`
/// ahead of the create target on every connection. There is therefore no
/// `"$user"` installed base to heal.
///
/// ## Why PRE-bootstrap
///
/// The bootstrap (`INIT_SCHEMA`) runs BEFORE `migrate_locked`. Running the
/// relocation first means the bootstrap's `CREATE TABLE IF NOT EXISTS memories`
/// finds the (now-in-`public`) table and no-ops, rather than the ladder racing
/// a half-relocated schema. It runs under the bootstrap
/// `MIGRATION_ADVISORY_LOCK_KEY` (held by the caller across the whole
/// bootstrap), as an idempotent self-heal on every connect. Placement is not a
/// schema SHAPE change, so `CURRENT_SCHEMA_VERSION` is deliberately NOT bumped
/// and both backends stay in lockstep.
///
/// ## Safety
///
/// - HARD-CODED 37-table + 6-sequence allowlist ([`RELOCATE_APP_TABLES_SQL`]);
///   never a schema wildcard, never an AGE-owned object.
/// - Every move guarded by `to_regclass('ag_catalog.<t>') IS NOT NULL AND
///   to_regclass('public.<t>') IS NULL` — the crash-resume / idempotency
///   mechanism (a re-run skips already-moved tables).
/// - The whole allowlist moves in ONE transaction: a crash mid-relocation
///   rolls back cleanly (no split-schema), and the move is reversible
///   (`ALTER TABLE public.<t> SET SCHEMA ag_catalog`).
/// - Before taking the transaction, a loud operator WARN names the exact
///   `pg_dump` capture command (the north-star zero-silent-loss backstop).
///
/// Fresh and already-healed installs short-circuit at the probe (nothing in
/// `ag_catalog`), so the common path costs exactly one catalog count per boot.
pub(super) async fn relocate_app_tables_to_public(pool: &PgPool) -> StoreResult<()> {
    let misplaced: i64 = sqlx::query_scalar(RELOCATE_PROBE_SQL)
        .fetch_one(pool)
        .await
        .map_err(|e| to_store_err("probe ag_catalog for misplaced app tables (#3055)", e))?;
    if misplaced == 0 {
        return Ok(());
    }
    tracing::warn!(
        target: TRACE_TARGET,
        misplaced_tables = misplaced,
        "#3055: {misplaced} ai-memory app table(s) are in the AGE `ag_catalog` \
         schema; relocating them to `public` in ONE transaction so a future \
         `DROP EXTENSION age CASCADE` cannot take application data with it. \
         STRONGLY RECOMMENDED before upgrading a production node: capture a \
         backup first — `pg_dump --format=custom --file=ai-memory-pre-3055.dump \
         <STORE_URL>`. The relocation is transactional (a crash rolls back \
         cleanly) and reversible (`ALTER TABLE public.<t> SET SCHEMA ag_catalog`)."
    );
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| to_store_err("begin #3055 relocation tx", e))?;
    sqlx::raw_sql(RELOCATE_APP_TABLES_SQL)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("relocate app tables ag_catalog -> public (#3055)", e))?;
    tx.commit()
        .await
        .map_err(|e| to_store_err("commit #3055 relocation tx", e))?;
    tracing::info!(
        target: TRACE_TARGET,
        "#3055: app-table relocation ag_catalog -> public complete"
    );
    Ok(())
}

pub(super) async fn ensure_memory_graph_for(
    pool: &PgPool,
    graph_name: &str,
    age_session_ready: bool,
) -> StoreResult<bool> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| to_store_err("begin ensure_memory_graph tx", e))?;
    if !age_session_ready {
        load_age_tolerated(&mut tx).await?;
        sqlx::query(SQL_SET_AGE_SEARCH_PATH)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("set search_path (ensure_memory_graph)", e))?;
    }
    sqlx::query("SAVEPOINT create_age_graph")
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("savepoint create_age_graph", e))?;
    match sqlx::query("SELECT create_graph($1)")
        .bind(graph_name)
        .execute(&mut *tx)
        .await
    {
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT create_age_graph")
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("release create_age_graph", e))?;
        }
        Err(e) => {
            let msg = e.to_string();
            if !msg.contains(PG_ERR_ALREADY_EXISTS) {
                return Err(to_store_err("create_graph memory_graph", e));
            }
            sqlx::query("ROLLBACK TO SAVEPOINT create_age_graph")
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("rollback create_age_graph savepoint", e))?;
        }
    }
    let registry_present = match age_graph_registry_present_tx_for(&mut tx, graph_name).await {
        Ok(true) => true,
        Ok(false) => {
            tracing::warn!(
                target: TRACE_TARGET_KG_ADAPTER_DEFECT,
                graph = %graph_name,
                reason = AGE_FALLBACK_REASON_GRAPH_ORPHAN,
                "AGE graph ORPHANED at boot: the graph SCHEMA exists but its \
                 ag_catalog.ag_graph registry row is ABSENT — create_graph cannot \
                 succeed against an orphan schema, so every KG projection falls back \
                 to the relational CTE and link writes quarantine their projections. \
                 STRUCTURAL fault requiring operator repair of the AGE registry (drop \
                 the orphan schema, then re-create the graph — see \
                 docs/kg-backend-fallback.md). The substrate CONTINUES: the relational \
                 memory_links store is the source of truth and readers stay correct \
                 via the CTE. This node never repairs the registry itself."
            );
            false
        }
        Err(e) => {
            tracing::debug!(
                target: TRACE_TARGET_KG,
                err = %e,
                "ensure_memory_graph: ag_catalog.ag_graph registry probe failed \
                 (non-fatal; NOT treated as an orphan verdict)"
            );
            false
        }
    };
    tx.commit()
        .await
        .map_err(|e| to_store_err("commit ensure_memory_graph tx", e))?;
    Ok(registry_present)
}

#[allow(dead_code)]
pub(super) async fn ensure_memory_graph(pool: &PgPool) -> StoreResult<bool> {
    ensure_memory_graph_for(pool, perf_10730_10732::DEFAULT_AGE_GRAPH_NAME, false).await
}

/// v0.7.0.1 G4 — project a `memory_links` row into the AGE
/// `memory_graph` projection within an open transaction.
///
/// MERGEs both endpoints as `(:Memory {id})` nodes and the relation
/// as `(a)-[:<relation> {relation}]->(b)`, using the SAL-side
/// relation value as the AGE edge label so `kg_query_cypher`'s
/// `[r:related_to*1..N]` matcher resolves directly. Idempotent on
/// every input — Cypher's MERGE collapses repeat projections onto
/// the existing nodes/edges by the `id` / type combo.
///
/// The relation string is interpolated into the Cypher body
/// (Cypher does not accept parameters at the relationship-type
/// position). Validation upstream restricts relations to
/// `[a-z0-9_]+` plus the canonical labelset (see
/// `validate::validate_relation`), so the inlined form is safe; the
/// caller MUST pass a relation that already passed validation.
///
/// Each statement is shaped to fit AGE 1.5.0's `cypher()` analyzer:
///   * the third argument to `cypher()` is a bare `$1` parameter
///     bound through the [`Agtype`] sqlx wrapper (G2 fix);
///   * the cypher body uses `$id` / `$src` / `$dst` / `$rel` against
///     the params map rather than inlining ids as Cypher literals
///     (so caller-supplied UUIDs go through the param surface).
///
/// Called from [`PostgresStore::link_internal`] and
/// [`PostgresStore::apply_remote_link`] inside their respective
/// transactions so the SQL row + the AGE projection commit together
/// — a half-projection with the SQL row but no AGE node would surface
/// as a stale gap on `find_paths` queries.
/// #1640 — tolerated `LOAD 'age'` inside an open transaction: the
/// #1542 gated-SAVEPOINT pattern, hoisted so EVERY age consumer (link
/// projection, the four cypher fns, ensure_memory_graph) shares it.
/// PostgreSQL refuses `LOAD` for non-superuser roles even when
/// `shared_preload_libraries='age'` provides the library (the do-1461
/// fleet posture); pre-#1640 the four cypher read/invalidate fns
/// treated that refusal as FATAL, permanently degrading KG queries to
/// the CTE fallback (write-amplified AGE projections that were never
/// read, and `kg_invalidate`'s AGE-side `SET r.valid_until` never
/// executing). If `age` is genuinely absent, the next cypher
/// statement still fails loudly and the caller's fallback handles it.
pub(super) async fn load_age_tolerated(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> StoreResult<()> {
    sqlx::query("SAVEPOINT load_age_lib")
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("savepoint load_age_lib", e))?;
    match sqlx::query(SQL_LOAD_AGE).execute(&mut **tx).await {
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT load_age_lib")
                .execute(&mut **tx)
                .await
                .map_err(|e| to_store_err("release savepoint load_age_lib", e))?;
        }
        Err(e) => {
            sqlx::query("ROLLBACK TO SAVEPOINT load_age_lib")
                .execute(&mut **tx)
                .await
                .map_err(|e2| to_store_err("rollback savepoint load_age_lib", e2))?;
            tracing::debug!(
                target: TRACE_TARGET_KG,
                err = %e,
                "LOAD 'age' refused for this role — proceeding on the \
                 assumption shared_preload_libraries provides it (#1542/#1640)"
            );
        }
    }
    Ok(())
}

/// #1783 (5-agent vote 4d3ea1c5) — remove a hard-deleted memory's AGE
/// projection so `kg_query`/`find_paths` over the AGE backend don't
/// return ghost edges to a row that no longer exists relationally.
///
/// AGE projection is MERGE-only; without this mirror a
/// hard-deleted memory leaves an orphan `(:Memory {id})` node plus every
/// edge incident to it in `memory_graph`. `DETACH DELETE` removes the
/// node AND its incident edges in one statement; neighbour nodes survive
/// (only edges touching `id` go away). Idempotent: a `MATCH` that finds
/// no node — a keyword-tier memory that was never linked, so never
/// projected — is a clean no-op returning zero rows.
///
/// Best-effort, mirroring the #1542/#1640 link-projection posture: the
/// whole statement rides a SAVEPOINT and a tolerated AGE-runtime failure
/// (`is_age_runtime_failure` — AGE absent / graph absent / `LOAD 'age'`
/// refused) ROLLBACKs to the savepoint, warns, and returns `Ok` so the
/// relational delete still commits. Any non-AGE error rolls the savepoint
/// back before propagating, keeping the caller's tx healthy.
///
/// Callers gate on `KgBackend::Age`; on the CTE backend there is no
/// projection to clean (the recursive-CTE path reads `memory_links`).
pub(super) async fn unproject_memory_from_age_for(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
    graph_name: &str,
    age_session_ready: bool,
) -> StoreResult<()> {
    sqlx::query("SAVEPOINT unproject_memory_age")
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("savepoint unproject_memory_age", e))?;
    match unproject_memory_from_age_inner_for(tx, id, graph_name, age_session_ready).await {
        Ok(()) => {
            sqlx::query("RELEASE SAVEPOINT unproject_memory_age")
                .execute(&mut **tx)
                .await
                .map_err(|e| to_store_err("release savepoint unproject_memory_age", e))?;
            Ok(())
        }
        Err(e) if is_age_runtime_failure(&e) => {
            sqlx::query("ROLLBACK TO SAVEPOINT unproject_memory_age")
                .execute(&mut **tx)
                .await
                .map_err(|e2| to_store_err("rollback savepoint unproject_memory_age", e2))?;
            sqlx::query("RELEASE SAVEPOINT unproject_memory_age")
                .execute(&mut **tx)
                .await
                .map_err(|e2| to_store_err("release savepoint unproject_memory_age", e2))?;
            let metrics = ai_memory_security::metrics::registry();
            if is_age_graph_orphan(&e) {
                sqlx::query(SQL_ENQUEUE_KG_UNPROJECTION_QUARANTINED)
                    .bind(id)
                    .bind(KG_UNPROJECT_MARKER_RELATION)
                    .bind(PostgresStore::MAX_AGE_PROJECTION_ATTEMPTS)
                    .bind(format!("{AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX} {e}"))
                    .execute(&mut **tx)
                    .await
                    .map_err(|e2| {
                        to_store_err("enqueue quarantined kg unprojection marker (orphan)", e2)
                    })?;
                metrics.age_projection_quarantined_total.inc();
                tracing::warn!(
                    target: TRACE_TARGET_KG,
                    memory_id = %id,
                    graph = %graph_name,
                    reason = AGE_FALLBACK_REASON_GRAPH_ORPHAN,
                    err = %e,
                    "AGE unprojection deferred (graph ORPHANED) on memory hard-delete — \
                     enqueued quarantined __ai_memory_unproject__ marker in kg_projection_outbox \
                     so the ghost :Memory node self-heals once the AGE registry is repaired."
                );
            } else {
                sqlx::query(SQL_ENQUEUE_KG_UNPROJECTION)
                    .bind(id)
                    .bind(KG_UNPROJECT_MARKER_RELATION)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e2| to_store_err("enqueue kg unprojection marker", e2))?;
                metrics.age_projection_failed_total.inc();
                tracing::warn!(
                    target: TRACE_TARGET_KG,
                    memory_id = %id,
                    graph = %graph_name,
                    reason = AGE_FALLBACK_REASON_UNREACHABLE,
                    err = %e,
                    "AGE unprojection deferred on memory hard-delete — enqueued \
                     __ai_memory_unproject__ marker in kg_projection_outbox inside the \
                     delete transaction for reconciliation by the drainer."
                );
            }
            Ok(())
        }
        Err(e) => {
            sqlx::query("ROLLBACK TO SAVEPOINT unproject_memory_age")
                .execute(&mut **tx)
                .await
                .map_err(|e2| {
                    to_store_err("rollback savepoint unproject_memory_age (err path)", e2)
                })?;
            Err(e)
        }
    }
}

#[allow(dead_code)]
pub(super) async fn unproject_memory_from_age(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
) -> StoreResult<()> {
    unproject_memory_from_age_for(tx, id, perf_10730_10732::DEFAULT_AGE_GRAPH_NAME, false).await
}

pub(super) async fn unproject_memory_from_age_inner_for(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
    graph_name: &str,
    age_session_ready: bool,
) -> StoreResult<()> {
    if !age_session_ready {
        load_age_tolerated(tx).await?;
        sqlx::query(SQL_SET_AGE_SEARCH_PATH)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("set search_path (unproject_memory)", e))?;
    }
    let sql = format!(
        "SELECT n FROM cypher('{graph_name}', \
         $$ MATCH (n:Memory {{id: $id}}) DETACH DELETE n RETURN n $$, $1) AS (n agtype)"
    );
    let params = age_params_jsonb(&[("id", id)]);
    sqlx::query(&sql)
        .bind(Agtype(params))
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err("unproject memory node from AGE", e))?;
    Ok(())
}

#[allow(dead_code)]
pub(super) async fn unproject_memory_from_age_inner(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
) -> StoreResult<()> {
    unproject_memory_from_age_inner_for(tx, id, perf_10730_10732::DEFAULT_AGE_GRAPH_NAME, false)
        .await
}

pub(super) async fn unproject_link_from_age_for(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source_id: &str,
    target_id: &str,
    graph_name: &str,
    age_session_ready: bool,
) -> StoreResult<()> {
    if !age_session_ready {
        load_age_tolerated(tx).await?;
        sqlx::query(SQL_SET_AGE_SEARCH_PATH)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("set search_path (unproject_link)", e))?;
    }
    let sql = format!(
        "SELECT r FROM cypher('{graph_name}', \
         $$ MATCH (s:Memory {{id: $src}})-[r]->(t:Memory {{id: $dst}}) DELETE r RETURN r $$, \
         $1) AS (r agtype)"
    );
    let params = age_params_jsonb(&[("src", source_id), ("dst", target_id)]);
    sqlx::query(&sql)
        .bind(Agtype(params))
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err("unproject link edge from AGE", e))?;
    Ok(())
}

#[allow(dead_code)]
pub(super) async fn unproject_link_from_age(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source_id: &str,
    target_id: &str,
) -> StoreResult<()> {
    unproject_link_from_age_for(
        tx,
        source_id,
        target_id,
        perf_10730_10732::DEFAULT_AGE_GRAPH_NAME,
        false,
    )
    .await
}

/// v0.7 J1 — probe Apache AGE.
///
/// Runs `SELECT 1 FROM pg_extension WHERE extname = 'age'` against the
/// pool and reports the resolved [`KgBackend`]. Errors are *not*
/// surfaced — a transient probe failure (replica lag, permissions on
/// `pg_extension` in a hardened deployment) MUST NOT block adapter
/// bootstrap. We log a debug line and fall back to
/// [`KgBackend::Cte`] which every Postgres install supports.
///
/// Factored out of [`PostgresStore::connect`] so unit tests can hit
/// the SQL builder branch without standing up a real Postgres pool.
pub(crate) async fn detect_kg_backend(pool: &PgPool) -> KgBackend {
    match sqlx::query_scalar::<_, i32>("SELECT 1 FROM pg_extension WHERE extname = 'age'")
        .fetch_optional(pool)
        .await
    {
        Ok(Some(_)) => KgBackend::Age,
        Ok(None) => KgBackend::Cte,
        Err(e) => {
            tracing::debug!(
                target: TRACE_TARGET,
                error = %e,
                "AGE detection probe failed; defaulting to CTE backend"
            );
            KgBackend::Cte
        }
    }
}

/// v0.7.0.1 G1 — resolve the `agent_id` to scope a quota row to.
///
/// Precedence mirrors the SQLite `quotas::check_and_record` shape: the
/// claim baked into `memory.metadata.agent_id` (stamped by
/// `handlers::create_memory` before dispatch to the SAL) wins, falling
/// back to the SAL `CallerContext::agent_id` when metadata is missing
/// the field. The fallback ensures we never silently drop a quota
/// increment because metadata was elided upstream.
pub(super) fn resolve_quota_agent_id(ctx: &CallerContext, metadata: &serde_json::Value) -> String {
    metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| ctx.agent_id.clone())
}

/// v0.7.0.1 G1 — bytes counted toward a memory's storage cap. Mirrors
/// `quotas::memory_charge_bytes` (title + content UTF-8 length —
/// ignoring tags/metadata, which is the SQLite parity contract).
pub(super) fn memory_storage_bytes(memory: &Memory) -> i64 {
    ai_memory_security::quotas::memory_charge_bytes(memory)
}

#[cfg(test)]
mod age_graph_unit_cov_tests {
    use super::*;

    #[test]
    fn age_fallback_classifiers_and_warn_helpers_cov() {
        let orphan = StoreError::BackendUnavailable {
            backend: "postgres".into(),
            detail: format!("{AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX} schema exists without registry"),
            sqlstate: Some("42P06".into()),
        };
        let stmt_defect = StoreError::BackendUnavailable {
            backend: "postgres".into(),
            detail: "ERROR: syntax error at or near \"RETURN\"".into(),
            sqlstate: Some("42601".into()),
        };
        let unreachable = StoreError::BackendUnavailable {
            backend: "postgres".into(),
            detail: "connection closed".into(),
            sqlstate: None,
        };
        let not_found = StoreError::NotFound { id: "m1".into() };

        assert!(is_age_runtime_failure(&orphan));
        assert!(is_age_runtime_failure(&stmt_defect));
        assert!(is_age_runtime_failure(&unreachable));
        assert!(!is_age_runtime_failure(&not_found));

        assert!(is_age_graph_orphan(&orphan));
        assert!(!is_age_graph_orphan(&stmt_defect));
        assert!(!is_age_graph_orphan(&not_found));

        assert!(is_age_adapter_statement_defect(&stmt_defect));
        assert!(!is_age_adapter_statement_defect(&unreachable));
        assert!(!is_age_adapter_statement_defect(&not_found));

        for err in [&orphan, &stmt_defect, &unreachable] {
            warn_age_fallback("query", "m-src", err);
            warn_age_fallback_pair("find_paths", "m-src", "m-dst", err);
        }

        let ctx = CallerContext::for_agent("caller-agent");
        assert_eq!(
            resolve_quota_agent_id(&ctx, &serde_json::json!({"agent_id": "meta-agent"})),
            "meta-agent"
        );
        assert_eq!(
            resolve_quota_agent_id(&ctx, &serde_json::json!({})),
            "caller-agent"
        );
        let mut m = Memory::default();
        m.title = "abc".into();
        m.content = "defgh".into();
        assert_eq!(memory_storage_bytes(&m), 8);
    }
}
