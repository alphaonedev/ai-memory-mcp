// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub fn recall(
    conn: &Connection,
    context: &str,
    namespace: Option<&str>,
    limit: usize,
    tags_filter: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    // v1.0.0 (#1953): recall is unconditionally pure now — these were
    // only consumed by the removed sync-touch branch below. Kept as
    // parameters (every call site still threads real TTL values
    // through) so this stays a purely additive, non-breaking removal;
    // prefixed to silence the now-legitimate unused-variable lint.
    _short_extend: i64,
    _mid_extend: i64,
    as_agent: Option<&str>,
    budget_tokens: Option<usize>,
    // v0.7.0 WT-1-E — see [`recall_with_telemetry`] for the
    // archived-source exclusion contract.
    include_archived: bool,
    // v0.7.0 Form 4 / Cluster-A PERF-3 — when `Some(prefix)`, restrict
    // results to memories whose `source_uri` starts with `prefix`. The
    // predicate is `source_uri LIKE 'prefix%'` so the partial
    // `idx_memories_source_uri` index (defined in migration
    // `0032_v07_form4_provenance.sql`) covers the scan. Pre-fix this
    // filter ran in Rust AFTER the SQL returned, which excluded valid
    // matches from the top-K when the substrate returned `limit` rows
    // that subsequently filtered to fewer. `None` preserves the legacy
    // no-filter behaviour for callers that filter post-hoc.
    source_uri_prefix: Option<&str>,
    // v0.8.0 #1720 A3 — read-path visibility caller (the agent's
    // `metadata.agent_id`). Bound at the `visibility_clause` caller
    // placeholder (`?12`) so the owner-keyed private arm gates on
    // ownership, not namespace. DISTINCT from `as_agent` (the
    // namespace). `None` = fail-closed (no private rows).
    caller: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF: RFC3339 point in VALID-time.
    // `None` = no valid-time filter (bound to ?13, NULL-guarded in the SQL).
    valid_at: Option<&str>,
) -> Result<(Vec<(Memory, f64)>, BudgetOutcome)> {
    let now = crate::eval_clock::now().to_rfc3339();
    let fts_query = sanitize_fts_query(context, true);
    // Pre-ship 3x7 (#1834) — canonicalize the AS-OF instant before the ?13
    // TEXT bind so byte comparison against the canonical stored bounds is
    // exactly instant comparison (Z vs +00:00 vs non-UTC offsets).
    let valid_at_canon = crate::validate::canonical_valid_time_opt(valid_at);
    let valid_at = valid_at_canon.as_deref();
    let (vis_p, vis_t, vis_u, vis_o) = compute_visibility_prefixes(as_agent);

    // Task 1.12: hierarchy expansion. If `namespace` is hierarchical (contains
    // `/`), broaden the filter to the full ancestor chain. Flat namespaces
    // keep exact-match semantics (backward compat).
    let (hierarchy_in, hierarchy_active) = hierarchy_in_clause(namespace);
    let hierarchy_fragment = hierarchy_in.unwrap_or_default();
    let effective_namespace = if hierarchy_active { None } else { namespace };

    // v0.7.0 WT-1-E — archived-source exclusion (default) / pass-
    // through (include_archived=true). Composes with the existing
    // namespace, expiry, tag, time-window, and visibility filters.
    let archived_fragment = archived_source_clause(include_archived, "m");

    // v0.7.0 Form 4 / Cluster-A PERF-3 — push the source-URI prefix
    // predicate into SQL. We escape SQL LIKE metacharacters (`%`, `_`,
    // `\`) in the supplied prefix so a caller passing e.g. `doc:abc_`
    // matches only that literal value (not `doc:abcX`). The LIKE
    // pattern is constructed with the bound parameter holding the
    // already-escaped prefix + `%`; combined with the partial index
    // on `source_uri WHERE source_uri IS NOT NULL`, SQLite picks the
    // index for the lookup. See [`escape_like_pattern`].
    // #1720 A3 — `source_uri` renumbered ?12 → ?13: the caller
    // placeholder (?12) binds right after the visibility prefixes
    // (?8..?11), so the trailing source_uri LIKE filter shifts up one.
    // #1834 — the claim-bitemporal AS-OF param takes ?13 (always bound,
    // NULL-guarded), so the conditional source_uri LIKE filter shifts to ?14.
    let (source_uri_fragment, source_uri_param): (&str, Option<String>) = match source_uri_prefix {
        Some(prefix) if !prefix.is_empty() => (
            "AND m.source_uri LIKE ?14 ESCAPE '\\'",
            Some(format!("{}%", escape_like_pattern(prefix))),
        ),
        _ => ("", None),
    };

    // #10730 (PERF-1): late materialization — rank only `(m.rowid, score)` in
    // the top-K FTS5 subquery (`LIMIT ?7`), then fetch the 31 wide `memories`
    // columns only for the surviving top-K rows by `INTEGER PRIMARY KEY` rowid.
    let sql = format!(
        "SELECT {cols}, top.score AS score
         FROM (
             SELECT m.rowid AS rowid,
                    ((fts.rank * -1)
                    + (m.priority * 0.5)
                    + (MIN(m.access_count, {cap}) * 0.1)
                    + ({EFFECTIVE_CONFIDENCE_SQL} * 2.0)
                    + (CASE m.tier WHEN 'long' THEN 3.0 WHEN 'mid' THEN 1.0 ELSE 0.0 END)
                    + (1.0 / (1.0 + (julianday('now') - julianday(m.updated_at)) * 0.1)))
                    -- v1.0.0 #2338 (FBL-33) — the promised G7 soft down-weight:
                    -- a contradiction-conserved loser is multiplicatively
                    -- penalized so it can no longer outrank its winner at full
                    -- score (reversible — clearing the marker restores rank).
                    * (CASE WHEN json_extract(m.metadata, '$.contradiction_soft_loser') = 1
                            THEN {soft_loser_factor} ELSE 1.0 END)
                    AS score
             FROM memories_fts fts
             JOIN memories m ON m.rowid = fts.rowid
             WHERE memories_fts MATCH ?1
               AND (?2 IS NULL OR m.namespace = ?2)
               {hierarchy_fragment}
               AND (m.expires_at IS NULL OR m.expires_at > ?3)
               AND (?4 IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) WHERE json_each.value = ?4))
               {created_at_window}
               -- #1834 claim-bitemporal AS-OF (?13): return only claims asserted to
               -- hold at valid_at — half-open [valid_from, valid_until), END-
               -- EXCLUSIVE, symmetric NULL=unbounded. NULL-guarded so `None`
               -- (?13 IS NULL) is a no-op, byte-identical to the pre-#1834 result.
               -- DISTINCT from since/until (?5/?6) which bound created_at.
               AND (?13 IS NULL OR ((m.valid_from IS NULL OR m.valid_from <= ?13)
                                    AND (m.valid_until IS NULL OR m.valid_until > ?13)))
               {archived_fragment}
               {source_uri_fragment}
               {vis}
               {lifecycle_vis}
             ORDER BY score DESC
             LIMIT ?7
         ) top
         JOIN memories m ON m.rowid = top.rowid
         ORDER BY top.score DESC",
        // #3404 — the ONE canonical row projection (aliased).
        cols = memory_row_columns("m."),
        vis = visibility_clause(crate::visibility::SqlParamStyle::Sqlite, 8, 12, "m"),
        // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list: hides
        // Tombstoned/Quarantined (and any unknown state) from recall.
        lifecycle_vis = crate::models::lifecycle_visible_clause("m"),
        // v1.0.0 #2338 (FBL-33) — G7 soft-loser down-weight factor.
        soft_loser_factor = SOFT_LOSER_SCORE_FACTOR,
        // #3279 — instant-based `created_at` since/until window (?5/?6).
        created_at_window = created_at_instant_window("m.", 5, 6),
        cap = crate::models::ACCESS_SCORE_CAP,
    );
    // #3279 — canonicalize the since/until bounds; the SQL `strftime`
    // normalizes both sides so byte order equals instant order.
    let since = crate::validate::canonical_valid_time_opt(since);
    let until = crate::validate::canonical_valid_time_opt(until);
    // #10730 (PERF-1): cache the prepared FTS5 recall statement across calls.
    let mut stmt = conn.prepare_cached(&sql)?;
    // Bind ?13 only when the source-URI fragment is active; SQLite
    // errors on parameter-count mismatch.
    // v1.0.0 #2383 (N1) — `Ok(None)` = the row's at-rest envelope did not
    // decrypt and was SKIPPED (WARN + metric). Recall is a best-effort
    // relevance scan, so one poisoned row yields fewer matches instead of
    // denying every recall in the namespace.
    let row_handler = |row: &rusqlite::Row<'_>| -> rusqlite::Result<Option<(Memory, f64)>> {
        let Some(mem) = row_to_memory_scan(row)? else {
            return Ok(None);
        };
        // v0.7.0 Form 4 / v0.7.x Form 6 — name-based read for the
        // trailing score column. Switched from positional `row.get`
        // after schema v38 (citations, source_uri, source_span) and
        // Form 6's `memory_kind`/`entity_id`/`persona_version`
        // shifted the trailing column's index; name-based reads
        // survive future column additions without further churn.
        let score: f64 = row.get("score")?;
        Ok(Some((mem, score)))
    };
    let results: Vec<(Memory, f64)> = if let Some(ref uri_param) = source_uri_param {
        let rows = stmt.query_map(
            params![
                fts_query,
                effective_namespace,
                now,
                tags_filter,
                since,
                until,
                limit,
                vis_p,
                vis_t,
                vis_u,
                vis_o,
                caller,    // ?12
                valid_at,  // ?13
                uri_param, // ?14
            ],
            row_handler,
        )?;
        // #2383 — `flatten` drops rows the mapper skipped (undecryptable).
        rows.collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect()
    } else {
        let rows = stmt.query_map(
            params![
                fts_query,
                effective_namespace,
                now,
                tags_filter,
                since,
                until,
                limit,
                vis_p,
                vis_t,
                vis_u,
                vis_o,
                caller,   // ?12
                valid_at, // ?13
            ],
            row_handler,
        )?;
        // #2383 — `flatten` drops rows the mapper skipped (undecryptable).
        rows.collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect()
    };

    // Task 1.12: proximity boost when hierarchy expansion is active.
    let boosted = if let (true, Some(anchor)) = (hierarchy_active, namespace) {
        apply_proximity_boost(results, anchor)
    } else {
        results
    };

    // Task 1.11 / Phase P6: apply optional token budget in rank order
    // (AFTER proximity). Returns BudgetOutcome with all R1 meta fields.
    let (budgeted, outcome) = apply_token_budget(boosted, budget_tokens);

    // v1.0.0 (#1953) — recall is unconditionally pure: the legacy
    // synchronous touch (access bump, TTL extend, promotion, priority
    // ladder — Cluster-F PERF-6 batched form) was removed along with
    // the deprecated `AI_MEMORY_RECALL_TOUCH_SYNC` opt-back-in. The
    // access signal is preserved by the append-only
    // `recall_observations` ledger (written by the MCP/HTTP/CLI/SAL
    // entry layers) and applied in batch by [`fold_recall_accesses`].
    Ok((budgeted, outcome))
}

/// v1.0.0 #3259 — PURE validation of a vertical-promotion target, SHARED by
/// the sqlite [`promote_to_namespace`] primitive and the postgres
/// `execute_pending_action` promote arm so the two backends cannot drift on
/// which cross-namespace promotions are legal.
///
/// `to_namespace` must be a non-empty PROPER ANCESTOR of `source.namespace`
/// (never empty, never the namespace itself, never a non-ancestor). Takes no
/// `Connection`: it is a decision over already-loaded state, which is what lets
/// the postgres (pool-based) path call it verbatim.
///
/// # Errors
///
/// [`StorageError::InvalidArgument`] (as a #962 typed anyhow envelope) when
/// `to_namespace` is empty, equal to the source namespace, or not an ancestor.
pub(crate) fn validate_promotion_target(source: &Memory, to_namespace: &str) -> Result<()> {
    if to_namespace.is_empty() {
        // #962 typed envelope.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: "to_namespace cannot be empty".to_string(),
        }));
    }
    if to_namespace == source.namespace {
        // #962 typed envelope.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!(
                "to_namespace must be a proper ancestor of the memory's namespace (got self: {})",
                source.namespace
            ),
        }));
    }
    let ancestors = namespace_ancestors(&source.namespace);
    if !ancestors.iter().any(|a| a == to_namespace) {
        // #962 typed envelope.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!(
                "to_namespace '{to_namespace}' is not an ancestor of '{}' (ancestors: {ancestors:?})",
                source.namespace
            ),
        }));
    }
    Ok(())
}

/// v1.0.0 #3259 — PURE construction of a promotion clone, SHARED by both
/// backends' promote paths so the clone's 30+-field shape and provenance
/// re-stamp are defined ONCE and cannot diverge between sqlite and postgres
/// (a field-by-field replica is exactly the drift the North Star forbids).
///
/// The caller has already validated the target (see
/// [`validate_promotion_target`]); this only builds the new `Memory`. The
/// caller then persists it (sqlite `insert` / postgres `store`) and creates the
/// clone→source `derived_from` edge.
///
/// #3202 — the clone's provenance is RE-STAMPED: the acting caller
/// (`promoted_by`) becomes the clone's `agent_id`, while the origin is
/// PRESERVED under `promoted_from*` so the original authorship stays
/// recoverable — the durable truth is added to, never replaced. A fresh id and
/// `created_at`/`updated_at` make execution idempotent-safe on replay.
pub(crate) fn build_promotion_clone(
    source: &Memory,
    to_namespace: &str,
    promoted_by: Option<&str>,
) -> Memory {
    let now = Utc::now().to_rfc3339();
    let clone_metadata = {
        let mut meta = source.metadata.clone();
        // #8513 — the clone is re-owned (to the acting caller when present):
        // drop the source attestation, name the source id and owner.
        crate::identity::attest::reset_for_reowned_row(
            &mut meta,
            promoted_by.filter(|a| !a.is_empty()),
            &crate::identity::attest::ReownProvenance {
                kind: crate::identity::attest::ReownKind::Promote,
                source_id: &source.id,
                source_owner: source
                    .metadata
                    .get(crate::models::mcp_names::AGENT_ID)
                    .and_then(serde_json::Value::as_str),
            },
        );
        if let Some(obj) = meta.as_object_mut() {
            obj.insert(
                "promoted_from_namespace".to_string(),
                serde_json::Value::String(source.namespace.clone()),
            );
            obj.insert(
                "promoted_at".to_string(),
                serde_json::Value::String(now.clone()),
            );
        }
        meta
    };
    Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from: source.valid_from.clone(),
        valid_until: source.valid_until.clone(),
        id: uuid::Uuid::new_v4().to_string(),
        tier: source.tier.clone(),
        namespace: to_namespace.to_string(),
        title: source.title.clone(),
        content: source.content.clone(),
        tags: source.tags.clone(),
        priority: source.priority,
        confidence: source.confidence,
        source: source.source.clone(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: source.expires_at.clone(),
        metadata: clone_metadata,
        reflection_depth: source.reflection_depth,
        memory_kind: source.memory_kind.clone(),
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
    }
}

/// Task 1.7 — vertical memory promotion.
///
/// Clones `source_id` into `to_namespace`, which must be a proper `/`-derived
/// ancestor of the memory's current namespace. The original memory is
/// **untouched** (vertical promotion is a fan-out, not a move). A
/// `derived_from` link is created from the new clone back to the source so
/// the promotion trail is queryable.
///
/// Returns the clone's new ID.
///
/// Errors when:
/// - source doesn't exist
/// - `to_namespace` is empty, equal to the source namespace, or not an
///   ancestor of it (see `namespace_ancestors`)
pub fn promote_to_namespace(
    conn: &Connection,
    source_id: &str,
    to_namespace: &str,
    promoted_by: Option<&str>,
) -> Result<String> {
    // #8890 — the source read, the clone and its derived_from edge are ONE
    // write transaction: a failed link rolls the clone back (no orphan).
    connection::in_write_txn(conn, || {
        let source = get(conn, source_id)?.ok_or_else(|| {
            // #962 typed envelope. `Source` here labels the promotion source,
            // not a link end, but the user-facing message ("source memory
            // not found: …") is preserved via the LinkEnd::Source Display arm.
            anyhow::Error::new(StorageError::MemoryNotFound {
                id: source_id.to_string(),
                role: Some(LinkEnd::Source),
            })
        })?;
        // #3259 — validation + clone construction are SHARED (pure) helpers so the
        // sqlite primitive here and the postgres `execute_pending_action` promote
        // arm cannot drift on which promotions are legal or on the clone's shape.
        validate_promotion_target(&source, to_namespace)?;
        let clone = build_promotion_clone(&source, to_namespace, promoted_by);
        let actual_id = insert(conn, &clone)?;
        let derived_from = crate::models::MemoryLinkRelation::DerivedFrom.as_str();
        create_link(conn, &actual_id, source_id, derived_from)?;
        Ok(actual_id)
    })
}

/// v0.6.3.1 P2 (G6) — quick existence check for `(title, namespace)`. Used by
/// `on_conflict='error'` callers to short-circuit before the full upsert
/// machinery runs. Returns the existing row id if there is one.
///
/// #3182 — PROPAGATE. The doc line below has always promised "returns the
/// underlying SQLite error", but the body ended in `.ok()`, so EVERY rusqlite
/// failure — dropped table, `SQLITE_BUSY`, corruption — was answered as
/// `Ok(None)` = "no row with this (title, namespace)". That is a
/// fail-open answer on a DEDUPLICATION probe: the `on_conflict` callers
/// (`db::upsert`, `handlers::create`, `handlers::bulk`, `cli::io`,
/// `portability::import`) read `None` as "safe to insert a new row", so a
/// transient fault silently forks a duplicate lineage instead of updating the
/// existing memory; `next_versioned_title` reads it as "this suffix is free"
/// and hands back a title that is already taken. Both are unintentional data
/// divergence, and both were invisible because the false claim in the doc was
/// what every caller trusted.
///
/// "No matching row" is still `Ok(None)`; a substrate fault is now an error.
///
/// # Errors
///
/// Returns the underlying SQLite error.
pub fn find_by_title_namespace(
    conn: &Connection,
    title: &str,
    namespace: &str,
    viewer: Option<&str>,
) -> Result<Option<String>> {
    // #3690 / #3695 / #3696 — answer with an occupant the `viewer` may READ on
    // BOTH axes, through THE ONE admission predicate
    // (`visibility::title_slot_admission`). A tombstone holds no slot at v100
    // (a store lands beside it); a hidden `quarantined` / `contaminated`
    // occupant, or another agent's `scope=private` row, is never NAMED to the
    // caller: the write funnels refuse it with an empty `existing_id`, and
    // this is the probe those funnels (and the `on_conflict` pre-checks) read
    // it from, so it must not hand the hidden id back either. `None` is the
    // single-tenant trust-all posture (lifecycle axis only).
    Ok(title_slot_holder(conn, title, namespace, viewer)?
        .filter(|h| h.admission == crate::models::TitleSlotAdmission::Occupied)
        .map(|h| h.id))
}

/// #3690 — the row that HOLDS the `(title, namespace)` slot (the occupant the
/// v100 partial unique index knows about), with its admission derived ONCE
/// from the lifecycle text the row carries. `None` when the slot is free —
/// which includes "held only by a tombstone".
pub(super) struct TitleSlotHolder {
    pub(super) id: String,
    pub(super) version: i64,
    pub(super) admission: crate::models::TitleSlotAdmission,
}

/// The admission is decided by THE ONE two-axis predicate
/// [`crate::visibility::title_slot_admission`] (lifecycle + the `viewer`'s
/// scope visibility); a holder whose stored metadata is unparseable is read
/// as `{}` (the `row_to_memory` fallback), i.e. owner-less private.
pub(super) fn title_slot_holder(
    conn: &Connection,
    title: &str,
    namespace: &str,
    viewer: Option<&str>,
) -> Result<Option<TitleSlotHolder>> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        &format!(
            "SELECT id, version, lifecycle_state, namespace, metadata FROM memories \
             WHERE title = ?1 AND namespace = ?2 AND {} LIMIT 1",
            crate::models::TITLE_SLOT_INDEX_PREDICATE
        ),
        params![title, namespace],
        |r| {
            let id: String = r.get(0)?;
            let state: String = r.get(2)?;
            let ns: String = r.get(3)?;
            let raw_meta: String = r.get(4)?;
            let metadata: serde_json::Value = serde_json::from_str(&raw_meta)
                .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()));
            let admission = crate::visibility::title_slot_admission(
                &crate::visibility::TitleSlotOccupant {
                    id: &id,
                    namespace: &ns,
                    metadata: &metadata,
                    lifecycle_state: &state,
                },
                viewer,
            );
            Ok(TitleSlotHolder {
                id,
                version: r.get(1)?,
                admission,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

/// #3690 — the row already stored under the INCOMING id, when it holds the
/// same `(title, namespace)` key the write is about to claim but is NOT the
/// slot holder (so it is hidden: a tombstone, or a quarantined /
/// contaminated row). A same-id write cannot land beside it (PRIMARY KEY),
/// so the funnel decides by admission: a restore updates a tombstone IN
/// PLACE ([`InsertConflictArm::RestoreSameId`], the #2887 idempotent
/// restore), and every other disposition is a typed conflict that does not
/// name the row. `None` when no row carries the id, or when the row carries
/// the id under a DIFFERENT key (the pre-#3690 PRIMARY KEY error stands).
pub(super) struct SameIdHiddenRow {
    pub(super) version: i64,
    pub(super) admission: crate::models::TitleSlotAdmission,
}

pub(super) fn same_id_hidden_row_under_key(
    conn: &Connection,
    mem: &Memory,
) -> Result<Option<SameIdHiddenRow>> {
    use rusqlite::OptionalExtension;
    let row: Option<(String, String, i64, String)> = conn
        .query_row(
            "SELECT title, namespace, version, lifecycle_state FROM memories WHERE id = ?1",
            params![mem.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(row.and_then(|(title, namespace, version, state)| {
        (title == mem.title && namespace == mem.namespace).then(|| SameIdHiddenRow {
            version,
            admission: crate::models::LifecycleState::title_slot_admission_for(&state),
        })
    }))
}

/// v0.6.3.1 P2 (G6) — pick a title that does not collide with an existing
/// `(title, namespace)` row by appending `(2)`, `(3)`, ... up to a hard cap.
/// The first available suffix wins. Used by `on_conflict='version'`.
///
/// The cap (`MAX_VERSION_SUFFIX`) prevents an infinite loop in pathological
/// cases (e.g. an attacker spamming the same title in a loop). Once the cap
/// is hit, the caller falls back to error mode.
const MAX_VERSION_SUFFIX: u32 = 1024;

/// # Errors
///
/// Returns the underlying SQLite error or an error if no free suffix is
/// found within `MAX_VERSION_SUFFIX` attempts.
pub fn next_versioned_title(
    conn: &Connection,
    base_title: &str,
    namespace: &str,
) -> Result<String> {
    if find_by_title_namespace(conn, base_title, namespace, None)?.is_none() {
        return Ok(base_title.to_string());
    }
    for n in 2..=MAX_VERSION_SUFFIX {
        let candidate = format!("{base_title} ({n})");
        if find_by_title_namespace(conn, &candidate, namespace, None)?.is_none() {
            return Ok(candidate);
        }
    }
    // #962 typed envelope — UniqueConflict (the substrate could not
    // mint a non-colliding versioned title within the cap). Caller is
    // expected to retry with a different base title or raise the cap.
    Err(anyhow::Error::new(StorageError::UniqueConflict {
        reason: format!(
            "could not find a free versioned title for '{base_title}' in namespace '{namespace}' \
             within {MAX_VERSION_SUFFIX} attempts"
        ),
    }))
}
