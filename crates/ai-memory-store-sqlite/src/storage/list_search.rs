// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #3279 — SQLite `strftime` format string that normalizes ANY RFC3339
/// timestamp (arbitrary UTC offset, a trailing `Z`, or `+00:00`; 0–9
/// fractional-second digits) to a fixed-width UTC `YYYY-MM-DDTHH:MM:SS.mmm`
/// rendering. Applied to BOTH sides of every `created_at` since/until
/// comparison — the stored (caller-signed, possibly non-canonical) column
/// value AND the bound — so the lexicographic TEXT comparison SQLite
/// performs is EXACTLY instant comparison, matching the postgres
/// `timestamptz` semantics.
///
/// WHY (data integrity): `created_at` is stored caller-signed-VERBATIM
/// (never canonicalized — unlike `valid_from`/`valid_until`, which schema
/// v86 healed), so a federated/imported row can carry e.g. a `-05:00`
/// offset. A raw `created_at >= ?bound` byte-compare then dropped/admitted
/// HOURS of rows relative to postgres (which compares `timestamptz`
/// instants). Routing both sides through this ONE `strftime` renderer
/// restores cross-backend row-set parity.
///
/// Precision: `%f` is millisecond-resolution, so two instants inside the
/// same millisecond of a bound tie; postgres `timestamptz` is microsecond-
/// resolution. That is a sub-millisecond boundary degradation (a row within
/// one ms of the bound may fall on the other side) — never the HOURS-scale
/// offset divergence, and never a wrong-by-hours result (North Star:
/// degrade, never corrupt).
pub const CREATED_AT_INSTANT_FMT: &str = "%Y-%m-%dT%H:%M:%f";

/// #3279 — render the two `created_at` since/until predicates as INSTANT
/// comparisons for a FIXED-placeholder query. `alias` is the table-alias
/// prefix on the column (`"m."` for the aliased FTS/search joins, `""` for
/// the unqualified semantic scan); `since_ph`/`until_ph` are the 1-based
/// placeholder indices the caller binds with a Rust-canonicalized bound
/// (see [`CREATED_AT_INSTANT_FMT`]). Both placeholders are NULL-guarded, so
/// an absent bound is a no-op.
#[must_use]
pub(super) fn created_at_instant_window(alias: &str, since_ph: u8, until_ph: u8) -> String {
    let f = CREATED_AT_INSTANT_FMT;
    format!(
        "AND (?{since_ph} IS NULL OR strftime('{f}', {alias}created_at) >= strftime('{f}', ?{since_ph}))\n           AND (?{until_ph} IS NULL OR strftime('{f}', {alias}created_at) <= strftime('{f}', ?{until_ph}))"
    )
}

/// #1579 A2 — build the sargable `list` SQL + parameter vector.
///
/// The legacy single-shape query expressed every optional filter as a
/// `(?N IS NULL OR col = ?N)` arm. SQLite cannot drive such an arm
/// through an index (the predicate is not sargable), so the P1 perf
/// audit measured the 100k-row list page at ~141 ms: the plan answered
/// the expiry guard via `idx_memories_expires` and paid a USE TEMP
/// B-TREE FOR ORDER BY over the whole table. Appending each filter
/// ONLY when the caller supplied it gives the planner bare `col = ?` /
/// `col >= ?` predicates, so it walks `idx_memories_list_order
/// (priority DESC, updated_at DESC)` — or `idx_memories_ns_list_order
/// (namespace, priority DESC, updated_at DESC)` for namespace-filtered
/// shapes — in ORDER BY order with early-stop under the LIMIT
/// (~0.06 ms on the same corpus). EXPLAIN QUERY PLAN proof is pinned
/// by `tests/issue_1579_storage_perf.rs`.
///
/// The distinct shapes repeat across calls, so `list` prepares them
/// via `prepare_cached` — at most 2^7 shapes exist and real traffic
/// concentrates on a handful.
///
/// Public as the test-facing SSOT accessor for the EXPLAIN-pinning
/// regression tests (the `current_schema_version_for_tests` precedent):
/// the tests must plan the EXACT SQL production runs, not a restated
/// copy that could drift.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_list_query(
    namespace: Option<&str>,
    tier: Option<&Tier>,
    min_priority: Option<i32>,
    now: &str,
    since: Option<&str>,
    until: Option<&str>,
    tags_filter: Option<&str>,
    agent_id: Option<&str>,
    valid_at: Option<&str>,
    metadata_eq: Option<(&str, &str)>,
    limit: usize,
    offset: usize,
) -> (String, Vec<Box<dyn rusqlite::types::ToSql>>) {
    build_list_query_with_review_due(
        namespace,
        tier,
        min_priority,
        now,
        since,
        until,
        tags_filter,
        agent_id,
        valid_at,
        metadata_eq,
        None,
        limit,
        offset,
    )
}

#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_list_query_with_review_due(
    namespace: Option<&str>,
    tier: Option<&Tier>,
    min_priority: Option<i32>,
    now: &str,
    since: Option<&str>,
    until: Option<&str>,
    tags_filter: Option<&str>,
    agent_id: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF (RFC3339). When set, restrict to
    // rows whose half-open [valid_from, valid_until) window (END-EXCLUSIVE;
    // NULL bounds = unbounded) contains the instant. `None` = no filter.
    valid_at: Option<&str>,
    // v1.0.0 #2580 — exact top-level `metadata.<key> == "<value>"` narrowing,
    // the sqlite twin of the postgres `metadata @> jsonb_build_object(...)`
    // pushdown. `None` = no narrowing (byte-identical legacy SQL). See
    // `crate::store::MetadataEq`.
    metadata_eq: Option<(&str, &str)>,
    // v1.1.0 #10817 — indexed parked-note `memories.review_due_at <= ?` bound.
    review_due_before: Option<&str>,
    limit: usize,
    offset: usize,
) -> (String, Vec<Box<dyn rusqlite::types::ToSql>>) {
    let mut sql = String::from(SQL_LIST_BASE);
    let mut params_vec: Vec<Box<dyn rusqlite::types::ToSql>> = vec![Box::new(now.to_string())];
    if let Some(ns) = namespace {
        if ns.starts_with(crate::INBOX_NAMESPACE_PREFIX) {
            sql.push_str(" AND namespace IN (SELECT ? UNION SELECT legacy_prefix || substr(?, length(canonical_prefix) + 1) FROM inbox_namespace_aliases)");
            params_vec.push(Box::new(ns.to_string()));
        } else {
            sql.push_str(SQL_FRAGMENT_AND_NAMESPACE_EQ);
        }
        params_vec.push(Box::new(ns.to_string()));
    }
    if let Some(t) = tier {
        sql.push_str(" AND tier = ?");
        params_vec.push(Box::new(t.as_str().to_string()));
    }
    if let Some(p) = min_priority {
        sql.push_str(" AND priority >= ?");
        params_vec.push(Box::new(p));
    }
    if let Some(s) = since {
        // #3279 — instant comparison (strftime both sides) so a verbatim,
        // non-canonical stored `created_at` offset compares by INSTANT, not
        // bytes — matching the postgres `timestamptz` window.
        sql.push_str(&format!(
            " AND strftime('{f}', created_at) >= strftime('{f}', ?)",
            f = CREATED_AT_INSTANT_FMT
        ));
        params_vec.push(Box::new(crate::validate::canonical_rfc3339(s)));
    }
    if let Some(u) = until {
        sql.push_str(&format!(
            " AND strftime('{f}', created_at) <= strftime('{f}', ?)",
            f = CREATED_AT_INSTANT_FMT
        ));
        params_vec.push(Box::new(crate::validate::canonical_rfc3339(u)));
    }
    if let Some(tag) = tags_filter {
        sql.push_str(
            " AND EXISTS (SELECT 1 FROM json_each(memories.tags) WHERE json_each.value = ?)",
        );
        params_vec.push(Box::new(tag.to_string()));
    }
    if let Some(a) = agent_id {
        sql.push_str(" AND agent_id_idx = ?");
        params_vec.push(Box::new(a.to_string()));
    }
    // v1.0.0 #1834 — claim-bitemporal AS-OF. Half-open [valid_from, valid_until)
    // END-EXCLUSIVE; NULL bounds unbounded. Bound twice (one per placeholder)
    // in the dynamic sequential param order.
    if let Some(v) = valid_at {
        sql.push_str(" AND (valid_from IS NULL OR valid_from <= ?) AND (valid_until IS NULL OR valid_until > ?)");
        // Pre-ship 3x7 (#1834) — bind the CANONICAL fixed-UTC rendering so
        // the lexicographic TEXT comparison is exactly instant comparison
        // (stored bounds are canonicalized at the write funnels + v86).
        let v_canon = crate::validate::canonicalize_valid_time(v).unwrap_or_else(|| v.to_string());
        params_vec.push(Box::new(v_canon.clone()));
        params_vec.push(Box::new(v_canon));
    }
    // v1.0.0 #2580 — exact top-level metadata string-equality narrowing.
    // Deliberately expressed via `json_each` (mirroring the `tags_any`
    // fragment above) rather than `json_extract(metadata, '$.' || key)`:
    // the key rides as a BOUND PARAMETER, so no key value can escape into
    // the JSON-path grammar. `json_each.type = 'text'` restricts the match
    // to JSON STRING values, making the predicate byte-exact with the Rust
    // twin `metadata.get(k).and_then(Value::as_str) == Some(v)` and with
    // the postgres `metadata @> jsonb_build_object($k::text, $v::text)`
    // containment shape (a numeric/null/array/object value never matches
    // on any of the three).
    if let Some((k, v)) = metadata_eq {
        sql.push_str(
            " AND EXISTS (SELECT 1 FROM json_each(memories.metadata) \
             WHERE json_each.key = ? AND json_each.value = ? AND json_each.type = 'text')",
        );
        params_vec.push(Box::new(k.to_string()));
        params_vec.push(Box::new(v.to_string()));
    }
    if let Some(due_before) = review_due_before {
        let canon = crate::models::review_due::validate_review_due_at(due_before)
            .unwrap_or_else(|_| due_before.to_string());
        sql.push_str(" AND review_due_at IS NOT NULL AND review_due_at <= ?");
        params_vec.push(Box::new(canon));
    }
    // #3730 — no read-state narrowing here (see the note beside
    // `SQL_LIST_ORDER_LIMIT`, where the #3463 fragment used to live).
    // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list hides
    // Tombstoned/Quarantined (and any unknown state) from list. No alias in
    // SQL_LIST_BASE, so the unqualified column is used.
    sql.push(' ');
    sql.push_str(&crate::models::lifecycle_visible_clause(""));
    sql.push_str(SQL_LIST_ORDER_LIMIT);
    params_vec.push(Box::new(i64::try_from(limit).unwrap_or(i64::MAX)));
    params_vec.push(Box::new(i64::try_from(offset).unwrap_or(i64::MAX)));
    (sql, params_vec)
}

#[allow(clippy::too_many_arguments)]
pub fn list(
    conn: &Connection,
    namespace: Option<&str>,
    tier: Option<&Tier>,
    limit: usize,
    offset: usize,
    min_priority: Option<i32>,
    since: Option<&str>,
    until: Option<&str>,
    tags_filter: Option<&str>,
    agent_id: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF. See [`build_list_query`].
    valid_at: Option<&str>,
) -> Result<Vec<Memory>> {
    // v1.0.0 #2580 — the historical 11-arg shape, preserved verbatim so the
    // ~30 existing call sites are untouched. The metadata-equality axis is
    // reached through `list_filtered`.
    list_filtered(
        conn,
        namespace,
        tier,
        limit,
        offset,
        min_priority,
        since,
        until,
        tags_filter,
        agent_id,
        valid_at,
        None,
    )
}

/// v1.0.0 #2580 — [`list`] plus the exact top-level metadata-equality
/// narrowing axis (`crate::store::MetadataEq`), pushed into the SAME
/// `build_list_query` shape every other `list` filter rides.
///
/// Landing the predicate in the shared builder rather than in a bespoke
/// query is the load-bearing property: the fail-closed lifecycle
/// allow-list (#1948), the expiry guard, the sargable namespace arm
/// (#1579 A2), the claim-bitemporal AS-OF window (#1834), and the
/// `row_to_memory_scan` undecryptable-row skip (#2383) all apply
/// unchanged. A separate hand-written query would have to re-derive every
/// one of them, and a single omission returns rows the caller must never
/// see.
#[allow(clippy::too_many_arguments)]
pub fn list_filtered(
    conn: &Connection,
    namespace: Option<&str>,
    tier: Option<&Tier>,
    limit: usize,
    offset: usize,
    min_priority: Option<i32>,
    since: Option<&str>,
    until: Option<&str>,
    tags_filter: Option<&str>,
    agent_id: Option<&str>,
    valid_at: Option<&str>,
    metadata_eq: Option<(&str, &str)>,
) -> Result<Vec<Memory>> {
    list_with_review_due_before(
        conn,
        namespace,
        tier,
        limit,
        offset,
        min_priority,
        since,
        until,
        tags_filter,
        agent_id,
        valid_at,
        metadata_eq,
        None,
    )
}

/// v1.1.0 #10817 — [`list_filtered`] plus the indexed `memories.review_due_at <= ?`
/// filter axis (`review_due_before`), using the shared `build_list_query_with_review_due`.
#[allow(clippy::too_many_arguments)]
pub fn list_with_review_due_before(
    conn: &Connection,
    namespace: Option<&str>,
    tier: Option<&Tier>,
    limit: usize,
    offset: usize,
    min_priority: Option<i32>,
    since: Option<&str>,
    until: Option<&str>,
    tags_filter: Option<&str>,
    agent_id: Option<&str>,
    valid_at: Option<&str>,
    metadata_eq: Option<(&str, &str)>,
    review_due_before: Option<&str>,
) -> Result<Vec<Memory>> {
    let now = Utc::now().to_rfc3339();
    let (sql, params_vec) = build_list_query_with_review_due(
        namespace,
        tier,
        min_priority,
        &now,
        since,
        until,
        tags_filter,
        agent_id,
        valid_at,
        metadata_eq,
        review_due_before,
        limit,
        offset,
    );
    let params_refs: Vec<&dyn rusqlite::types::ToSql> =
        params_vec.iter().map(std::convert::AsRef::as_ref).collect();
    let mut stmt = conn.prepare_cached(&sql)?;
    // v1.0.0 #2383 (N1) — SkipRow: one undecryptable row must never deny the
    // whole namespace listing (the pre-fix `collect::<Result<_>>` did exactly
    // that). `flatten` drops the skipped rows; real read errors still `?`.
    let rows = stmt.query_map(params_refs.as_slice(), row_to_memory_scan)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map(|rows| rows.into_iter().flatten().collect())
        .map_err(Into::into)
}

/// L1-1 (v0.7.0) — return all non-expired memories that match the given
/// [`crate::models::MemoryKind`]. Used by the L2-1 curator reflection pass to
/// enumerate observation-class memories as synthesis candidates.
///
/// The query is deliberately minimal: no tier filter, no priority floor, no
/// pagination. Callers that need subsetting should post-filter the returned
/// `Vec<Memory>`. The index on `memory_kind` (added in migration v30) keeps
/// this query O(kind-count) rather than O(table-size) on production data.
#[allow(dead_code)] // consumed by L2-1 curator; not yet wired in this PR
pub fn memories_by_kind(
    conn: &Connection,
    kind: &crate::models::MemoryKind,
) -> Result<Vec<Memory>> {
    let now = Utc::now().to_rfc3339();
    let mut stmt = conn.prepare(
        "SELECT * FROM memories
         WHERE memory_kind = ?1
           AND (expires_at IS NULL OR expires_at > ?2)
         ORDER BY priority DESC, updated_at DESC",
    )?;
    // v1.0.0 #2383 (N1) — discovery scan: skip undecryptable rows.
    let rows = stmt.query_map(params![kind.as_str(), now], row_to_memory_scan)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map(|rows| rows.into_iter().flatten().collect())
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub fn search(
    conn: &Connection,
    query: &str,
    namespace: Option<&str>,
    tier: Option<&Tier>,
    limit: usize,
    min_priority: Option<i32>,
    since: Option<&str>,
    until: Option<&str>,
    tags_filter: Option<&str>,
    agent_id: Option<&str>,
    as_agent: Option<&str>,
    // v0.7.0 WT-1-E — when false (default), search excludes archived
    // sources whose atoms surface in their place. See
    // [`recall_with_telemetry`] for the full contract.
    include_archived: bool,
    // v0.8.0 #1720 A3 — read-path visibility caller. See
    // [`search_with_source_uri`].
    caller: Option<&str>,
) -> Result<Vec<Memory>> {
    search_with_source_uri(
        conn,
        query,
        namespace,
        tier,
        limit,
        min_priority,
        since,
        until,
        tags_filter,
        agent_id,
        as_agent,
        include_archived,
        None,
        caller,
    )
}

/// #10646 G-03a — SQL expression for effective recall confidence on SQLite.
/// Discounts `confidence_source = 'default'` (or NULL) to `0.5`, AND caps
/// uncorroborated `memory_kind = 'claim'` rows (`caller_provided` with no
/// positive `prior_corroboration_count`) at `0.5` so bare claims never receive
/// confirmed-fact ranking weight.
pub(super) const EFFECTIVE_CONFIDENCE_SQL: &str = "CASE \
    WHEN m.confidence_source = 'default' OR m.confidence_source IS NULL THEN 0.5 \
    WHEN m.memory_kind = 'claim' \
         AND m.confidence_source = 'caller_provided' \
         AND NOT (json_valid(m.confidence_signals) \
                  AND COALESCE(CAST(json_extract(m.confidence_signals, '$.prior_corroboration_count') AS INTEGER), 0) > 0) \
    THEN MIN(m.confidence, 0.5) \
    ELSE m.confidence \
END";

/// v0.7.0 Provenance Gap 6 (issue #889) — search with optional
/// reciprocal `source_uri` filter. When `source_uri` is `Some(uri)`,
/// the FTS search is post-filtered (in SQL) to memories whose
/// `source_uri` column equals the supplied value verbatim. The
/// partial `idx_memories_source_uri` index (created at v38) covers
/// the lookup, keeping it O(log N) over the URI-keyed subspace.
///
/// When `source_uri` is `None`, this delegates to the legacy
/// [`search`] path verbatim.
#[allow(clippy::too_many_arguments)]
pub fn search_with_source_uri(
    conn: &Connection,
    query: &str,
    namespace: Option<&str>,
    tier: Option<&Tier>,
    limit: usize,
    min_priority: Option<i32>,
    since: Option<&str>,
    until: Option<&str>,
    tags_filter: Option<&str>,
    agent_id: Option<&str>,
    as_agent: Option<&str>,
    include_archived: bool,
    source_uri: Option<&str>,
    // v0.8.0 #1720 A3 — read-path visibility caller (the agent's
    // `metadata.agent_id`, e.g. `ai:bob`). Bound at the
    // `visibility_clause` caller placeholder (`?15`) so the owner-keyed
    // private arm gates on ownership, not namespace. DISTINCT from
    // `as_agent` (the namespace driving team/unit/org). `None` =
    // fail-closed (no private rows).
    caller: Option<&str>,
) -> Result<Vec<Memory>> {
    let now = Utc::now().to_rfc3339();
    let tier_str = tier.map(|t| t.as_str().to_string());
    let fts_query = sanitize_fts_query(query, false);
    let (vis_p, vis_t, vis_u, vis_o) = compute_visibility_prefixes(as_agent);
    let archived_fragment = archived_source_clause(include_archived, "m");
    // #1720 A3 — `source_uri` renumbered ?15 → ?16: the caller
    // placeholder (?15) is bound right after the visibility prefixes
    // (?11..?14), so the trailing source_uri filter shifts up by one.
    let source_uri_fragment = if source_uri.is_some() {
        "AND m.source_uri = ?16"
    } else {
        ""
    };

    let sql = format!(
        "SELECT {cols}
         FROM memories_fts fts
         JOIN memories m ON m.rowid = fts.rowid
         WHERE memories_fts MATCH ?1
           AND (?2 IS NULL OR m.namespace = ?2)
           AND (?3 IS NULL OR m.tier = ?3)
           AND (?4 IS NULL OR m.priority >= ?4)
           AND (m.expires_at IS NULL OR m.expires_at > ?5)
           {created_at_window}
           AND (?8 IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) WHERE json_each.value = ?8))
           AND (?10 IS NULL OR m.agent_id_idx = ?10)
           {archived_fragment}
           {source_uri_fragment}
           {vis}
           {lifecycle_vis}
         ORDER BY ((fts.rank * -1)
           + (m.priority * 0.5)
           + (MIN(m.access_count, {cap}) * 0.1)
           + ({EFFECTIVE_CONFIDENCE_SQL} * 2.0)
           + (1.0 / (1.0 + (julianday('now') - julianday(m.updated_at)) * 0.1)))
           -- v1.0.0 #2338 (FBL-33) — G7 soft-loser down-weight (see recall).
           * (CASE WHEN json_extract(m.metadata, '$.contradiction_soft_loser') = 1
                   THEN {soft_loser_factor} ELSE 1.0 END)
           DESC
         LIMIT ?9",
        // #3404 — the ONE canonical row projection (aliased).
        cols = memory_row_columns("m."),
        vis = visibility_clause(crate::visibility::SqlParamStyle::Sqlite, 11, 15, "m"),
        // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list.
        lifecycle_vis = crate::models::lifecycle_visible_clause("m"),
        // v1.0.0 #2338 (FBL-33) — G7 soft-loser down-weight factor.
        soft_loser_factor = SOFT_LOSER_SCORE_FACTOR,
        // #3279 — instant-based `created_at` since/until window (?6/?7).
        created_at_window = created_at_instant_window("m.", 6, 7),
        cap = crate::models::ACCESS_SCORE_CAP,
    );
    // #3279 — canonicalize the since/until bounds so the SQL `strftime`
    // comparison (which also normalizes the stored column) is exactly
    // instant comparison; an unparseable bound falls back to its raw bytes.
    let since = crate::validate::canonical_valid_time_opt(since);
    let until = crate::validate::canonical_valid_time_opt(until);
    let mut stmt = conn.prepare(&sql)?;

    if let Some(uri) = source_uri {
        stmt.query_map(
            params![
                fts_query,
                namespace,
                tier_str,
                min_priority,
                now,
                since,
                until,
                tags_filter,
                limit,
                agent_id,
                vis_p,
                vis_t,
                vis_u,
                vis_o,
                caller, // ?15
                uri,    // ?16
            ],
            row_to_memory_scan,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map(|rows| rows.into_iter().flatten().collect())
        .map_err(Into::into)
    } else {
        stmt.query_map(
            params![
                fts_query,
                namespace,
                tier_str,
                min_priority,
                now,
                since,
                until,
                tags_filter,
                limit,
                agent_id,
                vis_p,
                vis_t,
                vis_u,
                vis_o,
                caller, // ?15
            ],
            row_to_memory_scan,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map(|rows| rows.into_iter().flatten().collect())
        .map_err(Into::into)
    }
}

/// v0.7.0 Provenance Gap 6 (issue #889) — list every memory carrying
/// the supplied `source_uri`. Bypasses the FTS layer so callers that
/// want the full reciprocal set ("every memory from this document")
/// don't need to type a query. Hits the partial
/// `idx_memories_source_uri` index directly. Pure read.
///
/// `as_agent` is the visibility principal. When `Some(...)`, the
/// `compute_visibility_prefixes` + `visibility_clause` pair is applied
/// so the reciprocal source-uri endpoint respects the same
/// scope=private gate as `search_with_source_uri` (#942 + #975
/// follow-up: any query path returning Memory MUST inherit the SAL
/// #910 visibility filter). When `None`, the filter is bypassed —
/// reserved for substrate-internal callers + tests that explicitly
/// opt out.
pub fn list_by_source_uri(
    conn: &Connection,
    source_uri: &str,
    namespace: Option<&str>,
    limit: Option<usize>,
    as_agent: Option<&str>,
    // v0.8.0 #1720 A3 — read-path visibility caller. See
    // [`visibility_clause`]. `None` = fail-closed (no private rows).
    caller: Option<&str>,
) -> Result<Vec<Memory>> {
    let cap = limit.unwrap_or(LIST_DEFAULT_CAP).min(LIST_MAX_LIMIT);
    let (vis_p, vis_t, vis_u, vis_o) = compute_visibility_prefixes(as_agent);
    // Placeholder layout: ?1 = uri, ?2 = namespace, ?3 = limit,
    // ?4..?7 = visibility prefixes (private/team/unit/org), ?8 = caller
    // (visibility_clause owner-keyed private arm). The vis block + the
    // caller are the trailing placeholders, so no downstream renumber.
    let sql = format!(
        "SELECT {cols}
         FROM memories m
         WHERE m.source_uri = ?1
           AND (?2 IS NULL OR m.namespace = ?2)
           {vis}
           {lifecycle_vis}
         ORDER BY m.created_at ASC
         LIMIT ?3",
        // #3404 — the ONE canonical row projection (aliased).
        cols = memory_row_columns("m."),
        vis = visibility_clause(crate::visibility::SqlParamStyle::Sqlite, 4, 8, "m"),
        // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list.
        lifecycle_vis = crate::models::lifecycle_visible_clause("m"),
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        params![
            source_uri,
            namespace,
            i64::try_from(cap).unwrap_or(i64::MAX),
            vis_p,
            vis_t,
            vis_u,
            vis_o,
            caller, // ?8
        ],
        // v1.0.0 #2383 (N1) — discovery scan: skip undecryptable rows.
        row_to_memory_scan,
    )?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map(|rows| rows.into_iter().flatten().collect())
        .map_err(Into::into)
}

/// Task 1.12 — proximity boost applied to a memory's score based on its
/// depth distance from the queried agent namespace. Uses the formula
/// `1 / (1 + depth_distance * 0.3)` per spec. Distance 0 = full strength
/// (1.0), each step up the hierarchy dampens linearly.
#[must_use]
pub fn proximity_boost(agent_ns: &str, memory_ns: &str) -> f64 {
    let agent_depth = crate::models::namespace_depth(agent_ns);
    let memory_depth = crate::models::namespace_depth(memory_ns);
    let distance = agent_depth.saturating_sub(memory_depth);
    #[allow(clippy::cast_precision_loss)]
    let d = distance as f64;
    1.0 / (1.0 + d * 0.3)
}

/// Task 1.12 — SQL fragment + boolean indicating whether hierarchy
/// expansion is in play. When active the `namespace` SQL param binds
/// NULL (so `?N IS NULL OR m.namespace = ?N` passes trivially) and a
/// separate `AND m.namespace IN (<ancestors>)` clause narrows to the
/// hierarchy. When inactive the returned fragment is empty.
///
/// Ancestor strings are interpolated because `SQLite` `IN` with a
/// variable-length positional list is awkward, and the inputs come
/// from `namespace_ancestors()` → `validate_namespace`-approved
/// strings. Single-quote doubling is applied defensively.
///
/// PERF-8 (FX-C4-batch2, 2026-05-26): the hierarchy fragment is a
/// pure function of `namespace`, so a bounded LRU cache amortises
/// the `format!` + `Vec<String>::join` cost across the recall
/// hot path. Cache hits return a clone of the cached `String`
/// (still allocates, but skips the per-call SQL string build); the
/// cache itself is keyed by namespace string and capped at
/// `HIERARCHY_CACHE_MAX` entries to bound memory in the face of
/// per-tenant namespace explosions.
pub fn hierarchy_in_clause(namespace: Option<&str>) -> (Option<String>, bool) {
    let Some(ns) = namespace else {
        return (None, false);
    };
    if !ns.contains('/') {
        return (None, false);
    }

    // PERF-8 cache lookup. The cache stores the rendered SQL
    // fragment Option<String>; the `bool` shadow flag is always
    // `true` for cached entries (we only cache hierarchical
    // namespaces — the `!ns.contains('/')` short-circuit above
    // never reaches the cache).
    if let Some(cached) = hierarchy_cache_get(ns) {
        return (Some(cached), true);
    }

    let ancestors = crate::models::namespace_ancestors(ns);
    if ancestors.is_empty() {
        return (None, false);
    }
    let quoted: Vec<String> = ancestors
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "''")))
        .collect();
    let fragment = format!("AND m.namespace IN ({})", quoted.join(","));
    hierarchy_cache_put(ns, &fragment);
    (Some(fragment), true)
}

// PERF-8 (FX-C4-batch2, 2026-05-26) — bounded LRU cache for the
// rendered `hierarchy_in_clause` SQL fragment. Cap chosen to be
// large enough for the typical few-hundred-namespace deployment
// while keeping memory bounded on multi-tenant hosts.
pub const HIERARCHY_CACHE_MAX: usize = 256;

pub fn hierarchy_cache() -> &'static std::sync::Mutex<std::collections::HashMap<String, String>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, String>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn hierarchy_cache_get(ns: &str) -> Option<String> {
    let cache = hierarchy_cache().lock().ok()?;
    cache.get(ns).cloned()
}

fn hierarchy_cache_put(ns: &str, fragment: &str) {
    let Ok(mut cache) = hierarchy_cache().lock() else {
        return;
    };
    if cache.len() >= HIERARCHY_CACHE_MAX {
        // Bounded eviction: drop one arbitrary entry. The cache is
        // not a true LRU because the recall hot path runs in
        // microseconds and a full LRU's bookkeeping cost would
        // dominate the cache-hit savings. Random eviction is fine
        // because the hot working set typically stays well under
        // the cap; the eviction only fires on the long tail.
        if let Some(k) = cache.keys().next().cloned() {
            cache.remove(&k);
        }
    }
    cache.insert(ns.to_string(), fragment.to_string());
}

#[cfg(any(test, feature = "test-support"))]
pub fn hierarchy_cache_clear_for_tests() {
    if let Ok(mut cache) = hierarchy_cache().lock() {
        cache.clear();
    }
}
