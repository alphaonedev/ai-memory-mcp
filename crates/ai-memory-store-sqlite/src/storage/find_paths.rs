// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Default cap on paths returned by [`find_paths`] when the caller does
/// not specify one. Matches the v0.7 J7 charter.
pub const FIND_PATHS_DEFAULT_LIMIT: usize = 10;

/// Hard ceiling on paths returned by [`find_paths`]. A crafted call
/// asking for more than this many paths is clamped down. Matches the
/// v0.7 J7 charter.
pub const FIND_PATHS_MAX_LIMIT: usize = 50;

/// Hard ceiling on traversal depth supported by [`find_paths`].
/// Distinct from [`KG_QUERY_MAX_SUPPORTED_DEPTH`] because path
/// enumeration is more expensive than reachability — we can afford a
/// slightly deeper budget for the BFS but not by much.
///
/// **Cap = 7.** Asking for more is rejected with an error that names
/// this constant explicitly so callers see exactly which knob to file
/// against. Contact maintainers to raise this bound *after* benchmarking
/// the new ceiling on a representative KG; the BFS is `O(d * |E|)` per
/// hop with a `json_each` cycle check, and depth-8+ has not been load-
/// tested as of v0.7.0.
pub const FIND_PATHS_MAX_DEPTH: usize = 7;

/// Default depth used when the caller omits `max_depth`. Mirrors the
/// v0.7 J7 charter's "shallow by default, opt-in deep traversal" rule.
pub const FIND_PATHS_DEFAULT_DEPTH: usize = 4;

/// v1.0.0 #3196 — hard ceiling on the number of path-prefixes a single
/// [`find_paths`] traversal may materialise before it is refused.
///
/// ## Why a prefix budget exists
///
/// `find_paths` enumerates *simple paths* between two memories over the
/// undirected closure of `memory_links`. The count of distinct prefixes
/// grows as roughly `branching_factor ^ depth`, so a crafted hub graph (one
/// hub wired to a dozen mutually-linked spokes) explodes into millions of
/// prefixes well inside the depth ceiling ([`FIND_PATHS_MAX_DEPTH`] = 7).
/// Before #3196 that work ran unbudgeted inside one synchronous statement:
/// on SQLite it held the single writer connection for its whole duration,
/// so a crafted call stalled the entire write plane (the H7 request timeout
/// drops the response future but cannot cancel the in-flight synchronous
/// `rusqlite` call); on Postgres it burned unbounded CPU / buffers (#2612,
/// the inner `UNION` re-dedup of ~120k edges per recursion level).
///
/// The traversal now runs as a bounded, level-by-level BFS in Rust that
/// counts every materialised prefix and REFUSES — fail-closed with a typed
/// budget-exceeded error — the moment the count would exceed this ceiling.
/// It never returns a truncated path set as if it were complete (the
/// North-Star "degrade, never corrupt" rule): a caller either gets the
/// exact, complete answer within budget or an explicit refusal.
///
/// ## Choosing the value
///
/// 100_000 sits comfortably above what any legitimate query materialises —
/// a sparse KG (avg out-degree ~3, the #2612 measured shape) explores only a
/// few thousand prefixes even at the depth-7 ceiling — while tripping a
/// crafted dense hub within the first few hops. Worst-case transient memory
/// is `~budget * max_path_len * avg_id_len`, a few tens of MB, and the CPU
/// cost is a few milliseconds. Raise it only after benchmarking a
/// representative dense corpus; it is the single tunable knob and the
/// refusal message names it so operators can grep for it.
pub use crate::models::vocab::FIND_PATHS_MAX_PREFIXES;

/// #3196 — canonical, backend-blind refusal message for a [`find_paths`]
/// traversal that would exceed [`FIND_PATHS_MAX_PREFIXES`]. Routed through
/// one function so the SQLite (`StorageError::TraversalBudgetExceeded`) and
/// Postgres (`StoreError::TraversalBudgetExceeded`) surfaces emit a
/// byte-identical wire string — the cross-backend parity discipline the
/// `LinkRefused` / `InvalidTransition` variants already follow.
pub use crate::models::sal_pure::find_paths_budget_exceeded_message;

pub use crate::store::sal_types::{FindPathsTraversal, TraversalBudgetExceeded};

/// #3196 — build a frontier-node -> distinct-undirected-neighbours map.
pub use crate::models::sal_pure::build_undirected_adjacency;

/// v0.7 J7 — enumerate up to N undirected paths between two memories.
///
/// Walks `memory_links` with a recursive CTE that carries the full
/// visited-id chain on each row, both as the outbound `path` rendered
/// for callers and as the cycle-detection set so the traversal cannot
/// loop on a cyclic link graph. Each row of the CTE represents one
/// candidate prefix; rows that reach `target_id` are projected out as
/// completed paths.
///
/// # Directionality contract (v0.7.0)
///
/// **`find_paths` is UNDIRECTED** (UNION of forward + reverse edges at
/// every hop) — **`kg_query` is DIRECTED** (forward edges only, by
/// design). The two tools answer different questions and are not
/// interchangeable:
///
/// - `find_paths(a, b)` — *are these two memories connected through any
///   relation chain?* Symmetric closure: `find_paths(a, b)` and
///   `find_paths(b, a)` return the same path set (modulo reversal).
/// - `kg_query(start, depth)` — *what does the directed `source →
///   target` subgraph rooted at `start` look like at depth ≤ N?*
///   `kg_query(b, …)` will not surface `a → b`.
///
/// **`include_invalidated` is honored identically** by both tools: when
/// `false` (default), edges whose `valid_until` lies in the past are
/// excluded from the traversal; when `true`, the full historical link
/// graph is walked. The flag's semantics do not change with directionality.
///
/// The KG corpus uses directional links to model temporal ordering of an
/// assertion (`source → target`), so path queries — which are "are these
/// two memories connected via *any* relation chain?" — apply the
/// symmetric closure here via `UNION ALL` over the original edge and the
/// reverse edge at each hop.
///
/// # Limits
///
/// `max_depth` defaults to [`FIND_PATHS_DEFAULT_DEPTH`] and is hard-
/// capped at [`FIND_PATHS_MAX_DEPTH`] (= 7); passing a larger value
/// yields an explicit error rather than silent truncation. The error
/// message names `FIND_PATHS_MAX_DEPTH` so operators can grep the
/// codebase for the single tunable knob. `max_results` defaults to
/// [`FIND_PATHS_DEFAULT_LIMIT`] and is clamped at
/// [`FIND_PATHS_MAX_LIMIT`]; passing a larger value collapses to the
/// ceiling without error (paths beyond the cap are dropped, the
/// shortest paths win on the `ORDER BY`).
///
/// Returns `Vec<Vec<String>>` — one inner vector per discovered path,
/// each carrying the chain of memory ids from `source_id` (first) to
/// `target_id` (last). Self-paths (`source_id == target_id`) collapse
/// to a single one-element path. Disconnected pairs return an empty
/// outer vector.
pub fn find_paths(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    max_depth: Option<usize>,
    max_results: Option<usize>,
    include_invalidated: bool,
) -> Result<Vec<Vec<String>>> {
    let depth = max_depth.unwrap_or(FIND_PATHS_DEFAULT_DEPTH);
    if depth == 0 {
        // #962 typed envelope.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::MAX_DEPTH_MIN.to_string(),
        }));
    }
    if depth > FIND_PATHS_MAX_DEPTH {
        // #962 typed envelope.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!(
                "max_depth={depth} exceeds supported depth={FIND_PATHS_MAX_DEPTH} (FIND_PATHS_MAX_DEPTH); contact maintainers to raise this bound after benchmarking"
            ),
        }));
    }
    let cap = max_results
        .unwrap_or(FIND_PATHS_DEFAULT_LIMIT)
        .clamp(1, FIND_PATHS_MAX_LIMIT);

    // Self-path short-circuit. The recursive CTE below requires depth>=1
    // before it can match `target_id`; the trivial chain is just the
    // single-element path through the start node.
    if source_id == target_id {
        return Ok(vec![vec![source_id.to_string()]]);
    }

    // v1.0.0 #3196 — bounded, level-by-level BFS over the undirected closure
    // of `memory_links`, replacing the pre-#3196 unbudgeted recursive CTE.
    // Each hop fetches ONLY the current frontier's adjacency (once), so a
    // crafted hub graph is refused via the prefix budget instead of stalling
    // the caller — and, on the SAL surface, the writer connection it would
    // otherwise hold (see `SqliteStore::find_paths`, which drives this on a
    // dedicated read-only connection).
    //
    // "Current view" filter — exclude edges whose `valid_until` lies in the
    // past (invalidated via `memory_kg_invalidate`). Caller can pass
    // `include_invalidated=true` to traverse the full historical link graph.
    // NHI-P3-T7 regression: prior versions enumerated paths through
    // invalidated edges by default. The filter clause is byte-identical to
    // the pre-#3196 CTE, so within-budget results — including the
    // malformed-`valid_until` fail-closed semantics — are unchanged.
    //
    // The instant is snapshotted ONCE so every hop shares one "current view",
    // exactly as the single-statement CTE did.
    let now = chrono::Utc::now().timestamp_micros();
    let valid_time_fn = connection::SQL_FN_RFC3339_EPOCH_MICROS;
    let current_filter = if include_invalidated {
        String::new()
    } else {
        format!("(valid_until IS NULL OR {valid_time_fn}(valid_until) > {now}) AND ")
    };

    let mut traversal = FindPathsTraversal::seed(source_id, target_id, FIND_PATHS_MAX_PREFIXES);
    for _hop in 0..depth {
        let nodes = traversal.frontier_nodes();
        if nodes.is_empty() {
            break;
        }
        let node_refs: std::collections::HashSet<&str> = nodes.iter().map(String::as_str).collect();
        let edges = fetch_frontier_edges(conn, &nodes, &current_filter)?;
        let adjacency = build_undirected_adjacency(&edges, &node_refs);
        // Fail-closed: a budget trip is a typed refusal, never a silently
        // truncated (partial-as-complete) result.
        if traversal.expand(&adjacency).is_err() {
            return Err(anyhow::Error::new(StorageError::TraversalBudgetExceeded));
        }
        if traversal.frontier_is_empty() {
            break;
        }
    }

    let mut paths = traversal.finish();
    paths.truncate(cap);
    Ok(paths)
}

/// #3196 — fetch the `(source_id, target_id)` edge rows incident to any node
/// in `frontier`, honouring the caller's pre-rendered current-view
/// `edge_filter` (a `"<predicate> AND "` fragment, or empty for
/// `include_invalidated`). Two indexed lookups per chunk (forward on
/// `source_id`, reverse on `target_id`) keep each hop bounded to the actual
/// frontier rather than the pre-#3196 CTE's full `memory_links UNION
/// memory_links` scan re-joined per level (#2612). De-duplication of the two
/// arms is deferred to [`build_undirected_adjacency`].
///
/// # Errors
///
/// Propagates any `rusqlite` prepare / query failure.
fn fetch_frontier_edges(
    conn: &Connection,
    frontier: &[String],
    edge_filter: &str,
) -> Result<Vec<(String, String)>> {
    // SQLite has no array-parameter binding, so chunk the frontier into
    // IN-lists comfortably under SQLITE_MAX_VARIABLE_NUMBER (999 on the
    // oldest supported builds).
    const CHUNK: usize = 400;
    let mut edges: Vec<(String, String)> = Vec::new();
    for chunk in frontier.chunks(CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        // Forward arm: the frontier node is the source, the neighbour is the
        // target. Reverse arm: the frontier node is the target, the
        // neighbour is the source. Both arms carry the current-view filter.
        let forward = format!(
            "SELECT source_id, target_id FROM memory_links \
             WHERE {edge_filter}source_id IN ({placeholders})"
        );
        let reverse = format!(
            "SELECT source_id, target_id FROM memory_links \
             WHERE {edge_filter}target_id IN ({placeholders})"
        );
        for sql in [&forward, &reverse] {
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                edges.push(row?);
            }
        }
    }
    Ok(edges)
}

/// List all aliases registered for an entity, ordered by registration
/// time then alphabetical for stable display.
pub(super) fn list_entity_aliases(conn: &Connection, entity_id: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT alias FROM entity_aliases
         WHERE entity_id = ?1
         ORDER BY created_at ASC, alias ASC",
    )?;
    let aliases: Vec<String> = stmt
        .query_map(params![entity_id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(aliases)
}
