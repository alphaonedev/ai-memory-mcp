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
pub const FIND_PATHS_MAX_PREFIXES: usize = 100_000;

/// #3196 — canonical, backend-blind refusal message for a [`find_paths`]
/// traversal that would exceed [`FIND_PATHS_MAX_PREFIXES`]. Routed through
/// one function so the SQLite (`StorageError::TraversalBudgetExceeded`) and
/// Postgres (`StoreError::TraversalBudgetExceeded`) surfaces emit a
/// byte-identical wire string — the cross-backend parity discipline the
/// `LinkRefused` / `InvalidTransition` variants already follow.
#[must_use]
pub fn find_paths_budget_exceeded_message() -> String {
    format!(
        "path traversal exceeded the materialised-prefix budget \
         (FIND_PATHS_MAX_PREFIXES={FIND_PATHS_MAX_PREFIXES}); narrow the request \
         (lower max_depth, or choose a less densely connected source/target pair)"
    )
}

/// #3196 — zero-sized signal that a [`FindPathsTraversal`] hit its
/// materialised-prefix budget. Each backend maps it to its own typed
/// budget-exceeded error carrying [`find_paths_budget_exceeded_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraversalBudgetExceeded;

/// #3196 — backend-agnostic, level-by-level BFS enumerator for
/// [`find_paths`]. The SQLite (`db::find_paths`) and Postgres
/// (`PostgresStore::find_paths_cte`) surfaces both drive THIS one engine,
/// differing only in how they fetch a level's adjacency, so the two backends
/// are provably identical: the same paths within budget, and the same trip
/// point at the budget. See [`FIND_PATHS_MAX_PREFIXES`] for the rationale.
///
/// The traversal reproduces the pre-#3196 recursive CTE exactly within
/// budget: undirected closure of `memory_links`, a simple-path cycle guard,
/// completed paths reported at any depth >= 1 while still being extended,
/// and a final `depth ASC, path ASC` ordering truncated to the result cap.
pub struct FindPathsTraversal {
    target: String,
    budget: usize,
    /// Prefixes ending at the current BFS level (each a source-first chain
    /// of ids); the anchor is the single-element `[source]`.
    frontier: Vec<Vec<String>>,
    /// Completed paths whose last node is `target` (any depth >= 1).
    completed: Vec<Vec<String>>,
    /// Total prefixes materialised so far (anchor included). The budget is
    /// enforced against THIS running count (ERRORS-09: the invariant is
    /// carried in the type, not re-derived at each call site).
    prefixes: usize,
}

impl FindPathsTraversal {
    /// Seed the traversal at `source`. The caller handles the
    /// `source == target` self-path short-circuit before constructing this.
    #[must_use]
    pub fn seed(source: &str, target: &str, budget: usize) -> Self {
        Self {
            target: target.to_string(),
            budget,
            frontier: vec![vec![source.to_string()]],
            completed: Vec::new(),
            prefixes: 1,
        }
    }

    /// Distinct end-nodes of the current frontier — the nodes whose
    /// adjacency the next hop needs. Order-stable (first-seen) for tidy
    /// query binding; the final result order does not depend on it.
    #[must_use]
    pub fn frontier_nodes(&self) -> Vec<String> {
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut out = Vec::new();
        for prefix in &self.frontier {
            if let Some(end) = prefix.last() {
                if seen.insert(end.as_str()) {
                    out.push(end.clone());
                }
            }
        }
        out
    }

    /// Whether the frontier is exhausted (no further hop can extend it).
    #[must_use]
    pub fn frontier_is_empty(&self) -> bool {
        self.frontier.is_empty()
    }

    /// Extend every frontier prefix by one hop using `adjacency`
    /// (frontier-node -> its distinct undirected neighbours). A neighbour
    /// already present in a prefix is skipped (the simple-path cycle guard,
    /// byte-for-byte the recursive CTE's `NOT EXISTS(json_each(path))` /
    /// `NOT (next = ANY(path))` rule). Every prefix that reaches `target` is
    /// recorded AND kept in the frontier so a longer path through the target
    /// can still be found — matching the CTE, whose completed-path filter
    /// lives in the outer SELECT.
    ///
    /// # Errors
    ///
    /// [`TraversalBudgetExceeded`] the moment the running prefix count would
    /// exceed the budget — fail-closed, before the offending prefix is kept.
    pub fn expand(
        &mut self,
        adjacency: &std::collections::HashMap<String, Vec<String>>,
    ) -> Result<(), TraversalBudgetExceeded> {
        let mut next: Vec<Vec<String>> = Vec::new();
        for prefix in &self.frontier {
            let Some(end) = prefix.last() else { continue };
            let Some(neighbours) = adjacency.get(end) else {
                continue;
            };
            for neighbour in neighbours {
                if prefix.iter().any(|node| node == neighbour) {
                    continue; // simple-path cycle guard
                }
                // PERF-02: saturating is unnecessary (bounded by budget),
                // but the check happens BEFORE the prefix is kept so the
                // budget is a hard ceiling, never a soft target.
                self.prefixes += 1;
                if self.prefixes > self.budget {
                    return Err(TraversalBudgetExceeded);
                }
                let mut extended = Vec::with_capacity(prefix.len() + 1);
                extended.extend_from_slice(prefix);
                extended.push(neighbour.clone());
                if neighbour == &self.target {
                    self.completed.push(extended.clone());
                }
                next.push(extended);
            }
        }
        self.frontier = next;
        Ok(())
    }

    /// Finish the traversal: order completed paths shortest-first, then
    /// lexicographically (the recursive CTE's `ORDER BY depth ASC, path
    /// ASC`), and keep at most `cap`.
    #[must_use]
    pub fn finish(mut self) -> Vec<Vec<String>> {
        self.completed
            .sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        self.completed
    }

    /// Number of completed paths found so far (before the `cap` truncation).
    #[must_use]
    pub fn completed_len(&self) -> usize {
        self.completed.len()
    }
}

/// #3196 — build a frontier-node -> distinct-undirected-neighbours map from
/// raw `(source_id, target_id)` edge rows. An edge contributes its target as
/// a neighbour of its source and its source as a neighbour of its target
/// (undirected closure), but only for endpoints that are in `frontier`.
/// Per-node neighbours are de-duplicated and sorted (via `BTreeSet`) so the
/// adjacency — and therefore the traversal — is deterministic and matches
/// the recursive CTE's `UNION` (not `UNION ALL`) edge de-dup on both
/// backends.
#[must_use]
pub fn build_undirected_adjacency(
    edges: &[(String, String)],
    frontier: &std::collections::HashSet<&str>,
) -> std::collections::HashMap<String, Vec<String>> {
    let mut sets: std::collections::HashMap<String, std::collections::BTreeSet<String>> =
        std::collections::HashMap::new();
    for (source, target) in edges {
        if frontier.contains(source.as_str()) {
            sets.entry(source.clone())
                .or_default()
                .insert(target.clone());
        }
        if frontier.contains(target.as_str()) {
            sets.entry(target.clone())
                .or_default()
                .insert(source.clone());
        }
    }
    sets.into_iter()
        .map(|(node, neighbours)| (node, neighbours.into_iter().collect()))
        .collect()
}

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
