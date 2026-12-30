// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Result of probing `memories.cid` / `archived_memories.cid` for an endpoint
/// id (#9487): distinguishes a truly absent/tombstoned endpoint row (absent
/// from both tables) from a present row whose `cid` column may be `Some(cid)`
/// or `None` (pre-v74 legacy NULL on a live `memories` row). For an
/// `archived_memories` row whose `cid` is `NULL` (pre-v90 or same-bundle
/// `#2385` import), [`read_memory_cid_presence`] recomputes the canonical
/// genesis CID locally via [`restored_cid_stamp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredMemoryCid {
    /// No row with `id` exists in `memories` or `archived_memories`.
    Absent,
    /// A row with `id` exists in `memories` or `archived_memories`, carrying
    /// this authoritative `cid` (or `None` for a live row with NULL `cid`).
    Present(Option<String>),
}

/// #9487 — read a memory's schema-v74/v90 content-id together with whether the
/// row exists in `memories` or `archived_memories`, so portability link
/// restore fails closed whenever a bundle-carried mirror cid disagrees with
/// any present live or archived endpoint's authoritative cid, while preserving
/// carried cids only when the endpoint is absent from both tables.
///
/// Live `memories` rows with `cid IS NULL` return `Present(None)` (fail-closed
/// against any carried CID). `archived_memories` rows with `cid IS NULL`
/// (e.g. `#2385` same-bundle imports, which deliberately leave
/// `archived_memories.cid = NULL` so remote-asserted CIDs are never stored
/// unverified) recompute the canonical genesis CID locally from the stored
/// archived row fields via [`restored_cid_stamp`] so honest `export --full` ->
/// `import` round-trips succeed while forged CIDs still fail closed.
pub fn read_memory_cid_presence(conn: &Connection, id: &str) -> Result<StoredMemoryCid> {
    use rusqlite::OptionalExtension;
    let row = conn
        .query_row("SELECT cid FROM memories WHERE id = ?1", params![id], |r| {
            r.get::<_, Option<String>>(0)
        })
        .optional()
        .map_err(|e| schema_guard::classify_provenance_read_error(conn, e, "cid"))?;
    if let Some(cid) = row {
        return Ok(StoredMemoryCid::Present(cid));
    }
    let archived_row = conn
        .query_row(
            "SELECT cid FROM archived_memories WHERE id = ?1",
            params![id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(|e| schema_guard::classify_provenance_read_error(conn, e, "cid"))?;
    match archived_row {
        Some(Some(cid)) => Ok(StoredMemoryCid::Present(Some(cid))),
        Some(None) => {
            let candidate = load_archived_as_memory(conn, id)?;
            let stamp = restored_cid_stamp(conn, id, &candidate)?;
            Ok(StoredMemoryCid::Present(Some(stamp.cid)))
        }
        None => Ok(StoredMemoryCid::Absent),
    }
}

/// v0.9.0 G13-mem (#1859) — read a memory's schema-v74 content-id
/// (`memories.cid`), or `None` when the row is absent or carries no cid
/// (legacy NULL). A schema older than v74 is a named `Err` (#9435). Used to stamp the lineage-DAG `source_cid` /
/// `target_cid` mirror columns on link write.
pub fn read_memory_cid(conn: &Connection, id: &str) -> Result<Option<String>> {
    Ok(match read_memory_cid_presence(conn, id)? {
        StoredMemoryCid::Present(cid) => cid,
        StoredMemoryCid::Absent => None,
    })
}

/// v0.9.0 G13-mem (#1859) — is a would-be lineage edge FORWARD (i.e. does
/// it point older -> newer, the direction that would let the lineage graph
/// cycle)? A lineage edge is child(`source_id`, newer) -> parent
/// (`target_id`, older); it is forward — and must be rejected — when the
/// TARGET's `created_at` is STRICTLY after the SOURCE's.
///
/// COND 4 (#1859): the comparison parses both stamps into chrono
/// `DateTime` and compares the instants (NOT an rfc3339 string `>=`), so
/// mixed-offset / mixed-precision timestamps order correctly. An absent
/// endpoint returns `false`: the FK existence check downstream owns the
/// missing-row error. An unparsable stamp is an `Err` (#9484): it cannot
/// prove the edge is NOT forward, so the link is refused, never admitted.
///
/// #3041 — EQUAL-instant tie-break. A same-batch pair minted under one
/// `Utc::now()` shares an EXACT instant, so a strict `>` alone would admit
/// BOTH `source -> target` and `target -> source` and let the pair form a
/// 2-cycle. The wall-clock guard's acyclicity proof (following any P edge
/// strictly decreases `created_at`, a total order on a finite set) holds
/// only for DISTINCT instants; because every cross-instant P edge strictly
/// decreases the stamp, any cycle must live ENTIRELY inside one equal-instant
/// clique. So on an exact tie — and ONLY then, keeping the O(1) fast path for
/// the common distinct-instant write — this falls back to a bounded structural
/// check ([`lineage_would_close_cycle`]): the edge is "forward" (rejected) iff
/// it would close a cycle, and a clean non-cycle same-instant edge is still
/// admitted, so legitimate same-batch DAG construction is preserved.
/// Outcome of Pass-0 lineage-DAG timestamp/cycle direction check (CBC-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineageDirection {
    /// Proper child (newer) -> parent (older) or acyclic equal-instant edge.
    Valid,
    /// Strict `target.created_at > source.created_at` (older -> newer).
    ForwardTimestamp,
    /// Equal-instant edge that would close a cycle in the provenance clique.
    EqualInstantCycle,
}

fn check_lineage_direction(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
) -> Result<LineageDirection> {
    use rusqlite::OptionalExtension;
    // #9435 — a query / decode error is an `Err` (the link is stopped), never
    // "not forward" (which would ADMIT the edge); only an absent row is `None`.
    let read_created_at = |id: &str| -> Result<Option<String>> {
        Ok(conn
            .query_row(
                "SELECT created_at FROM memories WHERE id = ?1",
                params![id],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
    };
    let (Some(source_at), Some(target_at)) =
        (read_created_at(source_id)?, read_created_at(target_id)?)
    else {
        return Ok(LineageDirection::Valid);
    };
    // #9484 — an unparsable stamp is an `Err` that stops the link: "cannot
    // prove forwardness" must not ADMIT the edge (invariant A). The raw value
    // is not echoed (it is caller-written text).
    let parse = |id: &str, at: &str| {
        chrono::DateTime::parse_from_rfc3339(at).with_context(|| {
            format!(
                "lineage guard: memory {id}: created_at is not an RFC 3339 timestamp, so the \
                 edge direction cannot be established; the link is refused"
            )
        })
    };
    let source_t = parse(source_id, &source_at)?;
    let target_t = parse(target_id, &target_at)?;
    Ok(match target_t.cmp(&source_t) {
        // Target genuinely newer than source: the forward (older -> newer)
        // direction that would let the graph cycle. Reject with the dedicated
        // forward-timestamp variant carrying the actual relation (#10843).
        std::cmp::Ordering::Greater => LineageDirection::ForwardTimestamp,
        // Proper child -> parent (target older): a legitimate DAG edge.
        std::cmp::Ordering::Less => LineageDirection::Valid,
        // #3041 — EQUAL instants: wall-clock cannot order the pair, so the
        // strict `>` fast path would admit BOTH directions. Refuse only the
        // cycle-closing edge; a clean non-cycle same-instant edge is allowed.
        std::cmp::Ordering::Equal => {
            if lineage_would_close_cycle(conn, source_id, target_id) {
                LineageDirection::EqualInstantCycle
            } else {
                LineageDirection::Valid
            }
        }
    })
}

/// #3041 — would adding the lineage edge `source_id` -> `target_id` (child ->
/// parent) close a cycle in the provenance graph P? True iff `source_id` is
/// ALREADY a lineage ancestor of `target_id` — i.e. a path
/// `target -> ... -> source` following provenance edges already exists — so
/// the new edge would complete `source -> target -> ... -> source`.
///
/// Because every cross-instant P edge strictly decreases `created_at`
/// (enforced by [`lineage_edge_is_forward`]'s wall-clock arms), any such
/// pre-existing path from an equal-instant `target` back to an equal-instant
/// `source` is CONFINED to that one instant's clique.
///
/// #3041 completeness — confinement is NOT diameter. An equal-instant clique
/// can pathologically hold a chain longer than [`LINEAGE_MAX_DEPTH`] (= 5)
/// hops, so the earlier walk to that read budget could TRUNCATE before
/// reaching `source` and read "no cycle", silently admitting a >5-hop
/// equal-instant cycle (the fail-open this closes). The walk now runs to the
/// dedicated [`LINEAGE_CYCLE_CHECK_MAX_DEPTH`] safety ceiling (far above any
/// real chain) and, critically, treats a ceiling-truncated walk as a
/// POSITIVE — see [`lineage_ancestor_reachable`].
///
/// Fails CLOSED: any traversal error OR a truncated walk returns `true`
/// (refuse the edge), since admitting a cycle-forming edge would corrupt the
/// single-node acyclicity invariant whereas refusing merely reduces function
/// (North Star: degrade, never corrupt).
pub(super) fn lineage_would_close_cycle(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
) -> bool {
    lineage_ancestor_reachable(conn, target_id, source_id, LINEAGE_CYCLE_CHECK_MAX_DEPTH)
        .unwrap_or(true)
}

/// #3041 completeness + #10830 (`STD2-P0-2`) — is `needle_id` reachable as a
/// lineage ancestor of `root_id` (a path `root -> … -> needle` over the
/// provenance set P) within `max_depth` hops? Returns `Ok(true)` to REFUSE the
/// would-be edge — either because `needle` WAS found, because the walk hit
/// `max_depth`, or because the visited set exceeded [`LINEAGE_MAX_NODES`]
/// (fail CLOSED on truncation, so a cycle can never be admitted on a
/// silently-truncated "not found" read).
///
/// Bounded `O(V + E)` level-by-level BFS in Rust replacing the exponential
/// `UNION ALL` recursive CTE (a 30-layer diamond DAG previously enumerated
/// `2^30` paths). Purely STRUCTURAL (follows edge ids, never re-compares
/// `created_at`).
///
/// # Errors
///
/// Propagates `rusqlite` errors so the caller ([`lineage_would_close_cycle`])
/// can fail CLOSED.
fn lineage_ancestor_reachable(
    conn: &Connection,
    root_id: &str,
    needle_id: &str,
    max_depth: usize,
) -> rusqlite::Result<bool> {
    use std::collections::HashSet;

    const FRONTIER_CHUNK: usize = 400;
    let p_in_list = crate::models::MemoryLinkRelation::LINEAGE
        .iter()
        .map(|r| format!("'{}'", r.as_str()))
        .collect::<Vec<_>>()
        .join(", ");

    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(root_id.to_string());
    let mut frontier: Vec<String> = vec![root_id.to_string()];

    for depth in 1..=max_depth {
        if frontier.is_empty() {
            return Ok(false);
        }
        let mut next_frontier: Vec<String> = Vec::new();
        for chunk in frontier.chunks(FRONTIER_CHUNK) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let step_limit = crate::models::vocab::LINEAGE_MAX_NODES.saturating_add(2);
            let sql = format!(
                "SELECT DISTINCT ml.target_id \
                 FROM memory_links ml \
                 WHERE ml.source_id IN ({placeholders}) AND ml.relation IN ({p_in_list}) \
                 LIMIT {step_limit}"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |r| {
                r.get::<_, String>(0)
            })?;
            let mut step_seen = 0usize;
            for row in rows {
                step_seen += 1;
                let target_id = row?;
                if target_id == needle_id {
                    return Ok(true);
                }
                if step_seen > crate::models::vocab::LINEAGE_MAX_NODES.saturating_add(1) {
                    return Ok(true);
                }
                if visited.insert(target_id.clone()) {
                    if visited.len() > crate::models::vocab::LINEAGE_MAX_NODES {
                        return Ok(true);
                    }
                    next_frontier.push(target_id);
                }
            }
        }
        if next_frontier.is_empty() {
            return Ok(false);
        }
        // Fail CLOSED on depth truncation: reaching `depth == max_depth` with
        // newly discovered nodes means a deeper path to `needle_id` may exist.
        if depth >= max_depth {
            return Ok(true);
        }
        frontier = next_frontier;
    }
    Ok(false)
}

/// v0.7.0 fix-campaign A3 (LINK-PARITY) — shared pre-create validator
/// invoked by every link-write entry point.
///
/// Closes the S5-H2 HIGH finding (#690): before A3 the L1-2 cycle
/// check + K9 permission pipeline ran only in
/// `src/mcp/tools/link.rs::handle_link`, so the HTTP `POST /api/v1/links`
/// path and the federation-receive `sync_push` link loop could land
/// `reflects_on` edges that the MCP path would have refused. The fix
/// is defense-in-depth at the storage layer: every path — MCP, HTTP,
/// SAL, federation — calls this helper, so the gates enforce no
/// matter which entry point initiates the write.
///
/// Pipeline:
///
/// 1. Cycle check — invoked only when `relation == "reflects_on"`.
///    Calls [`crate::kg::cycle_check::would_create_reflection_cycle`]
///    with the namespace-scoped `effective_max_reflection_depth` cap; on
///    a `would_cycle` hit, returns an error prefixed with
///    [`LINK_CYCLE_ERR_PREFIX`] so HTTP can surface 409 CONFLICT and
///    signed-event emit can record the refusal. The walk fails CLOSED on
///    SQL errors and on depth-ceiling truncation.
/// 2. K9 permission eval — runs the unified
///    [`crate::permissions::Permissions::evaluate`] pipeline against the
///    source memory's namespace. On `Deny`, returns an error prefixed
///    with [`LINK_PERMISSION_DENIED_ERR_PREFIX`] so HTTP surfaces 403.
///    `Ask` is treated as `Deny` here because the storage-layer
///    helper has no Ask-channel back to the operator; entry points
///    that want interactive Ask handling (MCP) should invoke
///    `Permissions::evaluate` directly BEFORE calling create_link.
///
/// `skip_governance` lets federation-receive bypass the K9 gate when
/// the inbound link has already been cryptographically attested by an
/// enrolled peer (attest_level == "peer_attested"). The cycle check
/// always runs — even a trusted peer should not be able to extend a
/// reflection cycle on the receiver. See `create_link_inbound` for the
/// caller-side decision logic.
///
/// `agent_id` defaults to `"system"` when the caller cannot resolve a
/// concrete claimant (federation receive path with no claim, etc.) —
/// the permission rule matcher uses it for `agent_pattern` matching.
///
/// `is_federation_import` (v0.9.0 G13-mem #1859) — federation-imported
/// edges BYPASS the P-wide wall-clock acyclicity guard (Pass 0): cross-node
/// clock skew can make a genuinely-DAG edge look forward, so the receiver
/// relies on traversal cycle-detection instead. The legacy `reflects_on`
/// structural cycle check (Pass 1) still ALWAYS runs.
pub fn validate_link_pre_create(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    agent_id: &str,
    skip_governance: bool,
    is_federation_import: bool,
) -> Result<()> {
    // Pass 0: v0.9.0 G13-mem (#1859) — lineage-DAG acyclicity guard. When
    // the master flag is on and the relation is in the provenance set
    // P = {derived_from, reflects_on, derives_from}, a lineage edge must
    // point child(source, newer) -> parent(target, older). Reject the
    // forward (older -> newer) direction on a STRICT wall-clock comparison
    // of `created_at`, which — combined with the append-only per-edge
    // insert discipline — keeps the single-node lineage graph acyclic
    // without a full traversal on every write (following any P path
    // strictly decreases `created_at`, a total order on a finite set, so
    // no path can return to its start). The proof is scoped to
    // SINGLE-NODE writes; federated imports bypass this pass (COND 4).
    //
    // COND 4 (#1859): the comparison is a strict chrono `DateTime` `>`
    // (NOT an rfc3339 string `>=`), so mixed-offset / mixed-precision
    // stamps order correctly and a same-batch pair minted under one
    // `Utc::now()` (equal instants) is NOT false-rejected.
    if !is_federation_import
        && crate::config::lineage_dag_enabled()
        && crate::models::MemoryLinkRelation::from_str(relation)
            .is_some_and(crate::models::MemoryLinkRelation::is_lineage)
    {
        match check_lineage_direction(conn, source_id, target_id)? {
            LineageDirection::Valid => {}
            LineageDirection::ForwardTimestamp => {
                // #10843 — dedicated Pass-0 forward-timestamp error carrying
                // the actual relation name while keeping HTTP 409 CONFLICT.
                return Err(anyhow::Error::new(StorageError::LinkForwardTimestamp {
                    source_id: source_id.to_string(),
                    target_id: target_id.to_string(),
                    relation: relation.to_string(),
                }));
            }
            LineageDirection::EqualInstantCycle => {
                return Err(anyhow::Error::new(StorageError::LinkReflectionCycle {
                    source_id: source_id.to_string(),
                    target_id: target_id.to_string(),
                }));
            }
        }
    }

    // Pass 1: cycle check. Only `reflects_on` participates in the
    // DAG invariant — the other four relations are intentionally
    // allowed to form cycles (e.g. mutual `related_to`).
    if relation == crate::models::MemoryLinkRelation::ReflectsOn.as_str() {
        // Resolve the namespace-scoped reflection-depth cap so the cycle
        // walk's fail-CLOSED ceiling tracks the same governance policy the
        // MCP link path uses (`src/mcp/tools/link.rs`). The source memory's
        // namespace governs; a missing source falls back to the default
        // namespace (create_link's FK guard surfaces the missing row later).
        let link_ns = match get(conn, source_id) {
            Ok(Some(m)) => m.namespace,
            _ => crate::DEFAULT_NAMESPACE.to_string(),
        };
        // #4043 — unreadable policy refuses; never the default depth cap.
        let max_depth = resolve_governance_policy(conn, &link_ns)?
            .unwrap_or_default()
            .effective_max_reflection_depth();
        if crate::kg::cycle_check::would_create_reflection_cycle(
            conn, source_id, target_id, max_depth,
        )?
        .would_cycle
        {
            // #962 typed envelope. Display preserves `LINK_CYCLE_ERR_PREFIX`.
            return Err(anyhow::Error::new(StorageError::LinkReflectionCycle {
                source_id: source_id.to_string(),
                target_id: target_id.to_string(),
            }));
        }
    }

    // Pass 2: K9 permission eval. Skip when the caller has already
    // established external attestation (federation peer_attested).
    if !skip_governance {
        // Link evaluation is scoped to the *source* memory's
        // namespace — matches the MCP path's choice at
        // `src/mcp/tools/link.rs:31`. Missing source memory falls
        // back to "global"; create_link's own FK guard will surface
        // the missing-memory error after this returns.
        let link_ns = match get(conn, source_id) {
            Ok(Some(m)) => m.namespace,
            _ => crate::DEFAULT_NAMESPACE.to_string(),
        };
        evaluate_link_permission(&link_ns, source_id, target_id, relation, agent_id)
            .map_err(anyhow::Error::new)?;
    }
    Ok(())
}

/// #1568 (H1 residual) — backend-agnostic K9 permission evaluation for
/// a pending link write. This is Pass 2 of [`validate_link_pre_create`]
/// hoisted into a shared free fn so BOTH adapters consult the same
/// governance gate: the sqlite path delegates from
/// `validate_link_pre_create`; the postgres SAL adapter's
/// `link_internal` (`src/store/postgres.rs`) calls it directly after
/// resolving the source memory's namespace via SQL. Keeping the
/// evaluation here means the two backends cannot drift on link
/// governance semantics.
///
/// # Errors
///
/// Returns [`StorageError::LinkPermissionDenied`] (Display preserves
/// [`LINK_PERMISSION_DENIED_ERR_PREFIX`]) on `Deny`, and on `Ask` —
/// the storage layer has no Ask channel; entry points that want
/// interactive Ask handling (MCP) run `Permissions::evaluate`
/// themselves BEFORE the storage write.
pub use crate::store::sal_workflows::evaluate_link_permission;

#[cfg(test)]
mod std2_p0_2_tests {
    use super::*;

    fn seed_diamond_dag(conn: &Connection, layers: usize) -> (String, String) {
        let now = "2026-12-24T00:00:00Z";
        let insert_mem = |id: &str| {
            conn.execute(
                "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, created_at, updated_at, metadata) \
                 VALUES (?1, 'mid', 'ns', ?1, 'body', '[]', 5, 0.8, 'test', ?2, ?2, '{}')",
                params![id, now],
            )
            .expect("insert memory");
        };
        let insert_edge = |src: &str, dst: &str| {
            conn.execute(
                "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
                 VALUES (?1, ?2, 'derived_from', ?3)",
                params![src, dst, now],
            )
            .expect("insert link");
        };

        insert_mem("v-0");
        for i in 0..layers {
            let v_prev = format!("v-{i}");
            let a = format!("a-{i}");
            let b = format!("b-{i}");
            let v_next = format!("v-{}", i + 1);
            insert_mem(&a);
            insert_mem(&b);
            insert_mem(&v_next);
            insert_edge(&v_next, &a);
            insert_edge(&v_next, &b);
            insert_edge(&a, &v_prev);
            insert_edge(&b, &v_prev);
        }
        ("v-0".to_string(), format!("v-{layers}"))
    }

    #[test]
    fn std2_p0_2_diamond_dag_lineage_cycle_check_is_linear_time() {
        let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open memory db");
        // 30-layer diamond DAG = 2^30 (1.07 billion) paths, 91 nodes, 120 edges.
        // Bounded BFS visits each node at most once in O(V + E) time.
        let (root, tip) = seed_diamond_dag(&conn, 30);

        // Positive reachability (cycle-closing edge): completes in linear time.
        let start = std::time::Instant::now();
        let closes_cycle = lineage_would_close_cycle(&conn, &root, &tip);
        let elapsed_hit = start.elapsed();
        assert!(
            closes_cycle,
            "root is an ancestor of tip; must detect cycle"
        );
        assert!(
            elapsed_hit < std::time::Duration::from_millis(100),
            "STD2-P0-2: 30-layer diamond cycle check (hit) must be linear (<100ms), took {elapsed_hit:?}"
        );

        // Exhaustive negative reachability across all 30 diamond layers (no early exit).
        let start_miss = std::time::Instant::now();
        let unrelated_cycle = lineage_would_close_cycle(&conn, "unrelated-node", &tip);
        let elapsed_miss = start_miss.elapsed();
        assert!(
            !unrelated_cycle,
            "unrelated node is not reachable across 30-layer diamond"
        );
        assert!(
            elapsed_miss < std::time::Duration::from_millis(100),
            "STD2-P0-2: 30-layer diamond exhaustive check must be linear (<100ms), took {elapsed_miss:?}"
        );
    }

    #[test]
    fn std2_p0_2_diamond_dag_lineage_traverse_and_kg_query_are_linear_time() {
        let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open memory db");
        let now = "2026-12-24T00:00:00Z";
        // Build a 5-layer width-16 diamond DAG (16^5 = 1,048,576 paths, only 82 nodes!).
        let width = 16usize;
        let layers = 5usize;
        let insert_mem = |id: &str| {
            conn.execute(
                "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, created_at, updated_at, metadata) \
                 VALUES (?1, 'mid', 'ns', ?1, 'body', '[]', 5, 0.8, 'test', ?2, ?2, '{}')",
                params![id, now],
            )
            .expect("insert memory");
        };
        let insert_edge = |src: &str, dst: &str| {
            conn.execute(
                "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
                 VALUES (?1, ?2, 'derived_from', ?3)",
                params![src, dst, now],
            )
            .expect("insert link");
        };
        insert_mem("d-start");
        let mut prev_layer = vec!["d-start".to_string()];
        for layer in 0..layers {
            let mut next_layer = Vec::with_capacity(width);
            for slot in 0..width {
                let id = format!("d-l{layer}-s{slot}");
                insert_mem(&id);
                for p in &prev_layer {
                    insert_edge(p, &id);
                }
                next_layer.push(id);
            }
            prev_layer = next_layer;
        }

        let t0 = std::time::Instant::now();
        let ancestors =
            crate::storage::lineage_ancestors(&conn, "d-start", crate::storage::LINEAGE_MAX_DEPTH)
                .expect("lineage_ancestors");
        let lineage_elapsed = t0.elapsed();
        assert_eq!(ancestors.len(), width * layers);
        assert!(
            lineage_elapsed < std::time::Duration::from_millis(200),
            "STD2-P0-2: lineage_ancestors on 16^5 diamond must be O(V+E), took {lineage_elapsed:?}"
        );

        let t1 = std::time::Instant::now();
        let kg_rows = crate::storage::kg_query(
            &conn,
            "d-start",
            crate::storage::KG_QUERY_MAX_SUPPORTED_DEPTH,
            None,
            None,
            Some(200),
            false,
        )
        .expect("kg_query");
        let kg_elapsed = t1.elapsed();
        assert_eq!(kg_rows.len(), width * layers);
        assert!(
            kg_elapsed < std::time::Duration::from_millis(200),
            "STD2-P0-2: kg_query on 16^5 diamond must be O(V+E), took {kg_elapsed:?}"
        );
    }
}
