// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v0.9.0 G13-mem (#1859) — depth ceiling for a lineage-DAG walk. Reuses
/// the [`kg_query`] reachability budget so both traversals share one bound.
pub use crate::models::vocab::LINEAGE_MAX_DEPTH;

/// #3041 completeness — depth ceiling for the equal-instant lineage cycle
/// check ([`lineage_would_close_cycle`]), DELIBERATELY much larger than the
/// general read budget [`LINEAGE_MAX_DEPTH`] (= 5).
///
/// The equal-instant cycle proof confines any cycle to one instant's clique,
/// but that argues CONFINEMENT, not DIAMETER: a pathological equal-instant
/// provenance chain `a1 -> a2 -> … -> aN` (all sharing the instant) followed
/// by `aN -> a1` can exceed 5 hops, and a cycle-check walk truncated at
/// [`LINEAGE_MAX_DEPTH`] would read "no cycle" and SILENTLY ADMIT the
/// cycle-closing edge — the fail-open this constant closes.
///
/// The recursive-CTE `path` visited-set already guarantees termination
/// independent of depth (no path revisits a node), so this bound is a pure
/// fail-CLOSED safety valve, NOT a completeness limit: if a walk ever reaches
/// it, the edge is REFUSED rather than admitted on a truncated read (North
/// Star: degrade, never corrupt). 256 sits far above any real provenance
/// chain while keeping the bounded walk trivially cheap.
pub use crate::models::vocab::LINEAGE_CYCLE_CHECK_MAX_DEPTH;

/// Direction of a [`lineage_traverse`] walk over the provenance subset
/// P = {`derived_from`, `reflects_on`, `derives_from`}.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineageDirection {
    /// Follow edges source -> target: reach the PARENTS (older provenance).
    Ancestors,
    /// Follow edges target -> source: reach the CHILDREN (newer derivatives).
    Descendants,
}

/// v0.9.0 G13-mem (#1859) — the shared recursive-CTE lineage walk. Mirrors
/// [`kg_query`]'s SQLite traversal (depth ceiling + `json_each` visited-set
/// cycle guard) but restricts every hop to the lineage relation set
/// [`crate::models::MemoryLinkRelation::LINEAGE`], resolves each node's cid
/// from the edge's stored `*_cid` mirror with a LEFT JOIN fallback to the
/// live `memories.cid`, and — deliberately — does NOT filter
/// `lifecycle_state`: a Tombstoned ancestor is the whole point of a
/// conserved lineage.
///
/// # Errors
///
/// Returns [`StorageError::InvalidArgument`] for `max_depth` outside
/// `[1, LINEAGE_MAX_DEPTH]`; propagates `rusqlite` errors otherwise.
fn lineage_traverse(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
    direction: LineageDirection,
) -> Result<Vec<crate::models::LineageNode>> {
    if max_depth == 0 {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::MAX_DEPTH_MIN.to_string(),
        }));
    }
    if max_depth > LINEAGE_MAX_DEPTH {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!("max_depth={max_depth} exceeds supported depth={LINEAGE_MAX_DEPTH}"),
        }));
    }

    // Per-hop predicate: the relation must be in P. Built from the typed
    // SSOT (M-STRONG-TYPES) rather than a re-spelled literal list; the
    // values are compile-time-known enum strings, so the interpolation
    // carries no injection surface.
    let p_in_list = crate::models::MemoryLinkRelation::LINEAGE
        .iter()
        .map(|r| format!("'{}'", r.as_str()))
        .collect::<Vec<_>>()
        .join(", ");

    // Direction picks which endpoint is the "next node" and which cid
    // mirror column anchors it. Ancestors walk source -> target (node =
    // target, cid = target_cid); descendants walk target -> source.
    let (anchor_col, node_col, edge_cid_col) = match direction {
        LineageDirection::Ancestors => ("source_id", "target_id", "target_cid"),
        LineageDirection::Descendants => ("target_id", "source_id", "source_cid"),
    };

    // #10830 (STD2-P0-2) — bounded O(V + E) level-by-level BFS replacing the
    // exponential `UNION ALL` recursive CTE. Each reachable node is visited
    // once at its shortest hop distance, capped at `LINEAGE_MAX_NODES`
    // (failing closed with `StorageError::TraversalBudgetExceeded`).
    // Preserves `#3614` quarantined-node pass-through (traverses through
    // quarantined rows without rendering them) and keeps tombstoned / dangling
    // nodes.
    const FRONTIER_CHUNK: usize = 400;
    let quarantined_slug = crate::models::LifecycleState::Quarantined.as_str();
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(root_id.to_string());
    let mut frontier: Vec<String> = vec![root_id.to_string()];
    let mut nodes: Vec<crate::models::LineageNode> = Vec::new();

    for depth in 1..=max_depth {
        if frontier.is_empty() {
            break;
        }
        let mut next_frontier: Vec<String> = Vec::new();
        for chunk in frontier.chunks(FRONTIER_CHUNK) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let step_limit = crate::models::vocab::LINEAGE_MAX_NODES.saturating_add(2);
            let sql = format!(
                "SELECT ml.{node_col}, COALESCE(ml.{edge_cid_col}, m.cid), ml.relation, \
                        COALESCE(m.lifecycle_state, '') \
                 FROM memory_links ml \
                 LEFT JOIN memories m ON m.id = ml.{node_col} \
                 WHERE ml.{anchor_col} IN ({placeholders}) AND ml.relation IN ({p_in_list}) \
                 ORDER BY ml.{node_col} ASC, ml.relation ASC \
                 LIMIT {step_limit}"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            let mut step_seen = 0usize;
            for row in rows {
                step_seen += 1;
                if step_seen > crate::models::vocab::LINEAGE_MAX_NODES.saturating_add(1) {
                    return Err(anyhow::Error::new(StorageError::TraversalBudgetExceeded));
                }
                let (node_id, cid, relation, lifecycle_state) = row?;
                if !visited.insert(node_id.clone()) {
                    continue;
                }
                if visited.len().saturating_sub(1) > crate::models::vocab::LINEAGE_MAX_NODES {
                    return Err(anyhow::Error::new(StorageError::TraversalBudgetExceeded));
                }
                next_frontier.push(node_id.clone());
                if lifecycle_state != quarantined_slug {
                    nodes.push(crate::models::LineageNode {
                        id: node_id,
                        cid,
                        relation,
                        depth,
                    });
                }
            }
        }
        frontier = next_frontier;
    }

    nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));
    Ok(nodes)
}

/// v0.9.0 G13-mem (#1859) — the lineage ANCESTORS of `root_id`: every
/// memory reachable by following provenance edges (P = `derived_from` /
/// `reflects_on` / `derives_from`) source -> target, i.e. the older
/// memories this one was derived from, transitively up to `max_depth`.
/// Each node reports the shortest hop distance and the relation on the
/// edge that reached it. Tombstoned ancestors ARE included (a conserved
/// lineage is the point); a #1948 QUARANTINED node is never rendered on
/// either walk (#3614 — the walk passes through it, its neighbours keep
/// their depth), on both backends, through the one
/// [`crate::models::quarantine_hidden_clause`].
///
/// # Errors
///
/// See [`lineage_traverse`].
pub fn lineage_ancestors(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
) -> Result<Vec<crate::models::LineageNode>> {
    lineage_traverse(conn, root_id, max_depth, LineageDirection::Ancestors)
}

/// v0.9.0 G13-mem (#1859) — the lineage DESCENDANTS of `root_id`: the exact
/// reverse of [`lineage_ancestors`], following provenance edges target ->
/// source to reach the newer memories derived FROM this one.
///
/// # Errors
///
/// See [`lineage_traverse`].
pub fn lineage_descendants(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
) -> Result<Vec<crate::models::LineageNode>> {
    lineage_traverse(conn, root_id, max_depth, LineageDirection::Descendants)
}

/// v1.0.0 R20 (#1958) — read-time min-propagation: the EFFECTIVE trust tier
/// of `id`, bounded by the minimum over `id`'s own attest level and every
/// ANCESTOR reachable through the provenance subset P
/// ([`crate::models::MemoryLinkRelation::LINEAGE`]), up to `max_depth` hops.
///
/// This is the general read-time surface complementing the write-time stamp
/// that [`consolidate`] lands on `metadata.propagated_trust`: it computes
/// the same bound for ANY derived record (reflections, atomisation
/// derivatives, or externally-authored `derived_from` edges) whose ancestry
/// was never stamped. A `None`/missing root resolves to
/// [`crate::trust::TrustTier::Unattested`].
///
/// ## Honest boundary (ESTIMABLE)
///
/// The bound is only as complete as the RECORDED lineage — an un-recorded
/// derivation is invisible, so the returned tier is an UPPER bound on the
/// true laundering exposure, not a proof.
///
/// # Errors
///
/// Propagates traversal errors from [`lineage_ancestors`] (e.g. `max_depth`
/// out of range) and `rusqlite` errors from the per-node metadata reads.
pub fn propagated_trust_tier(
    conn: &Connection,
    id: &str,
    max_depth: usize,
) -> Result<crate::trust::TrustTier> {
    let mut tier = get(conn, id)?
        .map(|m| crate::trust::TrustTier::of_metadata(&m.metadata))
        .unwrap_or(crate::trust::TrustTier::Unattested);
    for node in lineage_ancestors(conn, id, max_depth)? {
        if let Some(m) = get(conn, &node.id)? {
            tier = tier.min(crate::trust::TrustTier::of_metadata(&m.metadata));
        }
    }
    Ok(tier)
}

/// v1.0.0 R55 (#1959) — the TRANSITIVE suspect set of an invalidated /
/// suspect root: every memory reachable DOWNSTREAM over the provenance
/// subset P, i.e. every record derived (transitively) from `root_id`. A
/// suspect source taints its derivations, so invalidating `root_id` reports
/// all N transitive derivations as suspect.
///
/// This is the transitive generalisation of the direct-only reflects_on
/// walk in [`crate::notification::invalidation::list_dependents_of_invalidated`].
/// It is LAZY / computed (no write amplification): it reuses the cycle-safe,
/// depth-bounded [`lineage_descendants`] walk (`json_each` visited-set +
/// `max_depth` ceiling), so a cyclic or pathologically deep provenance graph
/// terminates cleanly. Records NOT derived from `root_id` never appear.
///
/// ## Honest boundary (ESTIMABLE)
///
/// The set is exactly the RECORDED downstream lineage — an un-recorded
/// derivation of a suspect source will not be flagged.
///
/// # Errors
///
/// See [`lineage_descendants`].
pub fn transitive_suspects(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
) -> Result<Vec<crate::models::LineageNode>> {
    lineage_descendants(conn, root_id, max_depth)
}

/// v1.0.0 #3324 (#3266 MVG) — metadata object key under which the
/// [`stamp_contaminated_descendants`] auto-stamp records the taint provenance
/// on each stamped row. Its `prior_lifecycle_state` sub-key is the
/// REVERSIBILITY anchor: a future `swarm_rewind` reads it to restore the exact
/// state the row held before it was contaminated.
pub use crate::models::vocab::CONTAMINATION_METADATA_KEY;

pub use crate::store::sal_types::{ContaminationStampReport, SwarmRewindCost, SwarmRewindReport};

/// Outcome of one [`contaminate_row`] stamp attempt on a single memory row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ContaminateOutcome {
    /// The row moved from a recall-visible state INTO `Contaminated` by this
    /// call (CAS matched exactly one row).
    Stamped,
    /// The row was ALREADY `Contaminated` — left untouched (idempotency).
    AlreadyContaminated,
    /// The row is in a stronger system-only state (`Tombstoned` /
    /// `Quarantined`) — deliberately left as-is (fail-closed, non-destructive).
    SkippedSystemOnly,
    /// The row vanished between the read and the CAS write (0 rows affected) —
    /// nothing was stamped.
    Vanished,
}

/// v1.0.0 #3324 / #3322 (#3266 MVG) — stamp ONE memory row `Contaminated`
/// under the shared reversibility + compare-and-set contract used by BOTH the
/// auto-stamp ([`stamp_contaminated_descendants`], #3324) and the
/// `memory_swarm_rewind` orchestration (#3322).
///
/// The row's pre-taint `lifecycle_state` is recorded in
/// `metadata.<CONTAMINATION_METADATA_KEY>.prior_lifecycle_state` (the
/// REVERSIBILITY anchor), alongside `contaminated_from` + `stamped_at`. Any
/// `extra_marker` entries are merged into the `contamination` object AFTER
/// those three base keys, so a caller passing an EMPTY slice reproduces the
/// #3324 marker byte-for-byte (the `contaminated_lifecycle_3324` suite pins
/// that shape).
///
/// Fail-closed / non-destructive: an already-`Contaminated` row is a no-op
/// (`AlreadyContaminated`); a stronger `Tombstoned`/`Quarantined` row is never
/// downgraded (`SkippedSystemOnly`). The `AND lifecycle_state = <observed>`
/// CAS makes the write a no-op (`Vanished`) if the row changed between the read
/// and the write (TOCTOU-safe). The durable memory TEXT is never touched.
///
/// `read` selects `(lifecycle_state, metadata)` for `?1`; `upd` is the
/// `SET lifecycle_state = ?1, metadata = ?2, updated_at = ?3, version =
/// version + 1 WHERE id = ?4 AND lifecycle_state = ?5` statement — both are
/// prepared once by the caller and reused across the sweep.
pub(super) fn contaminate_row(
    read: &mut rusqlite::Statement<'_>,
    upd: &mut rusqlite::Statement<'_>,
    id: &str,
    contaminated_from: &str,
    now: &str,
    extra_marker: &[(&str, serde_json::Value)],
) -> Result<ContaminateOutcome> {
    use rusqlite::OptionalExtension;
    let contaminated = crate::models::LifecycleState::Contaminated.as_str();
    let row: Option<(String, Option<String>)> = read
        .query_row(params![id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((cur_str, meta_str)) = row else {
        return Ok(ContaminateOutcome::Vanished);
    };
    let cur = crate::models::LifecycleState::from_str(&cur_str).unwrap_or_default();
    if cur == crate::models::LifecycleState::Contaminated {
        return Ok(ContaminateOutcome::AlreadyContaminated);
    }
    if cur.is_system_only() {
        return Ok(ContaminateOutcome::SkippedSystemOnly);
    }

    // Record the pre-taint state for reversibility. A malformed / absent
    // metadata blob is treated as an empty object rather than failing (the
    // marker is additive, never destructive).
    let mut meta = meta_str
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    if let Some(map) = meta.as_object_mut() {
        // Shared builder (sqlite + postgres): base keys in the #3324 order.
        map.insert(
            CONTAMINATION_METADATA_KEY.to_string(),
            contamination_marker::build(cur, contaminated_from, now, extra_marker),
        );
    }
    let meta_ser = serde_json::to_string(&meta)?;
    // `id` is the PK, so the CAS matches at most one row (0 or 1).
    let n = upd.execute(params![contaminated, meta_ser, now, id, cur_str])?;
    Ok(if n == 1 {
        ContaminateOutcome::Stamped
    } else {
        ContaminateOutcome::Vanished
    })
}

/// v1.0.0 #3324 (#3266 MVG) — AUTO-PROPAGATE the
/// [`crate::models::LifecycleState::Contaminated`] taint DOWNSTREAM from an
/// invalidated root: every record transitively derived from `root_id` over the
/// provenance subset P ([`crate::models::MemoryLinkRelation::LINEAGE`] =
/// `derived_from` / `reflects_on` / `derives_from`) is stamped `Contaminated`
/// in ONE transaction.
///
/// This is the transactional WRITE promotion of the read-only
/// [`transitive_suspects`] walk (R55 #1959): where that surface only REPORTED
/// the suspect set for a human to act on, this one STAMPS it so a suspect
/// source structurally hides every derivation from ordinary recall the moment
/// the root is invalidated (the #3266 MVG: "not a query the human must
/// remember to run"). `root_id` itself is NOT stamped — it is invalidated by
/// its own path (e.g. the `supersedes` edge); only its DESCENDANTS are tainted.
///
/// # Data-integrity properties (North Star)
///
/// * **Atomic** — the whole sweep runs under one transaction; either every
///   eligible descendant is stamped or none is. A mid-sweep failure rolls the
///   entire stamp back, so recall never observes a half-tainted subtree.
/// * **Bounded + cycle-safe** — the descendant set comes from
///   [`lineage_descendants`], whose recursive CTE carries a `json_each`
///   visited-set cycle guard and a `max_depth` ceiling
///   ([`LINEAGE_MAX_DEPTH`]), so a cyclic or pathologically deep provenance
///   graph terminates cleanly with no write amplification.
/// * **Idempotent** — each per-row UPDATE is guarded by
///   `WHERE lifecycle_state = <observed prior>`, and rows already
///   `Contaminated` are skipped, so a re-run over the same subtree stamps
///   nothing (`stamped == 0`).
/// * **Reversible** — the pre-taint `lifecycle_state` is recorded in
///   `metadata.<CONTAMINATION_METADATA_KEY>.prior_lifecycle_state`, so a future
///   `swarm_rewind` can restore the exact prior state. The durable memory TEXT
///   is never touched; only the derived `lifecycle_state` marker + a metadata
///   annotation move (DEGRADE, never corrupt).
/// * **Fail-closed / non-destructive** — a descendant already in a stronger
///   system-only state (`Tombstoned` / `Quarantined`) is left as-is: those are
///   already hidden and carry their own irreversible-by-caller semantics, and
///   overwriting them would lose that posture. The version counter is bumped
///   monotonically (CRDT PN-counter safe).
///
/// # Errors
///
/// Propagates the [`lineage_descendants`] traversal error (e.g. `max_depth`
/// out of range) and any `rusqlite` / JSON error raised while stamping.
pub fn stamp_contaminated_descendants(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
) -> Result<ContaminationStampReport> {
    stamp_contaminated_descendants_as(conn, root_id, max_depth, StampAuthority::Admin)
}

/// [`stamp_contaminated_descendants`] under an explicit caller `authority`
/// (item 3 f1-review F1): a non-admin stamps ONLY the descendants it owns for
/// mutation; every other row is left untouched and counted in
/// `skipped_unauthorized` (one WARN, no ids). Pre-existing on sqlite since
/// #3324: the MCP narrow trigger tainted the whole closure.
///
/// # Errors
///
/// As [`stamp_contaminated_descendants`].
pub fn stamp_contaminated_descendants_as(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
    authority: StampAuthority<'_>,
) -> Result<ContaminationStampReport> {
    use rusqlite::OptionalExtension;
    // #1955 R45 write-funnel fence — this is a lifecycle-mutating write and is
    // reachable from the CLI-local and HTTP-sqlite lanes that bypass
    // `SqliteStore::gate_record_stop`; gate here, where every other sqlite
    // write funnel gates (mirrors `dequarantine` / `operator_dequarantine`).
    crate::storage::record_stop::gate_storage_conn(conn)?;

    // Bounded, cycle-safe downstream lineage set (the read-only suspect walk).
    let descendants = lineage_descendants(conn, root_id, max_depth)?;

    let now = Utc::now().to_rfc3339();

    let mut report = ContaminationStampReport {
        root_id: root_id.to_string(),
        ..ContaminationStampReport::default()
    };

    // ONE transaction over the whole sweep so the taint lands all-or-nothing
    // (atomicity). `WriteTxn` borrows the caller's `&Connection` (the MCP link
    // path holds a shared borrow) and opens BEGIN IMMEDIATE (#5084, the #2250
    // class): the per-row read-then-UPDATE never needs a DEFERRED lock
    // upgrade, which can fail with SQLITE_BUSY_SNAPSHOT (not retried by
    // busy_timeout) and fail the whole sweep. The per-row CAS guard in
    // `contaminate_row` still keeps every UPDATE correct.
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    {
        let mut read = conn.prepare(SELECT_LIFECYCLE_META_BY_ID_SQL)?;
        let mut upd = conn.prepare(
            "UPDATE memories \
                SET lifecycle_state = ?1, metadata = ?2, updated_at = ?3, version = MIN(version, 9223372036854775806) + 1 \
              WHERE id = ?4 AND lifecycle_state = ?5",
        )?;
        for node in &descendants {
            if authority != StampAuthority::Admin {
                let meta: Option<Option<String>> =
                    read.query_row(params![node.id], |r| r.get(1)).optional()?;
                let meta = meta
                    .flatten()
                    .and_then(|m| serde_json::from_str(&m).ok())
                    .unwrap_or_else(|| serde_json::json!({}));
                let site = crate::identity::owner_stamp::MutationSite::sqlite(
                    crate::identity::owner_stamp::funnel::LINK,
                );
                if !authority.admits(&meta, &node.id, site) {
                    report.skipped_unauthorized += 1;
                    continue;
                }
            }
            // Empty `extra_marker` reproduces the historical #3324 contamination
            // marker byte-for-byte.
            match contaminate_row(&mut read, &mut upd, &node.id, root_id, &now, &[])? {
                ContaminateOutcome::Stamped => report.stamped += 1,
                ContaminateOutcome::AlreadyContaminated => report.already_contaminated += 1,
                ContaminateOutcome::SkippedSystemOnly => report.skipped_system_only += 1,
                ContaminateOutcome::Vanished => {}
            }
        }
    }
    tx.commit()?;
    contamination_marker::warn_skipped_unauthorized(root_id, report.skipped_unauthorized);
    Ok(report)
}

/// v1.0.0 #3322 (#3266 MVG) — metadata sub-key set on the ROOT's contamination
/// marker to make a `swarm_rewind` IDEMPOTENT: a re-run detects an already-set
/// `rewind: true` marker and short-circuits without re-stamping or appending a
/// duplicate audit row.
pub use crate::models::vocab::SWARM_REWIND_MARKER_KEY;

/// Shared SELECT of a memory's `(lifecycle_state, metadata)` by id — used by
/// both the #3324 auto-stamp sweep and the #3322 swarm_rewind orchestration
/// (single SSOT so the two funnels cannot drift).
pub(super) const SELECT_LIFECYCLE_META_BY_ID_SQL: &str =
    "SELECT lifecycle_state, metadata FROM memories WHERE id = ?1";

pub use crate::models::vocab::{SWARM_REWIND_ROUTINES_FROZEN_KEY, SWARM_REWIND_TARGET_KIND_KEY};

/// v1.0.0 #3322 (#3266 MVG) — ONE atomic, resumable operation that intercepts
/// and UNWINDS a memory cascade rooted at `root_id` without data loss, and
/// reports its lineage token/cost.
///
/// It composes the three #3266 MVG pieces into a single command:
///
/// 1. **Invalidate the root + contaminate the cascade.** The root AND every
///    record transitively derived from it over the provenance subset P
///    ([`crate::models::MemoryLinkRelation::LINEAGE`]) are stamped
///    [`crate::models::LifecycleState::Contaminated`] — structurally hidden
///    from every ordinary recall/egress lane by the shared, fail-closed
///    [`crate::models::lifecycle_visible_clause`] (the SQLite↔Postgres parity
///    guarantee: the clause binds nothing and is used verbatim by both
///    backends). Unlike the auto-stamp [`stamp_contaminated_descendants`]
///    (which leaves the root, invalidated by its own edge), a deliberate
///    operator rewind contaminates the root itself.
/// 2. **Freeze affected routines.** Each operator-supplied routine id is moved
///    to the `Frozen` regulatory-hold state via
///    [`crate::routines::routine_freeze`] (idempotent).
/// 3. **Emit a signed rewind event.** ONE [`crate::signed_events::event_types::SWARM_REWIND`]
///    row is appended to the append-only, Ed25519-chained `signed_events`
///    ledger, committing `{action, root, target_kind, contaminated,
///    routines_frozen, issued_by, timestamp}`.
///
/// The lineage token/cost report (#3323 [`crate::cost::lineage_rollup`]) for
/// the rewound subtree is returned alongside the effect counts.
///
/// # Data-integrity properties (North Star)
///
/// * **Atomic** — the root stamp, every descendant stamp, every routine
///   freeze, and the signed audit append run under ONE `IMMEDIATE`
///   transaction: either the whole rewind commits or none of it does. A
///   partial rewind can never be observed (the fail-closed bar: a partial
///   rewind = corruption).
/// * **Resumable / idempotent** — the root carries a `rewind: true`
///   contamination marker that is set iff the transaction committed, so a
///   re-run of a completed rewind is a no-op (`already_rewound`) that appends
///   NO duplicate audit row; a rewind that rolled back (crash before commit)
///   left no marker, so a re-run performs the full rewind.
/// * **Reversible** — every stamped row records its pre-taint `lifecycle_state`
///   in `metadata.contamination.prior_lifecycle_state`, so the exact prior
///   state can be restored. The durable memory TEXT is never touched.
/// * **Fail-closed / non-destructive** — refused while the record plane is
///   stopped; a descendant (or root) already in a stronger system-only state
///   (`Tombstoned`/`Quarantined`) is never downgraded; a root that is itself
///   `Tombstoned`/`Quarantined` (already contained) is refused rather than
///   re-contained; routine freeze is a protective hold, never a delete.
/// * **Manageable** — `dry_run` returns the PROJECTED effect (counts + cost)
///   with zero writes, so a fleet operator can preview a cascade before
///   committing to unwinding it.
///
/// `issued_by` is the audit ISSUER label recorded on the signed event (the
/// daemon audit key is the cryptographic signer). `target_kind` is carried
/// into the audit payload for provenance. `root_id` MUST already be resolved
/// (the MCP/CLI surface resolves `--to <checkpoint|claim-id>` before calling).
///
/// # Errors
///
/// * The root memory does not exist.
/// * The root is itself in a system-only terminal state
///   (`Tombstoned`/`Quarantined`) — already contained; nothing to rewind.
/// * The record plane is stopped ([`crate::storage::StorageError`]).
/// * Propagates lineage-traversal, `rusqlite`, JSON, routine-freeze, signed-
///   event append, and cost-rollup errors.
pub fn swarm_rewind(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
    issued_by: &str,
    target_kind: &str,
    freeze_routine_ids: &[String],
    dry_run: bool,
) -> Result<SwarmRewindReport> {
    swarm_rewind_with_auto_freeze(
        conn,
        root_id,
        max_depth,
        issued_by,
        target_kind,
        freeze_routine_ids,
        !freeze_routine_ids.is_empty(),
        dry_run,
    )
}

/// Epic #10646 (`G-17`) — [`swarm_rewind`] with explicit `auto_freeze_routines`
/// control: when `auto_freeze_routines` is true (or `freeze_routine_ids` is
/// non-empty), automatically discovers routines whose definition, parameters,
/// trigger, or metadata references any contaminated memory id in the rewind
/// set and freezes them atomically in the same transaction.
///
/// # Errors
///
/// Same error contract as [`swarm_rewind`].
#[allow(clippy::too_many_arguments)]
pub fn swarm_rewind_with_auto_freeze(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
    issued_by: &str,
    target_kind: &str,
    freeze_routine_ids: &[String],
    auto_freeze_routines: bool,
    dry_run: bool,
) -> Result<SwarmRewindReport> {
    swarm_rewind_with_options(
        conn,
        root_id,
        max_depth,
        issued_by,
        target_kind,
        freeze_routine_ids,
        dry_run,
        &SwarmRewindOptions {
            auto_freeze_routines,
            ..SwarmRewindOptions::default()
        },
    )
}

/// v1.0.0 #3322 — canonical bytes committed by a `swarm.rewind` signed event.
pub use crate::store::sal_types::swarm_rewind_audit_payload;
