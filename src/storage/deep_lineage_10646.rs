// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 (G-08) — deep lineage walk (up to [`LINEAGE_MAX_SUPPORTED_DEPTH`] =
//! 256 hops, bounded by [`LINEAGE_MAX_NODES`] against OOM DoS) with explicit
//! `truncated` + `max_depth_reached` reporting and optional indirect
//! recall-mediated influence tracing (`include_recall_consumers`).
//!
//! Lives in its own submodule so `src/storage/mod.rs` stays inside its
//! `qual_10_module_size_ceiling` budget.

use std::collections::{HashSet, VecDeque};

use rusqlite::{Connection, params};

use super::{Result, StorageError};

/// Maximum configurable lineage depth for deep walks and `swarm_rewind`
/// (#10646 G-08), matching [`super::LINEAGE_CYCLE_CHECK_MAX_DEPTH`].
pub const LINEAGE_MAX_SUPPORTED_DEPTH: usize = 256;

/// Hard node ceiling for a deep lineage walk to prevent unbounded memory
/// growth on pathological graphs; hitting it sets `truncated = true`.
pub const LINEAGE_MAX_NODES: usize = 10_000;

/// Default temporal window (seconds) after a `recall_observations` row during
/// which a same-agent write is attributed as a recall-mediated consumer when
/// `include_recall_consumers = true`.
pub const DEFAULT_RECALL_CONSUMER_WINDOW_SECS: i64 = 3_600;

/// Provenance kind label for nodes reached via explicit `memory_links`
/// (`derived_from` / `reflects_on` / `derives_from`).
pub const PROVENANCE_EXPLICIT_LINK: &str = "explicit_link";

/// Provenance kind label for nodes reached via `recall_observations`
/// (`consumed_by_memory_id` or same-agent post-recall synthesis).
pub const PROVENANCE_RECALL_CONSUMER: &str = "recall_consumer";

/// Contamination marker sub-key recording whether a descendant was reached via
/// an explicit provenance link or an indirect recall consumer.
pub(crate) const PROVENANCE_KIND_KEY: &str = "provenance_kind";

/// One node returned by [`lineage_descendants_deep`] or its Postgres twin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLineageNode {
    /// Memory id of the discovered descendant.
    pub id: String,
    /// Optional content-id mirror from the edge or live memory row.
    pub cid: Option<String>,
    /// Link relation (`derived_from`, `reflects_on`, `derives_from`, or
    /// `recall_consumer`).
    pub relation: String,
    /// Shortest hop distance from `root_id` (`>= 1`).
    pub depth: usize,
    /// `"explicit_link"` or `"recall_consumer"`.
    pub provenance_kind: &'static str,
}

/// Result of a bounded deep lineage walk with explicit truncation telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeepLineageWalk {
    /// Discovered non-quarantined descendants ordered by `(depth, id)`.
    pub nodes: Vec<DeepLineageNode>,
    /// `true` when unvisited descendants exist beyond `max_depth` or
    /// [`LINEAGE_MAX_NODES`].
    pub truncated: bool,
    /// Maximum hop depth reached among discovered descendants (`0` if none).
    pub max_depth_reached: usize,
}

/// Optional controls for `swarm_rewind_with_options` (#10646 G-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmRewindOptions {
    /// When `true`, also trace indirect recall-mediated consumers via
    /// `recall_observations` (`consumed_by_memory_id` and same-agent writes
    /// within `recall_window_secs` after `observed_at`). Default `false`.
    pub include_recall_consumers: bool,
    /// Temporal window in seconds for same-agent recall-then-write matching.
    pub recall_window_secs: i64,
    /// When `true` (or when `freeze_routine_ids` is non-empty), automatically
    /// discover and freeze routines referencing any contaminated memory id
    /// (`#10646` G-17). Default `false`.
    pub auto_freeze_routines: bool,
}

impl Default for SwarmRewindOptions {
    fn default() -> Self {
        Self {
            include_recall_consumers: false,
            recall_window_secs: DEFAULT_RECALL_CONSUMER_WINDOW_SECS,
            auto_freeze_routines: false,
        }
    }
}

/// Validate `max_depth` for a deep lineage walk (`1..=LINEAGE_MAX_SUPPORTED_DEPTH`).
///
/// # Errors
///
/// Returns [`StorageError::InvalidArgument`] when `max_depth` is `0` or
/// exceeds [`LINEAGE_MAX_SUPPORTED_DEPTH`].
pub fn validate_deep_lineage_depth(max_depth: usize) -> Result<()> {
    if max_depth == 0 {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::MAX_DEPTH_MIN.to_string(),
        }));
    }
    if max_depth > LINEAGE_MAX_SUPPORTED_DEPTH {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!(
                "max_depth={max_depth} exceeds supported depth={LINEAGE_MAX_SUPPORTED_DEPTH}"
            ),
        }));
    }
    Ok(())
}

/// Check whether `created_at` falls in `[observed_at, observed_at + window_secs]`.
pub(crate) fn within_recall_window(observed_at: &str, created_at: &str, window_secs: i64) -> bool {
    let Ok(obs) = chrono::DateTime::parse_from_rfc3339(observed_at) else {
        return false;
    };
    let Ok(crt) = chrono::DateTime::parse_from_rfc3339(created_at) else {
        return false;
    };
    let delta = crt.signed_duration_since(obs);
    delta >= chrono::Duration::zero() && delta <= chrono::Duration::seconds(window_secs.max(0))
}

struct Neighbor {
    id: String,
    cid: Option<String>,
    relation: String,
    provenance_kind: &'static str,
    quarantined: bool,
}

fn explicit_children(conn: &Connection, parent_id: &str, p_in_list: &str) -> Result<Vec<Neighbor>> {
    let sql = format!(
        "SELECT ml.source_id, COALESCE(ml.source_cid, m.cid), ml.relation, \
                COALESCE(m.lifecycle_state, '') \
         FROM memory_links ml \
         LEFT JOIN memories m ON m.id = ml.source_id \
         WHERE ml.target_id = ?1 AND ml.relation IN ({p_in_list}) \
         ORDER BY ml.source_id ASC"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map(params![parent_id], |row| {
        let state: String = row.get(3)?;
        Ok(Neighbor {
            id: row.get(0)?,
            cid: row.get(1)?,
            relation: row.get(2)?,
            provenance_kind: PROVENANCE_EXPLICIT_LINK,
            quarantined: state == crate::models::LifecycleState::Quarantined.as_str(),
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

fn recall_consumer_children(
    conn: &Connection,
    parent_id: &str,
    window_secs: i64,
) -> Result<Vec<Neighbor>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // Path A: explicit `consumed_by_memory_id` recorded on `recall_observations`.
    let mut explicit_stmt = conn.prepare_cached(
        "SELECT DISTINCT ro.consumed_by_memory_id, m.cid, COALESCE(m.lifecycle_state, '') \
         FROM recall_observations ro \
         LEFT JOIN memories m ON m.id = ro.consumed_by_memory_id \
         WHERE ro.memory_id = ?1 AND ro.consumed_by_memory_id IS NOT NULL \
           AND ro.consumed_by_memory_id != ?1 \
         ORDER BY ro.consumed_by_memory_id ASC",
    )?;
    let explicit_rows = explicit_stmt.query_map(params![parent_id], |row| {
        let state: String = row.get(2)?;
        Ok(Neighbor {
            id: row.get(0)?,
            cid: row.get(1)?,
            relation: PROVENANCE_RECALL_CONSUMER.to_string(),
            provenance_kind: PROVENANCE_RECALL_CONSUMER,
            quarantined: state == crate::models::LifecycleState::Quarantined.as_str(),
        })
    })?;
    for row in explicit_rows {
        let n = row?;
        if seen.insert(n.id.clone()) {
            out.push(n);
        }
    }

    // Path B: temporal same-agent recall-then-write synthesis within `window_secs`.
    let mut temporal_stmt = conn.prepare_cached(
        "SELECT m.id, m.cid, COALESCE(m.lifecycle_state, ''), ro.observed_at, m.created_at \
         FROM recall_observations ro \
         JOIN memories m ON json_valid(m.metadata) \
                        AND json_extract(m.metadata, '$.agent_id') = ro.agent_id \
         WHERE ro.memory_id = ?1 AND ro.agent_id IS NOT NULL AND ro.agent_id != '' \
           AND m.id != ?1 \
         ORDER BY m.id ASC",
    )?;
    let temporal_rows = temporal_stmt.query_map(params![parent_id], |row| {
        let id: String = row.get(0)?;
        let cid: Option<String> = row.get(1)?;
        let state: String = row.get(2)?;
        let observed_at: String = row.get(3)?;
        let created_at: String = row.get(4)?;
        Ok((id, cid, state, observed_at, created_at))
    })?;
    for row in temporal_rows {
        let (id, cid, state, observed_at, created_at) = row?;
        if within_recall_window(&observed_at, &created_at, window_secs) && seen.insert(id.clone()) {
            out.push(Neighbor {
                id,
                cid,
                relation: PROVENANCE_RECALL_CONSUMER.to_string(),
                provenance_kind: PROVENANCE_RECALL_CONSUMER,
                quarantined: state == crate::models::LifecycleState::Quarantined.as_str(),
            });
        }
    }
    Ok(out)
}

/// #10646 (G-08) — deep, cycle-safe, bounded BFS downstream lineage walk on
/// SQLite. Supports up to [`LINEAGE_MAX_SUPPORTED_DEPTH`] (= 256) hops,
/// caps total discovered nodes at [`LINEAGE_MAX_NODES`], preserves `#3614`
/// quarantined-node pass-through, reports exact `truncated` and
/// `max_depth_reached`, and optionally traces `recall_observations` consumers.
///
/// # Errors
///
/// Returns [`StorageError::InvalidArgument`] for `max_depth` outside
/// `[1, LINEAGE_MAX_SUPPORTED_DEPTH]`; propagates `rusqlite` errors otherwise.
pub fn lineage_descendants_deep(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
    include_recall_consumers: bool,
    recall_window_secs: i64,
) -> Result<DeepLineageWalk> {
    validate_deep_lineage_depth(max_depth)?;
    let p_in_list = crate::models::MemoryLinkRelation::LINEAGE
        .iter()
        .map(|r| format!("'{}'", r.as_str()))
        .collect::<Vec<_>>()
        .join(", ");

    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(root_id.to_string());
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    queue.push_back((root_id.to_string(), 0));

    let mut nodes: Vec<DeepLineageNode> = Vec::new();
    let mut truncated = false;
    let mut max_depth_reached = 0usize;

    while let Some((current, depth)) = queue.pop_front() {
        let mut children = explicit_children(conn, &current, &p_in_list)?;
        if include_recall_consumers {
            children.extend(recall_consumer_children(
                conn,
                &current,
                recall_window_secs,
            )?);
        }

        for child in children {
            if visited.contains(&child.id) {
                continue;
            }
            if depth >= max_depth {
                truncated = true;
                continue;
            }
            if nodes.len() >= LINEAGE_MAX_NODES {
                truncated = true;
                break;
            }
            let next_depth = depth + 1;
            visited.insert(child.id.clone());
            queue.push_back((child.id.clone(), next_depth));
            if !child.quarantined {
                max_depth_reached = max_depth_reached.max(next_depth);
                nodes.push(DeepLineageNode {
                    id: child.id,
                    cid: child.cid,
                    relation: child.relation,
                    depth: next_depth,
                    provenance_kind: child.provenance_kind,
                });
            }
        }
        if truncated && nodes.len() >= LINEAGE_MAX_NODES {
            break;
        }
    }

    nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));
    Ok(DeepLineageWalk {
        nodes,
        truncated,
        max_depth_reached,
    })
}

/// #10646 (G-08) — [`super::swarm_rewind`] with explicit [`SwarmRewindOptions`]
/// (deep lineage up to 256 hops + optional `include_recall_consumers`).
///
/// # Errors
///
/// Same as [`super::swarm_rewind`], plus [`StorageError::InvalidArgument`] when
/// `max_depth` is outside `1..=LINEAGE_MAX_SUPPORTED_DEPTH`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn swarm_rewind_with_options(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
    issued_by: &str,
    target_kind: &str,
    freeze_routine_ids: &[String],
    dry_run: bool,
    options: &SwarmRewindOptions,
) -> Result<super::SwarmRewindReport> {
    use chrono::Utc;
    use rusqlite::OptionalExtension;

    let root_row: Option<(String, Option<String>)> = conn
        .query_row(
            super::SELECT_LIFECYCLE_META_BY_ID_SQL,
            params![root_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((root_state_str, root_meta_str)) = root_row else {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: super::contamination_marker::rewind_root_not_found(root_id),
        }));
    };
    let root_state = crate::models::LifecycleState::from_str(&root_state_str).unwrap_or_default();
    let root_meta: serde_json::Value = root_meta_str
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));

    let already_rewound = root_state == crate::models::LifecycleState::Contaminated
        && root_meta[super::CONTAMINATION_METADATA_KEY][super::SWARM_REWIND_MARKER_KEY].as_bool()
            == Some(true);

    let walk = lineage_descendants_deep(
        conn,
        root_id,
        max_depth,
        options.include_recall_consumers,
        options.recall_window_secs,
    )?;
    let recall_consumers_found = walk
        .nodes
        .iter()
        .filter(|n| n.provenance_kind == PROVENANCE_RECALL_CONSUMER)
        .count();
    let descendants = walk.nodes;

    let mut cost_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    cost_ids.insert(root_id.to_string());
    for node in &descendants {
        cost_ids.insert(node.id.clone());
    }
    let rollup = crate::cost::lineage_nodes_rollup(conn, root_id, &cost_ids)?;
    let cost = super::SwarmRewindCost::from_rollup(&rollup);

    let mut report = super::SwarmRewindReport {
        root_id: root_id.to_string(),
        target_kind: target_kind.to_string(),
        dry_run,
        descendants_total: descendants.len(),
        routines_requested: freeze_routine_ids.len(),
        cost,
        truncated: walk.truncated,
        max_depth_reached: walk.max_depth_reached,
        include_recall_consumers: options.include_recall_consumers,
        recall_consumers_found,
        ..super::SwarmRewindReport::default()
    };

    if already_rewound {
        report.already_rewound = true;
        return Ok(report);
    }

    if root_state.is_system_only() && root_state != crate::models::LifecycleState::Contaminated {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!(
                "swarm_rewind: root memory {root_id} is in a system-only terminal state \
                 ({}); already contained, nothing to rewind",
                root_state.as_str()
            ),
        }));
    }

    if dry_run {
        report.root_contaminated = root_state != crate::models::LifecycleState::Contaminated;
        for node in &descendants {
            let st: Option<String> = conn
                .query_row(
                    "SELECT lifecycle_state FROM memories WHERE id = ?1",
                    params![node.id],
                    |r| r.get(0),
                )
                .optional()?;
            match st
                .as_deref()
                .and_then(crate::models::LifecycleState::from_str)
            {
                Some(crate::models::LifecycleState::Contaminated) => {
                    report.descendants_already_contaminated += 1;
                }
                Some(s) if s.is_system_only() => report.descendants_skipped_system_only += 1,
                Some(_) => report.descendants_stamped += 1,
                None => {}
            }
        }
        let rewind_ids: std::collections::HashSet<&str> = std::iter::once(root_id)
            .chain(descendants.iter().map(|n| n.id.as_str()))
            .collect();
        let (frozen_ids, auto_ids) = super::decontaminate::preview_routines_to_freeze_sqlite(
            conn,
            &rewind_ids,
            freeze_routine_ids,
            options.auto_freeze_routines,
        )?;
        report.routines_frozen = frozen_ids.len();
        report.frozen_routine_ids = frozen_ids;
        report.auto_discovered_routine_ids = auto_ids;
        return Ok(report);
    }

    crate::storage::record_stop::gate_storage_conn(conn)?;

    let now = Utc::now().to_rfc3339();
    let now_epoch = Utc::now().timestamp();
    let contaminated = crate::models::LifecycleState::Contaminated.as_str();

    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let anchor = {
        let mut read = tx.prepare(super::SELECT_LIFECYCLE_META_BY_ID_SQL)?;
        let mut upd = tx.prepare(
            "UPDATE memories \
                SET lifecycle_state = ?1, metadata = ?2, updated_at = ?3, version = MIN(version, 9223372036854775806) + 1 \
              WHERE id = ?4 AND lifecycle_state = ?5",
        )?;

        let locked: Option<(String, Option<String>)> = read
            .query_row(params![root_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((locked_state, locked_meta)) = locked else {
            return Err(anyhow::Error::new(StorageError::InvalidArgument {
                reason: super::contamination_marker::rewind_root_not_found(root_id),
            }));
        };
        let root_state = crate::models::LifecycleState::from_str(&locked_state).unwrap_or_default();
        let root_meta: serde_json::Value = locked_meta
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .filter(serde_json::Value::is_object)
            .unwrap_or_else(|| serde_json::json!({}));
        if root_state == crate::models::LifecycleState::Contaminated
            && root_meta[super::CONTAMINATION_METADATA_KEY][super::SWARM_REWIND_MARKER_KEY]
                .as_bool()
                == Some(true)
        {
            report.already_rewound = true;
            return Ok(report);
        }

        let via_val = serde_json::json!(crate::governance::action_labels::SWARM_REWIND);
        for node in &descendants {
            let desc_extra = [
                ("via", via_val.clone()),
                (PROVENANCE_KIND_KEY, serde_json::json!(node.provenance_kind)),
            ];
            match super::contaminate_row(&mut read, &mut upd, &node.id, root_id, &now, &desc_extra)?
            {
                super::ContaminateOutcome::Stamped => report.descendants_stamped += 1,
                super::ContaminateOutcome::AlreadyContaminated => {
                    report.descendants_already_contaminated += 1;
                }
                super::ContaminateOutcome::SkippedSystemOnly => {
                    report.descendants_skipped_system_only += 1;
                }
                super::ContaminateOutcome::Vanished => {}
            }
        }

        if root_state == crate::models::LifecycleState::Contaminated {
            let mut meta = root_meta.clone();
            if let Some(obj) = meta.as_object_mut() {
                let mut cont = obj
                    .get(super::CONTAMINATION_METADATA_KEY)
                    .and_then(serde_json::Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                cont.insert(
                    super::SWARM_REWIND_MARKER_KEY.to_string(),
                    serde_json::json!(true),
                );
                cont.insert(
                    "via".to_string(),
                    serde_json::json!(crate::governance::action_labels::SWARM_REWIND),
                );
                cont.insert(
                    super::contamination_marker::REWOUND_AT_KEY.to_string(),
                    serde_json::json!(now),
                );
                obj.insert(
                    super::CONTAMINATION_METADATA_KEY.to_string(),
                    serde_json::Value::Object(cont),
                );
            }
            let meta_ser = serde_json::to_string(&meta)?;
            let n = upd.execute(params![contaminated, meta_ser, now, root_id, contaminated])?;
            if n != 1 {
                return Err(anyhow::Error::new(StorageError::InvalidArgument {
                    reason: format!(
                        "swarm_rewind: root {root_id} changed during rewind (contaminated \
                         marker CAS matched no row); transaction rolled back"
                    ),
                }));
            }
            report.root_contaminated = false;
        } else {
            let root_marker = [
                (super::SWARM_REWIND_MARKER_KEY, serde_json::json!(true)),
                (
                    "via",
                    serde_json::json!(crate::governance::action_labels::SWARM_REWIND),
                ),
            ];
            match super::contaminate_row(&mut read, &mut upd, root_id, root_id, &now, &root_marker)?
            {
                super::ContaminateOutcome::Stamped => report.root_contaminated = true,
                other => {
                    return Err(anyhow::Error::new(StorageError::InvalidArgument {
                        reason: format!(
                            "swarm_rewind: root {root_id} changed during rewind ({other:?}); \
                             transaction rolled back"
                        ),
                    }));
                }
            }
        }

        let rewind_ids: std::collections::HashSet<&str> = std::iter::once(root_id)
            .chain(descendants.iter().map(|n| n.id.as_str()))
            .collect();
        let (frozen_ids, auto_ids) = super::decontaminate::freeze_routines_in_tx_sqlite(
            &tx,
            &rewind_ids,
            freeze_routine_ids,
            options.auto_freeze_routines,
            now_epoch,
        )?;
        report.routines_frozen = frozen_ids.len();
        report.frozen_routine_ids = frozen_ids;
        report.auto_discovered_routine_ids = auto_ids;

        let payload = super::swarm_rewind_audit_payload(
            root_id,
            target_kind,
            report.descendants_stamped,
            report.routines_frozen,
            issued_by,
            &now,
        )?;
        let hash = crate::signed_events::payload_hash(&payload);
        let event = crate::signed_events::SignedEvent::with_daemon_signature(
            hash,
            issued_by.to_string(),
            crate::signed_events::event_types::SWARM_REWIND.to_string(),
            now.clone(),
            None,
        );
        let anchor = crate::signed_events::append_signed_event_no_tx(&tx, &event)?;
        report.signed_event_id = Some(event.id.clone());
        anchor
    };
    crate::signed_events::commit_and_emit(tx, anchor)?;

    Ok(report)
}
