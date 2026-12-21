// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// ── #1558 batch 6 — file-local SQL SSOT (pm-v3.1 hardcoded-literal gate) ──
/// #3202 / #3755 — the ONE refusal reason for a `mode: "vertical"` pending-store
/// payload that names no source id or no `to_namespace`; both executors
/// (`execute_pending_action` here, `PostgresStore::execute_pending_action`)
/// refuse with it so the two backends stay byte-identical.
pub use crate::models::vocab::MSG_VERTICAL_STORE_PAYLOAD_INCOMPLETE;

pub(crate) const TABLE_MEMORIES: &str = "memories";
/// #9466 — the raw `metadata` text of the `memories` row `id`, unfiltered by
/// lifecycle. Shared by the SQLite store adapter and the HTTP unlink gate
/// (`handlers/links.rs`), which builds in every feature set.
pub(crate) const MEMORY_METADATA_BY_ID_SQL: &str = "SELECT metadata FROM memories WHERE id = ?1";
/// Cold mirror of [`TABLE_MEMORIES`]; see its docs.
pub(crate) const TABLE_ARCHIVED_MEMORIES: &str = "archived_memories";
/// v70 / #1771 / #3250 — edge-preservation snapshot of `memory_links`.
/// Named ONCE (pm-v3.1 hardcoded-literal ratchet: B17-B1a).
pub(crate) use crate::store::sal_sql_consts::TABLE_ARCHIVED_MEMORY_LINKS;

pub(super) const SQL_DELETE_MEMORY_BY_ID: &str = "DELETE FROM memories WHERE id = ?1";
/// Reused dynamic-query namespace-filter fragment (pm-v3.1 no-scattered-literals
/// gate — one named const referenced by the `list` + `reembed` keyset builders).
pub(super) const SQL_FRAGMENT_AND_NAMESPACE_EQ: &str = " AND namespace = ?";
/// #2503 — the ONE `tracing` target for governance-binding severance events:
/// the reap-time WARN, its audit-append failure WARN, and the resolve-time
/// severed-floor WARN. Named once so an operator greps a single string to see
/// the whole lifecycle, and so the value cannot drift between the three sites
/// (pm-v3.1 no-scattered-literals gate).
pub(crate) use crate::models::vocab::TRACE_TARGET_STANDARD_SEVERED;

/// #2503 — SEVER (not DELETE) every `namespace_meta` binding that points at a
/// memory being reaped. See [`sever_namespace_standards`] for the full
/// rationale; the postgres twin is
/// `store::postgres::SQL_SEVER_NAMESPACE_META_BY_STANDARD_ID`.
pub(super) const SQL_SEVER_NAMESPACE_META_BY_STANDARD_ID: &str =
    "UPDATE namespace_meta SET standard_id = NULL, updated_at = ?2 WHERE standard_id = ?1";
/// #2503 — the namespaces whose binding a reap is about to sever, read BEFORE
/// the UPDATE so the WARN + signed event can name them.
pub(super) const SQL_SELECT_NAMESPACES_BY_STANDARD_ID: &str =
    "SELECT namespace FROM namespace_meta WHERE standard_id = ?1";
/// #2503 — HEAL a legacy DANGLING pointer (a row naming a memory that no
/// longer exists) into the same SEVERED state a reap now produces, instead of
/// DELETING the row. Guarded on `standard_id IS NOT NULL` so an
/// already-severed row is never re-touched (no `updated_at` churn, no
/// federation-fanout storm), and so the sweep is MONOTONE — each dangling row
/// heals once and leaves the set.
pub(super) const SQL_HEAL_DANGLING_NAMESPACE_META: &str = "UPDATE namespace_meta \
     SET standard_id = NULL, updated_at = ?1 \
     WHERE standard_id IS NOT NULL \
       AND NOT EXISTS (SELECT 1 FROM memories WHERE memories.id = namespace_meta.standard_id)";
pub(super) const SQL_MEMORY_EXISTS_COUNT: &str = "SELECT COUNT(*) > 0 FROM memories WHERE id = ?1";
pub(super) const SQL_MEMORY_EXISTS: &str = "SELECT EXISTS(SELECT 1 FROM memories WHERE id = ?1)";
pub(super) const SQL_SELECT_MEMORY_ROW_BY_ID: &str = "SELECT * FROM memories WHERE id = ?1";
/// #1823 G6 — prior-version (namespace, version) read for the COW leaf,
/// shared across the append-only revision sites (single SQL SSOT).
pub(super) const SQL_SELECT_NS_VERSION_BY_ID: &str =
    "SELECT namespace, version FROM memories WHERE id = ?1";
/// #3192 — prior-row (namespace, version, owner) read for the single-row
/// delete funnel so tombstone + crypto-erase + the optional G6 TOMBSTONE
/// leaf share one probe (single SQL SSOT).
pub(super) const SQL_SELECT_NS_VERSION_AGENT_BY_ID: &str =
    "SELECT namespace, version, json_extract(metadata,'$.agent_id') FROM memories WHERE id = ?1";
/// #3192 — purge the non-cascaded DLQ cleartext leak for a single deleted
/// id (same tables [`purge_and_tombstone_forget`] reaps for a forget set).
pub(super) const SQL_DELETE_DLQ_BY_MEMORY_ID: &str =
    "DELETE FROM federation_push_dlq WHERE memory_id = ?1";
/// #3192 — purge the transcript-line content-hash oracle for a single
/// deleted id.
pub(super) const SQL_DELETE_DEDUP_BY_MEMORY_ID: &str =
    "DELETE FROM transcript_line_dedup WHERE memory_id = ?1";
/// #3272 C-2 — clear the FORGET tombstone for one id on an EXPLICIT
/// operator/rollback RESTORE only (`insert_restore_same_id`). A restored
/// original must be federation-syncable ([`insert_if_newer`]) and importable
/// again; leaving the tombstone made it silently federation-deaf + un-importable.
/// NEVER run on a normal federation apply / import — only the `RestoreSameId`
/// conflict arm reaches it, so LWW resurrection stays refused for a genuinely
/// deleted id.
pub(super) const SQL_DELETE_FORGET_TOMBSTONE_BY_MEMORY_ID: &str =
    "DELETE FROM forget_tombstones WHERE memory_id = ?1";
/// #9178 E — the consolidate archive row of an id the `RestoreSameId` arm revives.
pub(super) const SQL_DELETE_ARCHIVE_ROW_BY_ID_REASON: &str =
    "DELETE FROM archived_memories WHERE id = ?1 AND archive_reason = ?2";
/// #2447 — scalar namespace-by-id read for the federation receive-side
/// namespace-scope gates (single SQL SSOT; see [`namespace_by_id`]).
pub(super) const SQL_SELECT_NAMESPACE_BY_ID: &str = "SELECT namespace FROM memories WHERE id = ?1";
/// #2447 — the `archived_memories` twin of [`SQL_SELECT_NAMESPACE_BY_ID`],
/// backing the federation `restores[]` scope gate (see
/// [`archived_namespace_by_id`]).
pub(super) const SQL_SELECT_ARCHIVED_NAMESPACE_BY_ID: &str =
    "SELECT namespace FROM archived_memories WHERE id = ?1";
/// Targeted metadata + updated_at UPDATE (single SQL SSOT). Preserves
/// `updated_at` byte-for-byte when the caller passes the row's current
/// value — used by the G7 (#1824) contradiction-conserve marker write,
/// its reversal, and the persona metadata backfill.
pub(crate) const SQL_UPDATE_METADATA_AND_UPDATED_AT_BY_ID: &str =
    "UPDATE memories SET metadata = ?1, updated_at = ?2 WHERE id = ?3";
// ── #1579 A2 — sargable `list` SQL fragments ──────────────────────────────
// The always-present expiry guard opens the WHERE clause; every other
// filter is appended by `build_list_query` ONLY when the caller supplied
// it, so the planner sees bare `col = ?` / `col >= ?` predicates it can
// drive through `idx_memories_list_order` / `idx_memories_ns_list_order`
// instead of the formerly non-sargable `(?N IS NULL OR col = ?N)` arms.
pub(super) const SQL_LIST_BASE: &str =
    "SELECT * FROM memories WHERE (expires_at IS NULL OR expires_at > ?)";
// v1.0.0 #2602 — `id ASC` is the FINAL total-order tiebreak. `(priority,
// updated_at)` ties are common (priority is 1-10; bulk/federated rows share an
// `updated_at` ms), so WITHOUT it the row at rank k among ties — which rows page
// vs fall off under LIMIT/OFFSET — is plan-/backend-dependent, a wire-visible
// non-determinism. `id` is the UUID primary key (unique, NOT NULL), so the sort
// is now a strict total order, byte-identical to the postgres twin
// (`PostgresStore::list`) and the `memory_load_family` loader. See the v56
// `idx_memories_ns_list_order` note: SQLite serves the `(priority, updated_at)`
// prefix from the index and block-sorts each tie group by `id`, so early-stop
// under LIMIT is preserved (EXPLAIN QUERY PLAN: "USE TEMP B-TREE FOR RIGHT PART
// OF ORDER BY" — a bounded per-tie-block sort, NOT a full "FOR ORDER BY" sort).
pub(super) const SQL_LIST_ORDER_LIMIT: &str =
    " ORDER BY priority DESC, updated_at DESC, id ASC LIMIT ? OFFSET ?";
// #3730 — there is no unread narrowing fragment any more. `access_count`
// counts TOUCHES (recall + fold); it never meant HANDLED, and the inbox no
// longer derives one from the other. #3463 pushed `AND access_count = 0`
// into this builder so the narrowing ran before `LIMIT`; retiring the axis
// dissolves that problem rather than reverting the fix — with no read rows to
// hide, there is nothing for the limit to be spent on.

/// v0.7.0 H6 (round-2) — truncate a `DateTime<Utc>` to microsecond
/// precision. Companion of the same-named helper in
/// `store/postgres.rs:3539` (G3 fix); both ends of the link sign/verify
/// roundtrip now collapse sub-microsecond digits BEFORE CBOR
/// canonicalisation. PostgreSQL's `TIMESTAMPTZ` stores microseconds —
/// the SQLite path was lossless, but a link created on SQLite and
/// later re-verified on Postgres (or vice versa via federation) would
/// see the canonical RFC3339 string change shape on the storage hop
/// and break the Ed25519 signature. Truncating at write time makes the
/// shape stable across adapters. See `store/postgres.rs:3520-3543` for
/// the full design context.
pub use crate::models::sal_pure::truncate_to_microseconds;

#[cfg(feature = "sal-postgres")]
pub(crate) use crate::models::sal_pure::render_valid_until_stamp;
pub(crate) use crate::models::sal_pure::{
    canonical_valid_until_on_read, canonicalize_valid_until_stamp,
};
