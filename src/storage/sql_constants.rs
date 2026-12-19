// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

// ── #1558 batch 6 — file-local SQL SSOT (pm-v3.1 hardcoded-literal gate) ──
/// v1.0.0 #2564 — the two DURABLE row tiers, named ONCE.
///
/// The memory TEXT is the source of truth and it lives in exactly these two
/// relations: the live tier and its cold mirror. Several probes have to name
/// them as data rather than bake them into a SQL string — the pre-migration
/// snapshot gate, the erasure orphan reconciler — and a table name retyped at
/// each such site is precisely the hardcoded-literal class the operator
/// directive forbids. Single-sourced here, in the module that owns the sqlite
/// schema, so `erasure::archive_sync` and `storage::migrations` cannot drift.
/// #3202 / #3755 — the ONE refusal reason for a `mode: "vertical"` pending-store
/// payload that names no source id or no `to_namespace`; both executors
/// (`execute_pending_action` here, `PostgresStore::execute_pending_action`)
/// refuse with it so the two backends stay byte-identical.
pub const MSG_VERTICAL_STORE_PAYLOAD_INCOMPLETE: &str =
    "vertical promote pending-store payload missing id or to_namespace";

pub(crate) const TABLE_MEMORIES: &str = "memories";
/// #9466 — the raw `metadata` text of the `memories` row `id`, unfiltered by
/// lifecycle. Shared by the SQLite store adapter and the HTTP unlink gate
/// (`handlers/links.rs`), which builds in every feature set.
pub(crate) const MEMORY_METADATA_BY_ID_SQL: &str = "SELECT metadata FROM memories WHERE id = ?1";
/// Cold mirror of [`TABLE_MEMORIES`]; see its docs.
pub(crate) const TABLE_ARCHIVED_MEMORIES: &str = "archived_memories";
/// v70 / #1771 / #3250 — edge-preservation snapshot of `memory_links`.
/// Named ONCE (pm-v3.1 hardcoded-literal ratchet: B17-B1a).
pub(crate) const TABLE_ARCHIVED_MEMORY_LINKS: &str = "archived_memory_links";

pub(super) const SQL_DELETE_MEMORY_BY_ID: &str = "DELETE FROM memories WHERE id = ?1";
/// Reused dynamic-query namespace-filter fragment (pm-v3.1 no-scattered-literals
/// gate — one named const referenced by the `list` + `reembed` keyset builders).
pub(super) const SQL_FRAGMENT_AND_NAMESPACE_EQ: &str = " AND namespace = ?";
/// #2503 — the ONE `tracing` target for governance-binding severance events:
/// the reap-time WARN, its audit-append failure WARN, and the resolve-time
/// severed-floor WARN. Named once so an operator greps a single string to see
/// the whole lifecycle, and so the value cannot drift between the three sites
/// (pm-v3.1 no-scattered-literals gate).
pub(crate) const TRACE_TARGET_STANDARD_SEVERED: &str = "ai_memory::governance::standard_severed";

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
#[must_use]
pub fn truncate_to_microseconds(t: DateTime<Utc>) -> DateTime<Utc> {
    use chrono::Timelike;
    let micros = t.nanosecond() / 1_000;
    t.with_nanosecond(micros * 1_000).unwrap_or(t)
}

/// #3281 (audit-integrity, tamper-evident chain byte-parity) — canonicalize a
/// caller-supplied `valid_until` into the ONE byte-form BOTH the sqlite and
/// postgres invalidation paths stamp into `memory_links.valid_until` AND hash
/// into the `memory_link.invalidated` audit-leaf pre-image
/// ([`crate::identity::sign::SignableLink`]).
///
/// The divergence this closes: a caller supplies `valid_until` on the wire
/// (e.g. `"2026-05-06T12:00:00Z"`). The sqlite path used to hash the RAW wire
/// string, while the postgres path bound it as `TIMESTAMPTZ` and re-rendered
/// the DB readback through chrono `to_rfc3339()` (`+00:00`, fractional-second
/// normalization). Different bytes → different canonical CBOR → a DIFFERENT
/// audit-leaf hash for the SAME logical invalidation — which breaks
/// cross-backend verifiability of the hash-chained audit trail.
///
/// The canonical form is `parse-as-RFC3339 → UTC → truncate to microseconds →
/// `to_rfc3339_opts(AutoSi, use_z = true)`` — i.e. the RFC3339 `Z` (zulu)
/// suffix, NOT chrono's default `+00:00`. This matches the caller's `...Z` wire
/// form and the export golden's `Z` convention while staying identical to the
/// `None → now` default below and to the microsecond precision postgres durably
/// stores in `TIMESTAMPTZ`. Both backends now derive the pre-image `valid_until`
/// from this same string, so the leaf hash matches by construction rather than
/// by a fragile parse/re-render round-trip agreeing on both sides.
///
/// An UNPARSEABLE `valid_until` is returned verbatim — postgres already
/// rejects such a value at its `::TIMESTAMPTZ` bind (so no cross-backend hash
/// exists to diverge), and sqlite's pre-#3281 lenient passthrough is preserved
/// for sqlite-only deployments. `None` substitutes a microsecond-truncated
/// `now`, matching the outbound signers and the postgres `TIMESTAMPTZ` twin.
#[must_use]
pub(crate) fn canonicalize_valid_until_stamp(valid_until: Option<&str>) -> String {
    match valid_until {
        // #3281 renders UTC as the RFC3339 `Z` (zulu) suffix, NOT chrono's
        // default `+00:00`, so the canonical wire form matches the caller's /
        // export-golden `...Z` convention while staying byte-identical across
        // backends. `AutoSi` keeps the same fractional-second behaviour as the
        // former `to_rfc3339()` (0/3/6/9 digits by precision); only the zone
        // suffix changes (#3322, 2026-08-31).
        Some(raw) => chrono::DateTime::parse_from_rfc3339(raw).map_or_else(
            |_| raw.to_string(),
            |dt| render_valid_until_stamp(dt.with_timezone(&Utc)),
        ),
        None => render_valid_until_stamp(Utc::now()),
    }
}

/// Canonical-on-read rule for a stored link `valid_until` (#3809): re-render a
/// parseable stamp as the canonical `Z` form, pass an unparseable one through,
/// and keep `None`. The STORED text is untouched, so the H2 signature bytes
/// stay intact; only the KG reader output is normalised.
#[must_use]
pub(crate) fn canonical_valid_until_on_read(stored: Option<String>) -> Option<String> {
    stored.map(|raw| canonicalize_valid_until_stamp(Some(&raw)))
}

/// Render an instant as the canonical `valid_until` wire stamp (UTC,
/// microsecond precision, RFC3339 `Z` suffix). The single renderer shared by
/// [`canonicalize_valid_until_stamp`] and the postgres KG read paths (#3809),
/// which decode `TIMESTAMPTZ` into a `DateTime<Utc>` and must emit the same
/// bytes sqlite and AGE emit rather than chrono's `+00:00` default.
#[must_use]
pub(crate) fn render_valid_until_stamp(instant: DateTime<Utc>) -> String {
    truncate_to_microseconds(instant).to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}
