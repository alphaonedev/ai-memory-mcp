// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// #873 — `recall_hybrid_with_telemetry` exceeds the per-function 250-
// line budget; tracked for split as #871 (stage-helpers: param-prep /
// fts-branch / semantic-branch / blend+rerank / touch+telemetry). The
// allowance is module-scope so future too-big helpers in the same
// file are caught by the lint at PR-time instead of silently growing.
#![allow(clippy::too_many_lines)]

use crate::models::field_names;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::path::Path;

mod sql_constants;
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) use sql_constants::render_valid_until_stamp;
pub(crate) use sql_constants::{
    MEMORY_METADATA_BY_ID_SQL, SQL_UPDATE_METADATA_AND_UPDATED_AT_BY_ID, TABLE_ARCHIVED_MEMORIES,
    TABLE_ARCHIVED_MEMORY_LINKS, TABLE_MEMORIES, TRACE_TARGET_STANDARD_SEVERED,
    canonical_valid_until_on_read, canonicalize_valid_until_stamp,
};
pub use sql_constants::{MSG_VERTICAL_STORE_PAYLOAD_INCOMPLETE, truncate_to_microseconds};
use sql_constants::{
    SQL_DELETE_ARCHIVE_ROW_BY_ID_REASON, SQL_DELETE_DEDUP_BY_MEMORY_ID,
    SQL_DELETE_DLQ_BY_MEMORY_ID, SQL_DELETE_FORGET_TOMBSTONE_BY_MEMORY_ID, SQL_DELETE_MEMORY_BY_ID,
    SQL_FRAGMENT_AND_NAMESPACE_EQ, SQL_HEAL_DANGLING_NAMESPACE_META, SQL_LIST_BASE,
    SQL_LIST_ORDER_LIMIT, SQL_MEMORY_EXISTS, SQL_MEMORY_EXISTS_COUNT,
    SQL_SELECT_ARCHIVED_NAMESPACE_BY_ID, SQL_SELECT_MEMORY_ROW_BY_ID, SQL_SELECT_NAMESPACE_BY_ID,
    SQL_SELECT_NAMESPACES_BY_STANDARD_ID, SQL_SELECT_NS_VERSION_AGENT_BY_ID,
    SQL_SELECT_NS_VERSION_BY_ID, SQL_SEVER_NAMESPACE_META_BY_STANDARD_ID,
};

use crate::models::{
    AGENTS_NAMESPACE, AgentRegistration, Approval, ApproverType, ConfidenceSource, DuplicateCheck,
    DuplicateMatch, GovernanceDecision, GovernanceLevel, GovernancePolicy, GovernedAction,
    MAX_NAMESPACE_DEPTH, Memory, MemoryKind, MemoryLink, NamespaceCount, PendingAction, SourceSpan,
    Stats, Taxonomy, TaxonomyNode, Tier, TierCount, namespace_ancestors,
};

// #962 — typed substrate-layer error envelope. Substrate code emits
// `anyhow::Error::new(StorageError::…)` instead of the legacy
// `anyhow::bail!("…")`; handlers downcast via
// `MemoryError::from(anyhow::Error)` to map each variant to its
// canonical HTTP status. The error-prefix constants live alongside the
// typed enum so the Display impl and the prefix tokens stay in lockstep.
mod error;
pub mod execute_owner_8577;
pub use error::{LINK_CYCLE_ERR_PREFIX, LINK_PERMISSION_DENIED_ERR_PREFIX, LinkEnd, StorageError};

// ---------------------------------------------------------------------------
// v0.7.0 L1-6 Deliverable E — governance pre-write hook (issue #691)
// ---------------------------------------------------------------------------
//
// Substrate-internal: layering-preserving insertion point for the
// agent-action rules engine. The hook is a process-wide `OnceLock`
// holding an optional closure of the shape
//
//     Fn(&Memory) -> Result<(), String> + Send + Sync
//
// installed exactly once at daemon `serve` boot (BEFORE binding the
// listener) and consulted by every substrate write path
// (`storage::insert`, `storage::insert_with_conflict`,
// `storage::insert_if_newer`) immediately BEFORE the SQL `INSERT`.
//
// Why a `OnceLock` and not a thread-local or `RwLock<Option<_>>`:
//
//   1. Operator standing directive: "rules and standards can NEVER be
//      bypassed by AI/AI Agents — 100% of the time". A `OnceLock`
//      enforces installation-is-one-shot at the type level — no
//      reset, no override, no test-only escape hatch reachable from
//      production code paths.
//   2. The hook closure is read on every write; an `RwLock` would add
//      contention on the hot path. `OnceLock::get()` is lock-free.
//   3. CLI one-shot mode (`ai-memory store …`, `ai-memory mine …`,
//      etc.) MUST NOT install the hook — the operator's direct
//      substrate ops stay unimpeded by design. `OnceLock` defaults to
//      empty, so the CLI path is the no-op default; only the daemon's
//      `serve` boot reaches the `.set` callsite.
//
// Refusal contract: when the hook fires it returns `Err(reason)`.
// The caller wraps `reason` in a typed [`GovernanceRefusal`] (which
// implements [`std::error::Error`]) and propagates via `anyhow::Error`.
// The handler layer's `MemoryError::from(anyhow::Error)` impl
// downcasts and promotes it to [`crate::errors::MemoryError::RefusedByGovernance`]
// — see `src/errors.rs` for the 403 / `GOVERNANCE_REFUSED` mapping.

/// Optional governance pre-write hook. When `Some`, every substrate
/// `INSERT` path consults the closure BEFORE the SQL write; an
/// `Err(reason)` short-circuits the write with no row touched.
///
/// Installation is one-shot (`OnceLock::set`); the daemon `serve`
/// bootstrap is the only caller in production. CLI one-shot binaries
/// must leave this empty.
///
/// See module-level comment for the full layering rationale.
pub static GOVERNANCE_PRE_WRITE: std::sync::OnceLock<
    Box<dyn Fn(&crate::models::memory::Memory) -> std::result::Result<(), String> + Send + Sync>,
> = std::sync::OnceLock::new();

/// Typed substrate-layer marker error for the pre-write hook refusal
/// path. Wrapped in `anyhow::Error` so the existing
/// `anyhow::Result<String>` return shape of `storage::insert*` stays
/// unchanged — the handler layer downcasts via
/// `MemoryError::from(anyhow::Error)` (see `src/errors.rs`) to map
/// the refusal to HTTP `403 FORBIDDEN` + code `GOVERNANCE_REFUSED`.
///
/// Carries the operator-authored `reason` verbatim. The MCP layer
/// surfaces the same string (audit log + tool error data field).
#[derive(Debug, Clone)]
pub struct GovernanceRefusal {
    pub reason: String,
}

impl std::fmt::Display for GovernanceRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "governance-refused: {}", self.reason)
    }
}

impl std::error::Error for GovernanceRefusal {}

/// Internal helper consulted by every substrate write path BEFORE
/// the SQL write. When the [`GOVERNANCE_PRE_WRITE`] hook is unset
/// (CLI mode or pre-hook-install daemon path), this is a zero-cost
/// no-op `Ok(())`. When the hook is set, the closure runs and an
/// `Err(reason)` wraps into a [`GovernanceRefusal`] propagated up the
/// `anyhow` chain.
///
/// Visibility: `pub(crate)` so the `PostgresStore` SAL adapter
/// (`src/store/postgres.rs`) can consult the same hook on its write
/// paths — fixing ARCH-1 (substrate governance pre-write parity
/// between the SQLite and Postgres backends). The hook itself is
/// process-wide and installed once by the daemon `serve` bootstrap;
/// every substrate write path on EVERY backend MUST consult it before
/// touching SQL.
///
/// The function is hot-path; avoid heap allocation on the Allow leg.
#[inline]
pub(crate) fn consult_governance_pre_write(mem: &Memory) -> Result<()> {
    if let Some(hook) = GOVERNANCE_PRE_WRITE.get() {
        if let Err(reason) = hook(mem) {
            return Err(anyhow::Error::new(GovernanceRefusal { reason }));
        }
    }
    Ok(())
}

/// #2059 — TRACT covenant clause 1 (`docs/spec/TRACT-L1-CLAIM-CONTRACT.md`
/// §8.1): env knob gating the WRITE path, mirroring the shape of the
/// existing VERIFY-time `AI_MEMORY_REQUIRE_CAUSE_BINDING`
/// (`governance::audit::REQUIRE_CAUSE_BINDING_ENV`) — same truthy grammar,
/// same secure-opt-in default (`false` = permissive/advisory). Default
/// `false` keeps every write path byte-identical to pre-#2059 behavior.
pub const REQUIRE_WHY_TRACE_ENV: &str = "AI_MEMORY_REQUIRE_WHY_TRACE";

/// Metadata key a caller supplies as the write's provenance rationale —
/// the covenant's `why_trace` (clause 1). Free text; only PRESENCE
/// (non-empty after trim) is checked here. This is deliberately distinct
/// from `signed_events.cause_hash` (#1822 G5a): that binds an
/// identity-derived pre-image into the append-only audit chain for
/// specific privileged actions, while `why_trace` is a caller-authored
/// rationale carried on the memory itself, checked at the point of
/// authorship rather than the point of audit.
pub const META_KEY_WHY_TRACE: &str = "why_trace";

/// `true` when [`REQUIRE_WHY_TRACE_ENV`] is set truthy (`1`/`true`/`yes`/
/// `on`). Delegates to the shared `governance::audit::env_flag_enabled`
/// truthy-grammar helper (#2106 review item 6 — one truthy parser, not a
/// third copy alongside the K2 witness/cause-binding knobs).
#[must_use]
pub fn require_why_trace_enabled() -> bool {
    crate::governance::audit::env_flag_enabled(REQUIRE_WHY_TRACE_ENV)
}

/// `true` when `metadata.why_trace` is a non-empty string.
#[must_use]
pub fn why_trace_present(metadata: &serde_json::Value) -> bool {
    metadata
        .get(META_KEY_WHY_TRACE)
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

/// #2110 — canonical `metadata.why_trace` rationales the SUBSTRATE stamps on
/// its OWN internally-authored writes (curator reflection pass, `db::reflect`,
/// persona generation, atomisation, curator autonomy rollback/report). Because
/// the #2110 fix keys the why_trace requirement on the write's AUTHENTICATED
/// ORIGIN — never on the caller-controlled `memory_kind` (which any external
/// HTTP/MCP caller can set to `reflection`/`persona` to forge an exemption) —
/// substrate code records its own rationale here so its writes satisfy
/// `AI_MEMORY_REQUIRE_WHY_TRACE` WITHOUT a forgeable kind-exemption hole. An
/// external caller cannot reach these construction sites nor set
/// `CallerContext::bypass_visibility`, so this is an origin marker, not a
/// self-asserted flag.
pub const WHY_TRACE_SUBSTRATE_SYSTEM: &str = "substrate:system-authored";

/// #2110 — stamp [`WHY_TRACE_SUBSTRATE_SYSTEM`] on a substrate-authored write's
/// metadata when it carries no caller-supplied `why_trace`. Idempotent +
/// non-clobbering (preserves any why_trace already present) and a no-op on a
/// non-object metadata value.
pub fn stamp_substrate_why_trace(metadata: &mut serde_json::Value) {
    if why_trace_present(metadata) {
        return;
    }
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            META_KEY_WHY_TRACE.to_string(),
            serde_json::Value::String(WHY_TRACE_SUBSTRATE_SYSTEM.to_string()),
        );
    }
}

/// #2104 — emit the covenant clause-1 signal on a why_trace miss: an
/// always-on WARN (`covenant.why_trace` target) PLUS a durable forensic
/// [`crate::governance::audit::record_decision`] row. Both fire BEFORE the
/// caller's enforce short-circuit so an operator sees the miss server-side
/// even when the write is refused (#2104 item 1) AND can query it after the
/// fact (#2104 item 2). `refused` distinguishes the enforce refusal from
/// the advisory-only disposition in both surfaces.

// v0.7.0 L0.5-3 — flat `src/db.rs` decomposed into `src/storage/`.
// Sub-modules stay private to this module per the L0.5-1 pattern;
// only the re-exports below form the public surface. The
// `pub use storage as db;` shim in `src/lib.rs` preserves the
// historical `crate::db::*` paths used elsewhere.
/// v1.0.0 #4029 — `test-support` pause point in the federation admission
/// funnels (after the negative forget-tombstone probe).
pub mod admission_hook;
pub(crate) mod connection;
mod governance_read;
#[cfg(feature = "sal-postgres")]
pub(crate) use governance_read::warn_corrupt_standard;
pub use governance_read::{
    CORRUPT_STANDARD_BACKEND_POSTGRES, CORRUPT_STANDARD_BACKEND_SQLITE, CorruptReason,
    CorruptStandard, GOVERNANCE_POLICY_UNREADABLE, StandardMetadata,
    boot_warn_corrupt_governance_standards, classify_standard_metadata,
    classify_standard_metadata_text, classify_standard_metadata_value,
    list_corrupt_governance_standards, resolve_governance_policy_for_optional_feature,
    standard_metadata_corruption, warn_corrupt_governance_standards,
};
use governance_read::{
    CTX_READ_NAMESPACE_STANDARD, SQL_SELECT_NAMESPACE_STANDARD_ID, try_get_namespace_parent,
    try_get_namespace_standard,
};
pub(crate) mod contamination_marker;
pub mod escalation_deferral;
pub(crate) use contamination_marker::StampAuthority;
pub mod decontaminate;
pub(crate) mod deep_lineage_10646;
pub use deep_lineage_10646::{
    DEFAULT_RECALL_CONSUMER_WINDOW_SECS, DeepLineageNode, DeepLineageWalk, LINEAGE_MAX_NODES,
    LINEAGE_MAX_SUPPORTED_DEPTH, PROVENANCE_EXPLICIT_LINK, PROVENANCE_RECALL_CONSUMER,
    SwarmRewindOptions, lineage_descendants_deep, swarm_rewind_with_options,
    validate_deep_lineage_depth,
};
mod lifecycle_write;
// #4023 — the in-transaction peer-scope re-check on the sqlite federation merge
// (`merge_inbound_authorized` + its typed refusal + the shared refusal
// builder). Its own child module so this file's qual_10 ceiling is not
// consumed by it; re-exported below so every `db::` / `storage::` path is
// unchanged.
mod merge_inbound_authorized_4023;
pub use merge_inbound_authorized_4023::{
    InboundStoredNamespaceRefused, StoredNamespaceAuthorizer, inbound_stored_namespace_refused,
    merge_inbound_authorized,
};
// #4447 — the in-transaction peer-scope re-check on the sqlite federation
// by-id lanes (deletions / archives / restores / links). Own child module for
// the same qual_10 reason as `merge_inbound_authorized_4023`.
mod federation_by_id_4447;
mod fold_accesses; // #10646 G-06 (#3930) per-distinct-reader fold + TTL cap (qual_10 budget)
// #9147 / #9149 / #9150 — the receiver lifecycle merge barrier + the
// archive-purging federated deletion (qual_10 split).
mod merge_barrier_9147;
pub use merge_barrier_9147::{
    InboundMergeOutcome, MERGE_BARRIER_TRACE_TARGET, ReceiverMergeBarrier,
    barrier_yields_to_verified_release, cross_id_verified_slot_holder, dequarantine,
    federated_delete, insert_if_newer, is_cross_id_yield_holder, receiver_merge_barrier,
    trace_merge_barrier_drop, verified_release_candidate,
};
// #4206 — the title-slot pre-merge archive snapshot helpers (qual_10 split).
mod consolidate_dest;
pub(crate) mod link_savepoint;
mod title_slot_archive;
// #10011 — the attested-update entry point the session-signer re-seal uses.
pub mod row_attestation;
// #10040 — the `row_attestations` side table: funnel, migration and verifier.
pub mod row_attest;
// #9405 / #9273 — gated `update_with_expected_version` body: gate, then open or join the txn.
mod merge_version_4216;
mod version_repair_4371;
mod versioned_update_txn;
pub use federation_by_id_4447::{
    ByIdNamespaceAuthorizer, InboundByIdNamespaceRefused, UNHELD_DELETE_TOMBSTONE_NAMESPACE,
    archive_memory_authorized, create_link_inbound_authorized, delete_authorized, delete_federated,
    inbound_by_id_namespace_refused, restore_archived_authorized,
};
#[cfg(feature = "sal-postgres")]
pub(crate) use title_slot_archive::preimage_plaintext;
use title_slot_archive::{
    FederationMergePreimage, probe_federation_merge_preimage,
    snapshot_title_slot_preimage_if_overwritten,
};
// #4208 — the evidence-bound route-OUT dequarantine (child module: QUAL-10).
mod dequarantine_verified;
pub use dequarantine_verified::dequarantine_if_verified_unit;
// `pub` (rather than `pub(crate)`) so the V-4 closeout
// integration test suite (`tests/signed_events_chain_v34.rs`) can
// invoke `migrate_v34_backfill_chain` directly to exercise the
// idempotent-replay property without going through a full daemon
// boot cycle.
// #1720 B3 — boot owner-lockout probe (read-only COUNT over the indexed
// visibility generated columns). Lives in its own submodule to keep this
// already-large module under the qual_10 size ceiling.
/// #1964 [P1][D14] — recall-completeness index-coverage reconciliation:
/// reconciles what the FTS5 + ANN recall indexes cover against the
/// `memories` table so recall can report its coverage honestly.
mod approval_depth;
/// #1802 (R-05, S1) — doctor / observability probes extracted verbatim from
/// this module. PRIVATE module (M-SINGLE-ITEM-PATH): every public item is
/// re-exported below so the only public paths stay `crate::storage::*` /
/// `crate::db::*`, byte-identical to pre-split.
mod doctor;
pub use approval_depth::{
    ApprovalDepthLevel, ApprovalDepthLevelState, ApprovalDepthWalk, approval_depth_level_decision,
    approval_depth_level_state, resolve_require_approval_above_depth,
};
/// #8444 - durable Agent2Agent Task rows (SQLite SSOT; postgres twin in the store).
pub mod a2a_tasks;
/// #8341 - the `_agents` public-key projection every write funnel carries (v102).
pub(crate) mod agent_projection;
pub mod embed_cas;
pub mod embed_skip;
/// v1.0.0 #3288 — sqlite half of the bounded, keyset-paged admin export.
pub mod export_page;
pub mod index_coverage;
/// #1965 [P1] — corpus-lifecycle EXPIRE / EVICT / DISTILL contract: the
/// spec + scoring layer that names the three bounded-growth transitions and
/// classifies which one a candidate is under (mirrors the live gc / size_gc
/// / consolidation triggers; changes no eviction behaviour).
pub mod lifecycle;
/// v1.0.0 (#3435) — the ORDER-INDEPENDENT acyclicity verdict a bulk lineage
/// import (`migrate` / `sync`) asserts ONCE over the complete final graph,
/// in place of the per-write wall-clock guard those imports bypass.
pub mod lineage_import;
pub mod lockout;
pub mod migration_meta;
pub mod migrations;
#[cfg(test)]
mod migrations_attested_fixture_tests;
pub mod model_attest;
pub mod notify_dedup;
// #4025 — federated approval committed only after its effect landed.
mod pending_approve_execute_4025;
pub mod pending_decision_sig_8542;
pub use pending_approve_execute_4025::{
    EFFECT_MARKER_ABSENT_SQL, EFFECT_MARKER_KEY, FederatedApproveOutcome,
    PG_COUNT_APPROVED_UNMARKED_SQL, PG_EFFECT_MARKER_ABSENT_SQL, RESERVED_PAYLOAD_KEYS,
    approve_execute_pending_action, count_approved_without_effect_marker, mark_effect_applied,
    payload_has_effect_marker, strip_reserved_payload_keys,
};
#[cfg(feature = "sal-postgres")]
pub(crate) use pending_approve_execute_4025::{marker_absent_pg, marker_present_pg};
pub(crate) use pending_approve_execute_4025::{marker_absent_sqlite, marker_present_sqlite};
/// #1955 [P1][R45] — substrate record-stop actuator (storage layer): the
/// non-feature-gated flag registry + attestation logic + the
/// `StorageError::RecordStopped` `db::`-funnel gate. Lives here (not under
/// the sal-gated `crate::store`) so record-stop compiles + works in the
/// default (non-`sal`) sqlite build. The sal surface wraps it.
pub mod record_stop;
pub(crate) mod snapshot_file;
// v1.0.0 #2445 — the schema DOWNGRADE guard (an OLDER binary must not
// silently open and WRITE a NEWER database). Its own module so the pure
// verdict is shared verbatim by the sqlite and postgres funnels.
/// #4492 — sqlite reader for the bind-time chain-depth refusal.
pub mod bind_chain_depth;
pub mod link_raise_attest_10410;
/// #4356 — sqlite reader for the ancestor-owner bind gate.
pub mod ns_standard_ancestor;
pub use link_raise_attest_10410::{
    RaiseLinkAttestError, RaiseLinkAttestOutcome, RaiseLinkAttestRequest, RaiseLinkTestFault,
    raise_link_attestation, raise_link_attestation_with_fault,
};
pub(crate) mod reflect;
mod version_vector_10397;
use version_vector_10397::VersionVectorStampMode as VvMode;
pub use version_vector_10397::{
    insert_with_conflict, insert_with_conflict_source_clock, insert_with_source_clock,
};
pub mod schema_guard;
/// v1.0.0 (#3113) — core-relation integrity for the migration ladder.
/// The existence-probe arms in [`migrations::migrate`] skip when a
/// ladder-only relation is absent; this module reports that skip instead
/// of letting the tail stamp assert integrity controls that never ran.
pub mod schema_integrity;
/// v1.0.0 (#3510, extracted from #3508) — the ONE whole-database integrity
/// verdict for a SQLite corpus. `PRAGMA integrity_check` silently degrades to
/// a PARTIAL check whenever a root-less schema object (a VIEW, a virtual
/// table) heads the schema hash; this module re-asserts the whole-file page
/// accounting SQLite then skips, so every surface that asks "is this database
/// sound?" gets the same fail-closed answer.
pub mod sqlite_integrity;
pub mod sync_seq;
/// v1.0.0 #3675 — moves a `sync_state` row keyed by a RAW (credential-bearing)
/// peer URL onto its allowlist-rendered key, cursors preserved, raw row deleted.
pub mod sync_state_rekey;

// #1802 S1 — itemized re-export shim for the extracted doctor module
// (M-NO-GLOB-REEXPORTS: explicit list, so any accidental visibility
// widening or loss is visible in review).
pub use doctor::{
    CapabilityExpansionRow, ReflectionDepthRow, SyncPeerWatermark, SyncWatermarks,
    WEBHOOK_AUDIT_SETTLE_SECS, count_active_governance_rules, count_pending_actions_by_status,
    count_subscriptions, doctor_dim_violations, doctor_governance_coverage,
    doctor_governance_depth_distribution, doctor_oldest_pending_age_secs, doctor_over_depth_chains,
    doctor_reflection_depth_distribution, doctor_reflection_depth_exceeded_count,
    doctor_reflection_totals_by_namespace, doctor_sync_peer_watermarks,
    doctor_webhook_audit_pending, doctor_webhook_delivery_totals, is_namespace_standard,
    list_active_governance_policies, list_capability_expansions, record_capability_expansion,
    sweep_pending_action_timeouts,
};

// Re-exports — every `pub` item that previously lived in `src/db.rs`
// is re-published at `crate::storage::*` (and therefore `crate::db::*`
// via the lib.rs shim) so callsites keep resolving without churn.
pub use connection::open;
// #10091 — the arming constructor for an existing store (no ladder).
pub use connection::open_armed;
// #1580 — read-only connection opener for the HTTP WAL read-pool.
pub use connection::open_read_only;
// #3411 / #3434 — missing-path refusal for advertised-read-only verbs.
pub use connection::{MISSING_DATABASE_REFUSAL, open_existing_read_only};
// v1.0.0 #2445 — the EGRESS + guard surface (see `schema_guard` module docs).
pub use connection::{assert_schema_not_ahead, open_unmigrated, probe_schema_stamp};
// v1.0.0 #3152 / #10141 — one write transaction for a multi-statement logical write.
pub use connection::{WriteTxn, in_write_txn};
// #1579 B7 — mmap_size knob. `set_db_mmap_size` is the boot-time
// seeding hook (`daemon_runtime::run`); the DEFAULT const is the
// compiled fallback the `AppConfig::resolve_storage()` ladder bottoms
// out on (also consumed by the config-precedence tests).
pub use connection::{DEFAULT_DB_MMAP_SIZE_BYTES, set_db_mmap_size};
// v1.0.0 #3553 — the `PRAGMA synchronous` posture SSOT: the typed level, its
// resolver (with provenance) and the live per-connection reader that the
// `doctor` Storage section and the `doctor --posture` row consume.
pub use connection::{
    DURABILITY_CLASS_LOCAL_ONLY, ResolvedSynchronous, SynchronousLevel, SynchronousSource,
    live_synchronous, resolved_synchronous,
};
// v1.0.0 #3213 — process-private SQLCipher passphrase (file channel).
pub use connection::{
    ENV_DB_PASSPHRASE, passphrase_requested, refuse_at_rest_requested_without_sqlcipher,
    set_db_passphrase,
};
// v1.0.0 #1961 (R23/R7) — power-loss durability knob (`PRAGMA synchronous`).
pub use connection::{DEFAULT_DB_SYNCHRONOUS, ENV_DB_SYNCHRONOUS, db_synchronous};
// v0.7.0 refactor PR-1 (#793) — schema-pins SSOT. Re-export the
// test-facing helper so callers can use either
// `ai_memory::storage::current_schema_version_for_tests()` or the
// existing `ai_memory::db::current_schema_version_for_tests()` shim
// (via `pub use storage as db;` in `src/lib.rs`).
pub use lockout::count_private_rows_hidden_from;
pub use migrations::current_schema_version_for_tests;
// Pre-migration safety-snapshot infix accessor — lets coverage tests
// locate / name-assert the snapshot file without restamping the literal.
pub use migrations::pre_migration_backup_infix_for_tests;
pub use reflect::{
    DERIVED_REFUSAL_PREFIX, ReflectError, ReflectHookDecision, ReflectHooks, ReflectInput,
    ReflectOutcome, canonical_cbor_reflection_decorrelation_refused,
    canonical_cbor_reflection_depth_exceeded, reflect, reflect_with_hooks,
    reflect_with_hooks_derived, reflect_with_hooks_for_caller, validate_reflection_author,
    verify_derived_sources,
};
// `emit_reflection_depth_exceeded_audit` is `pub(crate)` — preserve
// the same visibility on the re-export so it remains reachable from
// `crate::db::emit_reflection_depth_exceeded_audit` (the original
// path) without widening the public surface. The current crate has
// no external callers (the path is only used internally by
// `reflect_with_hooks`); the re-export is retained for surface
// parity with pre-L0.5-3.
#[allow(unused_imports)]
pub(crate) use reflect::emit_reflection_depth_exceeded_audit;
#[cfg(feature = "sal")]
pub(crate) use reflect::{reflect_with_hooks_derived_internal, reflect_with_hooks_internal};

/// Insert with upsert on title+namespace. Returns the ID (existing or new).
///
/// Ultrareview #352: collapses the previous `INSERT`/`ON CONFLICT` +
/// separate `SELECT` into a single `INSERT ... RETURNING id`. Another
/// concurrent writer could otherwise slot in between the two statements
/// and the `SELECT` would return the wrong row id. `SQLite` 3.35+
/// supports `RETURNING`; it executes atomically within the `INSERT`.
mod returning_drain_10607;
/// v0.9.0 P0-1 (#1869) — FOLD maintenance verb: batch-apply the legacy
/// recall-touch ladders from unfolded `recall_observations` ledger rows.
///
/// With recall unconditionally pure (v1.0.0 #1953 removed the legacy
/// `AI_MEMORY_RECALL_TOUCH_SYNC` synchronous-touch opt-back-in), this
/// is the ONLY writer of recall-driven access state. Per unfolded
/// `(memory_id, n = COUNT(*), t_max = MAX(observed_at))` aggregate it
/// applies exactly the [`touch_many`] ladders, equivalence-exact:
///
/// * `access_count' = MIN(access_count + n, 1_000_000)`
/// * `last_accessed_at = MAX(last_accessed_at, t_max)`
/// * `expires_at = MAX(expires_at, t_max + window)` per tier (floor
///   extension anchored on the LAST observation, which is what the
///   legacy per-recall MAX chain converged to; `long` / NULL-expiry
///   rows untouched)
/// * when `AI_MEMORY_CONFIDENCE_DECAY=1`, the confidence-decay stamp
///   ([`crate::confidence::decay::apply_decay_touch`]) moves off the
///   recall path onto the fold
///
/// Consumed ledger rows are marked `folded = 1` in the same
/// transaction. Rows pre-marked `folded = 1` at write time (the v77
/// migration's one-time backfill of pre-existing sync-touched rows —
/// see the migration doc comment; the runtime sync-touch opt-back-in
/// that used to also pre-mark rows was removed at v1.0.0) are never
/// re-applied, so those historical rows cannot double-count.
///
/// Chunked: at most [`FOLD_CHUNK_MEMORIES`] distinct memories' worth
/// of ledger rows per `BEGIN IMMEDIATE` transaction, looping until
/// drained, with a zero-work early return (no transaction when no
/// unfolded rows exist) so the writer mutex is never held for an
/// unbounded batch. Idempotent: a second fold over the same ledger is
/// a no-op (returns 0).
///
/// Returns the number of distinct memories folded.
///
/// # Errors
///
/// Returns the underlying `rusqlite` error on SQL failure; the
/// in-flight chunk rolls back (no partial fold survives).
pub use fold_accesses::fold_recall_accesses;

pub use lifecycle_write::set_lifecycle_state;

mod pending_replay_recheck_4419;
#[cfg(feature = "sal-postgres")]
pub(crate) use pending_replay_recheck_4419::PENDING_ACTION_REFUSED_STALE_ADMISSION_EVENT;
mod pubkey_history;
pub(crate) use pubkey_history::SQL_COUNT_MEMORY_BY_NS_TITLE;
pub mod recovery_rebind;
use pubkey_history::bind_agent_pubkey_no_tx;
pub use pubkey_history::{
    AgentPubkeyVersion, AttestationPubkeyAt, agent_pubkey_at, agent_pubkey_for_attestation_at,
    agent_pubkey_versions, bind_agent_pubkey, bind_agent_pubkey_with_keypair,
    bind_agent_pubkey_with_signing_key, consume_pubkey_bind_challenge, issue_pubkey_bind_challenge,
    prove_possession_with_conn, reap_expired_pubkey_bind_challenges,
};
pub(crate) use pubkey_history::{
    LineageRebindStep, restore_lineage_bindings_no_tx, select_agent_pubkey_version_at,
    strip_unproven_agent_pubkey_binding, validate_agent_pubkey_transition_time,
};
#[cfg(feature = "sal-postgres")]
pub(crate) use pubkey_history::{
    downgrade_registration_attestation, select_agent_pubkey_versions_for_attestation,
};
pub use recovery_rebind::{
    RecoveryArm, RecoveryChecked, RecoveryOutcome, RecoveryRequest, execute_recovery_rebind,
    recovery_preconditions, verify_anchor_against_lineage, verify_anchor_against_verified_lineage,
};

mod succession_preconditions;
pub use succession_preconditions::{
    SuccessionChecked, append_revocation, append_revocation_checked, append_revocation_in_tx,
    append_succession, append_succession_checked, append_succession_in_tx,
    succession_preconditions, succession_preconditions_in_tx,
};

// ── Phase 3B decomposed submodules (<= 1,000 LOC each) ──
mod agents_auth;
mod archive_purge_export;
mod archive_restore;
mod archive_undo;
mod consolidate;
mod contradiction_candidates;
mod crud_read;
mod embeddings_space;
mod embeddings_write;
mod entities;
mod federation_merge;
mod find_paths;
mod forget_erase;
mod forget_ops;
mod forget_query;
mod gc_stats;
mod governance_enforce;
mod identity_lineage;
mod insert_core;
mod insert_sql;
mod kg_query;
mod lineage_rewind;
mod link_validate;
mod links;
mod list_search;
mod namespace_standards;
mod pending_actions;
mod pending_execute;
mod proactive_conflict;
mod recall;
mod recall_hybrid;
mod recall_hybrid_stages;
mod recall_hybrid_telemetry;
mod row_decode;
mod sync_health;
mod taxonomy_fts;
mod tokens;
mod turn_capture;
mod update_delete;
mod visibility;

pub use agents_auth::{
    ATTESTED_WRITE_LEDGER_RETAIN_SECS, BindApiKeyOutcome, RevokeUnlessLastOutcome,
    SUCCESSION_ERR_NO_LINEAGE, SUCCESSION_ERR_NOT_HEAD, SUCCESSION_ERR_PUBLIC_ONLY, SubkeyCertRow,
    admit_attested_write, agent_id_for_api_key, agent_pubkey, bind_agent_api_key, get_agent,
    insert_subkey_cert, list_agent_api_keys, list_agents, list_subkey_certs, register_agent,
    revoke_agent_api_key, revoke_agent_api_key_unless_last, revoke_agent_pubkey,
    revoke_subkey_cert, subkey_is_revoked,
};
use agents_auth::{CTX_DECODE_RECOVERY_PUBKEY, lineage_witness_event_type};
pub(crate) use archive_purge_export::export_link_from_row;
use archive_purge_export::{SQL_DELETE_ARCHIVED_BY_ID, archive_row_readable};
pub use archive_purge_export::{
    archive_stats, archive_stats_scoped, count_archive_purge_candidates, export_all,
    export_excluded_counts, export_links, purge_archive, purge_archive_for_caller,
    purge_archive_scoped,
};
use archive_restore::{
    RestoreTombstoneGate, load_archived_as_memory, restore_archived_impl, restored_cid_stamp,
};
pub use archive_restore::{
    list_archived, list_archived_scoped, restore_archived,
    restore_archived_authorized_unless_tombstoned, restore_archived_for_caller,
    restore_archived_unless_tombstoned,
};
#[cfg(any(test, feature = "sal"))]
pub(crate) use archive_undo::caller_may_mutate_live_row;
use archive_undo::restore_links_for_memory;
#[cfg(feature = "sal")]
pub use archive_undo::undo_in_place_edit;
pub use archive_undo::{archive_links_for_memory, archive_memory_for_caller, delete_archive_first};
pub(crate) use archive_undo::{archive_memory_insert_only, archive_memory_no_tx};
pub use consolidate::{CONSOLIDATION_SOURCE, consolidate, consolidate_with_expected_versions};
#[cfg(test)]
use contradiction_candidates::CONTRADICTION_TITLE_JACCARD_FLOOR;
use contradiction_candidates::{contradiction_title_jaccard, contradiction_title_tokens};
pub use contradiction_candidates::{find_contradictions, find_synthesis_candidates};
pub use crud_read::{
    FOLD_CHUNK_MEMORIES, InvalidTransition, VersionConflict, consolidate_source_hidden, get,
    get_any, get_by_prefix, get_many, list_quarantined, list_quarantined_by_state,
    operator_dequarantine, resolve_id, touch, touch_many,
};
pub use embeddings_space::{
    REOWN_ALL_NAMESPACES_TOKEN, REOWN_REPORT_MAX_CHANGES, ReownChange, ReownReport, ReownSelect,
    adopt_legacy_embedding_space, count_embedded_memories, distinct_embedding_dims,
    distinct_embedding_spaces, embedding_coverage, embedding_space_boot_maintenance,
    get_all_embeddings, reown, reown_audit_payload, reown_plan_push, set_embeddings_batch_reembed,
    stamp_embedding_space_attested,
};
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) use embeddings_write::resolve_embeddable_content;
pub use embeddings_write::{
    EmbeddableScan, EmbeddingDimMismatch, SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED,
    StampOnlyReport, dim_violations, get_embedding, get_embedding_with_space, get_embeddings_many,
    get_memory_texts_batch, get_unembedded_ids, get_unembedded_ids_batch,
    get_unembedded_ids_batch_after, get_unembedded_ids_batch_after_amortised,
    get_unembedded_ids_batch_amortised, namespace_embedding_dim,
    reject_unattributed_embedding_space, set_embedding, set_embeddings_batch,
};
use embeddings_write::{SQL_UPDATE_EMBEDDING_NULL_DIM, SQL_UPDATE_EMBEDDING_WITH_DIM};
pub use entities::{
    KG_TIMELINE_DEFAULT_LIMIT, KG_TIMELINE_MAX_LIMIT, entity_get_by_alias, entity_register,
    entity_register_as, kg_timeline,
};
use federation_merge::overwrite_full_row_by_id;
pub use federation_merge::{
    archived_namespace_by_id, insert_if_newer_outcome, merge_inbound, namespace_by_id,
};
use find_paths::list_entity_aliases;
pub use find_paths::{
    FIND_PATHS_DEFAULT_DEPTH, FIND_PATHS_DEFAULT_LIMIT, FIND_PATHS_MAX_DEPTH, FIND_PATHS_MAX_LIMIT,
    FIND_PATHS_MAX_PREFIXES, FindPathsTraversal, TraversalBudgetExceeded,
    build_undirected_adjacency, find_paths, find_paths_budget_exceeded_message,
};
use forget_erase::tombstone_and_erase;
pub use forget_erase::{
    CRYPTO_ERASE_ACTOR_DELETE, CRYPTO_ERASE_ACTOR_FORGET, CRYPTO_ERASE_ACTOR_SUBSTRATE,
    ErasureKind, ForgetReceipt, ForgetReceiptVerdict, crypto_erase_and_attest,
    crypto_erase_record_envelope, crypto_erase_signable_bytes, emit_crypto_erase_attestation,
    evict_tombstone_and_erase, forget_scrub_cid_genesis, get_forget_tombstone, read_cid_genesis,
    verify_forget_receipt,
};
pub use forget_ops::{
    ForgetMatch, forget, forget_count_for_caller, forget_distinct_namespaces_for_caller,
    forget_for_caller, forget_matches, forget_matches_for_caller,
};
pub(crate) use forget_query::log_forget_tombstone_drop;
pub use forget_query::{
    FORGET_TOMBSTONE_DROP_MSG, FORGET_TOMBSTONE_TRACE_TARGET, forget_count,
    forget_distinct_namespaces, forget_tombstone_signable_bytes, forget_tombstone_signing_body,
    imported_row_diverges, memory_exists, memory_is_archived, memory_is_genuinely_archived,
    memory_is_tombstoned, strict_forget_tokens,
};
use forget_query::{
    SQL_COL_M_METADATA, forget_fts_query, forget_unstamped_victim_count,
    purge_and_tombstone_forget, sql_owner_predicate,
};
#[cfg(test)]
pub(crate) use gc_stats::namespace_corpus_bytes;
use gc_stats::{
    ARCHIVED_TOTAL_KEY, SQL_ARCHIVE_LIST_PROJECTION, archive_owner_mutation_clause,
    archive_owner_scope_clause,
};
pub(crate) use gc_stats::{SQL_GC_EXPIRED_WHERE, gc_for_caller};
pub use gc_stats::{auto_purge_archive, gc, gc_if_needed, size_gc, stats};
pub(crate) use governance_enforce::namespace_owner;
pub use governance_enforce::{
    enforce_governance, is_registered_agent, resolve_governance_policy,
    resolve_skill_promotion_min_depth,
};
use governance_enforce::{evaluate_level, ungoverned_namespace_decision};
pub use identity_lineage::{
    append_lineage_record, append_lineage_record_in_tx, append_recovery, current_authoritative_key,
    enroll_lineage, lineage_head, lineage_witness_hashes, prepare_recovery_challenge, read_lineage,
    verify_agent_lineage, verify_agent_lineage_with_policy,
};
pub use insert_core::{ConflictError, ConflictMode};
use insert_core::{ERR_DEDUP_QUERY, ERR_TX_BEGIN, idempotent_err, insert_inner, tx_commit_failed};
use insert_sql::{
    INSERT_UPSERT_SQL, emit_federation_newer_wins_supersede_leaf_if_enabled,
    emit_upsert_supersede_leaf_if_enabled,
};
pub use insert_sql::{
    InsertConflictArm, insert_as, insert_imported, insert_imported_no_overwrite,
    insert_no_overwrite, insert_no_overwrite_as, insert_restore_same_id,
};
pub use kg_query::{
    InvalidateResult, KG_QUERY_DEFAULT_LIMIT, KG_QUERY_MAX_LIMIT, KG_QUERY_MAX_SUPPORTED_DEPTH,
    invalidate_link, invalidate_link_resigned, kg_query,
};
pub use lineage_rewind::{
    CONTAMINATION_METADATA_KEY, ContaminationStampReport, LINEAGE_CYCLE_CHECK_MAX_DEPTH,
    LINEAGE_MAX_DEPTH, SwarmRewindCost, SwarmRewindReport, lineage_ancestors, lineage_descendants,
    propagated_trust_tier, stamp_contaminated_descendants, swarm_rewind,
    swarm_rewind_with_auto_freeze, transitive_suspects,
};
use lineage_rewind::{ContaminateOutcome, SELECT_LIFECYCLE_META_BY_ID_SQL, contaminate_row};
pub(crate) use lineage_rewind::{
    SWARM_REWIND_MARKER_KEY, SWARM_REWIND_ROUTINES_FROZEN_KEY, SWARM_REWIND_TARGET_KIND_KEY,
    stamp_contaminated_descendants_as, swarm_rewind_audit_payload,
};
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) use link_validate::evaluate_link_permission;
pub use link_validate::validate_link_pre_create;
pub(crate) use link_validate::{StoredMemoryCid, read_memory_cid, read_memory_cid_presence};
pub use links::{
    LinkClaimWindow, LinkVerifyRecord, create_link, create_link_inbound, create_link_signed,
    create_link_signed_with_window, delete_link, get_link_for_verify, get_links,
    strongest_attest_level_for_source,
};
use list_search::{EFFECTIVE_CONFIDENCE_SQL, created_at_instant_window, hierarchy_in_clause};
#[cfg(test)]
use list_search::{
    HIERARCHY_CACHE_MAX, hierarchy_cache, hierarchy_cache_clear_for_tests, memories_by_kind,
};
pub use list_search::{
    build_list_query, list, list_by_source_uri, list_filtered, proximity_boost, search,
    search_with_source_uri,
};
#[cfg(test)]
use namespace_standards::auto_detect_parent;
pub(crate) use namespace_standards::build_namespace_governance_chain;
pub use namespace_standards::{
    build_namespace_chain, clear_namespace_standard, get_namespace_meta_entry,
    get_namespace_parent, get_namespace_standard, namespace_standard_binding,
    set_namespace_standard,
};
pub use pending_actions::{
    ApproveOutcome, ApprovePrecondition, ApproveSurface, ApproverEligibility, RejectOutcome,
    approve_with_approver_type, approve_with_approver_type_gated, decide_pending_action,
    get_pending_action, list_pending_actions, queue_pending_action, reject_with_approver_type,
    upsert_pending_action,
};
pub(crate) use pending_actions::{PENDING_ACTION_APPROVED_EVENT, verify_payload_agent_id};
use pending_actions::{emit_pending_action_event, evaluate_approver_eligibility};
use pending_execute::execute_pending_effect;
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) use pending_execute::prepare_pending_store_memory;
pub use pending_execute::{
    ExecuteArm, ExecuteOwnerGate, execute_pending_action, execute_pending_action_gated,
    reflect_input_from_pending,
};
pub use proactive_conflict::{
    PROACTIVE_CONFLICT_CONTENT_JACCARD_FLOOR, PROACTIVE_CONFLICT_INDEX_K,
    PROACTIVE_CONFLICT_SCAN_LIMIT, PROACTIVE_CONFLICT_SIM_THRESHOLD, PROACTIVE_CONFLICT_TOP_K,
    ProactiveConflict, check_duplicate_with_text, proactive_conflict_check,
    proactive_conflict_check_candidates, proactive_conflict_check_with_index,
};
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) use recall::{build_promotion_clone, validate_promotion_target};
pub use recall::{find_by_title_namespace, next_versioned_title, promote_to_namespace, recall};
use recall::{same_id_hidden_row_under_key, title_slot_holder};
pub use recall_hybrid::{recall_hybrid, recall_hybrid_precomputed_hnsw};
pub use recall_hybrid_stages::vector_recall_allowlist_ids;
use recall_hybrid_stages::{fts_keyword_phase, prepare_hybrid_query, semantic_phase};
pub use recall_hybrid_telemetry::{
    recall_hybrid_with_telemetry, recall_hybrid_with_telemetry_precomputed_hnsw,
};
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) use row_decode::{
    DecryptFailurePolicy, UNDECRYPTABLE_ROW_SKIPPED_MSG, UNDECRYPTABLE_ROW_TRACE_TARGET,
};
pub use row_decode::{ENV_STRICT_DECRYPT_READS, insert, strict_decrypt_reads_enabled};
pub(crate) use row_decode::{
    EnvelopeColumn, extract_kind_provenance, extract_mentioned_entity_id,
    malformed_envelope_detail, memory_agent_id, read_envelope_column, row_to_memory,
    row_to_memory_scan, seal_content_guarded,
};
use row_decode::{
    memory_row_columns, metadata_agent_id_slot, reconcile_envelope_owner, seal_content_for_upsert,
    undecryptable_row_error,
};
pub use sync_health::{
    SYNC_STATE_NO_PULL_CURSOR, checkpoint, fts_integrity_check, fts_probe, health_check,
    memories_updated_since, memories_updated_since_counted, memories_updated_since_cursor_counted,
    ping, sync_peer_record_contact, sync_state_last_pushed, sync_state_load, sync_state_merge,
    sync_state_merge_authorized, sync_state_observe, sync_state_record_push,
};
pub use taxonomy_fts::{
    ARCHIVE_DEFAULT_PAGE_LIMIT, DUPLICATE_THRESHOLD_DEFAULT, DUPLICATE_THRESHOLD_MIN,
    LIST_DEFAULT_CAP, LIST_FALLBACK_LIMIT, LIST_MAX_LIMIT, MAX_FTS_OR_TERMS,
    PENDING_DEFAULT_PAGE_LIMIT, TAXONOMY_DEFAULT_LIMIT, TAXONOMY_MAX_LIMIT, canonical_content_hash,
    check_duplicate, fold_taxonomy_groups, get_taxonomy, list_namespaces, set_row_metadata,
};
use taxonomy_fts::{sanitize_fts_query, strip_invisible};
use tokens::apply_proximity_boost;
pub use tokens::{
    BudgetOutcome, SOFT_LOSER_SCORE_FACTOR, apply_token_budget, count_memory_tokens,
    count_tokens_cl100k, estimate_memory_tokens, recall_with_telemetry, soft_loser_penalty,
    warm_token_counter,
};
#[cfg(any(test, feature = "sal"))]
pub(crate) use turn_capture::ERR_MEMORY_INSERT;
use turn_capture::insert_with_conflict_inner;
pub use turn_capture::{
    capture_turn_idempotent, capture_turn_idempotent_auto, recover_turn_idempotent,
};
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) use update_delete::namespace_standard_severed_signable_bytes;
pub(crate) use update_delete::sever_namespace_standards;
pub use update_delete::{
    SupersedeResult, archive_memory, canonical_contradiction_pair, conserve_contradiction, delete,
    reverse_conserve_contradiction, update, update_with_archive_on_supersede,
    update_with_expected_version,
};
#[cfg(test)]
use visibility::emit_why_trace_signal;
pub use visibility::{
    REQUIRE_IMMUTABLE_AUTHORSHIP_ENV, consult_authorship_immutable_gate, consult_why_trace_gate,
    consult_why_trace_gate_inbound, require_immutable_authorship_enabled,
};
pub(crate) use visibility::{
    VisibilityPrefixes, compute_visibility_prefixes, escape_like_pattern, visibility_clause,
};
use visibility::{archived_source_clause, is_archived_source, is_visible};

#[cfg(test)]
mod forensic_ident_namespace_3774_tests;
#[cfg(test)]
mod governance_read_fault_4043_tests;
#[cfg(test)]
mod lifecycle_erasure_tests;
#[cfg(test)]
mod mod_tests;
#[cfg(all(test, unix))]
mod snapshot_dir_sync_10214_tests;
#[cfg(all(test, unix))]
mod snapshot_mode_8679_tests;
#[cfg(all(test, unix))]
mod snapshot_nofollow_8950_r1_tests;
#[cfg(test)]
mod snapshot_nofollow_8950_tests;
#[cfg(test)]
use mod_tests as tests;
#[cfg(test)]
pub(crate) mod txn_immediate_5084_tests;
