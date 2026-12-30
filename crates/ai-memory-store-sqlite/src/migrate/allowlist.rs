// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

/// #9946 — Tables copied by [`migrate`]. Ratcheted together with
/// [`MIGRATE_OMITTED_TABLES_ALLOWLIST`] by `migrate_table_coverage_ratchet_9946`
/// so no new durable table can be silently omitted from cross-backend migration.
pub const MIGRATE_COPIED_TABLES: &[&str] = &["memories", "memory_links", "archived_memories"];

/// Shared reason text for SQLite FTS5 internal shadow tables in
/// [`MIGRATE_OMITTED_TABLES_ALLOWLIST`].
pub(super) const FTS5_SHADOW_REASON: &str = "SQLite FTS5 internal shadow table";
pub use crate::store::sal_sql_consts::{TABLE_ATTESTED_WRITE_LEDGER, TABLE_PENDING_ACTIONS};

/// #9946 — Explicit allowlist of store tables NOT copied by [`migrate`], each
/// with its architectural reason or open tracking issue. Every table present in
/// an initialized SQLite or PostgreSQL store must appear in either
/// [`MIGRATE_COPIED_TABLES`] or this list.
pub const MIGRATE_OMITTED_TABLES_ALLOWLIST: &[(&str, &str)] = &[
    // Derived / internal / schema-bookkeeping tables (rebuilt or owned by destination).
    (
        crate::models::field_names::SCHEMA_VERSION,
        "destination bootstrap schema migration ledger",
    ),
    (
        "memories_fts",
        "SQLite FTS5 virtual table derived from memories",
    ),
    ("memories_fts_data", FTS5_SHADOW_REASON),
    ("memories_fts_idx", FTS5_SHADOW_REASON),
    ("memories_fts_content", FTS5_SHADOW_REASON),
    ("memories_fts_docsize", FTS5_SHADOW_REASON),
    ("memories_fts_config", FTS5_SHADOW_REASON),
    ("embed_skip", "node-local embedder skip cache"),
    (
        "lineage_integrity_watermark",
        "destination-local lineage regression high-water mark",
    ),
    (
        "confidence_shadow_observations",
        "node-local confidence shadow calibration telemetry",
    ),
    (
        "recall_observations",
        "node-local recall observation telemetry",
    ),
    (
        "token_cost_counters",
        "node-local daily token cost counters",
    ),
    (
        "kg_projection_outbox",
        "node-local async KG projection queue",
    ),
    (
        "signed_events_dlq",
        "transient node-local signed-event dead-letter queue",
    ),
    (
        "federation_push_dlq",
        "transient node-local federation push dead-letter queue",
    ),
    (
        crate::models::field_names::SUBSCRIPTION_EVENTS,
        "transient node-local subscription delivery queue",
    ),
    (
        "subscription_dlq",
        "transient node-local subscription dead-letter queue",
    ),
    ("sync_state", "node-local federation peer sync watermarks"),
    (
        "sync_peer_contact",
        "node-local federation peer contact bookkeeping",
    ),
    (
        "agent_pubkey_challenges",
        "short-lived bind-challenge nonces",
    ),
    ("leases", "ephemeral distributed lease locks"),
    ("signals", "transient agent-to-agent signals"),
    (
        TABLE_ATTESTED_WRITE_LEDGER,
        "node-local attested-write replay idempotency ledger",
    ),
    ("audit_log", "legacy node-local audit log"),
    (
        "agent_api_keys",
        "node-local authentication credentials; never copied implicitly",
    ),
    (
        "federation_nonce_cache",
        "ephemeral node-local federation replay-nonce cache",
    ),
    (
        "transcript_line_dedup",
        "node-local transcript line deduplication cache",
    ),
    (
        "action_transition_nonces",
        "ephemeral node-local pending-action transition replay nonces",
    ),
    (
        "federation_nonce_claims",
        "ephemeral node-local federation inbound replay-protection nonce claims",
    ),
    (
        "notify_dedup",
        "transient node-local notification deduplication window",
    ),
    (
        "row_attestations",
        "store-bound row attestation ledger; destination re-seals under its own trust anchor",
    ),
    (
        "sync_pull_seq",
        "node-local federation pull cursor watermark",
    ),
    (
        "sync_seq_counter",
        "node-local monotonic federation sync sequence counter",
    ),
    // Durable tables tracked in open migration / portability issues (never silently forgotten).
    (
        "a2a_tasks",
        "tracked in #10036: A2A task coordination records",
    ),
    (
        "a2a_task_memories",
        "tracked in #10036: A2A task-to-memory association rows",
    ),
    (
        "a2a_delivery_events",
        "v110 #10813: content-free append-only A2A SSE delivery event log",
    ),
    (
        "a2a_delivery_meta",
        "v111 #10813: bounded-retention watermark for A2A SSE delivery replay",
    ),
    (
        "memory_payloads",
        "v112 #10765/#10806 (CV-B2): 1:1 binary/structured payload BLOB sidecar for memories",
    ),
    (
        "sovereign_clearance_grants",
        "v112 #10765/#10806 (CV-B5): append-only dual-operator sovereign downgrade grants",
    ),
    (
        "sovereign_clearance_consumptions",
        "v112 #10765/#10806 (CV-B5): single-use sovereign clearance grant consumption ledger",
    ),
    (
        "skill_outcomes",
        "v112 #10765/#10806 (CV-B6): append-only signed skill outcome evidence rows",
    ),
    (
        "archived_memory_links",
        "tracked in #10392: archive link snapshots",
    ),
    (
        "namespace_meta",
        "tracked in #9931 and #9920: per-namespace governance standard bindings",
    ),
    (
        crate::storage::schema_integrity::TABLE_GOVERNANCE_RULES,
        "tracked in #9920: governance rule definitions",
    ),
    (
        TABLE_PENDING_ACTIONS,
        "tracked in #9920: pending governance approval queue",
    ),
    (
        crate::storage::schema_integrity::TABLE_SIGNED_EVENTS,
        "tracked in #9920 and #9934: signed tamper-evident audit chain",
    ),
    (
        "forget_tombstones",
        "tracked in #9049: erasure tombstones preventing resurrection on sync/import",
    ),
    (
        "memory_revisions",
        "tracked in #10036 and #9920: append-only memory revision spine",
    ),
    (
        crate::storage::schema_integrity::TABLE_AGENT_LINEAGE,
        "tracked in #10036 and #9920: agent key-succession lineage chain",
    ),
    (
        "agent_pubkey_history",
        "tracked in #10036 and #9920: historical agent public-key bindings",
    ),
    (
        "agent_subkey_certs",
        "tracked in #10036 and #9920: delegated agent subkey certificates",
    ),
    (
        "model_attestations",
        "tracked in #10036 and #9920: signed model attestation records",
    ),
    (
        "agent_quotas",
        "tracked in #10036: per-agent/namespace quota configurations",
    ),
    (
        "subscriptions",
        "tracked in #10036: registered memory event subscriptions",
    ),
    (
        "entity_aliases",
        "tracked in #10036 and #8908: entity canonical-name alias table",
    ),
    (
        crate::models::field_names::MEMORY_TRANSCRIPTS,
        "tracked in #10036: conversation transcript storage",
    ),
    (
        "memory_transcript_links",
        "tracked in #10036: links between memories and transcripts",
    ),
    ("actions", "tracked in #10036: workflow action DAG nodes"),
    (
        "action_edges",
        "tracked in #10036: workflow action DAG edges",
    ),
    (
        crate::models::layer_consts::LANE_CHECKPOINTS,
        "tracked in #10036 and #8908: workflow checkpoint records",
    ),
    (
        "routines",
        "tracked in #10036 and #8908: frozen routine definitions",
    ),
    (
        "routine_runs",
        "tracked in #10036 and #8908: routine execution history",
    ),
    (
        "offloaded_blobs",
        "tracked in #10036 and #8908: offloaded payload blobs",
    ),
    (
        "skills",
        "tracked in #10036: registered agent skill definitions",
    ),
    (
        "skill_resources",
        "tracked in #10036: skill auxiliary resource files",
    ),
    (
        "namespace_standards",
        "tracked in #9920 and #9931: namespace governance standard pointers",
    ),
];
