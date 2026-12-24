// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Attested table specifications for `row_attestations` (`FORMAT_VERSION = 2`
//! with backward-compatible `FORMAT_VERSION_V1 = 1` verification, `#10040` /
//! `S3-P0-4` / `#10830`).

use crate::models::field_names;

/// Logical column type: how a stored cell is canonicalized (C-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    /// UTF-8 text.
    Text,
    /// 64-bit integer.
    Int,
    /// IEEE-754 double (canonical by bit pattern).
    Real,
    /// Boolean stored as 0/1 (`SQLite`) or BOOLEAN (`PostgreSQL`).
    Bool,
    /// Opaque bytes.
    Blob,
    /// RFC 3339 timestamp, canonical UTC microseconds.
    Ts,
    /// JSON document, canonical sorted keys.
    Json,
    /// JSON array of tag strings, canonical sorted (E-4).
    Tags,
    /// Text represented by its SHA-256 (the memory content digest).
    Sha,
}

/// How a table's attestations are kept (C-8, E-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    /// Every attestation is kept; the per-row chain is contiguous.
    Append,
    /// Only the latest attestation per row key is kept (operational rows).
    Supersede,
}

/// One attested table: its columns (key columns included), key and policy.
#[derive(Debug)]
pub struct TableSpec {
    /// Table name.
    pub table: &'static str,
    /// Covered columns in canonical order with their logical type.
    pub cols: &'static [(&'static str, Ty)],
    /// Primary-key columns, in canonical order.
    pub key: &'static [&'static str],
    /// Column whose change makes an update a `transition`.
    pub transition: Option<&'static str>,
    /// Retention rule.
    pub retention: Retention,
    /// True when this table exists only on SQLite (e.g. `governance_rules`),
    /// so PostgreSQL skips it cleanly without treating its absence as drift.
    pub sqlite_only: bool,
}

impl TableSpec {
    /// The covered column list as bound into the preimage.
    #[must_use]
    pub fn covered(&self) -> String {
        self.cols
            .iter()
            .map(|(c, _)| *c)
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Index of `col` in [`Self::cols`].
    #[must_use]
    pub fn index_of(&self, col: &str) -> Option<usize> {
        self.cols.iter().position(|(c, _)| *c == col)
    }
}

use Retention::{Append, Supersede};
use Ty::{Blob, Bool, Int, Json, Real, Sha, Tags, Text, Ts};

const TABLE_NAMESPACE_META: &str = "namespace_meta";
const TABLE_PENDING_ACTIONS: &str = "pending_actions";
const TABLE_GOVERNANCE_RULES: &str = "governance_rules";

/// The original 14 attested tables under `FORMAT_VERSION = 1` (retained for
/// backward-compatible verification of v1 attestations and golden vectors).
pub const TABLES_V1: &[TableSpec] = &[
    TableSpec {
        table: "memories",
        cols: &[
            ("id", Text),
            ("tags", Tags),
            ("priority", Int),
            ("tier", Text),
            ("content", Sha),
            ("metadata", Json),
            (field_names::EXPIRES_AT, Ts),
            ("confidence", Real),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "entity_aliases",
        cols: &[
            ("entity_id", Text),
            ("alias", Text),
            (field_names::CREATED_AT, Ts),
        ],
        key: &["entity_id", "alias"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: TABLE_NAMESPACE_META,
        cols: &[
            ("namespace", Text),
            ("standard_id", Text),
            (field_names::UPDATED_AT, Ts),
            ("parent_namespace", Text),
        ],
        key: &["namespace"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: TABLE_PENDING_ACTIONS,
        cols: &[
            ("id", Text),
            ("action_type", Text),
            ("memory_id", Text),
            ("namespace", Text),
            ("payload", Json),
            ("requested_by", Text),
            ("requested_at", Ts),
            ("status", Text),
            ("decided_by", Text),
            ("decided_at", Ts),
            ("approvals", Json),
            ("default_timeout_seconds", Int),
            ("expired_at", Ts),
        ],
        key: &["id"],
        transition: Some("status"),
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: field_names::SUBSCRIPTIONS,
        cols: &[
            ("id", Text),
            ("url", Text),
            ("events", Text),
            (field_names::SECRET_HASH, Text),
            ("namespace_filter", Text),
            ("agent_filter", Text),
            ("created_by", Text),
            (field_names::CREATED_AT, Ts),
            ("last_dispatched_at", Ts),
            (field_names::DISPATCH_COUNT, Int),
            (field_names::FAILURE_COUNT, Int),
            ("event_types", Json),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: field_names::SUBSCRIPTION_EVENTS,
        cols: &[
            ("id", Int),
            ("subscription_id", Text),
            (field_names::CORRELATION_ID, Text),
            (field_names::EVENT_TYPE, Text),
            ("payload", Json),
            (field_names::DELIVERED_AT, Ts),
            ("delivery_status", Text),
        ],
        key: &["id"],
        transition: Some("delivery_status"),
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "subscription_dlq",
        cols: &[
            ("id", Int),
            ("subscription_id", Text),
            (field_names::CORRELATION_ID, Text),
            (field_names::EVENT_TYPE, Text),
            ("payload", Json),
            ("retry_count", Int),
            ("last_error", Text),
            ("first_failed_at", Ts),
            ("last_failed_at", Ts),
        ],
        key: &["id"],
        transition: None,
        retention: Supersede,
        sqlite_only: false,
    },
    TableSpec {
        table: field_names::MEMORY_TRANSCRIPTS,
        cols: &[
            ("id", Text),
            ("namespace", Text),
            (field_names::CREATED_AT, Ts),
            (field_names::EXPIRES_AT, Ts),
            ("compressed_size", Int),
            ("original_size", Int),
            ("zstd_level", Int),
            ("content_blob", Blob),
            ("archived_at", Ts),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "memory_transcript_links",
        cols: &[
            ("memory_id", Text),
            ("transcript_id", Text),
            ("span_start", Int),
            ("span_end", Int),
        ],
        key: &["memory_id", "transcript_id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "recall_observations",
        cols: &[
            ("recall_id", Text),
            ("memory_id", Text),
            ("retriever", Text),
            ("rank", Int),
            ("score", Real),
            ("consumed", Bool),
            ("observed_at", Ts),
            (field_names::CONSUMED_AT, Ts),
            ("consumed_by_memory_id", Text),
            ("folded", Bool),
            ("agent_id", Text),
            ("namespace", Text),
        ],
        key: &["recall_id", "memory_id"],
        transition: None,
        retention: Supersede,
        sqlite_only: false,
    },
    TableSpec {
        table: "actions",
        cols: &[
            ("id", Text),
            ("namespace", Text),
            ("kind", Text),
            ("state", Text),
            ("title", Text),
            ("payload", Json),
            ("priority", Int),
            ("agent_id", Text),
            ("claimed_by", Text),
            ("vector_clock", Json),
            ("metadata", Json),
            (field_names::CREATED_AT, Int),
            (field_names::UPDATED_AT, Int),
        ],
        key: &["id"],
        transition: Some("state"),
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "action_edges",
        cols: &[
            (field_names::COL_FROM_ACTION, Text),
            ("to_action", Text),
            ("edge_type", Text),
            (field_names::CREATED_AT, Int),
        ],
        key: &[field_names::COL_FROM_ACTION, "to_action", "edge_type"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "leases",
        cols: &[
            ("action_id", Text),
            ("holder", Text),
            ("acquired_at", Int),
            (field_names::EXPIRES_AT, Int),
            ("heartbeat_at", Int),
        ],
        key: &["action_id"],
        transition: None,
        retention: Supersede,
        sqlite_only: false,
    },
    TableSpec {
        table: "routine_runs",
        cols: &[
            ("id", Text),
            (field_names::COL_ROUTINE_ID, Text),
            ("namespace", Text),
            ("arguments", Json),
            ("state", Text),
            (field_names::CREATED_ACTION_IDS, Json),
            ("started_at", Int),
            ("finished_at", Int),
            ("error", Text),
            ("metadata", Json),
        ],
        key: &["id"],
        transition: Some("state"),
        retention: Append,
        sqlite_only: false,
    },
];

/// All 24 attested tables under `FORMAT_VERSION = 2` (`S3-P0-4` / `#10830`):
/// the 14 original tables (with `memories` expanded to cover `lifecycle_state`
/// + 12 additional security/provenance columns) plus the 10 previously
/// uncovered security/integrity tables (`memory_links`, `agent_api_keys`,
/// `offloaded_blobs`, `governance_rules`, `agent_quotas`,
/// `agent_pubkey_history`, `agent_subkey_certs`, `forget_tombstones`,
/// `archived_memories`, `archived_memory_links`).
pub const TABLES: &[TableSpec] = &[
    TableSpec {
        table: "memories",
        cols: &[
            ("id", Text),
            ("tags", Tags),
            ("priority", Int),
            ("tier", Text),
            ("content", Sha),
            // NOTICE 4a: scope rides in `metadata.scope`.
            ("metadata", Json),
            (field_names::EXPIRES_AT, Ts),
            ("confidence", Real),
            // S3-P0-4 (#10830, FORMAT_VERSION=2): lifecycle_state + 12 security/provenance columns.
            ("lifecycle_state", Text),
            ("namespace", Text),
            ("title", Text),
            ("source", Text),
            ("memory_kind", Text),
            ("kind_provenance", Text),
            (field_names::VALID_FROM, Text),
            (field_names::VALID_UNTIL, Text),
            ("cid", Text),
            ("cid_genesis", Blob),
            ("encrypted_envelope", Blob),
            ("version", Int),
            ("reflection_depth", Int),
        ],
        key: &["id"],
        transition: Some("lifecycle_state"),
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "entity_aliases",
        cols: &[
            ("entity_id", Text),
            ("alias", Text),
            (field_names::CREATED_AT, Ts),
        ],
        key: &["entity_id", "alias"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: TABLE_NAMESPACE_META,
        cols: &[
            ("namespace", Text),
            ("standard_id", Text),
            (field_names::UPDATED_AT, Ts),
            ("parent_namespace", Text),
        ],
        key: &["namespace"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: TABLE_PENDING_ACTIONS,
        cols: &[
            ("id", Text),
            ("action_type", Text),
            ("memory_id", Text),
            ("namespace", Text),
            ("payload", Json),
            ("requested_by", Text),
            ("requested_at", Ts),
            ("status", Text),
            ("decided_by", Text),
            ("decided_at", Ts),
            ("approvals", Json),
            ("default_timeout_seconds", Int),
            ("expired_at", Ts),
        ],
        key: &["id"],
        transition: Some("status"),
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: field_names::SUBSCRIPTIONS,
        cols: &[
            ("id", Text),
            ("url", Text),
            ("events", Text),
            (field_names::SECRET_HASH, Text),
            ("namespace_filter", Text),
            ("agent_filter", Text),
            ("created_by", Text),
            (field_names::CREATED_AT, Ts),
            ("last_dispatched_at", Ts),
            (field_names::DISPATCH_COUNT, Int),
            (field_names::FAILURE_COUNT, Int),
            ("event_types", Json),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: field_names::SUBSCRIPTION_EVENTS,
        cols: &[
            ("id", Int),
            ("subscription_id", Text),
            (field_names::CORRELATION_ID, Text),
            (field_names::EVENT_TYPE, Text),
            ("payload", Json),
            (field_names::DELIVERED_AT, Ts),
            ("delivery_status", Text),
        ],
        key: &["id"],
        transition: Some("delivery_status"),
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "subscription_dlq",
        cols: &[
            ("id", Int),
            ("subscription_id", Text),
            (field_names::CORRELATION_ID, Text),
            (field_names::EVENT_TYPE, Text),
            ("payload", Json),
            ("retry_count", Int),
            ("last_error", Text),
            ("first_failed_at", Ts),
            ("last_failed_at", Ts),
        ],
        key: &["id"],
        transition: None,
        retention: Supersede,
        sqlite_only: false,
    },
    TableSpec {
        table: field_names::MEMORY_TRANSCRIPTS,
        cols: &[
            ("id", Text),
            ("namespace", Text),
            (field_names::CREATED_AT, Ts),
            (field_names::EXPIRES_AT, Ts),
            ("compressed_size", Int),
            ("original_size", Int),
            ("zstd_level", Int),
            ("content_blob", Blob),
            ("archived_at", Ts),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "memory_transcript_links",
        cols: &[
            ("memory_id", Text),
            ("transcript_id", Text),
            ("span_start", Int),
            ("span_end", Int),
        ],
        key: &["memory_id", "transcript_id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "recall_observations",
        cols: &[
            ("recall_id", Text),
            ("memory_id", Text),
            ("retriever", Text),
            ("rank", Int),
            ("score", Real),
            ("consumed", Bool),
            ("observed_at", Ts),
            (field_names::CONSUMED_AT, Ts),
            ("consumed_by_memory_id", Text),
            ("folded", Bool),
            ("agent_id", Text),
            ("namespace", Text),
        ],
        key: &["recall_id", "memory_id"],
        transition: None,
        retention: Supersede,
        sqlite_only: false,
    },
    TableSpec {
        table: "actions",
        cols: &[
            ("id", Text),
            ("namespace", Text),
            ("kind", Text),
            ("state", Text),
            ("title", Text),
            ("payload", Json),
            ("priority", Int),
            ("agent_id", Text),
            ("claimed_by", Text),
            ("vector_clock", Json),
            ("metadata", Json),
            (field_names::CREATED_AT, Int),
            (field_names::UPDATED_AT, Int),
        ],
        key: &["id"],
        transition: Some("state"),
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "action_edges",
        cols: &[
            (field_names::COL_FROM_ACTION, Text),
            ("to_action", Text),
            ("edge_type", Text),
            (field_names::CREATED_AT, Int),
        ],
        key: &[field_names::COL_FROM_ACTION, "to_action", "edge_type"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "leases",
        cols: &[
            ("action_id", Text),
            ("holder", Text),
            ("acquired_at", Int),
            (field_names::EXPIRES_AT, Int),
            ("heartbeat_at", Int),
        ],
        key: &["action_id"],
        transition: None,
        retention: Supersede,
        sqlite_only: false,
    },
    TableSpec {
        table: "routine_runs",
        cols: &[
            ("id", Text),
            (field_names::COL_ROUTINE_ID, Text),
            ("namespace", Text),
            ("arguments", Json),
            ("state", Text),
            (field_names::CREATED_ACTION_IDS, Json),
            ("started_at", Int),
            ("finished_at", Int),
            ("error", Text),
            ("metadata", Json),
        ],
        key: &["id"],
        transition: Some("state"),
        retention: Append,
        sqlite_only: false,
    },
    // --- S3-P0-4 (#10830, FORMAT_VERSION=2): 10 previously uncovered tables ---
    TableSpec {
        table: "memory_links",
        cols: &[
            ("source_id", Text),
            ("target_id", Text),
            ("relation", Text),
            (field_names::CREATED_AT, Ts),
            (field_names::VALID_FROM, Ts),
            (field_names::VALID_UNTIL, Ts),
            (field_names::OBSERVED_BY, Text),
            ("signature", Blob),
            (field_names::ATTEST_LEVEL, Text),
            ("source_cid", Text),
            ("target_cid", Text),
        ],
        key: &["source_id", "target_id", "relation"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "agent_api_keys",
        cols: &[
            ("token_sha256", Text),
            ("agent_id", Text),
            ("bound_at", Text),
        ],
        key: &["token_sha256"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "offloaded_blobs",
        cols: &[
            ("ref_id", Text),
            ("namespace", Text),
            ("content_zstd", Blob),
            ("content_sha256", Text),
            ("stored_at", Int),
            ("ttl_seconds", Int),
            ("agent_id", Text),
            ("signature_b64", Text),
        ],
        key: &["ref_id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: TABLE_GOVERNANCE_RULES,
        cols: &[
            ("id", Text),
            ("kind", Text),
            ("matcher", Text),
            ("severity", Text),
            ("reason", Text),
            ("namespace", Text),
            ("created_by", Text),
            (field_names::CREATED_AT, Int),
            ("enabled", Bool),
            ("signature", Blob),
            (field_names::ATTEST_LEVEL, Text),
        ],
        key: &["id"],
        transition: Some("enabled"),
        retention: Append,
        sqlite_only: true,
    },
    TableSpec {
        table: "agent_quotas",
        cols: &[
            ("agent_id", Text),
            ("namespace", Text),
            ("max_memories_per_day", Int),
            ("max_storage_bytes", Int),
            ("max_links_per_day", Int),
            ("current_memories_today", Int),
            ("current_storage_bytes", Int),
            ("current_links_today", Int),
            ("day_started_at", Ts),
            (field_names::CREATED_AT, Ts),
            (field_names::UPDATED_AT, Ts),
        ],
        key: &["agent_id", "namespace"],
        transition: None,
        retention: Supersede,
        sqlite_only: false,
    },
    TableSpec {
        table: "agent_pubkey_history",
        cols: &[
            ("agent_id", Text),
            ("version", Int),
            ("pubkey_b64", Text),
            ("bind_authority", Text),
            ("proof_nonce", Text),
            ("bound_at", Text),
            ("superseded_at", Text),
        ],
        key: &["agent_id", "version"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "agent_subkey_certs",
        cols: &[
            ("id", Text),
            ("principal", Text),
            ("instance_key_id", Blob),
            ("model_version_ref", Blob),
            ("not_before", Text),
            ("not_after", Text),
            ("signature", Blob),
            ("cert_bytes", Blob),
            ("revoked", Bool),
            (field_names::CREATED_AT, Text),
        ],
        key: &["id"],
        transition: Some("revoked"),
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "forget_tombstones",
        cols: &[
            ("memory_id", Text),
            ("namespace", Text),
            ("forgotten_at", Text),
            ("agent_id", Text),
            ("signature", Blob),
        ],
        key: &["memory_id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "archived_memories",
        cols: &[
            ("id", Text),
            ("tier", Text),
            ("namespace", Text),
            ("title", Text),
            ("content", Sha),
            ("tags", Tags),
            ("priority", Int),
            ("confidence", Real),
            ("source", Text),
            ("archived_at", Ts),
            ("archive_reason", Text),
            ("metadata", Json),
            ("version", Int),
            ("lifecycle_state", Text),
            ("encrypted_envelope", Blob),
            ("cid", Text),
            ("cid_genesis", Blob),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "archived_memory_links",
        cols: &[
            ("source_id", Text),
            ("target_id", Text),
            ("relation", Text),
            (field_names::CREATED_AT, Ts),
            (field_names::VALID_FROM, Ts),
            (field_names::VALID_UNTIL, Ts),
            (field_names::OBSERVED_BY, Text),
            ("signature", Blob),
            (field_names::ATTEST_LEVEL, Text),
            ("archived_at", Ts),
            ("source_cid", Text),
            ("target_cid", Text),
        ],
        key: &["source_id", "target_id", "relation"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
];

/// The current (`FORMAT_VERSION = 2`) spec of `table`, if it is attested.
#[must_use]
pub fn spec_for(table: &str) -> Option<&'static TableSpec> {
    TABLES.iter().find(|s| s.table == table)
}

/// The `FORMAT_VERSION = 1` spec of `table`, if it existed under v1.
#[must_use]
pub fn v1_spec_for(table: &str) -> Option<&'static TableSpec> {
    TABLES_V1.iter().find(|s| s.table == table)
}

/// Every attested table present on PostgreSQL (excludes SQLite-only tables
/// such as `governance_rules`).
#[must_use]
pub fn tables_for_postgres() -> Vec<&'static TableSpec> {
    TABLES.iter().filter(|s| !s.sqlite_only).collect()
}
