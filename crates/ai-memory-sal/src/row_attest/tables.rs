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
#[derive(Debug, Clone, Copy)]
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

pub const TABLE_MEMORIES: &str = "memories";
pub const TABLE_NAMESPACE_META: &str = "namespace_meta";
const TABLE_PENDING_ACTIONS: &str = "pending_actions";
const TABLE_GOVERNANCE_RULES: &str = "governance_rules";
const TABLE_ENTITY_ALIASES: &str = "entity_aliases";
const TABLE_SUBSCRIPTION_DLQ: &str = "subscription_dlq";
pub const TABLE_MEMORY_TRANSCRIPT_LINKS: &str = "memory_transcript_links";
pub const TABLE_RECALL_OBSERVATIONS: &str = "recall_observations";
const TABLE_ACTION_EDGES: &str = "action_edges";
const TABLE_ROUTINE_RUNS: &str = "routine_runs";
pub const TABLE_MEMORY_LINKS: &str = "memory_links";
pub const TABLE_AGENT_QUOTAS: &str = "agent_quotas";
const TABLE_AGENT_PUBKEY_HISTORY: &str = "agent_pubkey_history";
pub const TABLE_FORGET_TOMBSTONES: &str = "forget_tombstones";
pub const TABLE_ARCHIVED_MEMORIES: &str = "archived_memories";

const COL_ACQUIRED_AT: &str = "acquired_at";
const COL_ARCHIVED_AT: &str = "archived_at";
const COL_CID_GENESIS: &str = "cid_genesis";
const COL_CONFIDENCE: &str = "confidence";
const COL_CONSUMED_BY_MEMORY_ID: &str = "consumed_by_memory_id";
const COL_CREATED_BY: &str = "created_by";
const COL_DECIDED_BY: &str = "decided_by";
const COL_DELIVERY_STATUS: &str = "delivery_status";
const COL_ENCRYPTED_ENVELOPE: &str = "encrypted_envelope";
const COL_FINISHED_AT: &str = "finished_at";
const COL_FORGOTTEN_AT: &str = "forgotten_at";
const COL_HEARTBEAT_AT: &str = "heartbeat_at";
const COL_KIND_PROVENANCE: &str = "kind_provenance";
const COL_LIFECYCLE_STATE: &str = field_names::LIFECYCLE_STATE;
const COL_NOT_BEFORE: &str = "not_before";
const COL_OBSERVED_AT: &str = "observed_at";
const COL_PUBKEY_B64: &str = "pubkey_b64";
const COL_SIGNATURE_B64: &str = "signature_b64";
const COL_SOURCE_CID: &str = "source_cid";
const COL_STARTED_AT: &str = "started_at";
const COL_SUBSCRIPTION_ID: &str = "subscription_id";
const COL_TARGET_CID: &str = "target_cid";
const COL_TOKEN_SHA256: &str = "token_sha256";
const COL_TRANSCRIPT_ID: &str = "transcript_id";
const COL_VECTOR_CLOCK: &str = "vector_clock";

const SPEC_MEMORIES_V1: TableSpec = TableSpec {
    table: TABLE_MEMORIES,
    cols: &[
        ("id", Text),
        ("tags", Tags),
        ("priority", Int),
        ("tier", Text),
        ("content", Sha),
        ("metadata", Json),
        (field_names::EXPIRES_AT, Ts),
        (COL_CONFIDENCE, Real),
    ],
    key: &["id"],
    transition: None,
    retention: Append,
    sqlite_only: false,
};

const SPEC_MEMORIES_V2: TableSpec = TableSpec {
    table: TABLE_MEMORIES,
    cols: &[
        ("id", Text),
        ("tags", Tags),
        ("priority", Int),
        ("tier", Text),
        ("content", Sha),
        // NOTICE 4a: scope rides in `metadata.scope`.
        ("metadata", Json),
        (field_names::EXPIRES_AT, Ts),
        (COL_CONFIDENCE, Real),
        // S3-P0-4 (#10830, FORMAT_VERSION=2): lifecycle_state + 12 security/provenance columns.
        (COL_LIFECYCLE_STATE, Text),
        ("namespace", Text),
        ("title", Text),
        ("source", Text),
        (field_names::MEMORY_KIND, Text),
        (COL_KIND_PROVENANCE, Text),
        (field_names::VALID_FROM, Text),
        (field_names::VALID_UNTIL, Text),
        ("cid", Text),
        (COL_CID_GENESIS, Blob),
        (COL_ENCRYPTED_ENVELOPE, Blob),
        ("version", Int),
        ("reflection_depth", Int),
    ],
    key: &["id"],
    transition: Some(COL_LIFECYCLE_STATE),
    retention: Append,
    sqlite_only: false,
};

const SPEC_ENTITY_ALIASES: TableSpec = TableSpec {
    table: TABLE_ENTITY_ALIASES,
    cols: &[
        ("entity_id", Text),
        ("alias", Text),
        (field_names::CREATED_AT, Ts),
    ],
    key: &["entity_id", "alias"],
    transition: None,
    retention: Append,
    sqlite_only: false,
};

const SPEC_NAMESPACE_META: TableSpec = TableSpec {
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
};

const SPEC_PENDING_ACTIONS: TableSpec = TableSpec {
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
        (COL_DECIDED_BY, Text),
        ("decided_at", Ts),
        ("approvals", Json),
        ("default_timeout_seconds", Int),
        ("expired_at", Ts),
    ],
    key: &["id"],
    transition: Some("status"),
    retention: Append,
    sqlite_only: false,
};

const SPEC_SUBSCRIPTIONS: TableSpec = TableSpec {
    table: field_names::SUBSCRIPTIONS,
    cols: &[
        ("id", Text),
        ("url", Text),
        ("events", Text),
        (field_names::SECRET_HASH, Text),
        ("namespace_filter", Text),
        ("agent_filter", Text),
        (COL_CREATED_BY, Text),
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
};

const SPEC_SUBSCRIPTION_EVENTS: TableSpec = TableSpec {
    table: field_names::SUBSCRIPTION_EVENTS,
    cols: &[
        ("id", Int),
        (COL_SUBSCRIPTION_ID, Text),
        (field_names::CORRELATION_ID, Text),
        (field_names::EVENT_TYPE, Text),
        ("payload", Json),
        (field_names::DELIVERED_AT, Ts),
        (COL_DELIVERY_STATUS, Text),
    ],
    key: &["id"],
    transition: Some(COL_DELIVERY_STATUS),
    retention: Append,
    sqlite_only: false,
};

const SPEC_SUBSCRIPTION_DLQ: TableSpec = TableSpec {
    table: TABLE_SUBSCRIPTION_DLQ,
    cols: &[
        ("id", Int),
        (COL_SUBSCRIPTION_ID, Text),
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
};

const SPEC_MEMORY_TRANSCRIPTS: TableSpec = TableSpec {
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
        (COL_ARCHIVED_AT, Ts),
    ],
    key: &["id"],
    transition: None,
    retention: Append,
    sqlite_only: false,
};

const SPEC_MEMORY_TRANSCRIPT_LINKS: TableSpec = TableSpec {
    table: TABLE_MEMORY_TRANSCRIPT_LINKS,
    cols: &[
        ("memory_id", Text),
        (COL_TRANSCRIPT_ID, Text),
        ("span_start", Int),
        ("span_end", Int),
    ],
    key: &["memory_id", COL_TRANSCRIPT_ID],
    transition: None,
    retention: Append,
    sqlite_only: false,
};

const SPEC_RECALL_OBSERVATIONS: TableSpec = TableSpec {
    table: TABLE_RECALL_OBSERVATIONS,
    cols: &[
        ("recall_id", Text),
        ("memory_id", Text),
        ("retriever", Text),
        ("rank", Int),
        ("score", Real),
        ("consumed", Bool),
        (COL_OBSERVED_AT, Ts),
        (field_names::CONSUMED_AT, Ts),
        (COL_CONSUMED_BY_MEMORY_ID, Text),
        ("folded", Bool),
        ("agent_id", Text),
        ("namespace", Text),
    ],
    key: &["recall_id", "memory_id"],
    transition: None,
    retention: Supersede,
    sqlite_only: false,
};

const SPEC_ACTIONS: TableSpec = TableSpec {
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
        (COL_VECTOR_CLOCK, Json),
        ("metadata", Json),
        (field_names::CREATED_AT, Int),
        (field_names::UPDATED_AT, Int),
    ],
    key: &["id"],
    transition: Some("state"),
    retention: Append,
    sqlite_only: false,
};

const SPEC_ACTION_EDGES: TableSpec = TableSpec {
    table: TABLE_ACTION_EDGES,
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
};

const SPEC_LEASES: TableSpec = TableSpec {
    table: "leases",
    cols: &[
        ("action_id", Text),
        ("holder", Text),
        (COL_ACQUIRED_AT, Int),
        (field_names::EXPIRES_AT, Int),
        (COL_HEARTBEAT_AT, Int),
    ],
    key: &["action_id"],
    transition: None,
    retention: Supersede,
    sqlite_only: false,
};

const SPEC_ROUTINE_RUNS: TableSpec = TableSpec {
    table: TABLE_ROUTINE_RUNS,
    cols: &[
        ("id", Text),
        (field_names::COL_ROUTINE_ID, Text),
        ("namespace", Text),
        ("arguments", Json),
        ("state", Text),
        (field_names::CREATED_ACTION_IDS, Json),
        (COL_STARTED_AT, Int),
        (COL_FINISHED_AT, Int),
        ("error", Text),
        ("metadata", Json),
    ],
    key: &["id"],
    transition: Some("state"),
    retention: Append,
    sqlite_only: false,
};

/// The original 14 attested tables under `FORMAT_VERSION = 1` (retained for
/// backward-compatible verification of v1 attestations and golden vectors).
pub const TABLES_V1: &[TableSpec] = &[
    SPEC_MEMORIES_V1,
    SPEC_ENTITY_ALIASES,
    SPEC_NAMESPACE_META,
    SPEC_PENDING_ACTIONS,
    SPEC_SUBSCRIPTIONS,
    SPEC_SUBSCRIPTION_EVENTS,
    SPEC_SUBSCRIPTION_DLQ,
    SPEC_MEMORY_TRANSCRIPTS,
    SPEC_MEMORY_TRANSCRIPT_LINKS,
    SPEC_RECALL_OBSERVATIONS,
    SPEC_ACTIONS,
    SPEC_ACTION_EDGES,
    SPEC_LEASES,
    SPEC_ROUTINE_RUNS,
];

/// All 24 attested tables under `FORMAT_VERSION = 2` (`S3-P0-4` / `#10830`):
/// the 14 original tables (with `memories` expanded to cover `lifecycle_state`
/// + 12 additional security/provenance columns) plus the 10 previously
/// uncovered security/integrity tables (`memory_links`, `agent_api_keys`,
/// `offloaded_blobs`, `governance_rules`, `agent_quotas`,
/// `agent_pubkey_history`, `agent_subkey_certs`, `forget_tombstones`,
/// `archived_memories`, `archived_memory_links`).
pub const TABLES: &[TableSpec] = &[
    SPEC_MEMORIES_V2,
    SPEC_ENTITY_ALIASES,
    SPEC_NAMESPACE_META,
    SPEC_PENDING_ACTIONS,
    SPEC_SUBSCRIPTIONS,
    SPEC_SUBSCRIPTION_EVENTS,
    SPEC_SUBSCRIPTION_DLQ,
    SPEC_MEMORY_TRANSCRIPTS,
    SPEC_MEMORY_TRANSCRIPT_LINKS,
    SPEC_RECALL_OBSERVATIONS,
    SPEC_ACTIONS,
    SPEC_ACTION_EDGES,
    SPEC_LEASES,
    SPEC_ROUTINE_RUNS,
    // --- S3-P0-4 (#10830, FORMAT_VERSION=2): 10 previously uncovered tables ---
    TableSpec {
        table: TABLE_MEMORY_LINKS,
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
            (COL_SOURCE_CID, Text),
            (COL_TARGET_CID, Text),
        ],
        key: &["source_id", "target_id", "relation"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: "agent_api_keys",
        cols: &[
            (COL_TOKEN_SHA256, Text),
            ("agent_id", Text),
            ("bound_at", Text),
        ],
        key: &[COL_TOKEN_SHA256],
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
            (field_names::CONTENT_SHA256, Text),
            ("stored_at", Int),
            ("ttl_seconds", Int),
            ("agent_id", Text),
            (COL_SIGNATURE_B64, Text),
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
            (COL_CREATED_BY, Text),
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
        table: TABLE_AGENT_QUOTAS,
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
        table: TABLE_AGENT_PUBKEY_HISTORY,
        cols: &[
            ("agent_id", Text),
            ("version", Int),
            (COL_PUBKEY_B64, Text),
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
            (COL_NOT_BEFORE, Text),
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
        table: TABLE_FORGET_TOMBSTONES,
        cols: &[
            ("memory_id", Text),
            ("namespace", Text),
            (COL_FORGOTTEN_AT, Text),
            ("agent_id", Text),
            ("signature", Blob),
        ],
        key: &["memory_id"],
        transition: None,
        retention: Append,
        sqlite_only: false,
    },
    TableSpec {
        table: TABLE_ARCHIVED_MEMORIES,
        cols: &[
            ("id", Text),
            ("tier", Text),
            ("namespace", Text),
            ("title", Text),
            ("content", Sha),
            ("tags", Tags),
            ("priority", Int),
            (COL_CONFIDENCE, Real),
            ("source", Text),
            (COL_ARCHIVED_AT, Ts),
            ("archive_reason", Text),
            ("metadata", Json),
            ("version", Int),
            (COL_LIFECYCLE_STATE, Text),
            (COL_ENCRYPTED_ENVELOPE, Blob),
            ("cid", Text),
            (COL_CID_GENESIS, Blob),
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
            (COL_ARCHIVED_AT, Ts),
            (COL_SOURCE_CID, Text),
            (COL_TARGET_CID, Text),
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
