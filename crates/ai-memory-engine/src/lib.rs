// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L4 engine modules for `ai-memory` (#10749 Phase 3C Wave 5b).
//!
//! Contains: `atomisation`, `autonomy`, `background`, `boot_cluster`,
//! `curator`, `decision`, `forensic`, `hooks`, `inbox_wake`, `mine`,
//! `multistep_ingest`, `notification`, `persona`, `portability`, `recover`,
//! `reload`, `subscriptions`, `synthesis`, `transcripts`, `wake_client`,
//! `wake_hub`, `wake_sink`, and `write_events`.

#![recursion_limit = "512"]
// Deny new `unsafe` across the crate. Existing audited POSIX `libc::` sites
// (`hooks/post_reflect/private_file*`, `recover/line_file`, `wake_hub/*`) and
// unit-test `std::env` calls keep explicit `// SAFETY:` comments with narrowly
// scoped `#[allow(unsafe_code)]`.
#![deny(unsafe_code)]
#![allow(clippy::pedantic, clippy::all)]
#![deny(clippy::disallowed_methods)]

// Shared L0/L1/L3 constants re-exported under `crate::`.
pub use ai_memory_core::{
    AI_MEMORY_HOME_DIR_NAME, ATTESTATION_TRACE_TARGET, DEFAULT_NAMESPACE,
    DEFAULT_REFLECTION_MAX_DEPTH_CAP, HEADER_AI_MEMORY_SIGNATURE, HEADER_AI_MEMORY_TIMESTAMP,
    INBOX_NAMESPACE_PREFIX, INBOX_SUBJECT_META_KEY, INBOX_TITLE_ID_CHARS,
    LEGACY_INBOX_NAMESPACE_PREFIX, META_KEY_AGENT_ID, META_KEY_CONSOLIDATED_FROM_AGENTS,
    META_KEY_GOVERNANCE, META_KEY_RECIPIENT_AGENT_ID, META_KEY_SCOPE, META_KEY_TARGET_AGENT_ID,
    MILLIS_PER_SEC, OP_CLEAR_NAMESPACE_STANDARD, OP_KG_TIMELINE, OP_SET_NAMESPACE_STANDARD,
    SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_WEEK, SQL_COUNT_EMBEDDED_MEMORIES, inbox_namespace,
    inbox_stored_title,
};
pub use ai_memory_ml::{HEADER_CONTENT_TYPE, MIME_JSON};
pub use ai_memory_security::role_grounding_placeholder;
pub use ai_memory_security::{HEADER_AGENT_ID, PKG_VERSION, REDACTED_PLACEHOLDER};
pub use ai_memory_store_sqlite::{
    META_KEY_DERIVED_FROM, RECALL_COSINE_GATE, RESERVED_UPSERT_METADATA_KEYS, SECS_PER_MINUTE,
    SQL_COUNT_MEMORIES,
};

// Re-export L0 modules under `crate::`.
pub use ai_memory_core::build_features;
pub use ai_memory_core::claim;
pub use ai_memory_core::color;
pub use ai_memory_core::content_patch;
pub use ai_memory_core::durability;
pub use ai_memory_core::errors;
pub use ai_memory_core::harness;
pub use ai_memory_core::kg;
pub use ai_memory_core::log_paths;
pub use ai_memory_core::models;
#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_core::models::workspace_paths;
pub use ai_memory_core::notify_dedup;
pub use ai_memory_core::parsing;
pub use ai_memory_core::partition;
pub use ai_memory_core::profile;
pub use ai_memory_core::replication;
pub use ai_memory_core::retention;
pub use ai_memory_core::sizes;
pub use ai_memory_core::stop_signal;
pub use ai_memory_core::toon;
pub use ai_memory_core::url_display;
pub use ai_memory_core::validate;
pub use ai_memory_core::visibility;
pub use ai_memory_core::write_receipt;
pub use ai_memory_core::yaml_frontmatter;

// Re-export L1 modules under `crate::`.
pub use ai_memory_security::agent_key_file;
pub use ai_memory_security::approvals;
pub use ai_memory_security::audit;
pub use ai_memory_security::config;
pub use ai_memory_security::config_redact;
pub use ai_memory_security::coordination_audit;
pub use ai_memory_security::coordination_guard;
pub use ai_memory_security::cost;
pub use ai_memory_security::effective_policy;
pub use ai_memory_security::egress;
pub use ai_memory_security::encryption;
pub use ai_memory_security::enterprise_federation_posture;
pub use ai_memory_security::export_paging;
pub use ai_memory_security::export_scope;
pub use ai_memory_security::export_sealed;
pub use ai_memory_security::export_taxonomy;
pub use ai_memory_security::governance;
pub use ai_memory_security::governance as permissions;
pub use ai_memory_security::identity;
pub use ai_memory_security::keys;
pub use ai_memory_security::logging;
pub use ai_memory_security::loopback_key_bootstrap;
pub use ai_memory_security::metrics;
pub use ai_memory_security::mtls_agent_binding;
pub use ai_memory_security::ns_standard_ancestor;
pub use ai_memory_security::quotas;
pub use ai_memory_security::revisions;
pub use ai_memory_security::role_grounding;
pub use ai_memory_security::runtime_context;
pub use ai_memory_security::secret_screen;
pub use ai_memory_security::security_profile;
pub use ai_memory_security::sequencer;
pub use ai_memory_security::signed_events;
pub use ai_memory_security::spawn_audit;
pub use ai_memory_security::store_url;
pub use ai_memory_security::store_url_writer;
pub use ai_memory_security::swarm_guard;
pub use ai_memory_security::tls;
pub use ai_memory_security::tls_bootstrap;
pub use ai_memory_security::transit_encryption;
pub use ai_memory_security::trust;

// Re-export L2 modules under `crate::`.
pub use ai_memory_ml::embeddings;
pub use ai_memory_ml::hnsw;
pub use ai_memory_ml::inference;
pub use ai_memory_ml::llm;
pub use ai_memory_ml::llm_cli_wrap;
pub use ai_memory_ml::reranker;
#[cfg(feature = "vectorlite")]
pub use ai_memory_ml::vectorlite;

pub mod a2a {
    pub use ai_memory_a2a::*;
}

// Re-export L3a + L3b modules under `crate::`.
pub use ai_memory_store_sqlite::actions;
pub use ai_memory_store_sqlite::checkpoints;
pub use ai_memory_store_sqlite::confidence;
pub use ai_memory_store_sqlite::corroboration;
pub use ai_memory_store_sqlite::erasure;
#[cfg(feature = "sal")]
pub use ai_memory_store_sqlite::migrate;
pub use ai_memory_store_sqlite::observations;
pub use ai_memory_store_sqlite::offload;
pub use ai_memory_store_sqlite::routines;
pub use ai_memory_store_sqlite::signals;
pub use ai_memory_store_sqlite::storage;
pub use ai_memory_store_sqlite::storage as db;

pub mod store {
    pub use ai_memory_sal::*;
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    pub use ai_memory_store_postgres::{
        postgres, postgres_atom_columns, postgres_export_page, postgres_parity,
    };
    pub use ai_memory_store_sqlite::sal_notify_hooks;
    #[cfg(feature = "sal")]
    pub use ai_memory_store_sqlite::sqlite;
}

#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_security::test_support;
#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_test_support::tmp_retain as test_tmp_retain;

// ---- 23 L4 engine modules (#10749 Phase 3C Wave 5b) -----------------------
pub mod atomisation;
pub mod autonomy;
pub mod background;
pub mod boot_cluster;
pub mod classification_inherit;
pub mod curator;
pub mod decision;
pub mod forensic;
pub mod hooks;
pub mod inbox_wake;
pub mod mine;
pub mod multistep_ingest;
pub mod notification;
pub mod persona;
pub mod portability;
pub mod recover;
pub mod reload;
pub mod skill_evolution;
pub mod subscriptions;
pub mod synthesis;
pub mod transcripts;
pub mod wake_client;
pub mod wake_hub;
pub mod wake_sink;
pub mod write_events;
