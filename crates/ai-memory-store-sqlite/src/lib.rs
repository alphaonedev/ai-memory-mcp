// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3b `SQLite` storage, migrations, actions, checkpoints, confidence,
//! corroboration, erasure, migrate, observations, offload, routines, and
//! signals for `ai-memory` (#10749 Phase 3C Wave 4a).
//!
//! Depends only on `ai-memory-core` (L0), `ai-memory-security` (L1),
//! `ai-memory-ml` (L2), `ai-memory-sal` (L3a), and `ai-memory-a2a` (L0) —
//! zero `sqlx`, `pgvector`, or `PostgreSQL` backend dependencies.

#![recursion_limit = "512"]
// Deny new `unsafe` across the crate. Existing audited sites (`rusqlite::Context::get_connection()`,
// `sqlite_integrity` C-API check, and unit-test `std::env` / `libc` calls) keep explicit
// `// SAFETY:` comments with narrowly scoped `#[allow(unsafe_code)]`.
#![deny(unsafe_code)]
#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]
// #10830 (`ARCH-06`) — narrow legacy allowances replacing blanket `clippy::all`.
#![allow(
    clippy::doc_lazy_continuation,
    clippy::large_enum_variant,
    clippy::result_large_err,
    clippy::too_many_arguments,
    clippy::type_complexity
)]
#![cfg_attr(
    test,
    allow(
        clippy::approx_constant,
        clippy::await_holding_lock,
        clippy::cloned_ref_to_slice_refs,
        clippy::err_expect,
        clippy::explicit_auto_deref,
        clippy::manual_is_multiple_of,
        clippy::useless_conversion
    )
)]

// Shared L0/L1/root constants re-exported for L3b modules.
pub use ai_memory_core::{
    DEFAULT_NAMESPACE, DEFAULT_REFLECTION_MAX_DEPTH_CAP, INBOX_NAMESPACE_PREFIX,
    INBOX_SUBJECT_META_KEY, INBOX_TITLE_ID_CHARS, LEGACY_INBOX_NAMESPACE_PREFIX, META_KEY_AGENT_ID,
    META_KEY_CONSOLIDATED_FROM_AGENTS, META_KEY_GOVERNANCE, META_KEY_RECIPIENT_AGENT_ID,
    META_KEY_SCOPE, META_KEY_TARGET_AGENT_ID, MILLIS_PER_SEC, OP_CLEAR_NAMESPACE_STANDARD,
    OP_SET_NAMESPACE_STANDARD, SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_WEEK, inbox_namespace,
    inbox_stored_title,
};
pub use ai_memory_security::{HEADER_AGENT_ID, PKG_VERSION, REDACTED_PLACEHOLDER};

pub const SECS_PER_MINUTE: i64 = 60;
pub const RECALL_COSINE_GATE: f64 = 0.2;
pub const SQL_COUNT_EMBEDDED_MEMORIES: &str =
    "SELECT COUNT(*) FROM memories WHERE embedding IS NOT NULL";
pub const SQL_COUNT_MEMORIES: &str = "SELECT COUNT(*) FROM memories";
pub const META_KEY_DERIVED_FROM: &str = "derived_from";
pub const RESERVED_UPSERT_METADATA_KEYS: [&str; 6] = [
    META_KEY_AGENT_ID,
    META_KEY_DERIVED_FROM,
    META_KEY_CONSOLIDATED_FROM_AGENTS,
    role_grounding::META_CONTENT_PRINCIPAL,
    models::field_names::AGENT_PUBKEY,
    models::field_names::PUBKEY_BOUND_AT,
];

// Re-export L0 modules under `crate::`.
pub use ai_memory_core::build_features;
pub use ai_memory_core::claim;
pub use ai_memory_core::color;
pub use ai_memory_core::content_patch;
pub use ai_memory_core::durability;
pub use ai_memory_core::errors;
pub use ai_memory_core::harness;
pub mod kg {
    pub mod cycle_check {
        pub use crate::storage::cycle_check::would_create_reflection_cycle;
        pub use ai_memory_core::kg::cycle_check::*;
    }
}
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
pub use ai_memory_core::validate;
pub use ai_memory_core::visibility;
pub use ai_memory_core::write_receipt;
pub use ai_memory_core::yaml_frontmatter;
pub use ai_memory_security::url_display;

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
    pub use ai_memory_a2a::now_timestamp;
}

// Re-export L3a pure SAL surface + L3b SQLite adapter under `crate::store`.
pub mod store {
    pub use crate::sal_notify_hooks;
    #[cfg(feature = "sal")]
    pub use crate::sqlite;
    #[cfg(all(feature = "sal", any(test, feature = "test-support")))]
    pub use ai_memory_sal::delete_link_owner_9466;
    pub use ai_memory_sal::*;
    #[cfg(feature = "sal")]
    #[must_use]
    pub fn delete_link_owner_sql(id: &str, sql: &'static str) -> &'static str {
        #[cfg(any(test, feature = "test-support"))]
        if delete_link_owner_9466::take_read_fault(id) {
            return delete_link_owner_9466::READ_FAULT_SQL;
        }
        let _ = id;
        sql
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_hooks;

#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_security::test_support;
#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_test_support::tmp_retain as test_tmp_retain;

mod eval_clock;

pub mod actions;
pub mod checkpoints;
pub mod confidence;
pub mod corroboration;
pub mod erasure;
#[cfg(feature = "sal")]
pub mod migrate;
pub mod observations;
pub mod offload;
pub mod routines;
pub mod sal_notify_hooks;
pub mod signals;
#[cfg(feature = "sal")]
pub mod sqlite;
pub mod storage;
pub use storage as db;
