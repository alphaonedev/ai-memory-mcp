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
#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]
// #10830 (`ARCH-06`) — narrow legacy allowances replacing blanket `clippy::all`.
#![allow(
    clippy::doc_lazy_continuation,
    clippy::should_implement_trait,
    clippy::too_many_arguments,
    clippy::type_complexity
)]
#![cfg_attr(
    test,
    allow(
        clippy::assertions_on_constants,
        clippy::await_holding_lock,
        clippy::bool_assert_comparison,
        clippy::default_constructed_unit_structs,
        clippy::double_comparisons,
        clippy::io_other_error,
        clippy::large_enum_variant,
        clippy::needless_borrows_for_generic_args,
        clippy::new_ret_no_self,
        clippy::unnecessary_sort_by,
        clippy::useless_vec
    )
)]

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
pub mod test_support {
    pub use ai_memory_security::test_support::*;

    #[cfg(test)]
    pub fn no_passphrase_guard() -> crate::storage::connection::PassphraseEnvIsolation {
        let iso = crate::storage::connection::PassphraseEnvIsolation::enter();
        assert!(
            crate::storage::connection::db_passphrase().is_none(),
            "passphrase slot non-empty while holding PassphraseEnvIsolation (#3539)"
        );
        iso
    }
}
#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_test_support::tmp_retain as test_tmp_retain;
#[cfg(test)]
pub(crate) mod test_resolver {
    pub(crate) use ai_memory_test_support::cfg_test_modules;
}
#[cfg(test)]
pub(crate) static SHARED_PERMISSION_RULES_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) const SCORE_DISPLAY_ROUND_FACTOR: f64 = 1000.0;
pub(crate) const RECALL_PRIMARY_CTX_BLEND: f32 = 0.7;
pub(crate) const HEADER_API_KEY: &str = "x-api-key";
pub(crate) use ai_memory_federation as federation;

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

// ---- L4 transport-agnostic tool services (#10830 ARCH-04) -----------------
#[doc(hidden)]
pub mod audit_bridge;
pub mod error_text;
pub mod governance_gates;
pub mod namespace_standard;
pub mod param_guard;
pub mod param_names;
pub mod read_only_tools;
pub mod registry;
pub mod registry_wire;
#[doc(hidden)]
pub mod schema_enum;
pub mod tool_schema;
pub mod tool_sizes;

#[doc(hidden)]
#[path = "tools/action.rs"]
pub mod action;
#[doc(hidden)]
#[path = "tools/agent.rs"]
pub mod agent;
#[doc(hidden)]
#[path = "tools/archive.rs"]
pub mod archive;
#[doc(hidden)]
#[path = "tools/atomise.rs"]
pub mod atomise;
#[doc(hidden)]
#[path = "tools/auto_tag.rs"]
pub mod auto_tag;
#[doc(hidden)]
#[path = "tools/calibrate_confidence.rs"]
pub mod calibrate_confidence;
#[doc(hidden)]
#[path = "tools/capabilities.rs"]
pub mod capabilities;
#[doc(hidden)]
#[path = "tools/capture_turn.rs"]
pub mod capture_turn;
#[doc(hidden)]
#[path = "tools/check_agent_action.rs"]
pub mod check_agent_action;
#[doc(hidden)]
#[path = "tools/check_duplicate.rs"]
pub mod check_duplicate;
#[doc(hidden)]
#[path = "tools/checkpoint.rs"]
pub mod checkpoint;
#[doc(hidden)]
#[path = "tools/consolidate.rs"]
pub mod consolidate;
#[doc(hidden)]
#[path = "tools/corroborate.rs"]
pub mod corroborate;
#[doc(hidden)]
#[path = "tools/delete.rs"]
pub mod delete;
#[doc(hidden)]
#[path = "tools/dependents_of_invalidated.rs"]
pub mod dependents_of_invalidated;
#[doc(hidden)]
#[path = "tools/detect_contradiction.rs"]
pub mod detect_contradiction;
#[doc(hidden)]
#[path = "tools/entity_get_by_alias.rs"]
pub mod entity_get_by_alias;
#[doc(hidden)]
#[path = "tools/entity_register.rs"]
pub mod entity_register;
#[doc(hidden)]
#[path = "tools/expand_query.rs"]
pub mod expand_query;
#[doc(hidden)]
#[path = "tools/export_reflection.rs"]
pub mod export_reflection;
#[doc(hidden)]
#[path = "tools/find_paths.rs"]
pub mod find_paths;
#[doc(hidden)]
#[path = "tools/forget.rs"]
pub mod forget;
#[doc(hidden)]
#[path = "tools/get.rs"]
pub mod get;
#[doc(hidden)]
#[path = "tools/get_taxonomy.rs"]
pub mod get_taxonomy;
#[doc(hidden)]
#[path = "tools/ingest_multistep.rs"]
pub mod ingest_multistep;
#[doc(hidden)]
#[path = "tools/kg_invalidate.rs"]
pub mod kg_invalidate;
#[doc(hidden)]
#[path = "tools/kg_query.rs"]
pub mod kg_query;
#[doc(hidden)]
#[path = "tools/kg_timeline.rs"]
pub mod kg_timeline;
#[doc(hidden)]
#[path = "tools/lineage.rs"]
pub mod lineage;
#[doc(hidden)]
#[path = "tools/link.rs"]
pub mod link;
#[doc(hidden)]
#[path = "tools/list.rs"]
pub mod list;
#[path = "tools/load_family.rs"]
pub mod load_family;
#[doc(hidden)]
#[path = "tools/namespace.rs"]
pub mod namespace;
#[doc(hidden)]
#[path = "tools/notify.rs"]
pub mod notify;
#[doc(hidden)]
#[path = "tools/pending.rs"]
pub mod pending;
#[doc(hidden)]
#[path = "tools/promote.rs"]
pub mod promote;
#[doc(hidden)]
#[path = "tools/quota_status.rs"]
pub mod quota_status;
#[doc(hidden)]
#[path = "tools/recall.rs"]
pub mod recall;
#[doc(hidden)]
#[path = "tools/recall_decorate.rs"]
pub mod recall_decorate;
#[doc(hidden)]
#[path = "tools/recall_observations.rs"]
pub mod recall_observations;
#[doc(hidden)]
#[path = "tools/reflect.rs"]
pub mod reflect;
#[doc(hidden)]
#[path = "tools/reflection_origin.rs"]
pub mod reflection_origin;
#[doc(hidden)]
#[path = "tools/replay.rs"]
pub mod replay;
#[doc(hidden)]
#[path = "tools/resolve.rs"]
pub mod resolve;
#[doc(hidden)]
#[path = "tools/routine.rs"]
pub mod routine;
#[doc(hidden)]
#[path = "tools/rule_list.rs"]
pub mod rule_list;
#[doc(hidden)]
#[path = "tools/search.rs"]
pub mod search;
#[doc(hidden)]
#[path = "tools/session_start.rs"]
pub mod session_start;
#[path = "tools/share.rs"]
pub mod share;
#[doc(hidden)]
#[path = "tools/signal.rs"]
pub mod signal;
#[doc(hidden)]
#[path = "tools/skill_compositional_context.rs"]
pub mod skill_compositional_context;
#[doc(hidden)]
#[path = "tools/skill_export.rs"]
pub mod skill_export;
#[doc(hidden)]
#[path = "tools/skill_get.rs"]
pub mod skill_get;
#[doc(hidden)]
#[path = "tools/skill_integrity.rs"]
pub mod skill_integrity;
#[doc(hidden)]
#[path = "tools/skill_list.rs"]
pub mod skill_list;
#[doc(hidden)]
#[path = "tools/skill_promote.rs"]
pub mod skill_promote;
#[doc(hidden)]
#[path = "tools/skill_read_text.rs"]
pub mod skill_read_text;
#[doc(hidden)]
#[path = "tools/skill_register.rs"]
pub mod skill_register;
#[doc(hidden)]
#[path = "tools/skill_resource.rs"]
pub mod skill_resource;
#[doc(hidden)]
#[path = "tools/skill_retire.rs"]
pub mod skill_retire;
#[doc(hidden)]
#[path = "tools/skill_zstd.rs"]
pub mod skill_zstd;
#[doc(hidden)]
#[path = "tools/subscribe.rs"]
pub mod subscribe;
#[doc(hidden)]
#[path = "tools/swarm_rewind.rs"]
pub mod swarm_rewind;
#[doc(hidden)]
#[path = "tools/cost.rs"]
pub mod tool_cost;
#[doc(hidden)]
#[path = "tools/offload.rs"]
pub mod tool_offload;
#[doc(hidden)]
#[path = "tools/persona.rs"]
pub mod tool_persona;
#[doc(hidden)]
#[path = "tools/store/mod.rs"]
pub mod tool_store;
#[doc(hidden)]
#[path = "tools/update.rs"]
pub mod update;
#[doc(hidden)]
#[path = "tools/verify.rs"]
pub mod verify;

#[cfg(test)]
#[path = "tools/d1_4_985_helpers.rs"]
pub(crate) mod d1_4_985_helpers;
#[cfg(test)]
mod param_numeric_3374_tests;
#[cfg(test)]
mod param_shapes_3365_tests;
#[cfg(test)]
pub(crate) mod parity_test_helpers;
#[cfg(test)]
mod registry_tests;
#[cfg(test)]
pub(crate) use crate::capabilities::{CapabilitiesAccept, handle_capabilities_with_conn};
#[cfg(test)]
pub(crate) use crate::registry_wire::tool_definitions;
#[cfg(test)]
pub(crate) use crate::session_start::handle_session_start;
#[cfg(test)]
pub(crate) use crate::signal::{handle_signal_send, handle_signal_send_with_hooks};
#[cfg(test)]
pub(crate) use crate::skill_integrity::{RegisterMetadataRefusal, reseal_skill_digest_for_tests};

pub mod tool_services;
pub use tool_services::tools;
