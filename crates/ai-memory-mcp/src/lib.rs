// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L5 MCP stdio JSON-RPC server for `ai-memory` (#10749 Phase 3C Wave 6a).
//!
//! Exposes memory operations as tools for any MCP-compatible AI client over
//! stdio JSON-RPC.
//!
//! Strictly acyclic module layering:
//! - Layer 0 (leaf): `jsonrpc`, `param_names`, `param_guard`, `error_text`, `schema_enum`,
//!   `server_identity`, `shutdown`, `stdio_guard`, `stdio_drain`, `tool_schema`.
//! - Layer 1 (helpers): `protocol`, `audit_bridge`, `namespace_standard`, `governance_gates`,
//!   `backfill`, `read_only_tools`, `ack_barrier`.
//! - Layer 2 (tools): per-tool modules under `src/tools/`.
//! - Layer 2.5: `signal_hooks`.
//! - Layer 3: `registry` -> `registry_wire`.
//! - Layer 4: `dispatch_wrappers` -> `dispatch` -> `server` & `dispatch_test_hook`.
//! - Layer 5 (this file): crate root facade and re-exports.

#![recursion_limit = "512"]
// Deny new `unsafe` across the crate. Existing audited POSIX `libc::` sites
// (`shutdown.rs`, `stdio_guard.rs`) and unit-test `std::env` calls keep
// explicit `// SAFETY:` comments with narrowly scoped `#[allow(unsafe_code)]`.
#![deny(unsafe_code)]
#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]

// Shared L0/L1/L2/L3 constants re-exported under `crate::`.
#[cfg(test)]
pub(crate) const HEADER_API_KEY: &str = "x-api-key";
#[cfg(test)]
pub(crate) use ai_memory_core::{
    DEFAULT_NAMESPACE, INBOX_NAMESPACE_PREFIX, INBOX_SUBJECT_META_KEY,
    LEGACY_INBOX_NAMESPACE_PREFIX, META_KEY_AGENT_ID, META_KEY_GOVERNANCE,
    META_KEY_RECIPIENT_AGENT_ID, META_KEY_SCOPE, META_KEY_TARGET_AGENT_ID,
    OP_CLEAR_NAMESPACE_STANDARD, SECS_PER_DAY, SECS_PER_HOUR, inbox_namespace, inbox_stored_title,
};
#[cfg(test)]
pub(crate) use ai_memory_ml::{HEADER_CONTENT_TYPE, MIME_JSON};
#[cfg(test)]
pub(crate) use ai_memory_security::HEADER_AGENT_ID;
pub(crate) use ai_memory_security::PKG_VERSION;

// Re-export L0 modules under `crate::`.
#[cfg(test)]
pub(crate) use ai_memory_core::content_patch;
#[cfg(test)]
pub(crate) use ai_memory_core::errors;
pub(crate) use ai_memory_core::harness;
#[cfg(test)]
pub(crate) use ai_memory_core::kg;
pub(crate) use ai_memory_core::models;
#[cfg(test)]
pub(crate) use ai_memory_core::models::workspace_paths;
#[cfg(test)]
pub(crate) use ai_memory_core::notify_dedup;
#[cfg(test)]
pub(crate) use ai_memory_core::parsing;
#[cfg(test)]
pub(crate) use ai_memory_core::partition;
pub(crate) use ai_memory_core::profile;
#[cfg(test)]
pub(crate) use ai_memory_core::sizes;
pub(crate) use ai_memory_core::toon;
#[cfg(test)]
pub(crate) use ai_memory_core::validate;
#[cfg(test)]
pub(crate) use ai_memory_core::visibility;
pub(crate) use ai_memory_security::url_display;

// Re-export L1 modules under `crate::`.
#[cfg(test)]
pub(crate) use ai_memory_security::agent_key_file;
#[cfg(test)]
pub(crate) use ai_memory_security::approvals;
#[cfg(test)]
pub(crate) use ai_memory_security::audit;
pub(crate) use ai_memory_security::config;
#[cfg(test)]
pub(crate) use ai_memory_security::coordination_audit;
#[cfg(test)]
pub(crate) use ai_memory_security::coordination_guard;
pub(crate) use ai_memory_security::egress;
#[cfg(test)]
pub(crate) use ai_memory_security::enterprise_federation_posture;
#[cfg(test)]
pub(crate) use ai_memory_security::export_sealed;
pub(crate) use ai_memory_security::governance;
#[cfg(test)]
pub(crate) use ai_memory_security::governance as permissions;
pub(crate) use ai_memory_security::identity;
pub(crate) use ai_memory_security::logging;
#[cfg(test)]
pub(crate) use ai_memory_security::metrics;
#[cfg(test)]
pub(crate) use ai_memory_security::ns_standard_ancestor;
#[cfg(test)]
pub(crate) use ai_memory_security::quotas;
#[cfg(test)]
pub(crate) use ai_memory_security::role_grounding;
#[cfg(test)]
pub(crate) use ai_memory_security::secret_screen;
#[cfg(test)]
pub(crate) use ai_memory_security::security_profile;
#[cfg(test)]
pub(crate) use ai_memory_security::signed_events;
#[cfg(test)]
pub(crate) use ai_memory_security::swarm_guard;
#[cfg(test)]
pub(crate) use ai_memory_security::tls_bootstrap;
#[cfg(test)]
pub(crate) use ai_memory_security::trust;

// Re-export L2 modules under `crate::`.
pub(crate) use ai_memory_ml::embeddings;
pub(crate) use ai_memory_ml::hnsw;
pub(crate) use ai_memory_ml::llm;
pub(crate) use ai_memory_ml::reranker;
#[cfg(all(test, feature = "vectorlite"))]
pub(crate) use ai_memory_ml::vectorlite;

// Re-export L3a + L3b modules under `crate::`.
#[cfg(test)]
pub(crate) use ai_memory_store_sqlite::actions;
#[cfg(test)]
pub(crate) use ai_memory_store_sqlite::checkpoints;
pub(crate) use ai_memory_store_sqlite::confidence;
#[cfg(test)]
pub(crate) use ai_memory_store_sqlite::corroboration;
pub(crate) use ai_memory_store_sqlite::observations;
#[cfg(test)]
pub(crate) use ai_memory_store_sqlite::routines;
#[cfg(test)]
pub(crate) use ai_memory_store_sqlite::signals;
pub(crate) use ai_memory_store_sqlite::storage;
pub(crate) use ai_memory_store_sqlite::storage as db;

// Re-export L4 engine + federation modules under `crate::`.
pub(crate) use ai_memory_engine::atomisation;
pub(crate) use ai_memory_engine::autonomy;
pub(crate) use ai_memory_engine::background;
#[cfg(test)]
pub(crate) use ai_memory_engine::boot_cluster;
#[cfg(test)]
pub(crate) use ai_memory_engine::curator;
#[cfg(test)]
pub(crate) use ai_memory_engine::decision;
pub(crate) use ai_memory_engine::hooks;
pub(crate) use ai_memory_engine::multistep_ingest;
#[cfg(test)]
pub(crate) use ai_memory_engine::notification;
pub(crate) use ai_memory_engine::recover;
pub(crate) use ai_memory_engine::reload;
#[cfg(test)]
pub(crate) use ai_memory_engine::subscriptions;
#[cfg(test)]
pub(crate) use ai_memory_engine::synthesis;
#[cfg(test)]
pub(crate) use ai_memory_engine::transcripts;
pub(crate) use ai_memory_engine::write_events;

#[cfg(test)]
pub(crate) use ai_memory_federation as federation;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub(crate) use ai_memory_test_support::tmp_retain as test_tmp_retain;
#[cfg(test)]
pub(crate) mod test_resolver {
    pub(crate) use ai_memory_test_support::cfg_test_modules;
}

// --- Layer 0-3: transport-agnostic tool services re-exported from L4 `ai-memory-engine` (`#10830` `ARCH-04`) ---
pub use ai_memory_engine::tool_services::*;
pub(crate) use ai_memory_engine::{
    action, agent, archive, atomise, audit_bridge, auto_tag, calibrate_confidence, capabilities,
    capture_turn, check_agent_action, check_duplicate, checkpoint, consolidate, corroborate,
    delete, dependents_of_invalidated, detect_contradiction, entity_get_by_alias, entity_register,
    expand_query, export_reflection, find_paths, forget, get, get_taxonomy, ingest_multistep,
    kg_invalidate, kg_query, kg_timeline, lineage, link, list, namespace, notify, pending, promote,
    quota_status, recall, recall_observations, reflect, reflection_origin, registry_wire, replay,
    routine, rule_list, search, session_start, signal, skill_compositional_context, skill_export,
    skill_get, skill_list, skill_promote, skill_register, skill_resource, skill_retire, subscribe,
    swarm_rewind, tool_cost as cost, tool_offload as offload, tool_persona as persona,
    tool_store as store, update, verify,
};
#[cfg(test)]
pub(crate) use ai_memory_engine::{
    recall_decorate, schema_enum, skill_integrity, skill_read_text, skill_zstd,
};

// --- L5 MCP stdio JSON-RPC server modules ---
pub mod jsonrpc;
pub mod server_identity;
pub mod shutdown;
pub mod stdio_drain;
pub(crate) mod stdio_guard;

mod ack_barrier;
mod backfill;
mod protocol;
mod signal_hooks;

mod dispatch;
#[doc(hidden)]
pub mod dispatch_test_hook;
mod dispatch_wrappers;
mod server;

// --- Test-only sibling suites & shared test guards ---
#[cfg(test)]
mod provider_echo_sinks_3648_tests;
#[cfg(test)]
mod provider_redaction_3648_tests;
mod rga_multistep_dispatch_8443_tests;
#[cfg(test)]
mod span_capture_4088_tests;

// --- Public & crate-internal re-exports ---
#[cfg(test)]
use crate::config::FeatureTier;
pub use backfill::embed_rows_with_fallback;
pub use backfill::{
    BackfillProgress, DEFAULT_EMBED_BACKFILL_BATCH_SIZE, run_embedding_backfill,
    run_embedding_backfill_bounded, run_embedding_backfill_with_batch_size,
};
#[cfg(test)]
use dispatch::handle_request;
#[cfg(test)]
use protocol::RpcRequest;
pub use protocol::prompt_definitions;
#[cfg(test)]
use serde_json::{Value, json};
pub use server::run_mcp_server;
#[cfg(test)]
use signal::{handle_signal_send, handle_signal_send_with_hooks};
pub use stdio_drain::{MCP_MAX_DRAIN_BYTES, MCP_MAX_LINE_BYTES};
#[cfg(test)]
use update::handle_update;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TierConfig;
    use crate::embeddings::Embed;
    use crate::hnsw::VectorSearchIndex;
    use crate::models::Tier;
    use crate::reranker::BatchedReranker;
    use std::path::Path;
    use std::sync::Arc;

    use chunkc_coverage_tests::{chunkc_lock_perms, chunkc_seed_family_memory, chunkc_seed_memory};
    use links_and_replay_tests::{i4_decode_response_payload, i4_insert_test_memory};
    use namespace_and_tools_tests::{make_recall_response, seed_namespace_standard};
    use protocol_and_recall_tests::dispatch_line;
    use reflect_and_verify_tests::verify_key_env_guard;

    use super::audit_bridge::{observe_capture_nag, resolve_mcp_agent_id};
    use super::dispatch::handle_request;
    use super::dispatch_wrappers::ToolDispatchCtx;
    use super::namespace::{auto_register_path_hierarchy, extract_governance};
    use super::namespace_standard::{build_namespace_chain, inject_namespace_standard};
    use super::protocol::{RpcRequest, RpcResponse, err_response, ok_response, prompt_content};
    use super::server::{build_atomise_handler, build_ingest_multistep_handler};
    use super::signal_hooks::{build_mcp_signal_hooks, map_chain_result_to_signal_decision};
    use crate::llm::OllamaClient;
    use crate::transcripts::replay::REPLAY_VERBOSE_THRESHOLD_BYTES;

    pub(super) fn make_tools_call(tool: &str, args: Value) -> RpcRequest {
        RpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/call".into(),
            params: json!({ "name": tool, "arguments": args }),
        }
    }

    /// Build a fully-defaulted handle_request invocation against an
    /// in-memory connection. Returns the response so individual tests
    /// can assert on `error` / `result` shape.
    pub(super) fn invoke_handle_request(
        conn: &rusqlite::Connection,
        req: &RpcRequest,
    ) -> RpcResponse {
        // #1751 — pin the lib-test binary to the explicit permissive
        // attestation opt-out so unsigned `memory_store` dispatches keep
        // exercising their actual subject matter.
        crate::identity::attest::permissive_attestation_for_lib_tests();
        let tier_config = FeatureTier::Keyword.config();
        let resolved_ttl = crate::config::ResolvedTtl::default();
        let resolved_scoring = crate::config::ResolvedScoring::default();
        handle_request(
            conn,
            std::path::Path::new(":memory:"),
            req,
            None,
            None,
            None,
            &tier_config,
            &crate::config::ResolvedModels::from_tier_preset(&tier_config),
            None,
            &resolved_ttl,
            &resolved_scoring,
            true,
            false,
            None,
            &crate::profile::Profile::full(),
            None,
            None,
            None,
            None,           // federation_forward_url (#318)
            None,           // recall_scope (#518)
            None,           // atomise_handler (WT-1-C)
            None,           // atomise_queue (#2986)
            None,           // ingest_multistep_handler (Form 3 / #756)
            None,           // nag_watcher (#1389/#1398 L1) — disabled in this helper
            "test-session", // nag_session_id (#1389/#1398 L1)
        )
    }

    /// Stress probe: serially dispatch 50 MCP tool calls through the
    /// real `handle_request` path against a single `Connection` and
    /// confirm every response is `error: None` and that the underlying
    /// row store reflects the writes. This is the closest analogue to
    /// the prompt's "50 concurrent tool dispatch" stress test that the
    /// single-threaded MCP stdio architecture admits — concurrent
    /// dispatch is impossible at the stdio JSON-RPC layer (one line in,
    /// one line out), so the meaningful stress shape is sustained
    /// serial dispatch, which this test exercises.
    #[test]
    fn issue_965_audit_serial_dispatch_50_calls_through_single_connection() {
        let _iso = crate::test_support::no_passphrase_guard();
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        passphrase_window_8659::probe_before_open();
        let conn = db::open(tmp.path()).expect("open db");
        let tier_config = crate::config::FeatureTier::Keyword.config();
        let resolved_ttl = crate::config::ResolvedTtl::default();
        let resolved_scoring = crate::config::ResolvedScoring::default();
        let profile = crate::profile::Profile::full();

        for i in 0..50 {
            let req = RpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(i)),
                method: "tools/call".into(),
                params: json!({
                    "name": "memory_store",
                    "arguments": {
                        "title": format!("issue-965-stress-{i}"),
                        "content": format!("audit stress probe iteration {i}"),
                        "tier": Tier::Short.as_str(),
                        "namespace": "issue-965-audit",
                    },
                }),
            };
            let resp = handle_request(
                &conn,
                tmp.path(),
                &req,
                None, // embedder
                None, // llm
                None, // reranker
                &tier_config,
                &crate::config::ResolvedModels::from_tier_preset(&tier_config),
                None, // vector_index
                &resolved_ttl,
                &resolved_scoring,
                true,  // archive_on_gc
                false, // autonomous_hooks
                None,  // mcp_client
                &profile,
                None,           // mcp_config
                None,           // active_keypair
                None,           // harness
                None,           // federation_forward_url
                None,           // recall_scope
                None,           // atomise_handler
                None,           // atomise_queue (#2986)
                None,           // ingest_multistep_handler
                None,           // nag_watcher (#1389/#1398 L1)
                "test-session", // nag_session_id (#1389/#1398 L1)
            );
            assert!(
                resp.error.is_none(),
                "iter {i} surfaced error: {:?}",
                resp.error
            );
        }

        // All 50 writes landed in the same Connection. Count via direct
        // SQL — proves the serial path is durable + correct without
        // needing a connection pool to mediate.
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = 'issue-965-audit'",
                [],
                |r| r.get(0),
            )
            .expect("count query");
        assert_eq!(n, 50, "expected 50 audit-stress rows, found {n}");
    }

    mod passphrase_window_8659;

    /// #4400 (vote ruling item 5) — the MCP `tools/call` dispatch fence refuses
    /// a write tool while the audit trail is latched, and a read tool stays live.
    /// No agent-id env guard: the fence refuses before any agent id is
    /// resolved, and the read does not depend on one (#3523 arm (e)).
    #[test]
    fn a_latched_audit_trail_refuses_mcp_writes_but_not_reads_4400() {
        if crate::test_support::run_env_isolated_child_or_spawn(
            "tests::a_latched_audit_trail_refuses_mcp_writes_but_not_reads_4400",
        ) {
            return;
        }
        let _sink = crate::audit::sink_test_lock();
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        let _latch = crate::audit::fail_closed_latch_for_test();
        let store = invoke_handle_request(
            &conn,
            &make_tools_call(
                "memory_store",
                json!({"title": "t4400", "content": "while latched"}),
            ),
        );
        let list = invoke_handle_request(&conn, &make_tools_call("memory_list", json!({})));
        let err = store
            .error
            .expect("the write tool is refused while latched");
        assert!(
            err.message.contains(crate::audit::REQUIRE_AUDIT_TRAIL_ENV),
            "the refusal names the knob: {}",
            err.message
        );
        assert!(list.error.is_none(), "reads stay live: {:?}", list.error);
    }

    mod chunkc_and_resilience_tests;
    mod chunkc_coverage_tests;
    mod core_dispatch_tests;
    mod links_and_replay_tests;
    mod namespace_and_tools_tests;
    mod protocol_and_recall_tests;
    mod reflect_and_verify_tests;
}

#[cfg(test)]
#[path = "read_gate_parity_1730_tests.rs"]
mod read_gate_parity_1730;
