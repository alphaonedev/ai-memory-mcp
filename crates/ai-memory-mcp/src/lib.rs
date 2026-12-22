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
#![allow(clippy::pedantic, clippy::all)]
#![allow(unused_imports, dead_code)]
#![deny(clippy::disallowed_methods)]

// Shared L0/L1/L2/L3 constants re-exported under `crate::`.
pub(crate) const SCORE_DISPLAY_ROUND_FACTOR: f64 = 1000.0;
pub(crate) const RECALL_PRIMARY_CTX_BLEND: f32 = 0.7;
pub(crate) const HEADER_API_KEY: &str = "x-api-key";
pub(crate) use ai_memory_core::{
    DEFAULT_NAMESPACE, INBOX_SUBJECT_META_KEY, LEGACY_INBOX_NAMESPACE_PREFIX, META_KEY_AGENT_ID,
    META_KEY_GOVERNANCE, META_KEY_RECIPIENT_AGENT_ID, META_KEY_SCOPE, OP_CLEAR_NAMESPACE_STANDARD,
    SECS_PER_DAY, SECS_PER_HOUR, inbox_namespace, inbox_stored_title,
};
#[cfg(test)]
pub(crate) use ai_memory_core::{INBOX_NAMESPACE_PREFIX, META_KEY_TARGET_AGENT_ID};
#[cfg(test)]
pub(crate) use ai_memory_ml::{HEADER_CONTENT_TYPE, MIME_JSON};
pub(crate) use ai_memory_security::{HEADER_AGENT_ID, PKG_VERSION};

// Re-export L0 modules under `crate::`.
pub(crate) use ai_memory_core::content_patch;
pub(crate) use ai_memory_core::errors;
pub(crate) use ai_memory_core::harness;
pub(crate) use ai_memory_core::kg;
pub(crate) use ai_memory_core::models;
#[cfg(test)]
pub(crate) use ai_memory_core::models::workspace_paths;
pub(crate) use ai_memory_core::notify_dedup;
pub(crate) use ai_memory_core::parsing;
pub(crate) use ai_memory_core::partition;
pub(crate) use ai_memory_core::profile;
pub(crate) use ai_memory_core::sizes;
pub(crate) use ai_memory_core::toon;
pub(crate) use ai_memory_core::url_display;
pub(crate) use ai_memory_core::validate;
pub(crate) use ai_memory_core::visibility;

// Re-export L1 modules under `crate::`.
pub(crate) use ai_memory_security::agent_key_file;
pub(crate) use ai_memory_security::approvals;
pub(crate) use ai_memory_security::audit;
pub(crate) use ai_memory_security::config;
pub(crate) use ai_memory_security::coordination_audit;
pub(crate) use ai_memory_security::coordination_guard;
pub(crate) use ai_memory_security::egress;
#[cfg(test)]
pub(crate) use ai_memory_security::enterprise_federation_posture;
#[cfg(test)]
pub(crate) use ai_memory_security::export_sealed;
pub(crate) use ai_memory_security::governance;
pub(crate) use ai_memory_security::governance as permissions;
pub(crate) use ai_memory_security::identity;
pub(crate) use ai_memory_security::logging;
pub(crate) use ai_memory_security::metrics;
pub(crate) use ai_memory_security::ns_standard_ancestor;
pub(crate) use ai_memory_security::quotas;
pub(crate) use ai_memory_security::role_grounding;
pub(crate) use ai_memory_security::secret_screen;
pub(crate) use ai_memory_security::security_profile;
pub(crate) use ai_memory_security::signed_events;
pub(crate) use ai_memory_security::swarm_guard;
pub(crate) use ai_memory_security::tls_bootstrap;
pub(crate) use ai_memory_security::trust;

// Re-export L2 modules under `crate::`.
pub(crate) use ai_memory_ml::embeddings;
pub(crate) use ai_memory_ml::hnsw;
pub(crate) use ai_memory_ml::llm;
pub(crate) use ai_memory_ml::reranker;
#[cfg(feature = "vectorlite")]
#[allow(unused_imports)]
pub(crate) use ai_memory_ml::vectorlite;

// Re-export L3a + L3b modules under `crate::`.
pub(crate) use ai_memory_store_sqlite::actions;
pub(crate) use ai_memory_store_sqlite::checkpoints;
pub(crate) use ai_memory_store_sqlite::confidence;
pub(crate) use ai_memory_store_sqlite::corroboration;
pub(crate) use ai_memory_store_sqlite::observations;
pub(crate) use ai_memory_store_sqlite::routines;
pub(crate) use ai_memory_store_sqlite::signals;
pub(crate) use ai_memory_store_sqlite::storage;
pub(crate) use ai_memory_store_sqlite::storage as db;

// Re-export L4 engine + federation modules under `crate::`.
pub(crate) use ai_memory_engine::atomisation;
pub(crate) use ai_memory_engine::autonomy;
pub(crate) use ai_memory_engine::background;
pub(crate) use ai_memory_engine::boot_cluster;
#[allow(unused_imports)]
pub(crate) use ai_memory_engine::curator;
pub(crate) use ai_memory_engine::decision;
pub(crate) use ai_memory_engine::hooks;
pub(crate) use ai_memory_engine::multistep_ingest;
pub(crate) use ai_memory_engine::notification;
pub(crate) use ai_memory_engine::recover;
pub(crate) use ai_memory_engine::reload;
pub(crate) use ai_memory_engine::subscriptions;
pub(crate) use ai_memory_engine::synthesis;
pub(crate) use ai_memory_engine::transcripts;
pub(crate) use ai_memory_engine::write_events;

pub(crate) use ai_memory_federation as federation;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub(crate) use ai_memory_test_support::tmp_retain as test_tmp_retain;
#[cfg(test)]
pub(crate) mod test_resolver {
    pub(crate) use ai_memory_test_support::cfg_test_modules;
}

// --- Layer 0: leaf constants, schemas, transport guards ---
pub mod error_text;
pub mod jsonrpc;
pub mod param_guard;
pub mod param_names;
pub(crate) mod schema_enum;
pub mod server_identity;
pub mod shutdown;
pub mod stdio_drain;
pub(crate) mod stdio_guard;
pub(crate) mod tool_schema;

// --- Layer 1: protocol framing, audit bridge, namespace standards, governance gates, backfill ---
mod ack_barrier;
mod audit_bridge;
mod backfill;
pub mod governance_gates;
mod namespace_standard;
mod protocol;
mod read_only_tools;

// --- Layer 2.5: signal hooks bridge ---
mod signal_hooks;

// --- Layer 3: registry & wire catalog ---
pub mod registry;
mod registry_wire;
pub mod tool_sizes;

// --- Layer 4: dispatch & stdio server ---
mod dispatch;
#[doc(hidden)]
pub mod dispatch_test_hook;
mod dispatch_wrappers;
mod server;

// --- Test-only sibling suites & shared test guards ---
#[cfg(test)]
mod param_numeric_3374_tests;
#[cfg(test)]
mod param_shapes_3365_tests;
#[cfg(test)]
pub(crate) mod parity_test_helpers;
#[cfg(test)]
mod provider_echo_sinks_3648_tests;
#[cfg(test)]
mod provider_redaction_3648_tests;
#[cfg(test)]
mod registry_tests;
mod rga_multistep_dispatch_8443_tests;
#[cfg(test)]
mod span_capture_4088_tests;

// L0.7-3 Tier B chunk-A — shared test-only mutex serialising tests across
// submodules that mutate the process-wide permission rules registry.
#[cfg(test)]
pub(crate) static SHARED_PERMISSION_RULES_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

// --- Public & crate-internal re-exports (preserves exact `crate::*` surface) ---
#[cfg(test)]
use crate::config::FeatureTier;
pub use backfill::embed_rows_with_fallback;
pub use backfill::{
    BackfillProgress, DEFAULT_EMBED_BACKFILL_BATCH_SIZE, run_embedding_backfill,
    run_embedding_backfill_bounded, run_embedding_backfill_with_batch_size,
};
#[cfg(test)]
use dispatch::handle_request;
pub use governance_gates::consult_pre_event_gate;
pub use governance_gates::{
    consult_pre_governance_decision_gate, install_pre_event_enforce_gate_for_tests,
    pre_event_gate_installed,
};
#[cfg(test)]
use protocol::RpcRequest;
pub use protocol::prompt_definitions;
#[cfg(test)]
pub(crate) use registry_wire::families_overview;
#[cfg(test)]
pub(crate) use registry_wire::trim_optional_params;
pub use registry_wire::{
    handle_capabilities_family, overlay_tool_payloads, tool_definitions,
    tool_definitions_for_profile, tool_definitions_for_profile_verbose,
};
#[cfg(test)]
use serde_json::{Value, json};
pub use server::run_mcp_server;
#[cfg(test)]
use signal::{handle_signal_send, handle_signal_send_with_hooks};
pub use stdio_drain::{MCP_MAX_DRAIN_BYTES, MCP_MAX_LINE_BYTES};
#[cfg(test)]
use update::handle_update;

// ---------------------------------------------------------------------------
// Submodule declarations — tool handler files
// ---------------------------------------------------------------------------
// Each MCP handler (or small cluster of related handlers) lives in its own
// file under src/mcp/tools/. We reference them with #[path] so they are
// direct children of the `mcp` module, which gives us clean `pub use`
// re-exports without a visibility-chain headache.
//
// items marked pub(crate) in the orignal stay pub(crate);
// items marked pub stay pub;
// private helpers stay private within their file.

// Registry is already declared above (pub(super) mod registry;).
// tools/ directory: each file = one tool module under mcp.

#[path = "tools/action.rs"]
mod action;
#[path = "tools/agent.rs"]
mod agent;
#[path = "tools/archive.rs"]
mod archive;
#[path = "tools/auto_tag.rs"]
mod auto_tag;
#[path = "tools/capabilities.rs"]
mod capabilities;
#[path = "tools/signal.rs"]
mod signal;
// v0.8.0 Pillar 1 (#1709) — `memory_checkpoint_*` MCP tools over the
// `crate::checkpoints` attested-checkpoint coordination substrate.
#[path = "tools/checkpoint.rs"]
mod checkpoint;
// v0.8.0 Pillar 1 (#1709) — `memory_routine_*` MCP tools over the
// `crate::routines` parameterised action+edge template substrate.
#[path = "tools/routine.rs"]
mod routine;
// v0.7.0 #1389 L4 — host-volunteered turn capture per RFC-0001
// (`docs/rfc/RFC-0001-mcp-turn-capture.md`). Substrate-side handler
// for the protocol-level fix that closes the #1388 substrate failure
// mode without coupling to host-internal transcript formats.
#[path = "tools/capture_turn.rs"]
mod capture_turn;
#[path = "tools/check_duplicate.rs"]
mod check_duplicate;
#[path = "tools/consolidate.rs"]
mod consolidate;
// v0.7.0 WT-1-C — curator-pass atomisation tool (memory_atomise).
#[path = "tools/atomise.rs"]
mod atomise;
// v0.7.0 Form 3 (issue #756) — multi-step ingest orchestrator tool.
// Surfaces the [`crate::multistep_ingest`] subsystem at Family::Power.
#[path = "tools/delete.rs"]
mod delete;
#[path = "tools/detect_contradiction.rs"]
mod detect_contradiction;
#[path = "tools/entity_get_by_alias.rs"]
mod entity_get_by_alias;
#[path = "tools/entity_register.rs"]
mod entity_register;
#[path = "tools/expand_query.rs"]
mod expand_query;
#[path = "tools/find_paths.rs"]
mod find_paths;
// v0.9.0 G13-mem (#1859) — derivation lineage-DAG walk.
#[path = "tools/forget.rs"]
mod forget;
#[path = "tools/get.rs"]
mod get;
#[path = "tools/get_taxonomy.rs"]
mod get_taxonomy;
#[path = "tools/ingest_multistep.rs"]
mod ingest_multistep;
#[path = "tools/kg_invalidate.rs"]
mod kg_invalidate;
#[path = "tools/kg_query.rs"]
mod kg_query;
#[path = "tools/kg_timeline.rs"]
mod kg_timeline;
#[path = "tools/lineage.rs"]
mod lineage;
#[path = "tools/link.rs"]
mod link;
#[path = "tools/list.rs"]
mod list;
#[path = "tools/load_family.rs"]
pub mod load_family;
#[path = "tools/namespace.rs"]
mod namespace;
#[path = "tools/notify.rs"]
mod notify;
// v0.7.0 QW-3 follow-up — context-offload substrate primitive
// (memory_offload + memory_deref). Family::Power registration; handlers
// live at src/mcp/tools/offload.rs.
#[path = "tools/offload.rs"]
mod offload;
#[path = "tools/pending.rs"]
mod pending;
#[path = "tools/promote.rs"]
mod promote;
#[path = "tools/quota_status.rs"]
mod quota_status;
// v0.7.0 (issue #691) — substrate-level agent-action rules engine.
#[path = "tools/check_agent_action.rs"]
mod check_agent_action;
// PR-C pg-parity (5-agent vote 4d3ea1c5) — `pub(crate)` so the SAL
// adapters (`store::sqlite`, `store::postgres`) can reuse the recall
// decorator's `latest_link_attest_level_many` free-fn + `attest_rank`
// SSOT for the postgres verbose-recall parity method.
#[path = "tools/recall.rs"]
pub(crate) mod recall;
#[path = "tools/recall_decorate.rs"]
pub(crate) mod recall_decorate;
// v0.7.0 Provenance Gap 3 (#886) — recall-consumption observation tier.
#[path = "tools/recall_observations.rs"]
mod recall_observations;
#[path = "tools/reflect.rs"]
mod reflect;
#[path = "tools/reflection_origin.rs"]
mod reflection_origin;
// v0.7.0 QW-1 — file-backed reflection chain export.
#[path = "tools/export_reflection.rs"]
mod export_reflection;
// v0.7.0 QW-2 — Persona-as-artifact substrate handlers.
#[path = "tools/persona.rs"]
mod persona;
// v0.7.0 Form 5 (issue #758) — calibration sweep over the shadow-mode
// observation table. Family::Power operator surface.
#[path = "tools/calibrate_confidence.rs"]
mod calibrate_confidence;
// v0.7.0 L2-3 (issue #668) — Reflection invalidation propagation.
#[path = "tools/dependents_of_invalidated.rs"]
mod dependents_of_invalidated;
#[path = "tools/replay.rs"]
mod replay;
#[path = "tools/rule_list.rs"]
mod rule_list;
#[path = "tools/search.rs"]
mod search;
#[path = "tools/session_start.rs"]
mod session_start;
// v0.7.0 issues #224 + #311 — `memory_share` tool (Family::Power).
// Module declaration restored by D1.6 (#987) so the `McpTool` impl
// in `tools/share.rs` compiles as part of the crate and
// [`crate::registry::registered_tools`] can name it.
//
// v0.7.0 #1095 — made `pub` so the HTTP `handlers::share::share_memory`
// handler (the SR-4 three-surface parity closeout) can call
// `share::handle_share` against the shared substrate primitive.
#[path = "tools/corroborate.rs"]
mod corroborate;
#[path = "tools/cost.rs"]
mod cost;
#[path = "tools/share.rs"]
pub mod share;
#[path = "tools/store/mod.rs"]
mod store;
/// Test-only re-export of the #9367 HTTP forwarder helpers for relocated
/// integration tests (`tests/it_sqlite_mcp/forward_key_daemon_9367.rs` and
/// `tests/it_pg_pool_protocol/forward_key_daemon_9367_pg.rs`, #10749).
#[cfg(any(test, feature = "test-support"))]
pub mod test_forward_9367 {
    pub use super::store::transport::{
        forward_action_transition_to_http, forward_signal_send_to_http, forward_store_to_http,
    };
}
#[cfg(any(test, feature = "test-support"))]
pub use registry::tool_names as test_tool_names;
#[path = "tools/subscribe.rs"]
mod subscribe;
#[path = "tools/swarm_rewind.rs"]
mod swarm_rewind;
#[path = "tools/update.rs"]
mod update;
#[path = "tools/verify.rs"]
mod verify;
// v0.7.0 L1-5 — Agent Skills ingestion substrate (Pillar 1.5).
// #1933 — shared bounded zstd decoder for every skill blob decode.
#[path = "tools/skill_export.rs"]
mod skill_export;
#[path = "tools/skill_get.rs"]
mod skill_get;
#[path = "tools/skill_integrity.rs"]
mod skill_integrity;
#[path = "tools/skill_list.rs"]
mod skill_list;
// #9174 R2 — the one closed vocabulary of a skill read / export failure.
#[path = "tools/skill_read_text.rs"]
mod skill_read_text;
#[path = "tools/skill_register.rs"]
mod skill_register;
#[path = "tools/skill_resource.rs"]
mod skill_resource;
#[path = "tools/skill_retire.rs"]
mod skill_retire;
#[path = "tools/skill_zstd.rs"]
mod skill_zstd;
// v0.7.0 L2-6 (issue #671) — closing the recursive-learning loop:
// reflections become skills become reusable knowledge.
#[path = "tools/skill_promote.rs"]
mod skill_promote;
// v0.7.0 L2-7 (issue #672) — reflection-skill composition declaration.
#[path = "tools/skill_compositional_context.rs"]
mod skill_compositional_context;
// v0.7.0 #972 D1.4 (#985) — shared test helpers for the per-tool
// schema-parity tests added under D1.4. Reuses the allowed-diffs
// catalog documented in d1_2_983_tests.
#[cfg(test)]
#[path = "tools/d1_4_985_helpers.rs"]
pub(crate) mod d1_4_985_helpers;

// ---------------------------------------------------------------------------
// Re-exports — preserve exact `crate::*` pub surface (zero new pub items)
// ---------------------------------------------------------------------------
// These items were `pub` in the original mcp.rs and are accessed by
// handlers.rs / sizes.rs / main.rs / integration tests via `crate::*`.
pub use capabilities::{
    CapabilitiesAccept, build_agent_permitted_families, build_capabilities_describe_to_user,
    build_capabilities_summary, build_capabilities_tools, effective_tier_label,
    format_rule_summary, handle_capabilities_with_conn, handle_capabilities_with_conn_v3,
};
pub use find_paths::handle_find_paths;
// v0.9.0 G13-mem (#1859) — CLI parity export: `ai-memory lineage`
// dispatches into the same substrate primitive the MCP `memory_lineage`
// tool consumes, guaranteeing wire envelope parity across surfaces.
pub use lineage::{LINEAGE_DIRECTION_ANCESTORS, LINEAGE_DIRECTION_DESCENDANTS, handle_lineage};
// v0.7.0 ARCH-3 / FX-12 — CLI parity exports for handlers previously
// private to the MCP module (`pub(super)`). The CLI subcommands under
// `src/cli/commands/kg_query.rs` / `src/cli/commands/check_duplicate.rs`
// dispatch into the same substrate primitives the MCP tools consume,
// guaranteeing wire envelope parity across the three surfaces.
pub use check_duplicate::handle_check_duplicate;
pub use corroborate::handle_corroborate;
// v0.7.0 #1443 — CLI parity export for `ai-memory expand`. The
// subcommand under `src/cli/commands/expand.rs` dispatches into this
// same substrate primitive the MCP `memory_expand_query` tool consumes,
// guaranteeing the expanded-terms set is byte-equal across the three
// surfaces.
pub use expand_query::handle_expand_query;
pub use kg_query::handle_kg_query;
// #3064 lane L-PGP family F2 — `pick_family_for_intent` + `smart_load_envelope`
// are the pure routing/wire halves of `handle_smart_load`, re-exported so the
// postgres HTTP branch shares them instead of carrying a drift-prone copy.
pub use load_family::{
    handle_load_family, handle_smart_load, pick_family_for_intent, smart_load_envelope,
};
pub use namespace::AUDIT_KIND_NAMESPACE_CLEAR_STANDARD;
pub use namespace::authorize_namespace_standard_bind;
// #2542 — consumed only by the SAL/postgres HTTP funnel (the sqlite HTTP path
// delegates parent authorization to `handle_namespace_set_standard`).
#[cfg(feature = "sal")]
pub use namespace::authorize_namespace_standard_parent;
#[cfg(feature = "sal")]
pub use namespace::merge_governance_for_response;
// v0.7.0 G-PHASE-E-2 (#707) — promoted to `pub` so the integration
// regression at `tests/g_phase_e_2_namespace_set_standard_governance_passthrough.rs`
// can exercise the merge path directly. The handler is still routed
// through the MCP dispatch above; the `pub` re-export is purely so
// external test harnesses can pin the substrate behaviour without
// going through stdio JSON-RPC.
//
// v0.7.0 #1326 — `handle_namespace_get_standard` promoted to `pub`
// on the same rationale so the get-side governance pass-through
// regression at `tests/issue_1326_*.rs` can pin the surface without
// stdio JSON-RPC scaffolding.
pub use namespace::{
    handle_namespace_clear_standard, handle_namespace_clear_standard_trusted,
    handle_namespace_get_standard, handle_namespace_set_standard,
    handle_namespace_set_standard_trusted,
};
pub use notify::DEDUP_HIT_FIELD;
pub use notify::{handle_inbox, handle_notify};
pub use notify::{handle_notify_as_sender, handle_notify_as_sender_stamped};
#[cfg(feature = "sal")]
pub use notify::{inbox_envelope, inbox_message, notify_receipt};
pub use pending::{handle_pending_approve, handle_pending_reject};
// v0.7.0 #1389 L4 — host-volunteered turn capture per RFC-0001.
// #1416 — `prepare_capture_turn` + the request type are re-exported so
// the HTTP `POST /api/v1/capture_turn` route reuses the exact same
// validation + Memory/SignedEvent construction as the MCP tool.
pub use capture_turn::{MemoryCaptureTurnRequest, handle_capture_turn, handle_capture_turn_auto};
// `prepare_capture_turn` is `pub(crate)` — re-export at crate visibility so
// the HTTP handler (`crate::handlers::capture_turn`) can reach it without
// widening the MCP tool's surface to the public API.
pub use capture_turn::prepare_capture_turn;
pub use quota_status::handle_quota_status;
// v0.7.0 (issue #691) — substrate-level agent-action rules engine.
pub use check_agent_action::handle_check_agent_action;
pub use recall::handle_recall;
pub use recall::handle_recall_caller;
pub use recall::handle_recall_with_pre_recall_hook;
// v0.7.x #1155 / FX-4 PERF-2 (2026-05-26) — batched front-end
// consumed by the HTTP recall handler when releasing the DB mutex
// around the per-row `latest_link_attest_level` lookup. One IN(...)
// SQL emit replaces N round-trips, so the re-acquired lock window
// on the verbose-provenance branch shrinks from O(N) to O(1) DB
// round-trips. The legacy per-row `decorate_memory` is still
// consumed inside the MCP module by `handle_recall_dto`; the HTTP
// surface routes through `decorate_memory_many` instead.
//
// Exposed as `pub` (not `pub(crate)`) so the FX-4 regression suite
// at `tests/recall_no_lock_across_hnsw.rs` can pin the wire-shape
// parity between this batched front-end and the legacy per-row
// `decorate_memory`. The internal `latest_link_attest_level_many`
// helper stays `pub(crate)` because the test only needs to verify
// the composed behaviour, not the raw lookup map.
pub use recall::decorate_memory_many;
// v0.7.0 Provenance Gap 3 (#886) — recall-consumption observation tier.
// `handle_recall_observations` lives in `src/mcp/tools/recall_observations.rs`
// (sibling-agent landing); the function is dispatched via
// `dispatch_memory_recall_observations` below.
pub use recall_observations::handle_recall_observations;
// Consumed only by the postgres SAL HTTP branch in `route_1111` (sal-gated).
#[cfg(feature = "sal")]
pub use recall_observations::{
    DEFAULT_LIMIT as RECALL_OBS_DEFAULT_LIMIT, MAX_LIMIT as RECALL_OBS_MAX_LIMIT,
};
pub use replay::handle_replay;
pub use rule_list::handle_rule_list;
pub use session_start::handle_session_start;
// FBL-09 — re-export the session_start mode SSOT so the HTTP handler's
// postgres branch (src/handlers/hook_subscribers.rs) tags its response
// with the same `mode` literal without duplicating the string. Gated on
// `sal` because that postgres branch is its only consumer (the sqlite
// path uses the in-module const directly).
#[cfg(feature = "sal")]
pub use session_start::SESSION_START_MODE;
pub use subscribe::handle_unsubscribe;
pub use subscribe::{
    handle_list_subscriptions_as_caller, handle_subscribe_as_created_by,
    handle_unsubscribe_as_caller,
};
// v0.7.0 ARCH-3 / FX-C3 (#batch2) — CLI parity exports for the
// subscribe family + entity family + kg admin family + multistep
// ingest + reflect/dependents/origin/quota observers. Promoted from
// pub(super)/pub(crate) so the new CLI subcommands under
// `src/cli/commands/*.rs` can dispatch into the same substrate
// primitives the MCP tools consume.
pub use cost::handle_cost;
pub use entity_get_by_alias::handle_entity_get_by_alias;
pub use entity_register::handle_entity_register;
pub use ingest_multistep::{IngestMultistepHandler, handle_ingest_multistep};
pub use kg_invalidate::handle_kg_invalidate;
pub use kg_timeline::handle_kg_timeline;
pub use subscribe::{handle_list_subscriptions, handle_subscribe};
/// Boids item 3 part 2 — shared with `handlers::swarm_rewind_http` so the HTTP
/// route resolves targets and renders the envelope exactly as the MCP tool does.
pub use swarm_rewind::{
    TARGET_KIND_CHECKPOINT as REWIND_TARGET_KIND_CHECKPOINT,
    TARGET_KIND_MEMORY as REWIND_TARGET_KIND_MEMORY,
    checkpoint_has_no_root as rewind_checkpoint_has_no_root,
    checkpoint_root_memory_id as checkpoint_rewind_root,
    checkpoint_root_not_found as rewind_checkpoint_root_not_found,
    render_report as render_swarm_rewind_report, target_not_found as rewind_target_not_found,
};
pub use swarm_rewind::{handle_swarm_rewind, handle_swarm_rewind_with_auto_freeze};
pub use verify::handle_verify;
// v0.7.0 L1-5 / L2-6 — test-and-integration access to the skill
// substrate handlers. These are public so the L2-6 regression suite
// (`tests/skill_promote_test.rs`) can drive the full promote → export
// → re-register round-trip without needing the stdio JSON-RPC layer.
//
// v0.7.0 Cluster E API-2 (issue #767) — extended the public re-export
// set so the new CLI subcommands under `src/cli/commands/skill.rs`
// and the HTTP routes under `src/handlers/http.rs` can dispatch into
// the same substrate without re-implementing business logic. CLI/HTTP
// parity with the seven MCP `memory_skill_*` tools is the contract.
pub use skill_compositional_context::handle_skill_compositional_context;
pub use skill_export::{
    DEFAULT_EXPORT_DIR_NAME, EXPORT_FRONTMATTER_REFUSED, EXPORT_GOVERNANCE_REFUSED,
    EXPORT_RESOURCE_PATH_REFUSED, SKILLS_EXPORT_ROOT_ENV, SkillExportClass, SkillExportFailure,
    classify_skill_export_failure, handle_skill_export, handle_skill_export_classified,
    handle_skill_export_in_root,
};
pub use skill_get::handle_skill_get;
// #8834 (code LOW 4) — test fixtures only; never in the release lib surface.
#[cfg(any(test, feature = "test-support"))]
pub use skill_integrity::reseal_skill_digest_for_tests;
// #8832 (B-11) — the HTTP register route maps the typed refusal class to
// its status and wire `code`.
pub use skill_integrity::RegisterMetadataRefusal;
pub use skill_list::{SKILL_LIST_PAGE_LIMIT, handle_skill_list};
pub use skill_promote::handle_skill_promote_for_caller;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn handle_skill_promote_for_caller_for_test(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    caller: &str,
    read_caller: Option<&str>,
    principal: &crate::identity::object_owner::MutationPrincipal,
) -> anyhow::Result<serde_json::Value> {
    skill_promote::handle_skill_promote_for_caller(
        conn,
        params,
        active_keypair,
        caller,
        read_caller,
        principal,
    )
}
pub use skill_promote::handle_skill_promote_from_reflection;
pub use skill_read_text::SkillReadClass;
pub use skill_register::handle_skill_register;
pub use skill_register::handle_skill_register_as;
pub use skill_resource::handle_skill_resource;
pub use skill_retire::{handle_skill_delete, handle_skill_retire};

// v0.7.0 #1111 — public re-exports for the HTTP-route closeout. The
// six MCP handlers below were `pub(super)` so external callers couldn't
// reach them; the HTTP routes in src/handlers/<name>.rs need a stable
// path. Wire shape is preserved verbatim — the HTTP handlers are thin
// wrappers around these. Pre-#1111 the HTTP routes were missing
// entirely (SR-4 three-surface-parity audit gap).
pub use calibrate_confidence::handle_calibrate_confidence;
pub use dependents_of_invalidated::handle_dependents_of_invalidated;
pub use export_reflection::handle_export_reflection;
pub use export_reflection::handle_export_reflection_for_caller;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use export_reflection::{
    handle_export_reflection_with_reader,
    read_reflection_member_for_test as read_reflection_member, row_version_mismatch_msg,
};
pub use pending::{DlqListError, handle_subscription_dlq_list, handle_subscription_dlq_list_for};
pub use reflect::{handle_reflect, handle_reflect_caller};
// Consumed only by the postgres SAL HTTP branch in `route_1111`, which is
// `#[cfg(feature = "sal")]` — gate the re-export so a non-sal build does
// not flag it unused.
#[cfg(feature = "sal")]
pub use reflect::{map_reflect_error_to_wire_string, parse_reflect_input};
pub use reflection_origin::handle_reflection_origin;
pub use subscribe::handle_subscription_replay;

/// #913 (security-medium / SOC2, 2026-05-19) — test-only dispatcher
/// into `handle_archive_purge`. The handler is `pub(super)` in the
/// archive module so external regression tests cannot reach it
/// directly. Mirrors `dispatch_handle_link_for_test`'s rationale.
#[doc(hidden)]
pub fn handle_archive_purge_for_test(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    archive::handle_archive_purge(conn, params)
}

/// v0.7.0 L2-3 (issue #668) — test-only dispatcher into
/// `handle_link`. Re-exports the handler at a stable
/// `ai_memory::mcp::dispatch_handle_link_for_test` path so the
/// `tests/notification.rs` integration test can drive the supersedes
/// path end-to-end without re-creating the JSON-RPC wire layer. Not
/// part of the production wire surface — the production call site
/// is the JSON-RPC dispatch in `handle_request`.
#[doc(hidden)]
pub fn dispatch_handle_link_for_test(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    params: &serde_json::Value,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<serde_json::Value, String> {
    link::handle_link(conn, db_path, params, active_keypair)
}

/// v0.7.0 L2-3 (issue #668) — test-only dispatcher into
/// `handle_dependents_of_invalidated`. Mirrors
/// `dispatch_handle_link_for_test`'s rationale.
#[doc(hidden)]
pub fn dispatch_handle_dependents_for_test(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
    caller: Option<&str>,
) -> Result<serde_json::Value, String> {
    dependents_of_invalidated::handle_dependents_of_invalidated(conn, params, caller)
}

/// v0.7.0 (issue #691) — accessor for the stable
/// `governance.not_available_over_mcp` error string. Consumed by
/// `tests/governance_immutability.rs` to pin the wire vocabulary
/// across versions. A future PR that wires the mutation refusal
/// dispatch can re-use this constant directly rather than copy-
/// pasting the message.
#[must_use]
pub fn tools_check_agent_action_mutation_disabled_error() -> &'static str {
    check_agent_action::MCP_MUTATION_DISABLED_ERROR
}

/// v0.7.0 #972 D1.7 (#988) — test-only re-export bundle for the
/// per-tool `<Tool>Request` request structs that back the schemars-
/// derived `inputSchema` published in [`registry::tool_definitions`].
/// Consumed by `tests/mcp_schema_handler_parity.rs` to pin the
/// compile-time schema↔handler invariant: every property advertised
/// on the wire MUST round-trip into the `<Tool>Request` struct via
/// `serde_json::from_value`. The bundle is `#[doc(hidden)]` so it
/// stays out of the rustdoc surface; production wire paths still
/// resolve through the `McpTool::input_schema()` trait method.
#[doc(hidden)]
pub mod schema_handler_parity_test_exports {
    pub use super::capabilities::CapabilitiesRequest;
    pub use super::link::LinkRequest;
    pub use super::pending::PendingApproveRequest;
    pub use super::store::StoreRequest;
    pub use crate::models::recall_request::RecallRequest;
}

/// v0.7.0 WT-1-C — test-only re-export bundle for the
/// `memory_atomise` MCP handler. Mirrors
/// [`dispatch_handle_link_for_test`]'s rationale: the integration
/// suite at `tests/wt1c_mcp_atomise.rs` drives the handler directly
/// without spinning up the stdio loop, so the handler symbol and
/// the handler bundle struct need a stable `ai_memory::mcp::tools::`
/// path. The production wire path remains the JSON-RPC dispatch in
/// `handle_request`.
pub mod tools {
    // #3064 lane L-PGP family F5 — `atomise_precheck` (+ its two result
    // types) is the DB-FREE prologue the HTTP surface answers with; see
    // `handlers::route_1111::atomise_http_via_store`.
    pub use super::atomise::{
        AtomiseArgs, AtomisePrecheck, AtomiseToolHandler, atomise_precheck, handle_atomise,
    };

    /// v0.7.0 multi-agent literal-sweep (scanner B finding F-B3.x) —
    /// re-export the canonical on-conflict enum so external consumers
    /// (HTTP handler at `src/handlers/create.rs`) can route through
    /// `OnConflictMode::parse` as a single SSOT instead of carrying
    /// their own inline string-allowlist match for the closed set
    /// `error | merge | version`.
    pub use super::store::OnConflictMode;

    // v0.7.0 #1325 — re-export the canonical `tool_examples`
    // catalog so the regression test at
    // `tests/issue_1325_reflect_caller_depth.rs` and
    // `tests/issue_1327_skill_register_docstring_example.rs` can
    // pin the docstring-example invariants without going through
    // the full `memory_capabilities` envelope.
    pub mod capabilities {
        pub use super::super::capabilities::tool_examples;
    }

    // v0.7.0 #1327 — re-export the canonical SkillRegisterRequest
    // struct + handler so the regression test at
    // `tests/issue_1327_skill_register_docstring_example.rs` can
    // parse the docstring example through the actual parser shape.
    pub mod skill_register {
        pub use super::super::skill_register::{SkillRegisterRequest, handle_skill_register};
    }

    // #3381/#3523: isolated auto-tag envelope tests use the same cfg-gated entry pattern.
    #[cfg(any(test, feature = "test-support"))]
    pub use super::auto_tag::handle_auto_tag_for_tests;

    // #3383/#3523/#10749: isolated GC tests run in `tests/it_sqlite_governance/archive_gc_3383.rs`
    // via this cfg-gated entry instead of a `#[path]` escape out of `src/`.
    #[cfg(any(test, feature = "test-support"))]
    pub use super::archive::handle_gc_for_tests;

    // v1.0.0 #3523 — re-export the TEST-ONLY entry to the caller-scoped
    // contradiction handler so the five `*_3387` cases can run in their OWN
    // PROCESS (`tests/detect_contradiction_3387.rs`) per the #3475 pattern,
    // instead of as victims inside the shared `cargo test --lib` binary.
    // `cfg`-gated on both sides, so `cargo build --release` compiles neither
    // the wrapper nor this re-export.
    #[cfg(any(test, feature = "test-support"))]
    pub use super::detect_contradiction::handle_detect_contradiction_for_tests;

    // v0.7.0 Form 3 (issue #756) — multi-step ingest orchestrator
    // handler + bundle. Integration test at
    // `tests/form_3_multistep_ingest.rs` drives the handler directly
    // through this re-export.
    pub use super::ingest_multistep::{IngestMultistepHandler, handle_ingest_multistep};

    /// v0.7.0 issue #863 — re-export the substrate-shared check-action
    /// helpers so the CLI subcommand `ai-memory governance check-action`
    /// (`src/cli/governance_check_action.rs`) can reuse the exact same
    /// rule-engine path as the MCP tool `memory_check_agent_action`.
    /// DRY: there is one implementation of "evaluate an agent action
    /// against the rules table"; both the MCP tool and the CLI verb
    /// funnel into it.
    pub mod check_agent_action {
        pub use super::super::check_agent_action::{
            DEFAULT_AGENT_ID, build_action, handle_check_agent_action, run_check,
            run_check_attributed,
        };
    }

    // v0.7.0 COV-8 (Cluster D, issue #767) — re-export the
    // `memory_kg_invalidate` substrate handler so the K9
    // governance-gate regression test
    // (`tests/k9_kg_invalidate_governance_gate.rs`) can drive it
    // directly. The handler stays read-only from the perspective of
    // external callers; the surface change is test-visibility only.
    pub mod kg_invalidate {
        pub use super::super::kg_invalidate::handle_kg_invalidate;
    }

    /// Issue #831 — re-export the `memory_promote` substrate handler so
    /// the lifecycle regression test (`tests/lifecycle_ttl_and_promote.rs`)
    /// can drive it directly without going through the stdio loop. Pins
    /// both the default (jump-to-long) and the `target_tier=mid`
    /// stepwise behaviour of the MCP tool.
    #[doc(hidden)]
    pub fn handle_promote_for_tests(
        conn: &rusqlite::Connection,
        db_path: &std::path::Path,
        params: &serde_json::Value,
        mcp_client: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        super::promote::handle_promote(conn, db_path, params, mcp_client)
    }

    /// v0.7.x Form 1/2 acceptance tests need to drive the `memory_store`
    /// MCP write path from an integration test crate. Thin pass-through
    /// to the internal `handle_store` dispatch. Not part of the supported
    /// public wire API — operators keep using MCP / HTTP / CLI.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn handle_store_for_tests(
        conn: &rusqlite::Connection,
        db_path: &std::path::Path,
        params: &serde_json::Value,
        embedder: Option<&dyn crate::embeddings::Embed>,
        llm: Option<&crate::llm::OllamaClient>,
        vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
        resolved_ttl: &crate::config::ResolvedTtl,
        autonomous_hooks: bool,
        mcp_client: Option<&str>,
        federation_forward_url: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        handle_store_with_atomise_for_tests(
            conn,
            db_path,
            params,
            embedder,
            llm,
            vector_index,
            resolved_ttl,
            autonomous_hooks,
            mcp_client,
            federation_forward_url,
            crate::hooks::pre_store::AtomiseWiring::default(),
        )
    }

    /// v1.0.0 #2983 — the atomisation-aware twin of
    /// [`handle_store_for_tests`], which injects the LIVE
    /// [`crate::hooks::pre_store::AtomiseWiring`] explicitly.
    ///
    /// Pre-#2983 the integration suite installed a process-wide `OnceLock`
    /// dispatch instead, which is exactly why its assertions had to hedge
    /// (`known.contains(&tag)`): the slot was one-shot per PROCESS, so a
    /// test could never know whose atomiser it got, nor re-install a
    /// different mock between cases. With the wiring threaded, every
    /// atomisation assertion is EXACT and order-independent.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn handle_store_with_atomise_for_tests(
        conn: &rusqlite::Connection,
        db_path: &std::path::Path,
        params: &serde_json::Value,
        embedder: Option<&dyn crate::embeddings::Embed>,
        llm: Option<&crate::llm::OllamaClient>,
        vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
        resolved_ttl: &crate::config::ResolvedTtl,
        autonomous_hooks: bool,
        mcp_client: Option<&str>,
        federation_forward_url: Option<&str>,
        atomise: crate::hooks::pre_store::AtomiseWiring<'_>,
    ) -> Result<serde_json::Value, String> {
        super::store::handle_store(
            conn,
            db_path,
            params,
            embedder,
            llm,
            vector_index,
            resolved_ttl,
            autonomous_hooks,
            mcp_client,
            federation_forward_url,
            // Issue #1239 — integration-test entry point: no keypair.
            // Synthesis Update / Delete supersedes-edge emission falls
            // back to `attest_level='unsigned'` per
            // `create_link_signed`'s documented contract when keypair
            // is None.
            None,
            atomise,
        )
    }
}

// #3363 — caller-principal-binding regression suite re-exports.
pub use action::handle_action_create;
pub use agent::handle_agent_register;
pub use persona::handle_persona_generate as persona_generate_call;
pub use routine::handle_routine_create;

/// v0.7.0 L2-7 (issue #672) — integration-test entry point for
/// `memory_skill_compositional_context`. Hides the internal
/// `pub(super)` handler symbol from integration tests while still
/// keeping the production dispatch identical (no second copy of the
/// routing logic, no jsonrpc envelope construction for callers that
/// only want the tool's response). Other handlers cross the
/// integration-test boundary via direct SQL fixtures and the
/// capabilities harness — composing skills need the handler itself, so
/// this shim mirrors the dispatch arm used in `handle_request`.
///
/// Returns the handler's `Result<Value, String>` as-is so test code can
/// assert on both success and error shapes without having to peel a
/// `serde_json::Value` envelope.
///
/// # Errors
///
/// Forwards the handler's error string verbatim (the only failure mode
/// is the handler itself returning `Err` — e.g. for an unknown
/// `skill_id`).
#[doc(hidden)]
pub fn skill_compositional_context_for_tests(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    // Local-operator posture (`None` read caller), as before #4059.
    handle_skill_compositional_context(conn, params, None)
}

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
