// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Thin root re-export shim for `ai-memory-http` (#10749 Phase 3C Wave 6b).

pub use ai_memory_http::a2a_http as a2a;
pub use ai_memory_http::approvals_http as approvals;
pub use ai_memory_http::cost_http as cost;
pub use ai_memory_http::errors_http as errors;
pub use ai_memory_http::governance_http as governance;
pub use ai_memory_http::kg_http as kg;
#[cfg(feature = "sal")]
pub use ai_memory_http::postgres_gate::*;
pub use ai_memory_http::subscriptions_http as subscriptions;
pub use ai_memory_http::write_receipt_http as write_receipt;
pub use ai_memory_http::{
    ATTESTATION_REJECTIONS_FIELD, AUTHZ_TRACE_TARGET, HTTP_AUTH_TRACE_TARGET,
    MERGE_BARRIER_DROPPED_FIELD, QUOTA_REFUSED_FIELD, SKIPPED_FIELD, UNSUPPORTED_ON_POSTGRES_FIELD,
    accept_provenance, ack_barrier, admin, admin_role, advisory_identity_report, agent_api_key,
    archive, auth_backoff, authority, bulk, caller_identity, capability_from_headers, capture_turn,
    consolidate_federation, coordination, corroborate, create, detect_contradiction_http,
    embed_offload, fed_fanout, federation_receive, federation_signing_check, federation_sync_since,
    federation_wire_notes, hook_subscribers, http, identity_binding, inbox_stream, inventory,
    links, memories, memories_query, monitoring, parity, postgres_gate, power, power_consolidation,
    quarantine, read_pool, recall, recall_obs_batcher, record_stop_http, route_1111, routes, share,
    skills, swarm_rewind_http, system, transport, wire_format,
};
pub use ai_memory_http::{
    a2a_http::*, admin::*, admin_role::*, approvals_http::*, archive::*, bulk::*, coordination::*,
    corroborate::*, cost_http::*, create::*, errors_http::*, federation_receive::*,
    federation_sync_since::*, governance_http::*, hook_subscribers::*, http::*, inbox_stream::*,
    kg_http::*, links::*, memories::*, memories_query::*, parity::*, power::*,
    power_consolidation::*, quarantine::*, recall::*, route_1111::*, share::*, skills::*,
    subscriptions_http::*, system::*, transport::*,
};

#[cfg(test)]
pub use ai_memory_http::{fed_env_test_lock, test_harness};

#[cfg(test)]
#[path = "http_root_tests/fault_store_and_corpus_tests.rs"]
mod fault_store_and_corpus_root_tests;
