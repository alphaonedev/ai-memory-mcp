// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Thin root re-export shim for `ai_memory_federation` (`#10749` Phase 3C Wave 5a).

pub use ai_memory_federation::config_fed as config;
pub use ai_memory_federation::identity_fed as identity;
pub use ai_memory_federation::quorum::*;
pub use ai_memory_federation::sync::*;
pub use ai_memory_federation::{
    CROSS_ID_TITLE_MERGE_TARGET, FederationConfig, FederationDlqSink, FederationPushDlqRow,
    OUTCOME_DEFERRED_FUTURE_SKEW, PULL_HOLD_STALL_PASSES, PeerEndpoint, PullOutcome,
    REPLAY_BATCH_SIZE, RefusalReason, RefusedRow, SCOPE_TRACE_TARGET,
    SHIPPED_VECTOR_NORM_TOLERANCE, SIGNING_TRACE_TARGET, SentinelExpansion, ShippedEmbedding,
    catchup_once_for_tests, catchup_pass_for_tests, causal_apply_order, replay_once,
    sanitize_shipped_vector, spawn_catchup_loop, spawn_replay_federation_push_dlq,
};
#[cfg(feature = "sal")]
pub use ai_memory_federation::{
    SYNC_TRACE_TARGET, catchup_pass_with_store_for_tests, spawn_catchup_loop_with_store,
};
pub use ai_memory_federation::{
    applied_wake, capped_body, constants, db_handle, dlq_class, embedding, erasure_outbox,
    freshness, inbound_attest, inbound_taint, ns_meta_ancestor_gate, outbound_scope,
    outbound_scope_serve, peer, peer_attestation, peer_enrollment_policy, peer_id, peer_posture,
    peer_reputation, peer_tasks, pull_cursor, pull_seq, push_dlq, push_dlq_cap, push_lanes, quorum,
    receive, receive_auth, reflection_bookkeeping, rewind_intent, shared_source, signing, sync,
    sync_daemon_push, vector_clock, wire_consts,
};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use ai_memory_federation::{applied_wake_test_api, pull_seq_test_api};

#[cfg(test)]
#[path = "federation_root_tests.rs"]
mod root_tests;
