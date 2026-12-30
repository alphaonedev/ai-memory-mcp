// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L4a federation autonomy crate for `ai-memory` (`#10749` Phase 3C Wave 5a).
//!
//! Extracted from `src/federation/**` with exact `receive/` and `sync/`
//! directory layout preserved so `coverage/thresholds.toml` `mod_on_disk=1`
//! aggregation continues to work verbatim.
//!
//! Depends only on L0 (`ai-memory-core`, `ai-memory-a2a`), L1
//! (`ai-memory-security`), L2 (`ai-memory-ml`), L3a (`ai-memory-sal`), and
//! L3b (`ai-memory-store-sqlite`, optional `ai-memory-store-postgres` under
//! `sal-postgres`) — zero upward edges into L5 (`handlers`, `cli`,
//! `daemon_runtime`).

#![deny(unsafe_code)]
#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]
// #10830 (`ARCH-06`) — narrow legacy allowances replacing blanket `clippy::all`.
#![allow(
    clippy::doc_lazy_continuation,
    clippy::too_many_arguments,
    clippy::type_complexity
)]
#![cfg_attr(
    test,
    allow(
        clippy::assertions_on_constants,
        clippy::explicit_counter_loop,
        clippy::field_reassign_with_default,
        clippy::needless_borrows_for_generic_args
    )
)]

// Shared L0/L1/L2/L3b constants re-exported for federation modules.
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use ai_memory_core::inbox_namespace;
pub(crate) use ai_memory_core::{
    INBOX_NAMESPACE_PREFIX, LEGACY_INBOX_NAMESPACE_PREFIX, META_KEY_AGENT_ID, SECS_PER_DAY,
    SECS_PER_HOUR, SECS_PER_WEEK,
};
pub(crate) use ai_memory_ml::{HEADER_CONTENT_TYPE, MIME_JSON};
pub(crate) use ai_memory_security::HEADER_AGENT_ID;
pub(crate) const HEADER_API_KEY: &str = "x-api-key";
pub(crate) use ai_memory_store_sqlite::SECS_PER_MINUTE;

// Internal L0 re-exports under `crate::`.
pub(crate) use ai_memory_core::models;
#[cfg(test)]
pub(crate) use ai_memory_core::models::workspace_paths;
pub(crate) use ai_memory_core::replication;
pub(crate) use ai_memory_core::validate;
#[cfg(test)]
pub(crate) use ai_memory_core::visibility;
pub(crate) use ai_memory_security::url_display;

// Internal L1 re-exports under `crate::`.
pub(crate) use ai_memory_security::audit;
pub(crate) use ai_memory_security::config;
pub(crate) use ai_memory_security::effective_policy;
pub(crate) use ai_memory_security::enterprise_federation_posture;
pub(crate) use ai_memory_security::governance;
pub(crate) use ai_memory_security::identity;
pub(crate) use ai_memory_security::metrics;
pub(crate) use ai_memory_security::ns_standard_ancestor;
pub(crate) use ai_memory_security::runtime_context;
pub(crate) use ai_memory_security::secret_screen;
pub(crate) use ai_memory_security::security_profile;
pub(crate) use ai_memory_security::signed_events;
pub(crate) use ai_memory_security::swarm_guard;
#[cfg(test)]
pub(crate) use ai_memory_security::test_support;
pub(crate) use ai_memory_security::tls;

// Internal L2 re-exports under `crate::`.

// Internal L3b re-exports under `crate::`.
pub(crate) use ai_memory_store_sqlite::storage;
pub(crate) use ai_memory_store_sqlite::storage as db;

// Internal L3a (+ optional L3b postgres) re-export under `crate::store`.
pub(crate) mod store {
    pub use ai_memory_sal::*;
}

/// v1.0.0 #3631 — the receive paths' "did this apply deliver a new inbox
/// message?" decision, which wakes the local inbox bus so a cross-host
/// recipient does not wait for its backstop poll.
pub mod applied_wake;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use applied_wake::test_api as applied_wake_test_api;
/// v1.0.0 #4033 — the ONE byte-capped reader for every peer response body.
pub mod capped_body;
#[path = "config.rs"]
pub mod config_fed;
pub mod constants;
pub mod db_handle;
/// v1.0.0 #2672 — typed, peer-unforgeable push-DLQ error class.
pub mod dlq_class;
pub mod embedding;
pub mod erasure_outbox;
/// v1.1.0 CV-B4 / D12 — federated crypto-erase receipt verification.
pub mod erasure_receipt_d12;
// #3654 — per-peer federation freshness and its Prometheus series.
pub mod freshness;
#[path = "identity/mod.rs"]
pub mod identity_fed;
pub mod inbound_attest;
pub mod inbound_taint;
/// #4478 — the #4356 ancestor-owner bind gate on the federated namespace_meta apply.
pub mod ns_meta_ancestor_gate;
pub mod outbound_scope;
pub mod outbound_scope_serve;
pub mod peer;
pub mod peer_attestation;
pub mod peer_enrollment_policy;
pub mod peer_id;
pub mod peer_posture;
pub mod peer_reputation;
// #3654 — per-peer fan-out task set that keeps its peer on a JoinError.
pub mod peer_tasks;
// #8743 — the receiver-clock-bounded `/sync/since` pull cursor.
pub mod pull_cursor;
pub mod pull_seq;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use pull_seq::test_api as pull_seq_test_api;
// v0.7.0 Track D #933 — federation push DLQ + replay worker.
pub mod push_dlq;
pub mod push_dlq_cap;
pub mod push_lanes;
pub mod quorum;
pub mod receive;
pub mod receive_auth;
pub mod reflection_bookkeeping;
/// #10646 (`G-02` Wave 2A) — signed cross-node `RewindIntent` & fleet `record-stop`.
pub mod rewind_intent;
/// #10830 (`SEC-P0-1`) — durable SQLite/PG `fleet_control_ledger` and puller consumption.
pub mod rewind_intent_ledger;
/// #10059 — the shared peer-list and outbound-scope source of the posture.
pub mod shared_source;
// v0.7.0 #791 — per-message Ed25519 signing of federation POSTs.
pub mod signing;
/// v1.1.0 `CV-B5` (#10765) — E1 sovereign export gate with shadow-mode toggle.
pub mod sovereign_gate_e1;
pub mod sync;
pub mod sync_daemon_push;
pub mod vector_clock;
pub mod wire_consts;

#[cfg(test)]
mod tests;

pub use config_fed::{FederationConfig, PeerEndpoint};
#[cfg(feature = "sal")]
pub use constants::SYNC_TRACE_TARGET;
pub use constants::{CROSS_ID_TITLE_MERGE_TARGET, SCOPE_TRACE_TARGET, SIGNING_TRACE_TARGET};
pub use embedding::{
    SHIPPED_VECTOR_NORM_TOLERANCE, ShippedEmbedding, causal_apply_order, sanitize_shipped_vector,
};
pub use pull_cursor::{
    OUTCOME_DEFERRED_FUTURE_SKEW, PULL_HOLD_STALL_PASSES, PullOutcome, RefusalReason, RefusedRow,
};
pub use push_dlq::{
    FederationDlqSink, FederationPushDlqRow, REPLAY_BATCH_SIZE, SentinelExpansion, replay_once,
    spawn_replay_federation_push_dlq,
};
pub use quorum::*;
pub use receive::{catchup_once_for_tests, catchup_pass_for_tests, spawn_catchup_loop};
#[cfg(feature = "sal")]
pub use receive::{catchup_pass_with_store_for_tests, spawn_catchup_loop_with_store};
pub use sync::*;
