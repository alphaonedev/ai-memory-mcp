// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation autonomy — wires the quorum primitives from `replication`
//! into the HTTP write path (v0.7 track C, PR 2 of N).
//!
//! ## Contract
//!
//! When the `ai-memory serve` daemon is started with `--quorum-writes N`
//! and `--quorum-peers <url1,url2,…>`, every successful HTTP write
//! fans out a 1-memory `/api/v1/sync/push` POST to each peer and counts
//! 2xx responses as acks. The write returns OK to the HTTP caller only
//! once the local commit plus `W - 1` peer acks land within the
//! `--quorum-timeout-ms` deadline. Fewer acks → `503` with body
//! `{"error":"quorum_not_met", "got":X, "needed":Y, "reason":…}`.
//!
//! ## Scope of this module
//!
//! - `FederationConfig` — the serve-time config parsed from CLI flags.
//! - `broadcast_store_quorum` — async HTTP fan-out that builds an
//!   `AckTracker` from `replication::QuorumPolicy`, spawns one task
//!   per peer, and waits on either quorum-met or deadline.
//! - Mock-peer integration tests covering the happy path, a dropped
//!   ack pattern, and a total outage.
//!
//! ## NOT in scope of this module
//!
//! - The real multi-process chaos harness lives under `packaging/chaos/`
//!   as an operator-facing shell script. A campaign report is produced
//!   by `packaging/chaos/run-chaos.sh` — see that file for how to
//!   measure the convergence bound committed to in ADR-0001.
//! - MCP-over-stdio and CLI writes do NOT fan out to peers. The MCP
//!   server is a single-tenant stdio client and the CLI is local; both
//!   rely on the sync-daemon for eventual propagation. Only the HTTP
//!   daemon is a federation node.
//! - **ERASURE is the exception (#2446).** Anti-entropy catch-up can
//!   propagate a WRITE but can never propagate a DELETE (there is no
//!   row left to pull), so an MCP / CLI erasure used to leave every
//!   replica holding data the origin had erased — a GDPR Article 17
//!   failure and a permanent divergence. Those funnels now queue the
//!   erasure into the durable [`erasure_outbox`], which the daemon's
//!   existing push-DLQ replay worker drains and fans out. The erasure
//!   itself stays local, network-free and always-succeeding.

// v0.7.0 epic — federation identity at scale. Phase 1: `identity::resolver`
// de-hardcodes the `host:<hostname>` bootstrap identity behind an explicit
// precedence (env > operator config > hostname). See ADR-001.
// v1.0.0 #2446 — the local erasure outbox. Deliberately NOT feature-gated
// (unlike `push_dlq` below): the write side is raw `rusqlite` against the
// v48 `federation_push_dlq` table, so the MCP / CLI erasure funnels can
// queue on every build. Only the DRAIN side needs the SAL-gated sink
// trait, and the drainability marker is stamped exclusively by a
// `--features sal` sqlite-backed `serve` — so a build that cannot drain
// never queues a row. See the module docs for the full bound.
/// v1.0.0 #3631 — the receive paths' "did this apply deliver a new inbox
/// message?" decision, which wakes the local inbox bus so a cross-host
/// recipient does not wait for its backstop poll.
pub(crate) mod applied_wake;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use applied_wake::test_api as applied_wake_test_api;
/// v1.0.0 #4033 — the ONE byte-capped reader for every peer response body
/// (the `/sync/since` pulls and the `/sync/push` fanout / DLQ replay / bulk
/// catch-up lanes).
pub mod capped_body;
pub(crate) mod config;
pub(crate) mod constants;
pub mod db_handle;
/// v1.0.0 #2672 — typed, peer-unforgeable push-DLQ error class (replaces the
/// steerable `last_error LIKE '%429%'` substring classifier that a peer could
/// steer with a count containing `429`).
mod dlq_class;
pub(crate) mod embedding;
pub mod erasure_outbox;
pub(crate) mod inbound_attest;
pub mod inbound_taint;
// #3654 — per-peer federation freshness (census, attempt/success, streaks,
// clock skew, per-peer DLQ backlog) and its Prometheus series.
pub mod freshness;
pub mod identity;
/// #4478 — the #4356 ancestor-owner bind gate on the federated namespace_meta apply.
pub mod ns_meta_ancestor_gate;
pub mod outbound_scope;
pub mod outbound_scope_serve;
pub mod peer;
pub mod peer_attestation;
pub(crate) mod peer_enrollment_policy;
pub(crate) mod peer_id;
pub mod peer_posture;
pub mod peer_reputation;
/// #10059 — the shared peer-list and outbound-scope source of the posture.
pub mod shared_source;
// #3654 — per-peer fan-out task set that keeps its peer on a JoinError.
mod peer_tasks;
// #8743 — the receiver-clock-bounded `/sync/since` pull cursor.
pub(crate) mod pull_cursor;
pub(crate) mod pull_seq;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use pull_seq::test_api as pull_seq_test_api;
// v0.7.0 Track D #933 — federation push DLQ + replay worker.
// #2678: the module is ungated on the default (sqlite-only) build so
// failed fanouts land in `federation_push_dlq` rather than being
// silently dropped. `async-trait` is a non-optional dep because the
// sink is stored as `Arc<dyn FederationDlqSink>` (dyn dispatch for
// sqlite vs postgres backends). Native AFIT is not object-safe yet
// (rust-skills: async-fn-in-trait caveat 1) — keep `#[async_trait]`
// until a dyn-compatible AFIT path lands. Postgres sink remains
// `#[cfg(feature = "sal-postgres")]` inside the module.
// proj-feature-additive: un-gating is additive; do NOT flip `default`.
pub mod push_dlq;
pub mod push_dlq_cap;
pub mod push_lanes;
pub mod quorum;
pub mod receive;
pub mod receive_auth;
pub mod reflection_bookkeeping;
/// #10646 (`G-02` Wave 2A) — signed cross-node `RewindIntent` & fleet
/// `record-stop` wire lane, replay dedup, and `/sync/since` catch-up ring.
pub mod rewind_intent;
// v0.7.0 #791 — per-message Ed25519 signing of federation POSTs.
// Outbound POSTs (`broadcast_*_quorum`) attach an `X-Memory-Sig`
// header; inbound `/sync/push` rejects missing / invalid sigs with
// `401 Unauthorized` when `AI_MEMORY_FED_REQUIRE_SIG=1` (default).
pub mod signing;
pub mod sync;
pub mod sync_daemon_push;
pub mod vector_clock;
pub mod wire_consts;

#[cfg(test)]
mod tests;

pub use config::{FederationConfig, PeerEndpoint};
pub use constants::CROSS_ID_TITLE_MERGE_TARGET;
#[cfg(feature = "sal")]
pub(crate) use constants::SYNC_TRACE_TARGET;
pub(crate) use constants::{SCOPE_TRACE_TARGET, SIGNING_TRACE_TARGET};
pub use embedding::{
    SHIPPED_VECTOR_NORM_TOLERANCE, ShippedEmbedding, causal_apply_order, sanitize_shipped_vector,
};
// #8743 — the per-peer pull-window outcome and its named outcomes, plus the
// integration-test drivers that return them.
pub use pull_cursor::{
    OUTCOME_DEFERRED_FUTURE_SKEW, PULL_HOLD_STALL_PASSES, PullOutcome, RefusalReason, RefusedRow,
};
// v0.7.0 Track D #933 — re-export push DLQ surface for daemon bootstrap +
// integration tests.
pub use push_dlq::{
    FederationDlqSink, FederationPushDlqRow, REPLAY_BATCH_SIZE, SentinelExpansion, replay_once,
    spawn_replay_federation_push_dlq,
};
pub use quorum::*;
// #935 (v0.7.0 Track D, 2026-05-20) — `catchup_once_for_tests` is a
// public test driver for the integration test in
// `tests/federation_catchup_api_key.rs`. Marked `#[doc(hidden)]` on
// the source-side so it doesn't appear in rustdoc, but kept `pub`
// here so the integration test (separate crate) can import it.
pub use receive::{catchup_once_for_tests, catchup_pass_for_tests, spawn_catchup_loop};
#[cfg(feature = "sal")]
pub use receive::{catchup_pass_with_store_for_tests, spawn_catchup_loop_with_store};
pub use sync::*;
