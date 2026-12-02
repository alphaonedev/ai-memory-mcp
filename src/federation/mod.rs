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
/// v1.0.0 #4033 — the ONE byte-capped reader for every peer response body
/// (the `/sync/since` pulls and the `/sync/push` fanout / DLQ replay / bulk
/// catch-up lanes).
pub mod capped_body;
/// v1.0.0 #2672 — typed, peer-unforgeable push-DLQ error class (replaces the
/// steerable `last_error LIKE '%429%'` substring classifier that a peer could
/// steer with a count containing `429`).
mod dlq_class;
pub mod erasure_outbox;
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
pub mod peer_posture;
/// #10059 — the shared peer-list and outbound-scope source of the posture.
pub mod shared_source;
// #3654 — per-peer fan-out task set that keeps its peer on a JoinError.
mod peer_tasks;
// #8743 — the receiver-clock-bounded `/sync/since` pull cursor.
pub(crate) mod pull_cursor;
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
// v0.7.0 #791 — per-message Ed25519 signing of federation POSTs.
// Outbound POSTs (`broadcast_*_quorum`) attach an `X-Memory-Sig`
// header; inbound `/sync/push` rejects missing / invalid sigs with
// `401 Unauthorized` when `AI_MEMORY_FED_REQUIRE_SIG=1` (default).
pub mod signing;
pub mod sync;
pub mod sync_daemon_push;
pub mod vector_clock;

pub use quorum::*;
pub use receive::spawn_catchup_loop;
#[cfg(feature = "sal")]
pub use receive::spawn_catchup_loop_with_store;
// #935 (v0.7.0 Track D, 2026-05-20) — `catchup_once_for_tests` is a
// public test driver for the integration test in
// `tests/federation_catchup_api_key.rs`. Marked `#[doc(hidden)]` on
// the source-side so it doesn't appear in rustdoc, but kept `pub`
// here so the integration test (separate crate) can import it.
pub use receive::catchup_once_for_tests;
// #8743 — the per-peer pull-window outcome and its named outcomes, plus the
// integration-test drivers that return them.
pub use pull_cursor::{
    OUTCOME_DEFERRED_FUTURE_SKEW, PULL_HOLD_STALL_PASSES, PullOutcome, RefusalReason, RefusedRow,
};
pub use receive::catchup_pass_for_tests;
#[cfg(feature = "sal")]
pub use receive::catchup_pass_with_store_for_tests;
pub use sync::*;
// v0.7.0 Track D #933 — re-export push DLQ surface for daemon bootstrap +
// integration tests.
pub use push_dlq::{
    FederationDlqSink, FederationPushDlqRow, REPLAY_BATCH_SIZE, SentinelExpansion, replay_once,
    spawn_replay_federation_push_dlq,
};

use crate::replication::QuorumPolicy;

/// Tracing target for the quorum-broadcast / fan-out sync path
/// (`sync.rs` + the postgres create-path branch in
/// `handlers::create`). #1558 tracing-target SSOT.
pub(crate) const SYNC_TRACE_TARGET: &str = "ai_memory::federation::sync";

/// Tracing target for per-message Ed25519 federation signing —
/// outbound header attachment (`sync.rs`, `identity::outbound`),
/// credential renewal (`identity::renewal`), and the receive-side
/// verification branch (`handlers::federation_signing_check`).
/// #1558 tracing-target SSOT.
pub(crate) const SIGNING_TRACE_TARGET: &str = "federation::signing";

/// Tracing target for federation NAMESPACE-SCOPE + cursor-guard WARNs
/// (the `/sync/since` projection scope filter and the #2718 pull-cursor
/// poisoning guards). #1558 tracing-target SSOT.
pub(crate) const SCOPE_TRACE_TARGET: &str = "federation::scope";

/// Configured-at-serve federation state. Parsed from
/// `--quorum-writes` + `--quorum-peers` + `--quorum-timeout-ms`.
#[derive(Clone)]
pub struct FederationConfig {
    pub policy: QuorumPolicy,
    pub peers: Vec<PeerEndpoint>,
    pub client: reqwest::Client,
    pub sender_agent_id: String,
    /// v0.7.0 fold-A2A1.4 (#702) — the operator-configured `[api] api_key`
    /// from the local daemon's `AppConfig`, threaded here so outbound
    /// federation POSTs can attach the `x-api-key` header. Without this,
    /// a peer that itself runs with `api_key` set rejects every fanout
    /// with 401 and quorum can never converge across hosts. `None` means
    /// the local daemon doesn't run with api-key auth — outbound headers
    /// stay unmodified (backwards-compatible with mTLS-only deployments
    /// and the v0.6.x default-off auth posture).
    pub api_key: Option<String>,
    /// v0.7.0 #791 — Ed25519 signing key the outbound `post_once` uses
    /// to compute the `X-Memory-Sig: ed25519=<base64>` header. `None`
    /// = no header attached (legacy peers + receivers that opted out
    /// via `AI_MEMORY_FED_REQUIRE_SIG=0` keep working).
    pub signing_key: Option<std::sync::Arc<ed25519_dalek::SigningKey>>,
    /// v0.7.0 Track D #933 — federation push DLQ sink. When `Some`,
    /// per-peer fanout failures inside `broadcast_store_quorum`
    /// (Fail outcome OR no-Ack-before-deadline) land a row in
    /// `federation_push_dlq` via this sink, and the
    /// `replay_federation_push_dlq` worker re-attempts the push
    /// later. `None` preserves pre-#933 behaviour (silent fanout
    /// failures) for builds/configs that haven't wired the SAL store
    /// — typically test harnesses that exercise `broadcast_*_quorum`
    /// in isolation.
    ///
    /// #2678 — always present. Default-build daemons wire
    /// [`push_dlq::SqliteDlqSink`]; postgres daemons wire
    /// [`push_dlq::PostgresDlqSink`] under `sal-postgres`. `None` only
    /// in isolated unit tests that exercise `broadcast_*_quorum`
    /// without a durable sink.
    pub dlq_sink: Option<std::sync::Arc<dyn push_dlq::FederationDlqSink>>,
}

/// A single peer in the quorum mesh. The `id` is what we record in
/// the ack tracker: the credential-free `stable_peer_id` digest of the
/// normalized URL (#2442), never the URL itself. `sync_push_url` may carry
/// credentials, so render it only through `url_display::url_origin_and_path`
/// (#3667/#3711: an allowlist renderer, never a masker).
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    pub id: String,
    pub sync_push_url: String,
    /// #9996 — what this node may send to this peer. Built `Deny` by
    /// [`FederationConfig::build`]; set from
    /// `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` by [`outbound_scope::apply_env`].
    pub outbound_scope: outbound_scope::PeerOutboundScope,
}

/// #1566 / #1579 B1 — embed-once-replicate-vector. A source-side
/// embedding shipped alongside its memory row in the federation
/// `/sync/push` payload (wire key [`crate::models::field_names::EMBEDDINGS`]).
///
/// ## Wire contract
///
/// - The array rides INSIDE the JSON body that `sync::post_once`
///   serialises once and signs (`X-Memory-Sig` over the exact body
///   bytes, nonce-bound per #922), so the vector's TRANSIT integrity is
///   covered by the same Ed25519 signature + replay protection as the
///   memory rows themselves: a vector altered IN FLIGHT invalidates the
///   signature.
///
///   **Trust boundary (#1584).** The signature attests the SENDER and
///   that the bytes were not altered in transit — it does NOT attest
///   that the f32 values are a well-formed embedding, nor that the
///   vector honestly embeds the shipped `(title, content)`. The
///   content↔vector honesty is an inherent limit of shipping
///   sender-computed vectors (the receiver trusts the enrolled peer not
///   to mislabel). The VALUE DOMAIN, however, is receiver-enforced:
///   [`sanitize_shipped_vector`] rejects non-finite components and
///   L2-normalizes the rest before storage, so a peer cannot poison
///   cosine ranking with a NaN/±Inf or high-magnitude vector. (Non-finite
///   components additionally cannot cross the JSON wire at all — serde
///   serialises them to `null` and the strict `Vec<f32>` decoder rejects
///   it with `400`.)
/// - Decode is TOLERANT of absence: the receiver's `SyncPushBody`
///   field defaults to an empty vec, so pushes from older peers (no
///   `embeddings` key) and pushes to older peers (unknown fields are
///   ignored — request structs are deliberately permissive per #1052)
///   both interoperate. The fleet swaps as one, but the protocol must
///   not hard-require the field.
///
/// ## Receive contract
///
/// The receiver stores `vector` directly ONLY when `dim` matches its
/// own configured embedder dimensionality (the same dim-safety
/// property recall's H7 `CosineComparison::DimensionMismatch` exists
/// for). On mismatch — or when no vector was shipped — the row falls
/// back to the deferred background-embed path; either way the
/// receiver acks after commit WITHOUT a synchronous embed (~1s/row
/// via ollama pre-#1566, which rode inside the sender's quorum-ack
/// window and drove the `deadline_exceeded` → DLQ cascade).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ShippedEmbedding {
    /// Id of the memory row (in the same push) this vector belongs to.
    pub memory_id: String,
    /// Id of the model that produced the vector (sender's
    /// [`crate::embeddings::Embedder::model_description`]). #2168 — this is
    /// LOAD-BEARING at the receive gate, not observability: the receiver
    /// canonicalises it via
    /// [`crate::embeddings::embedding_space_fingerprint`] and compares it
    /// against its OWN configured embedder fingerprint before storing the
    /// vector verbatim. A same-dimension vector from a DIFFERENT model
    /// lives in a different coordinate space, so the dim gate alone is
    /// insufficient — a fingerprint mismatch routes the row to the
    /// deferred local re-embed instead of poisoning the local space.
    pub model: String,
    /// Dimensionality the sender claims for `vector`. Receivers verify
    /// `dim == vector.len()` AND `dim == local embedder dim` before
    /// storing the vector directly.
    pub dim: usize,
    /// The embedding vector itself.
    pub vector: Vec<f32>,
}

impl ShippedEmbedding {
    /// Build a shipped embedding for `memory_id` from a freshly
    /// computed vector; `dim` is derived from the vector length so the
    /// two can never disagree on the sender side.
    #[must_use]
    pub fn new(memory_id: String, model: String, vector: Vec<f32>) -> Self {
        Self {
            memory_id,
            model,
            dim: vector.len(),
            vector,
        }
    }
}

/// #1584 (SEC) — tolerance band around unit L2 norm within which a
/// peer-shipped vector is accepted as-is (already normalized by the
/// sender's embedder). Outside the band the receiver re-normalizes; a
/// zero / non-finite norm is rejected entirely.
pub const SHIPPED_VECTOR_NORM_TOLERANCE: f32 = 1e-3;

/// #1584 (SEC, MED) — validate + L2-normalize a peer-shipped embedding
/// before it is stored as a memory's embedding on the #1579 B1
/// embed-ship receive path.
///
/// **Threat.** B1 stores the SENDER's vector directly (no receiver
/// re-embed) once the dimension gate (`dim == vector.len() == local
/// embedder dim`) passes. The Ed25519 envelope signature proves the
/// bytes came from the holder of the peer key and were not altered in
/// transit — it does NOT prove the f32 values are a well-formed
/// embedding, and it does NOT prove the vector honestly embeds the
/// shipped `(title, content)` (that content↔vector honesty is an
/// inherent limit of shipping sender-computed vectors; the receiver
/// trusts the enrolled peer not to mislabel). What the receiver CAN
/// and MUST enforce is the value domain:
///
/// - **Non-finite components** (NaN / ±Inf) silently corrupt cosine
///   ordering: NaN is unordered under `partial_cmp`, so a single
///   poisoned row perturbs the ranking of an entire candidate set.
/// - **Non-unit-norm vectors** break the cosine assumption: the HNSW
///   distance (`1.0 - dot`, [`crate::hnsw`]) and the linear-scan paths
///   assume L2-normalized operands, so a high-magnitude vector inflates
///   its dot product against every query and ranks itself artificially
///   high across all recalls — the cheapest ranking-manipulation
///   primitive on this surface, needing no NaN trickery.
///
/// Returns `Some(v)` — a finite, L2-normalized vector safe to store —
/// or `None` when the vector is unusable (any non-finite component, or
/// a zero / non-finite norm), in which case the caller falls back to a
/// local re-embed of the row's text (the SAME fallback the dim-mismatch
/// arm already uses). Locally-computed embeddings are normalized at
/// embed time, so a well-behaved peer's vector lands inside
/// [`SHIPPED_VECTOR_NORM_TOLERANCE`] and is stored byte-for-byte.
#[must_use]
pub fn sanitize_shipped_vector(vector: &[f32]) -> Option<Vec<f32>> {
    if vector.is_empty() || vector.iter().any(|x| !x.is_finite()) {
        return None;
    }
    let norm_sq: f32 = vector.iter().map(|x| x * x).sum();
    if !norm_sq.is_finite() || norm_sq <= 0.0 {
        return None;
    }
    let norm = norm_sq.sqrt();
    if (norm - 1.0).abs() <= SHIPPED_VECTOR_NORM_TOLERANCE {
        return Some(vector.to_vec());
    }
    let inv = 1.0 / norm;
    Some(vector.iter().map(|x| x * inv).collect())
}

/// v1.0.0 #3699 (5-agent vote 4d3ea1c5, option (a)) — the order a receiver
/// APPLIES one push body's `memories[]`: CAUSAL, `updated_at` ascending with
/// the `id` tiebreak — the very order `/sync/since` emits and the newer-wins
/// SQL compares, applied on the RECEIVE side so it holds for every sender,
/// including the push-DLQ replay that re-POSTs a captured body and the
/// retry paths that could reorder it.
///
/// Why: the `(title, namespace)` newer-wins merge folds an inbound row whose
/// title is held locally by a DIFFERENT live id into that row (the intended
/// dedup for two nodes that independently stored the same title). Delivered
/// out of causal order — a new memory W arriving BEFORE the consolidation
/// tombstone that freed its title (#3690 / v100) — W is folded into the
/// still-live source A, and when A's tombstone arrives it loses by-id to the
/// merged row: the peer keeps A live carrying W's text and never creates W,
/// permanently. In causal order the tombstone lands first (by id, A hidden),
/// so W lands beside it as its own row and both replicas agree on ids.
///
/// Scope, stated honestly: this closes reordering WITHIN one push body. A
/// tombstone and a W split across two pushes (the DLQ replays one captured
/// body per row) is not ordered by this and stays a documented residual; the
/// cross-id merge itself is counted (`ai_memory_fed_cross_id_title_merge_total`)
/// and WARNed at the merge site so it is never silent inside a 200.
///
/// Stable: rows with equal `(updated_at, id)` keep their wire order. Every
/// row is returned exactly once, paired with its WIRE position, so counters
/// and the quota short-circuit see the same multiset the sender shipped and
/// the per-item response arrays (`attestation_rejections`) are rendered back
/// in wire order — the sender's contract is positional; only the APPLY order
/// changes, and the applied prefix before a 429 is then causally closed
/// rather than arbitrary.
#[must_use]
pub fn causal_apply_order(
    memories: &[crate::models::Memory],
) -> Vec<(usize, &crate::models::Memory)> {
    let mut ordered: Vec<(usize, &crate::models::Memory)> = memories.iter().enumerate().collect();
    ordered.sort_by(|(_, a), (_, b)| {
        // #10403 — by instant (the one `models::write_clock` key), then id.
        use crate::models::write_clock::clock_key;
        (clock_key(&a.updated_at), a.id.as_str()).cmp(&(clock_key(&b.updated_at), b.id.as_str()))
    });
    ordered
}

/// #3699 — `tracing` target of the per-merge WARN paired with
/// `ai_memory_fed_cross_id_title_merge_total`.
pub const CROSS_ID_TITLE_MERGE_TARGET: &str = "federation.cross_id_merge";

#[cfg(test)]
mod causal_apply_order_tests {
    use super::causal_apply_order;
    use crate::models::Memory;

    fn row(id: &str, updated_at: &str) -> Memory {
        Memory {
            id: id.to_string(),
            updated_at: updated_at.to_string(),
            ..Memory::default()
        }
    }

    /// #3699 — a body carrying W (newer) before the tombstone A (older)
    /// applies A first; equal stamps fall back to the id; nothing is lost.
    #[test]
    fn orders_by_updated_at_then_id_and_keeps_every_row_3699() {
        let body = vec![
            row("w-new", "2026-09-15T10:00:02Z"),
            row("a-tombstone", "2026-09-15T10:00:01Z"),
            row("b", "2026-09-15T10:00:02Z"),
            row("a-tombstone-dup", "2026-09-15T10:00:01Z"),
        ];
        let ordered = causal_apply_order(&body);
        let ids: Vec<&str> = ordered.iter().map(|(_, m)| m.id.as_str()).collect();
        assert_eq!(ids, ["a-tombstone", "a-tombstone-dup", "b", "w-new"]);
        let wire: Vec<usize> = ordered.iter().map(|(i, _)| *i).collect();
        assert_eq!(wire, [1, 3, 2, 0], "each row keeps its wire position");
        assert_eq!(ids.len(), body.len());
        assert!(causal_apply_order(&[]).is_empty());
    }
}

#[cfg(test)]
mod sanitize_shipped_vector_tests {
    use super::sanitize_shipped_vector;

    /// #1584 — a non-finite component (NaN / ±Inf) rejects the vector
    /// so the caller re-embeds locally instead of poisoning ranking.
    #[test]
    fn rejects_non_finite_components() {
        assert!(sanitize_shipped_vector(&[0.6, f32::NAN, 0.8]).is_none());
        assert!(sanitize_shipped_vector(&[f32::INFINITY, 0.0]).is_none());
        assert!(sanitize_shipped_vector(&[1.0, f32::NEG_INFINITY]).is_none());
    }

    /// #1584 — a zero vector (zero norm) and an empty vector are
    /// rejected (no meaningful direction to store).
    #[test]
    fn rejects_zero_and_empty() {
        assert!(sanitize_shipped_vector(&[]).is_none());
        assert!(sanitize_shipped_vector(&[0.0, 0.0, 0.0]).is_none());
    }

    /// #1584 — an already-unit-norm vector is stored byte-for-byte
    /// (well-behaved peers pay no perturbation).
    #[test]
    fn unit_norm_vector_passes_through() {
        let v = vec![0.6_f32, 0.8]; // norm = 1.0 exactly
        let out = sanitize_shipped_vector(&v).expect("unit-norm accepted");
        assert_eq!(out, v);
    }

    /// #1584 — a high-magnitude (non-normalized) vector is
    /// L2-normalized before storage, neutralizing the "rank myself high
    /// everywhere" dot-product-inflation primitive.
    #[test]
    fn high_magnitude_vector_is_normalized() {
        let v = vec![30.0_f32, 40.0]; // norm = 50
        let out = sanitize_shipped_vector(&v).expect("finite vector normalized");
        let norm: f32 = out.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!(
            (norm - 1.0).abs() < 1e-6,
            "normalized to unit norm; got {norm}"
        );
        // Direction preserved: 30/50, 40/50.
        assert!((out[0] - 0.6).abs() < 1e-6 && (out[1] - 0.8).abs() < 1e-6);
    }
}

#[cfg(test)]
mod tests {
    use super::receive::{catchup_once, urlencoding_encode};
    use super::sync::AckOutcome;
    use super::*;
    use crate::models::{Memory, MemoryLink, NamespaceMetaEntry, PendingAction, PendingDecision};
    use crate::replication::{AckTracker, QuorumError, QuorumFailureReason, QuorumPolicy};
    use axum::Router;
    use axum::extract::Json as AxumJson;
    use axum::http::StatusCode;
    use axum::routing::post;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use tokio::sync::Mutex;

    fn sample_memory() -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: "fed-test".to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "app".to_string(),
            title: "hello".to_string(),
            content: "world for federation test".to_string(),
            tags: vec!["t".to_string()],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id":"ai:test"}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    #[derive(Clone, Copy)]
    enum MockBehaviour {
        Ack,
        Fail,
        Hang,
        /// Sleep briefly then return HTTP 500 — a straggler that resolves to a
        /// failure AFTER quorum is met, so the post-quorum detach task
        /// processes a `Fail` outcome (#1718 inner-detach coverage).
        SlowFail,
        /// Return HTTP 500 on the first `fail_until` calls, then 200.
        /// Used to exercise the S40 retry-once path.
        FailThenAck {
            fail_until: usize,
        },
    }

    #[derive(Clone)]
    struct MockState {
        behaviour: MockBehaviour,
        count: Arc<AtomicUsize>,
    }

    async fn mock_handler(
        axum::extract::State(state): axum::extract::State<MockState>,
        AxumJson(_body): AxumJson<serde_json::Value>,
    ) -> (StatusCode, AxumJson<serde_json::Value>) {
        let call = state.count.fetch_add(1, Ordering::Relaxed) + 1;
        match state.behaviour {
            MockBehaviour::Ack => (
                StatusCode::OK,
                AxumJson(serde_json::json!({"applied":1,"noop":0,"skipped":0})),
            ),
            MockBehaviour::Fail => (
                StatusCode::INTERNAL_SERVER_ERROR,
                AxumJson(serde_json::json!({"error":"stub failure"})),
            ),
            MockBehaviour::Hang => {
                tokio::time::sleep(Duration::from_secs(10)).await;
                (StatusCode::OK, AxumJson(serde_json::json!({"applied":1})))
            }
            MockBehaviour::SlowFail => {
                tokio::time::sleep(Duration::from_millis(30)).await;
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AxumJson(serde_json::json!({"error":"stub slow failure"})),
                )
            }
            MockBehaviour::FailThenAck { fail_until } => {
                if call <= fail_until {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        AxumJson(serde_json::json!({"error":"stub transient failure"})),
                    )
                } else {
                    (
                        StatusCode::OK,
                        AxumJson(serde_json::json!({"applied":1,"noop":0,"skipped":0})),
                    )
                }
            }
        }
    }

    async fn spawn_mock_peer(behaviour: MockBehaviour) -> (String, Arc<AtomicUsize>) {
        // #7259 — see `spawn_envelope_peer`: seed the one-shot governance hook
        // so a test that reaches the peer POST without `build_config` does not
        // depend on a sibling test having installed it (#3515).
        crate::governance::wire_check::ensure_installed_for_test();
        let call_count = Arc::new(AtomicUsize::new(0));
        let state = MockState {
            behaviour,
            count: call_count.clone(),
        };
        let app = Router::new()
            .route("/api/v1/sync/push", post(mock_handler))
            .with_state(state);
        // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
        let base = crate::test_support::spawn_tls_mock(app).await;
        (base, call_count)
    }

    fn build_config(peers: Vec<String>, w: usize, timeout_ms: u64) -> FederationConfig {
        // #3515 — every peer POST built from this config runs through the
        // `NetworkRequest` governance gate in `sync::build_governed_peer_post`,
        // which FAILS CLOSED while the process-wide `GOVERNANCE_PRE_ACTION`
        // `OnceLock` is still empty. Whether it is empty is process-global
        // state shared with the rest of the `--lib` binary (the
        // `daemon_runtime::tests::test_bootstrap_serve_*` tests install the
        // real hook as a side effect), so at default parallelism the quorum /
        // id-drift / retry assertions below were deciding a scheduling race,
        // not the broadcast contract. Seeding the gate here makes the outcome
        // the peer mock's every time; see
        // `governance::wire_check::ensure_installed_for_test` for why a
        // save/restore RAII guard is structurally impossible on a one-shot
        // `OnceLock` and must not be invented.
        crate::governance::wire_check::ensure_installed_for_test();
        let client = crate::test_support::tls_test_client(Duration::from_millis(timeout_ms));
        let n = 1 + peers.len();
        FederationConfig {
            policy: QuorumPolicy::new(
                n,
                w,
                Duration::from_millis(timeout_ms),
                Duration::from_secs(30),
            )
            .unwrap(),
            peers: peers
                .into_iter()
                .enumerate()
                .map(|(i, url)| PeerEndpoint {
                    id: format!("peer-{i}:{url}"),
                    sync_push_url: format!("{url}/api/v1/sync/push"),
                    outbound_scope:
                        crate::federation::outbound_scope::PeerOutboundScope::all_explicit(),
                })
                .collect(),
            client,
            sender_agent_id: "ai:fed-test".to_string(),
            api_key: None,
            signing_key: None,
            dlq_sink: None,
        }
    }

    /// #3515 — pin the fixture invariant itself. Every quorum / id-drift /
    /// retry test in this module reaches a peer through
    /// `sync::build_governed_peer_post`, which consults
    /// `governance::wire_check::check_governed` and REFUSES with
    /// `HOOK_NOT_INSTALLED_REASON` while the process-wide
    /// `GOVERNANCE_PRE_ACTION` `OnceLock` is empty. That refusal surfaces as
    /// an ordinary peer miss (`AckOutcome::Fail`), so a regression here does
    /// not announce itself — it silently turns the whole module back into a
    /// coin-flip on whichever sibling test installed the hook first. Assert
    /// the post-condition directly so removing the seed from `build_config`
    /// fails loudly instead.
    #[test]
    fn build_config_seeds_the_wire_action_gate_3515() {
        let _cfg = build_config(Vec::new(), 1, 100);
        assert!(
            crate::governance::wire_check::GOVERNANCE_PRE_ACTION
                .get()
                .is_some(),
            "build_config must leave a wire-action hook installed, or every \
             governed peer POST in this module fails closed (#3515)"
        );
    }

    #[tokio::test]
    async fn happy_path_two_peers_quorum_met() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        let result = finalise_quorum(&tracker);
        assert!(result.is_ok(), "expected quorum met, got {result:?}");
        // At least one peer called before quorum returned. With v0.6.0's
        // post-quorum detach, additional fan-outs complete in the
        // background and may or may not have landed by the time this
        // assertion runs — the synchronous contract is only "≥ 1 peer
        // acked before return".
        let calls = count1.load(Ordering::Relaxed) + count2.load(Ordering::Relaxed);
        assert!(calls >= 1);
    }

    /// #931 (v0.7.0 Track D, 2026-05-20) — `broadcast_store_quorum`
    /// MUST emit an info-level entry-line log on every call so the
    /// silent-bypass case (function never invoked) is immediately
    /// distinguishable from "function called but every peer failed".
    /// Pre-#931 there was no entry log; the only federation tracing
    /// was per-peer warn lines on a per-peer failure, so the Track D
    /// Docker probe couldn't tell whether `app.federation` was
    /// `None` (handler bypassed the call) or every peer 401'd.
    ///
    /// This test pins the wire wording `federation::broadcast: store`
    /// and the structured fields. Any refactor that drops the log or
    /// changes the phrase MUST update the Track D docker probe in
    /// lockstep.
    #[tokio::test]
    async fn broadcast_emits_entry_line_log_for_track_d_grep() {
        use tracing_subscriber::Registry;
        use tracing_subscriber::layer::SubscriberExt;

        #[derive(Clone, Default)]
        struct CaptureLayer(Arc<std::sync::Mutex<Vec<String>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CaptureLayer {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                struct Visit<'a>(&'a mut Vec<String>);
                impl tracing::field::Visit for Visit<'_> {
                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        if field.name() == "message" {
                            self.0.push(format!("{value:?}"));
                        }
                    }
                    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                        if field.name() == "message" {
                            self.0.push(value.to_string());
                        }
                    }
                }
                let mut local: Vec<String> = Vec::new();
                event.record(&mut Visit(&mut local));
                if let Ok(mut buf) = self.0.lock() {
                    buf.extend(local);
                }
            }
        }

        let (url1, _) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1], 1, 1000);

        let layer = CaptureLayer::default();
        let messages = layer.0.clone();
        let dispatch = tracing::Dispatch::new(Registry::default().with(layer));

        // Bind the subscriber for the duration of the broadcast call.
        // `set_default` is per-thread; the broadcast lives inside the
        // current task, but spawned peer-fanout tasks may run on
        // other tokio workers — we only need the entry-line log
        // which fires on the calling thread before any spawn.
        {
            let _guard = tracing::dispatcher::set_default(&dispatch);
            let _ = broadcast_store_quorum(&cfg, &sample_memory())
                .await
                .expect("broadcast must succeed");
        }

        let captured = messages.lock().unwrap().clone();
        let joined = captured.join("\n");
        assert!(
            joined.contains("federation::broadcast: store"),
            "expected entry-line log `federation::broadcast: store ... -> 1 peer(s)`; got:\n{joined}"
        );
    }

    #[tokio::test]
    async fn post_quorum_fanout_reaches_all_peers() {
        // Contract: once quorum is met, the background detach must still
        // deliver the write to every peer. Ship-gate run 14 uncovered the
        // prior abort-on-quorum regression that left one peer permanently
        // missing ~50% of burst writes under W=2/N=3.
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        // Give the detached fanout a slow path to complete. Mock handlers
        // are in-process, so 200ms is comfortable without being flaky.
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            count1.load(Ordering::Relaxed),
            1,
            "peer-1 must receive the write post-quorum"
        );
        assert_eq!(
            count2.load(Ordering::Relaxed),
            1,
            "peer-2 must receive the write post-quorum"
        );
    }

    #[tokio::test]
    async fn transient_peer_failure_is_retried_once() {
        // S40 regression guard: a transient 5xx from a peer on the
        // first POST must be retried exactly once. Previously the post
        // was fire-and-forget — one peer that 5xx'd a single bulk row
        // left that row permanently missing on that peer (v3r26
        // hermes-tls scenario-40: node-2 saw 499/500).
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        // Retry backoff is 250ms + retry round-trip; poll up to 2s.
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            count1.load(Ordering::Relaxed),
            1,
            "peer-1 acked first time, no retry"
        );
        assert_eq!(
            count2.load(Ordering::Relaxed),
            2,
            "peer-2 must see exactly two attempts (first fail, retry ack)"
        );
    }

    #[tokio::test]
    async fn persistent_peer_failure_stops_after_one_retry() {
        // Retry policy is exactly one retry — a peer that stays down
        // must NOT be called more than twice per row (no infinite
        // backoff, no thundering herd on a wedged peer).
        let (url1, _) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        // Wait long enough that any further retries would have fired.
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(
            count2.load(Ordering::Relaxed),
            2,
            "persistently-failing peer must be called exactly twice (1 + 1 retry)"
        );
    }

    #[tokio::test]
    async fn bulk_catchup_push_hits_every_peer_once() {
        // S40 catchup: verify the terminal batch POST reaches every
        // peer exactly once, with the full row set in a single request.
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let mems = vec![sample_memory(), sample_memory(), sample_memory()];
        let errors = bulk_catchup_push(&cfg, &mems).await;
        assert!(
            errors.is_empty(),
            "catchup must succeed on healthy peers, got {errors:?}"
        );
        assert_eq!(
            count1.load(Ordering::Relaxed),
            1,
            "peer-1 must receive exactly one catchup batch"
        );
        assert_eq!(
            count2.load(Ordering::Relaxed),
            1,
            "peer-2 must receive exactly one catchup batch"
        );
    }

    #[tokio::test]
    async fn bulk_catchup_push_reports_peer_failures() {
        // Catchup errors must be surfaced to the caller for logging —
        // quorum was already met upstream, so the HTTP contract holds,
        // but the leader should record which peers fell behind.
        let (url1, _) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let mems = vec![sample_memory()];
        let errors = bulk_catchup_push(&cfg, &mems).await;
        assert_eq!(errors.len(), 1, "exactly one peer failed the catchup");
        assert!(
            errors[0].1.contains("500") || errors[0].1.contains("http"),
            "error must name the HTTP failure, got {:?}",
            errors[0]
        );
    }

    #[tokio::test]
    async fn bulk_catchup_push_empty_inputs_are_noop() {
        // No rows + no peers → no work, no panics, no POSTs.
        let cfg = build_config(vec![], 1, 500);
        assert!(bulk_catchup_push(&cfg, &[]).await.is_empty());

        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1], 1, 500);
        assert!(bulk_catchup_push(&cfg, &[]).await.is_empty());
        assert_eq!(
            count1.load(Ordering::Relaxed),
            0,
            "no catchup POST must fire when the row set is empty"
        );
    }

    #[tokio::test]
    async fn partition_minority_fails_quorum() {
        // N = 3, W = 3. Two peers fail → cannot meet quorum.
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        match err {
            QuorumError::QuorumNotMet { got, needed, .. } => {
                assert_eq!(got, 1, "local commit only");
                assert_eq!(needed, 3);
            }
            other => panic!("expected QuorumNotMet, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn timeout_on_hanging_peer_classified_timeout() {
        // N = 2, W = 2. One hanging peer → timeout before ack.
        let (url1, _) = spawn_mock_peer(MockBehaviour::Hang).await;
        let cfg = build_config(vec![url1], 2, 200);
        let tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        // Ensure the deadline passed.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let err = finalise_quorum(&tracker).unwrap_err();
        match err {
            QuorumError::QuorumNotMet { reason, .. } => {
                assert!(
                    matches!(
                        reason,
                        QuorumFailureReason::Timeout | QuorumFailureReason::Unreachable
                    ),
                    "unexpected reason {reason:?}"
                );
            }
            other => panic!("expected QuorumNotMet, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn majority_quorum_tolerates_one_peer_down() {
        // N = 3, W = 2 (majority). One fails, one acks → quorum met.
        let (url_up, _) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url_down, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url_up, url_down], 2, 2000);
        let tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        let result = finalise_quorum(&tracker);
        assert!(
            result.is_ok(),
            "majority should tolerate 1 peer down, got {result:?}"
        );
    }

    #[test]
    fn config_build_disabled_when_w_zero() {
        let cfg = FederationConfig::build(
            0,
            &["https://example.com".to_string()],
            Duration::from_millis(500),
            None,
            None,
            None,
            "ai:test".to_string(),
            None,
        )
        .unwrap();
        assert!(cfg.is_none());
    }

    #[test]
    fn config_build_disabled_when_peers_empty() {
        let cfg = FederationConfig::build(
            2,
            &[],
            Duration::from_millis(500),
            None,
            None,
            None,
            "ai:test".to_string(),
            None,
        )
        .unwrap();
        assert!(cfg.is_none());
    }

    #[test]
    fn quorum_not_met_payload_from_err() {
        let err = QuorumError::QuorumNotMet {
            got: 1,
            needed: 3,
            reason: QuorumFailureReason::Timeout,
        };
        let payload = QuorumNotMetPayload::from_err(&err);
        assert_eq!(payload.error, "quorum_not_met");
        assert_eq!(payload.got, 1);
        assert_eq!(payload.needed, 3);
        assert_eq!(payload.reason, "timeout");
    }

    // --- broadcast_archive_quorum tests (S29) ---

    #[tokio::test]
    async fn archive_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_archive_quorum(
            &cfg,
            "mem-s29",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let result = finalise_quorum(&tracker);
        assert!(result.is_ok(), "expected quorum met, got {result:?}");
        // Let detached fanout complete so both peers are observed.
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn archive_quorum_partition_minority_fails() {
        // N = 3, W = 3. Two peers fail → archive quorum cannot be met.
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_archive_quorum(
            &cfg,
            "mem-s29",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        match err {
            QuorumError::QuorumNotMet { got, needed, .. } => {
                assert_eq!(got, 1);
                assert_eq!(needed, 3);
            }
            other => panic!("expected QuorumNotMet, got {other:?}"),
        }
    }

    // --- broadcast_delete_quorum tests (Wave 3) ---
    //
    // The delete fanout mirrors the store fanout but rides a `deletions: [id]`
    // payload instead of memory bodies. These two cases hit the entire
    // function body — happy ack loop, deadline check, post-quorum detach,
    // tracker unwrap.

    #[tokio::test]
    async fn delete_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_delete_quorum(
            &cfg,
            "mem-del",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn delete_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_delete_quorum(
            &cfg,
            "mem-del",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        match err {
            QuorumError::QuorumNotMet { got, needed, .. } => {
                assert_eq!(got, 1);
                assert_eq!(needed, 3);
            }
            other => panic!("expected QuorumNotMet, got {other:?}"),
        }
    }

    // --- broadcast_restore_quorum tests (Wave 3) ---

    #[tokio::test]
    async fn restore_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_restore_quorum(
            &cfg,
            "mem-restore",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn restore_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_restore_quorum(
            &cfg,
            "mem-restore",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // --- broadcast_link_quorum tests (Wave 3) ---

    fn sample_link() -> MemoryLink {
        MemoryLink {
            source_id: "mem-a".to_string(),
            target_id: "mem-b".to_string(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            signature: None,
            observed_by: None,
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        }
    }

    #[tokio::test]
    async fn link_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_link_quorum(
            &cfg,
            &sample_link(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn link_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_link_quorum(
            &cfg,
            &sample_link(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // --- broadcast_consolidate_quorum tests (Wave 3) ---

    #[tokio::test]
    async fn consolidate_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let new_mem = sample_memory();
        let sources = vec!["src-a".to_string(), "src-b".to_string()];
        let tracker = broadcast_consolidate_quorum(&cfg, &new_mem, &sources, &[], &[])
            .await
            .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn consolidate_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let new_mem = sample_memory();
        let tracker = broadcast_consolidate_quorum(&cfg, &new_mem, &[], &[], &[])
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // --- broadcast_pending_quorum tests (Wave 3) ---

    fn sample_pending() -> PendingAction {
        PendingAction {
            id: "pa-1".to_string(),
            action_type: "delete".to_string(),
            memory_id: Some("mem-x".to_string()),
            namespace: "app".to_string(),
            payload: serde_json::json!({}),
            requested_by: "ai:test".to_string(),
            requested_at: chrono::Utc::now().to_rfc3339(),
            status: "pending".to_string(),
            decided_by: None,
            decided_at: None,
            approvals: vec![],
        }
    }

    #[tokio::test]
    async fn pending_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_pending_quorum(&cfg, &sample_pending())
            .await
            .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn pending_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_pending_quorum(&cfg, &sample_pending())
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // --- #1718 Commit B: broadcast_action_transition_quorum tests ---

    fn sample_action_transition() -> ActionTransitionOp {
        ActionTransitionOp {
            action_id: "act-1".to_string(),
            from_state: crate::models::action::ActionState::Pending,
            to_state: crate::models::action::ActionState::Claimed,
            claimed_by: Some("ai:worker".to_string()),
            vector_clock: serde_json::json!({}),
            updated_at: 0,
            signature: Vec::new(),
            signer_pubkey: Vec::new(),
            nonce: Vec::new(),
        }
    }

    #[tokio::test]
    async fn action_transition_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_action_transition_quorum(
            &cfg,
            &sample_action_transition(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn action_transition_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_action_transition_quorum(
            &cfg,
            &sample_action_transition(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // --- #1718 Commit B: broadcast_signal_create_quorum tests ---

    fn sample_signal() -> crate::models::signal::Signal {
        crate::models::signal::Signal {
            id: "sig-1".to_string(),
            namespace: "app".to_string(),
            from_agent: "ai:sender".to_string(),
            to_agent: None,
            subject: "s".to_string(),
            body: serde_json::json!({}),
            signal_type: crate::models::signal::SignalType::Notify,
            in_reply_to: None,
            correlation_id: None,
            reference_ids: serde_json::json!([]),
            created_at: 0,
            expires_at: None,
            delivered_at: None,
            read_at: None,
            acknowledged_at: None,
            signature: vec![],
            sender_pubkey: vec![],
        }
    }

    #[tokio::test]
    async fn signal_create_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_signal_create_quorum(&cfg, &sample_signal())
            .await
            .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn signal_create_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_signal_create_quorum(&cfg, &sample_signal())
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    /// #1718 — id-drift on `broadcast_action_transition_quorum` exercises the
    /// `IdDrift => record_id_drift` arm (coverage parity with the memory-op
    /// broadcasts).
    #[tokio::test]
    async fn action_transition_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let url2 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1, url2], 2, 1000);
        let tracker = broadcast_action_transition_quorum(
            &cfg,
            &sample_action_transition(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { got: 1, .. }));
        assert_eq!(tracker.id_drift_count(), 2);
    }

    /// #1718 — id-drift on `broadcast_signal_create_quorum` exercises the
    /// `IdDrift` arm.
    #[tokio::test]
    async fn signal_create_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let tracker = broadcast_signal_create_quorum(&cfg, &sample_signal())
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { got: 1, .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// #1718 — quorum met (W=1) by the fast peer while a slow-failing peer is
    /// still in-flight exercises the post-quorum DETACH-stragglers block of
    /// `broadcast_action_transition_quorum` END-TO-END: the outer `if
    /// !joins.is_empty() { tokio::spawn(...) }` AND the detached task's
    /// `while`-loop processing the straggler's eventual `Fail` outcome. The
    /// post-broadcast sleep gives the detached task time to drain the
    /// `SlowFail` peer. Keeps `federation/sync.rs` above its coverage floor as
    /// the broadcast family grows.
    #[tokio::test]
    async fn action_transition_quorum_met_with_straggler_detaches() {
        let (url_fast, _) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url_slow, _) = spawn_mock_peer(MockBehaviour::SlowFail).await;
        let cfg = build_config(vec![url_fast, url_slow], 1, 2000);
        let tracker = broadcast_action_transition_quorum(
            &cfg,
            &sample_action_transition(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        // local + the fast peer's ack meet W=1; the slow-fail peer is detached.
        assert!(finalise_quorum(&tracker).is_ok());
        // Let the detached task drain the SlowFail peer (covers the inner arm).
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    /// #1718 — same end-to-end detach-stragglers coverage for
    /// `broadcast_signal_create_quorum`.
    #[tokio::test]
    async fn signal_create_quorum_met_with_straggler_detaches() {
        let (url_fast, _) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url_slow, _) = spawn_mock_peer(MockBehaviour::SlowFail).await;
        let cfg = build_config(vec![url_fast, url_slow], 1, 2000);
        let tracker = broadcast_signal_create_quorum(&cfg, &sample_signal())
            .await
            .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // --- broadcast_pending_decision_quorum tests (Wave 3) ---

    fn sample_decision() -> PendingDecision {
        PendingDecision {
            id: "pa-1".to_string(),
            approved: true,
            decider: "ai:approver".to_string(),
        }
    }

    #[tokio::test]
    async fn pending_decision_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_pending_decision_quorum(
            &cfg,
            &sample_decision(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn pending_decision_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_pending_decision_quorum(
            &cfg,
            &sample_decision(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // --- broadcast_namespace_meta_quorum tests (Wave 3) ---

    fn sample_namespace_meta() -> NamespaceMetaEntry {
        NamespaceMetaEntry {
            namespace: "app/team".to_string(),
            standard_id: "mem-std-1".to_string(),
            parent_namespace: Some("app".to_string()),
            updated_at: chrono::Utc::now().to_rfc3339(),
        }
    }

    #[tokio::test]
    async fn namespace_meta_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let tracker = broadcast_namespace_meta_quorum(&cfg, &sample_namespace_meta())
            .await
            .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn namespace_meta_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let tracker = broadcast_namespace_meta_quorum(&cfg, &sample_namespace_meta())
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // --- broadcast_namespace_meta_clear_quorum tests (Wave 3) ---

    #[tokio::test]
    async fn namespace_meta_clear_quorum_two_peers_ack_meets_quorum() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let namespaces = vec!["app/team".to_string(), "app/other".to_string()];
        let tracker = broadcast_namespace_meta_clear_quorum(&cfg, &namespaces)
            .await
            .unwrap();
        assert!(finalise_quorum(&tracker).is_ok());
        for _ in 0..20 {
            if count1.load(Ordering::Relaxed) == 1 && count2.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn namespace_meta_clear_quorum_partition_minority_fails() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 3, 500);
        let namespaces = vec!["app/team".to_string()];
        let tracker = broadcast_namespace_meta_clear_quorum(&cfg, &namespaces)
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // --- QuorumNotMetPayload::from_err branch coverage (Wave 3) ---
    //
    // The non-Timeout reasons (Unreachable, IdDrift, InFlight) and the
    // non-QuorumNotMet variants (InvalidPolicy, LocalWriteFailed) were
    // never exercised — `from_err` had only the Timeout path covered.

    #[test]
    fn quorum_not_met_payload_unreachable_reason() {
        let err = QuorumError::QuorumNotMet {
            got: 1,
            needed: 2,
            reason: QuorumFailureReason::Unreachable,
        };
        let payload = QuorumNotMetPayload::from_err(&err);
        assert_eq!(payload.reason, "unreachable");
    }

    #[test]
    fn quorum_not_met_payload_id_drift_reason() {
        let err = QuorumError::QuorumNotMet {
            got: 1,
            needed: 2,
            reason: QuorumFailureReason::IdDrift,
        };
        let payload = QuorumNotMetPayload::from_err(&err);
        assert_eq!(payload.reason, "id_drift");
    }

    #[test]
    fn quorum_not_met_payload_in_flight_reason_maps_to_timeout() {
        // InFlight is a transient internal state; HTTP payload maps it to
        // "timeout" rather than leaking a fourth public reason string.
        let err = QuorumError::QuorumNotMet {
            got: 1,
            needed: 2,
            reason: QuorumFailureReason::InFlight,
        };
        let payload = QuorumNotMetPayload::from_err(&err);
        assert_eq!(payload.reason, "timeout");
    }

    #[test]
    fn quorum_not_met_payload_invalid_policy_branch() {
        let err = QuorumError::InvalidPolicy {
            detail: "bad-thing".to_string(),
        };
        let payload = QuorumNotMetPayload::from_err(&err);
        assert_eq!(payload.error, "quorum_not_met");
        assert_eq!(payload.got, 0);
        assert_eq!(payload.needed, 0);
        assert!(payload.reason.starts_with("invalid_policy:"));
        assert!(payload.reason.contains("bad-thing"));
    }

    #[test]
    fn quorum_not_met_payload_local_write_failed_branch() {
        let err = QuorumError::LocalWriteFailed {
            detail: "disk-full".to_string(),
        };
        let payload = QuorumNotMetPayload::from_err(&err);
        assert_eq!(payload.error, "quorum_not_met");
        assert!(payload.reason.starts_with("local_write_failed:"));
        assert!(payload.reason.contains("disk-full"));
    }

    // --- FederationConfig::build coverage (Wave 3) ---

    #[test]
    fn config_build_constructs_when_w_and_peers_set() {
        let cfg = FederationConfig::build(
            2,
            &[
                "https://peer-a.example/".to_string(),
                "https://peer-b.example".to_string(),
            ],
            Duration::from_millis(500),
            None,
            None,
            None,
            "ai:builder".to_string(),
            None,
        )
        .unwrap()
        .expect("config should be Some when w>0 and peers nonempty");
        assert_eq!(cfg.peer_count(), 2);
        // #2442 — ids are derived from peer IDENTITY (the normalised URL),
        // never from the flag position. Assert the SHAPE and the distinctness,
        // not a hard-coded digest: pinning the literal here would turn a
        // silent change to the derivation (which re-keys every persisted
        // federation_push_dlq row) into a one-line test edit instead of the
        // migration it actually is. The frozen-wire-format contract is pinned
        // deliberately, once, in tests/federation_stable_peer_id_2442.rs.
        for peer in &cfg.peers {
            assert!(
                peer.id.starts_with("peer-h"),
                "peer id must carry the #2442 stable-identity prefix, got {}",
                peer.id
            );
            assert!(
                !crate::federation::peer::is_legacy_positional_peer_id(&peer.id),
                "a minted peer id must never impersonate the legacy positional shape, got {}",
                peer.id
            );
        }
        assert_ne!(
            cfg.peers[0].id, cfg.peers[1].id,
            "distinct peers must mint distinct routing keys"
        );
        // Trailing slash is stripped during URL normalization.
        assert_eq!(
            cfg.peers[0].sync_push_url,
            "https://peer-a.example/api/v1/sync/push"
        );
        assert_eq!(
            cfg.peers[1].sync_push_url,
            "https://peer-b.example/api/v1/sync/push"
        );
        assert_eq!(cfg.sender_agent_id, "ai:builder");
    }

    #[test]
    fn config_build_rejects_duplicate_peer_urls() {
        let result = FederationConfig::build(
            2,
            &[
                "https://peer.example".to_string(),
                "https://peer.example/".to_string(),
            ],
            Duration::from_millis(500),
            None,
            None,
            None,
            "ai:builder".to_string(),
            None,
        );
        let err = match result {
            Ok(_) => panic!("expected duplicate-URL rejection"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("duplicate peer URL"),
            "expected duplicate-URL rejection, got {msg:?}"
        );
    }

    #[test]
    fn config_build_rejects_missing_ca_cert_path() {
        // ca_cert_path supplied but file doesn't exist → read error
        let bogus = std::path::PathBuf::from("/definitely/does/not/exist/ca.pem");
        let result = FederationConfig::build(
            2,
            &["https://peer.example".to_string()],
            Duration::from_millis(500),
            None,
            None,
            Some(&bogus),
            "ai:builder".to_string(),
            None,
        );
        let err = match result {
            Ok(_) => panic!("expected ca-cert read error"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("read --quorum-ca-cert"),
            "expected ca-cert read error, got {msg:?}"
        );
    }

    #[test]
    fn config_build_rejects_invalid_ca_cert_pem() {
        // Write a non-PEM file and confirm parse-side rejection.
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("not-a-cert.pem");
        std::fs::write(&bad, b"this is not a valid pem certificate").unwrap();
        let result = FederationConfig::build(
            2,
            &["https://peer.example".to_string()],
            Duration::from_millis(500),
            None,
            None,
            Some(&bad),
            "ai:builder".to_string(),
            None,
        );
        let err = match result {
            Ok(_) => panic!("expected ca-cert parse error"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("parse --quorum-ca-cert") || msg.contains("--quorum-ca-cert"),
            "expected ca-cert parse error, got {msg:?}"
        );
    }

    #[test]
    fn config_build_rejects_missing_client_cert_path() {
        let bogus_cert = std::path::PathBuf::from("/definitely/missing/cert.pem");
        let bogus_key = std::path::PathBuf::from("/definitely/missing/key.pem");
        let result = FederationConfig::build(
            2,
            &["https://peer.example".to_string()],
            Duration::from_millis(500),
            Some(&bogus_cert),
            Some(&bogus_key),
            None,
            "ai:builder".to_string(),
            None,
        );
        let err = match result {
            Ok(_) => panic!("expected client-cert read error"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("read --client-cert"),
            "expected client-cert read error, got {msg:?}"
        );
    }

    #[test]
    fn peer_count_matches_peer_list() {
        let cfg = build_config(
            vec![
                "https://a.example".to_string(),
                "https://b.example".to_string(),
                "https://c.example".to_string(),
            ],
            2,
            500,
        );
        assert_eq!(cfg.peer_count(), 3);
    }

    // --- urlencoding_encode coverage (Wave 3) ---

    #[test]
    fn urlencoding_encode_passthrough_safe_chars() {
        // ASCII alpha-numeric + RFC3986 unreserved (-_.~) pass through.
        let encoded = urlencoding_encode("abcXYZ-09_.~");
        assert_eq!(encoded, "abcXYZ-09_.~");
    }

    #[test]
    fn urlencoding_encode_percent_encodes_reserved_and_high_bits() {
        // Space, colon, plus, slash all get percent-encoded.
        let encoded = urlencoding_encode("2026-04-26T12:00:00+00:00 / x");
        assert!(
            encoded.contains("%3A"),
            "expected colon to be percent-encoded: {encoded}"
        );
        assert!(
            encoded.contains("%2B"),
            "expected + to be percent-encoded: {encoded}"
        );
        assert!(
            encoded.contains("%2F"),
            "expected / to be percent-encoded: {encoded}"
        );
        assert!(
            encoded.contains("%20"),
            "expected space to be percent-encoded: {encoded}"
        );
        // Hyphen IS in the unreserved set → must NOT be percent-encoded.
        assert!(
            !encoded.contains("%2D"),
            "hyphen must pass through unencoded: {encoded}"
        );
    }

    #[test]
    fn urlencoding_encode_empty_string() {
        assert_eq!(urlencoding_encode(""), "");
    }

    // --- broadcast_store_quorum id-drift path (Wave 3) ---
    //
    // The `IdDrift` arm in post_once + broadcast_store_quorum (lines around
    // 243-244 / 362-366) was uncovered. A peer that returns a 200 with an
    // `ids` array NOT containing the expected memory id should be classified
    // as IdDrift, not Ack.

    async fn id_drift_handler(
        AxumJson(_body): AxumJson<serde_json::Value>,
    ) -> (StatusCode, AxumJson<serde_json::Value>) {
        // 200 OK but ids[0] disagrees with the memory the leader sent.
        (
            StatusCode::OK,
            AxumJson(serde_json::json!({"ids": ["some-other-id"], "applied": 1})),
        )
    }

    async fn spawn_id_drift_peer() -> String {
        let app = Router::new().route("/api/v1/sync/push", post(id_drift_handler));
        // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
        crate::test_support::spawn_tls_mock(app).await
    }

    #[tokio::test]
    async fn id_drift_peer_does_not_count_as_ack() {
        // Two peers, both return 200 but with `ids: [other-id]`. Quorum
        // can't be met because neither counts as a peer ack — only the
        // local commit registers.
        let url1 = spawn_id_drift_peer().await;
        let url2 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1, url2], 2, 1000);
        let tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        let result = finalise_quorum(&tracker);
        // With W=2, N=3 (local + 2 peers), local + 0 peer-acks = 1 < 2.
        let err = result.unwrap_err();
        match err {
            QuorumError::QuorumNotMet {
                got,
                needed,
                reason,
            } => {
                assert_eq!(got, 1, "only local should count");
                assert_eq!(needed, 2);
                // IdDrift / Timeout / InFlight are all valid here. The
                // tracker classifies based on whether ANY peer reported a
                // drift (IdDrift), the deadline elapsed first (Timeout),
                // or all peers reported but the deadline still hadn't
                // passed when finalise was called (InFlight). The
                // important invariant is just "peer with drifted ids does
                // NOT count toward quorum".
                assert!(
                    matches!(
                        reason,
                        QuorumFailureReason::IdDrift
                            | QuorumFailureReason::Timeout
                            | QuorumFailureReason::InFlight
                    ),
                    "expected IdDrift / Timeout / InFlight, got {reason:?}"
                );
            }
            other => panic!("expected QuorumNotMet, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------
    // W9 (v0.6.3) — catchup_once + spawn_catchup_loop coverage.
    //
    // Lines 1406-1525 of `federation.rs` were uncovered through W3 because
    // they require a mock peer that serves `/api/v1/sync/since`, plus a
    // real `Db` to track the sync_state vector clock between ticks. We
    // reuse the existing in-process axum mock-peer pattern (see
    // `spawn_mock_peer` above) and a `:memory:` rusqlite handle.
    // -----------------------------------------------------------------

    /// Behaviours the `/api/v1/sync/since` mock peer can take. Each variant
    /// is a single canned response shape — we don't need long-running
    /// stateful peers for catchup coverage because `catchup_once` is a
    /// one-shot function.
    #[derive(Clone)]
    enum SinceMockBehaviour {
        /// Return a 200 with `{ "memories": <list> }` on every call.
        ReturnMemories(Vec<Memory>),
        /// Return a 500 server error.
        Error500,
        /// Sleep `delay` then return memories (used for client-timeout test).
        Hang(Duration),
        /// Return 200 but with a non-JSON body so `resp.json()` fails.
        MalformedBody,
    }

    #[derive(Clone)]
    struct SinceMockState {
        behaviour: SinceMockBehaviour,
        hits: Arc<AtomicUsize>,
        last_since: Arc<Mutex<Option<String>>>,
        last_peer: Arc<Mutex<Option<String>>>,
    }

    async fn since_handler(
        axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
        axum::extract::State(state): axum::extract::State<SinceMockState>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        state.hits.fetch_add(1, Ordering::Relaxed);
        {
            let mut s = state.last_since.lock().await;
            *s = q.get("since").cloned();
        }
        {
            let mut p = state.last_peer.lock().await;
            *p = q.get("peer").cloned();
        }
        match &state.behaviour {
            SinceMockBehaviour::ReturnMemories(mems) => {
                let body = serde_json::json!({"memories": mems});
                (StatusCode::OK, AxumJson(body)).into_response()
            }
            SinceMockBehaviour::Error500 => (
                StatusCode::INTERNAL_SERVER_ERROR,
                AxumJson(serde_json::json!({"error":"oops"})),
            )
                .into_response(),
            SinceMockBehaviour::Hang(d) => {
                tokio::time::sleep(*d).await;
                (
                    StatusCode::OK,
                    AxumJson(serde_json::json!({"memories": []})),
                )
                    .into_response()
            }
            SinceMockBehaviour::MalformedBody => {
                // 200 OK but the body is not JSON — `resp.json::<Value>()`
                // will return an Err on the parse step.
                (
                    [(axum::http::header::CONTENT_TYPE, crate::MIME_JSON)],
                    "this is not json {{{",
                )
                    .into_response()
            }
        }
    }

    /// Spawn a `/api/v1/sync/since` mock and return its base URL plus the
    /// hit-counter and last-query-param tracker.
    async fn spawn_since_peer(
        behaviour: SinceMockBehaviour,
    ) -> (
        String,
        Arc<AtomicUsize>,
        Arc<Mutex<Option<String>>>,
        Arc<Mutex<Option<String>>>,
    ) {
        let hits = Arc::new(AtomicUsize::new(0));
        let last_since = Arc::new(Mutex::new(None));
        let last_peer = Arc::new(Mutex::new(None));
        let state = SinceMockState {
            behaviour,
            hits: hits.clone(),
            last_since: last_since.clone(),
            last_peer: last_peer.clone(),
        };
        let app = Router::new()
            .route("/api/v1/sync/since", axum::routing::get(since_handler))
            .with_state(state);
        // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
        let base = crate::test_support::spawn_tls_mock(app).await;
        (base, hits, last_since, last_peer)
    }

    /// Build an in-memory `Db` matching `handlers::Db` shape. Catchup only
    /// uses `lock().await.0` (the `Connection`), so the path / TTL / pragma
    /// fields can be defaults.
    fn build_test_db() -> crate::handlers::Db {
        let conn = crate::db::open(std::path::Path::new(":memory:")).unwrap();
        let path = std::path::PathBuf::from(":memory:");
        Arc::new(Mutex::new((
            conn,
            path,
            crate::config::ResolvedTtl::default(),
            true,
        )))
    }

    /// #3582: authorize the fixture namespace in an isolated child test process.
    /// Command env applies only at child launch; no lib-test process env mutation
    /// or blocking lock crosses an await (UNSAFE-01, CONCURRENCY-20).
    fn with_scoped_catchup_env(
        name: &str,
        start_paused: bool,
        test: impl std::future::Future<Output = ()>,
    ) {
        const SCOPE: &str = r#"{"peer-0":{"allowed_namespaces":["catchup"]}}"#;
        let full_name = format!("federation::tests::{name}");
        let args: Vec<String> = std::env::args().collect();
        let isolated = args.iter().any(|arg| arg == "--exact")
            && args.iter().any(|arg| arg == &full_name)
            && args.iter().any(|arg| arg == "--test-threads=1")
            && std::env::var(super::peer_attestation::PEER_ATTESTATION_ENV).as_deref() == Ok(SCOPE);
        if isolated {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(start_paused)
                .build()
                .expect("catchup test runtime")
                .block_on(test);
            return;
        }
        // Avoid inheriting another parallel test's temporary security posture.
        // Only the short scratch root and explicit fixture authorization cross
        // into the child; no operator config, keys or database are needed.
        let output = std::process::Command::new(std::env::current_exe().expect("lib test binary"))
            .args(["--exact", &full_name, "--test-threads=1", "--nocapture"])
            .env_clear()
            // Keep the coverage profiler's sink (cargo llvm-cov sets `LLVM_PROFILE_FILE`
            // with a %p pid template) so the child's execution is measured, not lost.
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|v| ("LLVM_PROFILE_FILE", v)))
            .env("TMPDIR", std::env::temp_dir())
            .env("AI_MEMORY_NO_CONFIG", "1")
            .env(super::peer_attestation::PEER_ATTESTATION_ENV, SCOPE)
            .env(super::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "1")
            .output()
            .expect("isolated catchup test child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success()
                && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "{full_name}: isolated child must run exactly one passing test\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// Build a `FederationConfig` whose peer's `id` matches the segment we
    /// pull from sync_state — `peer-0`. This mirrors the production
    /// invariant: the catchup loop keys vector-clock entries by peer.id.
    /// We intentionally use the W9-shape (id = "peer-0") here rather than
    /// the W3-shape ("peer-0:<url>") because `catchup_once`'s url-trim path
    /// depends on the trailing `/api/v1/sync/push` and the id stays opaque
    /// either way — but the simpler shape is also closer to production.
    fn build_catchup_cfg(peer_url: &str, timeout_ms: u64) -> FederationConfig {
        let client = crate::test_support::tls_test_client(Duration::from_millis(timeout_ms));
        FederationConfig {
            policy: QuorumPolicy::new(
                2,
                1,
                Duration::from_millis(timeout_ms),
                Duration::from_secs(30),
            )
            .unwrap(),
            peers: vec![PeerEndpoint {
                id: "peer-0".to_string(),
                sync_push_url: format!("{peer_url}/api/v1/sync/push"),
                outbound_scope: crate::federation::outbound_scope::PeerOutboundScope::all_explicit(
                ),
            }],
            client,
            sender_agent_id: "ai:catchup-test".to_string(),
            api_key: None,
            signing_key: None,
            dlq_sink: None,
        }
    }

    /// Memory factory dedicated to catchup tests — every memory gets a
    /// unique title so `insert_if_newer`'s ON CONFLICT(title, namespace)
    /// path doesn't collapse them into one row. Timestamp is a fixed
    /// progression so the test asserts deterministic ordering.
    fn catchup_memory(title: &str, updated_at: &str) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: format!("cat-{title}"),
            tier: crate::models::Tier::Mid,
            namespace: "catchup".to_string(),
            title: title.to_string(),
            content: format!("content for {title}"),
            tags: vec!["catchup".to_string()],
            priority: 5,
            confidence: 1.0,
            // `validate_memory` enforces a source-allowlist (user, claude,
            // hook, api, cli, import, consolidation, system, chaos, notify).
            // Use "system" so catchup_once's `validate_memory(&mem).is_err()`
            // skip-branch isn't tripped — that's what we're trying NOT to
            // exercise in the happy-path tests below.
            source: "system".to_string(),
            access_count: 0,
            created_at: updated_at.to_string(),
            updated_at: updated_at.to_string(),
            last_accessed_at: None,
            expires_at: None,
            // #910 — mark scope=collective so the test's post-catchup
            // `store.get(&CallerContext::for_agent("test"), ...)` round-
            // trip doesn't trip the SAL-level scope=private filter.
            // Real-world catchup uses `for_admin` and bypasses the
            // filter; the test fixtures need `scope=collective` to
            // round-trip via tenant-scoped reads.
            metadata: serde_json::json!({
                "agent_id": "ai:peer-0",
                "scope": "collective",
            }),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    // ---- catchup_once: pulls `since`, advances state ----

    #[test]
    fn test_catchup_once_pulls_since_cursor_advances_state() {
        with_scoped_catchup_env(
            "test_catchup_once_pulls_since_cursor_advances_state",
            false,
            async {
                // First-time catchup with empty sync_state: we expect the request
                // to land WITHOUT a `since` query param, and after the call
                // sync_state should be advanced to the latest memory's timestamp.
                let mems = vec![
                    catchup_memory("a", "2026-04-26T10:00:00Z"),
                    catchup_memory("b", "2026-04-26T10:00:01Z"),
                    catchup_memory("c", "2026-04-26T10:00:02Z"),
                    catchup_memory("d", "2026-04-26T10:00:03Z"),
                    catchup_memory("e", "2026-04-26T10:00:04Z"),
                ];
                let latest_ts = mems.last().unwrap().updated_at.clone();
                let (url, hits, last_since, last_peer) =
                    spawn_since_peer(SinceMockBehaviour::ReturnMemories(mems.clone())).await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();

                catchup_once(&cfg, &db).await;

                assert_eq!(hits.load(Ordering::Relaxed), 1, "peer hit exactly once");
                // First-time call → no `since` query param.
                assert!(
                    last_since.lock().await.is_none(),
                    "first catchup must omit since"
                );
                // Local agent id is forwarded.
                assert_eq!(last_peer.lock().await.as_deref(), Some("ai:catchup-test"));
                // sync_state advanced to the latest memory's timestamp.
                let lock = db.lock().await;
                let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test")
                    .expect("load sync state");
                assert_eq!(
                    clock.entries.get("peer-0").map(String::as_str),
                    Some(latest_ts.as_str()),
                    "sync state advanced to latest pulled memory's updated_at"
                );
                // All 5 memories landed.
                let count: i64 = lock
                    .0
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 5, "all five memories inserted");
            },
        );
    }

    // ---- catchup_once: empty array no-op ----

    #[test]
    fn test_catchup_once_no_new_memories_no_op() {
        with_scoped_catchup_env("test_catchup_once_no_new_memories_no_op", false, async {
            let (url, hits, _, _) =
                spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![])).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();

            catchup_once(&cfg, &db).await;

            assert_eq!(hits.load(Ordering::Relaxed), 1);
            let lock = db.lock().await;
            let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
            assert!(
                clock.entries.get("peer-0").is_none(),
                "empty response must not advance sync_state"
            );
            let count: i64 = lock
                .0
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0);
        });
    }

    // ---- catchup_once: 5xx error swallowed, state untouched ----

    #[test]
    fn test_catchup_once_peer_500_error_logged_no_panic() {
        with_scoped_catchup_env(
            "test_catchup_once_peer_500_error_logged_no_panic",
            false,
            async {
                let (url, hits, _, _) = spawn_since_peer(SinceMockBehaviour::Error500).await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();

                // Must NOT panic. The function logs at debug! and continues.
                catchup_once(&cfg, &db).await;

                assert_eq!(hits.load(Ordering::Relaxed), 1);
                let lock = db.lock().await;
                let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
                assert!(
                    clock.entries.get("peer-0").is_none(),
                    "500 must not advance sync state"
                );
            },
        );
    }

    // ---- catchup_once: timeout swallowed ----

    #[test]
    fn test_catchup_once_peer_timeout_handled() {
        with_scoped_catchup_env("test_catchup_once_peer_timeout_handled", false, async {
            // Mock hangs for 2s, client timeout is 200ms → reqwest returns Err,
            // catchup logs at debug! and skips this peer.
            let (url, hits, _, _) =
                spawn_since_peer(SinceMockBehaviour::Hang(Duration::from_secs(2))).await;
            let cfg = build_catchup_cfg(&url, 200);
            let db = build_test_db();

            let start = Instant::now();
            catchup_once(&cfg, &db).await;
            let elapsed = start.elapsed();

            // Must return promptly after the client-timeout fires, not after
            // the full 2s mock-side hang.
            assert!(
                elapsed < Duration::from_millis(1500),
                "catchup_once should honour the client timeout, took {elapsed:?}"
            );
            assert_eq!(hits.load(Ordering::Relaxed), 1, "request was sent");
            let lock = db.lock().await;
            let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
            assert!(clock.entries.get("peer-0").is_none());
        });
    }

    // ---- catchup_once: malformed JSON body ----

    #[test]
    fn test_catchup_once_malformed_response_handled() {
        with_scoped_catchup_env(
            "test_catchup_once_malformed_response_handled",
            false,
            async {
                let (url, hits, _, _) = spawn_since_peer(SinceMockBehaviour::MalformedBody).await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();

                // No panic — the function `tracing::warn!`s and skips the peer.
                catchup_once(&cfg, &db).await;

                assert_eq!(hits.load(Ordering::Relaxed), 1);
                let lock = db.lock().await;
                let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
                assert!(
                    clock.entries.get("peer-0").is_none(),
                    "malformed body must not advance sync state"
                );
            },
        );
    }

    // ---- catchup_once: only newer memories overwrite local ----

    #[test]
    fn test_catchup_once_inserts_only_newer_memories() {
        with_scoped_catchup_env(
            "test_catchup_once_inserts_only_newer_memories",
            false,
            async {
                // Pre-seed local DB with a memory titled "shared" at t=10:00:01.
                // Mock peer returns:
                //   - "shared" at t=10:00:00  (older — must NOT clobber local)
                //   - "fresh"  at t=10:00:02  (new title — must insert)
                let db = build_test_db();
                {
                    let lock = db.lock().await;
                    let local = catchup_memory("shared", "2026-04-26T10:00:01Z");
                    // Insert via the test path — this is the "we already have it
                    // locally at a newer timestamp" precondition.
                    crate::db::insert_if_newer(&lock.0, &local).unwrap();
                    // Confirm pre-state.
                    let cnt: i64 = lock
                        .0
                        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                        .unwrap();
                    assert_eq!(cnt, 1, "pre-seeded shared row");
                }

                let mut stale_shared = catchup_memory("shared", "2026-04-26T10:00:00Z");
                // Distinct content so the "did the older catchup body win?" assertion
                // is meaningful — base catchup_memory derives content from title.
                stale_shared.content = "stale-from-catchup-peer".to_string();
                stale_shared.id = "cat-shared-OLD".to_string();
                let stale_shared_content = stale_shared.content.clone();
                let new_fresh = catchup_memory("fresh", "2026-04-26T10:00:02Z");
                let (url, _, _, _) = spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![
                    stale_shared,
                    new_fresh,
                ]))
                .await;
                let cfg = build_catchup_cfg(&url, 2000);

                catchup_once(&cfg, &db).await;

                let lock = db.lock().await;
                // Both rows now exist.
                let cnt: i64 = lock
                    .0
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(cnt, 2, "fresh row inserted, shared kept");
                // The "shared" row's content must still be the locally-seeded
                // version (older catchup body did NOT win).
                let shared_content: String = lock
                .0
                .query_row(
                    "SELECT content FROM memories WHERE title = 'shared' AND namespace = 'catchup'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
                assert_ne!(
                    shared_content, stale_shared_content,
                    "older catchup memory must NOT overwrite newer local row"
                );
                // sync_state advanced to the LATEST timestamp seen, not to the
                // one we actually applied — function tracks `latest_ts` over the
                // whole batch.
                let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
                assert_eq!(
                    clock.entries.get("peer-0").map(String::as_str),
                    Some("2026-04-26T10:00:02Z"),
                );
            },
        );
    }

    // ---- spawn_catchup_loop: runs at interval (paused-time) ----

    #[test]
    fn test_spawn_catchup_loop_runs_at_interval() {
        with_scoped_catchup_env("test_spawn_catchup_loop_runs_at_interval", true, async {
            // The loop sleeps 5s up-front then ticks every `interval`. With
            // paused time, advance past the initial sleep and one full tick
            // and assert the mock saw at least one hit.
            let (url, hits, _, _) =
                spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![])).await;
            let cfg = build_catchup_cfg(&url, 5000);
            let db = build_test_db();

            let handle = spawn_catchup_loop(cfg, db, Duration::from_secs(60));

            // Advance past the 5s startup delay + give the first catchup_once
            // a slice of real wall-clock to actually execute the network call.
            // Paused time still yields() between awaits; the network IO is
            // not virtualized — so we step in chunks separated by yields.
            for _ in 0..6 {
                tokio::time::advance(Duration::from_secs(1)).await;
                tokio::task::yield_now().await;
            }
            // Allow the spawned reqwest::send to actually complete on the
            // real runtime — a small real-time wait covers in-process axum
            // round-trip latency without paused-time interference.
            for _ in 0..50 {
                if hits.load(Ordering::Relaxed) >= 1 {
                    break;
                }
                tokio::task::yield_now().await;
                tokio::time::advance(Duration::from_millis(10)).await;
            }

            assert!(
                hits.load(Ordering::Relaxed) >= 1,
                "first catchup tick must hit the mock peer (got {})",
                hits.load(Ordering::Relaxed),
            );

            handle.abort();
        });
    }

    // ---- spawn_catchup_loop: aborts cleanly on handle drop ----

    #[test]
    fn test_spawn_catchup_loop_aborts_cleanly_on_handle_drop() {
        with_scoped_catchup_env(
            "test_spawn_catchup_loop_aborts_cleanly_on_handle_drop",
            false,
            async {
                // Drop the JoinHandle (via abort) and confirm the task ends quickly
                // — no lingering tasks, no panics from being killed mid-tick.
                let (url, _, _, _) =
                    spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![])).await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();

                let handle =
                    spawn_catchup_loop(cfg, db, Duration::from_secs(crate::SECS_PER_HOUR as u64));
                // Don't let it run a full 5s startup-sleep. Abort and confirm
                // the join future resolves promptly with a Cancelled error.
                handle.abort();
                let result = tokio::time::timeout(Duration::from_millis(500), handle).await;
                let join = result.expect("aborted handle must resolve within 500ms");
                assert!(
                    join.is_err() && join.unwrap_err().is_cancelled(),
                    "handle.abort() must surface as is_cancelled() == true"
                );
            },
        );
    }

    // ---- mTLS client-cert flow: build_config happy path ----

    #[test]
    fn test_build_config_mtls_with_valid_files() {
        // Use the existing rcgen-generated test fixtures (PEM cert +
        // PKCS#8 key). The build path concatenates them into one PEM
        // and feeds that to `reqwest::Identity::from_pem`. We only need
        // to assert the client builds — TLS handshake itself isn't part
        // of this path's contract.
        let cert = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tls/valid_cert.pem");
        let key = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tls/valid_key_pkcs8.pem");
        // Sanity: fixtures exist on disk.
        assert!(cert.exists(), "missing test fixture: {cert:?}");
        assert!(key.exists(), "missing test fixture: {key:?}");

        let result = FederationConfig::build(
            2,
            &["https://peer.example".to_string()],
            Duration::from_millis(500),
            Some(&cert),
            Some(&key),
            None,
            "ai:builder".to_string(),
            None,
        );
        let cfg = match result {
            Ok(Some(c)) => c,
            Ok(None) => panic!("expected Some(FederationConfig), got None"),
            Err(e) => panic!("expected Ok, got Err: {e}"),
        };
        assert_eq!(cfg.peer_count(), 1);
    }

    // ---- mTLS client-cert flow: missing key file errors ----

    #[test]
    fn test_build_config_mtls_with_missing_files_returns_error() {
        // Cert path exists, key path doesn't → the second `read` errors
        // with "read --client-key:". This exercises the second arm of
        // the `(Some(cert), Some(key))` branch that the existing
        // `config_build_rejects_missing_client_cert_path` test (which
        // makes BOTH paths missing) doesn't reach.
        let cert = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tls/valid_cert.pem");
        let bogus_key = std::path::PathBuf::from("/definitely/missing/key.pem");
        assert!(cert.exists(), "missing test fixture: {cert:?}");

        let result = FederationConfig::build(
            2,
            &["https://peer.example".to_string()],
            Duration::from_millis(500),
            Some(&cert),
            Some(&bogus_key),
            None,
            "ai:builder".to_string(),
            None,
        );
        let err = match result {
            Ok(_) => panic!("expected client-key read error"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("read --client-key"),
            "expected client-key read error, got {msg:?}"
        );
    }

    // -----------------------------------------------------------------
    // W12-G (v0.6.3) — federation.rs remaining edges (89.87% → 94%+).
    //
    // Targets the residual uncovered surface after W3 + W9 F9:
    //   - post_and_classify direct: persistent retry-fail and id-drift
    //     skip-retry paths.
    //   - bulk_catchup_push edge cases not previously reached
    //     (no-peers shortcut, mixed pass+fail outcomes).
    //   - Quorum-policy edges: W=1 single-peer-ack already returns,
    //     QuorumPolicy::majority convenience constructor, FederationConfig
    //     duplicate detection on trailing-slash and case differences.
    //   - Each broadcast_*_quorum has only the all-Ack and all-Fail
    //     paths — exercise the `Hang` (timeout-mid-loop) classification
    //     for the remaining variants so the inner `Ok(None) | Err(_)`
    //     break arm is hit on every flavour.
    //   - catchup_once: 5xx classified as "Ok(r) where !success" arm
    //     (F9 covers it once but with peer.id == "peer-0"; the
    //     ServerError + non-empty body path is already covered).
    //     New: peer URL whose `sync_push_url` does NOT carry the
    //     `/api/v1/sync/push` suffix — the trim_end_matches no-ops
    //     and the `since` URL is built from the raw base.
    //   - QuorumNotMetPayload: `from_err` on a peer-acks-empty result
    //     after the deadline (Unreachable variant via real broadcast).
    //
    // All tests reuse the in-process axum mock-peer infrastructure
    // (`spawn_mock_peer`, `spawn_since_peer`) and do not require disk.
    // -----------------------------------------------------------------

    /// #3654 — `post_once` / `post_and_classify` take the whole peer so every
    /// attempt is recorded against its freshness; the direct tests below wrap
    /// a bare URL in a throwaway endpoint.
    ///
    /// #9730 — `post_once` reaches the `check_governed` outbound sink, which
    /// fails closed while no wire-action hook is installed. Under `cargo test`
    /// a sibling that went through `build_config` installed it for the whole
    /// process; under nextest (one process per test) a direct caller sees an
    /// empty hook. This is the only way the direct tests obtain a peer, so it
    /// seeds the hook itself (the same call `build_config` makes, #3515).
    fn test_peer(url: &str) -> PeerEndpoint {
        crate::governance::wire_check::ensure_installed_for_test();
        PeerEndpoint {
            id: format!("peer-test-{}", uuid::Uuid::new_v4()),
            sync_push_url: url.to_string(),
            outbound_scope: crate::federation::outbound_scope::PeerOutboundScope::all_explicit(),
        }
    }

    /// #9730 — the class guard: obtaining a direct-test peer installs the
    /// wire-action hook, so a test that sends through `test_peer` cannot
    /// depend on a sibling having installed it. Red alone in a fresh process
    /// (nextest) when `test_peer` skips the install.
    #[test]
    fn test_peer_seeds_the_wire_action_gate_9730() {
        let _peer = test_peer("http://127.0.0.1:1/api/v1/sync/push");
        assert!(
            crate::governance::wire_check::GOVERNANCE_PRE_ACTION
                .get()
                .is_some(),
            "test_peer must install the wire-action hook (#9730)"
        );
    }

    /// W12-G #1: `post_and_classify` returns `Fail` after retry also fails,
    /// and the failure string carries BOTH attempts' reasons (`first:` /
    /// `retry:` prefixes). Hits the `Fail(format!("first: {}; retry: {}"))`
    /// arm at lines ~437-440 directly — the outer broadcast tests only
    /// assert that quorum-not-met surfaces, not the format of the error.
    #[tokio::test]
    async fn post_and_classify_persistent_fail_concatenates_both_reasons() {
        let (url, count) = spawn_mock_peer(MockBehaviour::Fail).await;
        let client = crate::test_support::tls_test_client(Duration::from_millis(2000));
        let body = scoped_test_body();
        let target = format!("{url}/api/v1/sync/push");

        let outcome = post_and_classify(
            &client,
            &test_peer(&target),
            &body,
            "mem-x",
            Some("mem-x"),
            None,
            None,
        )
        .await;
        match outcome {
            AckOutcome::Fail(reason) => {
                assert!(
                    reason.contains("first:") && reason.contains("retry:"),
                    "expected both attempts in reason, got {reason:?}"
                );
                // 5xx → both attempts should have classified as `http 500`.
                assert!(
                    reason.contains("http 500"),
                    "expected 5xx in reason, got {reason:?}"
                );
            }
            other => panic!("expected AckOutcome::Fail, got {other:?}"),
        }
        assert_eq!(
            count.load(Ordering::Relaxed),
            2,
            "first attempt + one retry = exactly two POSTs"
        );
    }

    /// W12-G #2: `post_and_classify` does NOT retry on `IdDrift`. A peer
    /// that semantically disagrees on the id is not a transient failure;
    /// retrying would just observe the same disagreement. Hits the
    /// outer-match `IdDrift => IdDrift` arm at line ~410 (no inner retry
    /// dispatch) — distinct from the `Fail` arm that performs the retry.
    #[tokio::test]
    async fn post_and_classify_id_drift_does_not_retry() {
        // #7259 — the governance pre-action hook is a process-wide one-shot; a fresh process
        // (nextest) has none and the fan-out fails closed. Install the test hook (#3515).
        crate::governance::wire_check::ensure_installed_for_test();
        // Hand-rolled mock that always 200's with a divergent id.
        let count = Arc::new(AtomicUsize::new(0));
        let cnt_clone = count.clone();
        let app = Router::new().route(
            "/api/v1/sync/push",
            post(move |AxumJson(_b): AxumJson<serde_json::Value>| {
                let c = cnt_clone.clone();
                async move {
                    c.fetch_add(1, Ordering::Relaxed);
                    (
                        StatusCode::OK,
                        AxumJson(serde_json::json!({"ids":["other-id"],"applied":1})),
                    )
                }
            }),
        );
        // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
        let base = crate::test_support::spawn_tls_mock(app).await;
        let url = format!("{base}/api/v1/sync/push");

        let client = crate::test_support::tls_test_client(Duration::from_millis(2000));
        let body = scoped_test_body();
        let outcome = post_and_classify(
            &client,
            &test_peer(&url),
            &body,
            "mem-x",
            Some("mem-x"),
            None,
            None,
        )
        .await;
        assert!(
            matches!(outcome, AckOutcome::IdDrift),
            "expected IdDrift, got {outcome:?}"
        );
        assert_eq!(
            count.load(Ordering::Relaxed),
            1,
            "IdDrift must NOT trigger the retry path (only one POST)"
        );
    }

    // ---- #2341 (W1A2-01/02) — 2xx receiver-report ack classification ----

    /// Spawn a mock peer that always 200s with the given response envelope.
    async fn spawn_envelope_peer(envelope: serde_json::Value) -> String {
        // #7259 — every peer POST fails closed while the one-shot governance
        // hook is unset; under cargo-nextest (one process per test) no sibling
        // test installs it, so seed it here like `build_config` does (#3515).
        crate::governance::wire_check::ensure_installed_for_test();
        let app = Router::new().route(
            "/api/v1/sync/push",
            post(move |AxumJson(_b): AxumJson<serde_json::Value>| {
                let env = envelope.clone();
                async move { (StatusCode::OK, AxumJson(env)) }
            }),
        );
        // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
        let base = crate::test_support::spawn_tls_mock(app).await;
        format!("{base}/api/v1/sync/push")
    }

    /// #9996 — a one-memory body admitted for an all-namespaces peer; the
    /// transport only accepts a body the outbound scope admitted.
    fn scoped_test_body() -> super::outbound_scope::ScopedOutbound {
        let raw = serde_json::json!({
            "sender_agent_id": "ai:test",
            "memories": [{"id": "mem-x", "namespace": "transport-test"}],
        });
        super::outbound_scope::admit(
            &super::outbound_scope::PeerOutboundScope::all_explicit(),
            &raw,
        )
        .expect("an all-namespaces peer admits a one-memory body")
    }

    async fn classify_against_envelope(envelope: serde_json::Value) -> AckOutcome {
        let url = spawn_envelope_peer(envelope).await;
        let client = crate::test_support::tls_test_client(Duration::from_millis(2000));
        let body = scoped_test_body();
        super::sync::post_once(
            &client,
            &test_peer(&url),
            &body,
            "mem-x",
            Some("mem-x"),
            None,
            None,
        )
        .await
    }

    /// #2341 — a postgres receiver's 200 carrying `unsupported_on_postgres`
    /// items (the FED-RQ-01 honest count of subcollections it cannot apply)
    /// must NOT count as an applied-ack: quorum would be met and push-DLQ
    /// rows retired for writes the peer never landed.
    #[tokio::test]
    async fn success_with_unsupported_on_postgres_is_not_ack() {
        let outcome = classify_against_envelope(serde_json::json!({
            "applied": 0, "skipped": 0, "unsupported_on_postgres": 1
        }))
        .await;
        match outcome {
            AckOutcome::Fail(reason) => assert!(
                reason.contains("unsupported_on_postgres"),
                "reason must name the unsupported count: {reason}"
            ),
            other => panic!("expected Fail, got {other:?}"),
        }
    }

    /// #2341 — a receiver's 200 that SKIPPED items (validation / attestation
    /// / namespace-scope refusal) must NOT count as an applied-ack.
    #[tokio::test]
    async fn success_with_skipped_items_is_not_ack() {
        let outcome = classify_against_envelope(serde_json::json!({
            "applied": 0, "skipped": 1
        }))
        .await;
        match outcome {
            AckOutcome::Fail(reason) => assert!(
                reason.contains("skipped"),
                "reason must name the skipped count: {reason}"
            ),
            other => panic!("expected Fail, got {other:?}"),
        }
    }

    /// #2341 — a fully-applied 200 stays an ack, and so does a legacy /
    /// counter-less 2xx body (backward compatibility with peers that do not
    /// emit the structured report). Idempotent replays land in `noop` on the
    /// receiver, never `skipped`, so a converged no-op push also stays Ack.
    #[tokio::test]
    async fn success_with_clean_or_absent_report_stays_ack() {
        for envelope in [
            serde_json::json!({"applied": 1, "skipped": 0, "unsupported_on_postgres": 0}),
            serde_json::json!({"applied": 0, "noop": 1, "skipped": 0}),
            serde_json::json!({"status": "ok"}),
        ] {
            let outcome = classify_against_envelope(envelope.clone()).await;
            assert!(
                matches!(outcome, AckOutcome::Ack),
                "expected Ack for {envelope}, got {outcome:?}"
            );
        }
    }

    /// #2341 — pure-classifier arms (no HTTP): the exact before/after pin.
    /// Before the fix ANY 2xx classified Ack; after, the receiver's own
    /// report gates the ack.
    #[test]
    fn success_report_non_ack_reason_arms() {
        use super::sync::success_report_non_ack_reason;
        // Non-ack: unsupported wins the reason even when skipped is also set.
        let both = serde_json::json!({"skipped": 2, "unsupported_on_postgres": 3});
        let reason = success_report_non_ack_reason(&both).expect("non-ack");
        assert!(reason.contains("3 item(s) unsupported_on_postgres"));
        // Non-ack: skipped alone.
        let skipped = serde_json::json!({"skipped": 2});
        let reason = success_report_non_ack_reason(&skipped).expect("non-ack");
        assert!(reason.contains("2 item(s) skipped"));
        // Ack: clean report, absent counters, non-numeric garbage.
        assert!(success_report_non_ack_reason(&serde_json::json!({"skipped": 0})).is_none());
        assert!(success_report_non_ack_reason(&serde_json::json!({})).is_none());
        assert!(
            success_report_non_ack_reason(&serde_json::json!({"skipped": "weird"})).is_none(),
            "non-numeric counters fall back to the legacy ack posture"
        );
    }

    /// W12-G #3: `bulk_catchup_push` with no peers returns immediately
    /// without spawning. Hits the `if memories.is_empty() || config.peers
    /// .is_empty()` shortcut — the existing
    /// `bulk_catchup_push_empty_inputs_are_noop` covers `memories.is_empty()`
    /// only.
    #[tokio::test]
    async fn bulk_catchup_push_no_peers_is_noop() {
        let client = crate::test_support::tls_test_client(Duration::from_millis(500));
        let cfg = FederationConfig {
            policy: QuorumPolicy::new(1, 1, Duration::from_millis(500), Duration::from_secs(30))
                .unwrap(),
            peers: Vec::new(),
            client,
            sender_agent_id: "ai:no-peers".to_string(),
            api_key: None,
            signing_key: None,
            dlq_sink: None,
        };
        // Non-empty memories list — the shortcut should still fire because
        // the peer list is empty.
        let mems = vec![sample_memory()];
        let errors = bulk_catchup_push(&cfg, &mems).await;
        assert!(
            errors.is_empty(),
            "no-peers catchup must return empty error vec immediately, got {errors:?}"
        );
    }

    /// W12-G #4: `bulk_catchup_push` with mixed peer outcomes (one Ack,
    /// one Fail). The Ack peer must NOT appear in the error vec; the
    /// Fail peer MUST appear with its `peer.id` and an http-500 reason.
    /// Validates the per-peer error propagation more precisely than the
    /// existing `bulk_catchup_push_reports_peer_failures` — that test
    /// uses two failing peers.
    #[tokio::test]
    async fn bulk_catchup_push_mixed_outcomes_only_failing_peer_in_errors() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let mems = vec![sample_memory()];
        let errors = bulk_catchup_push(&cfg, &mems).await;
        assert_eq!(
            errors.len(),
            1,
            "exactly one failing peer should be in errors, got {errors:?}"
        );
        let (peer_id, reason) = &errors[0];
        // build_config assigns `peer-0:<url>` and `peer-1:<url>`. The
        // failing peer is the second one we registered.
        assert!(
            peer_id.starts_with("peer-1"),
            "failing peer should be peer-1, got {peer_id}"
        );
        assert!(
            reason.contains("http 500"),
            "expected http 500 reason, got {reason}"
        );
        // Both peers were called regardless.
        assert_eq!(count1.load(Ordering::Relaxed), 1);
        assert_eq!(count2.load(Ordering::Relaxed), 1);
    }

    /// W12-G #5: W=1 quorum is met by the local commit alone — no peer
    /// ack needed. Even when every peer fails, the broadcast still
    /// returns Ok and `finalise_quorum` returns `Ok(1)`. Exercises the
    /// `is_quorum_met` early-exit path with `acks.len() == 0`.
    #[tokio::test]
    async fn quorum_w1_local_commit_alone_is_sufficient() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        // W=1, N=3 — local commit is enough on its own.
        let cfg = build_config(vec![url1, url2], 1, 1000);
        let tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        let count = finalise_quorum(&tracker).expect("W=1 must succeed on local commit alone");
        assert_eq!(count, 1, "W=1 quorum returns local-only count");
    }

    /// W12-G #6: `QuorumPolicy::majority` builds the convenience config
    /// with `W = ceil((N+1)/2)`. N=3 → W=2; N=5 → W=3. The existing
    /// suite uses `QuorumPolicy::new` directly everywhere — `majority`
    /// goes uncovered.
    #[test]
    fn quorum_policy_majority_builds_with_ceil_n_plus_1_div_2() {
        let p3 = QuorumPolicy::majority(3).expect("N=3 majority builds");
        // public field for tests: re-derive via finalise round-trip if
        // the internal `w` is private. Instead use a lightweight
        // tracker-based check.
        let mut t = AckTracker::new(p3, Instant::now());
        t.record_local();
        // With W=2, local-only is NOT yet quorum.
        assert!(
            !t.is_quorum_met(Instant::now()),
            "majority-of-3 needs more than local"
        );
        t.record_peer_ack("peer-a");
        assert!(
            t.is_quorum_met(Instant::now()),
            "local + 1 peer ack = 2 = majority of 3"
        );

        let p5 = QuorumPolicy::majority(5).expect("N=5 majority builds");
        let mut t5 = AckTracker::new(p5, Instant::now());
        t5.record_local();
        t5.record_peer_ack("a");
        assert!(
            !t5.is_quorum_met(Instant::now()),
            "majority-of-5 needs 3 acks"
        );
        t5.record_peer_ack("b");
        assert!(t5.is_quorum_met(Instant::now()), "local + 2 peers = 3");
    }

    /// W12-G #7: `QuorumPolicy::majority(0)` rejects with InvalidPolicy.
    /// Hits the `n == 0` guard via the convenience constructor (the
    /// existing `quorum_not_met_payload_invalid_policy_branch` builds
    /// the error directly without going through `QuorumPolicy::new`).
    #[test]
    fn quorum_policy_majority_rejects_zero() {
        let err = QuorumPolicy::majority(0).expect_err("n=0 must be rejected");
        match err {
            QuorumError::InvalidPolicy { detail } => {
                assert!(
                    detail.contains("n must be"),
                    "expected n>=1 message, got {detail}"
                );
            }
            other => panic!("expected InvalidPolicy, got {other:?}"),
        }
    }

    /// W12-G #8: `FederationConfig::build` rejects duplicate peers
    /// where the URLs differ only in trailing-slash. Existing test
    /// (`config_build_rejects_duplicate_peer_urls`) uses identical
    /// strings; this exercises the normalization branch
    /// (`trim_end_matches('/').to_ascii_lowercase()`).
    #[test]
    fn config_build_rejects_duplicate_peers_differing_only_in_trailing_slash() {
        let result = FederationConfig::build(
            2,
            &[
                "https://peer.example".to_string(),
                "https://peer.example/".to_string(),
            ],
            Duration::from_millis(500),
            None,
            None,
            None,
            "ai:dup-test".to_string(),
            None,
        );
        let err = match result {
            Ok(_) => panic!("trailing-slash dup must be rejected"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("duplicate peer URL"),
            "expected duplicate-peer error, got {msg}"
        );
    }

    /// W12-G #9: `FederationConfig::build` rejects duplicate peers where
    /// the URLs differ only in scheme/host casing. Mirrors the
    /// `to_ascii_lowercase` half of the normalization.
    #[test]
    fn config_build_rejects_duplicate_peers_differing_only_in_case() {
        let result = FederationConfig::build(
            2,
            &[
                // #2477 — both peers are https:// so the subject under test
                // stays the CASE-INSENSITIVE duplicate check. The scheme
                // guard runs first in the same loop, so a plaintext peer
                // here would report the scheme refusal instead.
                "https://Peer.Example".to_string(),
                "https://peer.example".to_string(),
            ],
            Duration::from_millis(500),
            None,
            None,
            None,
            "ai:dup-case-test".to_string(),
            None,
        );
        let err = match result {
            Ok(_) => panic!("case-only dup must be rejected"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("duplicate peer URL"),
            "expected duplicate-peer error, got {msg}"
        );
    }

    /// W12-G #10: archive_quorum classifies a hanging peer as
    /// non-acking — the existing tests for archive_quorum use Ack and
    /// Fail only. With Hang behaviour and a tight 200ms timeout, the
    /// `Ok(None) | Err(_) => break` arm fires in the inner timeout
    /// match. (Ditto for restore/link/consolidate — covered together
    /// via a sweep below to keep this test focused.)
    #[tokio::test]
    async fn archive_quorum_hanging_peer_times_out_to_break_arm() {
        let (url1, _) = spawn_mock_peer(MockBehaviour::Hang).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Hang).await;
        // W=2 with two hanging peers + 200ms timeout. The local commit
        // is the only source of acks; quorum cannot be met.
        let cfg = build_config(vec![url1, url2], 2, 200);
        let start = Instant::now();
        let tracker = broadcast_archive_quorum(
            &cfg,
            "mem-arch-id",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let elapsed = start.elapsed();
        // Loop must give up at the deadline, not hang for the full 10s
        // peer sleep.
        assert!(
            elapsed < Duration::from_secs(2),
            "archive_quorum must exit at deadline, took {elapsed:?}"
        );
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(
            matches!(err, QuorumError::QuorumNotMet { .. }),
            "expected QuorumNotMet, got {err:?}"
        );
    }

    /// W12-G #11: `QuorumNotMetPayload::from_err` round-trip on a real
    /// `Unreachable` outcome from the broadcast loop. Existing direct
    /// tests build the QuorumError by hand; this end-to-end path has
    /// the broadcast actually classify the failure reason.
    #[tokio::test]
    async fn quorum_not_met_payload_unreachable_round_trip_from_broadcast() {
        // Two peers both Fail (not Hang) — we want the deadline to
        // elapse with zero peer acks. The broadcast finalises with
        // `Unreachable` because acks.is_empty() AND past deadline.
        let (url1, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        let (url2, _) = spawn_mock_peer(MockBehaviour::Fail).await;
        // Tight timeout so the deadline beats the 250ms backoff retry.
        let cfg = build_config(vec![url1, url2], 2, 100);
        let tracker = broadcast_store_quorum(&cfg, &sample_memory())
            .await
            .unwrap();
        // Wait past the deadline before finalising — this guarantees
        // `now > deadline` in finalise() so the Unreachable branch is
        // selected (rather than InFlight).
        tokio::time::sleep(Duration::from_millis(150)).await;
        let err = finalise_quorum(&tracker).unwrap_err();
        let payload = QuorumNotMetPayload::from_err(&err);
        assert_eq!(payload.error, "quorum_not_met");
        assert_eq!(payload.got, 1, "only local commit");
        assert_eq!(payload.needed, 2);
        assert!(
            payload.reason == "unreachable" || payload.reason == "timeout",
            "expected unreachable/timeout, got {}",
            payload.reason
        );
    }

    /// W12-G #12: `catchup_once` against a peer with an unusual base URL
    /// (no `/api/v1/sync/push` suffix) — `trim_end_matches` no-ops, so
    /// the constructed `since` URL appends `/api/v1/sync/since` to the
    /// raw base. Exercises the trim-noop branch at the start of
    /// catchup_once.
    #[test]
    fn catchup_once_peer_url_without_push_suffix_still_builds_since() {
        with_scoped_catchup_env(
            "catchup_once_peer_url_without_push_suffix_still_builds_since",
            false,
            async {
                let (url, hits, _, last_peer) =
                    spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![])).await;
                // Build a config whose peer.sync_push_url does NOT end in
                // `/api/v1/sync/push`. The trim_end_matches in catchup_once is
                // a no-op for this shape, so the base URL is the raw `url`.
                let client = crate::test_support::tls_test_client(Duration::from_millis(2000));
                let cfg = FederationConfig {
                    policy: QuorumPolicy::new(
                        2,
                        1,
                        Duration::from_millis(2000),
                        Duration::from_secs(30),
                    )
                    .unwrap(),
                    peers: vec![PeerEndpoint {
                        id: "peer-0".to_string(),
                        // No /api/v1/sync/push suffix — verifies the trim is
                        // tolerant of unexpected shapes.
                        sync_push_url: url.clone(),
                        outbound_scope:
                            crate::federation::outbound_scope::PeerOutboundScope::all_explicit(),
                    }],
                    client,
                    sender_agent_id: "ai:no-suffix".to_string(),
                    api_key: None,
                    signing_key: None,
                    dlq_sink: None,
                };
                let db = build_test_db();
                catchup_once(&cfg, &db).await;
                // The mock saw a hit at /api/v1/sync/since with the local agent id.
                assert_eq!(hits.load(Ordering::Relaxed), 1);
                assert_eq!(
                    last_peer.lock().await.as_deref(),
                    Some("ai:no-suffix"),
                    "local agent id should be forwarded as ?peer="
                );
            },
        );
    }

    /// W12-G #13: `catchup_once` skips memories that fail
    /// `validate_memory` (e.g. invalid `source` enum). The valid memory
    /// IS applied; the invalid one is refused and recorded (#8789) and
    /// sync_state passes it. Exercises the validate-fail refusal branch
    /// which the F9 happy-path tests don't trigger.
    #[test]
    fn catchup_once_skips_invalid_memory_but_applies_valid_neighbour() {
        with_scoped_catchup_env(
            "catchup_once_skips_invalid_memory_but_applies_valid_neighbour",
            false,
            async {
                // valid memory uses source="system" (whitelisted by validate_memory).
                let valid = catchup_memory("ok-mem", "2026-04-26T10:00:00Z");
                // invalid memory has source not in the allowlist (validate fails).
                let mut bad = catchup_memory("bad-source", "2026-04-26T10:00:01Z");
                bad.source = "made-up-source-not-in-allowlist".to_string();
                let mems = vec![valid.clone(), bad];

                let (url, hits, _, _) =
                    spawn_since_peer(SinceMockBehaviour::ReturnMemories(mems)).await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();
                catchup_once(&cfg, &db).await;

                assert_eq!(hits.load(Ordering::Relaxed), 1);
                let lock = db.lock().await;
                // Only the valid memory was inserted.
                let count: i64 = lock
                    .0
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 1, "only the valid memory should land");
                let title: String = lock
                    .0
                    .query_row(
                        "SELECT title FROM memories WHERE namespace='catchup' LIMIT 1",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(title, "ok-mem");
                // #8789: the invalid 10:00:01 row is refused AND recorded
                // (WARN + `federation_pull_rows_refused_total{reason=
                // "invalid_memory"}`), so the cursor may pass it: a page
                // that is not full settles at its newest settled row.
                let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
                assert_eq!(
                    clock.entries.get("peer-0").map(String::as_str),
                    Some("2026-04-26T10:00:01Z"),
                    "sync_state passes a refused-and-recorded row (#8789)"
                );
            },
        );
    }

    /// L11 (v0.7.0.1) — federation-replicate-then-read agent_id preservation.
    ///
    /// Scenario (NHI-D-fed-agentid-mutation):
    ///   1. openclaw-1 writes memory M with `metadata.agent_id="ai:alice@plan-c"`.
    ///   2. openclaw-2's catchup loop fetches M via `GET /api/v1/sync/since`.
    ///   3. openclaw-2 inserts M locally via `db::insert_if_newer`.
    ///   4. Read-back on openclaw-2 must surface the SAME `agent_id` —
    ///      "ai:alice@plan-c" — not openclaw-2's daemon identity, not the
    ///      receiver-side anonymous fallback.
    ///
    /// The contract is documented in `docs/reference/ARCHITECTURE_REFERENCE.md` §Agent Identity (NHI):
    /// > Once a memory is stored, `metadata.agent_id` is preserved across
    /// > update, dedup (UPSERT), MCP `memory_update`, HTTP `PUT /memories/{id}`,
    /// > import, sync, and consolidate.
    ///
    /// Pre-fix, the regression manifested when the same memory was also
    /// pushed through `POST /api/v1/memories` (the `create_memory` handler)
    /// — the HTTP resolver ignored `metadata.agent_id` and clobbered it with
    /// the per-request anonymous fallback. This test pins the catchup path
    /// directly so future refactors of `insert_if_newer` can't silently
    /// regress the federation contract.
    #[test]
    fn l11_catchup_preserves_original_agent_id_through_replication() {
        with_scoped_catchup_env(
            "l11_catchup_preserves_original_agent_id_through_replication",
            false,
            async {
                // Build a peer-side memory carrying alice's claim.
                let mut alice_mem = catchup_memory("alice-note", "2026-05-10T10:00:00Z");
                alice_mem.metadata = serde_json::json!({
                    "agent_id": "ai:alice@plan-c",
                    "shared": "alice wrote this"
                });

                let (url, hits, _, _) =
                    spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![alice_mem.clone()]))
                        .await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();

                catchup_once(&cfg, &db).await;

                assert_eq!(hits.load(Ordering::Relaxed), 1, "catchup should hit once");

                // Read back the replicated row and assert agent_id is intact.
                let lock = db.lock().await;
                let count: i64 = lock
                    .0
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 1, "alice's row must land on the receiver");

                let (raw_metadata,): (String,) = lock
                    .0
                    .query_row(
                        "SELECT metadata FROM memories WHERE title='alice-note'",
                        [],
                        |r| Ok((r.get(0)?,)),
                    )
                    .unwrap();
                let stored: serde_json::Value = serde_json::from_str(&raw_metadata).unwrap();
                assert_eq!(
                    stored.get("agent_id").and_then(serde_json::Value::as_str),
                    Some("ai:alice@plan-c"),
                    "agent_id must survive federation replication verbatim — \
                 observed rewrite to receiver identity is the L11 NHI-D \
                 regression"
                );
                // Non-agent_id metadata fields must also round-trip.
                assert_eq!(
                    stored.get("shared").and_then(serde_json::Value::as_str),
                    Some("alice wrote this"),
                    "sibling metadata fields must round-trip alongside agent_id"
                );
            },
        );
    }

    /// W12-G #14: `AckTracker::record_peer_ack` is idempotent — recording
    /// the same peer id twice does not double-count. Exercised
    /// indirectly by the broadcast layer (the tracker is a HashSet under
    /// the hood) but never asserted directly.
    #[test]
    fn ack_tracker_record_peer_ack_is_idempotent() {
        let policy = QuorumPolicy::new(3, 2, Duration::from_secs(1), Duration::from_secs(30))
            .expect("policy");
        let mut t = AckTracker::new(policy, Instant::now());
        t.record_local();
        t.record_peer_ack("peer-a");
        t.record_peer_ack("peer-a"); // dup — must dedupe
        // 2 acks (local + 1 distinct peer) = 2 = W → quorum met.
        assert!(t.is_quorum_met(Instant::now()));
        // Adding a third distinct peer does not regress quorum.
        t.record_peer_ack("peer-b");
        assert!(t.is_quorum_met(Instant::now()));
    }

    /// W12-G #15a: `catchup_once` against a peer whose 200 body lacks
    /// a `memories` key — `body.get("memories")` returns None and the
    /// loop `continue`s without applying anything or advancing
    /// sync_state. Hits the `None => continue` arm at line ~1478
    /// (the existing F9 tests always include the `memories` array).
    #[test]
    fn catchup_once_body_without_memories_key_is_skipped() {
        with_scoped_catchup_env(
            "catchup_once_body_without_memories_key_is_skipped",
            false,
            async {
                // Hand-rolled handler returning `{"applied": 0}` (no memories key).
                let app = Router::new().route(
                    "/api/v1/sync/since",
                    axum::routing::get(|| async {
                        (
                            StatusCode::OK,
                            AxumJson(serde_json::json!({"applied":0,"note":"empty cluster"})),
                        )
                    }),
                );
                // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
                let base = crate::test_support::spawn_tls_mock(app).await;
                let url = base;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();
                catchup_once(&cfg, &db).await;
                let lock = db.lock().await;
                let count: i64 = lock
                    .0
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 0, "no memories key → no inserts");
                let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
                assert!(
                    clock.entries.get("peer-0").is_none(),
                    "no memories key → sync_state untouched"
                );
            },
        );
    }

    /// W12-G #15b: `catchup_once` against a peer that returns a 200 with
    /// a `memories` array containing an unparseable element. The
    /// individual element is skipped (`serde_json::from_value` Err) and
    /// the rest of the batch is applied. Hits lines 1492-1494.
    #[test]
    fn catchup_once_unparseable_individual_memory_is_skipped() {
        with_scoped_catchup_env(
            "catchup_once_unparseable_individual_memory_is_skipped",
            false,
            async {
                // `memories[0]` is a valid Memory, `memories[1]` is a JSON object
                // with the wrong shape (missing required fields).
                let valid_mem =
                    serde_json::to_value(catchup_memory("ok", "2026-04-26T10:00:00Z")).unwrap();
                let bad_mem = serde_json::json!({"id":"oops","not_a_memory_field": true});
                let app = Router::new().route(
                    "/api/v1/sync/since",
                    axum::routing::get(move || {
                        let valid = valid_mem.clone();
                        let bad = bad_mem.clone();
                        async move {
                            (
                                StatusCode::OK,
                                AxumJson(serde_json::json!({"memories": [valid, bad]})),
                            )
                        }
                    }),
                );
                // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
                let base = crate::test_support::spawn_tls_mock(app).await;
                let url = base;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();
                catchup_once(&cfg, &db).await;
                let lock = db.lock().await;
                // Only the parseable memory landed.
                let count: i64 = lock
                    .0
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 1, "only parseable memory inserted");
            },
        );
    }

    /// W12-G #16: id-drift on `broadcast_delete_quorum` exercises the
    /// `IdDrift => record_id_drift` arm at line ~591 (the existing
    /// `id_drift_peer_does_not_count_as_ack` only hits the store path).
    #[tokio::test]
    async fn delete_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let url2 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1, url2], 2, 1000);
        let tracker = broadcast_delete_quorum(
            &cfg,
            "mem-del-x",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        // local + 0 peer acks = 1 < W=2 → not met.
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(
            matches!(err, QuorumError::QuorumNotMet { got: 1, .. }),
            "expected QuorumNotMet got=1, got {err:?}"
        );
        // Both peers reported drift.
        assert_eq!(
            tracker.id_drift_count(),
            2,
            "both peers should be recorded as drift"
        );
    }

    /// W12-G #17: id-drift on `broadcast_archive_quorum` exercises the
    /// IdDrift arm at line ~679.
    #[tokio::test]
    async fn archive_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let tracker = broadcast_archive_quorum(
            &cfg,
            "mem-arch-x",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// W12-G #18: id-drift on `broadcast_restore_quorum` exercises the
    /// IdDrift arm at line ~768.
    #[tokio::test]
    async fn restore_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let tracker = broadcast_restore_quorum(
            &cfg,
            "mem-res-x",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// W12-G #19: id-drift on `broadcast_link_quorum` exercises the
    /// IdDrift arm at line ~851.
    #[tokio::test]
    async fn link_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let tracker = broadcast_link_quorum(
            &cfg,
            &sample_link(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// W12-G #20: id-drift on `broadcast_consolidate_quorum` exercises
    /// the IdDrift arm at line ~935.
    #[tokio::test]
    async fn consolidate_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let new_mem = sample_memory();
        let tracker = broadcast_consolidate_quorum(&cfg, &new_mem, &[], &[], &[])
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// W12-G #21: id-drift on `broadcast_pending_quorum` exercises the
    /// IdDrift arm at line ~1024.
    #[tokio::test]
    async fn pending_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let tracker = broadcast_pending_quorum(&cfg, &sample_pending())
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// W12-G #22: id-drift on `broadcast_pending_decision_quorum`
    /// exercises the IdDrift arm at line ~1112.
    #[tokio::test]
    async fn pending_decision_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let tracker = broadcast_pending_decision_quorum(
            &cfg,
            &sample_decision(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// W12-G #23: id-drift on `broadcast_namespace_meta_quorum`
    /// exercises the IdDrift arm at line ~1201.
    #[tokio::test]
    async fn namespace_meta_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let tracker = broadcast_namespace_meta_quorum(&cfg, &sample_namespace_meta())
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// W12-G #24: id-drift on `broadcast_namespace_meta_clear_quorum`
    /// exercises the IdDrift arm at line ~1294.
    #[tokio::test]
    async fn namespace_meta_clear_quorum_id_drift_peer_records_drift_not_ack() {
        let url1 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1], 2, 1000);
        let namespaces = vec!["app/team".to_string()];
        let tracker = broadcast_namespace_meta_clear_quorum(&cfg, &namespaces)
            .await
            .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
        assert_eq!(tracker.id_drift_count(), 1);
    }

    /// W12-G #25: post-quorum detach for `broadcast_delete_quorum`
    /// fanout exercises the post-quorum spawn block at lines 608-616
    /// (the `if !joins.is_empty()` arm). With W=2 N=3 and one peer
    /// hanging, quorum is met by the two ack peers and the detached
    /// task drains the still-running join.
    #[tokio::test]
    async fn delete_quorum_post_quorum_detach_drains_remaining_peer() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url3, count3) = spawn_mock_peer(MockBehaviour::Fail).await;
        let cfg = build_config(vec![url1, url2, url3], 2, 2000);
        let _tracker = broadcast_delete_quorum(
            &cfg,
            "mem-detach",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        // Wait long enough for the detached failing peer to finish its
        // first attempt + 250ms backoff + retry.
        for _ in 0..100 {
            if count1.load(Ordering::Relaxed) >= 1
                && count2.load(Ordering::Relaxed) >= 1
                && count3.load(Ordering::Relaxed) >= 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Failing peer must have been called by the detach (it
        // wouldn't have been if the detach was aborted on quorum-met).
        assert!(
            count3.load(Ordering::Relaxed) >= 1,
            "failing peer must be reached by the detached fanout"
        );
    }

    /// W12-G #15: `AckTracker::finalise` returns `InFlight` when called
    /// pre-deadline with insufficient acks. Distinct from Timeout
    /// (post-deadline w/ partial) and Unreachable (post-deadline w/ none).
    /// Validates the third reason variant directly.
    #[test]
    fn ack_tracker_finalise_pre_deadline_returns_in_flight() {
        // Long timeout so we are pre-deadline at finalise().
        let policy = QuorumPolicy::new(3, 2, Duration::from_secs(60), Duration::from_secs(30))
            .expect("policy");
        let now = Instant::now();
        let mut t = AckTracker::new(policy, now);
        t.record_local();
        // No peer acks yet — finalise pre-deadline should be InFlight.
        let err = t.finalise(now).unwrap_err();
        match err {
            QuorumError::QuorumNotMet {
                got,
                needed,
                reason,
            } => {
                assert_eq!(got, 1);
                assert_eq!(needed, 2);
                assert_eq!(
                    reason,
                    QuorumFailureReason::InFlight,
                    "pre-deadline insufficient-ack must classify as InFlight"
                );
            }
            other => panic!("expected QuorumNotMet, got {other:?}"),
        }
    }

    // ---------------------------------------------------------------------
    // L0.7-4 Tier C — broadcast_*_quorum IdDrift + transient-retry coverage
    // ---------------------------------------------------------------------
    //
    // The existing tests cover broadcast_store_quorum's IdDrift/retry
    // paths but not the equivalents in archive/delete/restore/link/
    // consolidate/pending/decision/namespace-meta. Each broadcast
    // function duplicates the post-quorum detach logic so the
    // IdDrift / join-error / partial-quorum WARN branches are unique
    // per function — closing the gap requires hitting each one.

    #[tokio::test]
    async fn delete_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_delete_quorum(
            &cfg,
            "mem-del-retry",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            count2.load(Ordering::Relaxed),
            2,
            "transient failure must retry"
        );
    }

    #[tokio::test]
    async fn archive_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_archive_quorum(
            &cfg,
            "mem-arc-retry",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count2.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn restore_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_restore_quorum(
            &cfg,
            "mem-res-retry",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count2.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn link_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_link_quorum(
            &cfg,
            &sample_link(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count2.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn consolidate_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let mem = sample_memory();
        let sources = vec!["src-1".to_string(), "src-2".to_string()];
        let _tracker = broadcast_consolidate_quorum(&cfg, &mem, &sources, &[], &[])
            .await
            .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count2.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn pending_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_pending_quorum(&cfg, &sample_pending())
            .await
            .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count2.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn pending_decision_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_pending_decision_quorum(
            &cfg,
            &sample_decision(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count2.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn namespace_meta_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let _tracker = broadcast_namespace_meta_quorum(&cfg, &sample_namespace_meta())
            .await
            .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count2.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn namespace_meta_clear_quorum_transient_peer_failure_retried_once() {
        let (url1, count1) = spawn_mock_peer(MockBehaviour::Ack).await;
        let (url2, count2) = spawn_mock_peer(MockBehaviour::FailThenAck { fail_until: 1 }).await;
        let cfg = build_config(vec![url1, url2], 2, 2000);
        let namespaces = vec!["ns/x".to_string()];
        let _tracker = broadcast_namespace_meta_clear_quorum(&cfg, &namespaces)
            .await
            .unwrap();
        for _ in 0..200 {
            if count1.load(Ordering::Relaxed) >= 1 && count2.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count2.load(Ordering::Relaxed), 2);
    }

    // ---- IdDrift variants for non-store broadcast functions ----

    #[tokio::test]
    async fn delete_quorum_id_drift_does_not_count_as_ack() {
        let url1 = spawn_id_drift_peer().await;
        let url2 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1, url2], 2, 1000);
        let tracker = broadcast_delete_quorum(
            &cfg,
            "mem-del-drift",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        match err {
            QuorumError::QuorumNotMet { got, .. } => assert_eq!(got, 1),
            other => panic!("expected QuorumNotMet, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn archive_quorum_id_drift_does_not_count_as_ack() {
        let url1 = spawn_id_drift_peer().await;
        let url2 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1, url2], 2, 1000);
        let tracker = broadcast_archive_quorum(
            &cfg,
            "mem-arc-drift",
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    #[tokio::test]
    async fn link_quorum_id_drift_does_not_count_as_ack() {
        let url1 = spawn_id_drift_peer().await;
        let url2 = spawn_id_drift_peer().await;
        let cfg = build_config(vec![url1, url2], 2, 1000);
        let tracker = broadcast_link_quorum(
            &cfg,
            &sample_link(),
            &crate::federation::outbound_scope::ItemNamespaces::new(),
        )
        .await
        .unwrap();
        let err = finalise_quorum(&tracker).unwrap_err();
        assert!(matches!(err, QuorumError::QuorumNotMet { .. }));
    }

    // ---------------------------------------------------------------------
    // L0.7-4 Tier C — catchup_once_with_store SAL path coverage
    // ---------------------------------------------------------------------
    //
    // The non-SAL path through catchup_once is covered extensively above;
    // the SAL store branch (lines 184-218 of receive.rs) is uncovered.
    // These tests exercise the `Some(store)` path through a SqliteStore
    // handle so the store.apply_remote_memory() dispatch + sync_state
    // observe at end of batch are both hit.

    #[cfg(feature = "sal")]
    #[test]
    fn catchup_once_with_store_applies_via_sal_handle() {
        with_scoped_catchup_env(
            "catchup_once_with_store_applies_via_sal_handle",
            false,
            async {
                use super::receive::catchup_once_with_store;
                use crate::store::MemoryStore;

                let mem = catchup_memory("sal-applied", "2026-04-26T10:00:00Z");
                let (url, hits, _, _) =
                    spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![mem.clone()])).await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();
                // Build a SqliteStore on the same DB path the federation Db
                // owns. Since build_test_db returns an in-memory db that is
                // distinct from any SqliteStore-opened DB, we use a tempdir
                // for the SAL store and a separate in-memory db for the
                // Federation Db. The catchup path writes via the store; the
                // vector-clock advancement happens on the Federation Db.
                let dir = tempfile::tempdir().expect("tempdir");
                let store_path = dir.path().join("store.db");
                let store: Arc<dyn MemoryStore> = Arc::new(
                    crate::store::sqlite::SqliteStore::open(&store_path).expect("open SqliteStore"),
                );
                catchup_once_with_store(&cfg, &db, Some(&store)).await;

                assert_eq!(hits.load(Ordering::Relaxed), 1, "peer must be hit once");
                // The mem must have been applied via the SAL store handle —
                // read it back through the store's get() method.
                let ctx = crate::store::CallerContext::for_agent("test");
                let got = store
                    .get(&ctx, &mem.id)
                    .await
                    .expect("SAL store should have the catchup memory");
                assert_eq!(got.title, "sal-applied");

                // sync_state should have advanced to the memory's timestamp on
                // the Federation Db (sync_state is always tracked via the
                // local rusqlite handle even on SAL builds).
                let lock = db.lock().await;
                let clock = crate::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
                assert_eq!(
                    clock.entries.get("peer-0").map(String::as_str),
                    Some("2026-04-26T10:00:00Z"),
                );
            },
        );
    }

    /// `catchup_once_with_store` with `None` store falls back to the
    /// legacy rusqlite insert_if_newer path. Pin parity so the
    /// `else` branch (line 219-247 of receive.rs) is exercised by
    /// the SAL build.
    #[cfg(feature = "sal")]
    #[test]
    fn catchup_once_with_store_none_uses_legacy_rusqlite() {
        with_scoped_catchup_env(
            "catchup_once_with_store_none_uses_legacy_rusqlite",
            false,
            async {
                use super::receive::catchup_once_with_store;
                let mem = catchup_memory("legacy-applied", "2026-04-26T10:00:00Z");
                let (url, hits, _, _) =
                    spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![mem])).await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();
                catchup_once_with_store(&cfg, &db, None).await;
                assert_eq!(hits.load(Ordering::Relaxed), 1);
                let lock = db.lock().await;
                let count: i64 = lock
                    .0
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 1, "legacy path must insert the row locally");
            },
        );
    }

    /// SAL store path with an invalid memory in the batch — the
    /// `validate_memory` skip-branch must trigger and the valid
    /// neighbour must still apply via the store handle.
    #[cfg(feature = "sal")]
    #[test]
    fn catchup_once_with_store_skips_invalid_memory_via_sal_path() {
        with_scoped_catchup_env(
            "catchup_once_with_store_skips_invalid_memory_via_sal_path",
            false,
            async {
                use super::receive::catchup_once_with_store;
                let valid = catchup_memory("sal-valid", "2026-04-26T10:00:00Z");
                let mut bad = catchup_memory("sal-bad", "2026-04-26T10:00:01Z");
                bad.source = "not-in-allowlist".to_string();
                let mems = vec![valid.clone(), bad];

                let (url, _, _, _) =
                    spawn_since_peer(SinceMockBehaviour::ReturnMemories(mems)).await;
                let cfg = build_catchup_cfg(&url, 2000);
                let db = build_test_db();
                let dir = tempfile::tempdir().expect("tempdir");
                let store: Arc<dyn crate::store::MemoryStore> = Arc::new(
                    crate::store::sqlite::SqliteStore::open(dir.path().join("store.db"))
                        .expect("open SqliteStore"),
                );
                catchup_once_with_store(&cfg, &db, Some(&store)).await;
                // Only the valid memory should be in the SAL store.
                let ctx = crate::store::CallerContext::for_agent("test");
                assert!(
                    store.get(&ctx, &valid.id).await.is_ok(),
                    "valid memory must land via SAL store"
                );
            },
        );
    }
}
