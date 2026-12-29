// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared federation unit-test harness (mock peers, config builders, sample
//! fixtures) and test submodules.

#![cfg(test)]

// (catchup tests relocated to tests/it_sqlite_federation/federation_catchup_tests.rs.)
mod config_and_mtls;
mod quorum_broadcast;
mod quorum_drift_retry;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::Json as AxumJson;
use axum::http::StatusCode;
use axum::routing::post;

use crate::config_fed::{FederationConfig, PeerEndpoint};
use crate::models::{Memory, MemoryLink, NamespaceMetaEntry, PendingAction, PendingDecision};
use crate::replication::QuorumPolicy;
use crate::sync::ack::ActionTransitionOp;

pub(super) fn sample_memory() -> Memory {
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[derive(Clone, Copy)]
pub(super) enum MockBehaviour {
    Ack,
    Fail,
    Hang,
    /// Sleep briefly then return HTTP 200 — a cross-continent straggler that
    /// resolves to an Ack AFTER quorum is met, proving post-quorum detach
    /// delivers to every peer rather than aborting in-flight pushes.
    SlowAck,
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
pub(super) struct MockState {
    behaviour: MockBehaviour,
    count: Arc<AtomicUsize>,
}

pub(super) async fn mock_handler(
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
        MockBehaviour::SlowAck => {
            tokio::time::sleep(Duration::from_millis(60)).await;
            (
                StatusCode::OK,
                AxumJson(serde_json::json!({"applied":1,"noop":0,"skipped":0})),
            )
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

pub(super) async fn spawn_mock_peer(behaviour: MockBehaviour) -> (String, Arc<AtomicUsize>) {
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

pub(super) fn build_config(peers: Vec<String>, w: usize, timeout_ms: u64) -> FederationConfig {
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
                outbound_scope: crate::outbound_scope::policy::PeerOutboundScope::all_explicit(),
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
pub(super) fn build_config_seeds_the_wire_action_gate_3515() {
    let _cfg = build_config(Vec::new(), 1, 100);
    assert!(
        crate::governance::wire_check::GOVERNANCE_PRE_ACTION
            .get()
            .is_some(),
        "build_config must leave a wire-action hook installed, or every \
         governed peer POST in this module fails closed (#3515)"
    );
}

pub(super) fn sample_link() -> MemoryLink {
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

pub(super) fn sample_pending() -> PendingAction {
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
        decision_attestation: None,
    }
}

pub(super) fn sample_action_transition() -> ActionTransitionOp {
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

pub(super) fn sample_signal() -> crate::models::signal::Signal {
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

pub(super) fn sample_decision() -> PendingDecision {
    PendingDecision {
        id: "pa-1".to_string(),
        approved: true,
        decider: "ai:approver".to_string(),
    }
}

pub(super) fn sample_namespace_meta() -> NamespaceMetaEntry {
    NamespaceMetaEntry {
        namespace: "app/team".to_string(),
        standard_id: "mem-std-1".to_string(),
        parent_namespace: Some("app".to_string()),
        updated_at: chrono::Utc::now().to_rfc3339(),
    }
}

pub(super) async fn id_drift_handler(
    AxumJson(_body): AxumJson<serde_json::Value>,
) -> (StatusCode, AxumJson<serde_json::Value>) {
    // 200 OK but ids[0] disagrees with the memory the leader sent.
    (
        StatusCode::OK,
        AxumJson(serde_json::json!({"ids": ["some-other-id"], "applied": 1})),
    )
}

pub(super) async fn spawn_id_drift_peer() -> String {
    let app = Router::new().route("/api/v1/sync/push", post(id_drift_handler));
    // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
    crate::test_support::spawn_tls_mock(app).await
}
