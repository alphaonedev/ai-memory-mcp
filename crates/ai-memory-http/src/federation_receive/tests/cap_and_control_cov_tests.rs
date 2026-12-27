// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! High-yield HTTP unit coverage for `federation_receive.rs` (all `max_page_size`
//! lane caps + forged control-only push paths).

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse as _;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::config::ResolvedTtl;
use crate::handlers::{AppState, Db};
use crate::tests::harness::{PermissiveFedEnv, test_app_state};

fn test_db() -> Db {
    let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open memory db");
    Arc::new(Mutex::new((
        conn,
        PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )))
}

async fn send_push_raw(app: &AppState, raw: Vec<u8>) -> (StatusCode, Value) {
    let mut headers = HeaderMap::new();
    headers.insert(
        crate::HEADER_CONTENT_TYPE,
        HeaderValue::from_static(crate::MIME_JSON),
    );
    headers.insert(
        crate::federation::peer_attestation::PEER_ID_HEADER,
        HeaderValue::from_static("ai:peer-cap-test"),
    );
    let resp =
        crate::federation_receive::sync_push(State(app.clone()), headers, None, Bytes::from(raw))
            .await
            .into_response();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .expect("body bytes");
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn send_push(app: &AppState, payload: &Value) -> (StatusCode, Value) {
    send_push_raw(app, serde_json::to_vec(payload).expect("json body")).await
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)]
async fn sync_push_enforces_max_page_size_across_every_lane() {
    let _fed = PermissiveFedEnv::new();
    let db = test_db();
    let app = AppState {
        max_page_size: 0,
        ..test_app_state(db)
    };

    let now = "2026-06-01T00:00:00+00:00";
    let sample_mem = serde_json::to_value(crate::models::Memory::default()).unwrap();
    let sample_emb = serde_json::to_value(crate::federation::ShippedEmbedding::new(
        "m1".to_string(),
        "test-model".to_string(),
        vec![0.1, 0.2],
    ))
    .unwrap();
    let sample_pending = json!({
        "id": "p1",
        "action_type": "store",
        "memory_id": null,
        "namespace": "ns",
        "payload": {},
        "requested_by": "ai:alice",
        "requested_at": now,
        "status": "pending"
    });
    let sample_signal = json!({
        "id": "s1",
        "namespace": "ns",
        "from_agent": "ai:alice",
        "to_agent": null,
        "subject": "hi",
        "body": {},
        "signal_type": "info",
        "in_reply_to": null,
        "correlation_id": null,
        "signature": [],
        "signer_pubkey": [],
        "created_at": 1_700_000_000,
        "expires_at": null
    });
    let sample_transition = serde_json::to_value(crate::federation::sync::ActionTransitionOp {
        action_id: "a1".to_string(),
        from_state: crate::models::action::ActionState::Pending,
        to_state: crate::models::action::ActionState::Claimed,
        claimed_by: Some("ai:alice".to_string()),
        vector_clock: json!({}),
        updated_at: 1_700_000_000,
        signature: vec![],
        signer_pubkey: vec![],
        nonce: vec![],
    })
    .unwrap();
    let sample_checkpoint = json!({
        "id": "c1",
        "namespace": "ns",
        "title": "cp",
        "condition_type": "manual",
        "condition": {},
        "state": "pending",
        "created_by": "ai:alice",
        "resolved_by": null,
        "resolution": null,
        "resolution_note": null,
        "signature": [],
        "signer_pubkey": [],
        "created_at": 1_700_000_000,
        "resolved_at": null,
        "expires_at": null
    });
    let sample_pending_dec = json!({
        "id": "p1",
        "approved": true,
        "decider": "ai:admin"
    });
    let sample_ns_meta = json!({
        "namespace": "ns",
        "standard_id": "std-1",
        "parent_namespace": null,
        "updated_at": now
    });
    let sample_link = serde_json::to_value(crate::models::MemoryLink {
        source_id: "m1".to_string(),
        target_id: "m2".to_string(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: now.to_string(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    })
    .unwrap();
    let sample_stop =
        serde_json::to_value(crate::federation::rewind_intent::SignedFleetRecordStop {
            stop_id: "stop-1".to_string(),
            origin_node_id: "ai:peer-cap-test".to_string(),
            action: crate::federation::rewind_intent::FleetRecordStopAction::Engage,
            freeze_reads: false,
            reason: "test".to_string(),
            issued_at: now.to_string(),
            signer_key_id: "ai:peer-cap-test".to_string(),
            ed25519_sig: "ed25519=AAAA".to_string(),
        })
        .unwrap();
    let sample_rewind =
        serde_json::to_value(crate::federation::rewind_intent::SignedRewindIntent {
            intent_id: "rw-1".to_string(),
            origin_node_id: "ai:peer-cap-test".to_string(),
            root_id: "m1".to_string(),
            max_depth: 2,
            include_recall_consumers: false,
            reason: "test".to_string(),
            issued_at: now.to_string(),
            signer_key_id: "ai:peer-cap-test".to_string(),
            ed25519_sig: "ed25519=AAAA".to_string(),
        })
        .unwrap();
    let sample_lineage = serde_json::to_value(crate::identity::lineage::WireLineageRecord {
        agent_id: "ai:alice".to_string(),
        epoch: 0,
        reason: "genesis".to_string(),
        predecessor_pubkey_b64: String::new(),
        successor_pubkey_b64: String::new(),
        recovery_pubkey_b64: None,
        not_before: now.to_string(),
        prev_record_hash_hex: String::new(),
        signature_b64: String::new(),
        custody_class: None,
        suspected_compromise_from_seq: None,
        guardian_set_id_hex: None,
        recovery_threshold: None,
        created_at: None,
        suite_id: 0,
    })
    .unwrap();

    let lanes: Vec<(&str, Value)> = vec![
        ("memories", sample_mem),
        ("embeddings", sample_emb),
        ("deletions", json!("m1")),
        ("archives", json!("m1")),
        ("restores", json!("m1")),
        ("pendings", sample_pending),
        ("signals", sample_signal),
        ("action_transitions", sample_transition),
        ("checkpoints", sample_checkpoint),
        ("pending_decisions", sample_pending_dec),
        ("namespace_meta", sample_ns_meta),
        ("namespace_meta_clears", json!("ns")),
        ("links", sample_link),
        ("fleet_record_stops", sample_stop),
        ("rewind_intents", sample_rewind),
        ("lineage_records", sample_lineage),
    ];

    for (lane, item) in lanes {
        let mut body = json!({
            "sender_agent_id": "ai:peer-cap-test",
            "memories": []
        });
        body[lane] = json!([item]);
        let (status, resp) = send_push(&app, &body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "lane {lane} must return 400 when over max_page_size, got {resp}"
        );
        let msg = resp["error"].as_str().unwrap_or("");
        assert!(
            msg.contains(lane),
            "lane {lane} error must name the lane, got: {msg}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)]
async fn sync_push_control_only_forged_envelopes_return_403_and_invalid_json_returns_400() {
    let _fed = PermissiveFedEnv::new();
    let db = test_db();
    let app = test_app_state(db);

    // Invalid JSON body -> 400.
    let (bad_status, _) = send_push_raw(&app, b"{not-json".to_vec()).await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);

    // Control-only push with forged stop + forged rewind intent -> 403.
    let now = chrono::Utc::now().to_rfc3339();
    let body = json!({
        "sender_agent_id": "ai:peer-cap-test",
        "memories": [],
        "fleet_record_stops": [{
            "stop_id": "stop-forged-1",
            "origin_node_id": "ai:peer-cap-test",
            "action": "engage",
            "freeze_reads": false,
            "reason": "forged",
            "issued_at": now,
            "signer_key_id": "ai:peer-cap-test",
            "ed25519_sig": "ed25519=AAAA"
        }],
        "rewind_intents": [{
            "intent_id": "rw-forged-1",
            "origin_node_id": "ai:peer-cap-test",
            "root_id": "m1",
            "max_depth": 2,
            "include_recall_consumers": false,
            "reason": "forged",
            "issued_at": now,
            "signer_key_id": "ai:peer-cap-test",
            "ed25519_sig": "ed25519=AAAA"
        }]
    });
    let (status, resp) = send_push(&app, &body).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "forged control-only must 403: {resp}"
    );
}
