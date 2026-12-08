// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10691 — Embedded `serve --catchup-interval-secs` `/api/v1/sync/since` GET
//! pulls in `federation::receive::sign_catchup_get` MUST attach the FED-P3a
//! credential header (`x-memory-cred`) and FED-P4d intermediate chain header
//! (`x-memory-cred-chain`) from `federation::identity::outbound`, matching
//! outbound `/api/v1/sync/push` (`federation::sync`) and standalone
//! `sync-daemon` (`daemon_runtime::sync_cycle_once_reporting`, #10687).
//!
//! Without these headers, any pure zero-touch CA Enterprise Federation peer
//! rejects every embedded catch-up pull with `401 x_memory_sig_no_enrolled_key`.
//!
//! Dedicated single-test binary because `federation::identity::outbound` is a
//! process-global singleton; uses ZERO `std::env::set_var` mutations.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::get;
use ed25519_dalek::{SigningKey, VerifyingKey};

use ai_memory::federation::identity::chain::{CHAIN_HEADER, CertChain};
use ai_memory::federation::identity::credential::{CREDENTIAL_HEADER, SignedCredential};
use ai_memory::federation::identity::issuer::{FederationIssuer, IssuerConfig};
use ai_memory::federation::identity::outbound;
use ai_memory::federation::identity::trust_bundle::TrustBundle;
use ai_memory::federation::outbound_scope::PeerOutboundScope;
use ai_memory::federation::signing;
use ai_memory::federation::{FederationConfig, PeerEndpoint};
use ai_memory::replication::QuorumPolicy;

const SENDER: &str = "region/sgp1/catchup-10691";

#[derive(Clone)]
struct PeerState {
    bundle: Arc<TrustBundle>,
    now_unix: i64,
    captured: Arc<std::sync::Mutex<Vec<(String, HeaderMap, StatusCode)>>>,
}

async fn handle_sync_since(
    State(state): State<PeerState>,
    uri: Uri,
    headers: HeaderMap,
) -> (StatusCode, &'static str) {
    let outcome = verify_zero_touch(&state, &uri, &headers);
    state
        .captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((uri.to_string(), headers, outcome.0));
    outcome
}

fn verify_zero_touch(
    state: &PeerState,
    uri: &Uri,
    headers: &HeaderMap,
) -> (StatusCode, &'static str) {
    let Some(cred_raw) = headers.get(CREDENTIAL_HEADER).and_then(|v| v.to_str().ok()) else {
        return (
            StatusCode::UNAUTHORIZED,
            r#"{"error":"x_memory_sig_no_enrolled_key"}"#,
        );
    };
    let Ok(leaf) = SignedCredential::from_header_value(cred_raw) else {
        return (StatusCode::UNAUTHORIZED, r#"{"error":"malformed_cred"}"#);
    };
    let intermediates = match headers.get(CHAIN_HEADER).and_then(|v| v.to_str().ok()) {
        Some(raw) => match CertChain::intermediates_from_header_value(raw) {
            Ok(list) => list,
            Err(_) => {
                return (StatusCode::UNAUTHORIZED, r#"{"error":"malformed_chain"}"#);
            }
        },
        None => Vec::new(),
    };
    let chain = CertChain::new(leaf, intermediates);
    let Ok(verified) = chain.verify(&state.bundle, state.now_unix, 4) else {
        return (
            StatusCode::UNAUTHORIZED,
            r#"{"error":"cred_verify_failed"}"#,
        );
    };
    if verified.subject_agent_id != SENDER {
        return (StatusCode::UNAUTHORIZED, r#"{"error":"subject_mismatch"}"#);
    }

    // Verify the GET request's X-Memory-Sig + X-Memory-Nonce under the CA-attested leaf key.
    let sig_hdr = headers
        .get(signing::SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok());
    let Some(nonce_hdr) = headers
        .get(signing::NONCE_HEADER)
        .and_then(|v| v.to_str().ok())
    else {
        return (StatusCode::UNAUTHORIZED, r#"{"error":"missing_nonce"}"#);
    };
    let raw_uri = uri.to_string();
    let (path, query) = raw_uri.split_once('?').unwrap_or((&raw_uri, ""));
    let canonical = signing::canonical_get_bytes("GET", path, query);
    let Ok(leaf_vk) = VerifyingKey::from_bytes(&verified.subject_pubkey) else {
        return (StatusCode::UNAUTHORIZED, r#"{"error":"bad_leaf_key"}"#);
    };
    if signing::verify_header_with_nonce(sig_hdr, &canonical, nonce_hdr, &leaf_vk).is_err() {
        return (StatusCode::UNAUTHORIZED, r#"{"error":"sig_verify_failed"}"#);
    }

    (
        StatusCode::OK,
        r#"{"memories":[],"next_since":null,"count":0,"limit":50,"max_seq":0}"#,
    )
}

async fn spawn_zero_touch_peer(
    bundle: TrustBundle,
    now_unix: i64,
) -> (
    String,
    Arc<std::sync::Mutex<Vec<(String, HeaderMap, StatusCode)>>>,
) {
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let state = PeerState {
        bundle: Arc::new(bundle),
        now_unix,
        captured: Arc::clone(&captured),
    };
    let app = Router::new()
        .route("/api/v1/sync/since", get(handle_sync_since))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), captured)
}

#[tokio::test]
async fn embedded_catchup_sync_since_attaches_zero_touch_cred_and_chain_10691() {
    let now_unix = chrono::Utc::now().timestamp();
    let root_signing_key = SigningKey::from_bytes(&[0x41; 32]);
    let root_pubkey = root_signing_key.verifying_key();
    let root = FederationIssuer::new(
        root_signing_key,
        IssuerConfig::new("trust-domain-root-10691", "fleet.example"),
    );

    let inter_signing_key = SigningKey::from_bytes(&[0x52; 32]);
    let intermediate = root
        .issue_intermediate(
            "region/sgp1/ca",
            &inter_signing_key.verifying_key(),
            now_unix,
        )
        .expect("mint intermediate");
    let inter_issuer = FederationIssuer::new(
        inter_signing_key,
        IssuerConfig::new("region/sgp1/ca", "fleet.example"),
    );

    let leaf_signing_key = SigningKey::from_bytes(&[0x63; 32]);
    let leaf = inter_issuer
        .issue(SENDER, &leaf_signing_key.verifying_key(), now_unix)
        .expect("mint leaf");

    let bundle = TrustBundle::new()
        .with_trust_domain("fleet.example")
        .with_issuer("trust-domain-root-10691", root_pubkey);

    let (peer_url, captured) = spawn_zero_touch_peer(bundle, now_unix).await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");

    let config = FederationConfig {
        policy: QuorumPolicy::majority(1).expect("quorum policy"),
        peers: vec![PeerEndpoint {
            id: "peer-zero-touch".to_string(),
            sync_push_url: format!("{peer_url}/api/v1/sync/push"),
            outbound_scope: PeerOutboundScope::all_explicit(),
        }],
        client,
        sender_agent_id: SENDER.to_string(),
        api_key: None,
        signing_key: Some(Arc::new(leaf_signing_key)),
        dlq_sink: None,
    };

    // 1. Without outbound credential: zero-touch peer rejects with 401.
    outbound::store(None);
    outbound::store_intermediates(Vec::new());
    ai_memory::federation::receive::catchup_once_for_tests(&config).await;

    // 2. With outbound credential + intermediate chain: zero-touch peer verifies
    //    chain + GET signature against Root CA alone and returns 200 OK.
    outbound::store(Some(leaf));
    outbound::store_intermediates(vec![intermediate]);
    ai_memory::federation::receive::catchup_once_for_tests(&config).await;

    // Clean process-global outbound state.
    outbound::store(None);
    outbound::store_intermediates(Vec::new());

    let seen = captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(seen.len(), 2, "expected 1 failed + 1 verified catchup GET");
    assert_eq!(
        seen[0].2,
        StatusCode::UNAUTHORIZED,
        "without X-Memory-Cred, zero-touch peer must return 401"
    );
    assert_eq!(
        seen[1].2,
        StatusCode::OK,
        "with X-Memory-Cred + chain, zero-touch peer must verify signature and return 200 OK"
    );
    assert!(
        seen[1].1.get(CREDENTIAL_HEADER).is_some(),
        "embedded catchup /sync/since must carry {CREDENTIAL_HEADER}"
    );
    assert!(
        seen[1].1.get(CHAIN_HEADER).is_some(),
        "embedded catchup /sync/since must carry {CHAIN_HEADER}"
    );
}
