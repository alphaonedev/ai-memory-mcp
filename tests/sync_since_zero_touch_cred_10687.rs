// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10687 — Outbound `/api/v1/sync/since` catch-up pull in
//! `daemon_runtime::sync_cycle_once_reporting` MUST attach the FED-P3a
//! credential header (`x-memory-cred`) and FED-P4d intermediate chain header
//! (`x-memory-cred-chain`) from `federation::identity::outbound`, matching
//! outbound `/api/v1/sync/push` (`federation::sync`).
//!
//! Without these headers, any zero-touch CA Enterprise Federation deployment
//! (`AI_MEMORY_FED_TRUST_BUNDLE_DIR` + `AI_MEMORY_FED_CRED_PATH`, without
//! static per-peer `.pub` files) rejects every `/api/v1/sync/since` pull with
//! `401 x_memory_sig_no_enrolled_key`.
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

const SENDER: &str = "region/eu/sync-since-10687";

#[derive(Clone)]
struct PeerState {
    bundle: Arc<TrustBundle>,
    now_unix: i64,
    captured: Arc<std::sync::Mutex<Vec<(String, HeaderMap)>>>,
}

async fn handle_sync_since(
    State(state): State<PeerState>,
    uri: Uri,
    headers: HeaderMap,
) -> (StatusCode, &'static str) {
    state
        .captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((uri.to_string(), headers.clone()));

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
    match chain.verify(&state.bundle, state.now_unix, 4) {
        Ok(verified) if verified.subject_agent_id == SENDER => (
            StatusCode::OK,
            r#"{"memories":[],"next_since":null,"count":0,"limit":50,"max_seq":0}"#,
        ),
        _ => (
            StatusCode::UNAUTHORIZED,
            r#"{"error":"cred_verify_failed"}"#,
        ),
    }
}

async fn spawn_zero_touch_peer(
    bundle: TrustBundle,
    now_unix: i64,
) -> (String, Arc<std::sync::Mutex<Vec<(String, HeaderMap)>>>) {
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
async fn sync_since_pull_attaches_zero_touch_cred_and_chain_10687() {
    let now_unix = chrono::Utc::now().timestamp();
    let root_signing_key = SigningKey::from_bytes(&[0x11; 32]);
    let root_pubkey = root_signing_key.verifying_key();
    let root = FederationIssuer::new(
        root_signing_key,
        IssuerConfig::new("trust-domain-root-10687", "fleet.example"),
    );

    let inter_signing_key = SigningKey::from_bytes(&[0x22; 32]);
    let intermediate = root
        .issue_intermediate("region/eu/ca", &inter_signing_key.verifying_key(), now_unix)
        .expect("mint intermediate");
    let inter_issuer = FederationIssuer::new(
        inter_signing_key,
        IssuerConfig::new("region/eu/ca", "fleet.example"),
    );

    let leaf_signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let leaf = inter_issuer
        .issue(SENDER, &leaf_signing_key.verifying_key(), now_unix)
        .expect("mint leaf");

    // Zero-touch receiver bundle: ONLY the Root CA pubkey (no static peer `.pub`).
    let bundle = TrustBundle::new()
        .with_trust_domain("fleet.example")
        .with_issuer("trust-domain-root-10687", root_pubkey);

    let (peer_url, captured) = spawn_zero_touch_peer(bundle, now_unix).await;

    let run_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&run_dir).expect("create .local-runs");
    let dir = tempfile::tempdir_in(&run_dir).expect("tempdir in .local-runs");
    let db_path = dir.path().join("sync-since-10687.db");
    let _conn = ai_memory::db::open(&db_path).expect("open db");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");

    // 1. Fail-closed without outbound credential: zero-touch peer returns 401.
    outbound::store(None);
    outbound::store_intermediates(Vec::new());
    let err = ai_memory::daemon_runtime::sync_cycle_once_reporting(
        &client,
        &db_path,
        SENDER,
        &peer_url,
        None,
        50,
        &PeerOutboundScope::all_explicit(),
    )
    .await
    .expect_err("zero-touch peer must reject /sync/since pull without X-Memory-Cred");
    assert!(
        err.to_string().contains("401"),
        "expected 401 Unauthorized without credential, got: {err}"
    );

    // 2. With outbound credential + intermediate chain installed: peer verifies
    //    against the Root CA trust bundle alone and returns 200 OK.
    outbound::store(Some(leaf.clone()));
    outbound::store_intermediates(vec![intermediate.clone()]);
    let outcome = ai_memory::daemon_runtime::sync_cycle_once_reporting(
        &client,
        &db_path,
        SENDER,
        &peer_url,
        None,
        50,
        &PeerOutboundScope::all_explicit(),
    )
    .await
    .expect("zero-touch /sync/since pull with X-Memory-Cred + chain must succeed (200 OK)");
    assert_eq!(outcome.applied, 0);

    // Clear global outbound state cleanly.
    outbound::store(None);
    outbound::store_intermediates(Vec::new());

    // 3. Assert the second request carried both CREDENTIAL_HEADER and CHAIN_HEADER,
    //    and that a GET request signed by the leaf key verifies under the leaf's pubkey.
    let (req_uri, headers) = {
        let seen = captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(seen.len(), 2, "expected 1 failed + 1 succeeded pull");
        seen[1].clone()
    };
    assert!(
        headers.get(CREDENTIAL_HEADER).is_some(),
        "outbound /sync/since must carry {CREDENTIAL_HEADER}"
    );
    assert!(
        headers.get(CHAIN_HEADER).is_some(),
        "outbound /sync/since must carry {CHAIN_HEADER}"
    );

    let full_url = format!("{peer_url}{req_uri}");
    let (sig_hdr, nonce_hdr) =
        signing::sign_get_url(Some(&leaf_signing_key), &full_url).expect("sign GET url");
    let (path, query) = req_uri.split_once('?').unwrap_or((&req_uri, ""));
    let canonical = signing::canonical_get_bytes("GET", path, query);
    let leaf_pubkey: VerifyingKey = leaf_signing_key.verifying_key();
    signing::verify_header_with_nonce(Some(&sig_hdr), &canonical, &nonce_hdr, &leaf_pubkey)
        .expect("GET signature must verify under the CA-attested leaf verifying key");
}
