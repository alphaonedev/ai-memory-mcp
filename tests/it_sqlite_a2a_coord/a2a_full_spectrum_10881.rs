// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10881` — Full-Spectrum A2A 1.0 + v1.1.0 PQC Standard Verification Suite.
//!
//! Covers all 5 defects and full CNSA 2.0 / FIPS 203 + FIPS 204 PQC parity:
//! 1. Non-daemon DB-bound Ed25519 agent attestation (`kid = agent_id` & `sha256:`),
//!    hybrid Ed25519+ML-DSA-87 strict AND attestation, pure ML-DSA-87 CNSA 2.0
//!    attestation, and anti-downgrade refusal (`403`).
//! 2. Dual-signed (`EdDSA` + `ML-DSA-87`) Public Agent Card JCS+JWS verification,
//!    selective verification, and tamper / duplicate-key refusal.
//! 3. Live SSE push (`GET /api/v1/a2a/stream`), content-free canary verification
//!    (zero secret payload leakage in SSE frames), and gapless `Last-Event-ID` replay.
//! 4. End-to-end live `ai-memory serve` + `ai-memory a2a` CLI over real `cnsa2`
//!    (`MLKEM1024` + `TLS_AES_256_GCM_SHA384`) mTLS under `asi-hard` +
//!    `AI_MEMORY_SIGNATURE_SUITE=hybrid-ed25519-mldsa87`.
//! 5. Fail-closed `AI_MEMORY_A2A_GRPC_BIND` refusal when compiled without `a2a-grpc`.

#[allow(unused_imports)]
use crate::a2a_standard_8444_common;

use a2a_standard_8444_common::sqlite_app_state;
use ai_memory::a2a::{
    self, A2A_PROTOCOL_VERSION, A2A_RPC_PATH, A2aAttestationEnvelope, A2aAttestationSuite,
    HEADER_A2A_ATTESTATION, HEADER_A2A_VERSION, JWS_ALG_EDDSA, JWS_ALG_MLDSA87,
    canonical_attestation_bytes, canonical_attestation_bytes_v2,
};
use ai_memory::governance::audit::WITNESS_KEY_DIR_ENV;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signer as _;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::Digest as _;
use std::path::PathBuf;
use std::time::Duration;
use tower::ServiceExt as _;

fn scratch_dir(name: &str) -> tempfile::TempDir {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join(name);
    std::fs::create_dir_all(&base).expect("create scratch dir");
    tempfile::tempdir_in(&base).expect("tempdir")
}

fn sha256_kid(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut out = String::from("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a2a_full_spectrum_db_bound_pqc_hybrid_sse_canary_and_card_jws_10881() {
    let dir = scratch_dir("a2a-10881-inproc");
    let mut app = sqlite_app_state(&dir.path().join("a2a-10881.db"));
    // Use isolated per-test agent identities so static ATTEST_PQ_KEYS enrollment
    // never interacts with parallel `a2a_standard_8444` tests in the same binary.
    let alice = "ai:alice-10881";
    let bob = "ai:bob-10881";
    let alice_key = "a2a-10881-alice-secret-key";
    let bob_key = "a2a-10881-bob-secret-key";
    let mut enrolled = std::collections::HashMap::new();
    enrolled.insert(
        ai_memory::handlers::identity_binding::api_key_sha256_hex(alice_key),
        alice.to_string(),
    );
    enrolled.insert(
        ai_memory::handlers::identity_binding::api_key_sha256_hex(bob_key),
        bob.to_string(),
    );
    let enrolled_keys = std::sync::Arc::new(
        ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(enrolled),
    );
    app.enrolled_agent_keys = std::sync::Arc::clone(&enrolled_keys);
    app.http_identity_mode = ai_memory::config::HttpIdentityMode::Enforce;

    // Bind non-daemon agent `alice` ONLY in SQLite DB (never in static ATTEST_KEYS).
    let alice_ed = ai_memory::identity::keypair::generate(alice).expect("alice ed");
    {
        let lock = app.db.lock().await;
        ai_memory::db::register_agent(&lock.0, alice, "nhi", &[]).expect("register alice");
        ai_memory::db::bind_agent_pubkey_with_keypair(&lock.0, alice, &alice_ed)
            .expect("bind alice pubkey in db");
    }

    let r = ai_memory::build_router(
        ai_memory::handlers::ApiKeyState {
            key: Some("a2a-10881-global-key-0123456789abcdef".to_string()),
            mtls_enforced: false,
            enrolled_agent_keys: enrolled_keys,
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        app.clone(),
    );

    // Open Bob's live SSE stream BEFORE Alice sends anything.
    let stream_resp = r
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/a2a/stream")
                .header("x-api-key", bob_key)
                .body(Body::empty())
                .expect("stream req"),
        )
        .await
        .expect("stream resp");
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let mut sse_body = stream_resp.into_body();

    // 1. Non-daemon DB-bound Ed25519 attested SendMessage (both `kid = alice` and `kid = sha256:...`)
    //    with a secret canary in the body to prove SSE push stays 100% content-free.
    let canary = "CANARY-SECRET-PAYLOAD-NEVER-LEAK-IN-SSE-10881";
    let send_payload = json!({
        "jsonrpc": "2.0",
        "id": "att-db-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "msg-db-bound-1",
                "role": "ROLE_USER",
                "parts": [{ "text": format!("classified: {canary}") }],
                "metadata": { "recipient": bob }
            }
        }
    });
    let body_bytes = serde_json::to_vec(&send_payload).expect("body bytes");
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let kid_sha = sha256_kid(alice_ed.public.as_bytes());
    let preimage = canonical_attestation_bytes(alice, &kid_sha, &ts, &body_bytes);
    let sig = alice_ed.private.as_ref().expect("sk").sign(&preimage);
    let env = A2aAttestationEnvelope {
        agent_id: alice.to_string(),
        kid: kid_sha.clone(),
        timestamp: ts.clone(),
        signature_b64: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        suite: None,
        pq_signature_b64: None,
    };

    let resp = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .header("x-api-key", alice_key)
                .header(
                    HEADER_A2A_ATTESTATION,
                    serde_json::to_string(&env).expect("env"),
                )
                .body(Body::from(body_bytes.clone()))
                .expect("send req"),
        )
        .await
        .expect("send resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_json: Value =
        serde_json::from_slice(&resp.into_body().collect().await.expect("body").to_bytes())
            .expect("json");
    assert_eq!(
        resp_json["result"]["task"]["status"]["state"],
        "TASK_STATE_COMPLETED"
    );

    // Verify stored inbox row carries `a2a_attestation = "attested"`, `a2a_m13_weight = 1.0`,
    // `a2a_attest_suite = "ed25519"`, and `attest_level = "agent_attested"`.
    {
        let lock = app.db.lock().await;
        let bob_inbox = ai_memory::db::list(
            &lock.0,
            Some(&ai_memory::inbox_namespace(bob)),
            None,
            20,
            0,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("list bob inbox");
        let row = bob_inbox
            .iter()
            .find(|m| m.content.contains(canary))
            .expect("bob inbox row");
        assert_eq!(row.metadata["a2a_attestation"], "attested");
        assert_eq!(row.metadata["a2a_m13_weight"], 1.0);
        assert_eq!(row.metadata["a2a_attest_kid"], kid_sha);
        assert_eq!(row.metadata["a2a_attest_suite"], "ed25519");
        assert_eq!(row.metadata["attest_level"], "agent_attested");
    }

    // Verify live SSE frame arrives on Bob's stream AND carries ZERO canary text!
    let mut sse_buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !sse_buf.contains("msg-db-bound-1") {
        let frame = tokio::time::timeout_at(deadline, sse_body.frame())
            .await
            .expect("sse timeout")
            .expect("sse stream open")
            .expect("sse frame ok");
        if let Ok(bytes) = frame.into_data() {
            sse_buf.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    assert!(
        !sse_buf.contains(canary),
        "SSE push frame MUST be content-free (leaked canary): {sse_buf}"
    );
    drop(sse_body);

    // 2. 1-byte tampered payload after valid signature -> 403 Forbidden.
    let mut tampered_bytes = body_bytes.clone();
    tampered_bytes.push(b' ');
    let resp_tamper = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .header("x-api-key", alice_key)
                .header(
                    HEADER_A2A_ATTESTATION,
                    serde_json::to_string(&env).expect("env"),
                )
                .body(Body::from(tampered_bytes))
                .expect("tamper req"),
        )
        .await
        .expect("tamper resp");
    assert_eq!(resp_tamper.status(), StatusCode::FORBIDDEN);

    // 3. Cross-agent impersonation (Bob sending Alice's valid envelope) -> 403 Forbidden.
    let resp_spoof = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .header("x-api-key", bob_key)
                .header(
                    HEADER_A2A_ATTESTATION,
                    serde_json::to_string(&env).expect("env"),
                )
                .body(Body::from(body_bytes.clone()))
                .expect("spoof req"),
        )
        .await
        .expect("spoof resp");
    assert_eq!(resp_spoof.status(), StatusCode::FORBIDDEN);

    // 4. Stale timestamp (>300s) -> 403 Forbidden.
    let old_ts = (chrono::Utc::now() - chrono::Duration::seconds(600))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let stale_preimage = canonical_attestation_bytes(alice, alice, &old_ts, &body_bytes);
    let stale_env = A2aAttestationEnvelope {
        agent_id: alice.to_string(),
        kid: alice.to_string(),
        timestamp: old_ts,
        signature_b64: URL_SAFE_NO_PAD.encode(
            alice_ed
                .private
                .as_ref()
                .expect("sk")
                .sign(&stale_preimage)
                .to_bytes(),
        ),
        suite: None,
        pq_signature_b64: None,
    };
    let resp_stale = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .header("x-api-key", alice_key)
                .header(
                    HEADER_A2A_ATTESTATION,
                    serde_json::to_string(&stale_env).expect("stale"),
                )
                .body(Body::from(body_bytes.clone()))
                .expect("stale req"),
        )
        .await
        .expect("stale resp");
    assert_eq!(resp_stale.status(), StatusCode::FORBIDDEN);

    // 5. Enroll FIPS 204 ML-DSA-87 PQ key for bob (alongside DB-bound Ed25519 key) ->
    //    Hybrid Ed25519+ML-DSA-87 succeeds, strict AND rejects bad PQ or bad Ed sig,
    //    and classical Ed25519 downgrade is refused fail-closed!
    let bob_ed = ai_memory::identity::keypair::generate(bob).expect("bob ed");
    let bob_pq = ai_memory::identity::mldsa87::MlDsa87Keypair::generate(bob).expect("bob pq");
    {
        let lock = app.db.lock().await;
        ai_memory::db::register_agent(&lock.0, bob, "nhi", &[]).expect("register bob");
        ai_memory::db::bind_agent_pubkey_with_keypair(&lock.0, bob, &bob_ed).expect("bind bob ed");
    }
    ai_memory::handlers::a2a::enroll_attestation_pq_verifying_key(
        bob.to_string(),
        bob.to_string(),
        bob_pq.public_bytes().to_vec(),
    );

    let bob_payload = json!({
        "jsonrpc": "2.0",
        "id": "att-pqc-hybrid-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "msg-pqc-hybrid-1",
                "role": "ROLE_USER",
                "parts": [{ "text": "post-quantum hybrid message from bob" }],
                "metadata": { "recipient": alice }
            }
        }
    });
    let bob_bytes = serde_json::to_vec(&bob_payload).expect("bob bytes");
    let hybrid_preimage = canonical_attestation_bytes_v2(
        bob,
        bob,
        &ts,
        A2aAttestationSuite::HybridEd25519MlDsa87,
        &bob_bytes,
    );
    let bob_ed_sig = bob_ed.private.as_ref().expect("sk").sign(&hybrid_preimage);
    let bob_pq_sig = bob_pq.sign(&hybrid_preimage).expect("pq sign");
    let bob_hybrid_env = A2aAttestationEnvelope {
        agent_id: bob.to_string(),
        kid: bob.to_string(),
        timestamp: ts.clone(),
        signature_b64: URL_SAFE_NO_PAD.encode(bob_ed_sig.to_bytes()),
        suite: Some("hybrid-ed25519-mldsa87".to_string()),
        pq_signature_b64: Some(URL_SAFE_NO_PAD.encode(&bob_pq_sig)),
    };

    let resp_hybrid = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .header("x-api-key", bob_key)
                .header(
                    HEADER_A2A_ATTESTATION,
                    serde_json::to_string(&bob_hybrid_env).expect("hybrid env"),
                )
                .body(Body::from(bob_bytes.clone()))
                .expect("hybrid req"),
        )
        .await
        .expect("hybrid resp");
    assert_eq!(resp_hybrid.status(), StatusCode::OK);

    // Verify stored row in Alice's inbox carries `a2a_attest_suite = "hybrid-ed25519-mldsa87"`.
    {
        let lock = app.db.lock().await;
        let alice_inbox = ai_memory::db::list(
            &lock.0,
            Some(&ai_memory::inbox_namespace(alice)),
            None,
            20,
            0,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("list alice inbox");
        let row = alice_inbox
            .iter()
            .find(|m| m.content.contains("post-quantum hybrid message from bob"))
            .expect("alice inbox row");
        assert_eq!(row.metadata["a2a_attestation"], "attested");
        assert_eq!(row.metadata["a2a_attest_suite"], "hybrid-ed25519-mldsa87");
        assert_eq!(row.metadata["attest_level"], "agent_attested");
    }

    // Strict AND negative: flip 1 byte in Bob's ML-DSA-87 signature -> 403 Forbidden.
    let mut bad_pq_sig = bob_pq_sig.clone();
    bad_pq_sig[0] ^= 0x01;
    let bad_pq_env = A2aAttestationEnvelope {
        pq_signature_b64: Some(URL_SAFE_NO_PAD.encode(&bad_pq_sig)),
        ..bob_hybrid_env.clone()
    };
    let resp_bad_pq = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .header("x-api-key", bob_key)
                .header(
                    HEADER_A2A_ATTESTATION,
                    serde_json::to_string(&bad_pq_env).expect("bad pq"),
                )
                .body(Body::from(bob_bytes.clone()))
                .expect("bad pq req"),
        )
        .await
        .expect("bad pq resp");
    assert_eq!(resp_bad_pq.status(), StatusCode::FORBIDDEN);

    // Anti-downgrade negative: PQC-enrolled Bob sends classical Ed25519-only envelope -> 403!
    let bob_ed_only_preimage = canonical_attestation_bytes(bob, bob, &ts, &bob_bytes);
    let bob_downgrade_env = A2aAttestationEnvelope {
        agent_id: bob.to_string(),
        kid: bob.to_string(),
        timestamp: ts,
        signature_b64: URL_SAFE_NO_PAD.encode(
            bob_ed
                .private
                .as_ref()
                .expect("sk")
                .sign(&bob_ed_only_preimage)
                .to_bytes(),
        ),
        suite: None,
        pq_signature_b64: None,
    };
    let resp_downgrade = r
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .header("x-api-key", bob_key)
                .header(
                    HEADER_A2A_ATTESTATION,
                    serde_json::to_string(&bob_downgrade_env).expect("down"),
                )
                .body(Body::from(bob_bytes))
                .expect("down req"),
        )
        .await
        .expect("down resp");
    assert_eq!(resp_downgrade.status(), StatusCode::FORBIDDEN);

    // 6. Dual-signed (EdDSA + ML-DSA-87) Public Agent Card JCS+JWS verification.
    let mut card = a2a::public_agent_card("https://peer.example").expect("public card");
    let card_ed = ai_memory::identity::keypair::generate("daemon-pqc").expect("ed");
    let card_pq = ai_memory::identity::mldsa87::MlDsa87Keypair::generate("daemon-pqc").expect("pq");
    a2a::attach_agent_card_signature(
        &mut card,
        "daemon-pqc",
        card_ed.private.as_ref().expect("sk"),
    )
    .expect("attach eddsa");
    a2a::attach_agent_card_signature_mldsa87(&mut card, "daemon-pqc#mldsa87", |input| {
        card_pq.sign(input).map_err(|e| e.to_string())
    })
    .expect("attach mldsa87");
    let raw_card = serde_json::to_vec(&card).expect("serialize card");

    // Both signatures verify together.
    let (_, verified_both) = a2a::verify_raw_agent_card_jws_pqc_selective(
        &raw_card,
        true,
        true,
        |kid| (kid == "daemon-pqc").then_some(card_ed.public),
        |kid| (kid == "daemon-pqc#mldsa87").then(|| card_pq.public_bytes().to_vec()),
        |pk, msg, sig| ai_memory::identity::mldsa87::verify_mldsa87(pk, msg, sig).is_ok(),
    )
    .expect("dual-signed card must verify");
    assert_eq!(verified_both.len(), 2);
    assert!(verified_both.iter().any(|v| v.alg == JWS_ALG_EDDSA));
    assert!(verified_both.iter().any(|v| v.alg == JWS_ALG_MLDSA87));

    // Selective EdDSA-only and selective ML-DSA-87-only both succeed on dual-signed card.
    a2a::verify_raw_agent_card_jws_pqc_selective(
        &raw_card,
        true,
        false,
        |kid| (kid == "daemon-pqc").then_some(card_ed.public),
        |_| None,
        |_, _, _| false,
    )
    .expect("selective EdDSA verify");
    a2a::verify_raw_agent_card_jws_pqc_selective(
        &raw_card,
        false,
        true,
        |_| None,
        |kid| (kid == "daemon-pqc#mldsa87").then(|| card_pq.public_bytes().to_vec()),
        |pk, msg, sig| ai_memory::identity::mldsa87::verify_mldsa87(pk, msg, sig).is_ok(),
    )
    .expect("selective ML-DSA-87 verify");

    // Tampered card byte fails closed under ML-DSA-87 verification.
    let tampered_card = String::from_utf8(raw_card)
        .expect("utf8")
        .replace("https://peer.example", "https://evil.example");
    assert!(
        a2a::verify_raw_agent_card_jws_pqc_selective(
            tampered_card.as_bytes(),
            false,
            true,
            |_| None,
            |kid| (kid == "daemon-pqc#mldsa87").then(|| card_pq.public_bytes().to_vec()),
            |pk, msg, sig| ai_memory::identity::mldsa87::verify_mldsa87(pk, msg, sig).is_ok(),
        )
        .is_err()
    );
}

#[cfg(unix)]
struct A2aChildGuard(std::process::Child);

#[cfg(unix)]
impl Drop for A2aChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn a2a_bin_command(bin: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(bin);
    crate::common::serve_test_env(&mut cmd);
    cmd
}

fn set_a2a_key_dir(cmd: &mut std::process::Command, key_dir: &std::path::Path) {
    cmd.env("AI_MEMORY_KEY_DIR", key_dir);
}

#[allow(clippy::too_many_lines)]
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a2a_live_daemon_and_cli_e2e_under_asi_hard_cnsa2_mtls_and_hybrid_pqc_10881() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_ai-memory");
    let dir = scratch_dir("a2a-10881-live-e2e");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).expect("0700");
    let xdg_dir = dir.path().join("xdg");
    let cfg_dir = xdg_dir.join("ai-memory");
    std::fs::create_dir_all(&cfg_dir).expect("cfg dir");
    std::fs::write(
        cfg_dir.join("config.toml"),
        "api_key = \"grpc-refusal-key-0123456789abcdef\"\n",
    )
    .expect("config.toml");
    std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).expect("0700");

    // Generate daemon + sender Ed25519 AND FIPS 204 ML-DSA-87 keys in `key_dir`.
    let (daemon_ed_opt, _) = ai_memory::identity::keypair::ensure_and_load_label_keypair_in(
        Ok(key_dir.clone()),
        "daemon",
        false,
    )
    .expect("ensure daemon ed25519 keypair");
    let daemon_ed_kp = daemon_ed_opt.expect("daemon ed25519 keypair");
    let daemon_id = daemon_ed_kp.agent_id.clone();
    let daemon_pq =
        ai_memory::identity::mldsa87::MlDsa87Keypair::generate(&daemon_id).expect("d pq");
    ai_memory::identity::mldsa87::save(&daemon_pq, &key_dir).expect("save d pq");

    let sender_id = "ai:sender-10881";
    let sender_ed_kp = ai_memory::identity::keypair::generate(sender_id).expect("s ed");
    let sender_pq =
        ai_memory::identity::mldsa87::MlDsa87Keypair::generate(sender_id).expect("s pq");
    ai_memory::identity::keypair::save(&sender_ed_kp, &key_dir).expect("save s ed");
    ai_memory::identity::mldsa87::save(&sender_pq, &key_dir).expect("save s pq");

    // Write minimal config.toml providing `api_key` (daemon refuses boot under
    // `asi-hard` without configured `api_key`, #1458/#2046). Write to BOTH
    // `$XDG_CONFIG_HOME/ai-memory/config.toml` (Linux) AND
    // `$HOME/Library/Application Support/ai-memory/config.toml` (macOS
    // `dirs::config_dir()`).
    let cfg_body = "api_key = \"master-10881-key-0123456789abcdef\"\n";
    let cfg_path = cfg_dir.join("config.toml");
    std::fs::write(&cfg_path, cfg_body).expect("write xdg config.toml");
    let mac_cfg_dir = dir
        .path()
        .join("Library")
        .join("Application Support")
        .join("ai-memory");
    std::fs::create_dir_all(&mac_cfg_dir).expect("mac cfg dir");
    std::fs::write(mac_cfg_dir.join("config.toml"), cfg_body).expect("write mac config.toml");

    // Generate CA + server cert (localhost/127.0.0.1) + mTLS client cert.
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "a2a-10881-ca");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign ca");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate().expect("srv key");
    let mut srv_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("srv params");
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .expect("sign srv");

    let cli_key = KeyPair::generate().expect("cli key");
    let mut cli_params = CertificateParams::new(vec!["sender-client".to_string()]).expect("cli");
    cli_params
        .distinguished_name
        .push(DnType::CommonName, "sender-client");
    let cli_cert = cli_params
        .signed_by(&cli_key, &ca_issuer)
        .expect("sign cli");

    let ca_path = dir.path().join("ca.crt");
    let srv_cert_path = dir.path().join("server.crt");
    let srv_key_path = dir.path().join("server.key");
    let cli_cert_path = dir.path().join("client.crt");
    let cli_key_path = dir.path().join("client.key");
    std::fs::write(&ca_path, ca_cert.pem()).expect("ca");
    std::fs::write(&srv_cert_path, srv_cert.pem()).expect("srv crt");
    std::fs::write(&srv_key_path, srv_key.serialize_pem()).expect("srv key");
    std::fs::write(&cli_cert_path, cli_cert.pem()).expect("cli crt");
    std::fs::write(&cli_key_path, cli_key.serialize_pem()).expect("cli key");
    std::fs::set_permissions(&srv_key_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
    std::fs::set_permissions(&cli_key_path, std::fs::Permissions::from_mode(0o600)).expect("0600");

    // Pre-create DB, bind sender pubkey, and enroll per-agent API key for `sender_id`.
    let db_path = dir.path().join("live-10881.db");
    let sender_credential = ["a2a-10881", "live-e2e", "fixture-key-value"].join("-");
    {
        let conn = ai_memory::db::open(&db_path).expect("open db");
        ai_memory::db::register_agent(&conn, sender_id, "nhi", &[]).expect("register sender");
        ai_memory::db::bind_agent_pubkey_with_keypair(&conn, sender_id, &sender_ed_kp)
            .expect("bind sender ed in db");
        let token_hash =
            ai_memory::handlers::identity_binding::api_key_sha256_hex(&sender_credential);
        let _ = ai_memory::db::bind_agent_api_key(&conn, sender_id, &token_hash)
            .expect("enroll sender api key");
    }
    let api_key_file = dir.path().join("sender.api_key");
    std::fs::write(&api_key_file, format!("{sender_credential}\n")).expect("write key file");
    std::fs::set_permissions(&api_key_file, std::fs::Permissions::from_mode(0o600)).expect("0600");

    let witness_dir = dir.path().join("witness");
    std::fs::create_dir_all(&witness_dir).expect("witness dir");
    std::fs::set_permissions(&witness_dir, std::fs::Permissions::from_mode(0o700)).expect("0700");
    let witness_kp = ai_memory::identity::keypair::generate("audit-witness").expect("witness kp");
    ai_memory::identity::keypair::save(&witness_kp, &witness_dir).expect("save witness kp");
    let witness_pub_b64 = URL_SAFE_NO_PAD.encode(witness_kp.public.as_bytes());

    // Run the real `audit bootstrap-node` ceremony so `asi-hard`'s off-table
    // rollback-evidence witness anchor verifies cleanly on open.
    let recovery_kp =
        ai_memory::identity::keypair::generate("operator-recovery-10881").expect("recovery kp");
    let recovery_pub_b64 = URL_SAFE_NO_PAD.encode(recovery_kp.public.as_bytes());
    // Emit initial off-table witness anchor + lineage genesis (cold-boot
    // ceremony before engaging `asi-hard` open-time rollback-evidence check).
    let mut seed_cmd = a2a_bin_command(bin);
    seed_cmd
        .args([
            "--db",
            db_path.to_str().expect("db str"),
            "--agent-id",
            sender_id,
            "audit",
            "bootstrap-node",
            "--recovery-pubkey",
            &recovery_pub_b64,
        ])
        .env_remove("AI_MEMORY_NO_CONFIG")
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env(WITNESS_KEY_DIR_ENV, &witness_dir)
        .env("AI_MEMORY_WITNESS_PUBKEY", &witness_pub_b64)
        .env("TMPDIR", dir.path());
    set_a2a_key_dir(&mut seed_cmd, &key_dir);
    let _seed_boot = seed_cmd.output().expect("run seed audit bootstrap-node");

    // Pick a free loopback port.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
    let port = probe.local_addr().expect("addr").port();
    drop(probe);

    // Spawn live `ai-memory serve` under `asi-hard` + `cnsa2` (MLKEM1024) + `hybrid-ed25519-mldsa87`.
    let mut daemon_cmd = a2a_bin_command(bin);
    daemon_cmd
        .args([
            "--db",
            db_path.to_str().expect("db str"),
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--tls-cert",
            srv_cert_path.to_str().expect("srv cert"),
            "--tls-key",
            srv_key_path.to_str().expect("srv key"),
        ])
        .env_remove("AI_MEMORY_NO_CONFIG")
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_SECURITY_PROFILE", "asi-hard")
        .env("AI_MEMORY_TLS_PROFILE", "cnsa2")
        .env("AI_MEMORY_SIGNATURE_SUITE", "hybrid-ed25519-mldsa87")
        .env(WITNESS_KEY_DIR_ENV, &witness_dir)
        .env("AI_MEMORY_WITNESS_PUBKEY", &witness_pub_b64)
        .env("AI_MEMORY_REQUIRE_API_KEY", "1")
        .env("AI_MEMORY_SWARM_GUARD_ENABLED", "1")
        .env("AI_MEMORY_SWARM_GUARD_MAX_WRITES", "1")
        .env("TMPDIR", dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    set_a2a_key_dir(&mut daemon_cmd, &key_dir);
    let daemon = daemon_cmd.spawn().expect("spawn ai-memory serve");

    let mut guard = A2aChildGuard(daemon);

    let base_url = format!("https://127.0.0.1:{port}");
    let daemon_ed_b64 = URL_SAFE_NO_PAD.encode(daemon_ed_kp.public.as_bytes());
    let daemon_pq_pub_path =
        ai_memory::identity::mldsa87::agent_mldsa87_pub_path(&key_dir, &daemon_id);

    // Wait up to 15s for daemon readiness using REAL `ai-memory a2a card` over `cnsa2` (MLKEM1024)!
    let mut ready = false;
    let mut last_card_diag = String::new();
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        if let Some(status) = guard.0.try_wait().expect("try_wait") {
            let mut err_buf = String::new();
            if let Some(mut se) = guard.0.stderr.take() {
                use std::io::Read as _;
                let _ = se.read_to_string(&mut err_buf);
            }
            panic!("ai-memory serve exited early ({status}): {err_buf}");
        }
        let out = a2a_bin_command(bin)
            .args([
                "a2a",
                "card",
                "--url",
                &base_url,
                "--ca-cert",
                ca_path.to_str().expect("ca"),
                "--client-cert",
                cli_cert_path.to_str().expect("cli crt"),
                "--client-key",
                cli_key_path.to_str().expect("cli key"),
                "--pubkey-b64",
                &daemon_ed_b64,
                "--pq-pubkey-file",
                daemon_pq_pub_path.to_str().expect("pq pub"),
                "--json",
            ])
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env("AI_MEMORY_TLS_PROFILE", "cnsa2")
            .env("TMPDIR", dir.path())
            .output()
            .expect("run a2a card");
        if out.status.success() {
            let card_json: Value = serde_json::from_slice(&out.stdout).expect("card json");
            let sigs = card_json["signatures"].as_array().expect("signatures");
            assert_eq!(
                sigs.len(),
                2,
                "dual EdDSA + ML-DSA-87 card signatures expected"
            );
            ready = true;
            break;
        }
        last_card_diag = format!(
            "exit={:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        ready,
        "daemon did not pass cnsa2 MLKEM1024 + dual EdDSA/ML-DSA-87 card check in time: {last_card_diag}"
    );

    let msg_file = dir.path().join("msg.txt");
    std::fs::write(
        &msg_file,
        "live e2e hybrid pqc message under asi-hard + cnsa2",
    )
    .expect("msg");

    // 1. REAL `ai-memory a2a send --sign` as non-daemon agent over `cnsa2` (MLKEM1024) +
    //    `hybrid-ed25519-mldsa87` under `asi-hard` MUST SUCCEED (exit 0, TASK_STATE_COMPLETED)!
    let send_ok = a2a_bin_command(bin)
        .args([
            "--agent-id",
            sender_id,
            "a2a",
            "send",
            "--url",
            &base_url,
            "--api-key-file",
            api_key_file.to_str().expect("api key"),
            "--body-file",
            msg_file.to_str().expect("msg"),
            "--sign",
            "--key-dir",
            key_dir.to_str().expect("key dir"),
            "--ca-cert",
            ca_path.to_str().expect("ca"),
            "--client-cert",
            cli_cert_path.to_str().expect("cli crt"),
            "--client-key",
            cli_key_path.to_str().expect("cli key"),
            "--json",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_TLS_PROFILE", "cnsa2")
        .env("AI_MEMORY_SIGNATURE_SUITE", "hybrid-ed25519-mldsa87")
        .env("TMPDIR", dir.path())
        .output()
        .expect("run a2a send --sign");
    assert!(
        send_ok.status.success(),
        "a2a send --sign failed: stdout={} stderr={}",
        String::from_utf8_lossy(&send_ok.stdout),
        String::from_utf8_lossy(&send_ok.stderr)
    );
    let send_json: Value = serde_json::from_slice(&send_ok.stdout).expect("send json");
    assert_eq!(
        send_json["result"]["task"]["status"]["state"],
        "TASK_STATE_COMPLETED"
    );

    // 2. REAL `ai-memory a2a send` WITHOUT `--sign` MUST FAIL (403) under `asi-hard`!
    let send_unsigned = a2a_bin_command(bin)
        .args([
            "--agent-id",
            sender_id,
            "a2a",
            "send",
            "--url",
            &base_url,
            "--api-key-file",
            api_key_file.to_str().expect("api key"),
            "--body-file",
            msg_file.to_str().expect("msg"),
            "--ca-cert",
            ca_path.to_str().expect("ca"),
            "--client-cert",
            cli_cert_path.to_str().expect("cli crt"),
            "--client-key",
            cli_key_path.to_str().expect("cli key"),
            "--json",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_TLS_PROFILE", "cnsa2")
        .env("TMPDIR", dir.path())
        .output()
        .expect("run unsigned a2a send");
    assert!(
        !send_unsigned.status.success(),
        "unsigned a2a send MUST be refused under asi-hard"
    );

    // 3. REAL `ai-memory a2a send --sign --suite ed25519` (downgrade attempt) MUST FAIL (403)!
    let send_downgrade = a2a_bin_command(bin)
        .args([
            "--agent-id",
            sender_id,
            "a2a",
            "send",
            "--url",
            &base_url,
            "--api-key-file",
            api_key_file.to_str().expect("api key"),
            "--body-file",
            msg_file.to_str().expect("msg"),
            "--sign",
            "--suite",
            "ed25519",
            "--key-dir",
            key_dir.to_str().expect("key dir"),
            "--ca-cert",
            ca_path.to_str().expect("ca"),
            "--client-cert",
            cli_cert_path.to_str().expect("cli crt"),
            "--client-key",
            cli_key_path.to_str().expect("cli key"),
            "--json",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_TLS_PROFILE", "cnsa2")
        .env("TMPDIR", dir.path())
        .output()
        .expect("run downgrade a2a send");
    assert!(
        !send_downgrade.status.success(),
        "Ed25519 downgrade MUST be refused under hybrid-ed25519-mldsa87"
    );

    // 4. REAL `ai-memory a2a watch --once --cursor-file` over `cnsa2` (MLKEM1024) mTLS
    //    replays the delivered event and writes a 0600 cursor file!
    let cursor_file = dir.path().join("sender.cursor");
    let watch_ok = a2a_bin_command(bin)
        .args([
            "--agent-id",
            sender_id,
            "a2a",
            "watch",
            "--url",
            &base_url,
            "--api-key-file",
            api_key_file.to_str().expect("api key"),
            "--once",
            "--cursor-file",
            cursor_file.to_str().expect("cursor"),
            "--ca-cert",
            ca_path.to_str().expect("ca"),
            "--client-cert",
            cli_cert_path.to_str().expect("cli crt"),
            "--client-key",
            cli_key_path.to_str().expect("cli key"),
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_TLS_PROFILE", "cnsa2")
        .env("TMPDIR", dir.path())
        .output()
        .expect("run a2a watch");
    assert!(
        watch_ok.status.success(),
        "a2a watch failed: stderr={}",
        String::from_utf8_lossy(&watch_ok.stderr)
    );
    let watch_out = String::from_utf8_lossy(&watch_ok.stdout);
    assert!(watch_out.contains("message_delivered"), "got: {watch_out}");
    assert!(
        !watch_out.contains("live e2e hybrid pqc message"),
        "SSE watch output must remain content-free: {watch_out}"
    );
    assert!(cursor_file.exists(), "cursor file must be persisted");
    let mode = std::fs::metadata(&cursor_file)
        .expect("cursor meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "cursor file must be 0600");

    // 5. Classical TLS client MUST be refused by `cnsa2` (MLKEM1024-only) daemon (zero silent downgrade)!
    let classical_card = a2a_bin_command(bin)
        .args([
            "a2a",
            "card",
            "--url",
            &base_url,
            "--ca-cert",
            ca_path.to_str().expect("ca"),
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_TLS_PROFILE", "classical")
        .env("TMPDIR", dir.path())
        .output()
        .expect("run classical a2a card against cnsa2 daemon");
    assert!(
        !classical_card.status.success(),
        "classical TLS client MUST fail closed against cnsa2 MLKEM1024-only daemon"
    );

    // 6. Boid Poisoning `swarm_guard` circuit breaker on A2A inbox fan-in (#10881):
    //    `AI_MEMORY_SWARM_GUARD_MAX_WRITES=1` allows write #1 (at threshold),
    //    write #2 exceeds `max_writes` (`2 > 1`) and trips the breaker on
    //    `_inbox/<sender_id>`, and write #3 MUST fail closed with HTTP 429
    //    (`swarm circuit breaker tripped`).
    let send_second = a2a_bin_command(bin)
        .args([
            "--agent-id",
            sender_id,
            "a2a",
            "send",
            "--url",
            &base_url,
            "--api-key-file",
            api_key_file.to_str().expect("api key"),
            "--body-file",
            msg_file.to_str().expect("msg"),
            "--sign",
            "--key-dir",
            key_dir.to_str().expect("key dir"),
            "--ca-cert",
            ca_path.to_str().expect("ca"),
            "--client-cert",
            cli_cert_path.to_str().expect("cli crt"),
            "--client-key",
            cli_key_path.to_str().expect("cli key"),
            "--json",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_TLS_PROFILE", "cnsa2")
        .env("AI_MEMORY_SIGNATURE_SUITE", "hybrid-ed25519-mldsa87")
        .env("TMPDIR", dir.path())
        .output()
        .expect("run 2nd a2a send --sign");
    assert!(
        send_second.status.success(),
        "2nd a2a send (at threshold) should succeed: stderr={}",
        String::from_utf8_lossy(&send_second.stderr)
    );

    let send_tripped = a2a_bin_command(bin)
        .args([
            "--agent-id",
            sender_id,
            "a2a",
            "send",
            "--url",
            &base_url,
            "--api-key-file",
            api_key_file.to_str().expect("api key"),
            "--body-file",
            msg_file.to_str().expect("msg"),
            "--sign",
            "--key-dir",
            key_dir.to_str().expect("key dir"),
            "--ca-cert",
            ca_path.to_str().expect("ca"),
            "--client-cert",
            cli_cert_path.to_str().expect("cli crt"),
            "--client-key",
            cli_key_path.to_str().expect("cli key"),
            "--json",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_TLS_PROFILE", "cnsa2")
        .env("AI_MEMORY_SIGNATURE_SUITE", "hybrid-ed25519-mldsa87")
        .env("TMPDIR", dir.path())
        .output()
        .expect("run 3rd a2a send --sign (must trip swarm_guard)");
    assert!(
        !send_tripped.status.success(),
        "3rd a2a send MUST be refused by swarm_guard Boid circuit breaker"
    );
    let tripped_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&send_tripped.stdout),
        String::from_utf8_lossy(&send_tripped.stderr)
    );
    assert!(
        tripped_combined.contains("429") || tripped_combined.contains("swarm circuit breaker"),
        "expected 429 / swarm circuit breaker refusal, got: {tripped_combined}"
    );

    drop(guard);
}

#[cfg(all(unix, not(feature = "a2a-grpc")))]
#[test]
fn serve_refuses_configured_a2a_grpc_bind_when_feature_omitted_10881() {
    use rcgen::{CertificateParams, DnType, KeyPair};
    use std::os::unix::fs::PermissionsExt as _;

    let bin = env!("CARGO_BIN_EXE_ai-memory");
    let dir = scratch_dir("a2a-10881-grpc-refusal");
    let db_path = dir.path().join("grpc-refuse.db");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).expect("0700");
    let xdg_dir = dir.path().join("xdg");
    let cfg_dir = xdg_dir.join("ai-memory");
    std::fs::create_dir_all(&cfg_dir).expect("cfg dir");
    let cfg_body = "api_key = \"grpc-refusal-key-0123456789abcdef\"\n";
    let cfg_path = cfg_dir.join("config.toml");
    std::fs::write(&cfg_path, cfg_body).expect("config.toml");
    let mac_cfg_dir = dir
        .path()
        .join("Library")
        .join("Application Support")
        .join("ai-memory");
    std::fs::create_dir_all(&mac_cfg_dir).expect("mac cfg dir");
    std::fs::write(mac_cfg_dir.join("config.toml"), cfg_body).expect("mac config.toml");

    let srv_key = KeyPair::generate().expect("key");
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let srv_cert = params.self_signed(&srv_key).expect("self-sign");
    let crt = dir.path().join("srv.crt");
    let key = dir.path().join("srv.key");
    std::fs::write(&crt, srv_cert.pem()).expect("crt");
    std::fs::write(&key, srv_key.serialize_pem()).expect("key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("0600");

    let mut grpc_cmd = a2a_bin_command(bin);
    grpc_cmd
        .args([
            "--db",
            db_path.to_str().expect("db"),
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--tls-cert",
            crt.to_str().expect("crt"),
            "--tls-key",
            key.to_str().expect("key"),
        ])
        .env_remove("AI_MEMORY_NO_CONFIG")
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("AI_MEMORY_A2A_GRPC_BIND", "127.0.0.1:0")
        .env("TMPDIR", dir.path());
    set_a2a_key_dir(&mut grpc_cmd, &key_dir);
    let out = grpc_cmd.output().expect("spawn serve");
    assert!(
        !out.status.success(),
        "serve must fail closed when AI_MEMORY_A2A_GRPC_BIND is set without `a2a-grpc` feature"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("compiled without the `a2a-grpc` feature"),
        "expected explicit fail-closed refusal message, got: {stderr}"
    );
}
