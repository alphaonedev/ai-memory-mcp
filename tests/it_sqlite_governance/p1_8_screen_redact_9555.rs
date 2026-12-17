// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PR-P1-8 `#9555` (`Daemon=Redact` cell): dedicated integration binary so the
//! process-wide `OnceLock<SecretScreenMode>` is seeded to `Redact`.

//
#[allow(unused_imports)]
use crate::signed_forward_p1_8 as fx;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use base64::Engine as _;
use serde_json::{Value, json};

use ai_memory::secret_screen::{SecretScreenMode, set_screen_mode};

/// #9555 (`Daemon=Redact`, `Signer=Off`): when the signer signed raw secret
/// bytes and the daemon runs `redact`, the daemon fails closed with 403
/// `SECRET_SCREEN_MODE_MISMATCH` naming both modes and ZERO secret bytes,
/// while a genuinely forged signature still fails with `ATTESTATION_FAILED`.
#[tokio::test]
async fn signed_store_screen_mode_signer_off_daemon_redact_refuses_without_secret_9555() {
    set_screen_mode(SecretScreenMode::Redact);
    let (_tmp, db_path) = fx::fresh_db("9555-off-to-redact");
    let kp = fx::register_and_bind(&db_path, fx::AGENT_ID);
    let base_url = fx::spawn_sqlite_router(db_path).await;
    let client = reqwest::Client::new();

    let secret = fx::canary_secret();
    let raw_content = format!("ci token = {secret}");
    let ts = fx::stable_ts(0);
    let sig = fx::sign_payload(
        &kp,
        fx::AGENT_ID,
        "team/sec",
        "token-doc",
        &raw_content,
        &ts,
    );

    let resp = client
        .post(format!("{base_url}/api/v1/memories"))
        .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
        .header(fx::HEADER_SECRET_SCREEN_MODE, "off")
        .json(&json!({
            "namespace": "team/sec",
            "title": "token-doc",
            "content": raw_content,
            "signature": sig,
            "created_at": ts,
        }))
        .send()
        .await
        .expect("post");
    let status = resp.status();
    let raw_body = resp.text().await.expect("text");
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "#9555: signer=off -> daemon=redact must fail closed 403, got {status} {raw_body}"
    );
    assert!(
        !raw_body.contains(&secret),
        "#9555: refusal MUST NOT leak any secret text! got: {raw_body}"
    );
    let body: Value = serde_json::from_str(&raw_body).expect("json");
    assert_eq!(
        body["code"].as_str(),
        Some("SECRET_SCREEN_MODE_MISMATCH"),
        "#9555: expected SECRET_SCREEN_MODE_MISMATCH, got {body}"
    );
    let err_msg = body["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("secret_screen_mode")
            && err_msg.contains("off")
            && err_msg.contains("redact"),
        "#9555: refusal must name both modes, got: {err_msg}"
    );

    // Spoofed `X-AI-Memory-Secret-Screen-Mode: redact` header when the caller
    // cryptographically signed unredacted bytes must clamp reported signer_mode
    // to `off`, never producing a misleading `signer (redact) and daemon (redact)`.
    let spoof_resp = client
        .post(format!("{base_url}/api/v1/memories"))
        .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
        .header(fx::HEADER_SECRET_SCREEN_MODE, "redact")
        .json(&json!({
            "namespace": "team/sec",
            "title": "token-doc",
            "content": raw_content,
            "signature": sig,
            "created_at": ts,
        }))
        .send()
        .await
        .expect("spoofed header post");
    let spoof_status = spoof_resp.status();
    let spoof_raw = spoof_resp.text().await.expect("spoof raw");
    assert_eq!(spoof_status, reqwest::StatusCode::FORBIDDEN);
    assert!(
        !spoof_raw.contains(&secret),
        "#9555 spoofed header: refusal MUST NOT leak secret text"
    );
    let spoof_body: Value = serde_json::from_str(&spoof_raw).expect("spoof json");
    assert_eq!(
        spoof_body["code"].as_str(),
        Some("SECRET_SCREEN_MODE_MISMATCH")
    );
    assert_eq!(
        spoof_body["signer_secret_screen_mode"].as_str(),
        Some("off"),
        "#9555 defense-in-depth: spoofed redact header must clamp signer_mode to off, got {spoof_body}"
    );
    assert_eq!(
        spoof_body["daemon_secret_screen_mode"].as_str(),
        Some("redact")
    );
    let spoof_err = spoof_body["error"].as_str().unwrap_or("");
    assert!(
        spoof_err.contains("signer (off)") && spoof_err.contains("daemon (redact)"),
        "#9555 defense-in-depth: error must report signer (off) and daemon (redact), got: {spoof_err}"
    );

    // Forged signature must still fail with ATTESTATION_FAILED (not mode mismatch).
    let forged_sig = base64::engine::general_purpose::STANDARD.encode([0x42u8; 64]);
    let forged_resp = client
        .post(format!("{base_url}/api/v1/memories"))
        .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
        .json(&json!({
            "namespace": "team/sec",
            "title": "token-doc",
            "content": raw_content,
            "signature": forged_sig,
            "created_at": ts,
        }))
        .send()
        .await
        .expect("forged post");
    assert_eq!(forged_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let forged_body: Value = forged_resp.json().await.expect("forged json");
    assert_eq!(
        forged_body["code"].as_str(),
        Some("ATTESTATION_FAILED"),
        "forged signature must still fail as ATTESTATION_FAILED, got {forged_body}"
    );
}
