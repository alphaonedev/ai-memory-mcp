// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PR-P1-8 `#9555` (`Daemon=Refuse` cell): dedicated integration binary so the
//! process-wide `OnceLock<SecretScreenMode>` is seeded to `Refuse`.

//
#[allow(unused_imports)]
use crate::signed_forward_p1_8 as fx;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use serde_json::{Value, json};

use ai_memory::config::ResolvedTtl;
use ai_memory::db;
use ai_memory::secret_screen::{SecretScreenMode, set_screen_mode};

/// #9555 (`Daemon=Refuse`, `Signer=Off|Redact`): raw secret on wire with a
/// less-strict signer mode fails closed naming `secret_screen_mode` mismatch
/// and ZERO secret bytes in the HTTP refusal and MCP forwarded refusal.
#[tokio::test]
async fn signed_store_screen_mode_daemon_refuse_names_mismatch_without_secret_9555() {
    set_screen_mode(SecretScreenMode::Refuse);
    let (_tmp, db_path) = fx::fresh_db("9555-to-refuse");
    let kp = fx::register_and_bind(&db_path, fx::AGENT_ID);
    let base_url = fx::spawn_sqlite_router(db_path).await;
    let client = reqwest::Client::new();

    let secret = fx::canary_secret();
    let raw_content = format!("ci token = {secret}");
    for signer_mode in ["off", "redact"] {
        let ts = fx::stable_ts(0);
        let sig = fx::sign_payload(
            &kp,
            fx::AGENT_ID,
            "team/sec",
            "refuse-doc",
            &raw_content,
            &ts,
        );
        let resp = client
            .post(format!("{base_url}/api/v1/memories"))
            .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
            .header(fx::HEADER_SECRET_SCREEN_MODE, signer_mode)
            .json(&json!({
                "namespace": "team/sec",
                "title": "refuse-doc",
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
            "#9555 ({signer_mode} -> refuse): expected 403 naming mode mismatch, got {status} {raw_body}"
        );
        assert!(
            !raw_body.contains(&secret),
            "#9555 ({signer_mode} -> refuse): refusal MUST NOT leak any secret text! got: {raw_body}"
        );
        let body: Value = serde_json::from_str(&raw_body).expect("json");
        assert_eq!(body["code"].as_str(), Some("SECRET_SCREEN_MODE_MISMATCH"));
        let err_msg = body["error"].as_str().unwrap_or("");
        assert!(
            err_msg.contains("secret_screen_mode")
                && err_msg.contains(signer_mode)
                && err_msg.contains("refuse"),
            "expected both modes in error, got: {err_msg}"
        );
    }

    // MCP forwarded store end-to-end against this Refuse daemon: fails closed
    // with ZERO canary secret bytes in the refusal.
    let (fwd_tmp, fwd_db_path) = fx::fresh_db("9555-mcp-fwd");
    let ttl = ResolvedTtl::default();
    let ts = fx::stable_ts(3);
    let sig = fx::sign_payload(
        &kp,
        fx::AGENT_ID,
        "team/sec",
        "fwd-refuse",
        &raw_content,
        &ts,
    );
    let url_fwd = base_url;
    let raw_fwd = raw_content;
    let fwd_err = tokio::task::spawn_blocking(move || {
        let fwd_conn = db::open(&fwd_db_path).expect("open fwd db");
        ai_memory::mcp::tools::handle_store_for_tests(
            &fwd_conn,
            &fwd_db_path,
            &json!({
                "agent_id": fx::AGENT_ID,
                "namespace": "team/sec",
                "title": "fwd-refuse",
                "content": raw_fwd,
                "signature": sig,
                "created_at": ts,
            }),
            None,
            None,
            None,
            &ttl,
            false,
            None,
            Some(&url_fwd),
        )
        .expect_err("forwarded store with raw secret to Refuse daemon must fail closed")
    })
    .await
    .expect("join fwd");
    assert!(
        !fwd_err.contains(&secret),
        "#9555 MCP forward: refusal MUST NOT leak secret text, got: {fwd_err}"
    );
    drop(fwd_tmp);
}
