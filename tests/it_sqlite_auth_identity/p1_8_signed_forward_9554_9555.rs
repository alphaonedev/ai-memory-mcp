// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PR-P1-8 regression tests for `#9554` (+ siblings `handlers/bulk.rs` and
//! `mcp/tools/store/validation.rs -> mod.rs`) and `#9555` (`Daemon=Off` cell).
//! The `Daemon=Redact` and `Daemon=Refuse` cells live in
//! `tests/p1_8_screen_redact_9555.rs` and `tests/p1_8_screen_refuse_9555.rs`
//! so each daemon mode owns a pristine process-wide `OnceLock<SecretScreenMode>`.

//
#[allow(unused_imports)]
use crate::signed_forward_p1_8 as fx;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use base64::Engine as _;
use serde_json::{Value, json};

use ai_memory::config::ResolvedTtl;
use ai_memory::db;
use ai_memory::identity::attest::resolve_write_attest_level;
use ai_memory::models::Memory;
use ai_memory::secret_screen::{SecretScreenMode, set_screen_mode};

/// #9554 (HTTP single-create SQLite): signed store with `on_conflict=version`:
/// - when title does NOT exist yet -> lands 201 `agent_attested`;
/// - when title ALREADY exists -> refused 409 naming `on_conflict=version`
///   (`SIGNED_CONFLICT_RENAME_REFUSED`), NOT opaque 403 `ATTESTATION_FAILED`;
/// - `on_conflict=merge` onto existing title -> lands 201 `agent_attested`.
#[tokio::test]
async fn signed_http_create_on_conflict_version_and_merge_9554() {
    set_screen_mode(SecretScreenMode::Off);
    let (_tmp, db_path) = fx::fresh_db("9554-http");
    let kp = fx::register_and_bind(&db_path, fx::AGENT_ID);
    let base_url = fx::spawn_sqlite_router(db_path).await;
    let client = reqwest::Client::new();

    // 1. Fresh title with on_conflict=version -> no rename -> 201 agent_attested.
    let ts1 = fx::stable_ts(0);
    let sig1 = fx::sign_payload(
        &kp,
        fx::AGENT_ID,
        "team/signed",
        "release-note",
        "body v1",
        &ts1,
    );
    let resp1 = client
        .post(format!("{base_url}/api/v1/memories"))
        .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
        .json(&json!({
            "namespace": "team/signed",
            "title": "release-note",
            "content": "body v1",
            "on_conflict": "version",
            "signature": sig1,
            "created_at": ts1,
        }))
        .send()
        .await
        .expect("post 1");
    assert_eq!(resp1.status(), reqwest::StatusCode::CREATED);

    // 2. Colliding title with on_conflict=version -> 409 naming on_conflict=version.
    let ts2 = fx::stable_ts(1);
    let sig2 = fx::sign_payload(
        &kp,
        fx::AGENT_ID,
        "team/signed",
        "release-note",
        "body v2",
        &ts2,
    );
    let resp2 = client
        .post(format!("{base_url}/api/v1/memories"))
        .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
        .json(&json!({
            "namespace": "team/signed",
            "title": "release-note",
            "content": "body v2",
            "on_conflict": "version",
            "signature": sig2,
            "created_at": ts2,
        }))
        .send()
        .await
        .expect("post 2");
    let status2 = resp2.status();
    let body2: Value = resp2.json().await.expect("json 2");
    assert_eq!(
        status2,
        reqwest::StatusCode::CONFLICT,
        "#9554: colliding signed on_conflict=version must refuse 409 naming the conflict mode, got {status2} {body2}"
    );
    assert_eq!(
        body2["code"].as_str(),
        Some("SIGNED_CONFLICT_RENAME_REFUSED"),
        "expected SIGNED_CONFLICT_RENAME_REFUSED, got {body2}"
    );
    let err_text = body2["error"].as_str().unwrap_or("");
    assert!(
        err_text.contains("on_conflict=version"),
        "#9554: refusal must name on_conflict=version, got: {err_text}"
    );

    // 3. Colliding title with on_conflict=merge -> title unchanged -> 201 agent_attested.
    let ts3 = fx::stable_ts(2);
    let sig3 = fx::sign_payload(
        &kp,
        fx::AGENT_ID,
        "team/signed",
        "release-note",
        "body v3",
        &ts3,
    );
    let resp3 = client
        .post(format!("{base_url}/api/v1/memories"))
        .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
        .json(&json!({
            "namespace": "team/signed",
            "title": "release-note",
            "content": "body v3",
            "on_conflict": "merge",
            "signature": sig3,
            "created_at": ts3,
        }))
        .send()
        .await
        .expect("post 3");
    assert_eq!(
        resp3.status(),
        reqwest::StatusCode::CREATED,
        "#9554: signed on_conflict=merge must land 201"
    );
}

/// #9554 sibling (`ai_memory::handlers::bulk`): signed bulk row with `on_conflict=version`
/// onto an existing title MUST be refused naming `on_conflict=version` and MUST NEVER
/// persist a renamed row carrying a broken `write_signature`.
#[tokio::test]
async fn signed_http_bulk_on_conflict_version_never_persists_broken_sig_9554() {
    set_screen_mode(SecretScreenMode::Off);
    let (_tmp, db_path) = fx::fresh_db("9554-bulk");
    let kp = fx::register_and_bind(&db_path, fx::AGENT_ID);
    let base_url = fx::spawn_sqlite_router(db_path.clone()).await;
    let client = reqwest::Client::new();

    let ts1 = fx::stable_ts(0);
    let sig1 = fx::sign_payload(&kp, fx::AGENT_ID, "team/bulk", "bulk-doc", "initial", &ts1);
    let r1 = client
        .post(format!("{base_url}/api/v1/memories"))
        .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
        .json(&json!({
            "namespace": "team/bulk",
            "title": "bulk-doc",
            "content": "initial",
            "signature": sig1,
            "created_at": ts1,
        }))
        .send()
        .await
        .expect("seed post");
    assert_eq!(r1.status(), reqwest::StatusCode::CREATED);

    let ts2 = fx::stable_ts(1);
    let sig2 = fx::sign_payload(&kp, fx::AGENT_ID, "team/bulk", "bulk-doc", "second", &ts2);
    let r2 = client
        .post(format!("{base_url}/api/v1/memories/bulk"))
        .header(ai_memory::HEADER_AGENT_ID, fx::AGENT_ID)
        .json(&json!([{
            "namespace": "team/bulk",
            "title": "bulk-doc",
            "content": "second",
            "on_conflict": "version",
            "signature": sig2,
            "created_at": ts2,
        }]))
        .send()
        .await
        .expect("bulk post");
    let body2: Value = r2.json().await.expect("bulk json");
    assert_eq!(
        body2["created"].as_u64(),
        Some(0),
        "#9554 bulk sibling: colliding signed on_conflict=version must NOT persist a broken row; got {body2}"
    );

    let conn = db::open(&db_path).expect("reopen");
    let pubkey = db::agent_pubkey(&conn, fx::AGENT_ID)
        .expect("pubkey lookup")
        .expect("bound pubkey");
    let all: Vec<Memory> = db::export_all(&conn)
        .expect("export")
        .into_iter()
        .filter(|m| m.namespace == "team/bulk")
        .collect();
    assert_eq!(
        all.len(),
        1,
        "only the original row should exist in team/bulk"
    );
    for row in &all {
        let sig_b64 = row.metadata["write_signature"]
            .as_str()
            .expect("write_signature present");
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .expect("decode b64");
        resolve_write_attest_level(row, fx::AGENT_ID, Some(&pubkey), Some(&sig_bytes), true)
            .expect("stored write_signature must verify over stored row");
    }
}

/// #9554 sibling (`ai_memory::mcp::tools::store::validation` -> `mod`): signed MCP local
/// store with `on_conflict=version` onto an existing title refuses naming
/// `on_conflict=version` instead of failing with an opaque attestation mismatch.
#[test]
fn signed_mcp_local_store_on_conflict_version_refuses_naming_mode_9554() {
    set_screen_mode(SecretScreenMode::Off);
    let (_tmp, db_path) = fx::fresh_db("9554-mcp");
    let kp = fx::register_and_bind(&db_path, fx::AGENT_ID);
    let conn = db::open(&db_path).expect("open");
    let ttl = ResolvedTtl::default();

    let ts1 = fx::stable_ts(0);
    let sig1 = fx::sign_payload(&kp, fx::AGENT_ID, "team/mcp", "mcp-doc", "first", &ts1);
    ai_memory::mcp::tools::handle_store_for_tests(
        &conn,
        &db_path,
        &json!({
            "agent_id": fx::AGENT_ID,
            "namespace": "team/mcp",
            "title": "mcp-doc",
            "content": "first",
            "on_conflict": "version",
            "signature": sig1,
            "created_at": ts1,
        }),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
    )
    .expect("first store succeeds");

    let ts2 = fx::stable_ts(1);
    let sig2 = fx::sign_payload(&kp, fx::AGENT_ID, "team/mcp", "mcp-doc", "second", &ts2);
    let err = ai_memory::mcp::tools::handle_store_for_tests(
        &conn,
        &db_path,
        &json!({
            "agent_id": fx::AGENT_ID,
            "namespace": "team/mcp",
            "title": "mcp-doc",
            "content": "second",
            "on_conflict": "version",
            "signature": sig2,
            "created_at": ts2,
        }),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
    )
    .expect_err("colliding signed on_conflict=version must refuse");
    assert!(
        err.contains("on_conflict=version"),
        "#9554 MCP sibling: refusal must name on_conflict=version, got: {err}"
    );
}

/// #9554 (MCP forwarded store end-to-end): forwarding a signed `on_conflict=version`
/// onto an existing title surfaces `SIGNED_CONFLICT_RENAME_REFUSED` (never opaque 403).
#[tokio::test]
async fn signed_mcp_forwarded_store_on_conflict_version_surfaces_code_9554() {
    set_screen_mode(SecretScreenMode::Off);
    let (_tmp, db_path) = fx::fresh_db("9554-mcp-fwd-daemon");
    let kp = fx::register_and_bind(&db_path, fx::AGENT_ID);
    let base_url = fx::spawn_sqlite_router(db_path).await;

    let (_cli_tmp, cli_db_path) = fx::fresh_db("9554-mcp-fwd-client");
    let ttl = ResolvedTtl::default();

    let ts1 = fx::stable_ts(0);
    let sig1 = fx::sign_payload(&kp, fx::AGENT_ID, "team/fwd", "fwd-doc", "v1", &ts1);
    let url1 = base_url.clone();
    let p1 = cli_db_path.clone();
    let ttl1 = ttl.clone();
    tokio::task::spawn_blocking(move || {
        let conn = db::open(&p1).expect("open");
        ai_memory::mcp::tools::handle_store_for_tests(
            &conn,
            &p1,
            &json!({
                "agent_id": fx::AGENT_ID,
                "namespace": "team/fwd",
                "title": "fwd-doc",
                "content": "v1",
                "on_conflict": "version",
                "signature": sig1,
                "created_at": ts1,
            }),
            None,
            None,
            None,
            &ttl1,
            false,
            None,
            Some(&url1),
        )
        .expect("first forwarded signed on_conflict=version lands 201")
    })
    .await
    .expect("join 1");

    let ts2 = fx::stable_ts(1);
    let sig2 = fx::sign_payload(&kp, fx::AGENT_ID, "team/fwd", "fwd-doc", "v2", &ts2);
    let url2 = base_url;
    let p2 = cli_db_path;
    let err = tokio::task::spawn_blocking(move || {
        let conn = db::open(&p2).expect("open");
        ai_memory::mcp::tools::handle_store_for_tests(
            &conn,
            &p2,
            &json!({
                "agent_id": fx::AGENT_ID,
                "namespace": "team/fwd",
                "title": "fwd-doc",
                "content": "v2",
                "on_conflict": "version",
                "signature": sig2,
                "created_at": ts2,
            }),
            None,
            None,
            None,
            &ttl,
            false,
            None,
            Some(&url2),
        )
        .expect_err("second colliding forwarded signed on_conflict=version must refuse")
    })
    .await
    .expect("join 2");

    assert!(
        err.contains("409 Conflict") && err.contains("SIGNED_CONFLICT_RENAME_REFUSED"),
        "#9554 MCP forward: expected 409 SIGNED_CONFLICT_RENAME_REFUSED, got: {err}"
    );
}

/// #9555 (`Daemon=Off`, `Signer=Redact`): when the signer signed the stricter
/// redacted bytes and the daemon runs `off`, the daemon accepts the redacted
/// copy and lands `agent_attested` (never storing the raw canary secret).
#[tokio::test]
async fn signed_store_screen_mode_signer_redact_daemon_off_lands_attested_9555() {
    set_screen_mode(SecretScreenMode::Off);
    let (_tmp, db_path) = fx::fresh_db("9555-redact-to-off");
    let kp = fx::register_and_bind(&db_path, fx::AGENT_ID);
    let base_url = fx::spawn_sqlite_router(db_path.clone()).await;
    let client = reqwest::Client::new();

    let secret = fx::canary_secret();
    let raw_content = format!("ci token = {secret}");
    let redacted_content = format!(
        "ci token = {}",
        ai_memory::secret_screen::REDACTION_PLACEHOLDER
    );
    let ts = fx::stable_ts(0);
    let sig = fx::sign_payload(
        &kp,
        fx::AGENT_ID,
        "team/sec",
        "token-doc",
        &redacted_content,
        &ts,
    );

    let resp = client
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
        .expect("post");
    let status = resp.status();
    let body: Value = resp.json().await.expect("json");
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "#9555: signer=redact -> daemon=off must land 201 agent_attested, got {status} {body}"
    );

    let conn = db::open(&db_path).expect("reopen");
    let rows: Vec<Memory> = db::export_all(&conn)
        .expect("export")
        .into_iter()
        .filter(|m| m.namespace == "team/sec")
        .collect();
    assert_eq!(rows.len(), 1);
    assert!(
        !rows[0].content.contains(&secret),
        "#9555: persisted row must store the redacted copy, never the raw secret"
    );
    assert_eq!(
        rows[0].metadata["attest_level"].as_str(),
        Some("agent_attested")
    );
}
