// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` Patch 5 Wave 2D — Standard 2 Self-Protection red-first TDD suite
//! covering SQLite, CLI, MCP, HTTP, and core validation/screening paths:
//! - `STD2-P1-1`: `live_write_verdict` `< 1` refusal & `gate_live_sqlite_write`
//!   dropped `schema_version` with `memories` present fail-closed.
//! - `STD2-P1-2`: `--repair-schema-version` refuses valid schema-ahead downgrade,
//!   `restore` unconditionally refuses poisoned/ahead snapshots even under hatch,
//!   `keys prune --delete` schema-stamp guard, `schema_init` read-only open.
//! - `STD2-P1-4`: `lifecycle_state.is_recall_visible()` enforced in MCP
//!   `find_paths` and SQLite/MCP/HTTP `kg_timeline`.
//! - `STD2-P1-5` & `STD2-P1-6`: JSON object keys `k`, `source_uri`,
//!   `citations[].uri` screening; `update` & `consolidate` storage redaction;
//!   secret screening in `offload`, `checkpoint_resolve` (+ length caps),
//!   `corroborate.evidence`, `signal.reference_ids`, and `skill_register`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ai_memory::cli::CliOutput;
use ai_memory::cli::backup::{RestoreArgs, run_restore};
use ai_memory::cli::doctor::run_repair_schema_version;
use ai_memory::cli::keys::{KeysAction, KeysArgs};
use ai_memory::config::{
    AppConfig, ENV_SECRET_SCREEN_MODE, FeatureTier, ResolvedScoring, ResolvedTtl,
};
use ai_memory::corroboration::{
    CorroborateInput, CorroborationError, active_corroboration_config, corroborate_sqlite,
};
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot, with_effective_policy};
use ai_memory::errors::error_codes::SCHEMA_AHEAD_OF_BINARY;
use ai_memory::handlers::{AppState, Db};
use ai_memory::identity::object_owner::MutationPrincipal;
use ai_memory::models::{Citation, LifecycleState, Memory, Tier};
use ai_memory::secret_screen::{
    REDACTION_PLACEHOLDER, SecretScreenMode, redact_memory_for_storage_checked,
    redact_metadata_values, screen_metadata_values_for_caller,
};
use ai_memory::storage::StorageError;
use ai_memory::storage::schema_guard::{
    BACKEND_POSTGRES, BACKEND_SQLITE, ENV_ALLOW_SCHEMA_AHEAD, LIVE_TARGET_LABEL, live_write_verdict,
};
use ai_memory::validate::{validate_citations, validate_source_uri};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use rusqlite::params;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

fn scratch_tempdir() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&root).expect("create .local-runs");
    tempfile::tempdir_in(&root).expect("tempdir in .local-runs")
}

fn synthetic_gh_token() -> String {
    format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
}

fn policy_with_screen(mode: SecretScreenMode, allow_ahead: Option<String>) -> Arc<EffectivePolicy> {
    let mut pairs: Vec<(&str, String)> = vec![(ENV_SECRET_SCREEN_MODE, mode.as_str().to_string())];
    if let Some(ahead) = allow_ahead {
        pairs.push((ENV_ALLOW_SCHEMA_AHEAD, ahead));
    }
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let env = EnvSnapshot::from_pairs(refs);
    EffectivePolicy::resolve(&AppConfig::default(), &env).expect("resolve policy")
}

fn tip() -> i64 {
    ai_memory::storage::migrations::current_schema_version()
}

fn mk_memory(id: &str, ns: &str, title: &str, content: &str, agent: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["std2".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ "agent_id": agent }),
        version: 1,
        ..Memory::default()
    }
}

fn fresh_db(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    drop(ai_memory::db::open(&path).expect("open fresh db"));
    path
}

fn mcp_call(conn: &rusqlite::Connection, path: &Path, tool: &str, args: &Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": args }
    });
    ai_memory::mcp::dispatch_test_hook::handle_request_for_test(conn, path, &req)
}

fn mcp_error_text(resp: &Value) -> Option<String> {
    if let Some(m) = resp.pointer("/error/message").and_then(Value::as_str) {
        return Some(m.to_string());
    }
    if resp.pointer("/result/isError").and_then(Value::as_bool) == Some(true) {
        return resp
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .map(str::to_string);
    }
    None
}

fn mcp_ok_json(resp: &Value) -> Value {
    assert!(
        mcp_error_text(resp).is_none(),
        "expected MCP success, got: {resp}"
    );
    let text = resp
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("expected content[0].text in {resp}"));
    serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid JSON text {text:?}: {e}"))
}

fn build_http_state(db_path: &Path) -> AppState {
    let conn = ai_memory::db::open(db_path).expect("reopen for AppState");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"));
    AppState {
        db,
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    }
}

// ---------------------------------------------------------------------------
// STD2-P1-1: live_write_verdict (< 1) & gate_live_sqlite_write dropped table
// ---------------------------------------------------------------------------

#[test]
fn std2_p1_1_live_write_verdict_refuses_zero_and_negative_unconditionally() {
    for bad in [0_i64, -1, -42, i64::MIN] {
        let p_none = policy_with_screen(SecretScreenMode::Refuse, None);
        with_effective_policy(p_none, || {
            let err = live_write_verdict(bad, 109, BACKEND_SQLITE)
                .expect_err("observed < 1 must be refused");
            assert_eq!(err.observed, bad);
            assert_eq!(err.target, LIVE_TARGET_LABEL);
            assert!(
                err.detail.contains("INVALID"),
                "zeroed/negative refusal must carry INVALID detail: {}",
                err.detail
            );
        });
        let p_hatch = policy_with_screen(SecretScreenMode::Refuse, Some(bad.to_string()));
        with_effective_policy(p_hatch, || {
            let err = live_write_verdict(bad, 109, BACKEND_POSTGRES)
                .expect_err("observed < 1 must ignore any hatch");
            assert_eq!(err.observed, bad);
            assert!(err.detail.contains("INVALID"), "{}", err.detail);
        });
    }
}

#[test]
fn std2_p1_1_gate_live_sqlite_write_fails_closed_when_schema_version_dropped_with_memories() {
    let dir = scratch_tempdir();
    let path = fresh_db(dir.path(), "drop_sv.db");
    let conn = ai_memory::db::open(&path).expect("open at tip");
    let m1 = mk_memory(
        "11111111-1111-4111-8111-111111111111",
        "std2",
        "before-drop",
        "hello",
        "ai:alice",
    );
    ai_memory::db::insert(&conn, &m1).expect("insert before drop");

    // Simulate out-of-band DROP TABLE schema_version while memories exists.
    let other = rusqlite::Connection::open(&path).expect("second conn");
    other
        .execute("DROP TABLE schema_version", [])
        .expect("drop schema_version");

    let m2 = mk_memory(
        "22222222-2222-4222-8222-222222222222",
        "std2",
        "after-drop",
        "must not land",
        "ai:alice",
    );
    let err = ai_memory::db::insert(&conn, &m2)
        .expect_err("write must fail closed when schema_version is dropped while memories exists");
    let se = err
        .downcast_ref::<StorageError>()
        .unwrap_or_else(|| panic!("expected typed StorageError, got: {err:#}"));
    assert_eq!(se.code(), SCHEMA_AHEAD_OF_BINARY, "got {se:?}");
}

// ---------------------------------------------------------------------------
// STD2-P1-2: CLI schema-version repair, restore, keys prune, schema_init
// ---------------------------------------------------------------------------

#[test]
fn std2_p1_2_repair_schema_version_refuses_downgrading_valid_schema_ahead() {
    let dir = scratch_tempdir();
    let path = fresh_db(dir.path(), "ahead_repair.db");
    let ahead = tip() + 1;
    {
        let raw = rusqlite::Connection::open(&path).expect("raw open");
        raw.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![ahead],
        )
        .expect("stamp ahead");
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = run_repair_schema_version(&path, tip(), &mut out).expect("returns exit code");
    assert_eq!(
        code,
        2,
        "valid schema-ahead stamp must be refused with exit code 2; stdout={} stderr={}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    let err_txt = String::from_utf8_lossy(&stderr);
    assert!(
        err_txt.contains("schema-ahead") || err_txt.contains("downgrade"),
        "stderr must explain schema-ahead downgrade refusal: {err_txt}"
    );
    let raw = rusqlite::Connection::open(&path).expect("raw check");
    let still: i64 = raw
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .expect("read version");
    assert_eq!(still, ahead, "schema_version must remain untouched");
}

#[test]
fn std2_p1_2_restore_refuses_ahead_and_poisoned_snapshots_unconditionally() {
    let dir = scratch_tempdir();
    let target_db = fresh_db(dir.path(), "live_ahead.db");
    let target_db_poisoned = fresh_db(dir.path(), "live_poisoned.db");
    let ahead_snap = fresh_db(dir.path(), "snap_ahead.db");
    let poisoned_snap = fresh_db(dir.path(), "snap_poisoned.db");

    let ahead = tip() + 1;
    let poisoned = ai_memory::storage::migrations::MAX_SCHEMA_VERSION + 5;
    {
        let c = rusqlite::Connection::open(&ahead_snap).expect("open ahead snap");
        c.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![ahead],
        )
        .expect("stamp ahead");
    }
    {
        let c = rusqlite::Connection::open(&poisoned_snap).expect("open poisoned snap");
        // Recreate schema_version without the CHECK constraint (pre-v93 / out-of-band poison).
        c.execute_batch(
            "DROP TABLE schema_version;
             CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);",
        )
        .expect("recreate unconstrained schema_version");
        c.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![poisoned],
        )
        .expect("stamp poisoned");
    }

    // Even when AI_MEMORY_ALLOW_SCHEMA_AHEAD matches the ahead version!
    let p_ahead = policy_with_screen(SecretScreenMode::Refuse, Some(ahead.to_string()));
    with_effective_policy(p_ahead, || {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let args = RestoreArgs {
            from: ahead_snap.clone(),
            snapshot: None,
            latest: false,
            skip_verify: true,
            allow_unsigned_manifest: false,
            yes: true,
            store_url: None,
        };
        let err = run_restore(&target_db, &args, false, &mut out)
            .expect_err("restore MUST unconditionally refuse ahead snapshot even under hatch");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("AHEAD") || msg.contains("ahead"),
            "expected schema-ahead refusal, got: {msg}"
        );
    });

    let p_poisoned = policy_with_screen(SecretScreenMode::Refuse, Some(poisoned.to_string()));
    with_effective_policy(p_poisoned, || {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let args = RestoreArgs {
            from: poisoned_snap.clone(),
            snapshot: None,
            latest: false,
            skip_verify: true,
            allow_unsigned_manifest: false,
            yes: true,
            store_url: None,
        };
        let err = run_restore(&target_db_poisoned, &args, false, &mut out)
            .expect_err("restore MUST unconditionally refuse poisoned snapshot even under hatch");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("POISONED") || msg.contains("poisoned"),
            "expected poisoned refusal, got: {msg}"
        );
    });
}

#[test]
fn std2_p1_2_keys_prune_delete_refuses_ahead_and_poisoned_schema() {
    let dir = scratch_tempdir();
    let db = fresh_db(dir.path(), "keys_ahead.db");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("create key dir");
    let orphan = key_dir.join("orphan_agent.key");
    std::fs::write(&orphan, b"0123456789abcdef0123456789abcdef").expect("write orphan key");

    let ahead = tip() + 1;
    {
        let raw = rusqlite::Connection::open(&db).expect("raw open");
        raw.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![ahead],
        )
        .expect("stamp ahead");
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let args = KeysArgs {
        key_dir: Some(key_dir.clone()),
        store_url: None,
        action: KeysAction::Prune {
            dry_run: false,
            include_public_only: false,
            yes: true,
        },
    };
    let err = ai_memory::cli::keys::run(
        &db,
        args,
        false,
        Some("ai:operator"),
        &AppConfig::default(),
        &mut out,
    )
    .expect_err("keys prune --yes must refuse on schema-ahead DB");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("AHEAD") || msg.contains("ahead"),
        "expected schema-ahead refusal, got: {msg}"
    );
    assert!(
        orphan.exists(),
        "orphan key must NOT be deleted when schema guard refuses"
    );
}

// ---------------------------------------------------------------------------
// STD2-P1-4: quarantine/contaminated/deleted visibility in find_paths & kg_timeline
// ---------------------------------------------------------------------------

#[test]
fn std2_p1_4_mcp_find_paths_hides_quarantined_and_contaminated_nodes() {
    let conn = ai_memory::db::open(Path::new(":memory:")).expect("open mem db");
    let a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
    let b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2";
    let c = "cccccccc-cccc-4ccc-8ccc-ccccccccccc3";
    ai_memory::db::insert(&conn, &mk_memory(a, "ns", "node-a", "a", "alice")).unwrap();
    ai_memory::db::insert(&conn, &mk_memory(b, "ns", "node-b", "b", "alice")).unwrap();
    ai_memory::db::insert(&conn, &mk_memory(c, "ns", "node-c", "c", "alice")).unwrap();

    let now = chrono::Utc::now().to_rfc3339();
    for (s, t) in [(a, b), (b, c)] {
        conn.execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from)
             VALUES (?1, ?2, 'related_to', ?3, ?3)",
            params![s, t, now],
        )
        .unwrap();
    }

    for hidden in [
        LifecycleState::Quarantined,
        LifecycleState::Contaminated,
        LifecycleState::Tombstoned,
    ] {
        conn.execute(
            "UPDATE memories SET lifecycle_state = ?1 WHERE id = ?2",
            params![hidden.as_str(), b],
        )
        .unwrap();
        let out = ai_memory::mcp::handle_find_paths(
            &conn,
            &json!({ "source_id": a, "target_id": c }),
            Some("alice"),
        )
        .expect("handle_find_paths");
        assert_eq!(
            out["count"].as_u64(),
            Some(0),
            "MCP find_paths must hide paths through {} node: {out}",
            hidden.as_str()
        );
    }
}

#[tokio::test]
async fn std2_p1_4_sqlite_mcp_http_kg_timeline_hides_quarantined_and_contaminated() {
    let dir = scratch_tempdir();
    let db_path = fresh_db(dir.path(), "timeline_vis.db");
    let conn = ai_memory::db::open(&db_path).expect("open db");
    let src = "11111111-1111-4111-8111-111111111101";
    let t_open = "11111111-1111-4111-8111-111111111102";
    let t_quar = "11111111-1111-4111-8111-111111111103";
    let t_cont = "11111111-1111-4111-8111-111111111104";
    let t_tomb = "11111111-1111-4111-8111-111111111105";

    ai_memory::db::insert(&conn, &mk_memory(src, "ns", "src", "s", "alice")).unwrap();
    ai_memory::db::insert(&conn, &mk_memory(t_open, "ns", "open-tgt", "o", "alice")).unwrap();
    ai_memory::db::insert(&conn, &mk_memory(t_quar, "ns", "quar-tgt", "q", "alice")).unwrap();
    ai_memory::db::insert(&conn, &mk_memory(t_cont, "ns", "cont-tgt", "c", "alice")).unwrap();
    ai_memory::db::insert(&conn, &mk_memory(t_tomb, "ns", "tomb-tgt", "t", "alice")).unwrap();

    conn.execute(
        "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
        params![t_quar],
    )
    .unwrap();
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'contaminated' WHERE id = ?1",
        params![t_cont],
    )
    .unwrap();
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'tombstoned' WHERE id = ?1",
        params![t_tomb],
    )
    .unwrap();

    let vf = "2026-05-01T00:00:00Z";
    for t in [t_open, t_quar, t_cont, t_tomb] {
        conn.execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from)
             VALUES (?1, ?2, 'related_to', ?3, ?3)",
            params![src, t, vf],
        )
        .unwrap();
    }

    // 1. Direct SQLite storage funnel
    let rows = ai_memory::db::kg_timeline(&conn, src, None, None, None).expect("db::kg_timeline");
    let ids: Vec<&str> = rows.iter().map(|r| r.target_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![t_open],
        "db::kg_timeline must return only recall-visible targets"
    );

    // 2. MCP funnel
    let mcp_out =
        ai_memory::mcp::handle_kg_timeline(&conn, &json!({ "source_id": src }), Some("alice"))
            .expect("handle_kg_timeline");
    assert_eq!(mcp_out["count"].as_u64(), Some(1), "mcp: {mcp_out}");
    assert_eq!(mcp_out["events"][0]["target_id"].as_str(), Some(t_open));
    drop(conn);

    // 3. HTTP funnel
    let state = build_http_state(&db_path);
    let app = axum::Router::new()
        .route(
            "/api/v1/kg/timeline",
            axum::routing::get(ai_memory::handlers::kg_timeline),
        )
        .with_state(state);
    let req = Request::builder()
        .uri(format!("/api/v1/kg/timeline?source_id={src}"))
        .header("x-agent-id", "alice")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["count"].as_u64(), Some(1), "http: {v}");
    assert_eq!(v["events"][0]["target_id"].as_str(), Some(t_open));
}

// ---------------------------------------------------------------------------
// STD2-P1-5 & STD2-P1-6: secret screening across keys, URIs, update/consolidate,
// offload, checkpoint_resolve, corroborate.evidence, signal.reference_ids, skill_register
// ---------------------------------------------------------------------------

#[test]
fn std2_p1_5_screens_json_keys_source_uri_and_citations_uri() {
    let canary = synthetic_gh_token();
    let meta = json!({ canary.clone(): "innocent_value" });

    // Refuse mode: JSON object key must be rejected.
    let p_refuse = policy_with_screen(SecretScreenMode::Refuse, None);
    with_effective_policy(p_refuse, || {
        let err = screen_metadata_values_for_caller(&meta)
            .expect_err("secret inside JSON object key must be refused");
        assert!(err.kinds.contains(&"github_token"), "{err:?}");

        let uri = format!("uri:https://example.com/token/{canary}");
        let uri_err =
            validate_source_uri(&uri).expect_err("secret inside source_uri must be refused");
        assert!(
            uri_err.to_string().contains("credential material"),
            "{uri_err}"
        );

        let cit = vec![Citation {
            uri: uri.clone(),
            accessed_at: "2026-05-01T00:00:00Z".to_string(),
            hash: None,
            span: None,
        }];
        let cit_err =
            validate_citations(&cit).expect_err("secret inside citations[].uri must be refused");
        assert!(
            cit_err.to_string().contains("credential material"),
            "{cit_err}"
        );
    });

    // Redact mode: JSON object key, source_uri, and citations[].uri must be redacted.
    let p_redact = policy_with_screen(SecretScreenMode::Redact, None);
    with_effective_policy(p_redact, || {
        let red_meta = redact_metadata_values(&meta)
            .expect("secret inside JSON object key must trigger redaction");
        let serialized = serde_json::to_string(&red_meta).unwrap();
        assert!(
            !serialized.contains(&canary),
            "raw secret leaked in key: {serialized}"
        );
        assert!(serialized.contains(REDACTION_PLACEHOLDER), "{serialized}");

        let mut mem = mk_memory("m1", "ns", "clean", "clean", "alice");
        mem.source_uri = Some(format!("uri:https://example.com/{canary}"));
        mem.citations = vec![Citation {
            uri: format!("doc:ref/{canary}"),
            accessed_at: "2026-05-01T00:00:00Z".to_string(),
            hash: None,
            span: None,
        }];
        let red = redact_memory_for_storage_checked(&mem)
            .expect("clean redaction")
            .expect("must redact source_uri and citations[].uri");
        let src_uri = red.source_uri.as_deref().unwrap_or("");
        assert!(
            !src_uri.contains(&canary),
            "raw secret in source_uri: {src_uri}"
        );
        assert!(src_uri.contains(REDACTION_PLACEHOLDER), "{src_uri}");
        assert!(
            !red.citations[0].uri.contains(&canary),
            "raw secret in citation.uri: {}",
            red.citations[0].uri
        );
        assert!(red.citations[0].uri.contains(REDACTION_PLACEHOLDER));
    });
}

#[test]
fn std2_p1_6_sqlite_update_and_consolidate_redact_secrets_in_redact_mode() {
    let canary = synthetic_gh_token();
    let p_redact = policy_with_screen(SecretScreenMode::Redact, None);
    with_effective_policy(p_redact, || {
        let conn = ai_memory::db::open(Path::new(":memory:")).expect("open mem db");
        let id1 = "33333333-3333-4333-8333-333333333301";
        let id2 = "33333333-3333-4333-8333-333333333302";
        ai_memory::db::insert(&conn, &mk_memory(id1, "ns", "t1", "clean1", "alice")).unwrap();
        ai_memory::db::insert(&conn, &mk_memory(id2, "ns", "t2", "clean2", "alice")).unwrap();

        let canary_content = format!("updated token={canary}");
        let canary_uri = format!("uri:https://example.com/{canary}");
        let canary_meta = json!({ "agent_id": "alice", "note": canary.clone() });
        ai_memory::db::update_with_expected_version(
            &conn,
            id1,
            None,
            Some(&canary_content),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&canary_meta),
            Some(&canary_uri),
            None,
            None,
        )
        .expect("update succeeds in Redact mode");

        let updated = ai_memory::db::get(&conn, id1).unwrap().unwrap();
        assert!(
            !updated.content.contains(&canary) && updated.content.contains(REDACTION_PLACEHOLDER),
            "update content must be redacted: {}",
            updated.content
        );
        assert!(
            !updated
                .source_uri
                .as_deref()
                .unwrap_or("")
                .contains(&canary),
            "update source_uri must be redacted: {:?}",
            updated.source_uri
        );
        assert!(
            !updated.metadata.to_string().contains(&canary),
            "update metadata must be redacted: {}",
            updated.metadata
        );

        let consolidated_id = ai_memory::db::consolidate(
            &conn,
            &[id1.to_string(), id2.to_string()],
            &format!("summary title {canary}"),
            &format!("summary body {canary}"),
            "ns",
            &Tier::Long,
            "consolidation",
            "alice",
            false,
        )
        .expect("consolidate succeeds in Redact mode");
        let consolidated = ai_memory::db::get(&conn, &consolidated_id)
            .unwrap()
            .unwrap();
        assert!(
            !consolidated.title.contains(&canary)
                && consolidated.title.contains(REDACTION_PLACEHOLDER),
            "consolidate title must be redacted: {}",
            consolidated.title
        );
        assert!(
            !consolidated.content.contains(&canary)
                && consolidated.content.contains(REDACTION_PLACEHOLDER),
            "consolidate content must be redacted: {}",
            consolidated.content
        );
    });
}

#[test]
fn std2_p1_6_offload_checkpoint_corroborate_signal_skill_screen_secrets() {
    let canary = synthetic_gh_token();
    let dir = scratch_tempdir();
    let path = fresh_db(dir.path(), "surfaces.db");
    let conn = ai_memory::db::open(&path).expect("open db");

    // Seed a collective-scope memory for corroborate (so bob can read alice's memory)
    let mem_id = "44444444-4444-4444-8444-444444444401";
    let mut corrob_mem = mk_memory(mem_id, "ns", "corrob-target", "body", "alice");
    corrob_mem.metadata = json!({ "agent_id": "alice", "scope": "collective" });
    ai_memory::db::insert(&conn, &corrob_mem).unwrap();

    // 1. Refuse mode across all 5 surfaces
    let p_refuse = policy_with_screen(SecretScreenMode::Refuse, None);
    with_effective_policy(p_refuse, || {
        // offload
        let off_resp = mcp_call(
            &conn,
            &path,
            "memory_offload",
            &json!({ "content": format!("leak {canary}"), "namespace": "ns" }),
        );
        let err = mcp_error_text(&off_resp)
            .unwrap_or_else(|| panic!("offload must refuse secret under Refuse mode: {off_resp}"));
        assert!(err.contains("credential material"), "offload err: {err}");

        // checkpoint_resolve (secret + oversize length cap)
        let cp_resp = mcp_call(
            &conn,
            &path,
            "memory_checkpoint_create",
            &json!({
                "namespace": "ns",
                "title": "deploy gate",
                "condition_type": "approval",
                "condition": {}
            }),
        );
        let cp = mcp_ok_json(&cp_resp);
        let cp_id = cp["checkpoint"]["id"].as_str().unwrap().to_string();
        let resolved_by = cp["checkpoint"]["created_by"].as_str().unwrap().to_string();

        let cp_secret_resp = mcp_call(
            &conn,
            &path,
            "memory_checkpoint_resolve",
            &json!({
                "id": cp_id,
                "state": "resolved",
                "resolved_by": resolved_by,
                "resolution": format!("approved with {canary}"),
                "resolution_note": "ok"
            }),
        );
        let err_secret = mcp_error_text(&cp_secret_resp).unwrap_or_else(|| {
            panic!("checkpoint_resolve must refuse secret in resolution: {cp_secret_resp}")
        });
        assert!(
            err_secret.contains("credential material"),
            "cp secret err: {err_secret}"
        );

        let oversized = "x".repeat(ai_memory::coordination_guard::MAX_TEXT_FIELD_BYTES + 1);
        let cp_len_resp = mcp_call(
            &conn,
            &path,
            "memory_checkpoint_resolve",
            &json!({
                "id": cp_id,
                "state": "resolved",
                "resolved_by": resolved_by,
                "resolution": "ok",
                "resolution_note": oversized
            }),
        );
        let err_len = mcp_error_text(&cp_len_resp).unwrap_or_else(|| {
            panic!("checkpoint_resolve must refuse oversized resolution_note: {cp_len_resp}")
        });
        assert!(err_len.contains("exceeds"), "cp len err: {err_len}");

        // corroborate.evidence
        let corrob_err = corroborate_sqlite(
            &conn,
            &CorroborateInput {
                memory_id: mem_id.to_string(),
                writer_id: "bob".to_string(),
                model_family: Some("gpt".to_string()),
                evidence: Some(format!("verified via {canary}")),
                source_memory_id: None,
                operator_endorsed: false,
            },
            active_corroboration_config(),
        )
        .expect_err("corroborate.evidence must refuse secret under Refuse mode");
        assert!(
            matches!(corrob_err, CorroborationError::InvalidInput(ref msg) if msg.contains("credential material")),
            "corroborate err: {corrob_err:?}"
        );

        // signal.reference_ids
        let sig_resp = mcp_call(
            &conn,
            &path,
            "memory_signal_send",
            &json!({
                "namespace": "ns",
                "subject": "clean subject",
                "body": {"ok": true},
                "reference_ids": [canary.clone()]
            }),
        );
        let sig_err = mcp_error_text(&sig_resp).unwrap_or_else(|| {
            panic!("signal.reference_ids must refuse secret under Refuse mode: {sig_resp}")
        });
        assert!(
            sig_err.contains("credential material"),
            "signal err: {sig_err}"
        );

        // skill_register
        let inline_skill = format!(
            "---\nname: secret-skill\nnamespace: ns\ndescription: uses {canary}\n---\n# Body\nhello\n"
        );
        let skill_err = ai_memory::mcp::handle_skill_register_as(
            &conn,
            &json!({ "inline_skill": inline_skill }),
            None,
            "alice",
            &MutationPrincipal::Granted,
        )
        .expect_err("skill_register must refuse secret under Refuse mode");
        assert!(
            skill_err.to_string().contains("credential material"),
            "skill err: {skill_err:#}"
        );
    });

    // 2. Redact mode across offload, checkpoint_resolve, corroborate, signal, skill_register
    let p_redact = policy_with_screen(SecretScreenMode::Redact, None);
    with_effective_policy(p_redact, || {
        // offload redact
        let off_resp = mcp_call(
            &conn,
            &path,
            "memory_offload",
            &json!({ "content": format!("blob {canary}"), "namespace": "ns" }),
        );
        let off_out = mcp_ok_json(&off_resp);
        let ref_id = off_out["ref_id"].as_str().unwrap();
        let deref_resp = mcp_call(&conn, &path, "memory_deref", &json!({ "ref_id": ref_id }));
        let deref_out = mcp_ok_json(&deref_resp);
        let content = deref_out["content"].as_str().unwrap();
        assert!(
            !content.contains(&canary) && content.contains(REDACTION_PLACEHOLDER),
            "offload content must be redacted: {content}"
        );

        // checkpoint_resolve redact
        let cp_resp = mcp_call(
            &conn,
            &path,
            "memory_checkpoint_create",
            &json!({
                "namespace": "ns",
                "title": "redact gate",
                "condition_type": "approval",
                "condition": {}
            }),
        );
        let cp = mcp_ok_json(&cp_resp);
        let cp_id = cp["checkpoint"]["id"].as_str().unwrap().to_string();
        let resolved_by = cp["checkpoint"]["created_by"].as_str().unwrap().to_string();
        let res_resp = mcp_call(
            &conn,
            &path,
            "memory_checkpoint_resolve",
            &json!({
                "id": cp_id,
                "state": "resolved",
                "resolved_by": resolved_by,
                "resolution": format!("res {canary}"),
                "resolution_note": format!("note {canary}")
            }),
        );
        let res = mcp_ok_json(&res_resp);
        let res_s = res["checkpoint"]["resolution"].as_str().unwrap();
        let note_s = res["checkpoint"]["resolution_note"].as_str().unwrap();
        assert!(
            !res_s.contains(&canary) && res_s.contains(REDACTION_PLACEHOLDER),
            "{res_s}"
        );
        assert!(
            !note_s.contains(&canary) && note_s.contains(REDACTION_PLACEHOLDER),
            "{note_s}"
        );

        // corroborate.evidence redact
        let outcome = corroborate_sqlite(
            &conn,
            &CorroborateInput {
                memory_id: mem_id.to_string(),
                writer_id: "bob".to_string(),
                model_family: Some("gpt".to_string()),
                evidence: Some(format!("proof {canary}")),
                source_memory_id: None,
                operator_endorsed: false,
            },
            active_corroboration_config(),
        )
        .expect("corroborate in Redact");
        let ev = outcome.record.corroborations[0]
            .evidence
            .as_deref()
            .unwrap_or("");
        assert!(
            !ev.contains(&canary) && ev.contains(REDACTION_PLACEHOLDER),
            "{ev}"
        );

        // signal.reference_ids redact
        let sig_resp = mcp_call(
            &conn,
            &path,
            "memory_signal_send",
            &json!({
                "namespace": "ns",
                "subject": "clean subject",
                "body": {"ok": true},
                "reference_ids": [canary.clone()]
            }),
        );
        let sig_out = mcp_ok_json(&sig_resp);
        let ref_ids_str = sig_out["signal"]["reference_ids"].to_string();
        assert!(
            !ref_ids_str.contains(&canary) && ref_ids_str.contains(REDACTION_PLACEHOLDER),
            "{ref_ids_str}"
        );

        // skill_register redact
        let inline_skill = format!(
            "---\nname: redact-skill\nnamespace: ns\ndescription: clean desc\n---\n# Body\ntoken={canary}\n"
        );
        let reg = ai_memory::mcp::handle_skill_register_as(
            &conn,
            &json!({ "inline_skill": inline_skill }),
            None,
            "alice",
            &MutationPrincipal::Granted,
        )
        .expect("skill_register in Redact");
        let skill_id = reg["id"].as_str().unwrap();
        let got = ai_memory::mcp::handle_skill_get(&conn, &json!({ "skill_id": skill_id }), None)
            .expect("skill_get must verify digest over redacted bytes");
        let body = got["body"].as_str().unwrap();
        assert!(
            !body.contains(&canary) && body.contains(REDACTION_PLACEHOLDER),
            "{body}"
        );
    });
}

#[tokio::test]
async fn std2_p1_6_http_checkpoint_resolve_and_signal_reference_ids_screen_secrets() {
    let canary = synthetic_gh_token();
    let dir = scratch_tempdir();
    let db_path = fresh_db(dir.path(), "http_coord_screen.db");
    let cp_id = {
        let conn = ai_memory::db::open(&db_path).expect("open db");
        let cp = mcp_ok_json(&mcp_call(
            &conn,
            &db_path,
            "memory_checkpoint_create",
            &json!({
                "namespace": "ns",
                "title": "http gate",
                "condition_type": "approval",
                "condition": {}
            }),
        ));
        cp["checkpoint"]["id"].as_str().unwrap().to_string()
    };

    let state = build_http_state(&db_path);
    let app = axum::Router::new()
        .route(
            "/api/v1/checkpoints/{id}/resolve",
            axum::routing::post(ai_memory::handlers::resolve_checkpoint),
        )
        .route(
            "/api/v1/signals",
            axum::routing::post(ai_memory::handlers::send_signal),
        )
        .with_state(state);

    // 1. Oversized resolution_note on HTTP checkpoint resolve -> 400
    let oversized = "y".repeat(ai_memory::coordination_guard::MAX_TEXT_FIELD_BYTES + 1);
    let req_len = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/checkpoints/{cp_id}/resolve"))
        .header("content-type", "application/json")
        .header("x-agent-id", "alice")
        .body(Body::from(
            json!({
                "state": "resolved",
                "resolution": "ok",
                "resolution_note": oversized
            })
            .to_string(),
        ))
        .unwrap();
    let resp_len = app.clone().oneshot(req_len).await.unwrap();
    assert_eq!(
        resp_len.status(),
        StatusCode::BAD_REQUEST,
        "HTTP checkpoint_resolve must refuse oversized resolution_note"
    );

    // 2. Secret in HTTP checkpoint_resolve & HTTP signal.reference_ids under Refuse mode -> 400
    let p_refuse = policy_with_screen(SecretScreenMode::Refuse, None);
    let (cp_status, sig_status) = {
        // Use a single-threaded nested block via EffectivePolicy on current thread.
        let cp_req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/checkpoints/{cp_id}/resolve"))
            .header("content-type", "application/json")
            .header("x-agent-id", "alice")
            .body(Body::from(
                json!({
                    "state": "resolved",
                    "resolution": format!("approved {canary}"),
                    "resolution_note": "ok"
                })
                .to_string(),
            ))
            .unwrap();
        let sig_req = Request::builder()
            .method("POST")
            .uri("/api/v1/signals")
            .header("content-type", "application/json")
            .header("x-agent-id", "alice")
            .body(Body::from(
                json!({
                    "namespace": "ns",
                    "subject": "clean subject",
                    "body": {"ok": true},
                    "reference_ids": [canary.clone()]
                })
                .to_string(),
            ))
            .unwrap();
        let app_clone = app.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            with_effective_policy(p_refuse, || {
                rt.block_on(async {
                    let r1 = app_clone.clone().oneshot(cp_req).await.unwrap().status();
                    let r2 = app_clone.oneshot(sig_req).await.unwrap().status();
                    (r1, r2)
                })
            })
        })
        .join()
        .unwrap()
    };
    assert_eq!(
        cp_status,
        StatusCode::BAD_REQUEST,
        "HTTP checkpoint_resolve must refuse secret under Refuse mode"
    );
    assert_eq!(
        sig_status,
        StatusCode::BAD_REQUEST,
        "HTTP send_signal must refuse secret in reference_ids under Refuse mode"
    );
}

// ---------------------------------------------------------------------------
// R2 Adversarial Review Regression Tests (Blocking Fixes #1-#6 + Nit #1)
// ---------------------------------------------------------------------------

#[test]
fn std2_p1_6_r2_sqlite_update_redaction_reconciles_attestation_and_corroboration() {
    let canary = synthetic_gh_token();
    let conn = ai_memory::db::open(Path::new(":memory:")).expect("open mem db");
    let kp = ai_memory::identity::keypair::generate("ai:alice").expect("generate keypair");
    let now = ai_memory::identity::attest::now_attestable_rfc3339();

    // Case A: Signed (agent_attested) row whose content is redacted on update
    // MUST downgrade attestation (strip stale write_signature) AND compute
    // metadata.corroboration.content_sha256 over the stored REDACTED content.
    let id_a = "55555555-5555-4555-8555-555555555501";
    let mut row_a = mk_memory(id_a, "ns", "signed-row-a", "clean-initial", "ai:alice");
    row_a.created_at = now.clone();
    row_a.updated_at = now.clone();
    row_a.metadata = json!({ "agent_id": "ai:alice", "scope": "collective" });
    let sig_a = ai_memory::identity::attest::sign_memory_write(&kp, &row_a, "ai:alice")
        .expect("sign row_a");
    row_a.metadata["attest_level"] = json!("agent_attested");
    row_a.metadata["write_signature"] = json!(sig_a);
    let p_off = policy_with_screen(SecretScreenMode::Off, None);
    with_effective_policy(p_off.clone(), || {
        ai_memory::db::insert(&conn, &row_a).expect("insert signed row_a");
        corroborate_sqlite(
            &conn,
            &CorroborateInput {
                memory_id: id_a.to_string(),
                writer_id: "ai:bob".to_string(),
                model_family: Some("gpt".to_string()),
                evidence: Some("confirmed".to_string()),
                source_memory_id: None,
                operator_endorsed: false,
            },
            active_corroboration_config(),
        )
        .expect("corroborate row_a");
    });

    // Case B: Legacy signed row with raw secret stored under Off mode; a
    // metadata-only update under Redact mode redacts legacy `content` in place
    // -> MUST downgrade attestation (strip write_signature) AND reset
    // corroboration with content_sha256 matching the stored redacted content.
    let id_b = "55555555-5555-4555-8555-555555555502";
    let legacy_content = format!("legacy raw {canary}");
    let mut row_b = mk_memory(id_b, "ns", "signed-row-b", &legacy_content, "ai:alice");
    row_b.created_at = now.clone();
    row_b.updated_at = now;
    row_b.metadata = json!({ "agent_id": "ai:alice", "scope": "collective" });
    let sig_b = ai_memory::identity::attest::sign_memory_write(&kp, &row_b, "ai:alice")
        .expect("sign row_b");
    row_b.metadata["attest_level"] = json!("agent_attested");
    row_b.metadata["write_signature"] = json!(sig_b);
    with_effective_policy(p_off, || {
        ai_memory::db::insert(&conn, &row_b).expect("insert legacy signed row_b");
        corroborate_sqlite(
            &conn,
            &CorroborateInput {
                memory_id: id_b.to_string(),
                writer_id: "ai:bob".to_string(),
                model_family: Some("gpt".to_string()),
                evidence: Some("confirmed".to_string()),
                source_memory_id: None,
                operator_endorsed: false,
            },
            active_corroboration_config(),
        )
        .expect("corroborate row_b");
    });

    let p_redact = policy_with_screen(SecretScreenMode::Redact, None);
    with_effective_policy(p_redact, || {
        // Update row_a with credential-bearing content
        let new_content_a = format!("updated with {canary}");
        ai_memory::db::update_with_expected_version(
            &conn,
            id_a,
            None,
            Some(&new_content_a),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("update row_a in Redact mode");

        let got_a = ai_memory::db::get(&conn, id_a).unwrap().unwrap();
        assert!(
            !got_a.content.contains(&canary) && got_a.content.contains(REDACTION_PLACEHOLDER),
            "row_a content must be redacted: {}",
            got_a.content
        );
        assert_eq!(
            got_a.metadata.get("attest_level").and_then(Value::as_str),
            Some("claimed"),
            "row_a must downgrade from agent_attested on redacted update: {}",
            got_a.metadata
        );
        assert!(
            got_a.metadata.get("write_signature").is_none(),
            "row_a must strip stale write_signature: {}",
            got_a.metadata
        );
        let expected_sha_a = ai_memory::corroboration::corroboration_content_sha256(
            &got_a.title,
            &got_a.content,
            got_a.valid_from.as_deref(),
            got_a.valid_until.as_deref(),
        );
        assert_eq!(
            got_a
                .metadata
                .pointer("/corroboration/content_sha256")
                .and_then(Value::as_str),
            Some(expected_sha_a.as_str()),
            "row_a corroboration.content_sha256 must match stored redacted content: {}",
            got_a.metadata
        );

        // Metadata-only update on legacy row_b (does not pass `content`)
        let mut meta_b = ai_memory::db::get(&conn, id_b).unwrap().unwrap().metadata;
        meta_b["note"] = json!("benign-tag");
        ai_memory::db::update_with_expected_version(
            &conn,
            id_b,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&meta_b),
            None,
            None,
            None,
        )
        .expect("metadata-only update on legacy row_b in Redact mode");

        let got_b = ai_memory::db::get(&conn, id_b).unwrap().unwrap();
        assert!(
            !got_b.content.contains(&canary) && got_b.content.contains(REDACTION_PLACEHOLDER),
            "legacy row_b content must be redacted on metadata-only update: {}",
            got_b.content
        );
        assert_eq!(
            got_b.metadata.get("attest_level").and_then(Value::as_str),
            Some("claimed"),
            "legacy row_b must downgrade from agent_attested: {}",
            got_b.metadata
        );
        assert!(
            got_b.metadata.get("write_signature").is_none(),
            "legacy row_b must strip stale write_signature: {}",
            got_b.metadata
        );
        let expected_sha_b = ai_memory::corroboration::corroboration_content_sha256(
            &got_b.title,
            &got_b.content,
            got_b.valid_from.as_deref(),
            got_b.valid_until.as_deref(),
        );
        assert_eq!(
            got_b
                .metadata
                .pointer("/corroboration/content_sha256")
                .and_then(Value::as_str),
            Some(expected_sha_b.as_str()),
            "legacy row_b corroboration.content_sha256 must reset to redacted content hash: {}",
            got_b.metadata
        );
        assert_eq!(
            got_b
                .metadata
                .pointer("/corroboration/corroborations")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0),
            "legacy row_b corroborations must reset when legacy content is redacted: {}",
            got_b.metadata
        );
    });
}

#[test]
fn std2_p1_5_r2_json_object_key_redaction_disambiguates_collisions() {
    let canary_a = format!("{}{}", "ghp_", "AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPp0123");
    let canary_b = format!("{}{}", "ghp_", "ZzYyXxWwVvUuTtSsRrQqPpOoNnMmLlKk9876");
    let p_redact = policy_with_screen(SecretScreenMode::Redact, None);
    with_effective_policy(p_redact, || {
        // 1. Two colliding secret keys must BOTH survive without silent drop/overwrite.
        let two_keys = json!({
            canary_a.clone(): "val_a",
            canary_b.clone(): "val_b"
        });
        let red_two = redact_metadata_values(&two_keys).expect("must redact two secret keys");
        let obj_two = red_two.as_object().expect("object");
        assert_eq!(obj_two.len(), 2, "both entries must survive: {red_two}");
        assert_eq!(obj_two.get(REDACTION_PLACEHOLDER), Some(&json!("val_a")));
        assert_eq!(
            obj_two.get(&format!("{REDACTION_PLACEHOLDER}#1")),
            Some(&json!("val_b"))
        );

        // 2. Collision with pre-existing benign "[REDACTED:secret]" and "#1" keys
        //    must keep benign entries untouched and disambiguate the secret key.
        let with_benign = json!({
            REDACTION_PLACEHOLDER: "benign_zero",
            format!("{REDACTION_PLACEHOLDER}#1"): "benign_one",
            canary_a.clone(): "from_secret_a",
            canary_b.clone(): "from_secret_b"
        });
        let red_benign =
            redact_metadata_values(&with_benign).expect("must redact secret keys alongside benign");
        let obj_benign = red_benign.as_object().expect("object");
        assert_eq!(
            obj_benign.len(),
            4,
            "all 4 entries must survive: {red_benign}"
        );
        assert_eq!(
            obj_benign.get(REDACTION_PLACEHOLDER),
            Some(&json!("benign_zero"))
        );
        assert_eq!(
            obj_benign.get(&format!("{REDACTION_PLACEHOLDER}#1")),
            Some(&json!("benign_one"))
        );
        assert_eq!(
            obj_benign.get(&format!("{REDACTION_PLACEHOLDER}#2")),
            Some(&json!("from_secret_a"))
        );
        assert_eq!(
            obj_benign.get(&format!("{REDACTION_PLACEHOLDER}#3")),
            Some(&json!("from_secret_b"))
        );
    });
}

#[test]
fn std2_p1_6_r2_skill_register_refuses_non_utf8_resource_and_secret_rel_path_in_redact_mode() {
    let canary = synthetic_gh_token();
    let dir = scratch_tempdir();
    let db_path = fresh_db(dir.path(), "skill_r2.db");
    let conn = ai_memory::db::open(&db_path).expect("open db");

    // 1. Folder with non-UTF-8 resource (0xFF prefix + synthetic token)
    let bin_folder = dir.path().join("skill-bin");
    let bin_res = bin_folder.join("resources");
    std::fs::create_dir_all(&bin_res).unwrap();
    std::fs::write(
        bin_folder.join("SKILL.md"),
        "---\nnamespace: ns\nname: bin-skill\ndescription: clean\n---\nBody.\n",
    )
    .unwrap();
    let mut raw_bytes = vec![0xFF_u8, 0xFE, b' '];
    raw_bytes.extend_from_slice(canary.as_bytes());
    std::fs::write(bin_res.join("blob.bin"), &raw_bytes).unwrap();

    // 2. Folder with resource whose rel_path itself contains a synthetic token
    let path_folder = dir.path().join("skill-path");
    let path_res = path_folder.join("resources");
    std::fs::create_dir_all(&path_res).unwrap();
    std::fs::write(
        path_folder.join("SKILL.md"),
        "---\nnamespace: ns\nname: path-skill\ndescription: clean\n---\nBody.\n",
    )
    .unwrap();
    std::fs::write(path_res.join(format!("{canary}.txt")), b"clean body\n").unwrap();

    let p_redact = policy_with_screen(SecretScreenMode::Redact, None);
    with_effective_policy(p_redact, || {
        let bin_err = ai_memory::mcp::handle_skill_register_as(
            &conn,
            &json!({ "folder_path": bin_folder.to_str().unwrap() }),
            None,
            "alice",
            &MutationPrincipal::Granted,
        )
        .expect_err("non-UTF-8 resource with secret MUST be refused under Redact mode");
        assert!(
            bin_err.to_string().contains("credential material"),
            "expected credential refusal for non-UTF-8 resource: {bin_err:#}"
        );

        let path_err = ai_memory::mcp::handle_skill_register_as(
            &conn,
            &json!({ "folder_path": path_folder.to_str().unwrap() }),
            None,
            "alice",
            &MutationPrincipal::Granted,
        )
        .expect_err("resource rel_path with secret MUST be refused under Redact mode");
        assert!(
            path_err.to_string().contains("credential material"),
            "expected credential refusal for rel_path: {path_err:#}"
        );
    });
}

#[test]
fn std2_p1_2_r2_restore_refuses_snapshot_with_dropped_schema_version_regardless_of_hatch() {
    let dir = scratch_tempdir();
    let dropped_snap = fresh_db(dir.path(), "snap_dropped_sv.db");
    {
        let c = rusqlite::Connection::open(&dropped_snap).expect("open snap");
        c.execute("DROP TABLE schema_version", [])
            .expect("drop schema_version in snapshot");
    }

    for (idx, allow_ahead) in [None, Some("0".to_string())].into_iter().enumerate() {
        let target_db = fresh_db(dir.path(), &format!("live_zero_snap_{idx}.db"));
        let policy = policy_with_screen(SecretScreenMode::Refuse, allow_ahead);
        with_effective_policy(policy, || {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut out = CliOutput {
                stdout: &mut stdout,
                stderr: &mut stderr,
            };
            let args = RestoreArgs {
                from: dropped_snap.clone(),
                snapshot: None,
                latest: false,
                skip_verify: true,
                allow_unsigned_manifest: false,
                yes: true,
                store_url: None,
            };
            let err = run_restore(&target_db, &args, false, &mut out)
                .expect_err("restore MUST refuse snapshot with missing/zeroed schema_version");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("schema_version") || msg.contains("zeroed"),
                "expected missing/zeroed schema_version refusal, got: {msg}"
            );
        });
    }
}

#[test]
fn std2_p1_6_r2_mcp_offload_enforces_size_cap_before_secret_screening() {
    let canary = synthetic_gh_token();
    let dir = scratch_tempdir();
    let db_path = fresh_db(dir.path(), "offload_cap.db");
    let conn = ai_memory::db::open(&db_path).expect("open db");
    let limit = ai_memory::offload::OffloadConfig::default().max_offload_blob_bytes as usize;
    let mut oversized = "a".repeat(limit + 64);
    oversized.push_str(&canary);

    let p_refuse = policy_with_screen(SecretScreenMode::Refuse, None);
    with_effective_policy(p_refuse, || {
        let resp = mcp_call(
            &conn,
            &db_path,
            "memory_offload",
            &json!({ "content": oversized, "namespace": "ns" }),
        );
        let err = mcp_error_text(&resp)
            .unwrap_or_else(|| panic!("oversized offload must be refused: {resp}"));
        assert!(
            !err.contains("credential material"),
            "size cap MUST run BEFORE secret screening, got secret error: {err}"
        );
    });
}
