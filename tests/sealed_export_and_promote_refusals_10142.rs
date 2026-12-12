// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.1 Patch 1 (#10142, #10178, #10182) — sealed-row export & skill-promote
//! refusals across MCP, SQLite HTTP, and store-backed (PG arm) HTTP surfaces.
//!
//! Universal invariant: no export, rendering, or skill-promotion funnel may
//! decrypt, emit, or materialize any row with `encrypted_envelope IS NOT NULL`
//! into an unsealed response or unsealed `skills`/`skill_resources` artifact.
//! Every visible sealed reflection or `reflects_on` source fails closed with
//! `SEALED_EXPORT_REFUSED` (HTTP `409 Conflict`, typed MCP error) while leaving
//! zero partial rows written and leaking zero plaintext; hidden sealed members
//! remain indistinguishable from absent/hidden plain rows.

use std::sync::Arc;

use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::db;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::test_agent_id::AgentIdOverride;
use ai_memory::models::{Memory, MemoryKind, Tier};
#[cfg(feature = "sal")]
use ai_memory::store::MemoryStore;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

const SEALED_NS_10142: &str = "sealed-refusal-10142";
const ALICE: &str = "ai:alice10142";
const BOB: &str = "ai:bob10142";
const ADMIN: &str = "ai:admin10142";

/// Plaintext canary encrypted inside every sealed test row. Must NEVER appear
/// in any HTTP response body, MCP error text, `skills` row, or `skill_resources` row.
const SEALED_CANARY: &str = "sealed-canary-plaintext-10142-do-not-leak-\u{1f512}";

const EXPORT_PATH: &str = "/api/v1/memory_export_reflection";

#[derive(Clone, Copy, Debug)]
enum Seen {
    ByAll,
    ByAliceOnly,
}

#[derive(Clone, Copy, Debug)]
struct MemberSpec {
    seen: Seen,
    sealed: bool,
}

const fn member(seen: Seen, sealed: bool) -> MemberSpec {
    MemberSpec { seen, sealed }
}

fn expected_sealed_refusal(id: &str) -> String {
    format!(
        "SEALED_EXPORT_REFUSED: 1 row(s) of memories are sealed at rest (first id {id}); no \
         export format carries the at-rest envelope, so the export is refused and nothing was \
         written. Move an encrypted store with backup/restore (#10028)"
    )
}

fn expected_not_found(reflection_id: &str) -> String {
    format!("reflection not found: {reflection_id}")
}

fn metadata_for(seen: Seen) -> Value {
    match seen {
        Seen::ByAll => json!({"agent_id": ALICE, "scope": "collective"}),
        Seen::ByAliceOnly => json!({"agent_id": ALICE, "scope": "private"}),
    }
}

fn seal_canary_for_alice() -> Vec<u8> {
    let _ = ai_memory::identity::test_key_dir::install();
    let kp = ai_memory::encryption::get_or_create_keypair(ALICE).expect("x25519 keypair");
    ai_memory::encryption::encrypt(SEALED_CANARY, &kp.public)
        .expect("encrypt canary")
        .to_bytes()
}

struct Fixture {
    _dir: tempfile::TempDir,
    db_path: std::path::PathBuf,
    reflection_id: String,
    source_id: String,
}

impl Fixture {
    fn new(reflection: MemberSpec, source: MemberSpec) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("sealed10142.db");
        let conn = db::open(&db_path).expect("open db");
        let now = chrono::Utc::now().to_rfc3339();
        let src_row = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: SEALED_NS_10142.to_string(),
            tier: Tier::Long,
            memory_kind: MemoryKind::Observation,
            title: "source-10142".to_string(),
            content: if source.sealed {
                SEALED_CANARY.to_string()
            } else {
                "plain source body 10142".to_string()
            },
            created_at: now.clone(),
            updated_at: now.clone(),
            metadata: metadata_for(source.seen),
            ..Default::default()
        };
        let source_id = db::insert(&conn, &src_row).expect("insert source");

        let rfl_row = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: SEALED_NS_10142.to_string(),
            tier: Tier::Mid,
            memory_kind: MemoryKind::Reflection,
            title: "reflection-10142".to_string(),
            content: if reflection.sealed {
                SEALED_CANARY.to_string()
            } else {
                "plain reflection body 10142".to_string()
            },
            created_at: now.clone(),
            updated_at: now.clone(),
            metadata: metadata_for(reflection.seen),
            reflection_depth: 1,
            ..Default::default()
        };
        let reflection_id = db::insert(&conn, &rfl_row).expect("insert reflection");

        conn.execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at, attest_level) \
             VALUES (?1, ?2, 'reflects_on', ?3, 'unsigned')",
            rusqlite::params![&reflection_id, &source_id, &now],
        )
        .expect("insert reflects_on edge");

        for (id, spec) in [(&reflection_id, reflection), (&source_id, source)] {
            if spec.sealed {
                let changed = conn
                    .execute(
                        "UPDATE memories SET content = '', encrypted_envelope = ?1 WHERE id = ?2",
                        rusqlite::params![seal_canary_for_alice(), id],
                    )
                    .expect("seal row");
                assert_eq!(changed, 1);
            }
        }
        db::checkpoint(&conn).expect("checkpoint");
        Self {
            _dir: dir,
            db_path,
            reflection_id,
            source_id,
        }
    }

    fn skill_counts(&self) -> (i64, i64) {
        let conn = db::open(&self.db_path).expect("open db for skill count");
        let skills: i64 = conn
            .query_row("SELECT COUNT(*) FROM skills", [], |r| r.get(0))
            .expect("count skills");
        let resources: i64 = conn
            .query_row("SELECT COUNT(*) FROM skill_resources", [], |r| r.get(0))
            .expect("count skill_resources");
        (skills, resources)
    }
}

fn build_test_router(
    db_path: &std::path::Path,
    storage_backend: StorageBackend,
    #[cfg(feature = "sal")] custom_store: Option<Arc<dyn MemoryStore>>,
) -> (axum::Router, tempfile::TempDir) {
    let sidecar = tempfile::tempdir().expect("sidecar tempdir");
    let sqlite_path = if matches!(storage_backend, StorageBackend::Postgres) {
        sidecar.path().join("empty-scratch.db")
    } else {
        db_path.to_path_buf()
    };
    let conn = db::open(&sqlite_path).expect("open router db");
    let db_handle: Db = Arc::new(Mutex::new((
        conn,
        sqlite_path,
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn MemoryStore> = custom_store.unwrap_or_else(|| {
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"))
    });
    let enrolled = Arc::new(
        ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(
            [
                (ALICE, "alice-key-10142"),
                (BOB, "bob-key-10142"),
                (ADMIN, "admin-key-10142"),
            ]
            .into_iter()
            .map(|(actor, token)| {
                (
                    ai_memory::handlers::identity_binding::api_key_sha256_hex(token),
                    actor.to_string(),
                )
            })
            .collect(),
        ),
    );
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let state = AppState {
        db: db_handle,
        embedder: Arc::new(None),
        vector_index: Arc::new(Mutex::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend,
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
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec![ADMIN.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: enrolled.clone(),
        http_identity_mode: HttpIdentityMode::Enforce,
    };
    let api_keys = ApiKeyState {
        key: Some("shared-key-10142".to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: enrolled,
        identity_mode: HttpIdentityMode::Enforce,
        ..Default::default()
    };
    (ai_memory::build_router(api_keys, state), sidecar)
}

async fn post_json(
    router: &axum::Router,
    caller: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let token = match caller {
        ALICE => "alice-key-10142",
        BOB => "bob-key-10142",
        ADMIN => "admin-key-10142",
        other => panic!("unexpected test caller: {other}"),
    };
    let req = Request::builder()
        .uri(path)
        .method("POST")
        .header("x-agent-id", caller)
        .header("x-api-key", token)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).expect("encode body")))
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("router response");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read response body");
    let json: Value = serde_json::from_slice(&bytes).expect("parse response JSON");
    (status, json)
}

fn assert_no_canary(text: &str, label: &str) {
    assert!(
        !text.contains(SEALED_CANARY),
        "{label}: sealed plaintext canary leaked into response/error: {text}"
    );
}

/// #10178 / #10182 — MCP `memory_skill_promote_from_reflection` refuses sealed
/// reflections and sealed `reflects_on` sources with exact `SEALED_EXPORT_REFUSED`,
/// hides sealed private rows as `reflection not found`, leaks zero plaintext,
/// writes zero rows into `skills`/`skill_resources`, and promotes unsealed rows cleanly.
#[test]
fn mcp_skill_promote_refuses_sealed_reflection_and_sources_10178_10182() {
    // Case 1: visible sealed reflection -> SEALED_EXPORT_REFUSED naming reflection_id.
    for (label, caller, rfl_spec, src_spec) in [
        (
            "owner promotes sealed private reflection",
            ALICE,
            member(Seen::ByAliceOnly, true),
            member(Seen::ByAll, false),
        ),
        (
            "peer promotes sealed collective reflection",
            BOB,
            member(Seen::ByAll, true),
            member(Seen::ByAll, false),
        ),
    ] {
        let fx = Fixture::new(rfl_spec, src_spec);
        let _override = AgentIdOverride::set(caller);
        let conn = db::open(&fx.db_path).expect("open db");
        let err = ai_memory::mcp::handle_skill_promote_from_reflection(
            &conn,
            &json!({
                "reflection_id": fx.reflection_id,
                "skill_name": "sealed-rfl-skill",
                "skill_description": "Must be refused.",
            }),
            None,
        )
        .expect_err(label);
        assert_eq!(err, expected_sealed_refusal(&fx.reflection_id), "{label}");
        assert_no_canary(&err, label);
        assert_eq!(fx.skill_counts(), (0, 0), "{label}: wrote skill rows");
    }

    // Case 2: visible sealed reflects_on source -> SEALED_EXPORT_REFUSED naming source_id.
    for (label, caller, rfl_spec, src_spec) in [
        (
            "owner promotes reflection with sealed private source",
            ALICE,
            member(Seen::ByAll, false),
            member(Seen::ByAliceOnly, true),
        ),
        (
            "peer promotes reflection with sealed collective source",
            BOB,
            member(Seen::ByAll, false),
            member(Seen::ByAll, true),
        ),
    ] {
        let fx = Fixture::new(rfl_spec, src_spec);
        let _override = AgentIdOverride::set(caller);
        let conn = db::open(&fx.db_path).expect("open db");
        let err = ai_memory::mcp::handle_skill_promote_from_reflection(
            &conn,
            &json!({
                "reflection_id": fx.reflection_id,
                "skill_name": "sealed-src-skill",
                "skill_description": "Must be refused.",
            }),
            None,
        )
        .expect_err(label);
        assert_eq!(err, expected_sealed_refusal(&fx.source_id), "{label}");
        assert_no_canary(&err, label);
        assert_eq!(fx.skill_counts(), (0, 0), "{label}: wrote skill rows");
    }

    // Case 3: hidden sealed reflection or hidden sealed source -> reflection not found (no oracle).
    for (label, rfl_spec, src_spec) in [
        (
            "bob cannot learn private reflection is sealed",
            member(Seen::ByAliceOnly, true),
            member(Seen::ByAll, false),
        ),
        (
            "bob cannot learn private source is sealed",
            member(Seen::ByAll, false),
            member(Seen::ByAliceOnly, true),
        ),
    ] {
        let fx = Fixture::new(rfl_spec, src_spec);
        let _override = AgentIdOverride::set(BOB);
        let conn = db::open(&fx.db_path).expect("open db");
        let err = ai_memory::mcp::handle_skill_promote_from_reflection(
            &conn,
            &json!({
                "reflection_id": fx.reflection_id,
                "skill_name": "hidden-sealed-skill",
                "skill_description": "Must be refused as not found.",
            }),
            None,
        )
        .expect_err(label);
        assert_eq!(err, expected_not_found(&fx.reflection_id), "{label}");
        assert_no_canary(&err, label);
        assert_eq!(fx.skill_counts(), (0, 0), "{label}: wrote skill rows");
    }

    // Control: unsealed visible reflection + unsealed visible source promotes cleanly.
    let fx = Fixture::new(member(Seen::ByAll, false), member(Seen::ByAll, false));
    let _override = AgentIdOverride::set(ALICE);
    let conn = db::open(&fx.db_path).expect("open db");
    let ok = ai_memory::mcp::handle_skill_promote_from_reflection(
        &conn,
        &json!({
            "reflection_id": fx.reflection_id,
            "skill_name": "plain-skill-10142",
            "skill_description": "Unsealed reflection promotes cleanly.",
        }),
        None,
    )
    .expect("unsealed reflection should promote");
    assert_eq!(ok["promoted"], json!(true));
    assert_eq!(ok["sources_attached"], json!(1));
    assert_eq!(fx.skill_counts(), (1, 1));
}

/// #10178 / #10182 + `skills.rs` 409 sibling — HTTP `POST /api/v1/skill/{id}/promote`
/// returns typed `409 Conflict` (`SEALED_EXPORT_REFUSED`) for sealed reflections and
/// sealed `reflects_on` sources, leaks zero plaintext, writes zero skill/resource rows,
/// and promotes unsealed reflections with `200 OK`.
#[tokio::test]
async fn http_skill_promote_returns_409_on_sealed_reflection_and_source() {
    // Sealed reflection -> 409 SEALED_EXPORT_REFUSED.
    {
        let fx = Fixture::new(member(Seen::ByAliceOnly, true), member(Seen::ByAll, false));
        #[cfg(feature = "sal")]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite, None);
        #[cfg(not(feature = "sal"))]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite);

        let path = format!("/api/v1/skill/{}/promote", fx.reflection_id);
        let (status, body) = post_json(
            &router,
            ADMIN,
            &path,
            json!({"name": "http-sealed-rfl", "description": "Refused."}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "sealed reflection: {body}");
        assert_eq!(
            body["code"],
            json!(ai_memory::errors::error_codes::SEALED_EXPORT_REFUSED)
        );
        assert_eq!(
            body["error"],
            json!(expected_sealed_refusal(&fx.reflection_id))
        );
        assert_no_canary(&body.to_string(), "http promote sealed reflection");
        assert_eq!(fx.skill_counts(), (0, 0));
    }

    // Sealed source -> 409 SEALED_EXPORT_REFUSED naming source_id.
    {
        let fx = Fixture::new(member(Seen::ByAll, false), member(Seen::ByAliceOnly, true));
        #[cfg(feature = "sal")]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite, None);
        #[cfg(not(feature = "sal"))]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite);

        let path = format!("/api/v1/skill/{}/promote", fx.reflection_id);
        let (status, body) = post_json(
            &router,
            ADMIN,
            &path,
            json!({"name": "http-sealed-src", "description": "Refused."}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "sealed source: {body}");
        assert_eq!(
            body["code"],
            json!(ai_memory::errors::error_codes::SEALED_EXPORT_REFUSED)
        );
        assert_eq!(body["error"], json!(expected_sealed_refusal(&fx.source_id)));
        assert_no_canary(&body.to_string(), "http promote sealed source");
        assert_eq!(fx.skill_counts(), (0, 0));
    }

    // Control: unsealed reflection + source -> 200 OK.
    {
        let fx = Fixture::new(member(Seen::ByAll, false), member(Seen::ByAll, false));
        #[cfg(feature = "sal")]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite, None);
        #[cfg(not(feature = "sal"))]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite);

        let path = format!("/api/v1/skill/{}/promote", fx.reflection_id);
        let (status, body) = post_json(
            &router,
            ADMIN,
            &path,
            json!({"name": "http-plain-skill", "description": "Allowed."}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "unsealed promote: {body}");
        assert_eq!(body["promoted"], json!(true));
        assert_eq!(body["sources_attached"], json!(1));
        assert_eq!(fx.skill_counts(), (1, 1));
    }
}

/// #10142 (SQLite HTTP arm) — `POST /api/v1/memory_export_reflection` maps
/// `SealedExportRefused` to `409 Conflict` (`SEALED_EXPORT_REFUSED`), never
/// opaque `500`, hides private sealed members as `400 reflection not found`,
/// and exports unsealed reflections cleanly.
#[tokio::test]
async fn http_sqlite_export_reflection_returns_409_on_sealed_members_10142() {
    // Visible sealed reflection -> 409.
    {
        let fx = Fixture::new(member(Seen::ByAliceOnly, true), member(Seen::ByAll, false));
        #[cfg(feature = "sal")]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite, None);
        #[cfg(not(feature = "sal"))]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite);

        for caller in [ALICE, ADMIN] {
            let (status, body) = post_json(
                &router,
                caller,
                EXPORT_PATH,
                json!({"memory_id": fx.reflection_id, "format": "md"}),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "sqlite export sealed reflection ({caller}): {body}"
            );
            assert_eq!(
                body["code"],
                json!(ai_memory::errors::error_codes::SEALED_EXPORT_REFUSED)
            );
            assert_eq!(
                body["error"],
                json!(expected_sealed_refusal(&fx.reflection_id))
            );
            assert_no_canary(&body.to_string(), "sqlite export sealed reflection");
        }

        // Hidden sealed reflection -> 400 reflection not found (no oracle).
        let (status, body) = post_json(
            &router,
            BOB,
            EXPORT_PATH,
            json!({"memory_id": fx.reflection_id, "format": "md"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "hidden sealed rfl: {body}");
        assert_eq!(body["error"], json!(expected_not_found(&fx.reflection_id)));
        assert_no_canary(&body.to_string(), "sqlite export hidden sealed reflection");
    }

    // Visible sealed source -> 409 naming source_id; hidden sealed source -> 400.
    {
        let fx = Fixture::new(member(Seen::ByAll, false), member(Seen::ByAliceOnly, true));
        #[cfg(feature = "sal")]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite, None);
        #[cfg(not(feature = "sal"))]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite);

        for caller in [ALICE, ADMIN] {
            let (status, body) = post_json(
                &router,
                caller,
                EXPORT_PATH,
                json!({"memory_id": fx.reflection_id, "format": "json"}),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "sqlite export sealed source ({caller}): {body}"
            );
            assert_eq!(
                body["code"],
                json!(ai_memory::errors::error_codes::SEALED_EXPORT_REFUSED)
            );
            assert_eq!(body["error"], json!(expected_sealed_refusal(&fx.source_id)));
            assert_no_canary(&body.to_string(), "sqlite export sealed source");
        }

        let (status, body) = post_json(
            &router,
            BOB,
            EXPORT_PATH,
            json!({"memory_id": fx.reflection_id, "format": "md"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "hidden sealed src: {body}");
        assert_eq!(body["error"], json!(expected_not_found(&fx.reflection_id)));
        assert_no_canary(&body.to_string(), "sqlite export hidden sealed source");
    }

    // Control: unsealed reflection + source -> 200 OK.
    {
        let fx = Fixture::new(member(Seen::ByAll, false), member(Seen::ByAll, false));
        #[cfg(feature = "sal")]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite, None);
        #[cfg(not(feature = "sal"))]
        let (router, _sidecar) = build_test_router(&fx.db_path, StorageBackend::Sqlite);

        let (status, body) = post_json(
            &router,
            ALICE,
            EXPORT_PATH,
            json!({"memory_id": fx.reflection_id, "format": "md"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "sqlite unsealed export: {body}");
        assert!(
            body["content"]
                .as_str()
                .expect("content string")
                .contains("plain reflection body 10142")
        );
    }
}

/// #10142 (PG store-backed HTTP arm `export_reflection_http_via_store`) —
/// refuses sealed reflections AND sealed `reflects_on` sources with typed
/// `409 Conflict` (`SEALED_EXPORT_REFUSED`) without ever emitting decrypted
/// plaintext, hides private sealed rows as `400 reflection not found`, and
/// exports unsealed reflections cleanly.
#[cfg(feature = "sal")]
#[tokio::test]
async fn http_store_backed_export_reflection_returns_409_on_sealed_members_10142() {
    // Visible sealed reflection -> 409; hidden -> 400.
    {
        let fx = Fixture::new(member(Seen::ByAliceOnly, true), member(Seen::ByAll, false));
        let store: Arc<dyn MemoryStore> =
            Arc::new(ai_memory::store::sqlite::SqliteStore::open(&fx.db_path).expect("store"));
        let (router, _sidecar) =
            build_test_router(&fx.db_path, StorageBackend::Postgres, Some(store));

        for caller in [ALICE, ADMIN] {
            let (status, body) = post_json(
                &router,
                caller,
                EXPORT_PATH,
                json!({"memory_id": fx.reflection_id, "format": "md"}),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "store export sealed reflection ({caller}): {body}"
            );
            assert_eq!(
                body["code"],
                json!(ai_memory::errors::error_codes::SEALED_EXPORT_REFUSED)
            );
            assert_eq!(
                body["error"],
                json!(expected_sealed_refusal(&fx.reflection_id))
            );
            assert_no_canary(&body.to_string(), "store export sealed reflection");
        }

        let (status, body) = post_json(
            &router,
            BOB,
            EXPORT_PATH,
            json!({"memory_id": fx.reflection_id, "format": "md"}),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "store hidden sealed rfl: {body}"
        );
        assert_eq!(body["error"], json!(expected_not_found(&fx.reflection_id)));
        assert_no_canary(&body.to_string(), "store export hidden sealed reflection");
    }

    // Visible sealed source -> 409 naming source_id; hidden -> 400.
    {
        let fx = Fixture::new(member(Seen::ByAll, false), member(Seen::ByAliceOnly, true));
        let store: Arc<dyn MemoryStore> =
            Arc::new(ai_memory::store::sqlite::SqliteStore::open(&fx.db_path).expect("store"));
        let (router, _sidecar) =
            build_test_router(&fx.db_path, StorageBackend::Postgres, Some(store));

        for caller in [ALICE, ADMIN] {
            let (status, body) = post_json(
                &router,
                caller,
                EXPORT_PATH,
                json!({"memory_id": fx.reflection_id, "format": "json"}),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "store export sealed source ({caller}): {body}"
            );
            assert_eq!(
                body["code"],
                json!(ai_memory::errors::error_codes::SEALED_EXPORT_REFUSED)
            );
            assert_eq!(body["error"], json!(expected_sealed_refusal(&fx.source_id)));
            assert_no_canary(&body.to_string(), "store export sealed source");
        }

        let (status, body) = post_json(
            &router,
            BOB,
            EXPORT_PATH,
            json!({"memory_id": fx.reflection_id, "format": "md"}),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "store hidden sealed src: {body}"
        );
        assert_eq!(body["error"], json!(expected_not_found(&fx.reflection_id)));
        assert_no_canary(&body.to_string(), "store export hidden sealed source");
    }

    // Non-reflection observation -> 400 memory is not a reflection.
    {
        let fx = Fixture::new(member(Seen::ByAll, false), member(Seen::ByAll, false));
        let store: Arc<dyn MemoryStore> =
            Arc::new(ai_memory::store::sqlite::SqliteStore::open(&fx.db_path).expect("store"));
        let (router, _sidecar) =
            build_test_router(&fx.db_path, StorageBackend::Postgres, Some(store));

        let (status, body) = post_json(
            &router,
            ALICE,
            EXPORT_PATH,
            json!({"memory_id": fx.source_id, "format": "md"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "non-reflection: {body}");
        assert_eq!(
            body["error"],
            json!(format!("memory is not a reflection: {}", fx.source_id))
        );
    }

    // Control: unsealed reflection + source -> 200 OK.
    {
        let fx = Fixture::new(member(Seen::ByAll, false), member(Seen::ByAll, false));
        let store: Arc<dyn MemoryStore> =
            Arc::new(ai_memory::store::sqlite::SqliteStore::open(&fx.db_path).expect("store"));
        let (router, _sidecar) =
            build_test_router(&fx.db_path, StorageBackend::Postgres, Some(store));

        let (status, body) = post_json(
            &router,
            ALICE,
            EXPORT_PATH,
            json!({"memory_id": fx.reflection_id, "format": "md"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "store unsealed export: {body}");
        assert!(
            body["content"]
                .as_str()
                .expect("content string")
                .contains("plain reflection body 10142")
        );
    }
}
