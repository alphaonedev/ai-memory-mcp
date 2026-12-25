// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #10029 / #10031 — the `memory_atom_columns[]` restore sidecar on
//! SQLite (GA standard 4, proven restore; 3-agent vote 71472661).
//!
//! The four restore-only atomisation columns (`atomised_into`, `atom_of`,
//! `mentioned_entity_id`, `kind_provenance`) are not fields of `Memory`, so
//! every export then import path dropped them. The vote put them in a
//! sidecar keyed by row id. Pinned here, with every expected value written
//! out as a literal:
//!
//! * A-2 goldens: `export --full`, the convenience JSON and the admin
//!   `GET /api/v1/export` each carry exactly one entry per carried row with a
//!   non-NULL column, none for an all-NULL row or a row the export screens
//!   out, and no key at all when no carried row has one.
//! * A-3 refusals on the three SQLite import paths: an entry whose id is not
//!   in the bundle refuses the whole import with the exact reason and leaves
//!   zero rows. An entry whose `atom_of` target is absent (#10411, 3-agent
//!   vote (71472661), vote B) is restored with `atom_of` NULL and its other
//!   three columns intact, and the receipt counts and names it.
//! * A-7: an `export --full` bundle carrying the key is refused, never read
//!   lossy, by a reader whose envelope does not know the key
//!   (`deny_unknown_fields`).
//! * The sidecar entry's field set, as it crosses the wire.

// consolidated: promoted inner attribute to parent module

use ai_memory::governance::audit::{
    JUDGE_KEY_DIR_ENV, RECORDER_KEY_DIR_ENV, STOPPER_KEY_DIR_ENV, WITNESS_KEY_DIR_ENV,
};
use std::path::Path;
use std::sync::Arc;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db};
use ai_memory::models::{Memory, Tier};
use assert_cmd::Command;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Mutex;
use tower::ServiceExt as _;

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const AGENT: &str = "ai:atoms-10029";
const ADMIN: &str = "ai:atoms-10029-admin";
const TEST_NAMESPACE: &str = "atoms-10029";
const SIDECAR_KEY: &str = "memory_atom_columns";
const ENTITY: &str = "entity-atoms-10029";
const PROVENANCE: &str = "declared";
const TEST_CREATED_AT: &str = "2031-04-01T10:00:00.000000+00:00";
const EXPIRED_AT: &str = "2001-01-01T00:00:00.000000+00:00";
const CHILD_HOME_DIR: &str = "child-home";
const SINK_DIR: &str = "audit-sink";
const BODY_LIMIT: usize = 4 * 1024 * 1024;
const EXPORT_ROUTE: &str = "/api/v1/export";
const IMPORT_ROUTE: &str = "/api/v1/import";

/// Sets exactly ONE atom column (vote A-6).
const PARENT_ID: &str = "b0000000-0000-4000-8000-000000000001";
/// Sets the other three and points at the parent.
const CHILD_ID: &str = "b0000000-0000-4000-8000-000000000002";
/// Every atom column NULL: no entry (vote A-2).
const PLAIN_ID: &str = "b0000000-0000-4000-8000-000000000003";
/// Expired, so every exporter screens it out: no entry although its
/// columns are set (vote A-2).
const SCREENED_ID: &str = "b0000000-0000-4000-8000-000000000004";
/// In no bundle and at no destination.
const ABSENT_ID: &str = "b0000000-0000-4000-8000-0000000000ff";

/// The exact sidecar every exporter must emit for the golden corpus.
fn golden() -> Value {
    json!([
        { "id": PARENT_ID, "atomised_into": 1 },
        { "id": CHILD_ID, "atom_of": PARENT_ID, "mentioned_entity_id": ENTITY,
          "kind_provenance": PROVENANCE },
    ])
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn ai_memory(db: &Path) -> Command {
    let mut cmd = Command::cargo_bin("ai-memory").expect("ai-memory binary");
    let parent = db.parent().expect("db has a parent");
    let home = parent.join(CHILD_HOME_DIR);
    std::fs::create_dir_all(&home).expect("child HOME");
    cmd.env("HOME", &home)
        .env("AI_MEMORY_TEST_WITNESS_GUARD", "1")
        .env_remove(WITNESS_KEY_DIR_ENV)
        .env_remove(RECORDER_KEY_DIR_ENV)
        .env_remove(JUDGE_KEY_DIR_ENV)
        .env_remove(STOPPER_KEY_DIR_ENV)
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0")
        .env("AI_MEMORY_AUDIT_DIR", parent.join(SINK_DIR))
        .env("AI_MEMORY_KEY_DIR", key_dir_sandbox::pin())
        .env("AI_MEMORY_AGENT_ID", AGENT)
        .args(["--db", db.to_str().expect("utf-8 db path")]);
    cmd
}

fn memory(id: &str, title: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: TEST_NAMESPACE.to_string(),
        title: title.to_string(),
        content: format!("content of {title}"),
        priority: 5,
        confidence: 1.0,
        source: "import".to_string(),
        created_at: TEST_CREATED_AT.to_string(),
        updated_at: TEST_CREATED_AT.to_string(),
        metadata: json!({ "agent_id": AGENT }),
        ..Memory::default()
    }
}

/// Seed `db` through the binary's schema and the storage insert funnel. With
/// `atoms`, the parent, child and screened rows get their columns.
fn seed(db: &Path, atoms: bool) {
    ai_memory(db).args(["stats"]).assert().success();
    let conn = ai_memory::db::open(db).expect("open corpus db");
    for (id, title) in [
        (PARENT_ID, "parent"),
        (CHILD_ID, "child"),
        (PLAIN_ID, "plain"),
        (SCREENED_ID, "screened"),
    ] {
        ai_memory::db::insert(&conn, &memory(id, title)).expect("insert corpus row");
    }
    conn.execute(
        "UPDATE memories SET expires_at = ?1 WHERE id = ?2",
        rusqlite::params![EXPIRED_AT, SCREENED_ID],
    )
    .expect("expire the screened row");
    if atoms {
        conn.execute(
            "UPDATE memories SET atomised_into = 1 WHERE id = ?1",
            rusqlite::params![PARENT_ID],
        )
        .expect("parent column");
        conn.execute(
            "UPDATE memories SET atom_of = ?1, mentioned_entity_id = ?2, kind_provenance = ?3 \
             WHERE id = ?4",
            rusqlite::params![PARENT_ID, ENTITY, PROVENANCE, CHILD_ID],
        )
        .expect("child columns");
        conn.execute(
            "UPDATE memories SET atomised_into = 9, mentioned_entity_id = ?1 WHERE id = ?2",
            rusqlite::params![ENTITY, SCREENED_ID],
        )
        .expect("screened columns");
    }
    drop(conn);
    ai_memory(db).args(["stats"]).assert().success();
}

fn export(db: &Path, full: bool) -> Value {
    let mut cmd = ai_memory(db);
    cmd.arg("export");
    if full {
        cmd.arg("--full");
    }
    let out = cmd
        .args(["--expect-withheld", "1"])
        .output()
        .expect("export runs");
    assert_eq!(
        out.status.code(),
        Some(0),
        "export must be complete; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("export is JSON")
}

/// Import `bundle` into a fresh store at `dir/<name>`; returns the store and
/// the command's exit code and stderr.
fn import(dir: &Path, name: &str, bundle: &Value) -> (std::path::PathBuf, Option<i32>, String) {
    let dest = dir.join(name);
    ai_memory(&dest).args(["stats"]).assert().success();
    let out = ai_memory(&dest)
        .args(["import", "--trust-source"])
        .write_stdin(serde_json::to_vec(bundle).expect("bundle bytes"))
        .output()
        .expect("import runs");
    (
        dest,
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn memory_count(db: &Path) -> i64 {
    let conn = rusqlite::Connection::open(db).expect("raw store");
    conn.query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .expect("count memories")
}

type AtomRow = (Option<i64>, Option<String>, Option<String>, Option<String>);

fn atom_columns(db: &Path, id: &str) -> AtomRow {
    let conn = rusqlite::Connection::open(db).expect("raw store");
    conn.query_row(
        "SELECT atomised_into, atom_of, mentioned_entity_id, kind_provenance \
         FROM memories WHERE id = ?1",
        rusqlite::params![id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .expect("row present")
}

/// The sidecar sorted by id, so the golden does not depend on emit order.
fn sorted_sidecar(bundle: &Value) -> Value {
    let mut entries = bundle
        .get(SIDECAR_KEY)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("the bundle carries no {SIDECAR_KEY} key"))
        .clone();
    entries.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Value::Array(entries)
}

fn sidecar_mut(bundle: &mut Value) -> &mut Vec<Value> {
    bundle
        .get_mut(SIDECAR_KEY)
        .and_then(Value::as_array_mut)
        .expect("sidecar array")
}

fn assert_restored(dest: &Path) {
    assert_eq!(atom_columns(dest, PARENT_ID), (Some(1), None, None, None));
    assert_eq!(
        atom_columns(dest, CHILD_ID),
        (
            None,
            Some(PARENT_ID.to_string()),
            Some(ENTITY.to_string()),
            Some(PROVENANCE.to_string())
        )
    );
    assert_eq!(atom_columns(dest, PLAIN_ID), (None, None, None, None));
}

// ── SQLite admin router ────────────────────────────────────────────────────

fn router_for(db_path: &Path) -> axum::Router {
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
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
    let app_state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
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
        admin_agent_ids: Arc::new(vec![ADMIN.to_string()]),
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
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-agent-id", ADMIN)
        .header("content-type", "application/json");
    let req = builder
        .body(match body {
            Some(b) => Body::from(serde_json::to_vec(b).expect("body")),
            None => Body::empty(),
        })
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), BODY_LIMIT)
        .await
        .expect("response body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// One admin export page holding every row (the corpus is four rows).
async fn admin_export(db: &Path) -> Value {
    let router = router_for(db);
    let (status, page) = send(&router, "GET", &format!("{EXPORT_ROUTE}?limit=100"), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(
        page.get("next_cursor").is_none_or(Value::is_null),
        "the corpus fits one page: {page}"
    );
    page
}

/// The admin import body for an admin export page: its rows and its sidecar.
fn admin_body(page: &Value) -> Value {
    let mut body = json!({ "memories": page["memories"].clone() });
    if let Some(side) = page.get(SIDECAR_KEY) {
        body[SIDECAR_KEY] = side.clone();
    }
    body
}

// ── A-2 goldens ────────────────────────────────────────────────────────────

#[test]
fn export_full_emits_the_golden_sidecar_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let bundle = export(&src, true);
    assert_eq!(sorted_sidecar(&bundle), golden(), "export --full sidecar");
}

#[test]
fn convenience_export_emits_the_golden_sidecar_10029() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let bundle = export(&src, false);
    assert_eq!(sorted_sidecar(&bundle), golden(), "convenience sidecar");
}

#[tokio::test]
async fn admin_export_emits_the_golden_sidecar_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let page = admin_export(&src).await;
    assert_eq!(sorted_sidecar(&page), golden(), "admin export sidecar");
}

/// A-2: with no non-NULL column on any carried row, no exporter emits the
/// key at all (so such a bundle keeps its pre-sidecar shape).
#[tokio::test]
async fn no_exporter_emits_the_key_without_an_entry_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, false);
    for (what, bundle) in [
        ("export --full", export(&src, true)),
        ("convenience", export(&src, false)),
        ("admin export", admin_export(&src).await),
    ] {
        assert!(
            bundle.get(SIDECAR_KEY).is_none(),
            "{what} emitted {SIDECAR_KEY} with no entry to carry: {bundle}"
        );
    }
}

/// The entry field set as it crosses the wire: exactly the id and the four
/// column names, nothing else.
#[test]
fn sidecar_entry_field_set_is_pinned_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let bundle = export(&src, true);
    let mut keys: Vec<String> = sorted_sidecar(&bundle)
        .as_array()
        .expect("array")
        .iter()
        .flat_map(|e| e.as_object().expect("object").keys().cloned())
        .collect();
    keys.sort();
    keys.dedup();
    assert_eq!(
        keys,
        [
            "atom_of",
            "atomised_into",
            "id",
            "kind_provenance",
            "mentioned_entity_id"
        ]
    );
}

// ── round trips through each SQLite import ─────────────────────────────────

#[test]
fn export_full_import_restores_every_atom_column_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let (dest, code, stderr) = import(dir.path(), "dest.db", &export(&src, true));
    assert_eq!(code, Some(0), "{stderr}");
    assert_restored(&dest);
}

#[test]
fn convenience_import_restores_every_atom_column_10029() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let (dest, code, stderr) = import(dir.path(), "dest.db", &export(&src, false));
    assert_eq!(code, Some(0), "{stderr}");
    assert_restored(&dest);
}

#[tokio::test]
async fn admin_import_restores_every_atom_column_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let body = admin_body(&admin_export(&src).await);
    let dest = dir.path().join("dest.db");
    ai_memory(&dest).args(["stats"]).assert().success();
    let (status, resp) = send(&router_for(&dest), "POST", IMPORT_ROUTE, Some(&body)).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_restored(&dest);
}

// ── A-3 refusals ───────────────────────────────────────────────────────────

const REASON_ABSENT_ID: &str = "import REJECTED: memory_atom_columns entry \
     b0000000-0000-4000-8000-0000000000ff names no row in this bundle's memories[]; NO rows \
     were applied";
/// #10411 F1 (3-agent vote (71472661), vote B): an `atom_of` parent absent at
/// the destination is a counted, named loss, not a refusal.
const WARN_ABSENT_TARGET: &str = "memory_atom_columns entry \
     b0000000-0000-4000-8000-000000000002: atom_of parent b0000000-0000-4000-8000-0000000000ff \
     is not present at the destination; the atom was restored with atom_of NULL";
const IMPORT_LINE_ONE: &str = "warning: 1 atom(s) restored with atom_of NULL because the \
     parent is absent";

/// The child restored without its parent: `atom_of` NULL, its other three
/// columns intact; the parent and the plain row as restored.
fn assert_restored_orphan(dest: &Path) {
    assert_eq!(atom_columns(dest, PARENT_ID), (Some(1), None, None, None));
    assert_eq!(
        atom_columns(dest, CHILD_ID),
        (
            None,
            None,
            Some(ENTITY.to_string()),
            Some(PROVENANCE.to_string())
        )
    );
    assert_eq!(atom_columns(dest, PLAIN_ID), (None, None, None, None));
    assert_eq!(memory_count(dest), 3);
}

/// `(atom_parents_absent, atom_parents_absent_warnings)` of a receipt.
fn parents_absent(receipt: &Value) -> (Option<u64>, Vec<String>) {
    let warnings = receipt["atom_parents_absent_warnings"]
        .as_array()
        .map_or_default(|a| {
            a.iter()
                .map(|w| w.as_str().unwrap_or_default().to_string())
                .collect()
        });
    (receipt["atom_parents_absent"].as_u64(), warnings)
}

fn with_absent_id(mut bundle: Value) -> Value {
    sidecar_mut(&mut bundle).push(json!({ "id": ABSENT_ID, "atomised_into": 2 }));
    bundle
}

/// The child's parent becomes an id nothing holds. The live inserts run
/// first; the refusal comes at the apply, after them.
fn with_absent_target(mut bundle: Value) -> Value {
    for e in sidecar_mut(&mut bundle) {
        if e["id"] == CHILD_ID {
            e["atom_of"] = json!(ABSENT_ID);
        }
    }
    bundle
}

fn assert_cli_refused(dir: &Path, name: &str, bundle: &Value, reason: &str) {
    let (dest, code, stderr) = import(dir, name, bundle);
    assert_ne!(code, Some(0), "a refused import exited 0: {stderr}");
    assert!(
        stderr.contains(reason),
        "want {reason:?} in stderr: {stderr}"
    );
    assert_eq!(memory_count(&dest), 0, "a refused import left a row");
}

#[test]
fn export_full_import_refuses_a_sidecar_id_not_in_the_bundle_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let bundle = with_absent_id(export(&src, true));
    assert_cli_refused(dir.path(), "dest.db", &bundle, REASON_ABSENT_ID);
}

#[test]
fn export_full_import_counts_an_absent_atom_of_after_the_inserts_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let bundle = with_absent_target(export(&src, true));
    let dest = dir.path().join("dest.db");
    ai_memory(&dest).args(["stats"]).assert().success();
    let out = ai_memory(&dest)
        .args(["import", "--trust-source"])
        .write_stdin(serde_json::to_vec(&bundle).expect("bundle bytes"))
        .output()
        .expect("import runs");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let report: Value = serde_json::from_slice(&out.stdout).expect("import report json");
    assert_eq!(
        parents_absent(&report),
        (Some(1), vec![WARN_ABSENT_TARGET.to_string()])
    );
    assert_restored_orphan(&dest);
}

#[test]
fn convenience_import_refuses_a_sidecar_id_not_in_the_bundle_10029() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let bundle = with_absent_id(export(&src, false));
    assert_cli_refused(dir.path(), "dest.db", &bundle, REASON_ABSENT_ID);
}

#[test]
fn convenience_import_counts_an_absent_atom_of_after_the_inserts_10029() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let bundle = with_absent_target(export(&src, false));
    let (dest, code, stderr) = import(dir.path(), "dest.db", &bundle);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains(&format!("{IMPORT_LINE_ONE}\n  {WARN_ABSENT_TARGET}\n")),
        "{stderr}"
    );
    assert_restored_orphan(&dest);
}

async fn assert_admin_refused(dir: &Path, body: &Value, reason: &str) {
    let dest = dir.join("dest.db");
    ai_memory(&dest).args(["stats"]).assert().success();
    let (status, resp) = send(&router_for(&dest), "POST", IMPORT_ROUTE, Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"].as_str(), Some(reason), "{resp}");
    assert_eq!(memory_count(&dest), 0, "a refused import left a row");
}

#[tokio::test]
async fn admin_import_refuses_a_sidecar_id_not_in_the_body_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let body = with_absent_id(admin_body(&admin_export(&src).await));
    assert_admin_refused(dir.path(), &body, REASON_ABSENT_ID).await;
}

#[tokio::test]
async fn admin_import_counts_an_absent_atom_of_after_the_inserts_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let body = with_absent_target(admin_body(&admin_export(&src).await));
    let dest = dir.path().join("dest.db");
    ai_memory(&dest).args(["stats"]).assert().success();
    let (status, resp) = send(&router_for(&dest), "POST", IMPORT_ROUTE, Some(&body)).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        parents_absent(&resp),
        (Some(1), vec![WARN_ABSENT_TARGET.to_string()])
    );
    assert_restored_orphan(&dest);
}

// ── A-7 ────────────────────────────────────────────────────────────────────

/// A-7: a reader whose envelope does not know a top-level key refuses the
/// whole bundle (`deny_unknown_fields`), so an older binary refuses an
/// `export --full` bundle carrying `memory_atom_columns` rather than
/// restoring it without the columns. Simulated by renaming the key to one
/// THIS reader does not know: the reader sees exactly what an older reader
/// sees for `memory_atom_columns`.
#[test]
fn a_reader_without_the_key_refuses_an_export_full_bundle_carrying_it_10031() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src, true);
    let mut bundle = export(&src, true);
    let side = bundle
        .as_object_mut()
        .expect("envelope object")
        .remove(SIDECAR_KEY)
        .expect("export --full carries the sidecar");
    bundle["memory_atom_columns_unknown_to_this_reader"] = side;
    let (dest, code, stderr) = import(dir.path(), "dest.db", &bundle);
    assert_ne!(code, Some(0), "an unknown key was read lossy: {stderr}");
    assert!(
        stderr.contains("unknown field `memory_atom_columns_unknown_to_this_reader`"),
        "{stderr}"
    );
    assert_eq!(memory_count(&dest), 0, "a refused import left a row");
}
