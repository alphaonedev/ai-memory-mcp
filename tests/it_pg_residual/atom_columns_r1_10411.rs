// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #10411 round 1 — the `memory_atom_columns[]` restore sidecar on
//! SQLite (GA standard 4, proven restore).
//!
//! Invariant: on every export and import path a restored memory has exactly
//! the four atom column values it was exported with, or the import refuses
//! with an exact reason and writes nothing. Pinned here, every expected value
//! written out as a literal:
//!
//! * F2 — a row the import MERGED into an existing row (a `(title,
//!   namespace)` collision) refuses with the exact merged reason on the CLI
//!   convenience import and the admin import; `export --full` refuses it with
//!   the row-absent reason. Never exit 0 with the entry skipped.
//! * F3a — the admin import never applies columns to a row already present
//!   at the destination.
//! * F3b — a quarantined `atom_of` parent counts as ABSENT (the same rule as
//!   postgres), with its own warning text.
//! * F1 (3-agent vote (71472661) B) — an atom whose parent is absent from the
//!   bundle and the destination (the export left it out: expired,
//!   quarantined, another namespace) is restored with `atom_of` NULL and its
//!   other three columns intact; the import exits 0 and its receipt counts
//!   the loss exactly (`atom_parents_absent`) and names it
//!   (`atom_parents_absent_warnings`, capped at 50 plus one "more" entry).
//!   The export counts it too. The bundle's order never decides, a
//!   re-import after the parent arrives rewrites no stored row, and a
//!   self-referencing or cyclic `atom_of` refuses with its exact reason.
//! * call-2 — a convenience reader that does not know the key restores the
//!   rows with the columns NULL (the convenience JSON is not strict).
//! * Shape and scale — a duplicate entry, an unknown spec version, and a
//!   100K-entry sidecar checked under a wall-clock ceiling.

// consolidated: promoted inner attribute to parent module

use ai_memory::governance::audit::{
    JUDGE_KEY_DIR_ENV, RECORDER_KEY_DIR_ENV, STOPPER_KEY_DIR_ENV, WITNESS_KEY_DIR_ENV,
};
#[cfg(feature = "sal")]
use ai_memory::store::MemoryStoreArchivePortability;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db};
use ai_memory::models::{Memory, Tier};
use ai_memory::portability::atom_columns::{
    ATOM_PARENTS_ABSENT_WARNINGS_MAX as PARENTS_ABSENT_NAMED_CAP, check_bundle, parents_left_out,
};
use ai_memory::portability::dto::AtomColumnsDto;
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

const AGENT: &str = "ai:atoms-10411";
const ADMIN: &str = "ai:atoms-10411-admin";
const TEST_NAMESPACE: &str = "atoms-10411";
const OTHER_NAMESPACE: &str = "atoms-10411-other";
const SIDECAR_KEY: &str = "memory_atom_columns";
const ENTITY: &str = "entity-atoms-10411";
const PROVENANCE: &str = "declared";
const TEST_CREATED_AT: &str = "2031-04-01T10:00:00.000000+00:00";
const EXPIRED_AT: &str = "2001-01-01T00:00:00.000000+00:00";
const QUARANTINED: &str = "quarantined";
const CHILD_HOME_DIR: &str = "child-home";
const SINK_DIR: &str = "audit-sink";
const BODY_LIMIT: usize = 4 * 1024 * 1024;
const EXPORT_ROUTE: &str = "/api/v1/export";
const IMPORT_ROUTE: &str = "/api/v1/import";
const MERGE: [&str; 2] = ["--on-conflict", "merge"];
const CHILD_TITLE: &str = "child";
const DEST_CONTENT: &str = "the destination's own text";
/// The scale row: entries in one sidecar, and the ceiling for checking them.
const SCALE_ENTRIES: usize = 100_000;
const SCALE_CEILING: Duration = Duration::from_secs(2);

const PARENT_ID: &str = "c0000000-0000-4000-8000-000000000001";
const CHILD_ID: &str = "c0000000-0000-4000-8000-000000000002";
const PLAIN_ID: &str = "c0000000-0000-4000-8000-000000000003";
const SCREENED_ID: &str = "c0000000-0000-4000-8000-000000000004";
/// A destination row the import merges into (same title, other id).
const OTHER_ID: &str = "c0000000-0000-4000-8000-0000000000ee";

const REASON_CHILD_MERGED: &str = "import REJECTED: memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002 names a row this import merged into the existing row \
     c0000000-0000-4000-8000-0000000000ee; its atomisation columns cannot follow it; NO rows \
     were applied";
const REASON_CHILD_ABSENT: &str = "import REJECTED: memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002 names a row that is not present at the destination; \
     NO rows were applied";
/// #10411 F1 — the receipt warning for the child whose parent has no row at
/// the destination.
const WARN_PARENT_ABSENT: &str = "memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002: atom_of parent c0000000-0000-4000-8000-000000000001 \
     is not present at the destination; the atom was restored with atom_of NULL";
/// The receipt warning for the child whose parent is quarantined there.
const WARN_PARENT_QUARANTINED: &str = "memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002: atom_of parent c0000000-0000-4000-8000-000000000001 \
     is present at the destination but quarantined, so it counts as absent; the atom was \
     restored with atom_of NULL";
/// The convenience export's warning for the child whose parent it left out.
const WARN_PARENT_LEFT_OUT: &str = "memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002: atom_of parent c0000000-0000-4000-8000-000000000001 \
     is not in this export; an import restores the atom with atom_of NULL unless the parent is \
     present at the destination";
/// The one stderr line an export prints for one left-out parent.
const EXPORT_LINE_ONE: &str = "warning: 1 atom(s) in memory_atom_columns name an atom_of \
     parent this export does not carry; an import restores them with atom_of NULL unless the \
     parent is present at the destination";
/// The text-mode import's stderr count line for one atom.
const IMPORT_LINE_ONE: &str = "warning: 1 atom(s) restored with atom_of NULL because the \
     parent is absent";
const REASON_SELF: &str = "import REJECTED: memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002 has atom_of c0000000-0000-4000-8000-000000000002, the \
     atom itself; NO rows were applied";
const REASON_CYCLE: &str = "import REJECTED: memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000001 is on an atom_of cycle inside this sidecar; NO rows \
     were applied";
const PARENTS_ABSENT_KEY: &str = "atom_parents_absent";
const PARENTS_ABSENT_WARNINGS_KEY: &str = "atom_parents_absent_warnings";
/// `metadata.atom_source_id` — the atomiser's own copy of the parent id.
const ATOM_SOURCE_ID: &str = "atom_source_id";
const REASON_DUPLICATE: &str = "import REJECTED: memory_atom_columns carries more than one \
     entry for c0000000-0000-4000-8000-000000000001; NO rows were applied";
const REASON_SPEC: &str = "import REFUSED (fail-closed): unsupported portability spec_version \
     \"3\" — this node understands spec_version \"2\". The bundle was produced by a \
     newer/unknown spec; importing it here could silently drop signed record classes. Upgrade \
     this node instead; no rows were applied";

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

fn raw(db: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(db).expect("raw store")
}

/// The source corpus: parent (one column), child (three, pointing at the
/// parent), plain (none), screened (expired, columns set).
fn seed(db: &Path) {
    ai_memory(db).args(["stats"]).assert().success();
    let conn = ai_memory::db::open(db).expect("open corpus db");
    for (id, title) in [
        (PARENT_ID, "parent"),
        (CHILD_ID, CHILD_TITLE),
        (PLAIN_ID, "plain"),
        (SCREENED_ID, "screened"),
    ] {
        ai_memory::db::insert(&conn, &memory(id, title)).expect("insert corpus row");
    }
    for (sql, params) in [
        (
            "UPDATE memories SET expires_at = ?1 WHERE id = ?2",
            vec![EXPIRED_AT, SCREENED_ID],
        ),
        (
            "UPDATE memories SET atomised_into = 1 WHERE id = ?1",
            vec![PARENT_ID],
        ),
        (
            "UPDATE memories SET atom_of = ?1, mentioned_entity_id = ?2, kind_provenance = ?3 \
             WHERE id = ?4",
            vec![PARENT_ID, ENTITY, PROVENANCE, CHILD_ID],
        ),
        (
            "UPDATE memories SET atomised_into = 9, mentioned_entity_id = ?1 WHERE id = ?2",
            vec![ENTITY, SCREENED_ID],
        ),
    ] {
        conn.execute(sql, rusqlite::params_from_iter(params))
            .expect("seed columns");
    }
    drop(conn);
    ai_memory(db).args(["stats"]).assert().success();
}

/// A destination holding `rows` (id, title), each with the destination's own
/// content and all four columns NULL.
fn seed_dest(db: &Path, rows: &[(&str, &str)]) {
    ai_memory(db).args(["stats"]).assert().success();
    let conn = ai_memory::db::open(db).expect("open dest db");
    for (id, title) in rows {
        let mut mem = memory(id, title);
        mem.content = DEST_CONTENT.to_string();
        ai_memory::db::insert(&conn, &mem).expect("insert dest row");
    }
    // #10830 (`S3-P1-2`): clear synthetic dest `memory.stored` audit rows so
    // `export --full` imports exercise the atom-columns rules rather than the
    // #2209 independent-node audit-chain fork refusal.
    conn.execute("DELETE FROM signed_events", [])
        .expect("clear synthetic dest signed_events");
    drop(conn);
    ai_memory(db).args(["stats"]).assert().success();
}

fn quarantine(db: &Path, id: &str) {
    let changed = raw(db)
        .execute(
            "UPDATE memories SET lifecycle_state = ?1 WHERE id = ?2",
            rusqlite::params![QUARANTINED, id],
        )
        .expect("quarantine");
    assert_eq!(changed, 1, "quarantined exactly one row");
}

fn export(db: &Path, full: bool, withheld: usize) -> Value {
    export_with_stderr(db, full, withheld).0
}

/// The export and its stderr (where the left-out-parent line goes).
fn export_with_stderr(db: &Path, full: bool, withheld: usize) -> (Value, String) {
    let mut cmd = ai_memory(db);
    cmd.arg("export");
    if full {
        cmd.arg("--full");
    }
    let out = cmd
        .args(["--expect-withheld", &withheld.to_string()])
        .output()
        .expect("export runs");
    assert_eq!(
        out.status.code(),
        Some(0),
        "export must be complete; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        serde_json::from_slice(&out.stdout).expect("export is JSON"),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Import `bundle_path` from disk as stdin into `dest` asking for the JSON
/// receipt (`--json`; `--full` always prints its report as JSON): exit code,
/// receipt, stderr.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn import_receipt_from_file(dest: &Path, bundle_path: &Path) -> (Option<i32>, Value, String) {
    let parent = dest.parent().expect("db has a parent");
    let home = parent.join(CHILD_HOME_DIR);
    std::fs::create_dir_all(&home).expect("child HOME");
    let file = std::fs::File::open(bundle_path).expect("open bundle file");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ai-memory"))
        .env("HOME", &home)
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
        .args([
            "--db",
            dest.to_str().expect("utf-8 db path"),
            "--json",
            "import",
            "--trust-source",
        ])
        .stdin(std::process::Stdio::from(file))
        .output()
        .expect("import from file runs");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let receipt = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("receipt is JSON ({e}); stderr: {stderr}"));
    (out.status.code(), receipt, stderr)
}

/// Import `bundle` into `dest` asking for the JSON receipt (`--json`; the
/// `--full` path always prints its report as JSON): exit code, receipt,
/// stderr.
fn import_receipt(dest: &Path, bundle: &Value) -> (Option<i32>, Value, String) {
    let out = ai_memory(dest)
        .args(["--json", "import", "--trust-source"])
        .write_stdin(serde_json::to_vec(bundle).expect("bundle bytes"))
        .output()
        .expect("import runs");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let receipt = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("receipt is JSON ({e}); stderr: {stderr}"));
    (out.status.code(), receipt, stderr)
}

/// The receipt's count and warnings for the atoms restored with `atom_of`
/// NULL.
fn parents_absent(receipt: &Value) -> (Option<u64>, Vec<String>) {
    let warnings = receipt[PARENTS_ABSENT_WARNINGS_KEY]
        .as_array()
        .map_or_default(|a| {
            a.iter()
                .map(|w| w.as_str().unwrap_or_default().to_string())
                .collect()
        });
    (receipt[PARENTS_ABSENT_KEY].as_u64(), warnings)
}

/// The child restored without its parent: `atom_of` NULL, the other three
/// columns intact.
fn want_orphan() -> AtomRow {
    (
        None,
        None,
        Some(ENTITY.to_string()),
        Some(PROVENANCE.to_string()),
    )
}

fn metadata_field(db: &Path, id: &str, field: &str) -> Option<String> {
    raw(db)
        .query_row(
            "SELECT json_extract(metadata, '$.' || ?2) FROM memories WHERE id = ?1",
            rusqlite::params![id, field],
            |r| r.get(0),
        )
        .expect("row present")
}

fn sidecar_entry(bundle: &Value, id: &str) -> Value {
    bundle[SIDECAR_KEY]
        .as_array()
        .and_then(|a| a.iter().find(|e| e["id"] == id))
        .cloned()
        .unwrap_or(Value::Null)
}

/// Reverse both the memories and the sidecar arrays of a bundle.
fn reversed(bundle: &Value) -> Value {
    let mut out = bundle.clone();
    for key in ["memories", SIDECAR_KEY] {
        if let Some(a) = out.get_mut(key).and_then(Value::as_array_mut) {
            a.reverse();
        }
    }
    out
}

/// Import `bundle` into the existing store `dest` with `extra` flags.
fn import_into(dest: &Path, bundle: &Value, extra: &[&str]) -> (Option<i32>, String) {
    let out = ai_memory(dest)
        .args(["import", "--trust-source"])
        .args(extra)
        .write_stdin(serde_json::to_vec(bundle).expect("bundle bytes"))
        .output()
        .expect("import runs");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn fresh(dir: &Path, name: &str) -> PathBuf {
    let dest = dir.join(name);
    ai_memory(&dest).args(["stats"]).assert().success();
    dest
}

fn memory_count(db: &Path) -> i64 {
    raw(db)
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .expect("count memories")
}

type AtomRow = (Option<i64>, Option<String>, Option<String>, Option<String>);
const ALL_NULL: AtomRow = (None, None, None, None);

fn atom_columns(db: &Path, id: &str) -> AtomRow {
    raw(db)
        .query_row(
            "SELECT atomised_into, atom_of, mentioned_entity_id, kind_provenance \
             FROM memories WHERE id = ?1",
            rusqlite::params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .expect("row present")
}

fn content(db: &Path, id: &str) -> String {
    raw(db)
        .query_row(
            "SELECT content FROM memories WHERE id = ?1",
            rusqlite::params![id],
            |r| r.get(0),
        )
        .expect("row present")
}

fn want_child() -> AtomRow {
    (
        None,
        Some(PARENT_ID.to_string()),
        Some(ENTITY.to_string()),
        Some(PROVENANCE.to_string()),
    )
}

fn sidecar_mut(bundle: &mut Value) -> &mut Vec<Value> {
    bundle
        .get_mut(SIDECAR_KEY)
        .and_then(Value::as_array_mut)
        .expect("sidecar array")
}

fn assert_cli_refused(dest: &Path, code: Option<i32>, stderr: &str, reason: &str, rows: i64) {
    assert_ne!(code, Some(0), "a refused import exited 0: {stderr}");
    assert!(
        stderr.contains(reason),
        "want {reason:?} in stderr: {stderr}"
    );
    assert_eq!(
        memory_count(dest),
        rows,
        "a refused import changed the rows"
    );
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
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-agent-id", ADMIN)
        .header("content-type", "application/json")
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

/// One admin export page (optionally one namespace) turned into an import body.
async fn admin_body(db: &Path, namespace: Option<&str>) -> Value {
    let uri = match namespace {
        Some(ns) => format!("{EXPORT_ROUTE}?limit=100&namespace={ns}"),
        None => format!("{EXPORT_ROUTE}?limit=100"),
    };
    let (status, page) = send(&router_for(db), "GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let mut body = json!({ "memories": page["memories"].clone() });
    if let Some(side) = page.get(SIDECAR_KEY) {
        body[SIDECAR_KEY] = side.clone();
    }
    body
}

async fn admin_import(dest: &Path, body: &Value) -> (StatusCode, Value) {
    send(&router_for(dest), "POST", IMPORT_ROUTE, Some(body)).await
}

async fn assert_admin_refused(dest: &Path, body: &Value, reason: &str, rows: i64) {
    let (status, resp) = admin_import(dest, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"].as_str(), Some(reason), "{resp}");
    assert_eq!(
        memory_count(dest),
        rows,
        "a refused import changed the rows"
    );
}

// ── F2: a merged row refuses with the exact reason ─────────────────────────

#[test]
fn convenience_merge_refuses_a_merged_row_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let dest = dir.path().join("dest.db");
    seed_dest(&dest, &[(OTHER_ID, CHILD_TITLE)]);
    let (code, stderr) = import_into(&dest, &export(&src, false, 1), &MERGE);
    assert_cli_refused(&dest, code, &stderr, REASON_CHILD_MERGED, 1);
    assert_eq!(atom_columns(&dest, OTHER_ID), ALL_NULL);
    assert_eq!(content(&dest, OTHER_ID), DEST_CONTENT);
}

/// `export --full` with merge: the merged row's entry names a row that is
/// not at the destination, refused (the v2 apply's row-absent check).
#[test]
fn export_full_merge_refuses_a_merged_row_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let dest = dir.path().join("dest.db");
    seed_dest(&dest, &[(OTHER_ID, CHILD_TITLE)]);
    let (code, stderr) = import_into(&dest, &export(&src, true, 1), &MERGE);
    assert_cli_refused(&dest, code, &stderr, REASON_CHILD_ABSENT, 1);
    assert_eq!(atom_columns(&dest, OTHER_ID), ALL_NULL);
    assert_eq!(content(&dest, OTHER_ID), DEST_CONTENT);
}

/// The admin import always upsert-merges a `(title, namespace)` collision.
#[tokio::test]
async fn admin_import_refuses_a_merged_row_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let body = admin_body(&src, None).await;
    let dest = dir.path().join("dest.db");
    seed_dest(&dest, &[(OTHER_ID, CHILD_TITLE)]);
    // #8932/#8968: `admin_import` restamps incoming rows to `ADMIN` and
    // refuses cross-owner `(title, namespace)` overwrites via `owner_guard`.
    // Align the pre-existing destination row's owner to `ADMIN` so this test
    // exercises same-owner merge detection (`#10411` F2) without weakening
    // cross-owner `owner_guard`.
    raw(&dest)
        .execute(
            "UPDATE memories SET metadata = json_set(metadata, '$.agent_id', ?1) WHERE id = ?2",
            rusqlite::params![ADMIN, OTHER_ID],
        )
        .expect("align dest row owner to ADMIN");
    assert_admin_refused(&dest, &body, REASON_CHILD_MERGED, 1).await;
    assert_eq!(atom_columns(&dest, OTHER_ID), ALL_NULL);
    assert_eq!(content(&dest, OTHER_ID), DEST_CONTENT);
}

// ── F3a: a row already present keeps its own columns ───────────────────────

/// The present row's content differs from the bundle's and the admin upsert
/// replaces it with the bundle's copy: the row now holds the exported memory,
/// so its columns follow it (never the exported text with the destination's
/// columns).
#[tokio::test]
async fn admin_import_row_replaced_by_the_bundle_takes_its_entry_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let body = admin_body(&src, None).await;
    let dest = dir.path().join("dest.db");
    seed_dest(&dest, &[(PARENT_ID, "parent")]);
    let (status, resp) = admin_import(&dest, &body).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(content(&dest, PARENT_ID), "content of parent");
    assert_eq!(atom_columns(&dest, PARENT_ID), FILLED_PARENT);
    assert_eq!(atom_columns(&dest, CHILD_ID), want_child());
}

/// The destination's own value for a present row that is the same memory.
const OWN_PARENT: AtomRow = (Some(7), None, None, None);

/// The present row is the same memory but already carries its own column
/// value: it keeps it, on the admin path and on both CLI paths.
#[tokio::test]
async fn present_row_with_its_own_columns_keeps_them_on_every_path_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let body = admin_body(&src, None).await;
    let own = |db: &Path| {
        seed_identical_parent(db);
        let changed = raw(db)
            .execute(
                "UPDATE memories SET atomised_into = 7 WHERE id = ?1",
                rusqlite::params![PARENT_ID],
            )
            .expect("own column");
        assert_eq!(changed, 1);
    };
    let admin_dest = dir.path().join("admin.db");
    own(&admin_dest);
    let (status, resp) = admin_import(&admin_dest, &body).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(atom_columns(&admin_dest, PARENT_ID), OWN_PARENT, "admin");
    assert_eq!(atom_columns(&admin_dest, CHILD_ID), want_child(), "admin");
    for (name, full) in [("convenience.db", false), ("full.db", true)] {
        let dest = dir.path().join(name);
        own(&dest);
        let (code, stderr) = import_into(&dest, &export(&src, full, 1), &[]);
        assert_eq!(code, Some(0), "{name}: {stderr}");
        assert_eq!(atom_columns(&dest, PARENT_ID), OWN_PARENT, "{name}");
        assert_eq!(atom_columns(&dest, CHILD_ID), want_child(), "{name}");
    }
}

/// A destination already holding the parent exactly as exported, all four
/// columns NULL (a retry after a partial restore): the entry fills it.
fn seed_identical_parent(db: &Path) {
    ai_memory(db).args(["stats"]).assert().success();
    let conn = ai_memory::db::open(db).expect("open dest db");
    ai_memory::db::insert(&conn, &memory(PARENT_ID, "parent")).expect("insert parent");
    conn.execute("DELETE FROM signed_events", [])
        .expect("clear synthetic dest signed_events");
    drop(conn);
    ai_memory(db).args(["stats"]).assert().success();
}

const FILLED_PARENT: AtomRow = (Some(1), None, None, None);

#[test]
fn identical_all_null_present_row_takes_its_entry_on_both_cli_paths_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    for (name, full) in [("convenience.db", false), ("full.db", true)] {
        let dest = dir.path().join(name);
        seed_identical_parent(&dest);
        let (code, stderr) = import_into(&dest, &export(&src, full, 1), &[]);
        assert_eq!(code, Some(0), "{name}: {stderr}");
        assert_eq!(atom_columns(&dest, PARENT_ID), FILLED_PARENT, "{name}");
        assert_eq!(atom_columns(&dest, CHILD_ID), want_child(), "{name}");
    }
}

#[tokio::test]
async fn identical_all_null_present_row_takes_its_entry_on_the_admin_path_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let body = admin_body(&src, None).await;
    let dest = dir.path().join("dest.db");
    seed_identical_parent(&dest);
    let (status, resp) = admin_import(&dest, &body).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(atom_columns(&dest, PARENT_ID), FILLED_PARENT);
    assert_eq!(atom_columns(&dest, CHILD_ID), want_child());
}

/// A present identical row that carries its own column keeps it.
#[tokio::test]
async fn identical_present_row_with_its_own_column_keeps_it_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let body = admin_body(&src, None).await;
    let bundle = export(&src, true, 1);
    for (name, admin) in [("admin.db", true), ("full.db", false)] {
        let dest = dir.path().join(name);
        seed_identical_parent(&dest);
        raw(&dest)
            .execute(
                "UPDATE memories SET atomised_into = 7 WHERE id = ?1",
                rusqlite::params![PARENT_ID],
            )
            .expect("own column");
        if admin {
            let (status, resp) = admin_import(&dest, &body).await;
            assert_eq!(status, StatusCode::OK, "{resp}");
        } else {
            let (code, stderr) = import_into(&dest, &bundle, &[]);
            assert_eq!(code, Some(0), "{name}: {stderr}");
        }
        assert_eq!(
            atom_columns(&dest, PARENT_ID),
            (Some(7), None, None, None),
            "{name}"
        );
        assert_eq!(atom_columns(&dest, CHILD_ID), want_child(), "{name}");
    }
}

/// `migrate` into a destination already holding the parent: an identical
/// all-NULL parent takes its entry, one carrying its own column keeps it.
/// `migrate` exists only under `sal`; the CI `sal` jobs run this cell.
#[cfg(feature = "sal")]
#[tokio::test]
async fn migrate_applies_the_shared_present_row_rule_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src_path = dir.path().join("src.db");
    seed(&src_path);
    let src = ai_memory::store::sqlite::SqliteStore::open(&src_path).expect("open source");
    for (name, own, want) in [
        ("fill.db", None, FILLED_PARENT),
        ("keep.db", Some(7_i64), (Some(7), None, None, None)),
    ] {
        let dest_path = dir.path().join(name);
        seed_identical_parent(&dest_path);
        if let Some(value) = own {
            raw(&dest_path)
                .execute(
                    "UPDATE memories SET atomised_into = ?1 WHERE id = ?2",
                    rusqlite::params![value, PARENT_ID],
                )
                .expect("own column");
        }
        let dst = ai_memory::store::sqlite::SqliteStore::open(&dest_path).expect("open dest");
        let report = ai_memory::migrate::migrate(&src, &dst, 10, None, false).await;
        assert!(report.errors.is_empty(), "{name}: {report:?}");
        assert_eq!(atom_columns(&dest_path, PARENT_ID), want, "{name}");
        assert_eq!(atom_columns(&dest_path, CHILD_ID), want_child(), "{name}");
    }
}

/// vote A-2: `migrate` counts and names the atom whose parent the namespace
/// filter left behind, restores it with `atom_of` NULL, and the text report
/// prints the count and the warning. `migrate` exists only under `sal`.
#[cfg(feature = "sal")]
#[tokio::test]
async fn migrate_counts_a_parent_left_behind_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src_path = dir.path().join("src.db");
    seed(&src_path);
    raw(&src_path)
        .execute(
            "UPDATE memories SET namespace = ?1 WHERE id = ?2",
            rusqlite::params![OTHER_NAMESPACE, PARENT_ID],
        )
        .expect("move the parent");
    let src = ai_memory::store::sqlite::SqliteStore::open(&src_path).expect("open source");
    let dest_path = fresh(dir.path(), "dest.db");
    let dst = ai_memory::store::sqlite::SqliteStore::open(&dest_path).expect("open dest");
    let report =
        ai_memory::migrate::migrate(&src, &dst, 10, Some(TEST_NAMESPACE.to_string()), false).await;
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(report.atom_parents_absent, 1, "{report:?}");
    assert_eq!(
        report.atom_parents_absent_warnings,
        vec![WARN_PARENT_ABSENT.to_string()]
    );
    assert_eq!(
        report.atom_parents_absent_text(),
        format!("  atom_parents_absent: 1\n    - {WARN_PARENT_ABSENT}")
    );
    assert_eq!(atom_columns(&dest_path, CHILD_ID), want_orphan());
    // `seed` places CHILD_ID and PLAIN_ID in TEST_NAMESPACE (PARENT_ID moved to
    // OTHER_NAMESPACE, SCREENED_ID expired), so two live rows migrate.
    assert_eq!(memory_count(&dest_path), 2);
}

// ── F4: the sidecar trait methods refuse a caller that is not admin ────────

/// The exact `PermissionDenied` each sidecar method returns to a caller
/// without `bypass_visibility` (`store::require_atom_columns_admin`).
#[cfg(feature = "sal")]
fn not_admin(action: &str) -> ai_memory::store::StoreError {
    ai_memory::store::StoreError::PermissionDenied {
        action: action.to_string(),
        target: "memories atomisation columns".to_string(),
        reason: "admin surface (export, import and migrate only)".to_string(),
    }
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn sidecar_methods_refuse_a_caller_that_is_not_admin_10411() {
    use ai_memory::store::CallerContext;
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("own.db");
    seed(&path);
    let before = (
        atom_columns(&path, PARENT_ID),
        atom_columns(&path, CHILD_ID),
    );
    let store = ai_memory::store::sqlite::SqliteStore::open(&path).expect("open store");
    let agent = CallerContext::for_agent(ADMIN);
    let read = store
        .read_atom_columns(&agent, &[PARENT_ID.to_string()])
        .await
        .expect_err("a caller that is not admin reads no sidecar");
    assert_eq!(read.to_string(), not_admin("read_atom_columns").to_string());
    let entries = [AtomColumnsDto {
        id: PARENT_ID.to_string(),
        atomised_into: Some(9),
        atom_of: None,
        mentioned_entity_id: None,
        kind_provenance: None,
    }];
    let apply = store
        .apply_atom_columns(&agent, &entries)
        .await
        .expect_err("a caller that is not admin writes no sidecar");
    assert_eq!(
        apply.to_string(),
        not_admin("apply_atom_columns").to_string()
    );
    let after = (
        atom_columns(&path, PARENT_ID),
        atom_columns(&path, CHILD_ID),
    );
    assert_eq!(after, before, "a refused apply changes no row");
}

// ── F3b: a quarantined parent is absent, with its own warning ──────────────

/// The convenience import (JSON and text receipt) into a destination holding
/// the parent quarantined: the child lands with `atom_of` NULL, the parent
/// row is untouched, and the loss is counted and named as quarantined.
#[test]
fn convenience_import_counts_a_quarantined_parent_as_absent_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let bundle = export(&src, false, 1);
    for json_receipt in [true, false] {
        let dest = dir.path().join(format!("dest-{json_receipt}.db"));
        seed_dest(&dest, &[(PARENT_ID, "parent")]);
        quarantine(&dest, PARENT_ID);
        if json_receipt {
            let (code, receipt, stderr) = import_receipt(&dest, &bundle);
            assert_eq!(code, Some(0), "{stderr}");
            assert_eq!(
                parents_absent(&receipt),
                (Some(1), vec![WARN_PARENT_QUARANTINED.to_string()])
            );
        } else {
            let (code, stderr) = import_into(&dest, &bundle, &[]);
            assert_eq!(code, Some(0), "{stderr}");
            assert!(stderr.contains(IMPORT_LINE_ONE), "{stderr}");
            assert!(
                stderr.contains(&format!("  {WARN_PARENT_QUARANTINED}")),
                "{stderr}"
            );
        }
        assert_eq!(atom_columns(&dest, CHILD_ID), want_orphan());
        assert_eq!(atom_columns(&dest, PARENT_ID), ALL_NULL);
        assert_eq!(content(&dest, PARENT_ID), DEST_CONTENT);
    }
}

#[tokio::test]
async fn admin_import_counts_a_quarantined_parent_as_absent_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let mut body = admin_body(&src, None).await;
    body["memories"]
        .as_array_mut()
        .expect("memories")
        .retain(|m| m["id"] == CHILD_ID);
    sidecar_mut(&mut body).retain(|e| e["id"] == CHILD_ID);
    let dest = dir.path().join("dest.db");
    seed_dest(&dest, &[(PARENT_ID, "parent")]);
    quarantine(&dest, PARENT_ID);
    let (status, resp) = admin_import(&dest, &body).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        parents_absent(&resp),
        (Some(1), vec![WARN_PARENT_QUARANTINED.to_string()])
    );
    assert_eq!(atom_columns(&dest, CHILD_ID), want_orphan());
    assert_eq!(memory_count(&dest), 2);
}

// ── F1: a parent the export left out, into an EMPTY destination ────────────

fn expire(db: &Path, id: &str) {
    raw(db)
        .execute(
            "UPDATE memories SET expires_at = ?1 WHERE id = ?2",
            rusqlite::params![EXPIRED_AT, id],
        )
        .expect("expire");
}

/// The atomiser's own copy of the parent id on the child (vote A-4).
fn stamp_atom_source_id(db: &Path) {
    let changed = raw(db)
        .execute(
            "UPDATE memories SET metadata = json_set(metadata, '$.' || ?1, ?2) WHERE id = ?3",
            rusqlite::params![ATOM_SOURCE_ID, PARENT_ID, CHILD_ID],
        )
        .expect("stamp atom_source_id");
    assert_eq!(changed, 1);
}

/// The child's sidecar entry exactly as the source holds it.
fn want_child_entry() -> Value {
    json!({
        "id": CHILD_ID,
        "atom_of": PARENT_ID,
        "mentioned_entity_id": ENTITY,
        "kind_provenance": PROVENANCE,
    })
}

/// vote A-2/A-3/A-4/A-6: our own backup with the parent left out (expired
/// or quarantined at the source), into an empty store, on both CLI paths.
/// The export counts the loss (stderr line; the convenience bundle also
/// carries the keys) and keeps the sidecar bytes as stored; the import exits
/// 0, restores the child with `atom_of` NULL and its other three columns,
/// keeps `metadata.atom_source_id`, and counts and names the loss.
#[test]
fn own_backup_with_a_left_out_parent_imports_with_atom_of_null_on_both_cli_paths_10411() {
    for (kind, leave_out) in [
        ("expired", expire as fn(&Path, &str)),
        ("quarantined", quarantine),
    ] {
        for full in [true, false] {
            let dir = TempDir::new().expect("tempdir");
            let src = dir.path().join("src.db");
            seed(&src);
            stamp_atom_source_id(&src);
            leave_out(&src, PARENT_ID);
            let (bundle, export_stderr) = export_with_stderr(&src, full, 2);
            let case = format!("{kind} parent, full={full}");
            assert!(
                export_stderr.contains(EXPORT_LINE_ONE),
                "{case}: {export_stderr}"
            );
            assert_eq!(
                sidecar_entry(&bundle, CHILD_ID),
                want_child_entry(),
                "{case}"
            );
            if full {
                assert!(bundle.get(PARENTS_ABSENT_KEY).is_none(), "{case}");
            } else {
                assert_eq!(
                    parents_absent(&bundle),
                    (Some(1), vec![WARN_PARENT_LEFT_OUT.to_string()]),
                    "{case}"
                );
            }
            let bundle_path = dir.path().join(format!("bundle-{kind}-{full}.json"));
            let before_bytes = serde_json::to_vec(&bundle).expect("bundle bytes");
            std::fs::write(&bundle_path, &before_bytes).expect("write bundle");
            let dest = fresh(dir.path(), "dest.db");
            let (code, receipt, stderr) = import_receipt_from_file(&dest, &bundle_path);
            assert_eq!(code, Some(0), "{case}: {stderr}");
            if full {
                assert!(
                    stderr.contains(
                        "warning: 1 atom(s) restored with atom_of NULL because the parent is absent"
                    ),
                    "{case}: full CLI import must print count line on stderr: {stderr}"
                );
                assert!(
                    stderr.contains(WARN_PARENT_ABSENT),
                    "{case}: full CLI import must print named warning on stderr: {stderr}"
                );
            }
            // vote A-3: the bundle sidecar on disk stays byte-unchanged by the import.
            assert_eq!(
                std::fs::read(&bundle_path).expect("read bundle after import"),
                before_bytes,
                "{case}: bundle bytes must be unchanged"
            );
            assert_eq!(
                sidecar_entry(&bundle, CHILD_ID),
                want_child_entry(),
                "{case}: sidecar still names original parent"
            );
            assert_eq!(
                parents_absent(&receipt),
                (Some(1), vec![WARN_PARENT_ABSENT.to_string()]),
                "{case}"
            );
            assert_eq!(atom_columns(&dest, CHILD_ID), want_orphan(), "{case}");
            assert_eq!(
                metadata_field(&dest, CHILD_ID, ATOM_SOURCE_ID).as_deref(),
                Some(PARENT_ID),
                "{case}"
            );
            assert_eq!(memory_count(&dest), 2, "{case}");
        }
    }
}

#[tokio::test]
async fn own_backup_with_a_left_out_parent_imports_with_atom_of_null_on_the_admin_path_10411() {
    for kind in ["expired", QUARANTINED, OTHER_NAMESPACE] {
        let dir = TempDir::new().expect("tempdir");
        let src = dir.path().join("src.db");
        seed(&src);
        match kind {
            "expired" => expire(&src, PARENT_ID),
            QUARANTINED => quarantine(&src, PARENT_ID),
            _ => {
                raw(&src)
                    .execute(
                        "UPDATE memories SET namespace = ?1 WHERE id = ?2",
                        rusqlite::params![OTHER_NAMESPACE, PARENT_ID],
                    )
                    .expect("move the parent");
            }
        }
        let body = admin_body(&src, Some(TEST_NAMESPACE)).await;
        assert_eq!(body_sidecar_entry(&body), want_child_entry(), "{kind}");
        let dest = fresh(dir.path(), "dest.db");
        let (status, resp) = admin_import(&dest, &body).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {resp}");
        assert_eq!(
            parents_absent(&resp),
            (Some(1), vec![WARN_PARENT_ABSENT.to_string()]),
            "{kind}"
        );
        assert_eq!(atom_columns(&dest, CHILD_ID), want_orphan(), "{kind}");
        assert_eq!(memory_count(&dest), 2, "{kind}");
    }
}

fn body_sidecar_entry(body: &Value) -> Value {
    sidecar_entry(body, CHILD_ID)
}

/// vote A-6: the admin export page counts the parent it does not carry.
#[tokio::test]
async fn admin_export_counts_a_left_out_parent_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    expire(&src, PARENT_ID);
    let (status, page) = send(
        &router_for(&src),
        "GET",
        &format!("{EXPORT_ROUTE}?limit=100"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        parents_absent(&page),
        (Some(1), vec![WARN_PARENT_LEFT_OUT.to_string()])
    );
    // A page that carries the parent counts nothing.
    let dir2 = TempDir::new().expect("tempdir");
    let whole = dir2.path().join("whole.db");
    seed(&whole);
    let (_, page) = send(
        &router_for(&whole),
        "GET",
        &format!("{EXPORT_ROUTE}?limit=100"),
        None,
    )
    .await;
    assert_eq!(parents_absent(&page), (Some(0), Vec::new()));
}

/// The bundle's order never decides: the parent listed after the child (in
/// memories[] and in the sidecar) is present, on every path.
#[tokio::test]
async fn a_parent_later_in_the_bundle_is_not_absent_on_every_path_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    for full in [true, false] {
        let bundle = export(&src, full, 1);
        for (order, b) in [("forward", bundle.clone()), ("reversed", reversed(&bundle))] {
            let dest = fresh(dir.path(), &format!("cli-{full}-{order}.db"));
            let (code, receipt, stderr) = import_receipt(&dest, &b);
            assert_eq!(code, Some(0), "full={full} {order}: {stderr}");
            assert_eq!(
                parents_absent(&receipt),
                (Some(0), Vec::new()),
                "full={full} {order}"
            );
            assert_eq!(
                atom_columns(&dest, CHILD_ID),
                want_child(),
                "full={full} {order}"
            );
            assert_eq!(
                atom_columns(&dest, PARENT_ID),
                FILLED_PARENT,
                "full={full} {order}"
            );
        }
    }
    let body = admin_body(&src, None).await;
    for (order, b) in [("forward", body.clone()), ("reversed", reversed(&body))] {
        let dest = fresh(dir.path(), &format!("admin-{order}.db"));
        let (status, resp) = admin_import(&dest, &b).await;
        assert_eq!(status, StatusCode::OK, "admin {order}: {resp}");
        assert_eq!(
            parents_absent(&resp),
            (Some(0), Vec::new()),
            "admin {order}"
        );
        assert_eq!(atom_columns(&dest, CHILD_ID), want_child(), "admin {order}");
    }
}

/// vote A-7: the parent arrives in a later import. The child row is present
/// with its own columns set, so the F3 present-row rule keeps it as stored
/// (`atom_of` stays NULL, no stored row is rewritten); the parent lands with
/// its own entry. Receipt numbers pinned for the docs.
#[tokio::test]
async fn reimport_after_the_parent_arrives_rewrites_no_stored_row_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let whole = export(&src, false, 1);
    let whole_full = export(&src, true, 1);
    let whole_admin = admin_body(&src, None).await;
    let left = dir.path().join("left.db");
    seed(&left);
    expire(&left, PARENT_ID);
    let partial = export(&left, false, 2);

    // CLI convenience, then CLI --full, then admin, each onto its own dest.
    for path in ["convenience", "full", "admin"] {
        let dest = fresh(dir.path(), &format!("{path}.db"));
        let (code, receipt, stderr) = import_receipt(&dest, &partial);
        assert_eq!(code, Some(0), "{path}: {stderr}");
        assert_eq!(receipt["imported"].as_u64(), Some(2), "{path}");
        assert_eq!(parents_absent(&receipt).0, Some(1), "{path}");
        assert_eq!(atom_columns(&dest, CHILD_ID), want_orphan(), "{path}");
        let second = match path {
            "convenience" => {
                let (code, receipt, stderr) = import_receipt(&dest, &whole);
                assert_eq!(code, Some(0), "{path}: {stderr}");
                assert_eq!(receipt["imported"].as_u64(), Some(1), "{path}");
                assert_eq!(receipt["idempotent_skipped"].as_u64(), Some(2), "{path}");
                receipt
            }
            "full" => {
                // `partial` was a v1 convenience import that emitted local
                // `memory.stored` rows on `dest` (#10830 S3-P1-2); clear them
                // before re-importing `whole_full` from `src`.
                raw(&dest)
                    .execute("DELETE FROM signed_events", [])
                    .expect("clear v1 partial signed_events");
                let (code, receipt, stderr) = import_receipt(&dest, &whole_full);
                assert_eq!(code, Some(0), "{path}: {stderr}");
                receipt
            }
            _ => {
                let (status, resp) = admin_import(&dest, &whole_admin).await;
                assert_eq!(status, StatusCode::OK, "{path}: {resp}");
                resp
            }
        };
        assert_eq!(parents_absent(&second), (Some(0), Vec::new()), "{path}");
        assert_eq!(atom_columns(&dest, CHILD_ID), want_orphan(), "{path}");
        assert_eq!(atom_columns(&dest, PARENT_ID), FILLED_PARENT, "{path}");
        assert_eq!(memory_count(&dest), 3, "{path}");
    }
}

/// Deterministic stub curator for exercising [`ai_memory::atomisation::Atomiser`]
/// past the tier gate on real SQLite stores without a live LLM process.
struct StubCurator;

impl ai_memory::atomisation::curator::Curator for StubCurator {
    fn decompose(
        &self,
        _body: &str,
        _max_atom_tokens: u32,
        _max_retries: u32,
    ) -> Result<
        Vec<ai_memory::atomisation::curator::Atom>,
        ai_memory::atomisation::curator::CuratorError,
    > {
        Ok(vec![
            ai_memory::atomisation::curator::Atom {
                text: "First extracted atomic fact from the source memory.".to_string(),
            },
            ai_memory::atomisation::curator::Atom {
                text: "Second extracted atomic fact from the source memory.".to_string(),
            },
        ])
    }
}

fn smart_atomiser() -> ai_memory::atomisation::Atomiser {
    ai_memory::atomisation::Atomiser::new(
        Box::new(StubCurator),
        None,
        ai_memory::atomisation::AtomiserConfig::default(),
        ai_memory::config::FeatureTier::Smart,
    )
}

/// vote A-1: every reader takes the orphan atom like an ordinary row: `get`
/// and `recall` return it, a re-export carries its entry with `atom_of`
/// absent and counts nothing, and `Atomiser::atomise_sync` at `Smart` tier
/// executes against SQLite without DB error, giving the orphan the exact
/// answer it gives the same atom with its parent present (and returning
/// `AlreadyAtomised` without re-atomising when `atomised_into` is non-NULL);
/// the import itself atomises nothing.
#[test]
fn an_orphan_atom_is_read_recalled_reexported_and_offered_to_atomisation_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let whole = fresh(dir.path(), "whole.db");
    let (code, stderr) = import_into(&whole, &export(&src, false, 1), &[]);
    assert_eq!(code, Some(0), "{stderr}");
    expire(&src, PARENT_ID);
    let orphan = fresh(dir.path(), "orphan.db");
    let (code, stderr) = import_into(&orphan, &export(&src, false, 2), &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(atom_columns(&orphan, CHILD_ID), want_orphan());
    assert_eq!(memory_count(&orphan), 2, "the import atomised nothing");

    let got = ai_memory(&orphan)
        .args(["get", CHILD_ID])
        .output()
        .expect("get");
    assert_eq!(got.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&got.stdout).contains("content of child"));

    let recalled = ai_memory(&orphan)
        .args(["--json", "recall", "content of child"])
        .output()
        .expect("recall");
    assert_eq!(recalled.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&recalled.stdout).contains(CHILD_ID));

    let (again, export_stderr) = export_with_stderr(&orphan, false, 0);
    assert!(!export_stderr.contains("atom_of parent"), "{export_stderr}");
    assert_eq!(
        sidecar_entry(&again, CHILD_ID),
        json!({
            "id": CHILD_ID,
            "mentioned_entity_id": ENTITY,
            "kind_provenance": PROVENANCE,
        })
    );
    assert_eq!(parents_absent(&again), (Some(0), Vec::new()));

    // Exercise the real Atomiser at Smart tier (past the Keyword gate, into
    // db::get + read_atomised_into + token check) on both orphan and whole.
    let atomiser = smart_atomiser();
    let orphan_conn = ai_memory::db::open(&orphan).expect("open orphan db");
    let whole_conn = ai_memory::db::open(&whole).expect("open whole db");
    let orphan_err = atomiser
        .atomise_sync(&orphan_conn, CHILD_ID, 50, false, AGENT)
        .expect_err("short atom must not re-atomise");
    let whole_err = atomiser
        .atomise_sync(&whole_conn, CHILD_ID, 50, false, AGENT)
        .expect_err("short atom with parent must not re-atomise");
    assert!(
        matches!(
            orphan_err,
            ai_memory::atomisation::AtomiseError::SourceTooSmall
        ),
        "expected SourceTooSmall on orphan, got {orphan_err:?}"
    );
    assert!(
        matches!(
            whole_err,
            ai_memory::atomisation::AtomiseError::SourceTooSmall
        ),
        "expected SourceTooSmall on whole, got {whole_err:?}"
    );
    drop(orphan_conn);
    drop(whole_conn);
    assert_eq!(atom_columns(&orphan, CHILD_ID), want_orphan());
    assert_eq!(memory_count(&orphan), 2);

    // vote A-1 (all three other columns non-NULL, atom_of NULL): a row with
    // atomised_into, mentioned_entity_id and kind_provenance all set and
    // atom_of NULL is read, recalled, re-exported (carrying all three with
    // atom_of absent and 0 absent parents) and offered to Atomiser::atomise_sync
    // without DB error, returning AlreadyAtomised without re-atomising.
    let changed = raw(&orphan)
        .execute(
            "UPDATE memories SET atomised_into = 1 WHERE id = ?1",
            rusqlite::params![CHILD_ID],
        )
        .expect("set atomised_into on orphan");
    assert_eq!(changed, 1);
    let want_three: AtomRow = (
        Some(1),
        None,
        Some(ENTITY.to_string()),
        Some(PROVENANCE.to_string()),
    );
    assert_eq!(atom_columns(&orphan, CHILD_ID), want_three);
    let got3 = ai_memory(&orphan)
        .args(["get", CHILD_ID])
        .output()
        .expect("get three-col orphan");
    assert_eq!(got3.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&got3.stdout).contains("content of child"));
    let recalled3 = ai_memory(&orphan)
        .args(["--json", "recall", "content of child"])
        .output()
        .expect("recall three-col orphan");
    assert_eq!(recalled3.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&recalled3.stdout).contains(CHILD_ID));
    let (again3, export_stderr3) = export_with_stderr(&orphan, false, 0);
    assert!(
        !export_stderr3.contains("atom_of parent"),
        "{export_stderr3}"
    );
    assert_eq!(
        sidecar_entry(&again3, CHILD_ID),
        json!({
            "id": CHILD_ID,
            "atomised_into": 1,
            "mentioned_entity_id": ENTITY,
            "kind_provenance": PROVENANCE,
        })
    );
    assert_eq!(parents_absent(&again3), (Some(0), Vec::new()));
    let orphan_conn3 = ai_memory::db::open(&orphan).expect("open three-col orphan db");
    let three_err = atomiser
        .atomise_sync(&orphan_conn3, CHILD_ID, 50, false, AGENT)
        .expect_err("three-col orphan with atomised_into=1 must not re-atomise");
    assert!(
        matches!(
            three_err,
            ai_memory::atomisation::AtomiseError::AlreadyAtomised {
                ref source_id,
                ref existing_atom_ids,
            } if source_id == CHILD_ID && existing_atom_ids.is_empty()
        ),
        "expected AlreadyAtomised on three-col orphan, got {three_err:?}"
    );
    drop(orphan_conn3);
    assert_eq!(atom_columns(&orphan, CHILD_ID), want_three);
    assert_eq!(memory_count(&orphan), 2, "must not re-atomise");
}

/// vote A-8: build a store through the real normal atomise path
/// (`Atomiser::atomise_sync` -> `write_atom` -> `archive_source`).
/// `archive_source` only sets `atomised_into`, `metadata.atomisation_archived_at`
/// and `updated_at` (no expiry, no lifecycle change) and every atom gets
/// `atom_of = Some(source_id)` and `expires_at = None`. A self-export of that
/// store carries the source and every atom, measuring 0 affected atoms.
#[test]
fn an_atomised_source_stays_in_its_own_export_so_the_count_is_zero_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = fresh(dir.path(), "atomised.db");
    let mut source_mem = memory(PARENT_ID, "over-budget source");
    source_mem.content = "First extracted atomic fact from the source memory. \
        Second extracted atomic fact from the source memory. \
        Additional detailed prose ensuring the source memory cleanly exceeds the \
        per-atom token budget so the normal atomisation engine runs write_atom \
        and archive_source end to end on this store."
        .to_string();
    let conn = ai_memory::db::open(&src).expect("open source db");
    ai_memory::db::insert(&conn, &source_mem).expect("insert source memory");
    let result = smart_atomiser()
        .atomise_sync(&conn, PARENT_ID, 20, false, AGENT)
        .expect("normal atomise path must succeed");
    assert_eq!(result.atom_count, 2);
    assert_eq!(result.atom_ids.len(), 2);
    drop(conn);

    // Confirm write_atom + archive_source stamped the real columns & metadata.
    assert_eq!(atom_columns(&src, PARENT_ID).0, Some(2));
    assert!(
        metadata_field(&src, PARENT_ID, "atomisation_archived_at").is_some(),
        "archive_source must stamp metadata.atomisation_archived_at"
    );
    for atom_id in &result.atom_ids {
        assert_eq!(
            atom_columns(&src, atom_id).1.as_deref(),
            Some(PARENT_ID),
            "minted atom must point atom_of at source"
        );
        assert_eq!(
            metadata_field(&src, atom_id, ATOM_SOURCE_ID).as_deref(),
            Some(PARENT_ID),
            "minted atom must carry metadata.atom_source_id"
        );
    }

    for full in [true, false] {
        let (bundle, stderr) = export_with_stderr(&src, full, 0);
        assert!(!stderr.contains("atom_of parent"), "full={full}: {stderr}");
        let mems = bundle["memories"].as_array().expect("memories");
        assert!(
            mems.iter().any(|m| m["id"] == PARENT_ID),
            "source must stay in export (full={full})"
        );
        for atom_id in &result.atom_ids {
            assert!(
                mems.iter().any(|m| m["id"] == atom_id.as_str()),
                "atom {atom_id} must be in export (full={full})"
            );
        }
        let sidecar = bundle[SIDECAR_KEY].as_array().expect("sidecar");
        assert_eq!(
            sidecar.len(),
            3,
            "sidecar carries source + 2 atoms (full={full})"
        );
        if !full {
            assert_eq!(parents_absent(&bundle), (Some(0), Vec::new()));
        }
    }
}

/// vote A-9: a self-referencing or cyclic `atom_of` still refuses, with its
/// exact reason, on both CLI paths and the admin path, writing nothing.
#[tokio::test]
async fn a_self_or_cyclic_parent_is_refused_on_every_path_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let self_parent = |b: &mut Value| {
        for e in sidecar_mut(b) {
            if e["id"] == CHILD_ID {
                e["atom_of"] = json!(CHILD_ID);
            }
        }
    };
    let cycle = |b: &mut Value| {
        for e in sidecar_mut(b) {
            if e["id"] == PARENT_ID {
                e["atom_of"] = json!(CHILD_ID);
            }
        }
    };
    for (tag, reason, mutate) in [
        ("self", REASON_SELF, &self_parent as &dyn Fn(&mut Value)),
        ("cycle", REASON_CYCLE, &cycle),
    ] {
        for full in [true, false] {
            let mut bundle = export(&src, full, 1);
            mutate(&mut bundle);
            let dest = fresh(dir.path(), &format!("cli-{tag}-{full}.db"));
            let (code, stderr) = import_into(&dest, &bundle, &[]);
            assert_cli_refused(&dest, code, &stderr, reason, 0);
        }
        let mut body = admin_body(&src, None).await;
        mutate(&mut body);
        let dest = fresh(dir.path(), &format!("admin-{tag}.db"));
        assert_admin_refused(&dest, &body, reason, 0).await;
    }
}

// ── call-2: a convenience reader without the key ───────────────────────────

#[test]
fn convenience_reader_without_the_key_restores_rows_with_null_columns_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let mut bundle = export(&src, false, 1);
    let side = bundle
        .as_object_mut()
        .expect("object")
        .remove(SIDECAR_KEY)
        .expect("the convenience export carries the sidecar");
    bundle["memory_atom_columns_unknown_to_this_reader"] = side;
    let dest = fresh(dir.path(), "dest.db");
    let (code, stderr) = import_into(&dest, &bundle, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(atom_columns(&dest, PARENT_ID), ALL_NULL);
    assert_eq!(atom_columns(&dest, CHILD_ID), ALL_NULL);
}

// ── shape and scale ────────────────────────────────────────────────────────

#[test]
fn a_duplicate_entry_is_refused_on_both_cli_paths_10411() {
    for full in [true, false] {
        let dir = TempDir::new().expect("tempdir");
        let src = dir.path().join("src.db");
        seed(&src);
        let mut bundle = export(&src, full, 1);
        sidecar_mut(&mut bundle).push(json!({ "id": PARENT_ID, "atomised_into": 2 }));
        let dest = fresh(dir.path(), "dest.db");
        let (code, stderr) = import_into(&dest, &bundle, &[]);
        assert_cli_refused(&dest, code, &stderr, REASON_DUPLICATE, 0);
    }
}

#[test]
fn an_unknown_spec_version_is_refused_with_the_exact_text_10411() {
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("src.db");
    seed(&src);
    let mut bundle = export(&src, true, 1);
    bundle["spec_version"] = json!("3");
    let dest = fresh(dir.path(), "dest.db");
    let (code, stderr) = import_into(&dest, &bundle, &[]);
    assert_cli_refused(&dest, code, &stderr, REASON_SPEC, 0);
}

#[test]
fn a_100k_entry_sidecar_is_checked_under_the_ceiling_10411() {
    let ids: Vec<String> = (0..SCALE_ENTRIES)
        .map(|i| format!("d0000000-0000-4000-8000-{i:012x}"))
        .collect();
    let entries: Vec<AtomColumnsDto> = ids
        .iter()
        .map(|id| AtomColumnsDto {
            id: id.clone(),
            atomised_into: Some(1),
            atom_of: None,
            mentioned_entity_id: None,
            kind_provenance: None,
        })
        .collect();
    let bundle_ids: HashSet<&str> = ids.iter().map(String::as_str).collect();
    let started = Instant::now();
    assert_eq!(check_bundle(&entries, &bundle_ids), Ok(()));
    assert!(started.elapsed() < SCALE_CEILING, "{:?}", started.elapsed());

    // The repeat at the very end is found, with its exact reason.
    let mut repeated = entries.clone();
    repeated.push(entries[SCALE_ENTRIES - 1].clone());
    let started = Instant::now();
    let refused = check_bundle(&repeated, &bundle_ids).expect_err("a repeat refuses");
    assert!(started.elapsed() < SCALE_CEILING, "{:?}", started.elapsed());
    assert_eq!(
        refused.reason,
        format!(
            "memory_atom_columns carries more than one entry for {}",
            ids[SCALE_ENTRIES - 1]
        )
    );
}

/// vote A-2 at scale: a 100K-long `atom_of` chain is checked in linear
/// time, the cycle that closes it is found with its exact reason, and an
/// export that leaves every parent out counts all 100K exactly while naming
/// only the capped first 50 plus one "more" entry.
#[test]
fn a_100k_atom_of_chain_and_100k_left_out_parents_stay_under_the_ceiling_10411() {
    let ids: Vec<String> = (0..SCALE_ENTRIES)
        .map(|i| format!("d0000000-0000-4000-8000-{i:012x}"))
        .collect();
    let chain: Vec<AtomColumnsDto> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| AtomColumnsDto {
            id: id.clone(),
            atomised_into: None,
            atom_of: i.checked_sub(1).map(|p| ids[p].clone()),
            mentioned_entity_id: None,
            kind_provenance: None,
        })
        .collect();
    let bundle_ids: HashSet<&str> = ids.iter().map(String::as_str).collect();
    let started = Instant::now();
    assert_eq!(check_bundle(&chain, &bundle_ids), Ok(()));
    assert!(started.elapsed() < SCALE_CEILING, "{:?}", started.elapsed());

    // Reversed 100K chain (head first, walking all 100K hops on iteration 0):
    // must also stay strictly linear under the ceiling (guards against O(N^2)
    // per-iteration HashSet::drain scans).
    let mut reversed_chain = chain.clone();
    reversed_chain.reverse();
    let started = Instant::now();
    assert_eq!(check_bundle(&reversed_chain, &bundle_ids), Ok(()));
    assert!(started.elapsed() < SCALE_CEILING, "{:?}", started.elapsed());

    let mut closed = chain.clone();
    closed[0].atom_of = Some(ids[SCALE_ENTRIES - 1].clone());
    let started = Instant::now();
    let refused = check_bundle(&closed, &bundle_ids).expect_err("a cycle refuses");
    assert!(started.elapsed() < SCALE_CEILING, "{:?}", started.elapsed());
    assert_eq!(
        refused.reason,
        format!(
            "memory_atom_columns entry {} is on an atom_of cycle inside this sidecar",
            ids[0]
        )
    );

    // Every entry names a parent the export does not carry.
    let orphans: Vec<AtomColumnsDto> = ids
        .iter()
        .map(|id| AtomColumnsDto {
            id: id.clone(),
            atomised_into: None,
            atom_of: Some(format!("{id}-gone")),
            mentioned_entity_id: None,
            kind_provenance: None,
        })
        .collect();
    let started = Instant::now();
    let left_out = parents_left_out(&orphans, &[]);
    assert!(started.elapsed() < SCALE_CEILING, "{:?}", started.elapsed());
    assert_eq!(left_out.total(), SCALE_ENTRIES);
    let warnings = left_out.warnings();
    assert_eq!(warnings.len(), PARENTS_ABSENT_NAMED_CAP + 1);
    assert_eq!(
        warnings.last().map(String::as_str),
        Some(
            format!(
                "{} more atom(s) with an absent atom_of parent are not named here",
                SCALE_ENTRIES - PARENTS_ABSENT_NAMED_CAP
            )
            .as_str()
        )
    );
}
