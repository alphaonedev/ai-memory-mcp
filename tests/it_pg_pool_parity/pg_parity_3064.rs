// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3064 lane L-PGP — postgres tool-parity regression suite.
//!
//! Issue #3064 ("MCP tools unreachable on postgres deployments") tracked a
//! set of `/api/v1` paths that a postgres-backed daemon refused with the
//! fail-closed `501 NOT IMPLEMENTED` envelope, because their handlers took
//! `app.db.lock()` (the empty scratch sqlite) with no SAL branch. This suite
//! is the proof-of-dispatch half of the control described in the module doc
//! of `tests/pg_supported_route_inventory_gate_2799.rs`: the inventory gate
//! makes the allow-list REVIEWABLE, and each test here makes one opened
//! entry BEHAVIOURALLY TRUE.
//!
//! Every family is asserted on BOTH backends through the SAME in-process
//! HTTP daemon so a wire-shape divergence cannot hide:
//!
//! * **sqlite** — always runs (default features included), over a temp DB
//!   under `.local-runs/` (project no-`/tmp` HARD RULE);
//! * **postgres** — gated on `feature = "sal-postgres"` + a live
//!   `AI_MEMORY_TEST_POSTGRES_URL`, and skipped cleanly (with a `skipping`
//!   line) when either is absent — the established pattern from
//!   `tests/serve_postgres_extended.rs`.
//!
//! Each family asserts three things:
//!
//! 1. the route returns the REAL result on postgres (a 200, never the 501
//!    envelope), proving the request reached a SAL-dispatching handler;
//! 2. the JSON envelope has the SAME SHAPE as the sqlite answer (wire-shape
//!    parity — the key set, not the row contents, which are per-backend);
//! 3. the DENIED path refuses identically on both backends (owner-isolation
//!    / cross-tenant), so opening the route did not open a leak.

// consolidated: promoted inner attribute to parent module
//
//
//
//

use std::path::PathBuf;
use std::sync::Arc;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, RwLock};

#[allow(unused_imports)]
use crate::common;
use common::{DAEMON_READY_TIMEOUT, free_port, pg_test_client, postgres_url, wait_for_http_ready};

/// Admin allow-list principal used by every fixture in this file.
const OWNER_AGENT: &str = "ai:pgparity-3064";
/// A second, unrelated principal — the DENIED half of every family.
const OTHER_AGENT: &str = "ai:pgparity-3064-intruder";

/// Tempdirs under `.local-runs/` (project no-`/tmp` HARD RULE).
fn fresh_dir(label: &str) -> tempfile::TempDir {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("pg-parity-3064");
    std::fs::create_dir_all(&root).ok();
    tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(&root)
        .expect("tempdir under .local-runs")
}

/// Shared `AppState` skeleton. `db` is ALWAYS a real sqlite handle (the
/// daemon opens one even on postgres — see `src/daemon_runtime.rs`), and the
/// `store` + `storage_backend` pair is what selects the backend a
/// SAL-dispatching handler actually reads.
#[cfg_attr(
    not(feature = "sal"),
    expect(
        clippy::needless_pass_by_value,
        reason = "`SalStore` is a ZST without `sal`, but under `sal` its inner \
                  `Arc<dyn MemoryStore>` is MOVED into the struct literal below; \
                  one signature keeps both feature legs building identically."
    )
)]
fn app_state_with(db: Db, backend: StorageBackend, store: SalStore) -> AppState {
    // #1570 — model an AUTHENTICATED deployment (api_key configured at boot)
    // so the admin-gated routes admit the fixture's header role-claims.
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let _ = &store;
    AppState {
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
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: backend,
        #[cfg(feature = "sal")]
        store: store.0,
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
        admin_agent_ids: Arc::new(vec![OWNER_AGENT.to_string(), OTHER_AGENT.to_string()]),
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

/// The SAL handle, present only under `feature = "sal"`. Wrapping it in a
/// newtype keeps `app_state_with`'s signature identical across feature legs
/// (the default-feature build has no `MemoryStore` trait at all).
#[cfg(feature = "sal")]
struct SalStore(Arc<dyn ai_memory::store::MemoryStore>);
#[cfg(not(feature = "sal"))]
struct SalStore(());

/// Build a sqlite-backed `AppState` over a real on-disk DB. Under `sal` the
/// `SqliteStore` is opened against the SAME file as `app.db`, so both views
/// see the same rows (exactly what `bootstrap_serve` does).
fn sqlite_app_state(path: &std::path::Path) -> AppState {
    let conn = ai_memory::db::open(path).expect("open sqlite fixture db");
    let db: Db = Arc::new(Mutex::new((
        conn,
        path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store = SalStore(Arc::new(
        ai_memory::store::sqlite::SqliteStore::open(path.to_path_buf()).expect("open SqliteStore"),
    ));
    #[cfg(not(feature = "sal"))]
    let store = SalStore(());
    app_state_with(db, StorageBackend::Sqlite, store)
}

/// Build a postgres-backed `AppState`. `app.db` is a throwaway in-memory
/// sqlite — deliberately EMPTY, so any handler that reads it instead of
/// `app.store` returns nothing and the test fails loudly.
#[cfg(feature = "sal-postgres")]
async fn postgres_app_state(url: &str) -> AppState {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let store = SalStore(Arc::new(
        ai_memory::store::postgres::PostgresStore::connect(url)
            .await
            .expect("connect postgres adapter"),
    ));
    app_state_with(db, StorageBackend::Postgres, store)
}

/// Spawn the in-process daemon for an already-built `AppState`.
async fn spawn(
    app_state: AppState,
) -> (
    String,
    Arc<Notify>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let shutdown = Arc::new(Notify::new());
    let shutdown_for_daemon = shutdown.clone();
    let addr_for_daemon = addr.clone();
    let handle = tokio::spawn(async move {
        ai_memory::daemon_runtime::serve_http_with_shutdown(
            &addr_for_daemon,
            api_key_state,
            app_state,
            shutdown_for_daemon,
        )
        .await
    });
    wait_for_http_ready(&addr, DAEMON_READY_TIMEOUT)
        .await
        .expect("daemon ready");
    (format!("http://{addr}"), shutdown, handle)
}

/// Sorted top-level key set of a JSON object — the wire-SHAPE fingerprint
/// the parity assertions compare across backends.
fn key_shape(v: &Value) -> Vec<String> {
    let mut keys: Vec<String> = v
        .as_object()
        .map_or_default(|o| o.keys().cloned().collect());
    keys.sort();
    keys
}

async fn store_memory(
    client: &reqwest::Client,
    base: &str,
    namespace: &str,
    title: &str,
    content: &str,
) -> String {
    let resp = client
        .post(format!("{base}/api/v1/memories"))
        .json(&json!({
            "tier": "long",
            "namespace": namespace,
            "title": title,
            "content": content,
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "system",
        }))
        .send()
        .await
        .expect("store POST");
    assert!(
        resp.status().is_success(),
        "store must succeed: status={}",
        resp.status()
    );
    let v: Value = resp.json().await.expect("store body");
    v["id"].as_str().expect("stored id").to_string()
}

/// Only the `sal`-gated F1 family builds a link chain (no other family needs
/// graph edges), so this helper carries the same gate.
#[cfg(feature = "sal")]
async fn link(client: &reqwest::Client, base: &str, source: &str, target: &str) {
    let resp = client
        .post(format!("{base}/api/v1/links"))
        .json(&json!({
            "source_id": source,
            "target_id": target,
            "relation": "related_to",
        }))
        .send()
        .await
        .expect("link POST");
    assert!(resp.status().is_success(), "link must succeed");
}

// ─────────────────────────────────────────────────────────────────────
// F1 — the bare `/api/v1/find_paths` alias
// ─────────────────────────────────────────────────────────────────────

/// Drive both the bare alias and its canonical twin over one daemon and
/// return `(alias_status, alias_body, kg_status, kg_body, denied_status)`.
#[cfg(feature = "sal")]
async fn f1_exercise(base: &str) -> (u16, Value, u16, Value, u16) {
    let client = pg_test_client(OWNER_AGENT);
    let ns = format!("f1-find-paths-{}", uuid::Uuid::new_v4());
    let a = store_memory(&client, base, &ns, "A", "node A").await;
    let b = store_memory(&client, base, &ns, "B", "node B").await;
    let c = store_memory(&client, base, &ns, "C", "node C").await;
    link(&client, base, &a, &b).await;
    link(&client, base, &b, &c).await;

    let body = json!({"source_id": a, "target_id": c, "max_depth": 5});
    let alias = client
        .post(format!("{base}/api/v1/find_paths"))
        .json(&body)
        .send()
        .await
        .expect("alias POST");
    let alias_status = alias.status().as_u16();
    let alias_body: Value = alias.json().await.expect("alias body");

    let kg = client
        .post(format!("{base}/api/v1/kg/find_paths"))
        .json(&body)
        .send()
        .await
        .expect("kg POST");
    let kg_status = kg.status().as_u16();
    let kg_body: Value = kg.json().await.expect("kg body");

    // DENIED half — a control-character id is refused by `validate_id`
    // BEFORE any storage access, on the alias exactly as on the twin.
    let denied = client
        .post(format!("{base}/api/v1/find_paths"))
        .json(&json!({"source_id": "bad\u{0}id", "target_id": "worse\u{0}id"}))
        .send()
        .await
        .expect("denied POST");
    let denied_status = denied.status().as_u16();

    (alias_status, alias_body, kg_status, kg_body, denied_status)
}

/// The alias must behave EXACTLY like `/api/v1/kg/find_paths` — same 200,
/// same envelope, same refusal — because `src/lib.rs` wires both paths to
/// the same handler. Before #3064 family F1 the alias was absent from
/// `postgres_endpoint_supported`, so a postgres daemon answered 501 for a
/// route whose twin it already served.
///
/// This is the ONE family whose sqlite leg is `sal`-gated:
/// `handlers::kg_find_paths` is compiled out without the feature and answers
/// `find_paths requires --features sal`, so there is no default-feature
/// behaviour to pin. F2 / F3 / F5's sqlite legs deliberately are NOT gated —
/// their handlers' sqlite paths compile in the default build, so the
/// default-feature CI leg exercises them for real instead of reporting a
/// vacuous `running 0 tests`.
#[cfg(feature = "sal")]
#[tokio::test(flavor = "multi_thread")]
async fn f1_find_paths_alias_matches_kg_find_paths_sqlite() {
    let dir = fresh_dir("f1-sqlite");
    let state = sqlite_app_state(&dir.path().join("f1.db"));
    let (base, shutdown, handle) = spawn(state).await;

    let (alias_status, alias_body, kg_status, kg_body, denied_status) = f1_exercise(&base).await;
    assert_eq!(alias_status, 200, "alias body={alias_body}");
    assert_eq!(kg_status, 200);
    assert_eq!(
        key_shape(&alias_body),
        key_shape(&kg_body),
        "alias and canonical envelopes must have the same shape"
    );
    assert!(
        !alias_body["paths"]
            .as_array()
            .expect("paths array")
            .is_empty(),
        "the A->B->C chain must yield at least one path: {alias_body}"
    );
    assert_eq!(denied_status, 400, "invalid ids must be refused");

    shutdown.notify_one();
    let _ = handle.await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn f1_find_paths_alias_matches_kg_find_paths_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping f1_find_paths_alias_matches_kg_find_paths_postgres");
        return;
    };
    let state = postgres_app_state(&url).await;
    let (base, shutdown, handle) = spawn(state).await;

    let (alias_status, alias_body, kg_status, kg_body, denied_status) = f1_exercise(&base).await;
    assert_ne!(
        alias_status, 501,
        "the bare find_paths alias must no longer be fail-closed on postgres: {alias_body}"
    );
    assert_eq!(alias_status, 200, "alias body={alias_body}");
    assert_eq!(kg_status, 200);
    assert_eq!(
        key_shape(&alias_body),
        key_shape(&kg_body),
        "alias and canonical envelopes must have the same shape on postgres"
    );
    assert!(
        !alias_body["paths"]
            .as_array()
            .expect("paths array")
            .is_empty(),
        "the A->B->C chain must yield at least one path on postgres: {alias_body}"
    );
    assert_eq!(
        denied_status, 400,
        "invalid ids must be refused on postgres"
    );

    shutdown.notify_one();
    let _ = handle.await;
}

// Keep the postgres-only helper referenced on non-pg legs so the sqlite
// build does not warn about an unused import.
#[cfg(not(feature = "sal-postgres"))]
#[allow(dead_code)]
fn _postgres_url_referenced() -> Option<String> {
    postgres_url()
}

// ─────────────────────────────────────────────────────────────────────
// F2 — `POST /api/v1/memory_smart_load`
// ─────────────────────────────────────────────────────────────────────

/// The exact top-level key set the `memory_smart_load` envelope carries on
/// BOTH backends. Pinned as a literal (not merely compared backend-to-backend)
/// so a change that drops a field on both at once still fails.
const F2_ENVELOPE_KEYS: &[&str] = &[
    "chosen_family",
    "chosen_family_source",
    "count",
    "intent",
    "k",
    "memories",
    "namespace",
    "score",
];

/// A deliberately ordinary operator intent. The routing decision is a pure
/// function of this string (no embedder is wired into the fixture), so the
/// chosen family is whatever `pick_family_for_intent` returns — the test
/// reads it back rather than hard-coding one, which keeps the assertion
/// about DISPATCH rather than about the keyword table's current tuning.
const F2_INTENT: &str = "load the recent project decisions and context";

async fn smart_load(client: &reqwest::Client, base: &str, ns: &str) -> (u16, Value) {
    let resp = client
        .post(format!("{base}/api/v1/memory_smart_load"))
        .json(&json!({"intent": F2_INTENT, "namespace": ns, "k": 20}))
        .send()
        .await
        .expect("smart_load POST");
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.expect("smart_load body");
    (status, body)
}

/// Drive smart_load over one daemon and return
/// `(probe_status, owner_body, intruder_body, stored_id, bad_intent_status)`.
///
/// The DENIED half is the real owner-isolation property, not a validation
/// stub: the family-tagged row is written by `OWNER_AGENT` with no explicit
/// `scope`, which `is_visible_to_caller` treats as PRIVATE, so a second
/// principal driving the identical request must not receive it.
async fn f2_exercise(base: &str) -> (u16, Value, Value, String, u16) {
    let owner = pg_test_client(OWNER_AGENT);
    let ns = format!("f2-smart-load-{}", uuid::Uuid::new_v4());

    // Probe first so the family the router picks is read from the wire.
    let (probe_status, probe) = smart_load(&owner, base, &ns).await;
    let family = probe["chosen_family"]
        .as_str()
        .expect("chosen_family")
        .to_string();

    let resp = owner
        .post(format!("{base}/api/v1/memories"))
        .json(&json!({
            "tier": "long",
            "namespace": ns,
            "title": "f2 family-tagged row",
            "content": "smart_load must surface this to its owner only",
            "tags": [],
            "priority": 9,
            "confidence": 1.0,
            "source": "system",
            "metadata": {"family": family},
        }))
        .send()
        .await
        .expect("store POST");
    assert!(
        resp.status().is_success(),
        "family-tagged store must succeed: status={}",
        resp.status()
    );
    let stored: Value = resp.json().await.expect("store body");
    let stored_id = stored["id"].as_str().expect("stored id").to_string();

    let (owner_status, owner_body) = smart_load(&owner, base, &ns).await;
    assert_eq!(owner_status, 200, "owner smart_load body={owner_body}");

    let intruder = pg_test_client(OTHER_AGENT);
    let (intruder_status, intruder_body) = smart_load(&intruder, base, &ns).await;
    assert_eq!(
        intruder_status, 200,
        "intruder smart_load body={intruder_body}"
    );

    // A missing `intent` is refused identically on both backends.
    let bad = owner
        .post(format!("{base}/api/v1/memory_smart_load"))
        .json(&json!({"namespace": ns}))
        .send()
        .await
        .expect("bad smart_load POST");
    let bad_status = bad.status().as_u16();

    (
        probe_status,
        owner_body,
        intruder_body,
        stored_id,
        bad_status,
    )
}

fn f2_assert(
    probe_status: u16,
    owner_body: &Value,
    intruder_body: &Value,
    stored_id: &str,
    bad_status: u16,
    backend: &str,
) {
    assert_eq!(probe_status, 200, "{backend}: probe body={owner_body}");
    assert_eq!(
        key_shape(owner_body),
        F2_ENVELOPE_KEYS
            .iter()
            .map(|k| (*k).to_string())
            .collect::<Vec<_>>(),
        "{backend}: smart_load envelope shape drifted"
    );
    assert_eq!(
        key_shape(intruder_body),
        key_shape(owner_body),
        "{backend}: the refused caller must get the SAME envelope shape, not a different one"
    );
    let ids: Vec<&str> = owner_body["memories"]
        .as_array()
        .expect("memories array")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(
        ids.contains(&stored_id),
        "{backend}: the owner's family-tagged row must be returned: {owner_body}"
    );
    let intruder_ids: Vec<&str> = intruder_body["memories"]
        .as_array()
        .expect("memories array")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(
        !intruder_ids.contains(&stored_id),
        "{backend}: a second principal must NOT see the owner's private \
         family-tagged row: {intruder_body}"
    );
    assert_eq!(
        bad_status, 400,
        "{backend}: a missing `intent` must be refused"
    );
}

/// smart_load wraps load_family. The sqlite leg pins the reference behaviour
/// the postgres leg must reproduce byte-for-byte in envelope shape.
#[tokio::test(flavor = "multi_thread")]
async fn f2_smart_load_wraps_load_family_sqlite() {
    let dir = fresh_dir("f2-sqlite");
    let state = sqlite_app_state(&dir.path().join("f2.db"));
    let (base, shutdown, handle) = spawn(state).await;

    let (probe, owner_body, intruder_body, id, bad) = f2_exercise(&base).await;
    f2_assert(probe, &owner_body, &intruder_body, &id, bad, "sqlite");

    shutdown.notify_one();
    let _ = handle.await;
}

/// The postgres leg. `app.db` is an EMPTY in-memory sqlite, so a handler that
/// read the scratch database instead of `app.store` would return zero
/// memories and fail the owner assertion — which is the whole point of the
/// proof.
#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn f2_smart_load_wraps_load_family_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping f2_smart_load_wraps_load_family_postgres");
        return;
    };
    let state = postgres_app_state(&url).await;
    let (base, shutdown, handle) = spawn(state).await;

    let (probe, owner_body, intruder_body, id, bad) = f2_exercise(&base).await;
    assert_ne!(
        probe, 501,
        "memory_smart_load must no longer be fail-closed on postgres"
    );
    f2_assert(probe, &owner_body, &intruder_body, &id, bad, "postgres");

    shutdown.notify_one();
    let _ = handle.await;
}

// ─────────────────────────────────────────────────────────────────────
// F3 — `POST /api/v1/memory_calibrate_confidence`
// ─────────────────────────────────────────────────────────────────────

/// The exact top-level key set of the `report` object, pinned as a literal so
/// a field dropped on BOTH backends at once still fails.
const F3_REPORT_KEYS: &[&str] = &["baselines", "total_observations", "window_days"];

/// Derived-confidence values seeded per backend. Three values give an ODD
/// count, so the median is the single central value (0.4) — the branch of the
/// #1915 median contract a two-value fixture would not exercise — and they
/// land in three DISTINCT histogram buckets, so a bucket-indexing divergence
/// between the adapters cannot hide.
const F3_VALUES: [f64; 3] = [0.2, 0.4, 0.6];
const F3_SOURCE: &str = "system";

/// Drive the calibration sweep and return
/// `(status, body, negative_days_status, huge_days_status)`.
async fn f3_call(client: &reqwest::Client, base: &str) -> (u16, Value, u16, u16) {
    let resp = client
        .post(format!("{base}/api/v1/memory_calibrate_confidence"))
        .json(&json!({"days": 30}))
        .send()
        .await
        .expect("calibrate POST");
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.expect("calibrate body");

    // DENIED half — the two bounded-window refusals. A caller-controlled
    // window must never reach chrono's panicking duration arithmetic (#3384),
    // and the refusal must be identical on both backends.
    let negative = client
        .post(format!("{base}/api/v1/memory_calibrate_confidence"))
        .json(&json!({"days": -1}))
        .send()
        .await
        .expect("negative days POST");
    let negative_status = negative.status().as_u16();
    let negative_body: Value = negative.json().await.expect("negative body");
    assert!(
        negative_body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("non-negative"),
        "negative days must be refused by message: {negative_body}"
    );

    let huge = client
        .post(format!("{base}/api/v1/memory_calibrate_confidence"))
        .json(&json!({"days": i64::MAX}))
        .send()
        .await
        .expect("huge days POST");
    let huge_status = huge.status().as_u16();
    let huge_body: Value = huge.json().await.expect("huge body");
    assert!(
        huge_body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("must not exceed 36500"),
        "an unbounded window must be refused by message: {huge_body}"
    );

    (status, body, negative_status, huge_status)
}

/// Locate the baseline for the seeded `(namespace, source)` group and assert
/// the aggregation matches the seeded values on either backend.
fn f3_assert(body: &Value, ns: &str, backend: &str) {
    let report = &body["report"];
    assert_eq!(
        key_shape(report),
        F3_REPORT_KEYS
            .iter()
            .map(|k| (*k).to_string())
            .collect::<Vec<_>>(),
        "{backend}: calibration report shape drifted: {body}"
    );
    assert_eq!(report["window_days"].as_i64(), Some(30), "{backend}");
    let baseline = report["baselines"]
        .as_array()
        .expect("baselines array")
        .iter()
        .find(|b| b["namespace"].as_str() == Some(ns))
        .unwrap_or_else(|| panic!("{backend}: no baseline for the seeded namespace {ns}: {body}"));
    assert_eq!(baseline["source"].as_str(), Some(F3_SOURCE), "{backend}");
    assert_eq!(baseline["count"].as_u64(), Some(3), "{backend}: {baseline}");
    let median = baseline["median"].as_f64().expect("median");
    assert!(
        (median - 0.4).abs() < 1e-9,
        "{backend}: odd-count median must be the single central value: {baseline}"
    );
    let mean = baseline["mean"].as_f64().expect("mean");
    assert!(
        (mean - 0.4).abs() < 1e-9,
        "{backend}: mean drifted: {baseline}"
    );
    let buckets: Vec<u64> = baseline["buckets"]
        .as_array()
        .expect("buckets array")
        .iter()
        .map(|b| b.as_u64().unwrap_or_default())
        .collect();
    assert_eq!(
        buckets,
        vec![0, 0, 1, 0, 1, 0, 1, 0, 0, 0],
        "{backend}: histogram bucketing diverged: {baseline}"
    );
    // No `recall_observations` row correlates with these seeds, so the
    // optional evidence fields are an honest `null`, never a misleading 0.0.
    assert!(
        baseline["consumption_utility"].is_null(),
        "{backend}: unjudged rows must report null, not 0.0: {baseline}"
    );
    assert!(
        report["total_observations"].as_u64().unwrap_or_default() >= 3,
        "{backend}: total_observations must count the seeded window: {report}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn f3_calibrate_confidence_sqlite() {
    let dir = fresh_dir("f3-sqlite");
    let db_path = dir.path().join("f3.db");
    let state = sqlite_app_state(&db_path);
    let (base, shutdown, handle) = spawn(state).await;

    let client = pg_test_client(OWNER_AGENT);
    let ns = format!("f3-calibrate-{}", uuid::Uuid::new_v4());
    let id = store_memory(&client, &base, &ns, "f3 seed", "calibration seed row").await;

    // Seed the shadow observations on a SECOND connection to the same WAL
    // database — the daemon's own handle stays untouched.
    {
        let conn = ai_memory::db::open(&db_path).expect("seed connection");
        let now = chrono::Utc::now().to_rfc3339();
        for v in F3_VALUES {
            conn.execute(
                "INSERT INTO confidence_shadow_observations
                     (memory_id, namespace, source, caller_confidence,
                      derived_confidence, signals, observed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, '{}', ?6)",
                rusqlite::params![&id, &ns, F3_SOURCE, 0.5_f64, v, &now],
            )
            .expect("seed shadow observation");
        }
    }

    let (status, body, negative, huge) = f3_call(&client, &base).await;
    assert_eq!(status, 200, "sqlite calibrate body={body}");
    f3_assert(&body, &ns, "sqlite");
    assert_eq!(negative, 400);
    assert_eq!(huge, 400);

    shutdown.notify_one();
    let _ = handle.await;
}

/// The postgres leg SEEDS THE POSTGRES TABLE directly and asserts the report
/// reflects those rows. This is the discriminating proof: `app.db` on this
/// daemon is an EMPTY in-memory sqlite that also carries a
/// `confidence_shadow_observations` table, so a handler that swept the
/// scratch database would report an all-zero calibration — plausible-looking
/// and completely wrong — and the seeded baseline would be absent.
#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn f3_calibrate_confidence_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping f3_calibrate_confidence_postgres");
        return;
    };
    let state = postgres_app_state(&url).await;
    let (base, shutdown, handle) = spawn(state).await;

    let client = pg_test_client(OWNER_AGENT);
    let ns = format!("f3-calibrate-{}", uuid::Uuid::new_v4());
    let id = store_memory(&client, &base, &ns, "f3 seed", "calibration seed row").await;

    {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .expect("seed pool");
        let now = chrono::Utc::now().to_rfc3339();
        for v in F3_VALUES {
            sqlx::query(
                "INSERT INTO confidence_shadow_observations
                     (memory_id, namespace, source, caller_confidence,
                      derived_confidence, signals, observed_at)
                 VALUES ($1, $2, $3, $4, $5, '{}', $6)",
            )
            .bind(&id)
            .bind(&ns)
            .bind(F3_SOURCE)
            .bind(0.5_f64)
            .bind(v)
            .bind(&now)
            .execute(&pool)
            .await
            .expect("seed shadow observation");
        }
        pool.close().await;
    }

    let (status, body, negative, huge) = f3_call(&client, &base).await;
    assert_ne!(
        status, 501,
        "memory_calibrate_confidence must no longer be fail-closed on postgres: {body}"
    );
    assert_eq!(status, 200, "postgres calibrate body={body}");
    f3_assert(&body, &ns, "postgres");
    assert_eq!(negative, 400);
    assert_eq!(huge, 400);

    shutdown.notify_one();
    let _ = handle.await;
}

// ─────────────────────────────────────────────────────────────────────
// F5 — `POST /api/v1/memory_atomise`
// ─────────────────────────────────────────────────────────────────────

/// Drive atomise and return `(status, body, missing_id_status, bad_tokens_status)`.
async fn f5_exercise(base: &str) -> (u16, Value, u16, u16) {
    let client = pg_test_client(OWNER_AGENT);
    let resp = client
        .post(format!("{base}/api/v1/memory_atomise"))
        .json(&json!({"memory_id": "any-id-at-all"}))
        .send()
        .await
        .expect("atomise POST");
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.expect("atomise body");

    // DENIED half — the argument validation the storage-free prologue owns.
    // A missing `memory_id` and an out-of-range `max_atom_tokens` must be
    // refused identically on both backends, BEFORE the tier gate.
    let missing = client
        .post(format!("{base}/api/v1/memory_atomise"))
        .json(&json!({}))
        .send()
        .await
        .expect("missing id POST");
    let missing_status = missing.status().as_u16();

    let bad_tokens = client
        .post(format!("{base}/api/v1/memory_atomise"))
        .json(&json!({"memory_id": "x", "max_atom_tokens": 999_999}))
        .send()
        .await
        .expect("bad tokens POST");
    let bad_status = bad_tokens.status().as_u16();
    let bad_body: Value = bad_tokens.json().await.expect("bad tokens body");
    assert!(
        bad_body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("out of range"),
        "an out-of-range max_atom_tokens must be refused by message: {bad_body}"
    );

    (status, body, missing_status, bad_status)
}

fn f5_assert(status: u16, body: &Value, missing: u16, bad: u16, backend: &str) {
    assert_eq!(status, 200, "{backend}: atomise body={body}");
    // The tier-locked advisory envelope — 200 OK, not an error shape.
    assert_eq!(
        key_shape(body),
        vec![
            "current_tier".to_string(),
            "required_tier".to_string(),
            // The wire key is HYPHENATED (`field_names::TIER_LOCKED`); pinning
            // the literal here is what catches a rename on either backend.
            "tier-locked".to_string(),
        ],
        "{backend}: tier-locked envelope shape drifted: {body}"
    );
    assert_eq!(
        body["tier-locked"].as_str(),
        Some("memory_atomise requires smart tier or higher"),
        "{backend}"
    );
    assert_eq!(body["required_tier"].as_str(), Some("smart"), "{backend}");
    assert_eq!(
        missing, 400,
        "{backend}: a missing memory_id must be refused"
    );
    assert_eq!(
        bad, 400,
        "{backend}: an out-of-range max_atom_tokens must be refused"
    );
}

/// The HTTP atomise surface is storage-free on BOTH backends: the call site
/// owns no `AtomiseToolHandler`, so the tier-locked envelope is the complete
/// answer. The sqlite leg pins the reference bytes.
#[tokio::test(flavor = "multi_thread")]
async fn f5_atomise_tier_locked_sqlite() {
    let dir = fresh_dir("f5-sqlite");
    let state = sqlite_app_state(&dir.path().join("f5.db"));
    let (base, shutdown, handle) = spawn(state).await;

    let (status, body, missing, bad) = f5_exercise(&base).await;
    f5_assert(status, &body, missing, bad, "sqlite");

    shutdown.notify_one();
    let _ = handle.await;
}

/// The postgres leg must return the SAME envelope, not a 501. A 501 would
/// have implied the route works on a sqlite daemon — which the sqlite leg
/// above proves it does not.
#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn f5_atomise_tier_locked_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping f5_atomise_tier_locked_postgres");
        return;
    };
    let state = postgres_app_state(&url).await;
    let (base, shutdown, handle) = spawn(state).await;

    let (status, body, missing, bad) = f5_exercise(&base).await;
    assert_ne!(
        status, 501,
        "memory_atomise must no longer be fail-closed on postgres: {body}"
    );
    f5_assert(status, &body, missing, bad, "postgres");

    shutdown.notify_one();
    let _ = handle.await;
}
