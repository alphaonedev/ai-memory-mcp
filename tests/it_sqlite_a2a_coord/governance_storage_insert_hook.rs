// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// consolidated: promoted inner attribute to parent module
// #825: integration test functions are unavoidably long because each
// covers an end-to-end scenario with full setup/probe/teardown. The
// `--features sal-postgres` build path adds extra setup lines (postgres
// concurrent-init retry shim, AGE extension probe) that push some
// functions past the clippy::pedantic 100-line ceiling. Apply file-wide
// rather than peppering every test fn.
// consolidated: promoted inner attribute to parent module

//! v0.7.0 L1-6 Deliverable E — substrate `storage::insert` governance
//! pre-write hook integration tests (issue #691).
//!
//! The hook ([`ai_memory::storage::GOVERNANCE_PRE_WRITE`]) is a
//! process-wide `OnceLock<Box<Fn>>` consulted by every
//! `storage::insert*` callsite BEFORE the SQL `INSERT`. Refusal
//! returns `MemoryError::RefusedByGovernance(reason)` with no row
//! written.
//!
//! ## Test architecture under the `OnceLock` constraint
//!
//! A `OnceLock` can only be `.set` once for the process lifetime.
//! The in-process tests in this file therefore install a SINGLE
//! "dispatcher" closure that reads its verdict from a process-wide
//! `Mutex<HookMode>`; each test acquires a serializing mutex, sets
//! the desired mode, and exercises the path. Test 5 spawns the
//! `ai-memory` binary as a subprocess so it gets its own fresh
//! process (no shared `OnceLock`).
//!
//! ## Audit-clean property
//!
//! 1. `hook_set_to_allow_lets_write_through` — Allow verdict → insert
//!    succeeds and the row lands.
//! 2. `hook_set_to_refuse_returns_typed_error` — Refuse verdict →
//!    `MemoryError::RefusedByGovernance(reason)` AND no row written.
//! 3. `hook_refusal_propagates_via_anyhow_downcast` — pre-write hook
//!    refusal wraps in `anyhow::Error` and survives the
//!    `MemoryError::from(anyhow::Error)` conversion at the handler
//!    boundary.
//! 4. `refusal_maps_to_http_403` — drives a real `ai-memory serve`
//!    subprocess with a pre-seeded operator-signed refuse rule on
//!    `Custom { custom_kind = "memory_write" }`; POST
//!    `/api/v1/memories` to a matching namespace returns 403 with
//!    code `GOVERNANCE_REFUSED`.
//! 5. `cli_one_shot_does_not_install_hook` — spawns `ai-memory store`
//!    with a refuse rule already seeded in the DB and asserts the
//!    write succeeds (CLI direct ops are intentionally outside the
//!    hook's scope).

use ai_memory::models::ConfidenceSource;
use std::sync::{Mutex, OnceLock};

use ai_memory::db;
use ai_memory::errors::MemoryError;
use ai_memory::models::{Memory, MemoryKind, Tier};
use ai_memory::storage::{self, GovernanceRefusal};

#[allow(unused_imports)]
use crate::common;
use common::{free_port, fresh_conn};

/// #1721 — project-local scratch DB path (no files under /tmp; CLAUDE.md
/// hard rule). One fresh uuid-named DB per call under the gitignored
/// `.local-runs/` tree.
fn scratch_db(infix: &str) -> std::path::PathBuf {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("governance-storage-insert-hook");
    std::fs::create_dir_all(&root).ok();
    root.join(format!("{infix}-{}.db", uuid::Uuid::new_v4()))
}

// ---------------------------------------------------------------------------
// Process-wide hook dispatcher (OnceLock workaround)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum HookMode {
    Allow,
    Refuse(String),
}

static HOOK_MODE: OnceLock<Mutex<HookMode>> = OnceLock::new();
static HOOK_FIRE_COUNT: OnceLock<std::sync::atomic::AtomicU64> = OnceLock::new();

fn hook_mode_slot() -> &'static Mutex<HookMode> {
    HOOK_MODE.get_or_init(|| Mutex::new(HookMode::Allow))
}

fn hook_fire_count() -> &'static std::sync::atomic::AtomicU64 {
    HOOK_FIRE_COUNT.get_or_init(|| std::sync::atomic::AtomicU64::new(0))
}

/// Per-test serialization mutex. Every in-process test in this file
/// must `let _g = test_serial().lock().unwrap();` at entry so the
/// shared `HOOK_MODE` state can't race across parallel test runners.
fn test_serial() -> &'static Mutex<()> {
    static M: OnceLock<Mutex<()>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(()))
}

/// Install the in-process dispatcher exactly once. Idempotent —
/// every test calls this; only the first call actually installs.
/// Subsequent calls observe the OnceLock-already-set state and
/// proceed; the dispatcher closure picks up the per-test mode via
/// `hook_mode_slot()`.
fn ensure_hook_installed() {
    let _ = storage::GOVERNANCE_PRE_WRITE.set(Box::new(|_mem: &Memory| {
        hook_fire_count().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guard = hook_mode_slot().lock().expect("hook mode mutex poisoned");
        match &*guard {
            HookMode::Allow => Ok(()),
            HookMode::Refuse(reason) => Err(reason.clone()),
        }
    }));
}

fn set_mode(mode: HookMode) {
    *hook_mode_slot().lock().expect("hook mode mutex poisoned") = mode;
}

// ---------------------------------------------------------------------------
// In-process helpers
// ---------------------------------------------------------------------------

fn fresh_memory(title: &str, ns: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: "test content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        ..Memory::default()
    }
}

// ---------------------------------------------------------------------------
// Test 1: Allow verdict → insert succeeds, row lands
// ---------------------------------------------------------------------------

#[test]
fn hook_set_to_allow_lets_write_through() {
    let _g = test_serial().lock().unwrap();
    ensure_hook_installed();
    set_mode(HookMode::Allow);

    let conn = fresh_conn();
    let mem = fresh_memory("allow path", "test/allow");
    let before = hook_fire_count().load(std::sync::atomic::Ordering::SeqCst);

    let id = db::insert(&conn, &mem).expect("Allow verdict must not refuse");

    let after = hook_fire_count().load(std::sync::atomic::Ordering::SeqCst);
    assert!(after > before, "hook must fire on every insert");

    // Row landed under the returned id.
    let row = db::get(&conn, &id).unwrap().expect("row must exist");
    assert_eq!(row.title, "allow path");
    assert_eq!(row.namespace, "test/allow");
}

// ---------------------------------------------------------------------------
// Test 2: Refuse verdict → typed error, no row written
// ---------------------------------------------------------------------------

#[test]
fn hook_set_to_refuse_returns_typed_error() {
    let _g = test_serial().lock().unwrap();
    ensure_hook_installed();
    set_mode(HookMode::Refuse("test refusal".to_string()));

    let conn = fresh_conn();
    let mem = fresh_memory("refused path", "test/refuse");

    let err = db::insert(&conn, &mem).expect_err("Refuse verdict must surface as Err");

    // Downcast through the anyhow chain.
    let refusal = err
        .downcast_ref::<GovernanceRefusal>()
        .expect("must wrap GovernanceRefusal");
    assert_eq!(refusal.reason, "test refusal");

    // Transaction-clean refusal: no row written.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'test/refuse'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0, "refusal must not leave a row behind");

    // Restore Allow for subsequent tests.
    set_mode(HookMode::Allow);
}

// ---------------------------------------------------------------------------
// Test 3: Anyhow-chain round-trips to MemoryError::RefusedByGovernance
// ---------------------------------------------------------------------------

#[test]
fn hook_refusal_propagates_via_anyhow_downcast() {
    let _g = test_serial().lock().unwrap();
    ensure_hook_installed();
    set_mode(HookMode::Refuse("downcast-test".to_string()));

    let conn = fresh_conn();
    let mem = fresh_memory("downcast", "test/downcast");

    let err = db::insert(&conn, &mem).expect_err("refuse must error");
    let mapped: MemoryError = err.into();
    match mapped {
        MemoryError::RefusedByGovernance(r) => assert_eq!(r, "downcast-test"),
        other => panic!("expected RefusedByGovernance, got {other:?}"),
    }

    set_mode(HookMode::Allow);
}

// ---------------------------------------------------------------------------
// Test 4: Refuse path applies to insert_with_conflict (Error) +
//         insert_if_newer (federation path) too
// ---------------------------------------------------------------------------

#[test]
fn hook_gates_all_three_insert_paths() {
    let _g = test_serial().lock().unwrap();
    ensure_hook_installed();
    set_mode(HookMode::Refuse("blanket refusal".to_string()));

    let conn = fresh_conn();
    let mem = fresh_memory("blanket", "test/blanket");

    let e1 = db::insert(&conn, &mem).expect_err("insert must refuse");
    assert!(e1.downcast_ref::<GovernanceRefusal>().is_some());

    let e2 = db::insert_with_conflict(&conn, &mem, storage::ConflictMode::Error)
        .expect_err("insert_with_conflict(Error) must refuse");
    assert!(e2.downcast_ref::<GovernanceRefusal>().is_some());

    let e3 = db::insert_with_conflict(&conn, &mem, storage::ConflictMode::Merge)
        .expect_err("insert_with_conflict(Merge) must refuse");
    assert!(e3.downcast_ref::<GovernanceRefusal>().is_some());

    let e4 = db::insert_if_newer(&conn, &mem).expect_err("insert_if_newer must refuse");
    assert!(e4.downcast_ref::<GovernanceRefusal>().is_some());

    // No rows landed on any path.
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0, "no insert path may have written a row");

    set_mode(HookMode::Allow);
}

// ---------------------------------------------------------------------------
// Test 5: CLI one-shot does NOT install the hook
//
// Spawns the `ai-memory store` binary against a fresh DB seeded with
// a (substrate-internal-perspective) refuse rule. The CLI invocation
// must succeed because the hook is only installed in the daemon's
// `serve` boot path. The substrate rules table is consulted only by
// the in-process hook closure; CLI never installs the closure, so
// CLI writes proceed unconditionally — which is the operator
// standing-directive contract.
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn cli_one_shot_does_not_install_hook() {
    // Project-local scratch DB (no /tmp writes — CLAUDE.md hard rule).
    let db_path = scratch_db("ai-memory-l16e-cli");
    let bin = env!("CARGO_BIN_EXE_ai-memory");

    // Seed a refuse rule into the DB BEFORE the CLI runs. We open
    // the DB to materialize the schema, then INSERT a governance_rules
    // row directly. If the daemon hook had been installed in the CLI
    // path, the subsequent `store` would refuse; instead it must
    // succeed (CLI is intentionally outside the hook's scope).
    {
        let conn = db::open(&db_path).expect("open seed db");
        let now = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO governance_rules \
             (id, kind, matcher, severity, reason, namespace, created_by, \
              created_at, enabled, signature, attest_level) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10)",
            rusqlite::params![
                "R-cli-test",
                "custom",
                r#"{"kind":"memory_write"}"#,
                "refuse",
                "CLI must NOT see this refusal",
                "_global",
                "test",
                now,
                1,
                "unsigned",
            ],
        )
        .expect("seed rule");
    }

    // Now run `ai-memory store` against the seeded DB.
    let output = std::process::Command::new(bin)
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0")
        .env(
            ai_memory::identity::test_key_dir::TEST_WITNESS_GUARD_ENV,
            "1",
        )
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "store",
            "--tier",
            "long",
            "--namespace",
            "cli-test-namespace",
            "--title",
            "cli-store-allowed",
            "--content",
            "cli writes must not consult the daemon hook",
        ])
        .output()
        .expect("spawn ai-memory");

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "CLI store must succeed despite a refuse rule in the DB \
         (the daemon hook is intentionally NOT installed in CLI mode); \
         stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stderr.to_lowercase().contains("governance-refused")
            && !stderr.to_lowercase().contains("governance_refused"),
        "CLI must NOT surface a governance refusal; stderr={stderr}"
    );

    // Verify the row actually landed.
    {
        let conn = db::open(&db_path).expect("reopen db");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
                rusqlite::params!["cli-test-namespace"],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "CLI-stored row must be present");
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}

// ---------------------------------------------------------------------------
// Test 6: HTTP daemon → 403 GOVERNANCE_REFUSED end-to-end
//
// Spawns `ai-memory serve` against a fresh DB seeded with a refuse
// rule on `Custom { kind = "memory_write" }`. POST a memory; the
// substrate's installed hook short-circuits with a refusal which the
// HTTP handler maps to 403 / `GOVERNANCE_REFUSED`.
// ---------------------------------------------------------------------------

/// Number of times [`spawn_healthy_serve`] re-rolls the ephemeral port
/// when the daemon child loses the `free_port()` TOCTOU race and exits
/// with a bind error before `/health` comes up. A genuine startup crash
/// carries different stderr and is surfaced immediately, never retried.
const SPAWN_BIND_RETRY_ATTEMPTS: usize = 5;

/// Substring the daemon's `bind` error carries on an ephemeral-port
/// collision — `std::io::Error` for `EADDRINUSE` renders as this on both
/// Linux and macOS. Distinguishes a retryable port race from a real crash.
const BIND_IN_USE_MARKER: &str = "Address already in use";

/// Spawn the governance-rule `serve` child (operator-pubkey scoped) and
/// wait for `/health`, retrying on the `free_port()` TOCTOU bind race
/// (see [`SPAWN_BIND_RETRY_ATTEMPTS`]). The child's stderr is captured so
/// a retryable port collision is told apart from a genuine startup crash,
/// which is surfaced immediately with its stderr. Returns the live child
/// and its bound port.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn spawn_healthy_serve(
    bin: &str,
    db_path: &std::path::Path,
    pub_b64: &str,
) -> (std::process::Child, u16, common::tls::TestTls) {
    use std::io::{BufRead, BufReader};
    // #3705 — the daemon refuses every plaintext bind: mint a leaf beside
    // the db and probe it with curl `--cacert` (full verification).
    let tls = common::tls::TestTls::generate(
        &db_path
            .parent()
            .expect("db in a scratch dir")
            .join("tls-3705"),
    );
    for attempt in 1..=SPAWN_BIND_RETRY_ATTEMPTS {
        let port = free_port();
        let mut cmd = std::process::Command::new(bin);
        // #4166: the boot never waits on an embedder.
        common::serve_test_env(&mut cmd);
        let mut child = cmd
            .env("AI_MEMORY_NO_CONFIG", "1")
            .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0")
            // #2046 — keyless loopback governance refusal harness; explicit opt-out.
            .env("AI_MEMORY_REQUIRE_API_KEY", "0")
            .env("AI_MEMORY_OPERATOR_PUBKEY", pub_b64)
            .args([
                "--db",
                db_path.to_str().unwrap(),
                "serve",
                "--port",
                &port.to_string(),
            ])
            .args(tls.serve_arg_strs())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn ai-memory serve");
        let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let stderr_handle = child.stderr.take().map(|stderr| {
            let sink = std::sync::Arc::clone(&stderr_buf);
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    let mut guard = sink.lock().unwrap();
                    guard.push_str(&line);
                    guard.push('\n');
                }
            })
        });

        if wait_for_health(&mut child, port, &tls) {
            // Healthy: detach the stderr drainer (it ends when the child
            // is later killed and the pipe EOFs) and hand back the child.
            return (child, port, tls.clone());
        }

        // Never came healthy — reap, then classify via captured stderr.
        let _ = child.kill();
        let _ = child.wait();
        if let Some(handle) = stderr_handle {
            let _ = handle.join();
        }
        let stderr = stderr_buf.lock().unwrap().clone();
        if stderr.contains(BIND_IN_USE_MARKER) && attempt < SPAWN_BIND_RETRY_ATTEMPTS {
            eprintln!(
                "spawn_healthy_serve: ephemeral-port bind race on attempt \
                 {attempt}/{SPAWN_BIND_RETRY_ATTEMPTS}, re-rolling port"
            );
            continue;
        }
        panic!("serve never came healthy:\n--- child stderr ---\n{stderr}");
    }
    unreachable!("loop returns or panics on the final attempt")
}

/// v1.0.0 #3140 — `curl --max-time` (`-m`) rider, in seconds, for a
/// READINESS PROBE issued inside a bounded retry loop.
///
/// Without it a probe that connects and then stalls parks the whole test
/// binary: the surrounding `for _ in 0..N` loop counts iterations, not
/// wall-clock, so one wedged probe defeats the loop's own bound.
const CURL_PROBE_MAX_SECS: &str = "2";

/// v1.0.0 #3140 — `curl --max-time` (`-m`) rider, in seconds, for a real
/// API call (not a probe).
///
/// Deliberately far larger than [`CURL_PROBE_MAX_SECS`]: these carry bodies
/// and run against an instrumented daemon under `cargo-llvm-cov` (3-5x
/// slower), so a probe-tight cap would convert a slow runner into a red
/// test. The point is a bound that exists, not a tight one.
const CURL_REQUEST_MAX_SECS: &str = "30";

/// Upper bound on one `serve` boot, a HANG GUARD and not a performance
/// assertion (#4166). The wait ends on the child's exit or on `/health`; a
/// healthy boot that is merely slow on a loaded runner must not fail the test.
const BOOT_HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(300);

/// Pause between readiness probes.
const READINESS_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// `true` once `/health` answers 200; `false` when the child exited or the
/// hang guard tripped (the caller reaps the child and reports its stderr).
#[expect(
    clippy::disallowed_methods,
    reason = "runs the system tool curl, a binary not built from this repo, so outside the #10176 isolation gate"
)]
fn wait_for_health(child: &mut std::process::Child, port: u16, tls: &common::tls::TestTls) -> bool {
    let deadline = std::time::Instant::now() + BOOT_HANG_GUARD;
    while std::time::Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return false;
        }
        std::thread::sleep(READINESS_POLL);
        if let Ok(out) = std::process::Command::new("curl")
            .args([
                "-s",
                "-m",
                CURL_PROBE_MAX_SECS,
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--cacert",
                tls.cert_path.to_str().unwrap(),
                &format!("https://127.0.0.1:{port}/api/v1/health"),
            ])
            .output()
            && String::from_utf8_lossy(&out.stdout) == "200"
        {
            return true;
        }
    }
    false
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "runs the system tool curl, a binary not built from this repo, so outside the #10176 isolation gate"
)]
fn refusal_maps_to_http_403() {
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;
    let db_path = scratch_db("ai-memory-l16e-http");
    let bin = env!("CARGO_BIN_EXE_ai-memory");

    // Generate a one-off operator keypair scoped to this test. The
    // rule we seed is signed with the private half; the spawned
    // `ai-memory serve` child runs with `AI_MEMORY_OPERATOR_PUBKEY`
    // set to the verifying half so its `enforced_rule_passes`
    // filter accepts the rule under L1-6 (signed-rules-required when
    // an operator pubkey resolves). Without this, hosts that have an
    // operator pubkey on disk silently drop unsigned in-test rules
    // and the assertion below would mis-fire as 200 instead of 403.
    let signing = SigningKey::generate(&mut OsRng);
    let pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());

    // Seed a refuse rule into the DB. The daemon hook (installed in
    // bootstrap_serve) will consult this row on every storage::insert.
    {
        let conn = db::open(&db_path).expect("open seed db");
        let now = chrono::Utc::now().timestamp();
        let mut rule = ai_memory::governance::rules_store::Rule {
            id: "R-http-test".into(),
            kind: "custom".into(),
            matcher: r#"{"kind":"memory_write"}"#.into(),
            severity: "refuse".into(),
            reason: "L1-6 HTTP test: refused by substrate governance".into(),
            namespace: "_global".into(),
            created_by: "test".into(),
            created_at: now,
            enabled: true,
            signature: None,
            attest_level: "operator_signed".into(),
            pinned: false,
        };
        let canonical = ai_memory::governance::rules_store::canonical_bytes_for_signing(&rule)
            .expect("canonical_bytes_for_signing");
        rule.signature = Some(signing.sign(&canonical).to_bytes().to_vec());
        ai_memory::governance::rules_store::insert(&conn, &rule).expect("seed rule");
    }

    let (mut child, port, tls) = spawn_healthy_serve(bin, &db_path, &pub_b64);

    // POST a memory — must come back 403.
    let body = serde_json::json!({
        "tier": "long",
        "namespace": "blocked-by-l16e",
        "title": "should not land",
        "content": "if you see this row in the DB the hook leaked",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
    })
    .to_string();
    // Project hard rule: no agent-created files under /tmp / /private/tmp / etc.
    // We capture curl's body via stdout (the `STATUS:` separator is
    // parsed below) rather than `-o <path>` — keeps the test free of
    // any tmpfs-side-effect.
    let curl_with_body = std::process::Command::new("curl")
        .args([
            "-s",
            "-m",
            CURL_REQUEST_MAX_SECS,
            "-w",
            "\nSTATUS:%{http_code}",
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "-d",
            &body,
            "--cacert",
            tls.cert_path.to_str().unwrap(),
            &format!("https://127.0.0.1:{port}/api/v1/memories"),
        ])
        .output()
        .expect("curl");

    let _ = child.kill();
    let _ = child.wait();

    let resp = String::from_utf8_lossy(&curl_with_body.stdout);
    assert!(
        resp.contains("STATUS:403"),
        "expected HTTP 403 from refusal, got: {resp}"
    );
    assert!(
        resp.to_uppercase().contains("GOVERNANCE_REFUSED"),
        "expected code GOVERNANCE_REFUSED in body, got: {resp}"
    );

    // Defence-in-depth: the row must NOT have landed.
    {
        let conn = db::open(&db_path).expect("reopen db");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = 'blocked-by-l16e'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "refusal must not have written a row");
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}

// ---------------------------------------------------------------------------
// Test 6: MCP `handle_store` surfaces `GOVERNANCE_REFUSED:` prefix on
// substrate-hook refusal — v0.7-polish #767 store.rs coverage close.
//
// Drives `src/mcp/tools/store.rs` lines 807-834: the
// `match db::insert(conn, &mem) { Err(e) => ... }` arm, the
// `quotas::refund_op` call, and the `GovernanceRefusal` downcast
// branch that prefixes the operator-authored reason with
// `GOVERNANCE_REFUSED:`. Without this test those lines are
// structurally unreachable from in-process unit tests (the daemon
// boot path is the only producer of the hook closure).
// ---------------------------------------------------------------------------

#[test]
fn mcp_store_surfaces_governance_refused_prefix_on_substrate_hook_refusal() {
    let _g = test_serial().lock().unwrap();
    ensure_hook_installed();
    set_mode(HookMode::Refuse(
        "substrate operator rule: writes blocked".to_string(),
    ));

    let conn = fresh_conn();
    let db_path = std::path::PathBuf::from(":memory:");
    let ttl = ai_memory::config::ResolvedTtl::default();
    let params = serde_json::json!({
        "title": "blocked-by-substrate-hook",
        "content": "body that the substrate pre-write hook will refuse",
        "namespace": "test-substrate-refuse",
        "tier": "mid",
        "agent_id": "ai:alice",
    });

    let err = ai_memory::mcp::tools::handle_store_for_tests(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None,
    )
    .expect_err("substrate refusal must surface as Err");

    assert!(
        err.starts_with("GOVERNANCE_REFUSED:"),
        "MCP layer must prefix the substrate-hook reason with \
         GOVERNANCE_REFUSED:, got: {err}"
    );
    assert!(
        err.contains("substrate operator rule: writes blocked"),
        "operator-authored reason must be preserved verbatim, got: {err}"
    );

    // Defence-in-depth: no row landed.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'test-substrate-refuse'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0, "substrate refusal must not leave a row");

    set_mode(HookMode::Allow);
}
