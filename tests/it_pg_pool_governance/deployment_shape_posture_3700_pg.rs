// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3700 — PostgreSQL twin of `tests/deployment_shape_posture_3700.rs`: the
//! agent-registry signal is read from the REAL store of the deployment, so a
//! two-agent registry on PostgreSQL raises the observed floor to `team` for
//! a node that declares `singleton` — a boot WARN naming the config line,
//! never a refusal, never a re-posture. Runs only with a live database
//! (`AI_MEMORY_TEST_POSTGRES_URL`; a FRESH `ai_memory_f2a_*` db — never the
//! operator's `ai_memory_test`), in a per-test schema dropped on exit;
//! prints a SKIP line otherwise. FAILS on the base `dfc39feff`: the daemon
//! boots healthy without any `WARN #3700`.
//!
//! No `doctor` twin: the local doctor reads the sqlite registry, so the
//! postgres registry is only observable through the daemon boot here.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::store::{MemoryStoreIdentity, MemoryStoreIntrospectionKg};
use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ai_memory::models::AgentRegistration;
use ai_memory::store::CallerContext;
use ai_memory::store::postgres::PostgresStore;

#[allow(unused_imports)]
use crate::common;
use common::free_port;
use common::postgres_env::PostgresTestEnv;

const TEAM_LINE: &str = "[deployment] shape = \"team\"";
/// Upper bound on one `serve` boot, a HANG GUARD and not a performance
/// assertion (#4166). The wait below ends on the child's exit (reported with
/// its captured stderr) or on `/health`; a healthy boot that is merely slow on
/// a loaded runner must never fail the test, so the bound is generous and only
/// trips for a daemon that neither exits nor answers.
const BOOT_HANG_GUARD: Duration = Duration::from_secs(300);
const PROBE_INTERVAL: Duration = Duration::from_millis(100);
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Subdirectory of the per-test root that holds the TLS leaf (cert and 0600
/// key); it is removed with the root when the test's `TempDir` drops (#8179).
const TLS_SUBDIR: &str = "tls";

/// A TLS leaf minted by the shared helper (SANs `localhost`, `127.0.0.1`,
/// `::1`) under the per-test `root`; the daemon serves it and the probe client
/// pins it as its only root, so certificate verification stays ON (#8179). The
/// key never leaves `root`, so dropping the test's `TempDir` deletes it.
fn leaf(root: &Path) -> common::tls::TestTls {
    common::tls::TestTls::generate(&root.join(TLS_SUBDIR))
}

/// No config file (`AI_MEMORY_NO_CONFIG=1`): the declared shape is
/// `singleton`; the store is the per-test postgres schema.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn command(root: &Path, store_url: &str) -> Command {
    let keys = root.join("keys");
    std::fs::create_dir_all(&keys).expect("mkdir key sandbox");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 key sandbox");
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("AI_MEMORY_KEY_DIR", keys)
        .env("AI_MEMORY_DB", root.join("store.db"))
        .env("AI_MEMORY_AUDIT_DIR", root.join("audit"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("RUST_LOG", "error")
        .env("AI_MEMORY_STORE_URL", store_url);
    // #4166: one shared helper keeps every serve boot off the embedder.
    common::serve_test_env(&mut cmd);
    cmd
}

fn health_is_200(port: u16, tls: &common::tls::TestTls) -> bool {
    let client = tls.client_with_timeout(PROBE_TIMEOUT);
    client
        .get(format!("https://127.0.0.1:{port}/api/v1/health"))
        .send()
        .is_ok_and(|r| r.status().is_success())
}

enum BootOutcome {
    Exited {
        status: std::process::ExitStatus,
        stderr: String,
    },
    Healthy {
        stderr: String,
    },
}

fn boot_on_loopback(root: &Path, store_url: &str) -> BootOutcome {
    let tls = leaf(root);
    let port = free_port();
    let mut child = command(root, store_url)
        .args(["serve", "--port", &port.to_string()])
        .args(tls.serve_args())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let buf = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let reader = child.stderr.take().map(|err| {
        let sink = std::sync::Arc::clone(&buf);
        std::thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                let mut g = sink.lock().unwrap();
                g.push_str(&line);
                g.push('\n');
            }
        })
    });
    let deadline = Instant::now() + BOOT_HANG_GUARD;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            if let Some(h) = reader {
                let _ = h.join();
            }
            let stderr = buf.lock().unwrap().clone();
            return BootOutcome::Exited { status, stderr };
        }
        if health_is_200(port, &tls) {
            std::thread::sleep(Duration::from_secs(1));
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = reader {
                let _ = h.join();
            }
            let stderr = buf.lock().unwrap().clone();
            return BootOutcome::Healthy { stderr };
        }
        if Instant::now() >= deadline {
            // Reap BEFORE panicking so the daemon never outlives the test.
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = reader {
                let _ = h.join();
            }
            panic!(
                "serve neither exited nor became healthy within {BOOT_HANG_GUARD:?} (hang guard); stderr:
{}",
                buf.lock().unwrap()
            );
        }
        std::thread::sleep(PROBE_INTERVAL);
    }
}

/// Register two agents in the per-test schema through the SAL store (the
/// registry `bootstrap_serve` reads on a postgres deployment).
async fn seed_two_agents(url: &str, run: &str) {
    let store = PostgresStore::connect(url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:shape-seed-3700");
    let now = chrono::Utc::now().to_rfc3339();
    for suffix in ["alpha", "bravo"] {
        let agent = AgentRegistration {
            agent_id: format!("ai:shape-{suffix}-{run}"),
            agent_type: "worker".to_string(),
            capabilities: Vec::new(),
            registered_at: now.clone(),
            last_seen_at: now.clone(),
        };
        store
            .register_agent(&ctx, &agent)
            .await
            .expect("register agent");
    }
    let listed = store.list_agents().await.expect("list agents");
    assert_eq!(
        listed.len(),
        2,
        "the seed must be visible to the registry read"
    );
}

/// A two-agent registry on PostgreSQL under a declared `singleton`: the
/// observed floor becomes `team` after the store opens; the daemon boots
/// unchanged (`standard`) and WARNs exactly once with the `team` config
/// line and the registry signal.
///
/// FAILS ON BASE dfc39feff: healthy boot, zero `WARN #3700` lines
/// (`assert_eq!(warns, 1)` fails).
#[tokio::test(flavor = "multi_thread")]
async fn pg_registry_raised_floor_warns_but_boots_unchanged_3700() {
    let Some(env) = PostgresTestEnv::new("shape_team_3700").await else {
        eprintln!("SKIP deployment_shape_posture_3700_pg: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let run = uuid::Uuid::new_v4().simple().to_string();
    seed_two_agents(env.url(), &run).await;
    let root = tempfile::tempdir().unwrap();
    let url = env.url().to_string();
    let root_path = root.path().to_path_buf();
    let outcome = tokio::task::spawn_blocking(move || boot_on_loopback(&root_path, &url))
        .await
        .expect("boot task");
    let err = match outcome {
        BootOutcome::Healthy { stderr } => stderr,
        BootOutcome::Exited { status, stderr } => {
            panic!("a registry-raised floor must not refuse; exited {status}; stderr:\n{stderr}")
        }
    };
    let warns = err.matches("WARN #3700").count();
    assert_eq!(warns, 1, "exactly one warning, got {warns}:\n{err}");
    assert!(err.contains(TEAM_LINE), "{err}");
    assert!(err.contains("agent_registry"), "{err}");
    assert!(err.contains("OFF"), "posture stayed standard: {err}");
    assert!(err.contains("nothing was re-postured"), "{err}");
    assert!(!err.contains("asi-hard"), "{err}");
}
