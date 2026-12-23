// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10176 / #10749 — sandboxed test-binary child spawner for relocated
//! integration tests (`tests/it_*/`).
//!
//! Mirrors `test_support`'s `TestSandbox` + `spawn_test_child`:
//! every child re-execs the running integration-test binary from a clean
//! environment (`env_clear()`), forwarding only safe allowlisted variables
//! (plus any caller-supplied passthroughs such as test-tier URLs), pointing
//! `HOME`, `XDG_*`, `TMPDIR`, and `AI_MEMORY_WITNESS_KEY_DIR` into an
//! isolated 0700 tempdir under `workspace_local_runs()` (never `/tmp`),
//! setting `AI_MEMORY_NO_CONFIG=1`, and bounding the wait so a stuck child
//! is killed and reaped.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const SANDBOX_HOME: &str = "home";
const SANDBOX_CONFIG: &str = "home/.config";
const SANDBOX_DATA: &str = "home/.local/share";
const SANDBOX_STATE: &str = "home/.local/state";
const SANDBOX_CACHE: &str = "home/.cache";
const SANDBOX_RUNTIME: &str = "run";
const SANDBOX_TMP: &str = "tmp";
const SANDBOX_WITNESS: &str = "home/witness-keys";
const SANDBOX_WORK: &str = "work";

const SANDBOX_DIRS: &[&str] = &[
    SANDBOX_CONFIG,
    SANDBOX_DATA,
    SANDBOX_STATE,
    SANDBOX_CACHE,
    SANDBOX_RUNTIME,
    SANDBOX_TMP,
    SANDBOX_WORK,
];

const SANDBOX_ENV: &[(&str, &str)] = &[
    ("HOME", SANDBOX_HOME),
    ("USERPROFILE", SANDBOX_HOME),
    ("XDG_CONFIG_HOME", SANDBOX_CONFIG),
    ("XDG_DATA_HOME", SANDBOX_DATA),
    ("XDG_STATE_HOME", SANDBOX_STATE),
    ("XDG_CACHE_HOME", SANDBOX_CACHE),
    ("XDG_RUNTIME_DIR", SANDBOX_RUNTIME),
    ("TMPDIR", SANDBOX_TMP),
    ("TMP", SANDBOX_TMP),
    ("TEMP", SANDBOX_TMP),
    (
        ai_memory::governance::audit::WITNESS_KEY_DIR_ENV,
        SANDBOX_WITNESS,
    ),
];

const CHILD_NO_CONFIG_ENV: &str = "AI_MEMORY_NO_CONFIG";
const TEST_ENV_ISOLATION_ROLE_ENV: &str = "AI_MEMORY_TEST_ENV_ISOLATION_ROLE";
const TEST_CHILD_TIMEOUT: Duration = Duration::from_secs(180);

const BASE_ENV_PASSTHROUGH: &[&str] = &[
    "PATH",
    "LLVM_PROFILE_FILE",
    "RUST_BACKTRACE",
    "RUST_LIB_BACKTRACE",
    "RUST_MIN_STACK",
    "CI",
    "AI_MEMORY_TEST_TIMING_BUDGET_MULT",
    "AI_MEMORY_TEST_FORCE_SPAWN_EAGAIN",
];

fn child_sandbox_base() -> PathBuf {
    let base = ai_memory::workspace_paths::workspace_local_runs().join(".ai-memory-it-child");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(&base)
        .expect("#10176 create integration child sandbox base");
    base
}

/// Isolated 0700 directory tree holding a spawned test child's `HOME`,
/// `XDG_*`, `TMPDIR`, witness keys, and caller scratch files (`work/`).
pub struct TestSandbox {
    dir: tempfile::TempDir,
    root: PathBuf,
}

impl TestSandbox {
    pub fn new() -> Self {
        let mut tb = tempfile::Builder::new();
        tb.prefix(".it-child-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tb.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let dir = tb
            .tempdir_in(child_sandbox_base())
            .expect("#10176 allocate child sandbox");
        let root = dir
            .path()
            .canonicalize()
            .expect("#10176 resolve child sandbox root");
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        for rel in SANDBOX_DIRS {
            builder
                .create(root.join(rel))
                .expect("#10176 child sandbox directory");
        }
        Self { dir, root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn work(&self) -> PathBuf {
        self.root.join(SANDBOX_WORK)
    }
}

impl std::fmt::Debug for TestSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestSandbox")
            .field("root", &self.root)
            .field("held", &self.dir.path())
            .finish()
    }
}

fn wait_bounded(mut child: std::process::Child, timeout: Duration, label: &str) -> Output {
    use std::io::Read as _;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = err_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().expect("try_wait sandboxed test child") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let stdout = out_reader.join().unwrap_or_default();
                let stderr = err_reader.join().unwrap_or_default();
                panic!(
                    "sandboxed test child `{label}` timed out after {timeout:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Output {
        status,
        stdout,
        stderr,
    }
}

/// Re-run THIS integration test binary on `--exact <test>` inside `sandbox`
/// with a cleared environment + safe passthroughs + `extra_passthrough` + `env`.
#[expect(
    clippy::disallowed_methods,
    reason = "integration-test sandboxed self-reexec child spawner with env_clear + 0700 TestSandbox (#10176/#10749)"
)]
pub fn spawn_test_child_with_passthrough(
    sandbox: &TestSandbox,
    test: &str,
    env: &[(&str, &str)],
    extra_passthrough: &[&str],
) -> Output {
    let exe = std::env::current_exe().expect("current_exe for sandboxed test child");
    let mut cmd = Command::new(exe);
    cmd.env_clear();
    for name in BASE_ENV_PASSTHROUGH.iter().chain(extra_passthrough.iter()) {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    for (name, rel) in SANDBOX_ENV {
        cmd.env(name, sandbox.root().join(rel));
    }
    cmd.env(CHILD_NO_CONFIG_ENV, "1");
    cmd.current_dir(sandbox.root());
    cmd.args(["--exact", test, "--test-threads=1", "--nocapture"]);
    for (k, v) in env {
        assert!(
            *k != CHILD_NO_CONFIG_ENV
                && !k.starts_with("XDG_")
                && !SANDBOX_ENV.iter().any(|(name, _)| name == k)
                && !k.contains("KEY_DIR"),
            "#10176: caller env key `{k}` must not override reserved sandbox or custody variables"
        );
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().expect("spawn sandboxed test child");
    wait_bounded(child, TEST_CHILD_TIMEOUT, test)
}

/// Re-run THIS integration test binary on `--exact <test>` inside `sandbox`
/// with the base passthrough set.
pub fn spawn_test_child(sandbox: &TestSandbox, test: &str, env: &[(&str, &str)]) -> Output {
    spawn_test_child_with_passthrough(sandbox, test, env, &[])
}

/// Integration-test twin of `test_support::run_env_isolated_child_or_spawn`.
/// Returns `true` in the parent (after the child passed); `false` in the child.
pub fn run_env_isolated_child_or_spawn(exact_path: &str) -> bool {
    if std::env::var(TEST_ENV_ISOLATION_ROLE_ENV).as_deref() == Ok("child") {
        return false;
    }
    let sandbox = TestSandbox::new();
    let out = spawn_test_child(
        &sandbox,
        exact_path,
        &[(TEST_ENV_ISOLATION_ROLE_ENV, "child")],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "isolated child `{exact_path}` failed:\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed") && !stdout.contains("0 passed"),
        "isolated child `{exact_path}` ran no test:\n{stdout}"
    );
    true
}
