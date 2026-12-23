// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared isolated-child integration-test spawner (#7321, #10122, #10176, #10183).
//!
//! Consolidates the env-cleared, disk-backed, deadline-bounded self-reexec
//! harness shared by `it_sqlite_auth_identity`, `it_sqlite_federation`, and
//! `it_sqlite_governance` into one `#[path]` leaf so none of those test modules
//! carry raw `Command::new(current_exe)` or `#[expect(clippy::disallowed_methods)]`.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

/// Standard env marker distinguishing a spawned isolated child from its parent.
pub const ISOLATION_ROLE_ENV: &str = "AI_MEMORY_TEST_ENV_ISOLATION_ROLE";

/// Default wall-clock ceiling for an isolated child test run (#3140).
pub const DEFAULT_CHILD_TIMEOUT: Duration = Duration::from_secs(30);

/// Kill and reap an owned child process if dropped before exit.
pub struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Running isolated child paired with its file-backed stdout/stderr capture paths.
pub struct SpawnedIsolatedChild {
    child: ChildGuard,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl SpawnedIsolatedChild {
    /// Wait up to `timeout`, killing and reaping on timeout, and return exit status.
    pub fn wait_bounded(&mut self, timeout: Duration, what: &str) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            let child = self.child.0.as_mut().expect("child still owned");
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child.0.take();
                    return status;
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    let mut child = self.child.0.take().expect("child still owned");
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "isolated child {what} timed out after {timeout:?} (#3140):\n\
                         stdout:\n{}\nstderr:\n{}",
                        read_lossy(&self.stdout_path),
                        read_lossy(&self.stderr_path)
                    );
                }
                Err(err) => {
                    panic!(
                        "isolated child {what} try_wait failed: {err}\n\
                         stdout:\n{}\nstderr:\n{}",
                        read_lossy(&self.stdout_path),
                        read_lossy(&self.stderr_path)
                    );
                }
            }
        }
    }

    /// Wait up to `timeout`, assert success, and return `(stdout, stderr)`.
    pub fn wait_success(&mut self, timeout: Duration, what: &str) -> (String, String) {
        let status = self.wait_bounded(timeout, what);
        let stdout = read_lossy(&self.stdout_path);
        let stderr = read_lossy(&self.stderr_path);
        assert!(
            status.success(),
            "isolated child {what} failed ({status}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        (stdout, stderr)
    }
}

/// Create a private `0700` disk-backed tempdir under `<repo>/.local-runs/test-tmp`.
pub fn scratch_tempdir(prefix: &str) -> tempfile::TempDir {
    let runs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    let scratch = runs.join("test-tmp");
    crate::key_dir_sandbox::mkdir_0700(&runs);
    crate::key_dir_sandbox::mkdir_0700(&scratch);
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&scratch)
        .expect("create disk-backed test tempdir");
    crate::key_dir_sandbox::mkdir_0700(dir.path());
    dir
}

/// Create a fresh file exclusively for child stdout/stderr capture.
fn create_log_file(path: &Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .expect("create child log file")
}

/// Read a capture log file lossily, returning empty string if unreadable.
fn read_lossy(path: &Path) -> String {
    std::fs::read(path).map_or_else(
        |_| String::new(),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// The single integration-test self-reexec spawner: clears env, binds sandboxed
/// `HOME`/`XDG_CONFIG_HOME`/`TMPDIR`/key/witness directories, captures stdio to
/// disk-backed files under `root`, and spawns `exact_path`.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: re-runs this test binary inside an env-cleared disk-backed sandbox (#7321, #10176, #10183)"
)]
fn spawn_inner(
    exact_path: &str,
    root: &Path,
    tag: &str,
    role_env: &str,
    role_value: &str,
    extra_envs: &[(&str, &Path)],
    single_thread: bool,
) -> SpawnedIsolatedChild {
    let home = root.join(format!("home{tag}"));
    let xdg_config = home.join(".config");
    let tmp = root.join(format!("tmp{tag}"));
    let keys = root.join(format!("keys{tag}"));
    let witness = home.join("witness-keys");
    for p in [&home, &xdg_config, &tmp, &keys, &witness] {
        crate::key_dir_sandbox::mkdir_0700(p);
    }
    let stdout_path = root.join(format!("stdout{tag}.log"));
    let stderr_path = root.join(format!("stderr{tag}.log"));
    let stdout_file = create_log_file(&stdout_path);
    let stderr_file = create_log_file(&stderr_path);

    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.env_clear().args(["--exact", exact_path, "--nocapture"]);
    if single_thread {
        cmd.arg("--test-threads=1");
    }
    cmd.env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("TMPDIR", &tmp)
        .env("AI_MEMORY_KEY_DIR", &keys)
        .env("AI_MEMORY_WITNESS_KEY_DIR", &witness)
        .env(ai_memory::identity::test_key_dir::TEST_KEY_GUARD_ENV, "1")
        .env(role_env, role_value)
        .stdout(stdout_file)
        .stderr(stderr_file);
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let child = ChildGuard(Some(
        cmd.spawn().expect("spawn isolated child test process"),
    ));
    SpawnedIsolatedChild {
        child,
        stdout_path,
        stderr_path,
    }
}

/// Spawn `exact_path` in a fresh sandbox using `ISOLATION_ROLE_ENV=child` and
/// assert the child succeeds with stdout containing `expected_marker`.
///
/// Returns `false` inside the child process so the caller executes its test
/// body, and `true` in the parent after verifying the child passed.
pub fn run_isolated_child_or_spawn(
    exact_path: &str,
    prefix: &str,
    timeout: Duration,
    expected_marker: &str,
) -> bool {
    if std::env::var(ISOLATION_ROLE_ENV).as_deref() == Ok("child") {
        return false;
    }
    let sandbox = scratch_tempdir(prefix);
    let mut child = spawn_inner(
        exact_path,
        sandbox.path(),
        "",
        ISOLATION_ROLE_ENV,
        "child",
        &[],
        true,
    );
    let (stdout, stderr) = child.wait_success(timeout, exact_path);
    assert!(
        stdout.contains(expected_marker),
        "isolated child {exact_path} did not report `{expected_marker}`:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    true
}

/// Run `body` inside an isolated child keyed by `role_env == case_name`, or
/// spawn that child and assert it reports `1 passed; 0 failed`.
pub fn run_isolated_case(
    role_env: &str,
    case_name: &str,
    exact_path: &str,
    prefix: &str,
    timeout: Duration,
    body: impl FnOnce(),
) {
    if std::env::var(role_env).as_deref() == Ok(case_name) {
        body();
        return;
    }
    let sandbox = scratch_tempdir(prefix);
    let mut child = spawn_inner(
        exact_path,
        sandbox.path(),
        "",
        role_env,
        case_name,
        &[],
        true,
    );
    let (stdout, stderr) = child.wait_success(timeout, exact_path);
    assert!(
        stdout.contains("1 passed; 0 failed"),
        "isolated child {case_name} did not run exactly 1 passing test:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// Spawn a named child sharing `dir` with role-scoped subdirectories and logs.
pub fn spawn_role_child(
    exact_path: &str,
    dir: &Path,
    role_env: &str,
    role: &str,
    extra_envs: &[(&str, &Path)],
) -> SpawnedIsolatedChild {
    let tag = format!("-{role}");
    spawn_inner(exact_path, dir, &tag, role_env, role, extra_envs, false)
}
