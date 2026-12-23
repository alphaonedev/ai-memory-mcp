// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared key-directory sandbox for unit and integration tests.
//! Armed test processes use it as their default; an explicit environment
//! override is still checked and panics if it resolves under HOME.
//!
//! [`install`] is authoritative for `AI_MEMORY_KEY_DIR` (#3584): it points
//! that variable at the sandbox it created, so an ambient harness override
//! cannot leak into a test that asked for isolation. The previous value is
//! restored when the process-lifetime bind drops. Child processes inherit
//! the sandbox path unless the spawner `env_remove`s it (the #3355 pin) or
//! `env_clear()`s; a clearer must pass `AI_MEMORY_KEY_DIR` = [`install`]
//! and, when the child is meant to be guarded, [`TEST_KEY_GUARD_ENV`].
//!
//! # The guard is ARMED per PROCESS, never inferred from a Cargo feature (#3516)
//!
//! `Cargo.toml` carries a self dev-dependency
//! (`ai-memory = { path = ".", features = ["test-support"] }`), so EVERY
//! `cargo test` unifies `test-support` into the whole build — including the
//! `ai-memory` BIN compiled for the integration tests, which overwrites
//! `target/{debug,release}/ai-memory`. A binary produced that way is an
//! ordinary operator binary in every other respect, so
//! `cfg(feature = "test-support")` cannot stand in for "this process is a
//! test": on 87f86a0a the #3355 assertion fired inside the released binary
//! and panicked on the DEFAULT operator key location
//! (`~/.config/ai-memory/keys`), taking down the Batman Mode acceptance gate
//! and any operator run from a target where `cargo test` had run.
//!
//! Both halves of the guard — the HOME assertion in [`assert_isolated`] and
//! the sandbox default in [`armed_sandbox`] — are therefore inert unless this
//! PROCESS armed them:
//!
//! * `cfg(test)` — the crate's own unit-test harness, always armed;
//! * a call to [`install`] in this process — integration tests and the
//!   library fixtures they share;
//! * the [`TEST_KEY_GUARD_ENV`] marker in the process environment — children
//!   of an armed test, which inherit it because [`install`] exports it.
//!
//! An operator binary, a CI step, or any other non-test process carries none
//! of the three, so it resolves the real `dirs::config_dir()` key store
//! exactly as production intends and can never panic on the #3355 message.

#![allow(unsafe_code)]
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// Marker environment variable that arms the #3355 key-directory guard in a
/// process that is not the crate's own `cfg(test)` harness.
///
/// [`install`] exports it, so every child of an armed test inherits the
/// sandbox discipline with no call-site change. A spawner that calls
/// `env_clear()` must pass it explicitly next to `AI_MEMORY_KEY_DIR` when the
/// child is meant to be guarded.
pub const TEST_KEY_GUARD_ENV: &str = "AI_MEMORY_TEST_KEY_GUARD";

/// Dedicated marker environment variable that arms witness and governance-role
/// key-directory isolation (#10421) in a spawned `ai-memory` child process
/// WITHOUT arming the `#3355` `AI_MEMORY_KEY_DIR` HOME-panic guard.
///
/// Spawned test children that do not redirect `HOME` or set
/// `AI_MEMORY_WITNESS_KEY_DIR` / `TEST_KEY_GUARD_ENV` pass
/// `.env(TEST_WITNESS_GUARD_ENV, "1")` so they never read or write the host's
/// live `<config>/ai-memory/witness-keys/` or governance role custody
/// directories. Unmarked operator `ai-memory` binaries never carry this marker
/// and preserve unchanged production resolution (#3516).
pub const TEST_WITNESS_GUARD_ENV: &str = "AI_MEMORY_TEST_WITNESS_GUARD";

static DIRECTORY: OnceLock<PathBuf> = OnceLock::new();
static ARMED: AtomicBool = AtomicBool::new(false);
static CLI_BINARY: AtomicBool = AtomicBool::new(false);
static KEY_DIR_BIND: OnceLock<KeyDirEnvBind> = OnceLock::new();
static WITNESS_DIRECTORY: OnceLock<PathBuf> = OnceLock::new();

/// Mark this process as the shipped `ai-memory` CLI binary (#10421, #3516).
///
/// Called at the top of `src/main.rs::main()` under `cfg(feature = "test-support")`.
/// External integration test binaries (`tests/*.rs`) link `ai_memory` with
/// `test-support` enabled via `[dev-dependencies]` but never enter
/// `src/main.rs::main()`, so `!is_cli_binary()` distinguishes test binaries from
/// an operator invoking `target/{debug,release}/ai-memory` directly.
pub fn mark_cli_binary() {
    CLI_BINARY.store(true, Ordering::Release);
}

/// Whether this process entered `src/main.rs::main()` as the CLI binary.
#[must_use]
pub fn is_cli_binary() -> bool {
    CLI_BINARY.load(Ordering::Acquire)
}

/// Whether this process carries [`TEST_WITNESS_GUARD_ENV`] (#10421).
fn witness_guard_inherited() -> bool {
    static INHERITED: OnceLock<bool> = OnceLock::new();
    *INHERITED
        .get_or_init(|| std::env::var_os(TEST_WITNESS_GUARD_ENV).is_some_and(|v| !v.is_empty()))
}

/// Single predicate deciding whether witness and governance-role custody
/// fallbacks must route to the isolated test sandbox (#10421, #3516).
fn witness_isolation_active() -> bool {
    cfg!(test) || armed() || !is_cli_binary() || witness_guard_inherited()
}

/// Snapshot+restore of `AI_MEMORY_KEY_DIR` for the process lifetime of
/// [`install`] (#3584, OWNERSHIP-24 / OWNERSHIP-25).
///
/// Field `prev` is restored on drop so an ambient harness value does not
/// leak out of a test binary that asked for isolation. [`Drop`] is infallible.
struct KeyDirEnvBind {
    prev: Option<OsString>,
}

impl Drop for KeyDirEnvBind {
    fn drop(&mut self) {
        // Restore is the EnvGuard pattern (#3539 / #3577): the value
        // captured at bind time is written back, including `None` → unset.
        // Drop runs at process teardown of a test binary (the bind lives in
        // a `OnceLock`). No production path constructs it.
        match &self.prev {
            Some(v) => set_env(super::keypair::KEY_DIR_ENV, v),
            None => unset_env(super::keypair::KEY_DIR_ENV),
        }
    }
}

/// Whether the #3355 key-directory guard is armed for THIS process (#3516).
#[must_use]
pub fn armed() -> bool {
    if cfg!(test) || ARMED.load(Ordering::Acquire) {
        return true;
    }
    // The marker is inherited at `exec` time and nothing but `install` (which
    // sets `ARMED` first, above) ever writes it, so a single probe is both
    // sufficient and stable — and caching it keeps `install`'s one
    // environment write out of every later reader's way.
    static INHERITED: OnceLock<bool> = OnceLock::new();
    *INHERITED.get_or_init(|| std::env::var_os(TEST_KEY_GUARD_ENV).is_some_and(|v| !v.is_empty()))
}

/// Arm the process sandbox and return its path.
///
/// Call this from test setup. It exports [`TEST_KEY_GUARD_ENV`] and points
/// `AI_MEMORY_KEY_DIR` at the sandbox (#3584) so an ambient override cannot
/// leak into `default_key_dir()`. The previous `AI_MEMORY_KEY_DIR` value is
/// restored when the process-lifetime bind drops.
///
/// # Panics
/// Panics if a private temporary directory cannot be allocated outside HOME.
#[must_use]
pub fn install() -> &'static Path {
    let path = DIRECTORY
        .get_or_init(|| {
            arm();
            let root = isolated_temp_root();
            let dir = tempfile::tempdir_in(root).expect("#3355 allocate isolated key directory");
            // #3705 review — `tempdir_in` inherits the AMBIENT UMASK (0002 on
            // this host's default, 0022 on most CI runners): under 0002 the
            // sandbox comes out 0775 and the #3198 chain check correctly
            // refuses it, so a test passes for whoever has a strict umask and
            // fails everywhere else. The sandbox must not depend on ambient
            // process state: pin 0700 explicitly. The product check is
            // untouched — it is the control this makes testable.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                    .expect("#3705 chmod 0700 the isolated key directory");
            }
            assert_isolated(dir.path());
            bind_key_dir_env(dir.path());
            let path = dir.path().to_path_buf();
            crate::test_tmp_retain::retain(dir);
            path
        })
        .as_path();
    // Integration-test binaries compile this module without `cfg(test)`.
    // Re-assert so an ambient override set after the first `install()` still
    // cannot defeat the helper. Lib tests (`cfg(test)`) leave `AI_MEMORY_KEY_DIR`
    // to the tests that hold `key_dir_env_lock` (`default_key_dir_honours_env_override`).
    #[cfg(not(test))]
    bind_key_dir_env(path);
    path
}

/// #3705 review — a PRIVATE temporary directory for a test that needs its
/// own key directory (not the shared sandbox): `tempfile::tempdir()` inherits
/// the ambient umask, so under `umask 0002` it comes out 0775 and the #3198
/// chain check correctly refuses it. The directory is created with mkdir mode
/// `0o700` (`tempfile::Builder::permissions`), so it is private from creation
/// with no later chmod (#8316). Every key-directory-creating test goes
/// through this so the suite never depends on ambient process state.
///
/// # Panics
/// Panics if the directory cannot be allocated.
#[must_use]
pub fn private_tempdir() -> tempfile::TempDir {
    // #7450 — never `$TMPDIR` directly: it can sit under HOME and trip #3355.
    private_tempdir_in(&isolated_temp_root())
}

/// [`private_tempdir`] allocated beneath an explicit `root` (atomic 0700 via
/// `tempfile::Builder::permissions`, preserving #8316).
///
/// # Panics
/// Panics if the directory cannot be allocated.
#[must_use]
pub fn private_tempdir_in(root: &Path) -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(root).expect("allocate private temp dir")
}

/// The shared sandbox, but ONLY for a process that armed the guard (#3516).
///
/// An unarmed process gets `None` and falls through to the production
/// `dirs::config_dir()` resolution — the operator's real key store.
pub(crate) fn armed_sandbox() -> Option<&'static Path> {
    armed().then(install)
}

/// Canonicalize `path` by resolving its deepest existing ancestor and
/// re-appending the remaining non-existent suffix, so symlink aliases (such as
/// macOS `/var` -> `/private/var`) are resolved even before a directory exists.
fn canonicalize_with_ancestors(path: &Path) -> PathBuf {
    let abs = absolute(path);
    let mut suffix = Vec::new();
    let mut cur = abs.as_path();
    loop {
        if let Ok(canon) = cur.canonicalize() {
            let mut out = canon;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        let Some(name) = cur.file_name() else {
            return abs;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return abs;
        };
        cur = parent;
    }
}

/// Whether `candidate` is strictly outside `$HOME` both lexically and after
/// canonicalizing its deepest existing ancestor — checked BEFORE any filesystem
/// creation so an in-HOME candidate never creates directories under `$HOME`.
fn path_is_off_home(candidate: &Path) -> bool {
    let home = resolved_home();
    let lex = absolute(candidate);
    if lex.starts_with(&home) {
        return false;
    }
    let canonical_home = canonicalize_with_ancestors(&home);
    let canonical_candidate = canonicalize_with_ancestors(&lex);
    !canonical_candidate.starts_with(&canonical_home)
}

/// Off-HOME root for the per-process witness sandbox (#10421, #3859).
///
/// Prefers `<CARGO_TARGET_DIR>/tmp` when set and strictly outside `$HOME`
/// (checked BEFORE creating any directory so an in-HOME candidate never touches
/// `$HOME`), then falls back to [`isolated_temp_root`].
fn isolated_witness_temp_root() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR")
        && !target_dir.is_empty()
    {
        candidates.push(PathBuf::from(target_dir).join("tmp"));
    }
    for candidate in candidates {
        if !path_is_off_home(&candidate) {
            continue;
        }
        if std::fs::create_dir_all(&candidate).is_ok()
            && let Ok(canonical) = candidate.canonicalize()
            && path_is_off_home(&canonical)
        {
            return canonical;
        }
    }
    isolated_temp_root()
}

/// Validate that a custody subdirectory name is a single normal path component
/// (no slashes, no `..`, no prefix/root).
fn validate_single_subdir(subdir: &str) {
    let mut comps = Path::new(subdir).components();
    assert!(
        matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none(),
        "#10421 custody subdir must be a single normal path component, got {subdir:?}"
    );
}

/// Refuse an explicit `AI_MEMORY_WITNESS_KEY_DIR` or role-key env override
/// that resolves to the live host default custody directory
/// (`<config>/ai-memory/<subdir>`) during an isolated test process (#10421).
///
/// Deliberately checks against the platform default custody directory (NOT all
/// of `$HOME`), so tests that place scratch witness fixtures under
/// `<worktree>/.local-runs/` on runners whose checkout sits under `$HOME` keep
/// working while an ambient operator override pointing at live
/// `<config>/ai-memory/{witness,recorder,judge,stopper}-keys` is refused.
/// Unmarked operator CLI binaries (`!witness_isolation_active()`) are inert.
pub(crate) fn assert_witness_dir_not_host_default(path: &Path, subdir: &str) {
    if !witness_isolation_active() {
        return;
    }
    validate_single_subdir(subdir);
    let Some(base) = dirs::config_dir() else {
        return;
    };
    let host_default = base.join("ai-memory").join(subdir);
    let lex_target = absolute(path);
    let lex_default = absolute(&host_default);
    assert!(
        !lex_target.starts_with(&lex_default),
        "#10421 test custody directory {} resolves to live host default {}",
        lex_target.display(),
        lex_default.display()
    );
    let canon_target = canonicalize_with_ancestors(&lex_target);
    let canon_default = canonicalize_with_ancestors(&lex_default);
    assert!(
        !canon_target.starts_with(&canon_default),
        "#10421 test custody directory {} resolves to live host default {} through an alias",
        canon_target.display(),
        canon_default.display()
    );
}

/// Allocate (once per process) a private `0o700` off-HOME scratch root for
/// test witness and governance-role custody directories (#10421, #8316).
///
/// Pure filesystem allocation (zero process-env writes), created atomically
/// with mode `0o700` on Unix via `Builder::permissions` and `DirBuilder::mode`
/// so there is no create-then-chmod window.
fn witness_sandbox_root() -> &'static Path {
    WITNESS_DIRECTORY
        .get_or_init(|| {
            let root = isolated_witness_temp_root();
            let mut builder = tempfile::Builder::new();
            builder.prefix("ai-memory-witness-10421-");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                builder.permissions(std::fs::Permissions::from_mode(0o700));
            }
            let dir = builder
                .tempdir_in(root)
                .expect("#10421 allocate isolated witness directory");
            assert!(
                path_is_off_home(dir.path()),
                "#10421 allocated witness sandbox root resolves under HOME: {}",
                dir.path().display()
            );
            let witness_sub = dir.path().join("witness-keys");
            let mut dir_builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                dir_builder.mode(0o700);
            }
            dir_builder
                .create(&witness_sub)
                .expect("#10421 create isolated 0700 witness-keys dir");
            assert!(
                path_is_off_home(&witness_sub),
                "#10421 allocated witness-keys subdir resolves under HOME: {}",
                witness_sub.display()
            );
            let path = dir.path().to_path_buf();
            crate::test_tmp_retain::retain(dir);
            path
        })
        .as_path()
}

/// Per-process isolated `witness-keys` directory for tests (#10421).
///
/// Active in unit tests (`cfg(test)`), every external integration test binary
/// (`!is_cli_binary()`), and explicitly guarded CLI children (`armed()` via
/// [`TEST_KEY_GUARD_ENV`] or `witness_guard_inherited()` via
/// [`TEST_WITNESS_GUARD_ENV`]). Returns `None` in an unmarked operator
/// `ai-memory` CLI process so production resolution is unchanged (#3516).
#[must_use]
pub fn witness_sandbox_for_test_process() -> Option<PathBuf> {
    witness_isolation_active().then(|| witness_sandbox_root().join("witness-keys"))
}

/// Sibling per-process isolated governance-role custody directory (`recorder-keys`,
/// `judge-keys`, `stopper-keys`) for tests (#10421).
#[must_use]
pub(crate) fn role_sandbox_for_test_process(subdir: &str) -> Option<PathBuf> {
    validate_single_subdir(subdir);
    witness_isolation_active().then(|| witness_sandbox_root().join(subdir))
}

/// Return the isolated child custody path for a governance role (`recorder-keys`,
/// `judge-keys`, `stopper-keys`) under the per-process off-HOME witness root
/// (#10421), for `tests/common` child-spawning helpers.
///
/// # Panics
/// Panics if `subdir` is not a single normal path component or if a private
/// off-HOME temporary directory cannot be allocated.
#[must_use]
pub fn role_sandbox_dir_for_child(subdir: &str) -> PathBuf {
    validate_single_subdir(subdir);
    witness_sandbox_root().join(subdir)
}

/// Validate that an explicit role custody override does not point at the live
/// host default directory (`<config>/ai-memory/<subdir>`) during tests (#10421).
///
/// # Panics
/// Panics if `subdir` is not a single normal path component or if `path`
/// resolves to the live host default custody dir while test isolation is active.
pub fn assert_role_dir_not_host_default(path: &Path, subdir: &str) {
    assert_witness_dir_not_host_default(path, subdir);
}

/// Ensure the per-process isolated witness sandbox (`0o700`, off-HOME) exists
/// and return the effective witness directory for tests and child spawners
/// (#10421).
///
/// Performs ZERO `std::env::set_var` calls (race-free under parallel test
/// threads and multi-threaded Tokio runtimes). If `AI_MEMORY_WITNESS_KEY_DIR`
/// is already set and non-empty in the process environment, validates it is
/// not the live host default custody dir and returns that explicit override so
/// callers never clobber an intentional witness fixture; otherwise returns the
/// per-process `0o700` isolated `witness-keys` directory.
///
/// # Panics
/// Panics if a private off-HOME temporary directory cannot be allocated or if
/// an explicit `AI_MEMORY_WITNESS_KEY_DIR` points at the live host default dir.
#[must_use]
pub fn install_witness_sandbox() -> PathBuf {
    let sandbox = witness_sandbox_root().join("witness-keys");
    if let Some(explicit) = std::env::var_os(crate::governance::audit::WITNESS_KEY_DIR_ENV)
        && !explicit.is_empty()
    {
        let p = PathBuf::from(explicit);
        assert_witness_dir_not_host_default(&p, "witness-keys");
        return p;
    }
    sandbox
}

// Runs exactly once per process, inside `DIRECTORY`'s `OnceLock` initializer.
fn arm() {
    ARMED.store(true, Ordering::Release);
    // OnceLock-gated: at most once per process, test-setup window only.
    set_env(TEST_KEY_GUARD_ENV, "1");
}

/// Point `AI_MEMORY_KEY_DIR` at `path` (the sandbox), capturing the previous
/// value for restore-on-drop (#3584).
fn bind_key_dir_env(path: &Path) {
    KEY_DIR_BIND.get_or_init(|| {
        let prev = std::env::var_os(super::keypair::KEY_DIR_ENV);
        set_key_dir_env(path);
        KeyDirEnvBind { prev }
    });
    #[cfg(not(test))]
    if std::env::var_os(super::keypair::KEY_DIR_ENV).as_deref() != Some(path.as_os_str()) {
        set_key_dir_env(path);
    }
}

fn set_key_dir_env(path: &Path) {
    set_env(super::keypair::KEY_DIR_ENV, path);
}

fn set_env(key: &str, value: impl AsRef<OsStr>) {
    // SAFETY: `std::env::set_var` is `unsafe` on the 2024 edition because the
    // environment is process-global. Every caller is test-only (`install` /
    // its Drop bind). The first `AI_MEMORY_KEY_DIR` write is OnceLock-gated
    // (one thread, once per process); integration-test re-asserts run in a
    // binary whose parent tests do not concurrently mutate this key; the
    // #3584 ambient-override pin runs in a child process. Values are the
    // sandbox path, the captured previous value, or the `TEST_KEY_GUARD_ENV`
    // literal — never caller- or attacker-controlled. No production path
    // reaches `install`.
    unsafe {
        std::env::set_var(key, value);
    }
}

fn unset_env(key: &str) {
    // SAFETY: same contract as `set_env` — test-only restore of the
    // captured previous `AI_MEMORY_KEY_DIR` (absent → remove).
    unsafe {
        std::env::remove_var(key);
    }
}

// Lexical normalization happens BEFORE any filesystem access: a rejected path
// must not even stat the operator's keys. Existing isolated paths are then
// canonicalized to reject aliases into HOME, including macOS's /var alias.
fn absolute(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).expect("#3355 resolve absolute test key path");
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            other => result.push(other.as_os_str()),
        }
    }
    result
}

/// The test process's HOME, absolutized (lexical). The single resolution point
/// shared by [`assert_isolated`] and [`isolated_temp_root`].
pub fn resolved_home() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .or_else(|| dirs::home_dir().map(PathBuf::into_os_string))
        .expect("#3355 test key isolation requires an identifiable home directory");
    absolute(Path::new(&home))
}

/// #3859 — a temporary root guaranteed OUTSIDE `$HOME`, chosen by CONSTRUCTION
/// rather than by luck. `std::env::temp_dir()` returns `$TMPDIR`, which can itself
/// sit under `$HOME` (a runner whose `TMPDIR` lives in the home directory).
/// Allocating the isolation sandbox there and asserting isolation AFTERWARD
/// panics on the very `#3355` guard [`install`] exists to satisfy — and the guard
/// message names `install` as the remedy, so it must actually be one. Prefer
/// `$TMPDIR` when it resolves outside `$HOME`; otherwise fall back to the first
/// standard temp root that does.
pub fn isolated_temp_root() -> PathBuf {
    let home = resolved_home();
    let canonical_home = canonicalize_with_ancestors(&home);
    let off_home = |p: &Path| {
        p.canonicalize()
            .ok()
            .is_some_and(|c| !c.starts_with(&canonical_home))
    };
    for candidate in [
        std::env::temp_dir(),
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
    ] {
        if off_home(&candidate) {
            return candidate
                .canonicalize()
                .expect("#3859 canonicalize off-HOME temporary root");
        }
    }
    panic!("#3859 no temporary root outside HOME is available (checked $TMPDIR, /tmp, /var/tmp)")
}

pub(crate) fn assert_isolated(path: &Path) {
    // #3516 — an unarmed process is an operator process: never panic there.
    if !armed() {
        return;
    }
    let home = resolved_home();
    let path = absolute(path);
    assert!(
        !path.starts_with(&home),
        "#3355 test key directory resolves under HOME; use identity::test_key_dir::install() or an isolated AI_MEMORY_KEY_DIR"
    );
    let canonical_home = home.canonicalize().unwrap_or(home);
    let mut ancestor = path.as_path();
    loop {
        if let Ok(canonical) = ancestor.canonicalize() {
            assert!(
                !canonical.starts_with(&canonical_home),
                "#3355 test key directory resolves under HOME through an alias"
            );
            break;
        }
        let Some(parent) = ancestor.parent() else {
            break;
        };
        ancestor = parent;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_agrees_with_default_key_dir() {
        // Serialise against `default_key_dir_honours_env_override`, which
        // mutates the same key. `install` itself does not take this lock
        // (a caller already holding it would deadlock on a std Mutex —
        // CONCURRENCY-04).
        let _g = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = install();
        assert_eq!(
            crate::identity::keypair::default_key_dir().expect("resolve"),
            dir
        );
    }

    /// #7450 — a private key directory lands OUTSIDE `$HOME` even when
    /// `$TMPDIR` is under it, so a test that binds `AI_MEMORY_KEY_DIR` to it
    /// passes the #3355 guard. Red on a host whose `TMPDIR` is under HOME while
    /// `private_tempdir` allocates with `tempfile::tempdir()`.
    #[test]
    fn private_tempdir_is_off_home_7450() {
        // Arm the guard so `assert_isolated` is not the unarmed no-op.
        let _ = install();
        let dir = private_tempdir();
        assert_isolated(dir.path());
        let home = resolved_home();
        let canonical_home = home.canonicalize().unwrap_or(home);
        let canonical_dir = dir.path().canonicalize().expect("canonicalize private dir");
        assert!(
            !canonical_dir.starts_with(&canonical_home),
            "#7450 private_tempdir resolved under HOME: {}",
            canonical_dir.display()
        );
    }

    /// #7450 — `private_tempdir_in` allocates beneath the given root with 0700.
    #[test]
    fn private_tempdir_in_allocates_under_root_7450() {
        let root = isolated_temp_root();
        let dir = private_tempdir_in(&root);
        assert!(dir.path().starts_with(&root));
        assert_isolated(dir.path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path())
                .expect("stat private dir")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "#7450 private dir mode");
        }
    }

    /// #3584 — `KeyDirEnvBind` restores the captured `AI_MEMORY_KEY_DIR`
    /// even when the holder panics (OWNERSHIP-24 / OWNERSHIP-25). The
    /// process-lifetime `OnceLock` bind is not dropped here; this pin
    /// constructs a local bind so Drop is observable in-process.
    #[test]
    fn key_dir_env_bind_restores_prior_on_panic_3584() {
        let _g = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prior = std::env::var_os(crate::identity::keypair::KEY_DIR_ENV);
        let panicked = std::panic::catch_unwind(|| {
            let _bind = KeyDirEnvBind {
                prev: std::env::var_os(crate::identity::keypair::KEY_DIR_ENV),
            };
            set_key_dir_env(Path::new("/nonexistent-ai-memory-3584-probe"));
            panic!("3584-restore-probe");
        });
        assert!(
            panicked.is_err(),
            "#3584 restore pin must take the panic path"
        );
        assert_eq!(
            std::env::var_os(crate::identity::keypair::KEY_DIR_ENV),
            prior,
            "#3584: KeyDirEnvBind must restore AI_MEMORY_KEY_DIR on drop"
        );
    }

    #[cfg(unix)]
    #[test]
    fn witness_sandbox_root_and_subdir_are_created_0700_off_home_10421() {
        use std::os::unix::fs::PermissionsExt as _;
        let witness_dir = witness_sandbox_for_test_process().expect("cfg(test) sandbox");
        let parent = witness_dir.parent().expect("sandbox parent");
        assert!(path_is_off_home(parent), "root must be off HOME");
        assert!(
            path_is_off_home(&witness_dir),
            "witness dir must be off HOME"
        );
        let root_mode = std::fs::metadata(parent)
            .expect("stat root")
            .permissions()
            .mode()
            & 0o777;
        let sub_mode = std::fs::metadata(&witness_dir)
            .expect("stat sub")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(root_mode, 0o700, "witness sandbox root must be mode 0700");
        assert_eq!(sub_mode, 0o700, "witness-keys subdir must be mode 0700");
    }

    #[test]
    fn path_is_off_home_rejects_in_home_candidate_without_creating_it_10421() {
        let in_home = resolved_home().join("nonexistent-10421-off-home-probe");
        assert!(
            !path_is_off_home(&in_home),
            "in-HOME candidate must be rejected before any mkdir"
        );
        assert!(
            !in_home.exists(),
            "off-HOME check must never create directories inside HOME"
        );
    }
}
