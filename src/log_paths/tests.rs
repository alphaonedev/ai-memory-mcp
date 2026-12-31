// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`super`] (extracted from `src/log_paths.rs` for `#10749` Phase 3B).

/// #4322 — the write probe never follows a link planted at its name: the
/// exclusive create refuses an existing path, and the target is untouched.
#[cfg(unix)]
#[test]
fn the_write_probe_never_follows_a_planted_symlink_4322() {
    let tmp = tempfile::TempDir::new().unwrap();
    let victim = tmp.path().join("victim.db");
    std::fs::write(&victim, b"precious bytes").unwrap();
    let dir = tmp.path().join("logs");
    std::fs::create_dir(&dir).unwrap();
    let planted = dir.join("probe-name");
    std::os::unix::fs::symlink(&victim, &planted).unwrap();
    assert!(
        probe_dir_writable_at(&planted).is_err(),
        "an existing path at the probe name is refused, never opened"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious bytes");
    assert!(
        std::fs::symlink_metadata(&planted).is_ok(),
        "a probe this call did not create is never removed"
    );
}

/// #4322 — the log-dir caller: links planted at the OLD predictable name
/// (`.ai-memory-write-probe-<pid>`) are never followed. Red on 4434125ca,
/// whose probe name was exactly that: the victim was truncated to 0.
#[cfg(unix)]
#[test]
fn is_writable_dir_does_not_truncate_through_a_pid_named_link_4322() {
    let tmp = tempfile::TempDir::new().unwrap();
    let victim = tmp.path().join("victim.db");
    std::fs::write(&victim, b"precious bytes").unwrap();
    let dir = tmp.path().join("logs");
    std::fs::create_dir(&dir).unwrap();
    std::os::unix::fs::symlink(
        &victim,
        dir.join(format!(".ai-memory-write-probe-{}", super::current_pid())),
    )
    .unwrap();
    assert!(is_writable_dir(&dir));
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious bytes");
}

/// #4322 — a name swapped between the probe's create and its removal (a
/// file someone else now owns) is NOT removed: only our own inode is.
#[cfg(unix)]
#[test]
fn the_probe_never_removes_a_file_it_did_not_create_4322() {
    let tmp = tempfile::TempDir::new().unwrap();
    let probe = tmp.path().join("probe-name");
    probe_dir_writable_at_with(&probe, |p| {
        std::fs::remove_file(p).unwrap();
        std::fs::write(p, b"someone else's file").unwrap();
    })
    .unwrap();
    assert_eq!(std::fs::read(&probe).unwrap(), b"someone else's file");
}

/// #4322 — two probes never share a name (the suffix is random).
#[test]
fn the_probe_leaves_nothing_behind_and_succeeds_twice_4322() {
    let tmp = tempfile::TempDir::new().unwrap();
    probe_dir_writable(tmp.path()).unwrap();
    probe_dir_writable(tmp.path()).unwrap();
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

use std::path::PathBuf;

use super::*;

// Process-wide env lock + snapshot/restore `EnvGuard` are shared across all
// in-process env-mutating unit-test modules (one guard, one lock) so
// `set_var`'s single-threaded contract holds and no test observes another's
// transient env state (#3301, #2905 class). See `crate::test_support`.
use crate::test_support::{EnvGuard, env_lock};

#[test]
fn log_dir_cli_flag_overrides_env_var() {
    let _g = env_lock();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.set("/should/not/win");
    let cli = PathBuf::from("/cli/wins");
    let resolved = resolve_log_dir(Some(&cli), Some("/config/loses")).unwrap();
    assert_eq!(resolved.path, cli);
    assert_eq!(resolved.source, PathSource::CliFlag);
}

#[test]
fn log_dir_env_var_overrides_config_toml() {
    let _g = env_lock();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.set("/env/wins");
    let resolved = resolve_log_dir(None, Some("/config/loses")).unwrap();
    assert_eq!(resolved.path, PathBuf::from("/env/wins"));
    assert_eq!(resolved.source, PathSource::EnvVar);
}

#[test]
fn log_dir_config_toml_overrides_platform_default() {
    let _g = env_lock();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.unset();
    let _inv = EnvGuard::capture("INVOCATION_ID");
    _inv.unset();
    let resolved = resolve_log_dir(None, Some("/config/wins")).unwrap();
    assert_eq!(resolved.path, PathBuf::from("/config/wins"));
    assert_eq!(resolved.source, PathSource::ConfigToml);
}

#[test]
fn log_dir_platform_default_resolves_per_os() {
    let _g = env_lock();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.unset();
    let _inv = EnvGuard::capture("INVOCATION_ID");
    _inv.unset();
    let resolved = resolve_log_dir(None, None).unwrap();
    assert_eq!(resolved.source, PathSource::PlatformDefault);
    let s = resolved.path.to_string_lossy().to_string();
    if cfg!(target_os = "macos") {
        assert!(
            s.contains("Library/Logs/ai-memory"),
            "macOS default should be under Library/Logs/ai-memory, got {s}"
        );
    } else {
        // Linux + BSD + others fall through to XDG.
        assert!(
            s.contains("ai-memory") && s.contains("logs"),
            "Linux/Unix XDG default should contain ai-memory/logs, got {s}"
        );
    }
}

#[test]
fn audit_dir_cli_flag_overrides_env_var() {
    let _g = env_lock();
    let env = EnvGuard::capture(AUDIT_DIR_ENV);
    env.set("/should/not/win");
    let cli = PathBuf::from("/cli/audit/wins");
    let resolved = resolve_audit_dir(Some(&cli), Some("/config/loses")).unwrap();
    assert_eq!(resolved.path, cli);
    assert_eq!(resolved.source, PathSource::CliFlag);
}

#[test]
fn audit_dir_env_var_overrides_config_toml() {
    let _g = env_lock();
    let env = EnvGuard::capture(AUDIT_DIR_ENV);
    env.set("/env/audit/wins");
    let resolved = resolve_audit_dir(None, Some("/config/loses")).unwrap();
    assert_eq!(resolved.path, PathBuf::from("/env/audit/wins"));
    assert_eq!(resolved.source, PathSource::EnvVar);
}

#[test]
fn audit_dir_config_toml_overrides_platform_default() {
    let _g = env_lock();
    let env = EnvGuard::capture(AUDIT_DIR_ENV);
    env.unset();
    let _inv = EnvGuard::capture("INVOCATION_ID");
    _inv.unset();
    let resolved = resolve_audit_dir(None, Some("/config/audit/wins")).unwrap();
    assert_eq!(resolved.path, PathBuf::from("/config/audit/wins"));
    assert_eq!(resolved.source, PathSource::ConfigToml);
}

#[test]
fn audit_dir_platform_default_resolves_per_os() {
    let _g = env_lock();
    let env = EnvGuard::capture(AUDIT_DIR_ENV);
    env.unset();
    let _inv = EnvGuard::capture("INVOCATION_ID");
    _inv.unset();
    match resolve_audit_dir(None, None) {
        Ok(resolved) => {
            assert_eq!(resolved.source, PathSource::PlatformDefault);
            let s = resolved.path.to_string_lossy().to_string();
            assert!(
                s.contains("ai-memory") && s.contains("audit"),
                "audit platform default should mention ai-memory and audit, got {s}"
            );
        }
        Err(err) => {
            // #8906: on Linux umask-0002 runners where the host's pre-existing
            // platform-default `~/.local/state/ai-memory/audit` directory is
            // group-writable (0o775), `enforce_not_world_writable` refuses it
            // with an error naming the resolved platform-default path.
            let msg = err.to_string();
            assert!(
                msg.contains("ai-memory")
                    && msg.contains("audit")
                    && (msg.contains("group-writable") || msg.contains("world-writable")),
                "unexpected resolve_audit_dir platform-default error: {msg}"
            );
        }
    }
}

#[test]
#[cfg(unix)]
fn log_dir_creates_directory_with_secure_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("nested").join("logs");
    ensure_dir_secure(&target).unwrap();
    let md = std::fs::metadata(&target).unwrap();
    let mode = md.permissions().mode() & 0o7777;
    assert_eq!(
        mode, 0o700,
        "ensure_dir_secure must apply mode 0700 (got {mode:#o})"
    );
}

#[test]
#[cfg(unix)]
fn log_dir_refuses_world_writable_destination() {
    use std::os::unix::fs::PermissionsExt;
    let _g = env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("worldwrite");
    std::fs::create_dir(&bad).unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o777)).unwrap();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.unset();
    let err = resolve_log_dir(Some(&bad), None).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("world-writable"),
        "error should mention world-writable, got: {msg}"
    );
    assert!(
        msg.contains("CLI flag"),
        "error should name resolution layer (CLI flag), got: {msg}"
    );
}

#[test]
#[cfg(unix)]
fn audit_dir_refuses_world_writable_destination() {
    use std::os::unix::fs::PermissionsExt;
    let _g = env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("audit-worldwrite");
    std::fs::create_dir(&bad).unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o777)).unwrap();
    let env = EnvGuard::capture(AUDIT_DIR_ENV);
    env.unset();
    let err = resolve_audit_dir(Some(&bad), None).unwrap_err();
    assert!(format!("{err}").contains("world-writable"));
}

#[test]
fn log_dir_systemd_mode_uses_var_log_when_writable() {
    // Pure-logic test — we don't actually write to /var/log. We
    // assert the resolver's INVOCATION_ID branch picks SystemdLogsDir
    // when the writability probe succeeds. We use a tempdir
    // symlinked into a custom platform_default_for_systemd helper
    // tested via an env-var override path: setting INVOCATION_ID
    // and pointing /var/log via cfg-gated test harness is not
    // portable, so we instead test the underlying `is_writable_dir`
    // helper plus the env-var detection independently.
    let _g = env_lock();
    let _inv = EnvGuard::capture("INVOCATION_ID");
    _inv.set("test-invocation-id");

    let tmp = tempfile::tempdir().unwrap();
    // Confirm is_writable_dir matches reality on a fresh tempdir.
    assert!(is_writable_dir(tmp.path()));
    // Confirm a non-existent path is not "writable".
    assert!(!is_writable_dir(&tmp.path().join("does-not-exist")));

    // Exercise the platform_default branch with INVOCATION_ID set.
    // We can't force /var/log writable in unit tests, so we accept
    // either SystemdLogsDir (CI runners w/ /var/log root-writable
    // still won't pass the probe) or PlatformDefault. The contract
    // is: when INVOCATION_ID is unset, we never pick SystemdLogsDir.
    let resolved = platform_default(DirKind::Log);
    assert!(matches!(
        resolved.source,
        PathSource::SystemdLogsDir | PathSource::PlatformDefault
    ));

    _inv.unset();
    let resolved2 = platform_default(DirKind::Log);
    assert_eq!(
        resolved2.source,
        PathSource::PlatformDefault,
        "without INVOCATION_ID, must never pick SystemdLogsDir"
    );
}

#[test]
fn log_dir_empty_env_var_falls_through_to_config() {
    let _g = env_lock();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.set("");
    let resolved = resolve_log_dir(None, Some("/config/wins")).unwrap();
    assert_eq!(resolved.source, PathSource::ConfigToml);
}

#[test]
fn expand_tilde_keeps_non_tilde_paths_unchanged() {
    assert_eq!(expand_tilde("/abs/path"), "/abs/path");
    assert_eq!(expand_tilde("relative/path"), "relative/path");
}

#[test]
fn path_source_strings_are_human_readable() {
    for s in [
        PathSource::CliFlag,
        PathSource::EnvVar,
        PathSource::ConfigToml,
        PathSource::PlatformDefault,
        PathSource::SystemdLogsDir,
    ] {
        assert!(!s.as_str().is_empty());
    }
}

// ------------------------------------------------------------------
// PR-9e coverage uplift (issue #487): close the security-guard and
// tilde-expansion gaps flagged in the audit report.
// ------------------------------------------------------------------

#[test]
fn expand_tilde_expands_home_dir() {
    let _g = env_lock();
    let env = EnvGuard::capture("HOME");
    env.set("/test-home");
    assert_eq!(expand_tilde("~/state/log"), "/test-home/state/log");
    // Bare `~` (no slash) is not expanded — matches the audit
    // module's expand_tilde which strictly looks for the `~/` prefix.
    assert_eq!(expand_tilde("~root"), "~root");
}

#[test]
fn expand_tilde_no_home_keeps_input_unchanged() {
    let _g = env_lock();
    let env = EnvGuard::capture("HOME");
    env.unset();
    // Without HOME set, expansion must be a no-op.
    assert_eq!(expand_tilde("~/state"), "~/state");
}

#[cfg(unix)]
#[test]
fn enforce_not_world_writable_passes_through_on_nonexistent_path() {
    let tmp = tempfile::tempdir().unwrap();
    // Path under tempdir that does not exist — must succeed.
    let r = ResolvedDir {
        path: tmp.path().join("does-not-exist"),
        source: PathSource::ConfigToml,
    };
    assert!(enforce_not_world_writable(&r).is_ok());
}

#[cfg(unix)]
#[test]
fn enforce_not_world_writable_passes_safe_dir() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let safe = tmp.path().join("safe");
    std::fs::create_dir(&safe).unwrap();
    std::fs::set_permissions(&safe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r = ResolvedDir {
        path: safe,
        source: PathSource::ConfigToml,
    };
    assert!(enforce_not_world_writable(&r).is_ok());
}

#[test]
fn is_writable_dir_returns_false_for_a_file_path() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("regular.txt");
    std::fs::write(&f, b"hello").unwrap();
    // A path that exists but is a file (not a dir) must fail
    // is_writable_dir's "is_dir" guard.
    assert!(!is_writable_dir(&f));
}

#[test]
fn is_writable_dir_returns_false_for_nonexistent_path() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(!is_writable_dir(&tmp.path().join("nope")));
}

#[test]
fn dirkind_suffix_returns_logs_or_audit() {
    // Pure-logic helper exposed via DirKind — covers both arms of
    // the suffix() match.
    assert_eq!(DirKind::Log.suffix(), "logs");
    assert_eq!(DirKind::Audit.suffix(), "audit");
}

#[test]
fn ensure_dir_secure_creates_nested_path() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("a").join("b").join("c");
    ensure_dir_secure(&target).unwrap();
    assert!(target.is_dir());
}

#[test]
fn ensure_dir_secure_idempotent_on_existing_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("present");
    std::fs::create_dir(&target).unwrap();
    // Second call must not error even though the dir already exists.
    ensure_dir_secure(&target).unwrap();
    ensure_dir_secure(&target).unwrap();
}

#[test]
fn fall_through_uses_config_when_set() {
    // Indirect test: with no env override and a config path,
    // resolve_log_dir must pick ConfigToml.
    let _g = env_lock();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.unset();
    let r = resolve_log_dir(None, Some("/tmp/explicit-config")).unwrap();
    assert_eq!(r.source, PathSource::ConfigToml);
    assert_eq!(r.path, PathBuf::from("/tmp/explicit-config"));
}

#[test]
fn fall_through_expands_tilde_in_config_path() {
    let _g = env_lock();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.unset();
    let home = EnvGuard::capture("HOME");
    home.set("/test-tilde-home");
    let r = resolve_log_dir(None, Some("~/state/logs")).unwrap();
    // The tilde must be expanded to the test HOME.
    assert_eq!(r.path, PathBuf::from("/test-tilde-home/state/logs"));
    assert_eq!(r.source, PathSource::ConfigToml);
}

#[test]
fn fall_through_empty_config_path_uses_platform_default() {
    let _g = env_lock();
    let env = EnvGuard::capture(LOG_DIR_ENV);
    env.unset();
    let _inv = EnvGuard::capture("INVOCATION_ID");
    _inv.unset();
    // Empty config string must NOT short-circuit ConfigToml — it
    // falls through to platform default.
    let r = resolve_log_dir(None, Some("")).unwrap();
    assert_eq!(r.source, PathSource::PlatformDefault);
}

#[test]
fn empty_audit_env_var_falls_through_to_config() {
    let _g = env_lock();
    let env = EnvGuard::capture(AUDIT_DIR_ENV);
    env.set("");
    let r = resolve_audit_dir(None, Some("/cfg/audit")).unwrap();
    assert_eq!(r.source, PathSource::ConfigToml);
    assert_eq!(r.path, PathBuf::from("/cfg/audit"));
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — strategic gap closures on the always-compiled paths.
// Note: linux_xdg_default and the macOS test cfg arm are platform-cfg
// branches that the host OS (macOS in this session) may not execute.
// They are reachable on Linux/macOS CI but not on every host.
// COVERAGE: platform-specific via cfg!() runtime branch — covered
//           on Linux/macOS CI but unreachable on the other host.
// -----------------------------------------------------------------

#[cfg(unix)]
#[test]
fn is_writable_dir_returns_false_when_parent_is_readonly() {
    // Line 279: Err(_) => false arm of is_writable_dir. Make the
    // tempdir read+exec but not writable, then probe a path
    // beneath it — File::create fails with EACCES.
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let ro = tmp.path().join("readonly");
    std::fs::create_dir(&ro).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    assert!(!is_writable_dir(&ro));
    // Restore writable mode so tempdir cleanup can rmdir.
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn home_dir_or_dot_falls_back_to_dot_when_no_home() {
    // Lines 256-262 cover home_dir_or_dot fallbacks. We can hit
    // the macOS / linux path by ensuring HOME is set, and the
    // final dot-fallback by unsetting both HOME and USERPROFILE.
    let _g = env_lock();
    let home = EnvGuard::capture("HOME");
    home.unset();
    let user = EnvGuard::capture("USERPROFILE");
    user.unset();
    let p = super::home_dir_or_dot();
    // Without HOME / USERPROFILE we fall through to ".".
    assert_eq!(p, PathBuf::from("."));
}

#[test]
fn home_dir_or_dot_prefers_home_over_userprofile() {
    let _g = env_lock();
    let home = EnvGuard::capture("HOME");
    home.set("/test-home-precedence");
    let user = EnvGuard::capture("USERPROFILE");
    user.set("/test-userprofile");
    let p = super::home_dir_or_dot();
    assert_eq!(p, PathBuf::from("/test-home-precedence"));
}

#[test]
fn home_dir_or_dot_uses_userprofile_when_home_unset() {
    let _g = env_lock();
    let home = EnvGuard::capture("HOME");
    home.unset();
    let user = EnvGuard::capture("USERPROFILE");
    user.set("/test-userprofile-only");
    let p = super::home_dir_or_dot();
    assert_eq!(p, PathBuf::from("/test-userprofile-only"));
}

#[test]
fn macos_default_returns_library_logs_path() {
    // Lines 230-237: macos_default body.
    let _g = env_lock();
    let home = EnvGuard::capture("HOME");
    home.set("/test-home");
    let log = super::macos_default(DirKind::Log);
    assert_eq!(log, PathBuf::from("/test-home/Library/Logs/ai-memory"));
    let audit = super::macos_default(DirKind::Audit);
    assert_eq!(
        audit,
        PathBuf::from("/test-home/Library/Logs/ai-memory/audit")
    );
}

#[test]
fn linux_xdg_default_uses_xdg_state_home_when_set() {
    // Lines 217-228: linux_xdg_default — always compiled, so we can
    // unit-test it on any host. XDG_STATE_HOME wins when set
    // non-empty.
    let _g = env_lock();
    let xdg = EnvGuard::capture("XDG_STATE_HOME");
    xdg.set("/custom-xdg");
    let p = super::linux_xdg_default(DirKind::Log);
    assert_eq!(p, PathBuf::from("/custom-xdg/ai-memory/logs"));
    let pa = super::linux_xdg_default(DirKind::Audit);
    assert_eq!(pa, PathBuf::from("/custom-xdg/ai-memory/audit"));
}

#[test]
fn linux_xdg_default_falls_back_to_home_local_state() {
    let _g = env_lock();
    let xdg = EnvGuard::capture("XDG_STATE_HOME");
    xdg.unset();
    let home = EnvGuard::capture("HOME");
    home.set("/test-home-xdg");
    let p = super::linux_xdg_default(DirKind::Log);
    assert_eq!(
        p,
        PathBuf::from("/test-home-xdg/.local/state/ai-memory/logs")
    );
}

#[test]
fn linux_xdg_default_empty_xdg_falls_back_to_local_state() {
    let _g = env_lock();
    let xdg = EnvGuard::capture("XDG_STATE_HOME");
    xdg.set("");
    let home = EnvGuard::capture("HOME");
    home.set("/test-home-empty-xdg");
    let p = super::linux_xdg_default(DirKind::Log);
    assert_eq!(
        p,
        PathBuf::from("/test-home-empty-xdg/.local/state/ai-memory/logs")
    );
}
