// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Seed-rule signing and mutation-gate tests for `cli::rules`.

use super::commands_tests::*;
use super::types::*;
use super::*;

#[cfg(unix)]
#[test]
fn run_rules_enable_unsign_refuses() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Enable {
            id: "R-x".into(),
            sign: false,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&db_path, args, false, &mut out).expect_err("must refuse");
    assert!(format!("{err:#}").contains("no_operator_key"));
}

#[cfg(unix)]
#[test]
fn run_rules_enable_unknown_id_errors() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Enable {
            id: "R-does-not-exist".into(),
            sign: true,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&db_path, args, false, &mut out).expect_err("must error");
    assert!(format!("{err:#}").contains("no rule with id"));
}

#[cfg(unix)]
#[test]
fn run_rules_enable_refuses_inert_matcher_3031() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    rules_store::insert(
        &conn,
        &Rule {
            id: "R-inert-enable".into(),
            kind: "bash".into(),
            matcher: r#"{"totally_bogus_key":123}"#.into(),
            severity: "refuse".into(),
            reason: "legacy inert".into(),
            namespace: "_global".into(),
            created_by: "test".into(),
            created_at: 1,
            enabled: false,
            signature: None,
            attest_level: "unsigned".into(),
            pinned: false,
        },
    )
    .unwrap();
    drop(conn);
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Enable {
            id: "R-inert-enable".into(),
            sign: true,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&db_path, args, false, &mut out).expect_err("must refuse inert enable");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("rules.enable") && msg.contains("rules add"),
        "enable of an inert matcher must point at `rules add`, got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn run_rules_enable_and_disable_roundtrip() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    // First add a disabled rule.
    let args = RulesArgs {
        key_dir: Some(key_dir.clone()),
        action: RulesAction::Add {
            id: "R-toggle".into(),
            kind: "bash".into(),
            // SEC-12/COR-10: literal substring matcher.
            matcher: r#"{"command_substring":"x"}"#.into(),
            severity: "warn".into(),
            reason: "toggle me".into(),
            namespace: "_global".into(),
            disabled: true,
            pinned: false,
            sign: true,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, false, &mut out).expect("add");

    // Enable.
    let args = RulesArgs {
        key_dir: Some(key_dir.clone()),
        action: RulesAction::Enable {
            id: "R-toggle".into(),
            sign: true,
        },
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, false, &mut out).expect("enable");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    assert!(
        rules_store::get(&conn, "R-toggle")
            .unwrap()
            .unwrap()
            .enabled
    );
    drop(conn);

    // Disable.
    let args = RulesArgs {
        key_dir: Some(key_dir.clone()),
        action: RulesAction::Disable {
            id: "R-toggle".into(),
            sign: true,
        },
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, true, &mut out).expect("disable");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    assert!(
        !rules_store::get(&conn, "R-toggle")
            .unwrap()
            .unwrap()
            .enabled
    );
}

#[cfg(unix)]
#[test]
fn run_rules_disable_unsign_refuses() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Disable {
            id: "R-x".into(),
            sign: false,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&db_path, args, false, &mut out).expect_err("must refuse");
    assert!(format!("{err:#}").contains("no_operator_key"));
}

#[cfg(unix)]
#[test]
fn run_rules_disable_unknown_id_errors() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Disable {
            id: "R-missing".into(),
            sign: true,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&db_path, args, false, &mut out).expect_err("must error");
    assert!(format!("{err:#}").contains("no rule with id"));
}

#[cfg(unix)]
#[test]
fn run_rules_remove_unsign_refuses() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Remove {
            id: "R-x".into(),
            sign: false,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&db_path, args, false, &mut out).expect_err("must refuse");
    assert!(format!("{err:#}").contains("no_operator_key"));
}

#[cfg(unix)]
#[test]
fn run_rules_remove_signed_deletes_row() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    // Add then remove.
    let args = RulesArgs {
        key_dir: Some(key_dir.clone()),
        action: RulesAction::Add {
            id: "R-rm".into(),
            kind: "bash".into(),
            // SEC-12/COR-10: literal substring matcher.
            matcher: r#"{"command_substring":"x"}"#.into(),
            severity: "warn".into(),
            reason: "rm me".into(),
            namespace: "_global".into(),
            disabled: false,
            pinned: false,
            sign: true,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, false, &mut out).expect("add");

    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Remove {
            id: "R-rm".into(),
            sign: true,
        },
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, true, &mut out).expect("remove");
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("rules.remove"), "got: {s}");
    assert!(s.contains("\"removed\":true"), "got: {s}");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    assert!(rules_store::get(&conn, "R-rm").unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn run_rules_keygen_writes_keypair_under_explicit_out() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ai-memory.db");
    drop(crate::db::open(&db_path).expect("db::open"));
    let key_path = dir.path().join("op.key");
    let args = RulesArgs {
        key_dir: None,
        action: RulesAction::Keygen {
            out: Some(key_path.clone()),
            force: false,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, true, &mut out).expect("keygen");
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("rules.keygen"), "got: {s}");
    assert!(key_path.exists(), "priv key missing");
    let pub_path = pub_sibling_path(&key_path);
    assert!(pub_path.exists(), "pub key missing");
}

#[cfg(unix)]
#[test]
fn run_rules_sign_seed_signs_existing_rules() {
    // Build a fully-initialized DB, add a rule via run(), then call
    // sign-seed via run() (with --db override + --key explicit).
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    // Add an unsigned-attest-level rule directly so sign_seed_rules
    // has at least one row to operate on.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    rules_store::insert(
        &conn,
        &Rule {
            id: "R-ss".into(),
            kind: "bash".into(),
            matcher: r#"{"command_regex":"^x"}"#.into(),
            severity: "refuse".into(),
            reason: "t".into(),
            namespace: "_global".into(),
            created_by: "test".into(),
            created_at: 0,
            enabled: true,
            signature: None,
            attest_level: "unsigned".into(),
            pinned: false,
        },
    )
    .unwrap();
    drop(conn);

    // The sign-seed verb expects the singleton-file layout
    // (`~/.config/ai-memory/operator.key`). We saved the keypair
    // in dir-layout for the other tests, so generate a fresh
    // singleton-file via `keygen_operator` first.
    let dir2 = tempfile::tempdir().unwrap();
    let key_file = dir2.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_file, false, false, &mut out).unwrap();

    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::SignSeed {
            key: Some(key_file),
            db: Some(db_path.clone()),
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    // We pass a separate `--db` to drive the dispatch's
    // `if let Some(db_path) = db` branch (line 350-354).
    let placeholder_db = tempfile::tempdir().unwrap();
    let placeholder_path = placeholder_db.path().join("placeholder.db");
    drop(crate::db::open(&placeholder_path).unwrap());
    run(&placeholder_path, args, true, &mut out).expect("sign-seed");
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("rules.sign-seed"), "got: {s}");
}

#[cfg(unix)]
#[test]
fn run_rules_sign_seed_reuses_open_conn_when_no_db_override() {
    // Drives the else-branch (line 356) where the top-level
    // `--db` flag's open connection is reused.
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let dir2 = tempfile::tempdir().unwrap();
    let key_file = dir2.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_file, false, false, &mut out).unwrap();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::SignSeed {
            key: Some(key_file),
            db: None,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, false, &mut out).expect("sign-seed reuse");
}

/// #822 regression helper: drive `rules sign-seed --key-dir <dir>`
/// (with no explicit `--key`) and assert it succeeds. Pre-fix this
/// fell through to `~/.config/ai-memory/operator.key` and failed
/// with `No such file or directory` on CI runners with no $HOME
/// keypair laid down.
#[cfg(unix)]
pub(super) fn assert_sign_seed_succeeds_with_key_dir_only(
    db_path: &std::path::Path,
    key_dir: std::path::PathBuf,
) {
    let conn = rusqlite::Connection::open(db_path).unwrap();
    rules_store::insert(
        &conn,
        &Rule {
            id: "R-822".into(),
            kind: "bash".into(),
            matcher: r#"{"command_regex":"^x"}"#.into(),
            severity: "refuse".into(),
            reason: "t".into(),
            namespace: "_global".into(),
            created_by: "test".into(),
            created_at: 0,
            enabled: true,
            signature: None,
            attest_level: "unsigned".into(),
            pinned: false,
        },
    )
    .unwrap();
    drop(conn);

    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::SignSeed {
            key: None, // load-bearing: NO explicit --key.
            db: None,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let result = run(db_path, args, true, &mut out);
    let stderr_s = String::from_utf8_lossy(&stderr).to_string();
    assert!(
        result.is_ok(),
        "#822: sign-seed must honor --key-dir; stderr={stderr_s}"
    );
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("rules.sign-seed"), "got: {s}");
}

/// #822 regression — layout-2 (`<key_dir>/operator.key`, the
/// singleton-file layout `rules keygen --out <dir>/operator.key`
/// writes; this is the layout the failing CI test used).
#[cfg(unix)]
#[test]
fn run_rules_sign_seed_honors_key_dir_layout_key() {
    let (dir, db_path, _kp_key_dir) = fresh_env_with_operator_key();
    // Lay down only the singleton-file layout.
    let key_dir = dir.path().join("keys-822-key");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_file = key_dir.join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_file, false, false, &mut out).unwrap();
    assert!(key_file.exists(), "keygen must lay down operator.key");
    assert!(
        !key_dir.join("operator.priv").exists(),
        "this branch must not have the .priv layout present"
    );
    assert_sign_seed_succeeds_with_key_dir_only(&db_path, key_dir);
}

/// #822 regression — layout-1 (`<key_dir>/operator.priv` +
/// `operator.pub`, the legacy `kp::save` layout that
/// `fresh_env_with_operator_key` writes).
#[cfg(unix)]
#[test]
fn run_rules_sign_seed_honors_key_dir_layout_priv() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    assert!(
        key_dir.join("operator.priv").exists(),
        "fresh_env_with_operator_key must lay down operator.priv"
    );
    assert!(
        !key_dir.join("operator.key").exists(),
        "this branch must not have the .key layout present"
    );
    assert_sign_seed_succeeds_with_key_dir_only(&db_path, key_dir);
}

/// #827 regression — third branch of the `key.or_else(...)` chain.
/// When `--key-dir <dir>` is supplied and `<dir>` contains NEITHER
/// `operator.key` nor `operator.priv`, `resolved_key` is `None`
/// and `sign_seed_rules` falls through to
/// `resolve_operator_key_path(None)` (the legacy
/// `~/.config/ai-memory/operator.key` shape). With `HOME` +
/// `XDG_CONFIG_HOME` pointed at an empty tempdir, that legacy
/// path also fails to resolve, surfacing as a load-error citing
/// the legacy path. The test pins that this third branch yields
/// a clean Err (not a panic, not an Ok), closing the
/// PR #820 cli/rules.rs coverage-floor breach.
#[cfg(unix)]
#[test]
fn run_rules_sign_seed_neither_layout_falls_through_to_legacy_path_and_errors() {
    // Serialize HOME/XDG mutation against every other `$HOME`-mutating
    // test in the crate (#2127, residual of #2115): a module-local
    // lock only covers this module's own tests, so it still races the
    // shared `test_env_lock` cohort (e.g. `src/embeddings.rs` /
    // `src/reranker.rs` / `src/config.rs` / `src/cli/commands/config.rs`)
    // under parallel `cargo test`.
    let _guard = crate::config::test_env_lock();

    // Snapshot prior values so we restore even on assertion panic.
    let prev_home = std::env::var("HOME").ok();
    let prev_xdg = std::env::var("XDG_CONFIG_HOME").ok();

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");
    // Initialize the full schema — same shape as
    // `fresh_env_with_operator_key` minus the keypair.
    drop(crate::db::open(&db_path).expect("db::open"));

    // `key_dir` exists but contains neither `operator.key` nor
    // `operator.priv` — this is the load-bearing precondition that
    // forces `resolved_key = None` and triggers the third branch.
    let key_dir = dir.path().join("empty-keys");
    std::fs::create_dir_all(&key_dir).expect("mkdir empty-keys");
    assert!(
        !key_dir.join("operator.key").exists() && !key_dir.join("operator.priv").exists(),
        "preconditions: neither layout may exist for this branch"
    );

    // Point HOME + XDG_CONFIG_HOME at empty subdirs so
    // `dirs::config_dir()` (the source of the legacy default path)
    // resolves to a directory with no operator.key.
    let fake_home = dir.path().join("fake-home");
    let fake_xdg = dir.path().join("fake-xdg-config");
    std::fs::create_dir_all(&fake_home).unwrap();
    std::fs::create_dir_all(&fake_xdg).unwrap();
    // SAFETY: env mutation is serialized by `_guard` (shared
    // `crate::config::test_env_lock()`) above.
    unsafe {
        std::env::set_var("HOME", &fake_home);
        std::env::set_var("XDG_CONFIG_HOME", &fake_xdg);
    }

    // Arrange a Rule so `sign_seed_rules` has work to do; the load
    // path fails before any row is touched, but having a row makes
    // the test failure mode obvious if the third branch ever
    // silently succeeds against the real `$HOME`.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    rules_store::insert(
        &conn,
        &Rule {
            id: "R-827".into(),
            kind: "bash".into(),
            matcher: r#"{"command_regex":"^x"}"#.into(),
            severity: "refuse".into(),
            reason: "t".into(),
            namespace: "_global".into(),
            created_by: "test".into(),
            created_at: 0,
            enabled: true,
            signature: None,
            attest_level: "unsigned".into(),
            pinned: false,
        },
    )
    .unwrap();
    drop(conn);

    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::SignSeed {
            key: None, // load-bearing: NO explicit --key.
            db: None,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let result = run(&db_path, args, true, &mut out);

    // Restore env BEFORE assertions so we don't leak state on
    // assertion panic.
    // SAFETY: env mutation is serialized by `_guard` (shared
    // `crate::config::test_env_lock()`) above.
    unsafe {
        match prev_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
    }

    let err =
        result.expect_err("#827: third branch must Err, not silently succeed against real $HOME");
    let msg = format!("{err:#}");
    // The error chain must cite the legacy `operator.key` path —
    // that is the literal value `resolve_operator_key_path(None)`
    // returns (`<config>/ai-memory/operator.key`). Asserting on
    // the filename is brittle-resistant: it survives moves of the
    // base path so long as the suffix discipline holds.
    assert!(
        msg.contains("operator.key"),
        "#827: error must cite the legacy operator.key fallback path; got: {msg}"
    );
    assert!(
        msg.contains("sign-seed") || msg.contains("rules.sign-seed"),
        "#827: error must surface from the sign-seed verb; got: {msg}"
    );
}

#[test]
fn resolve_key_dir_returns_override() {
    let p = std::path::PathBuf::from("/some/explicit/dir");
    let out = resolve_key_dir(Some(&p)).unwrap();
    assert_eq!(out, p);
}

#[test]
fn resolve_operator_key_path_returns_override() {
    let p = std::path::PathBuf::from("/custom/operator.key");
    let out = resolve_operator_key_path(Some(&p)).unwrap();
    assert_eq!(out, p);
}

#[test]
fn resolve_operator_key_path_default_includes_ai_memory() {
    let p = resolve_operator_key_path(None).unwrap();
    let s = p.display().to_string();
    assert!(
        s.contains("ai-memory"),
        "default path missing ai-memory: {s}"
    );
    assert!(s.ends_with("operator.key"), "got: {s}");
}

#[test]
fn resolve_keygen_out_path_explicit_out_wins_1610() {
    let out = std::path::PathBuf::from("/custom/operator.key");
    let kd = std::path::PathBuf::from("/etc/ai-memory/keys");
    let r = resolve_keygen_out_path(Some(&out), &kd, true).unwrap();
    assert_eq!(r, out, "--out must win over a key-dir override");
}
