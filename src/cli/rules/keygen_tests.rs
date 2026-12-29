// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Operator keygen, key-dir precedence, and symlink-guard tests for `cli::rules`.

use super::commands_tests::*;
use super::types::*;
use super::*;

#[test]
fn resolve_keygen_out_path_overridden_key_dir_wins_1610() {
    // The F1 split-brain: keygen must write into the SAME dir the
    // --sign verbs read when the operator relocated the key store.
    let kd = std::path::PathBuf::from("/etc/ai-memory/keys");
    let r = resolve_keygen_out_path(None, &kd, true).unwrap();
    assert_eq!(r, kd.join(OPERATOR_KEY_FILENAME));
}

#[test]
fn resolve_keygen_out_path_no_override_falls_back_to_legacy_singleton_1610() {
    let kd = std::path::PathBuf::from("/ignored/keys");
    let r = resolve_keygen_out_path(None, &kd, false).unwrap();
    let s = r.display().to_string();
    assert!(s.contains("ai-memory"), "legacy singleton path: {s}");
    assert!(
        !s.starts_with("/ignored"),
        "must NOT use key_dir when no override is in force: {s}"
    );
}

#[test]
fn emit_ok_human_format_emits_pretty_json() {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let payload = serde_json::json!({"foo":"bar","n":1});
    emit_ok(false, &mut out, "test.verb", &payload).unwrap();
    let s = String::from_utf8(stdout).unwrap();
    // Pretty-print includes newlines + 2-space indent.
    assert!(s.contains("\"foo\": \"bar\""), "got: {s}");
    assert!(s.contains("\n"), "pretty must include newlines: {s}");
}

#[test]
fn emit_ok_json_format_envelopes_under_verb() {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let payload = serde_json::json!({"x":1});
    emit_ok(true, &mut out, "test.verb", &payload).unwrap();
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("\"verb\":\"test.verb\""), "got: {s}");
    assert!(s.contains("\"result\":{\"x\":1}"), "got: {s}");
}

#[test]
fn resolve_agent_id_returns_non_empty() {
    // The fn falls back to `anonymous:pid-<N>` if identity
    // resolution fails — never returns an empty string.
    let id = resolve_agent_id();
    assert!(!id.is_empty());
}

#[cfg(unix)]
#[test]
fn sign_seed_rules_is_idempotent() {
    let tdir = tempfile::tempdir().unwrap();
    let key_path = tdir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_path, false, false, &mut out).unwrap();

    let conn = fresh_rules_conn();
    rules_store::insert(
        &conn,
        &Rule {
            id: "R001".into(),
            kind: "filesystem_write".into(),
            matcher: r#"{"glob":"/tmp/**"}"#.into(),
            severity: "refuse".into(),
            reason: "t".into(),
            namespace: "_global".into(),
            created_by: "system:seed".into(),
            created_at: 0,
            enabled: false,
            signature: None,
            attest_level: "unsigned".into(),
            pinned: false,
        },
    )
    .unwrap();

    // First call: signs 1 row.
    let signed1 = sign_seed_rules(&conn, Some(&key_path), true, &mut out).unwrap();
    assert_eq!(signed1, 1);
    let sig_after_first = rules_store::get(&conn, "R001").unwrap().unwrap().signature;

    // Second call: no-op because the canonical bytes + key are the
    // same so the computed signature matches the stored one.
    let signed2 = sign_seed_rules(&conn, Some(&key_path), true, &mut out).unwrap();
    assert_eq!(signed2, 0);
    let sig_after_second = rules_store::get(&conn, "R001").unwrap().unwrap().signature;
    assert_eq!(
        sig_after_first, sig_after_second,
        "idempotent sign-seed must preserve the existing signature bytes"
    );
}

/// Coverage restoration (post-#1558 floor dip): drive the FULL
/// `run()` Add path with a `command_regex`-only matcher so the
/// SEC-12 deprecation-warn branch executes, the operator-key
/// load + sign path runs, and the rule lands in the store.
#[cfg(unix)]
#[test]
fn rules_add_command_regex_only_fires_deprecation_branch_and_lands_rule() {
    let _g = forensic_lock();
    let tdir = tempfile::tempdir().unwrap();
    let key_path = tdir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_path, false, false, &mut out).unwrap();

    // Full migration ladder so governance_rules (v30) exists at
    // the path `run()` opens.
    let db_path = tdir.path().join("rules.db");
    drop(crate::storage::open(&db_path).expect("init schema"));

    let args = RulesArgs {
        key_dir: Some(tdir.path().to_path_buf()),
        action: RulesAction::Add {
            id: "R900-cov".into(),
            kind: "bash".into(),
            matcher: r#"{"command_regex":"rm -rf"}"#.into(),
            severity: "refuse".into(),
            reason: "coverage: deprecated-field branch".into(),
            namespace: crate::quotas::GLOBAL_NAMESPACE.into(),
            disabled: false,
            pinned: false,
            sign: true,
        },
    };
    run(&db_path, args, false, &mut out).expect("rules add --sign");

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let rule = rules_store::get(&conn, "R900-cov")
        .unwrap()
        .expect("rule landed");
    assert!(
        rule.signature.is_some(),
        "rules add --sign must store a signature"
    );
    assert_eq!(rule.namespace, crate::quotas::GLOBAL_NAMESPACE);
}

/// v1.0.0 #3031 — `rules add` must REFUSE a kind-wrong / typo'd matcher
/// instead of signing an ENABLED `refuse` rule that enforces NOTHING.
///
/// The reported reproduction: `rules add --kind bash --matcher
/// '{"totally_bogus_key":123}' --severity refuse --sign` landed a signed,
/// enabled, operator-attested rule whose `rules check` answered `allow`
/// for every bash command, with nothing in `rules list` to flag it.
#[cfg(unix)]
#[test]
fn rules_add_refuses_a_kind_wrong_matcher_3031() {
    let _g = forensic_lock();
    let tdir = tempfile::tempdir().unwrap();
    let key_path = tdir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_path, false, false, &mut out).unwrap();
    let db_path = tdir.path().join("rules.db");
    drop(crate::storage::open(&db_path).expect("init schema"));

    let bogus = RulesArgs {
        key_dir: Some(tdir.path().to_path_buf()),
        action: RulesAction::Add {
            id: "R3031-inert".into(),
            kind: "bash".into(),
            matcher: r#"{"totally_bogus_key":123}"#.into(),
            severity: "refuse".into(),
            reason: "#3031 repro".into(),
            namespace: crate::quotas::GLOBAL_NAMESPACE.into(),
            disabled: false,
            pinned: false,
            sign: true,
        },
    };
    let err = run(&db_path, bogus, false, &mut out)
        .expect_err("#3031: an inert matcher must be REFUSED at write time");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("unrecognised key"),
        "the refusal must name the offending key; got {msg}"
    );

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    assert!(
        rules_store::get(&conn, "R3031-inert").unwrap().is_none(),
        "#3031: no inert rule may be persisted"
    );
    drop(conn);

    // A matcher with only OPTIONAL keys is equally inert (it can never
    // fire without the required `binary`).
    let optional_only = RulesArgs {
        key_dir: Some(tdir.path().to_path_buf()),
        action: RulesAction::Add {
            id: "R3031-optional-only".into(),
            kind: "process_spawn".into(),
            matcher: r#"{"args_contain":"--release"}"#.into(),
            severity: "refuse".into(),
            reason: "#3031 optional-only".into(),
            namespace: crate::quotas::GLOBAL_NAMESPACE.into(),
            disabled: false,
            pinned: false,
            sign: true,
        },
    };
    let err = run(&db_path, optional_only, false, &mut out)
        .expect_err("#3031: a matcher with no required key must be REFUSED");
    assert!(
        format!("{err:#}").contains("required key"),
        "the refusal must say which required key set is missing"
    );

    // The well-formed twin still lands (the validator is not a blanket
    // refusal).
    let good = RulesArgs {
        key_dir: Some(tdir.path().to_path_buf()),
        action: RulesAction::Add {
            id: "R3031-good".into(),
            kind: "bash".into(),
            matcher: r#"{"command_substring":"rm -rf"}"#.into(),
            severity: "refuse".into(),
            reason: "#3031 well-formed".into(),
            namespace: crate::quotas::GLOBAL_NAMESPACE.into(),
            disabled: false,
            pinned: false,
            sign: true,
        },
    };
    run(&db_path, good, false, &mut out).expect("a well-formed matcher must still land");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let landed = rules_store::get(&conn, "R3031-good")
        .unwrap()
        .expect("landed");
    assert!(!crate::governance::agent_action::rule_matcher_is_inert(
        &landed
    ));
}

/// v1.0.0 #3031 — `rules list` must SHOW that a legacy rule is inert.
#[test]
fn rules_list_json_flags_an_inert_rule_3031() {
    let inert = Rule {
        id: "R-legacy-inert".into(),
        kind: "bash".into(),
        matcher: r#"{"totally_bogus_key":123}"#.into(),
        severity: "refuse".into(),
        reason: "legacy".into(),
        namespace: crate::quotas::GLOBAL_NAMESPACE.into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "operator_signed".into(),
        pinned: false,
    };
    let mut healthy = inert.clone();
    healthy.id = "R-healthy".into();
    healthy.matcher = r#"{"command_substring":"rm -rf"}"#.into();

    assert_eq!(rule_to_json(&inert)["inert"], serde_json::Value::Bool(true));
    assert_eq!(
        rule_to_json(&healthy)["inert"],
        serde_json::Value::Bool(false)
    );
}

/// Coverage restoration: the clap `default_value =
/// crate::quotas::GLOBAL_NAMESPACE` expansion on `--namespace`
/// (today's #1558 batch-1 routing) only executes through a real
/// parse — direct enum construction skips it.
#[test]
fn rules_add_namespace_clap_default_is_global() {
    use clap::Parser;
    #[derive(Parser)]
    struct Harness {
        #[command(flatten)]
        rules: RulesArgs,
    }
    let h = Harness::try_parse_from([
        "harness",
        "add",
        "--id",
        "RX",
        "--kind",
        "bash",
        "--matcher",
        "{}",
        "--reason",
        "cov",
        "--sign",
    ])
    .expect("parse");
    match h.rules.action {
        RulesAction::Add { namespace, .. } => {
            assert_eq!(namespace, crate::quotas::GLOBAL_NAMESPACE);
        }
        _ => panic!("expected Add"),
    }
}

// -----------------------------------------------------------------
// GA-drive 2026-06-09 (per-module floor 95%) — targeted coverage
// for the remaining uncovered branches: the keygen-layout parent-
// dir fallback (#800 Gap #6, layout 3), the layout-2 tampered-pub
// refusals, the `sign-seed --db` open failure, the keygen error
// branches, and the no-key-anywhere refusal.
// -----------------------------------------------------------------

/// Writer that always fails — drives the `?` error branch on the
/// keygen `writeln!` sites (broken-pipe propagation contract).
struct FailingWriter;
impl std::io::Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "test writer: broken pipe",
        ))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
#[test]
fn run_rules_sign_seed_db_override_open_failure_errors() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    // A db path whose parent directory does not exist — the
    // subcommand-level `--db` reopen must fail with the
    // `rules.sign-seed: open db at` context.
    let bad_db = _dir.path().join("no-such-dir").join("x.db");
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::SignSeed {
            key: None,
            db: Some(bad_db),
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&db_path, args, true, &mut out).expect_err("open must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("rules.sign-seed: open db"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn keygen_create_parent_dir_failure_errors() {
    // The `--out` parent path component is a REGULAR FILE, so
    // create_dir_all fails (ENOTDIR) and the with_context label
    // names the parent dir.
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"i am a file").unwrap();
    let key_path = blocker.join("sub").join("op.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = keygen_operator(&key_path, false, false, &mut out).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("create parent dir"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn keygen_force_warning_broken_pipe_propagates() {
    // Existing key + --force: the stderr WARNING writeln must
    // propagate a write failure instead of panicking.
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_path, false, false, &mut out).expect("first keygen");

    let mut failing = FailingWriter;
    let mut stdout2: Vec<u8> = Vec::new();
    let mut out2 = CliOutput {
        stdout: &mut stdout2,
        stderr: &mut failing,
    };
    let res = keygen_operator(&key_path, true, false, &mut out2);
    assert!(res.is_err(), "stderr write failure must propagate");
}

#[cfg(unix)]
#[test]
fn keygen_success_line_broken_pipe_propagates() {
    // The final fingerprint writeln to stdout fails — keys are on
    // disk but the handler must surface the I/O error.
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("operator.key");
    let mut failing = FailingWriter;
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut failing,
        stderr: &mut stderr,
    };
    let res = keygen_operator(&key_path, false, false, &mut out);
    assert!(res.is_err(), "stdout write failure must propagate");
    assert!(key_path.exists(), "key material still lands on disk");
}

#[cfg(unix)]
#[test]
fn sign_seed_update_signature_failure_propagates() {
    // An abort trigger on governance_rules makes the UPDATE fail
    // so sign_seed_rules' update_signature `?` branch executes.
    let tdir = tempfile::tempdir().unwrap();
    let key_path = tdir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_path, false, false, &mut out).unwrap();

    let conn = fresh_rules_conn();
    rules_store::insert(
        &conn,
        &Rule {
            id: "R-fail-upd".into(),
            kind: "bash".into(),
            matcher: r#"{"command_substring":"x"}"#.into(),
            severity: "refuse".into(),
            reason: "t".into(),
            namespace: "_global".into(),
            created_by: "test".into(),
            created_at: 0,
            enabled: false,
            signature: None,
            attest_level: "unsigned".into(),
            pinned: false,
        },
    )
    .unwrap();
    conn.execute_batch(
        "CREATE TRIGGER test_fail_sig_update BEFORE UPDATE ON governance_rules \
         BEGIN SELECT RAISE(ABORT, 'test trigger: signature update refused'); END;",
    )
    .unwrap();
    let err = sign_seed_rules(&conn, Some(&key_path), true, &mut out).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("signature update refused"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn mutation_verb_legacy_layout_load_failure_cites_key_dir() {
    use std::os::unix::fs::PermissionsExt;
    // operator.priv + operator.pub both present (layout 1 entry
    // condition) but the priv mode bits are insecure → kp::load
    // refuses and the with_context label names both files.
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let priv_path = key_dir.join("operator.priv");
    std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Enable {
            id: "R-any".into(),
            sign: true,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&db_path, args, false, &mut out).expect_err("must refuse");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("failed loading operator.priv/operator.pub"),
        "got: {msg}"
    );
    // Restore so tempdir cleanup works.
    std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn list_on_fresh_unmigrated_db_succeeds() {
    // Regression (do-1461 A2A run, 2026-06-15): `ai-memory rules list`
    // against a FRESH, never-migrated db must migrate-on-open and
    // succeed — NOT fail with `rules_store::list: prepare — no such
    // table: governance_rules`. Pre-fix the rules CLI used a raw
    // `rusqlite::Connection::open` that skipped migrations, which broke
    // Form-7 governance bootstrap on fresh fleet peers (especially
    // postgres-backed ones) where the daemon — which would have
    // migrated the local sqlite — has not started yet.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fresh-never-migrated.db");
    assert!(!db_path.exists(), "db must not exist before the rules call");
    let args = RulesArgs {
        key_dir: None,
        action: RulesAction::List,
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, true, &mut out).expect("rules list must succeed on a fresh db");
    // Migrations created + seeded governance_rules → the list verb prints
    // the seed rules (R001..R004) rather than erroring on a missing table.
    let s = String::from_utf8(stdout).unwrap();
    assert!(
        s.contains("\"verb\":\"rules.list\"") && s.contains("R001"),
        "expected the seeded rules from the migrated fresh db, got: {s}"
    );
}

/// Set up a key_dir holding the layout-2 singleton-file pair
/// (`operator.key` + `operator.key.pub`) and an initialized DB.
/// Returns (tempdir guard, db_path, key_dir).
#[cfg(unix)]
fn fresh_env_with_keygen_layout() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");
    drop(crate::db::open(&db_path).expect("db::open"));
    let key_dir = dir.path().join("keys-l2");
    std::fs::create_dir_all(&key_dir).expect("mkdir");
    let key_file = key_dir.join(OPERATOR_KEY_FILENAME);
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_file, false, false, &mut out).expect("keygen");
    (dir, db_path, key_dir)
}

/// Drive a mutation verb (`enable --sign`) so the key load runs;
/// returns the error (the rule id never resolves — every test
/// using this asserts on the key-load refusal that fires first).
#[cfg(unix)]
fn enable_err_with_key_dir(db_path: &Path, key_dir: std::path::PathBuf) -> anyhow::Error {
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Enable {
            id: "R-never".into(),
            sign: true,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(db_path, args, false, &mut out).expect_err("must error")
}

#[cfg(unix)]
#[test]
fn keygen_layout_pub_not_base64_refused() {
    let (_dir, db_path, key_dir) = fresh_env_with_keygen_layout();
    std::fs::write(key_dir.join("operator.key.pub"), "!!!not-base64!!!").unwrap();
    let err = enable_err_with_key_dir(&db_path, key_dir);
    let msg = format!("{err:#}");
    assert!(msg.contains("decode base64url public key"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn keygen_layout_pub_wrong_length_refused() {
    use base64::Engine;
    let (_dir, db_path, key_dir) = fresh_env_with_keygen_layout();
    let short = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 16]);
    std::fs::write(key_dir.join("operator.key.pub"), short).unwrap();
    let err = enable_err_with_key_dir(&db_path, key_dir);
    let msg = format!("{err:#}");
    assert!(msg.contains("decoded to 16 bytes"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn keygen_layout_pub_mismatch_refused() {
    use base64::Engine;
    let (_dir, db_path, key_dir) = fresh_env_with_keygen_layout();
    // A syntactically valid but WRONG 32-byte public key.
    let other = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 32]);
    std::fs::write(key_dir.join("operator.key.pub"), other).unwrap();
    let err = enable_err_with_key_dir(&db_path, key_dir);
    let msg = format!("{err:#}");
    assert!(msg.contains("does not match public key"), "got: {msg}");
}

/// Set up the layout-3 shape: the keygen pair lives in the PARENT
/// of the key_dir (`resolve_operator_key_path` singleton rationale)
/// while the key_dir itself is an empty `keys/` subdir.
#[cfg(unix)]
fn fresh_env_with_parent_keygen_layout()
-> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");
    drop(crate::db::open(&db_path).expect("db::open"));
    let key_file = dir.path().join(OPERATOR_KEY_FILENAME);
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_file, false, false, &mut out).expect("keygen");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("mkdir keys");
    (dir, db_path, key_dir)
}

#[cfg(unix)]
#[test]
fn parent_dir_keygen_fallback_signs_mutation_verbs() {
    // #800 Gap #6 — a fresh `rules keygen` (parent-dir layout) +
    // immediate `rules add --sign` must just work.
    let (_dir, db_path, key_dir) = fresh_env_with_parent_keygen_layout();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Add {
            id: "R-l3".into(),
            kind: "bash".into(),
            matcher: r#"{"command_substring":"halt"}"#.into(),
            severity: "refuse".into(),
            reason: "layout-3 coverage".into(),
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
    run(&db_path, args, false, &mut out).expect("layout-3 add --sign");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let r = rules_store::get(&conn, "R-l3")
        .unwrap()
        .expect("rule landed");
    assert_eq!(r.attest_level, OPERATOR_SIGNED_LEVEL);
    assert!(r.signature.is_some());
}

#[cfg(unix)]
#[test]
fn parent_dir_keygen_fallback_pub_wrong_length_refused() {
    use base64::Engine;
    let (dir, db_path, key_dir) = fresh_env_with_parent_keygen_layout();
    let short = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([3u8; 8]);
    std::fs::write(dir.path().join("operator.key.pub"), short).unwrap();
    let err = enable_err_with_key_dir(&db_path, key_dir);
    let msg = format!("{err:#}");
    assert!(msg.contains("decoded to 8 bytes"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn parent_dir_keygen_fallback_pub_mismatch_refused() {
    use base64::Engine;
    let (dir, db_path, key_dir) = fresh_env_with_parent_keygen_layout();
    let other = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4u8; 32]);
    std::fs::write(dir.path().join("operator.key.pub"), other).unwrap();
    let err = enable_err_with_key_dir(&db_path, key_dir);
    let msg = format!("{err:#}");
    assert!(msg.contains("does not match public key"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn no_operator_key_anywhere_names_all_layouts() {
    // key_dir AND its parent hold no key material — the unified
    // refusal must name every accepted layout so the operator can
    // pick one to materialise.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ai-memory.db");
    drop(crate::db::open(&db_path).expect("db::open"));
    let key_dir = dir.path().join("empty-parent").join("empty-keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    let err = enable_err_with_key_dir(&db_path, key_dir);
    let msg = format!("{err:#}");
    assert!(msg.contains("no operator key found"), "got: {msg}");
    assert!(msg.contains("operator.priv"), "got: {msg}");
    assert!(msg.contains("rules keygen"), "got: {msg}");
}

/// #10358 sibling — `rules keygen --force` must atomically replace the
/// operator private seed and public key via staged durable rename without
/// unlinking first: a failure at `FileSync` or `Rename` leaves the prior
/// keypair present and byte-identical on disk.
#[test]
fn keygen_force_failure_preserves_existing_keys_10358() {
    use crate::storage::snapshot_file::seam;

    struct SeamReset;
    impl Drop for SeamReset {
        fn drop(&mut self) {
            seam::reset();
        }
    }
    let _reset = SeamReset;

    for (step, errno) in [
        (seam::Step::FileSync, super::test_errnos::EIO),
        (seam::Step::Rename, super::test_errnos::ENOSPC),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("operator.key");
        let pub_path = pub_sibling_path(&key_path);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        keygen_operator(&key_path, false, false, &mut out).expect("initial keygen");
        let old_seed = std::fs::read(&key_path).expect("read old seed");
        let old_pub = std::fs::read(&pub_path).expect("read old pub");

        seam::reset();
        seam::inject_step_errno(step, errno);
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let mut out2 = CliOutput {
            stdout: &mut stdout2,
            stderr: &mut stderr2,
        };
        let err = keygen_operator(&key_path, true, false, &mut out2)
            .expect_err("injected mid-replace failure must error");
        seam::reset();

        assert!(
            format!("{err:#}").contains("rules.keygen"),
            "{step:?}: error must carry rules.keygen context: {err:#}"
        );
        assert!(
            key_path.exists(),
            "{step:?}: existing operator seed must NOT be unlinked before atomic replace"
        );
        assert_eq!(
            std::fs::read(&key_path).expect("old seed intact"),
            old_seed,
            "{step:?}: existing operator seed must stay byte-identical"
        );
        assert_eq!(
            std::fs::read(&pub_path).expect("old pub intact"),
            old_pub,
            "{step:?}: existing operator pub must stay byte-identical"
        );
    }
}

/// #10358 sibling — under `!force`, a failed parent-directory fsync
/// (`Step::DirSync`) finishes writing both key files and surfaces the
/// typed `NotDurableReport` (with `KEPT_ON_DISK_NOTE` on stderr) rather
/// than silently swallowing the durability failure or deleting the keys.
#[test]
fn keygen_without_force_not_durable_reports_error_10358() {
    use crate::storage::snapshot_file::{KEPT_ON_DISK_NOTE, NotDurableReport, seam};

    struct SeamReset;
    impl Drop for SeamReset {
        fn drop(&mut self) {
            seam::reset();
        }
    }
    let _reset = SeamReset;

    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("operator.key");
    let pub_path = pub_sibling_path(&key_path);

    seam::reset();
    seam::inject_step_errno_at(seam::Step::DirSync, super::test_errnos::EIO, 1);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = keygen_operator(&key_path, false, false, &mut out)
        .expect_err("failed directory fsync must surface NotDurableReport");
    seam::reset();

    assert!(
        err.downcast_ref::<NotDurableReport>().is_some(),
        "error must downcast to NotDurableReport: {err:#}"
    );
    assert!(
        format!("{err:#}").contains("is written but not confirmed durable"),
        "error must report NotDurable: {err:#}"
    );
    assert!(
        String::from_utf8_lossy(&stderr).contains(KEPT_ON_DISK_NOTE),
        "stderr must emit KEPT_ON_DISK_NOTE: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(
        key_path.is_file() && pub_path.is_file(),
        "both key files must remain on disk when directory fsync fails"
    );
}
