// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core rule CRUD and formatting tests for `cli::rules`.

use super::types::*;
use super::*;
use crate::governance::agent_action::AgentAction;

/// Issue #899 — guard against cross-test forensic-sink bleed.
///
/// `RulesAction::Check` fires `check_agent_action`, which
/// indirectly emits `crate::governance::audit::record_decision`.
/// Tests in this module that exercise `RulesAction::Check`
/// MUST hold this lock so a sibling `audit::tests::*` test does
/// not see this thread's `record_decision` land in its tempdir.
/// See `governance::audit::forensic_sink_test_lock`.
#[must_use = "the guard must be held for the scope of the test"]
pub(super) fn forensic_lock() -> std::sync::MutexGuard<'static, ()> {
    crate::governance::audit::forensic_sink_test_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[test]
fn build_action_bash_parses() {
    let a = build_action("bash", r#"{"command":"ls -la"}"#).unwrap();
    match a {
        AgentAction::Bash { command, cwd } => {
            assert_eq!(command, "ls -la");
            assert!(cwd.is_none());
        }
        _ => panic!("expected bash"),
    }
}

#[test]
fn build_action_filesystem_write_parses() {
    let a = build_action("filesystem_write", r#"{"path":"/tmp/x"}"#).unwrap();
    match a {
        AgentAction::FilesystemWrite { path, .. } => {
            assert_eq!(path, PathBuf::from("/tmp/x"));
        }
        _ => panic!("expected filesystem_write"),
    }
}

#[test]
fn build_action_network_request_parses_with_scheme_default() {
    let a = build_action("network_request", r#"{"host":"x.example.com"}"#).unwrap();
    match a {
        AgentAction::NetworkRequest { host, scheme } => {
            assert_eq!(host, "x.example.com");
            assert_eq!(scheme, "https");
        }
        _ => panic!("expected network_request"),
    }
}

#[test]
fn build_action_process_spawn_parses() {
    let a = build_action(
        "process_spawn",
        r#"{"binary":"cargo","args":["build","--release"]}"#,
    )
    .unwrap();
    match a {
        AgentAction::ProcessSpawn { binary, args } => {
            assert_eq!(binary, "cargo");
            assert_eq!(args, vec!["build", "--release"]);
        }
        _ => panic!("expected process_spawn"),
    }
}

#[test]
fn build_action_custom_parses() {
    let a = build_action("custom", r#"{"custom_kind":"deploy","env":"prod"}"#).unwrap();
    match a {
        AgentAction::Custom { custom_kind, .. } => assert_eq!(custom_kind, "deploy"),
        _ => panic!("expected custom"),
    }
}

#[test]
fn build_action_unknown_kind_errors() {
    assert!(build_action("nope", "{}").is_err());
}

#[test]
fn build_action_invalid_json_errors() {
    assert!(build_action("bash", "not json").is_err());
}

#[test]
fn build_action_missing_required_field_errors() {
    assert!(build_action("bash", "{}").is_err());
    assert!(build_action("filesystem_write", "{}").is_err());
}

#[test]
fn rule_to_json_encodes_signature_as_base64() {
    let mut rule = Rule {
        id: "R1".into(),
        kind: "bash".into(),
        matcher: r#"{"command_regex":"x"}"#.into(),
        severity: "refuse".into(),
        reason: "test".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let v = rule_to_json(&rule);
    assert_eq!(v["signature_b64"], serde_json::Value::Null);
    rule.signature = Some(vec![0xff, 0x00, 0xaa]);
    let v = rule_to_json(&rule);
    assert_eq!(
        v["signature_b64"],
        serde_json::Value::String("_wCq".to_string())
    );
}

// -----------------------------------------------------------------
// L1-6 — keygen + load_operator_signing_key unit tests
// -----------------------------------------------------------------

#[test]
fn pub_sibling_path_appends_dot_pub() {
    let p = pub_sibling_path(Path::new("/x/y/operator.key"));
    assert_eq!(p, PathBuf::from("/x/y/operator.key.pub"));
}

#[test]
fn pub_fingerprint_is_deterministic_and_16_hex_chars() {
    let bytes = [0u8; 32];
    let fp1 = pub_fingerprint(&bytes);
    let fp2 = pub_fingerprint(&bytes);
    assert_eq!(fp1, fp2, "fingerprint must be deterministic");
    assert_eq!(fp1.len(), 16, "fingerprint must be 16 hex chars");
    assert!(
        fp1.chars().all(|c| c.is_ascii_hexdigit()),
        "fingerprint must be ASCII hex"
    );
    // Different input → different fingerprint.
    let mut other = [0u8; 32];
    other[0] = 1;
    let fp3 = pub_fingerprint(&other);
    assert_ne!(fp1, fp3);
}

/// #1790 finding 2 parity — the loader is single-handle now (open once,
/// `fstat` that handle, read the seed from the same handle), so a missing
/// path fails at the open with the read context rather than at a separate
/// `fs::metadata` stat. The 0600 refusal and the 32-byte length refusal
/// are unchanged.
#[cfg(unix)]
#[test]
fn load_operator_signing_key_is_single_handle_and_still_gates_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();

    // (a) missing file -> contextualised error from the single open.
    let missing = dir.path().join("nope.key");
    let err = load_operator_signing_key(&missing).unwrap_err();
    assert!(
        err.to_string().contains("load_operator_signing_key"),
        "expected a contextualised error, got: {err}"
    );

    // (b) group/world-readable seed -> still refused fail-closed.
    let lax = dir.path().join("lax.key");
    std::fs::write(&lax, [7u8; ED25519_SEED_LEN]).unwrap();
    std::fs::set_permissions(&lax, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = load_operator_signing_key(&lax).unwrap_err();
    assert!(
        err.to_string().contains("permissions too open"),
        "lax mode must fail closed, got: {err}"
    );

    // (c) 0600 seed -> loads, and the bytes come from THAT file.
    let good = dir.path().join("good.key");
    std::fs::write(&good, [9u8; ED25519_SEED_LEN]).unwrap();
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();
    let key = load_operator_signing_key(&good).expect("0600 seed loads");
    assert_eq!(key.to_bytes(), [9u8; ED25519_SEED_LEN]);
}

#[cfg(unix)]
#[test]
fn keygen_writes_priv_0600_and_pub_0644_then_loads() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let fp = keygen_operator(&key_path, false, false, &mut out).expect("keygen");
    assert_eq!(fp.len(), 16);

    // Private file: mode 0600 + 32 bytes.
    let meta = std::fs::metadata(&key_path).unwrap();
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "priv key must be 0600, got {mode:o}");
    let bytes = std::fs::read(&key_path).unwrap();
    assert_eq!(bytes.len(), 32, "priv seed must be 32 bytes");

    // Public file: mode 0644 + base64 of 32 bytes.
    let pub_path = pub_sibling_path(&key_path);
    let pmode = std::fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(pmode, 0o644, "pub key must be 0644, got {pmode:o}");
    let pub_b64 = std::fs::read_to_string(&pub_path).unwrap();
    use base64::Engine;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(pub_b64.trim())
        .expect("pub base64 decodes");
    assert_eq!(decoded.len(), 32);

    // load_operator_signing_key round-trips and the derived
    // verifying key matches the .pub bytes.
    let signing = load_operator_signing_key(&key_path).expect("load");
    let verifying = signing.verifying_key();
    assert_eq!(verifying.to_bytes()[..], decoded[..]);

    // Stdout includes the fingerprint and the path; never the seed.
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains(&fp), "stdout must include fingerprint, got: {s}");
    // Seed bytes should never round-trip through stdout (defensive
    // check: the random seed is unlikely to be valid utf8 anyway,
    // but we assert the success line is the only stdout content).
    assert!(s.starts_with("Ed25519 operator key generated:"));
}

#[cfg(unix)]
#[test]
fn keygen_refuses_overwrite_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_path, false, false, &mut out).expect("first");
    let bytes_before = std::fs::read(&key_path).unwrap();

    // Second call without --force must refuse.
    let err = keygen_operator(&key_path, false, false, &mut out).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("refusing to overwrite"), "got: {msg}");

    // Bytes on disk must not have changed.
    let bytes_after = std::fs::read(&key_path).unwrap();
    assert_eq!(bytes_before, bytes_after);
}

#[cfg(unix)]
#[test]
fn keygen_force_overwrites_and_warns_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let fp1 = keygen_operator(&key_path, false, false, &mut out).expect("first");
    let fp2 = keygen_operator(&key_path, true, false, &mut out).expect("force");
    assert_ne!(fp1, fp2, "fresh keypair must have new fingerprint");

    let s = String::from_utf8(stderr).unwrap();
    assert!(
        s.contains("WARNING") && s.contains("INVALID"),
        "stderr must warn about prior-signature invalidation, got: {s}"
    );
}

#[cfg(unix)]
#[test]
fn load_operator_signing_key_refuses_open_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("operator.key");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    keygen_operator(&key_path, false, false, &mut out).expect("keygen");
    // Loosen perms.
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = load_operator_signing_key(&key_path).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("0600"), "error must mention 0600, got: {msg}");
    // Restore so the tempdir cleanup works.
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn load_operator_signing_key_rejects_wrong_length() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("operator.key");
    // Write a short file that bypasses the mode check (or, on
    // unix, the mode check fires first — both paths exercise the
    // "refuse to sign with non-conforming material" property).
    std::fs::write(&key_path, b"too-short").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = load_operator_signing_key(&key_path).unwrap_err();
    let msg = format!("{err:#}");
    // Either the length error or the stat error is acceptable —
    // both are refusals.
    assert!(
        msg.contains("expected") || msg.contains("bytes"),
        "got: {msg}"
    );
}

// -----------------------------------------------------------------
// L1-6 — sign_seed_rules unit tests
// -----------------------------------------------------------------

/// Build a fresh in-memory rules-only schema for `sign_seed_rules`
/// tests. Same shape as the engine's `fresh_conn` helper in
/// `governance::agent_action::tests` but here we only need the
/// rules table (no audit chain — sign-seed is pure SQL UPDATE).
pub(super) fn fresh_rules_conn() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE governance_rules (
             id TEXT PRIMARY KEY,
             kind TEXT NOT NULL,
             matcher TEXT NOT NULL,
             severity TEXT NOT NULL CHECK (severity IN ('refuse','warn','log','escalate')),
             reason TEXT NOT NULL,
             namespace TEXT NOT NULL DEFAULT '_global',
             created_by TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             enabled INTEGER NOT NULL DEFAULT 1,
             signature BLOB,
             attest_level TEXT NOT NULL DEFAULT 'unsigned'
         );",
    )
    .unwrap();
    conn
}

#[cfg(unix)]
#[test]
fn sign_seed_rules_marks_all_rows_operator_signed() {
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
    // Seed two unsigned rules to mirror the migration's R001..R004
    // shape (enabled=false, attest_level='unsigned').
    for id in ["R001", "R002"] {
        rules_store::insert(
            &conn,
            &Rule {
                id: id.to_string(),
                kind: "filesystem_write".into(),
                matcher: r#"{"glob":"/tmp/**"}"#.into(),
                severity: "refuse".into(),
                reason: "test".into(),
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
    }

    let signed = sign_seed_rules(&conn, Some(&key_path), true, &mut out).unwrap();
    assert_eq!(signed, 2);

    // Every row is now operator_signed with a 64-byte signature
    // and `enabled` UNCHANGED (audit must be operator-driven).
    for id in ["R001", "R002"] {
        let row = rules_store::get(&conn, id).unwrap().unwrap();
        assert_eq!(row.attest_level, "operator_signed");
        assert_eq!(
            row.signature.as_ref().map(Vec::len),
            Some(ed25519_dalek::SIGNATURE_LENGTH)
        );
        assert!(!row.enabled, "sign-seed must NOT flip enabled");
    }
}

// -----------------------------------------------------------------
// C-3 coverage uplift — drive `run()` for every subcommand. The
// mutation verbs require an operator keypair on disk under
// `<key_dir>/operator.priv` (kp::save layout); the keygen + sign-seed
// verbs use the singleton-file layout.
// -----------------------------------------------------------------

/// Set up a tempdir with a `db::open`-initialized SQLite at
/// `db_path` and an operator keypair saved under `key_dir`. Returns
/// the tempdir guard (must outlive the test) and the two paths.
#[cfg(unix)]
pub(super) fn fresh_env_with_operator_key()
-> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");
    // Initialize the full schema.
    drop(crate::db::open(&db_path).expect("db::open"));
    // Save an operator keypair at <key_dir>/operator.{priv,pub}.
    let kp = kp::generate(OPERATOR_KEY_ID).expect("generate");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("mkdir keys");
    // #3198 — kp::save refuses a group/world-writable key dir. Host
    // umask 0002 makes mkdir 0775; pin the sandbox to 0700.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 test key dir");
    }
    kp::save(&kp, &key_dir).expect("save kp");
    (dir, db_path, key_dir)
}

#[cfg(unix)]
#[test]
fn run_rules_list_emits_seeded_rules() {
    // `db::open` runs migration 0024 which seeds R001..R004 disabled.
    // The list verb returns them with attest_level=unsigned. We pin
    // the dispatch + JSON envelope shape (not the seed content,
    // since the migration is owned by L0.7-2).
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::List,
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, true, &mut out).expect("list");
    let s = String::from_utf8(stdout).unwrap();
    // Envelope wraps the result under "rules.list".
    assert!(s.contains("\"verb\":\"rules.list\""), "got: {s}");
    // List result is an array; either empty or pre-seeded.
    assert!(s.contains("\"result\":["), "got: {s}");
}

#[cfg(unix)]
#[test]
fn run_rules_list_human_format_emits_pretty_array() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::List,
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    // json=false → emit_ok's pretty-print branch.
    run(&db_path, args, false, &mut out).expect("list");
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("["), "got: {s}");
}

#[cfg(unix)]
#[test]
fn run_rules_add_without_sign_refuses() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Add {
            id: "R-test".into(),
            kind: "bash".into(),
            matcher: r#"{"command_regex":"^ls"}"#.into(),
            severity: "refuse".into(),
            reason: "test".into(),
            namespace: "_global".into(),
            disabled: false,
            pinned: false,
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
    let msg = format!("{err:#}");
    assert!(msg.contains("no_operator_key"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn run_rules_add_with_sign_persists_signed_rule() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir.clone()),
        action: RulesAction::Add {
            id: "R-add-1".into(),
            kind: "bash".into(),
            // SEC-12/COR-10: literal substring (engine has always done
            // substring match, despite the legacy field name).
            matcher: r#"{"command_substring":"rm -rf /"}"#.into(),
            severity: "refuse".into(),
            reason: "rm-rf is bad".into(),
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
    run(&db_path, args, true, &mut out).expect("add");
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("rules.add"), "got: {s}");
    assert!(s.contains("R-add-1"), "got: {s}");
    assert!(s.contains("operator_signed"), "got: {s}");

    // Confirm the row landed.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let r = rules_store::get(&conn, "R-add-1").unwrap().unwrap();
    assert_eq!(r.attest_level, "operator_signed");
    assert!(r.signature.is_some());
}

#[cfg(unix)]
#[test]
fn run_rules_add_with_bad_matcher_json_errors() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Add {
            id: "R-bad".into(),
            kind: "bash".into(),
            matcher: "{ not json".into(), // malformed
            severity: "refuse".into(),
            reason: "x".into(),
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
    let err = run(&db_path, args, false, &mut out).expect_err("must refuse");
    let msg = format!("{err:#}");
    assert!(msg.contains("matcher"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn run_rules_add_disabled_lands_disabled_row() {
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Add {
            id: "R-dis".into(),
            kind: "filesystem_write".into(),
            matcher: r#"{"glob":"/tmp/**"}"#.into(),
            severity: "warn".into(),
            reason: "noisy".into(),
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
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let r = rules_store::get(&conn, "R-dis").unwrap().unwrap();
    assert!(!r.enabled, "disabled flag must propagate");
}

#[cfg(unix)]
#[test]
fn run_rules_check_evaluates_action_against_empty_set() {
    let _forensic = forensic_lock();
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Check {
            kind: "bash".into(),
            payload: r#"{"command":"ls"}"#.into(),
            agent_id: Some("tester".into()),
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, true, &mut out).expect("check");
    let s = String::from_utf8(stdout).unwrap();
    // Decision JSON envelope — at minimum "rules.check" verb shows up.
    assert!(s.contains("rules.check"), "got: {s}");
}

#[cfg(unix)]
#[test]
fn run_rules_check_without_agent_id_uses_default() {
    let _forensic = forensic_lock();
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();
    let args = RulesArgs {
        key_dir: Some(key_dir),
        action: RulesAction::Check {
            kind: "network_request".into(),
            payload: r#"{"host":"example.com","scheme":"https"}"#.into(),
            agent_id: None,
        },
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(&db_path, args, false, &mut out).expect("check");
}

#[cfg(unix)]
#[test]
fn rules_add_refuses_invalid_json_and_regex_metachars() {
    let _forensic = forensic_lock();
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();

    let run_add = |matcher: &str| {
        let args = RulesArgs {
            key_dir: Some(key_dir.clone()),
            action: RulesAction::Add {
                id: "bad-matcher".into(),
                kind: "bash".into(),
                matcher: matcher.into(),
                severity: "refuse".into(),
                reason: "test".into(),
                namespace: "global".into(),
                disabled: false,
                pinned: false,
                sign: true,
            },
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        run(&db_path, args, false, &mut out)
    };

    let err_json = run_add("{not-json").unwrap_err().to_string();
    assert!(err_json.contains("not valid JSON"), "{err_json}");

    let err_regex = run_add(r#"{"command_substring":"rm\\s+-rf"}"#)
        .unwrap_err()
        .to_string();
    assert!(err_regex.contains("rules add:"), "{err_regex}");
}

#[cfg(unix)]
#[test]
fn rules_enable_and_disable_refuse_missing_corrupt_and_inert_rows() {
    let _forensic = forensic_lock();
    let (_dir, db_path, key_dir) = fresh_env_with_operator_key();

    let run_action = |action: RulesAction| {
        let args = RulesArgs {
            key_dir: Some(key_dir.clone()),
            action,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        run(&db_path, args, false, &mut out)
    };

    // Missing rows fail loudly on both enable and disable.
    let err_en = run_action(RulesAction::Enable {
        id: "no-such".into(),
        sign: true,
    })
    .unwrap_err()
    .to_string();
    assert!(err_en.contains("no rule with id=no-such"), "{err_en}");

    let err_dis = run_action(RulesAction::Disable {
        id: "no-such".into(),
        sign: true,
    })
    .unwrap_err()
    .to_string();
    assert!(err_dis.contains("no rule with id=no-such"), "{err_dis}");

    // Seed corrupt-JSON and inert pre-#3031 disabled rules directly.
    let conn = crate::db::open(&db_path).unwrap();
    for (id, matcher) in [
        ("corrupt-json", "{bad"),
        ("inert-rule", r#"{"totally_bogus_key":123}"#),
    ] {
        let rule = Rule {
            id: id.into(),
            kind: "bash".into(),
            matcher: matcher.into(),
            severity: "refuse".into(),
            reason: "legacy".into(),
            namespace: "global".into(),
            created_by: "tester".into(),
            created_at: chrono::Utc::now().timestamp(),
            enabled: false,
            signature: None,
            attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
            pinned: false,
        };
        rules_store::insert(&conn, &rule).unwrap();
    }
    drop(conn);

    let err_corrupt = run_action(RulesAction::Enable {
        id: "corrupt-json".into(),
        sign: true,
    })
    .unwrap_err()
    .to_string();
    assert!(err_corrupt.contains("not valid JSON"), "{err_corrupt}");

    let err_inert = run_action(RulesAction::Enable {
        id: "inert-rule".into(),
        sign: true,
    })
    .unwrap_err()
    .to_string();
    assert!(err_inert.contains("#3031"), "{err_inert}");
}

#[cfg(unix)]
#[test]
fn rules_keygen_refuses_overwrite_warns_on_force_and_dormant_rules() {
    let _forensic = forensic_lock();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("rules.db");
    let key_path = dir.path().join("keys").join("operator.key");

    // Seed an enabled unsigned rule so keygen emits the dormant-rule warning.
    let conn = crate::db::open(&db_path).unwrap();
    let rule = Rule {
        id: "unsigned-seed".into(),
        kind: "bash".into(),
        matcher: r#"{"command_substring":"danger"}"#.into(),
        severity: "refuse".into(),
        reason: "seed".into(),
        namespace: "global".into(),
        created_by: "tester".into(),
        created_at: chrono::Utc::now().timestamp(),
        enabled: true,
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        pinned: false,
    };
    rules_store::insert(&conn, &rule).unwrap();
    drop(conn);

    let run_keygen = |force: bool| {
        let args = RulesArgs {
            key_dir: Some(dir.path().join("keys")),
            action: RulesAction::Keygen {
                out: Some(key_path.clone()),
                force,
            },
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let res = run(&db_path, args, false, &mut out);
        (res, String::from_utf8(stderr).unwrap())
    };

    let (first, first_err) = run_keygen(false);
    first.expect("initial keygen");
    assert!(
        first_err.contains("not operator-signed"),
        "expected dormant rule warning: {first_err}"
    );

    let (second, _) = run_keygen(false);
    let msg = second.unwrap_err().to_string();
    assert!(msg.contains("refusing to overwrite"), "{msg}");

    let (forced, forced_err) = run_keygen(true);
    forced.expect("force keygen");
    assert!(
        forced_err.contains("rules.keygen --force replaces existing operator key"),
        "expected force warning: {forced_err}"
    );
}

#[cfg(unix)]
#[test]
fn load_operator_signing_key_refuses_wrong_mode_and_wrong_length() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let open_mode = dir.path().join("open.key");
    std::fs::write(&open_mode, [1u8; ED25519_SEED_LEN]).unwrap();
    std::fs::set_permissions(&open_mode, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err_mode = load_operator_signing_key(&open_mode)
        .unwrap_err()
        .to_string();
    assert!(err_mode.contains("permissions too open"), "{err_mode}");

    let short = dir.path().join("short.key");
    std::fs::write(&short, [2u8; 16]).unwrap();
    std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err_len = load_operator_signing_key(&short).unwrap_err().to_string();
    assert!(err_len.contains("16 bytes"), "{err_len}");
}

#[cfg(unix)]
#[test]
fn load_operator_signing_key_from_dir_covers_all_three_layouts_and_errors() {
    use base64::Engine;
    use std::os::unix::fs::PermissionsExt;

    let write_0600 = |p: &Path, bytes: &[u8]| {
        std::fs::write(p, bytes).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    };

    let sk = SigningKey::from_bytes(&[7u8; ED25519_SEED_LEN]);
    let other_sk = SigningKey::from_bytes(&[9u8; ED25519_SEED_LEN]);
    let pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
    let wrong_pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(other_sk.verifying_key().to_bytes());
    let short_pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 8]);

    // Empty dir -> unified error naming all three layouts.
    let empty_root = tempfile::tempdir().unwrap();
    let empty_child = empty_root.path().join("keys");
    std::fs::create_dir_all(&empty_child).unwrap();
    let err = load_operator_signing_key_from_dir(&empty_child)
        .unwrap_err()
        .to_string();
    assert!(err.contains("no operator key found"), "{err}");

    // Layout 1: legacy operator.priv + operator.pub.
    let l1_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(l1_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let kp = kp::generate(OPERATOR_KEY_ID).expect("generate");
    kp::save(&kp, l1_dir.path()).expect("save kp");
    let loaded_l1 = load_operator_signing_key_from_dir(l1_dir.path()).unwrap();
    assert_eq!(
        loaded_l1.to_bytes(),
        kp.private.expect("private half").to_bytes()
    );

    // Layout 2: operator.key + operator.key.pub (valid, bad b64, wrong len, mismatch).
    let l2_dir = tempfile::tempdir().unwrap();
    let l2_priv = l2_dir.path().join(OPERATOR_KEY_FILENAME);
    let l2_pub = l2_dir.path().join("operator.key.pub");
    write_0600(&l2_priv, &sk.to_bytes());
    // Without .pub file still loads.
    assert_eq!(
        load_operator_signing_key_from_dir(l2_dir.path())
            .unwrap()
            .to_bytes(),
        sk.to_bytes()
    );
    std::fs::write(&l2_pub, &pub_b64).unwrap();
    assert_eq!(
        load_operator_signing_key_from_dir(l2_dir.path())
            .unwrap()
            .to_bytes(),
        sk.to_bytes()
    );
    std::fs::write(&l2_pub, "!!!not-base64!!!").unwrap();
    assert!(
        load_operator_signing_key_from_dir(l2_dir.path())
            .unwrap_err()
            .to_string()
            .contains("decode base64url")
    );
    std::fs::write(&l2_pub, &short_pub_b64).unwrap();
    assert!(
        load_operator_signing_key_from_dir(l2_dir.path())
            .unwrap_err()
            .to_string()
            .contains("decoded to 8 bytes")
    );
    std::fs::write(&l2_pub, &wrong_pub_b64).unwrap();
    assert!(
        load_operator_signing_key_from_dir(l2_dir.path())
            .unwrap_err()
            .to_string()
            .contains("does not match public key")
    );

    // Layout 3: parent directory fallback (valid, bad b64, wrong len, mismatch).
    let l3_parent = tempfile::tempdir().unwrap();
    let l3_child = l3_parent.path().join("keys");
    std::fs::create_dir_all(&l3_child).unwrap();
    let l3_priv = l3_parent.path().join(OPERATOR_KEY_FILENAME);
    let l3_pub = l3_parent.path().join("operator.key.pub");
    write_0600(&l3_priv, &sk.to_bytes());
    std::fs::write(&l3_pub, &pub_b64).unwrap();
    assert_eq!(
        load_operator_signing_key_from_dir(&l3_child)
            .unwrap()
            .to_bytes(),
        sk.to_bytes()
    );
    std::fs::write(&l3_pub, "!!!not-base64!!!").unwrap();
    assert!(
        load_operator_signing_key_from_dir(&l3_child)
            .unwrap_err()
            .to_string()
            .contains("decode base64url")
    );
    std::fs::write(&l3_pub, &short_pub_b64).unwrap();
    assert!(
        load_operator_signing_key_from_dir(&l3_child)
            .unwrap_err()
            .to_string()
            .contains("decoded to 8 bytes")
    );
    std::fs::write(&l3_pub, &wrong_pub_b64).unwrap();
    assert!(
        load_operator_signing_key_from_dir(&l3_child)
            .unwrap_err()
            .to_string()
            .contains("does not match public key")
    );
}

#[cfg(unix)]
#[test]
fn sign_seed_rules_is_idempotent_and_rejects_missing_key() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let conn = fresh_rules_conn();
    let rule = Rule {
        id: "r-idem-seed".into(),
        kind: "bash".into(),
        matcher: r#"{"command_substring":"echo"}"#.into(),
        severity: "refuse".into(),
        reason: "test".into(),
        namespace: "global".into(),
        created_by: "tester".into(),
        created_at: chrono::Utc::now().timestamp(),
        enabled: false,
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        pinned: false,
    };
    rules_store::insert(&conn, &rule).unwrap();

    let missing_key = dir.path().join("missing.key");
    let (mut s0, mut e0) = (Vec::new(), Vec::new());
    assert!(
        sign_seed_rules(
            &conn,
            Some(&missing_key),
            true,
            &mut CliOutput {
                stdout: &mut s0,
                stderr: &mut e0,
            },
        )
        .is_err()
    );

    let key_path = dir.path().join("operator.key");
    let sk = SigningKey::from_bytes(&[11u8; ED25519_SEED_LEN]);
    std::fs::write(&key_path, sk.to_bytes()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let (mut s1, mut e1) = (Vec::new(), Vec::new());
    let first = sign_seed_rules(
        &conn,
        Some(&key_path),
        true,
        &mut CliOutput {
            stdout: &mut s1,
            stderr: &mut e1,
        },
    )
    .unwrap();
    assert_eq!(first, 1);

    let (mut s2, mut e2) = (Vec::new(), Vec::new());
    let second = sign_seed_rules(
        &conn,
        Some(&key_path),
        true,
        &mut CliOutput {
            stdout: &mut s2,
            stderr: &mut e2,
        },
    )
    .unwrap();
    assert_eq!(second, 0);
}

#[test]
fn write_operator_create_new_reports_open_and_fsync_errors() {
    let dir = tempfile::tempdir().unwrap();
    let mut report = crate::storage::snapshot_file::NotDurableReport::new();

    // Missing parent directory fails open.
    let missing = dir.path().join("no-such-dir").join("operator.key");
    let err = write_operator_create_new(&missing, b"seed", 0o600, "op key", "seed", &mut report)
        .expect_err("missing parent must fail create_new");
    assert!(err.to_string().contains("rules.keygen: create"));

    // Injected FileSync failure removes the partial file and returns Err.
    let sync_fail_path = dir.path().join("sync-fail.key");
    crate::storage::snapshot_file::seam::reset();
    crate::storage::snapshot_file::seam::inject_step_errno(
        crate::storage::snapshot_file::seam::Step::FileSync,
        crate::storage::snapshot_file::seam::ERRNO_EIO,
    );
    let sync_res = write_operator_create_new(
        &sync_fail_path,
        b"seed-bytes",
        0o600,
        "op key",
        "seed",
        &mut report,
    );
    crate::storage::snapshot_file::seam::reset();
    assert!(sync_res.is_err(), "injected fsync error must fail");
    assert!(
        !sync_fail_path.exists(),
        "failed create_new must clean up partial file"
    );
}

#[cfg(unix)]
#[test]
fn load_operator_signing_key_and_dir_report_directory_read_errors() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();

    // Passing a 0600 directory triggers read_to_end EISDIR.
    let key_is_dir = dir.path().join("dir-as-key");
    std::fs::create_dir(&key_is_dir).unwrap();
    std::fs::set_permissions(&key_is_dir, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = load_operator_signing_key(&key_is_dir).expect_err("dir must fail read");
    std::fs::set_permissions(&key_is_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(err.to_string().contains("load_operator_signing_key: read"));

    // Layout 2: invalid operator.key fails load_operator_signing_key_from_dir.
    let bad_dir = dir.path().join("bad-layout2");
    std::fs::create_dir(&bad_dir).unwrap();
    let bad_key = bad_dir.join("operator.key");
    std::fs::write(&bad_key, b"short").unwrap();
    std::fs::set_permissions(&bad_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_operator_signing_key_from_dir(&bad_dir).is_err());

    // Layout 2: valid operator.key + directory at operator.key.pub fails read_to_string.
    let pub_dir = dir.path().join("pub-is-dir");
    std::fs::create_dir(&pub_dir).unwrap();
    let good_key = pub_dir.join("operator.key");
    std::fs::write(&good_key, [0x42_u8; 32]).unwrap();
    std::fs::set_permissions(&good_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::create_dir(pub_dir.join("operator.key.pub")).unwrap();
    let err = load_operator_signing_key_from_dir(&pub_dir)
        .expect_err("directory at operator.key.pub must fail");
    assert!(err.to_string().contains("governance.no_operator_key: read"));
}

#[cfg(unix)]
#[test]
fn load_operator_signing_key_from_dir_parent_fallback_cases() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let child = parent.join("child");
    std::fs::create_dir_all(&child).unwrap();

    // Parent has invalid operator.key -> error context on parent fallback.
    let pkey = parent.join("operator.key");
    std::fs::write(&pkey, b"short").unwrap();
    std::fs::set_permissions(&pkey, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_operator_signing_key_from_dir(&child).is_err());

    // Parent has valid operator.key with no .pub -> returns signing key.
    std::fs::write(&pkey, [0x42_u8; 32]).unwrap();
    std::fs::set_permissions(&pkey, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_operator_signing_key_from_dir(&child).is_ok());

    // Parent has valid operator.key + directory at operator.key.pub -> read error.
    std::fs::create_dir(parent.join("operator.key.pub")).unwrap();
    let err = load_operator_signing_key_from_dir(&child)
        .expect_err("directory at parent operator.key.pub must fail");
    assert!(err.to_string().contains("governance.no_operator_key: read"));
}

#[cfg(unix)]
#[test]
fn run_rules_keygen_warns_when_enabled_unsigned_rule_exists() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("rules.db");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    let conn = crate::db::open(&db_path).expect("db::open");
    rules_store::insert(
        &conn,
        &Rule {
            id: "R-dormant".into(),
            kind: "filesystem_write".into(),
            matcher: r#"{"glob":"/etc/**"}"#.into(),
            severity: "refuse".into(),
            reason: "unsigned enabled".into(),
            namespace: "_global".into(),
            created_by: "system:seed".into(),
            created_at: 0,
            enabled: true,
            signature: None,
            attest_level: "unsigned".into(),
            pinned: false,
        },
    )
    .unwrap();
    drop(conn);

    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let args = RulesArgs {
        key_dir: Some(key_dir.clone()),
        action: RulesAction::Keygen {
            out: Some(key_dir.join("operator.key")),
            force: false,
        },
    };
    run(
        &db_path,
        args,
        false,
        &mut CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
    )
    .expect("keygen succeeds");
    let err_txt = String::from_utf8(stderr).unwrap();
    assert!(err_txt.contains("WARNING: 1 enabled rule(s) are not operator-signed"));
}
