// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::tests::{env_lock, seed_db_at};
use super::*;
use rusqlite::params;

/// Populate an already-opened connection with the `governance_rules`
/// table and the four seeded rows at `enabled = 0`.
pub(super) fn seed_rules_into(conn: &rusqlite::Connection) {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS governance_rules (
             id TEXT PRIMARY KEY,
             kind TEXT NOT NULL,
             matcher TEXT NOT NULL,
             severity TEXT NOT NULL,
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
    for (id, kind, matcher) in [
        ("R001", "filesystem_write", r#"{"glob":"/tmp/**"}"#),
        ("R002", "filesystem_write", r#"{"glob":"/var/tmp/**"}"#),
        ("R003", "filesystem_write", r#"{"glob":"/private/tmp/**"}"#),
        (
            "R004",
            "process_spawn",
            r#"{"binary":"cargo","disk_free_min_gib":20}"#,
        ),
    ] {
        conn.execute(
            "INSERT INTO governance_rules (id, kind, matcher, severity, reason, \
             namespace, created_by, created_at, enabled, signature, attest_level) \
             VALUES (?1, ?2, ?3, 'refuse', 'seed', '_global', 'system:seed', 0, 0, NULL, 'unsigned')",
            params![id, kind, matcher],
        )
        .unwrap();
    }
}

/// Build an `InstallDefaultsArgs` with `--yes` set so the prompt
/// is skipped.
pub(super) fn yes_args() -> InstallDefaultsArgs {
    InstallDefaultsArgs {
        yes: true,
        json: false,
        key_dir: None,
    }
}

#[test]
fn seed_rule_ids_is_the_canonical_four() {
    assert_eq!(SEED_RULE_IDS, &["R001", "R002", "R003", "R004"]);
}

/// Build a fresh on-disk DB in a scoped tempdir and seed it.
pub(super) fn fresh_db() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("governance.db");
    seed_db_at(&db_path);
    (dir, db_path)
}

/// v1.0.0 #3430 — the human summary must state the REAL enforcement
/// posture, not just the raw `enabled` counts.
#[test]
fn install_defaults_human_render_states_real_enforcement_3430() {
    let _g = env_lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let (_dir, db_path) = fresh_db();

    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    run(&db_path, yes_args(), &mut out).unwrap();
    drop(out);

    let stdout = String::from_utf8(so).unwrap();
    assert!(stdout.contains("Activated 4 rule(s)"), "got: {stdout}");
    assert!(
        stdout.contains(
            "Enforcement (real state, verified against the operator signature): \
                         4 enforced, 0 inert."
        ),
        "#3430: the summary must report the engine's verdict; got: {stdout}"
    );
    assert!(
        !stdout.contains("NOT ENFORCED"),
        "no rule is inert in the pre-L1-6 posture"
    );
}

/// v1.0.0 #3430 — the JSON envelope carries the enforcement lists so
/// a bootstrap script can gate on them.
#[test]
fn install_defaults_json_envelope_carries_enforcement_lists_3430() {
    let _g = env_lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let (_dir, db_path) = fresh_db();
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    run(
        &db_path,
        InstallDefaultsArgs {
            yes: true,
            json: true,
            key_dir: None,
        },
        &mut out,
    )
    .unwrap();
    drop(out);
    let v: serde_json::Value =
        serde_json::from_str(String::from_utf8(so).unwrap().trim()).expect("JSON envelope");
    let result = &v["result"];
    assert_eq!(result["enforced"].as_array().unwrap().len(), 4);
    assert!(result["not_enforced"].as_array().unwrap().is_empty());
    // Pre-L1-6 posture: no operator key was needed, so nothing was
    // re-signed and nothing was repaired.
    assert!(result["resigned"].as_array().unwrap().is_empty());
    assert!(result["repaired"].as_array().unwrap().is_empty());
}

/// v1.0.0 #3430 — `render_preview` must not call an inert row
/// "already-on". Pre-#3430 an enabled row whose signature no longer
/// verified rendered exactly like a healthy one.
#[test]
fn render_preview_flags_an_enabled_but_inert_row_3430() {
    use ed25519_dalek::Signer;
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let pk = signing.verifying_key();

    // Sign R001 while disabled, then flip `enabled` beneath the
    // signature — the exact pre-#3430 corruption.
    let mut row = preview_rule("R001", r#"{"glob":"/tmp/**"}"#, false);
    row.attest_level = "operator_signed".into();
    let canonical = rules_store::canonical_bytes_for_signing(&row).unwrap();
    row.signature = Some(signing.sign(&canonical).to_bytes().to_vec());
    row.enabled = true;

    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    render_preview(&mut out, std::slice::from_ref(&row), &[], Some(&pk)).unwrap();
    drop(out);
    let stdout = String::from_utf8(so).unwrap();
    assert!(
        stdout.contains("inert-badsig/will-repair"),
        "#3430: preview must not claim an inert row is already-on; got: {stdout}"
    );
    assert!(
        !stdout.contains("already-on"),
        "the output must not contain the forbidden text"
    );
}

#[test]
fn json_mode_emits_envelope() {
    let _g = env_lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let (_dir, db_path) = fresh_db();
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    run(
        &db_path,
        InstallDefaultsArgs {
            yes: true,
            json: true,
            key_dir: None,
        },
        &mut out,
    )
    .unwrap();
    let stdout = String::from_utf8(so).unwrap();
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(v["verb"], "governance.install-defaults");
    assert_eq!(v["result"]["activated"].as_array().unwrap().len(), 4);
}

#[test]
fn json_without_yes_refuses() {
    let _g = env_lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let (_dir, db_path) = fresh_db();
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let err = run(
        &db_path,
        InstallDefaultsArgs {
            yes: false,
            json: true,
            key_dir: None,
        },
        &mut out,
    )
    .expect_err("expected refusal");
    assert!(
        err.to_string().contains("--json requires --yes"),
        "got: {err}"
    );
}

// ------------------------------------------------------------------
// Coverage-uplift block (2026-05-19): exercise helper functions
// (render_preview, load_seed_row) and additional run() branches that
// the original 6 tests did not cover.
// ------------------------------------------------------------------

/// Build a preview-shaped [`Rule`] without touching SQLite.
fn preview_rule(id: &str, matcher: &str, enabled: bool) -> Rule {
    Rule {
        id: id.into(),
        kind: "filesystem_write".into(),
        matcher: matcher.into(),
        severity: "refuse".into(),
        reason: "seed".into(),
        namespace: "_global".into(),
        created_by: "system:seed".into(),
        created_at: 0,
        enabled,
        signature: None,
        attest_level: "unsigned".into(),
    }
}

#[test]
fn render_preview_emits_one_row_per_seeded_rule() {
    let preview = vec![
        preview_rule("R001", r#"{"glob":"/tmp/**"}"#, false),
        preview_rule("R002", r#"{"glob":"/var/tmp/**"}"#, true),
    ];
    let missing: Vec<String> = vec![];

    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    // No operator pubkey resolved -> pre-L1-6 posture, so the
    // enabled row renders `already-on` exactly as before #3430.
    render_preview(&mut out, &preview, &missing, None).unwrap();
    drop(out);
    let stdout = String::from_utf8(so).unwrap();
    // Header line is present.
    assert!(stdout.contains("The following seed rules will be enabled"));
    // Both rule ids appear in the preview.
    assert!(stdout.contains("R001"));
    assert!(stdout.contains("R002"));
    // Disabled row prints "will-enable"; enabled row prints
    // "already-on" — both arms exercised.
    assert!(stdout.contains("will-enable"));
    assert!(stdout.contains("already-on"));
    // No "Warning" line — the missing list is empty.
    assert!(!stdout.contains("Warning"));
}

#[test]
fn render_preview_emits_warning_block_when_missing_present() {
    let preview: Vec<Rule> = vec![];
    let missing = vec!["R003".to_string(), "R004".to_string()];

    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    render_preview(&mut out, &preview, &missing, None).unwrap();
    drop(out);
    let stdout = String::from_utf8(so).unwrap();
    // Warning + remediation lines fire.
    assert!(stdout.contains("Warning"));
    assert!(stdout.contains("R003"));
    assert!(stdout.contains("R004"));
    assert!(stdout.contains("re-run `ai-memory schema-init`"));
}

#[test]
fn run_propagates_open_error_for_non_existent_db_with_unwritable_parent() {
    // db path under a non-existent directory cannot be opened —
    // exercises the with_context closure on Connection::open (lines
    // 101-106). The closure body fires only on the error path.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("nonexistent-dir/missing.db");
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let err = run(&db_path, yes_args(), &mut out).expect_err("must fail");
    // The with_context closure runs and the formatted context is
    // attached to the error chain.
    let chain = format!("{err:#}");
    assert!(
        chain.contains("governance install-defaults: open db at"),
        "expected context, got: {chain}"
    );
}

struct FailAfterWriter {
    remaining: usize,
}

impl std::io::Write for FailAfterWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Err(std::io::Error::other("injected stdout failure"));
        }
        self.remaining -= 1;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn render_preview_flags_unsigned_enabled_row_as_inert_unsigned_3430() {
    let signing = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let pk = signing.verifying_key();
    let row = preview_rule("R001", r#"{"glob":"/tmp/**"}"#, true);
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    render_preview(&mut out, std::slice::from_ref(&row), &[], Some(&pk)).unwrap();
    drop(out);
    let stdout = String::from_utf8(so).unwrap();
    assert!(
        stdout.contains("inert-unsigned/will-repair"),
        "got: {stdout}"
    );
}

#[test]
fn render_preview_propagates_stdout_write_errors() {
    let preview = vec![preview_rule("R001", r#"{"glob":"/tmp/**"}"#, false)];
    let missing = vec!["R002".to_string()];
    for remaining in 0..4 {
        let mut fw = FailAfterWriter { remaining };
        let mut se = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut fw, &mut se);
        let err = render_preview(&mut out, &preview, &missing, None)
            .expect_err("expected stdout write error");
        assert!(
            err.to_string().contains("injected stdout failure"),
            "remaining={remaining} err={err}"
        );
    }
}

#[test]
fn install_defaults_reports_load_seed_rule_error_on_empty_db() {
    let _g = env_lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("empty.db");
    let _conn = rusqlite::Connection::open(&db_path).unwrap();
    drop(_conn);
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let err = run(&db_path, yes_args(), &mut out).expect_err("missing table must fail");
    assert!(
        format!("{err:#}").contains("install-defaults: load seed rule R001"),
        "{err:#}"
    );
}

#[test]
fn install_defaults_reports_enable_error_context_when_update_blocked() {
    let _g = env_lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let (_dir, db_path) = fresh_db();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER block_rule_upd BEFORE UPDATE ON governance_rules \
             BEGIN SELECT RAISE(ABORT, 'rule update blocked'); END;",
        )
        .unwrap();
    }
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let err = run(&db_path, yes_args(), &mut out).expect_err("blocked update must fail");
    assert!(
        format!("{err:#}").contains("install-defaults: enable R001"),
        "{err:#}"
    );
}

fn setup_signed_seed_db(
    key_dir: &std::path::Path,
    db_path: &std::path::Path,
    flip_r001_enabled_inert: bool,
) -> String {
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::fs::PermissionsExt;

    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk = sk.verifying_key();
    let key_path = key_dir.join("operator.key");
    std::fs::write(&key_path, sk.to_bytes()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let conn = crate::db::open(db_path).unwrap();
    for id in SEED_RULE_IDS {
        if let Some(mut row) = rules_store::get(&conn, id).unwrap() {
            row.enabled = false;
            row.attest_level = rules_store::OPERATOR_SIGNED_ATTEST_LEVEL.to_string();
            let canonical = rules_store::canonical_bytes_for_signing(&row).unwrap();
            let sig = sk.sign(&canonical).to_bytes().to_vec();
            conn.execute(
                "UPDATE governance_rules SET enabled = 0, attest_level = ?1, signature = ?2 WHERE id = ?3",
                params![rules_store::OPERATOR_SIGNED_ATTEST_LEVEL, sig, id],
            )
            .unwrap();
        }
    }
    if flip_r001_enabled_inert {
        conn.execute(
            "UPDATE governance_rules SET enabled = 1 WHERE id = 'R001'",
            [],
        )
        .unwrap();
    }
    base64::engine::general_purpose::STANDARD.encode(pk.to_bytes())
}

#[test]
fn install_defaults_human_mode_repairs_enabled_inert_row_and_propagates_signed_error() {
    let _g = env_lock();
    let dir = tempfile::tempdir().unwrap();
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    let db_path = dir.path().join("signed.db");
    let pub_b64 = setup_signed_seed_db(&key_dir, &db_path, true);
    // SAFETY: serialized under env_lock().
    unsafe { std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", &pub_b64) };
    struct ClearGuard;
    impl Drop for ClearGuard {
        fn drop(&mut self) {
            unsafe { std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY") };
        }
    }
    let _clear = ClearGuard;

    let args = InstallDefaultsArgs {
        yes: true,
        json: false,
        key_dir: Some(key_dir.clone()),
    };
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    run(&db_path, args.clone(), &mut out).unwrap();
    drop(out);
    let stdout = String::from_utf8(so).unwrap();
    assert!(stdout.contains("re-signed:"), "got: {stdout}");
    assert!(stdout.contains("repaired:"), "got: {stdout}");
    assert!(stdout.contains("R001"), "got: {stdout}");

    // Blocked UPDATE on signed path surfaces the signed-enable context.
    let db2 = dir.path().join("signed_blocked.db");
    let _ = setup_signed_seed_db(&key_dir, &db2, false);
    {
        let conn = rusqlite::Connection::open(&db2).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER block_signed_upd BEFORE UPDATE ON governance_rules \
             BEGIN SELECT RAISE(ABORT, 'signed blocked'); END;",
        )
        .unwrap();
    }
    let mut so2 = Vec::<u8>::new();
    let mut se2 = Vec::<u8>::new();
    let mut out2 = CliOutput::from_std(&mut so2, &mut se2);
    let err = run(&db2, args, &mut out2).expect_err("blocked signed enable must fail");
    assert!(
        format!("{err:#}").contains("signed enable for R001"),
        "{err:#}"
    );
}

#[test]
fn install_defaults_propagates_stdout_write_errors() {
    let _g = env_lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    for (json, remaining) in [(true, 0), (false, 0), (false, 2)] {
        let (_dir, db_path) = fresh_db();
        let mut fw = FailAfterWriter { remaining };
        let mut se = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut fw, &mut se);
        let err = run(
            &db_path,
            InstallDefaultsArgs {
                yes: true,
                json,
                key_dir: None,
            },
            &mut out,
        )
        .expect_err("expected stdout write error");
        assert!(
            err.to_string().contains("injected stdout failure"),
            "json={json} rem={remaining} err={err}"
        );
    }
}
