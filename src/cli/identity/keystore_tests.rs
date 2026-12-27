// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Keystore (`generate`, `import`, `list`, `export-pub`) tests for `cli::identity`.

#![allow(clippy::len_zero, clippy::single_match)]
use super::types::*;
use super::*;

use crate::cli::test_utils::TestEnv;

pub(super) fn fresh_env() -> (TestEnv, tempfile::TempDir) {
    let env = TestEnv::fresh();
    let dir = crate::identity::test_key_dir::private_tempdir();
    (env, dir)
}

/// Test shim for the DB-free H1 verbs: the db_path parameter backs
/// only the G13 lineage verbs and is opened lazily, so a
/// never-created placeholder proves the legacy verbs stay DB-free
/// (opening it would error the test loudly).
pub(super) fn run_nodb(args: IdentityArgs, json_out: bool, out: &mut CliOutput<'_>) -> Result<()> {
    run(
        Path::new("/nonexistent/ai-memory-identity-h1-verbs-are-db-free.db"),
        args,
        json_out,
        out,
    )
}

#[test]
fn generate_then_list_then_export() {
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();

    // generate
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Generate {
                    agent_id: Some("alice".to_string()),
                    force: false,
                    no_overwrite: false,
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().to_string();
    assert!(
        stdout.contains("generated keypair for alice"),
        "got: {stdout}"
    );

    // list
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::List,
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().to_string();
    assert!(stdout.contains("alice"), "got: {stdout}");
    assert!(stdout.contains("1 keypair(s)"), "got: {stdout}");

    // export-pub (text mode prints just the base64)
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::ExportPub {
                    agent_id: "alice".to_string(),
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().trim().to_string();
    // Should round-trip through the keypair decoder.
    let decoded = keypair::decode_public_base64(&stdout).expect("decode");
    assert_eq!(decoded.to_bytes().len(), 32);
}

#[test]
fn generate_refuses_existing_without_force() {
    // Round-4 — refuse-by-default semantics. A second `generate`
    // for an existing agent_id MUST fail unless `--force` is
    // passed. The legacy `--no-overwrite` flag is preserved as a
    // hidden no-op for backward compatibility with v0.7.0
    // pre-Round-4 scripts.
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    // First generate
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Generate {
                    agent_id: Some("alice".to_string()),
                    force: false,
                    no_overwrite: false,
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    // Second generate WITHOUT --force should error (refuse-by-default).
    let result = {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Generate {
                    agent_id: Some("alice".to_string()),
                    force: false,
                    no_overwrite: false,
                },
            },
            false,
            &mut out,
        )
    };
    let err = result.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("already exists"), "got: {msg}");
    assert!(
        msg.contains("--force"),
        "error message should guide operator toward --force, got: {msg}"
    );

    // Third generate WITH --force should succeed (intentional rotation).
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::Generate {
                    agent_id: Some("alice".to_string()),
                    force: true,
                    no_overwrite: false,
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().to_string();
    // #1679 — a --force rotation over an existing key reports
    // "rotated" (not "generated") and surfaces the archived prior
    // public key (the verification anchor preserved before overwrite).
    assert!(
        stdout.contains("rotated keypair for alice"),
        "rotation with --force should report rotation: {stdout}"
    );
    assert!(
        stdout.contains("archived_prior_pub"),
        "rotation should surface the archived prior public key: {stdout}"
    );
    // A timestamped `alice.pub.<ts>` archive sibling exists on disk;
    // no private-key copy was made.
    let entries: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    assert!(
        entries
            .iter()
            .any(|n| n.starts_with("alice.pub.") && n != "alice.pub"),
        "rotation must leave an archived alice.pub.<ts> sibling; got {entries:?}"
    );
    assert!(
        !entries.iter().any(|n| n.contains(".priv.")),
        "rotation must NOT copy private-key material"
    );
}

#[test]
fn list_json_emits_keys_array() {
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Generate {
                    agent_id: Some("alice".to_string()),
                    force: false,
                    no_overwrite: false,
                },
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::List,
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 1);
    assert_eq!(v["keys"][0]["agent_id"].as_str().unwrap(), "alice");
    assert!(v["keys"][0]["public_key_b64"].as_str().unwrap().len() > 10);
}

#[test]
fn import_round_trip_through_raw_files() {
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();

    // Create a fresh keypair, dump raw bytes to disk, then `import`.
    let kp = keypair::generate("alice").unwrap();
    let pub_bytes = kp.public.to_bytes();
    let priv_bytes = kp.private.as_ref().unwrap().to_bytes();
    let staging = tempfile::TempDir::new().unwrap();
    let pub_file = staging.path().join("a.pub");
    let priv_file = staging.path().join("a.priv");
    std::fs::write(&pub_file, pub_bytes).unwrap();
    std::fs::write(&priv_file, priv_bytes).unwrap();

    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Import {
                    agent_id: "alice".to_string(),
                    public: pub_file.clone(),
                    private: Some(priv_file.clone()),
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().to_string();
    assert!(
        stdout.contains("imported keypair for alice"),
        "got: {stdout}"
    );
    // Round-trip through load.
    let loaded = keypair::load("alice", &dir_path).unwrap();
    assert_eq!(loaded.public.to_bytes(), pub_bytes);
    assert!(loaded.can_sign());
}

#[test]
fn import_refuses_priv_pub_mismatch() {
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let alice = keypair::generate("alice").unwrap();
    let bob = keypair::generate("bob").unwrap();
    let staging = tempfile::TempDir::new().unwrap();
    let pub_file = staging.path().join("alice.pub");
    let priv_file = staging.path().join("bob.priv");
    std::fs::write(&pub_file, alice.public.to_bytes()).unwrap();
    std::fs::write(&priv_file, bob.private.as_ref().unwrap().to_bytes()).unwrap();

    let result = {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::Import {
                    agent_id: "alice".to_string(),
                    public: pub_file,
                    private: Some(priv_file),
                },
            },
            false,
            &mut out,
        )
    };
    let err = result.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("does not match"), "got: {msg}");
}

// ------------------------------------------------------------------
// L0.7-3 chunk-e2 — coverage uplift to ≥95%.
// ------------------------------------------------------------------

#[test]
fn generate_json_mode_emits_payload() {
    // json_out=true on generate exercises the JSON emission branch
    // (lines 159-169) that the existing happy-path test skipped.
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::Generate {
                    agent_id: Some("carol".to_string()),
                    force: false,
                    no_overwrite: false,
                },
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["generated"], true);
    assert_eq!(v["agent_id"].as_str().unwrap(), "carol");
    assert!(v["public_key_b64"].as_str().unwrap().len() > 10);
    assert!(v["key_dir"].is_string());
}

#[test]
fn import_public_only_text_mode() {
    // Public-only import (priv=None) covers the `private = None`
    // branch (line 206), the `save_public_only` branch (217), and
    // the text-mode "(private=no)" emission (lines 233-239).
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let kp = keypair::generate("dave").unwrap();
    let staging = tempfile::TempDir::new().unwrap();
    let pub_file = staging.path().join("d.pub");
    std::fs::write(&pub_file, kp.public.to_bytes()).unwrap();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Import {
                    agent_id: "dave".to_string(),
                    public: pub_file,
                    private: None,
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().to_string();
    assert!(
        stdout.contains("imported keypair for dave"),
        "got: {stdout}"
    );
    assert!(stdout.contains("(private=no)"), "got: {stdout}");
    // Round-trip — load should succeed and report no signing key.
    let loaded = keypair::load("dave", &dir_path).unwrap();
    assert!(!loaded.can_sign());
}

#[test]
fn import_public_only_json_mode() {
    // JSON emission covers lines 221-231 with `private_imported=false`.
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let kp = keypair::generate("eve").unwrap();
    let staging = tempfile::TempDir::new().unwrap();
    let pub_file = staging.path().join("e.pub");
    std::fs::write(&pub_file, kp.public.to_bytes()).unwrap();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::Import {
                    agent_id: "eve".to_string(),
                    public: pub_file,
                    private: None,
                },
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["imported"], true);
    assert_eq!(v["agent_id"].as_str().unwrap(), "eve");
    assert_eq!(v["private_imported"], false);
    assert!(v["public_key_b64"].as_str().unwrap().len() > 10);
}

#[test]
fn import_with_priv_json_mode_reports_private_imported_true() {
    // Mirrors the existing private import test but in json mode to
    // cover lines 220-231 with `private_imported=true`.
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let kp = keypair::generate("frank").unwrap();
    let staging = tempfile::TempDir::new().unwrap();
    let pub_file = staging.path().join("f.pub");
    let priv_file = staging.path().join("f.priv");
    std::fs::write(&pub_file, kp.public.to_bytes()).unwrap();
    std::fs::write(&priv_file, kp.private.as_ref().unwrap().to_bytes()).unwrap();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::Import {
                    agent_id: "frank".to_string(),
                    public: pub_file,
                    private: Some(priv_file),
                },
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["private_imported"], true);
}

#[test]
fn list_empty_text_mode_emits_no_keypairs() {
    // Empty list in text mode (line 266).
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::List,
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    assert!(env.stdout_str().contains("no keypairs in"));
}

#[test]
fn list_empty_json_mode_emits_count_zero() {
    // JSON list with zero entries — covers the json branch with the
    // empty `entries` collection (line 264).
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::List,
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 0);
    assert!(v["keys"].as_array().unwrap().is_empty());
}

#[test]
fn export_pub_json_mode_emits_payload() {
    // JSON-mode export-pub (lines 278-286).
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    // First generate so there is something to export.
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Generate {
                    agent_id: Some("grace".to_string()),
                    force: false,
                    no_overwrite: false,
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::ExportPub {
                    agent_id: "grace".to_string(),
                },
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["agent_id"].as_str().unwrap(), "grace");
    assert!(v["public_key_b64"].as_str().unwrap().len() > 10);
}

#[test]
fn resolve_key_dir_falls_through_to_default() {
    // No override path → falls through to `keypair::default_key_dir()`
    // (line 102). We don't assert on the contents (HOME-dependent),
    // only that we reach the call and get a `Result`.
    let r = resolve_key_dir(None);
    // The default-key-dir resolution depends on dirs::config_dir(),
    // which is generally available on macOS/Linux test hosts. Tolerate
    // both Ok (typical) and Err (CI without HOME).
    match r {
        Ok(p) => assert!(p.as_os_str().len() > 0),
        Err(_) => {}
    }
}

// ----- v0.9.0 G13 (#1828) lineage verbs ----------------------------

/// Full CLI lifecycle: generate → register → enroll-lineage →
/// succeed → register-recovery-key, asserting the printed surfaces
/// and the DB-side chain state after each verb.
#[test]
fn lineage_verbs_end_to_end() {
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let db_path = env.db_path.clone();
    {
        let conn = crate::db::open(&db_path).unwrap();
        crate::db::register_agent(&conn, "lin-alice", "ai:test", &[]).unwrap();
    }
    // generate the K0 keypair.
    {
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Generate {
                    agent_id: Some("lin-alice".to_string()),
                    force: false,
                    no_overwrite: false,
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }

    // enroll-lineage (JSON mode). #1949 — recovery_pubkey is now
    // REQUIRED at genesis for new chains.
    let recovery_b64 = keypair::generate("lin-alice-recovery")
        .unwrap()
        .public_base64();
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::EnrollLineage {
                    agent_id: Some("lin-alice".to_string()),
                    recovery_pubkey: Some(recovery_b64.clone()),
                },
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["enrolled"], true);
    assert_eq!(v["epoch"], 0);
    assert_eq!(v["recovery_pubkey_registered"], true);

    // succeed (text mode) — rotates on disk AND appends the chain.
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Succeed {
                    agent_id: Some("lin-alice".to_string()),
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().to_string();
    assert!(
        stdout.contains("signed succession (epoch 1)"),
        "got: {stdout}"
    );
    assert!(stdout.contains("archived_prior_pub"), "got: {stdout}");

    // register-recovery-key (JSON) — self-succession at epoch 2.
    let recovery = keypair::generate("lin-alice").unwrap();
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::RegisterRecoveryKey {
                    agent_id: Some("lin-alice".to_string()),
                    recovery_pubkey: recovery.public_base64(),
                },
            },
            true,
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["recovery_key_registered"], true);
    assert_eq!(v["epoch"], 2);

    // DB-side: the chain verifies and the head is the ACTIVE key.
    let conn = crate::db::open(&db_path).unwrap();
    let active = keypair::load("lin-alice", &dir_path).unwrap();
    let verified = crate::db::verify_agent_lineage(&conn, "lin-alice")
        .unwrap()
        .expect("chain verifies");
    assert_eq!(verified.epoch, 2);
    assert_eq!(verified.head_key.to_bytes(), active.public.to_bytes());
}
