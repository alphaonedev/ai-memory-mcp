// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Identity lineage, succession, and recovery-rebind tests for `cli::identity`.

#![allow(clippy::field_reassign_with_default)]
use super::keystore_tests::*;
use super::types::*;
use super::*;
use crate::cli::test_utils::TestEnv;
use std::path::PathBuf;

#[test]
fn lineage_text_surfaces_and_refusals() {
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let db_path = env.db_path.clone();
    {
        let conn = crate::db::open(&db_path).unwrap();
        crate::db::register_agent(&conn, "lin-bob", "ai:test", &[]).unwrap();
    }
    // enroll without a keypair on disk → clear error.
    {
        let mut out = env.output();
        let err = run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::EnrollLineage {
                    agent_id: Some("lin-bob".to_string()),
                    recovery_pubkey: None,
                },
            },
            false,
            &mut out,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("identity generate"),
            "got: {err:#}"
        );
    }
    // succeed without an enrolled lineage → refused (and the disk
    // keypair is untouched by the failed rotation).
    let k0 = keypair::generate("lin-bob").unwrap();
    keypair::save(&k0, &dir_path).unwrap();
    {
        let mut out = env.output();
        let err = run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Succeed {
                    agent_id: Some("lin-bob".to_string()),
                },
            },
            false,
            &mut out,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("enroll-lineage"),
            "got: {err:#}"
        );
        let on_disk = keypair::load("lin-bob", &dir_path).unwrap();
        assert_eq!(on_disk.public.to_bytes(), k0.public.to_bytes());
    }
    // enroll with a recovery key, text mode — surfaces the honest
    // v1.0 scoping line.
    env.stdout.clear();
    env.stderr.clear();
    {
        let recovery = keypair::generate("lin-bob").unwrap();
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::EnrollLineage {
                    agent_id: Some("lin-bob".to_string()),
                    recovery_pubkey: Some(recovery.public_base64()),
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().to_string();
    assert!(
        stdout.contains("enrolled identity lineage"),
        "got: {stdout}"
    );
    assert!(stdout.contains("v1.0"), "got: {stdout}");
    // register-recovery-key text mode carries the scoping too.
    env.stdout.clear();
    env.stderr.clear();
    {
        let recovery = keypair::generate("lin-bob").unwrap();
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::RegisterRecoveryKey {
                    agent_id: Some("lin-bob".to_string()),
                    recovery_pubkey: recovery.public_base64(),
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    let stdout = env.stdout_str().to_string();
    assert!(stdout.contains("registered recovery key"), "got: {stdout}");
    assert!(stdout.contains("v1.0"), "got: {stdout}");
    // succeed with a keypair on disk that is NOT the enrolled lineage head
    // must return the lineage precondition refusal rather than an
    // attestation arming error (#10083 M5).
    let wrong_key = keypair::generate("lin-bob").unwrap();
    keypair::save(&wrong_key, &dir_path).unwrap();
    {
        let mut out = env.output();
        let err = run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::Succeed {
                    agent_id: Some("lin-bob".to_string()),
                },
            },
            false,
            &mut out,
        )
        .unwrap_err();
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("not the current lineage head"),
            "got: {rendered}"
        );
        assert!(
            !rendered.contains("ATTESTATION_FAILED"),
            "precondition must run before arming"
        );
    }
}

// ----- v1.0.0 G17 (#1831) M-of-N recovery ceremony (CLI) ----------

/// Drive the full recovery ceremony through the CLI dispatch:
/// enroll-lineage → recover-prepare → (guardians) sign-recovery →
/// recover, then assert the chain verifies to the fresh head via the
/// 2-of-3 guardian quorum. Exercises the actual `run()` handlers.
#[test]
fn recovery_ceremony_cli_end_to_end() {
    use crate::identity::lineage::{RECOVERY_GUARDIAN_PUBKEYS_ENV, RECOVERY_THRESHOLD_ENV};
    let _envg = keypair::key_dir_env_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let db_path = env.db_path.clone();
    {
        let conn = crate::db::open(&db_path).unwrap();
        crate::db::register_agent(&conn, "rec-cli", "ai:test", &[]).unwrap();
    }
    // Generate + enroll K0 (with a cold recovery commitment).
    let cold = keypair::generate("cold").unwrap();
    let run_action = |env: &mut TestEnv, action: IdentityAction, json: bool| {
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action,
            },
            json,
            &mut out,
        )
    };
    run_action(
        &mut env,
        IdentityAction::Generate {
            agent_id: Some("rec-cli".to_string()),
            force: false,
            no_overwrite: false,
        },
        false,
    )
    .unwrap();
    run_action(
        &mut env,
        IdentityAction::EnrollLineage {
            agent_id: Some("rec-cli".to_string()),
            recovery_pubkey: Some(cold.public_base64()),
        },
        false,
    )
    .unwrap();

    // Fresh primary + 3 guardians persisted on disk (sign-recovery
    // loads the guardian private key from the key dir).
    let k_new = keypair::generate("rec-cli-new").unwrap();
    keypair::save(&k_new, &dir_path).unwrap();
    for g in ["g0", "g1", "g2"] {
        let kp = keypair::generate(g).unwrap();
        keypair::save(&kp, &dir_path).unwrap();
    }
    let guardian_pub = |g: &str| keypair::load(g, &dir_path).unwrap().public_base64();
    // SAFETY: test-only env mutation serialised by the lock above.
    unsafe {
        std::env::set_var(
            RECOVERY_GUARDIAN_PUBKEYS_ENV,
            format!(
                "{},{},{}",
                guardian_pub("g0"),
                guardian_pub("g1"),
                guardian_pub("g2")
            ),
        );
        std::env::set_var(RECOVERY_THRESHOLD_ENV, "2");
    }

    // Phase 1 — recover-prepare (JSON).
    env.stdout.clear();
    env.stderr.clear();
    run_action(
        &mut env,
        IdentityAction::RecoverPrepare {
            agent_id: Some("rec-cli".to_string()),
            successor_pubkey: k_new.public_base64(),
            from_seq: None,
            recovery_pubkey: None,
        },
        true,
    )
    .unwrap();
    let prep: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(prep["recovery_prepared"], true);
    let challenge = prep["challenge_b64"].as_str().unwrap().to_string();
    let not_before = prep["not_before"].as_str().unwrap().to_string();

    // Phase 1.5 — two guardians sign.
    let mut attestations = Vec::new();
    for g in ["g0", "g1"] {
        env.stdout.clear();
        env.stderr.clear();
        run_action(
            &mut env,
            IdentityAction::SignRecovery {
                agent_id: Some(g.to_string()),
                challenge: challenge.clone(),
            },
            true,
        )
        .unwrap();
        let sig: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        attestations.push(sig["attestation"].as_str().unwrap().to_string());
    }

    // Phase 2 — recover.
    env.stdout.clear();
    env.stderr.clear();
    run_action(
        &mut env,
        IdentityAction::Recover {
            agent_id: Some("rec-cli".to_string()),
            successor_pubkey: k_new.public_base64(),
            not_before,
            from_seq: None,
            recovery_pubkey: None,
            successor_key_id: None,
            verify_only: false,
            attestations,
        },
        true,
    )
    .unwrap();
    let rec: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(rec["recovered"], true);
    assert_eq!(rec["epoch"], 1);

    // The chain verifies to the fresh head via the guardian quorum.
    let conn = crate::db::open(&db_path).unwrap();
    let verified = crate::db::verify_agent_lineage(&conn, "rec-cli")
        .unwrap()
        .expect("chain verifies after recovery");
    assert_eq!(verified.head_key.to_bytes(), k_new.public.to_bytes());
    assert_eq!(verified.recovered_at_epoch, Some(1));

    // SAFETY: test-only env cleanup serialised by the lock above.
    unsafe {
        std::env::remove_var(RECOVERY_GUARDIAN_PUBKEYS_ENV);
        std::env::remove_var(RECOVERY_THRESHOLD_ENV);
    }
}

/// Snapshot every regular file (relative path -> raw bytes) under `dir`
/// so refusal tests can prove the anchor directory is byte-identical (#10112 R-8).
pub(super) fn snapshot_dir_bytes(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("read dir for snapshot") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            out.insert(name, std::fs::read(&path).expect("read snapshot file"));
        }
    }
    out
}

/// #10112 (Option B, vote V1-RECOVER-REBIND-ATTEST) — red-first end-to-end
/// pin beside `recovery_ceremony_cli_end_to_end`:
/// 1. Refuses recovery when `K_new.priv` is missing (DB + anchor byte-identical).
/// 2. With `K_new.priv` in the key dir (K_old.priv LOST), recovery attests
///    the `_agents` rebind row under `K_new`, archives `K_old` as
///    `<agent>.pub.<ts>`, installs `K_new` as `<agent>.pub`, and leaves
///    `verify_sqlite_with` `Outcome::Clean` (pre-recovery row under K_old
///    and rebind under K_new).
/// 3. A later `identity succeed` passes without `REFUSE_ROW_DRIFT`.
/// 4. Tampering the pre-recovery row is still detected as `Outcome::Defective`.
#[test]
fn recovery_rebind_arms_k_new_archives_k_old_and_verifies_history_10112() {
    use crate::identity::lineage::{RECOVERY_GUARDIAN_PUBKEYS_ENV, RECOVERY_THRESHOLD_ENV};
    use crate::storage::row_attest::Outcome;
    use crate::storage::row_attest::anchor::TrustAnchor;
    use crate::storage::row_attest::sqlite::{
        REFUSE_RECOVERY_MISSING_PRIV, TxnArmed, verify_sqlite_with,
    };

    const ROLE_ENV: &str = "AI_MEMORY_TEST_RECOVER_10112_ROLE";
    const MARKER_ENV: &str = "AI_MEMORY_TEST_RECOVER_10112_MARKER";
    const GUARDIAN_DIR_ENV: &str = "AI_MEMORY_TEST_RECOVER_10112_GDIR";
    const TEST_PATH: &str = "cli::identity::lineage_tests::recovery_rebind_arms_k_new_archives_k_old_and_verifies_history_10112";

    if std::env::var_os(ROLE_ENV).is_none() {
        let sandbox = crate::test_support::TestSandbox::new();
        let guardian_dir = sandbox.root().join("guardians");
        std::fs::create_dir_all(&guardian_dir).expect("create hermetic subdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&guardian_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 subdir");
        }
        let mut gpubs = Vec::new();
        for g in ["g10112-0", "g10112-1", "g10112-2"] {
            let kp = keypair::generate(g).unwrap();
            keypair::save(&kp, &guardian_dir).unwrap();
            gpubs.push(kp.public_base64());
        }
        let marker = sandbox.root().join("child-ran");
        let output = crate::test_support::SandboxedTestChild::new(
            "cli::identity::recovery_rebind_10112",
            &sandbox,
        )
        .args(["--exact", TEST_PATH, "--nocapture"])
        .env(RECOVERY_GUARDIAN_PUBKEYS_ENV, gpubs.join(","))
        .env(RECOVERY_THRESHOLD_ENV, "2")
        .env(GUARDIAN_DIR_ENV, &guardian_dir)
        .env(ROLE_ENV, "child")
        .env(MARKER_ENV, &marker)
        .run_bounded(
            crate::test_support::TEST_CHILD_TIMEOUT,
            "recovery_rebind_10112",
        )
        .expect("spawn hermetic recovery child");
        assert!(
            output.status.success(),
            "hermetic recovery child failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(marker.exists(), "hermetic recovery child must run");
        return;
    }

    let mut env = TestEnv::fresh();
    let dir_path = crate::identity::test_key_dir::install().to_path_buf();
    let guardian_dir = PathBuf::from(std::env::var_os(GUARDIAN_DIR_ENV).unwrap());
    let db_path = env.db_path.clone();
    let agent = "rec-armed-10112";

    let run_action = |env: &mut TestEnv, key_dir: &Path, action: IdentityAction, json: bool| {
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(key_dir.to_path_buf()),
                action,
            },
            json,
            &mut out,
        )
    };

    // Seed agent + K_old + lineage + armed row attestation + pre-recovery row.
    {
        let conn = crate::db::open(&db_path).unwrap();
        crate::db::register_agent(&conn, agent, "ai:test", &[]).unwrap();
    }
    run_action(
        &mut env,
        &dir_path,
        IdentityAction::Generate {
            agent_id: Some(agent.to_string()),
            force: false,
            no_overwrite: false,
        },
        false,
    )
    .unwrap();
    let k_old = keypair::load(agent, &dir_path).unwrap();
    let cold = keypair::generate("cold-10112").unwrap();
    run_action(
        &mut env,
        &dir_path,
        IdentityAction::EnrollLineage {
            agent_id: Some(agent.to_string()),
            recovery_pubkey: Some(cold.public_base64()),
        },
        false,
    )
    .unwrap();

    // Arm the store with K_old and write an attested pre-recovery memory row.
    let pre_mem_id = {
        let conn = crate::db::open(&db_path).unwrap();
        let txn = crate::storage::connection::WriteTxn::begin(&conn).unwrap();
        let proof = crate::storage::row_attest::sqlite::BoundArmProof::verify_in_tx(
            &txn,
            agent,
            k_old.private.as_ref().unwrap(),
        )
        .unwrap();
        let armed = TxnArmed::arm_with_bound_proof(txn, proof).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        let mut mem = crate::models::Memory::default();
        mem.namespace = "recovery-10112".to_string();
        mem.title = "pre-recovery-row".to_string();
        mem.content = "signed under K_old before loss".to_string();
        mem.created_at = now.clone();
        mem.updated_at = now;
        crate::db::insert(armed.conn(), &mem).unwrap();
        armed.commit().unwrap().into_result().unwrap();
        let anchor = TrustAnchor::load_dir(&dir_path);
        let pre_report = verify_sqlite_with(&conn, &anchor).unwrap();
        assert!(
            matches!(pre_report.outcome(), Outcome::Clean),
            "pre-recovery store must be Clean: {:?}",
            pre_report.outcome()
        );
        mem.id
    };

    // Simulate key LOSS of K_old: remove `<agent>.priv`, keeping `<agent>.pub`.
    std::fs::remove_file(dir_path.join(format!("{agent}.priv"))).unwrap();

    // Prepare K_new (initially NOT saved in key dir so K_new.priv is missing).
    let k_new = keypair::generate("rec-armed-10112-new").unwrap();
    env.stdout.clear();
    run_action(
        &mut env,
        &dir_path,
        IdentityAction::RecoverPrepare {
            agent_id: Some(agent.to_string()),
            successor_pubkey: k_new.public_base64(),
            from_seq: None,
            recovery_pubkey: None,
        },
        true,
    )
    .unwrap();
    let prep: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let challenge = prep["challenge_b64"].as_str().unwrap().to_string();
    let not_before = prep["not_before"].as_str().unwrap().to_string();

    let mut attestations = Vec::new();
    for g in ["g10112-0", "g10112-1"] {
        env.stdout.clear();
        run_action(
            &mut env,
            &guardian_dir,
            IdentityAction::SignRecovery {
                agent_id: Some(g.to_string()),
                challenge: challenge.clone(),
            },
            true,
        )
        .unwrap();
        let sig: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        attestations.push(sig["attestation"].as_str().unwrap().to_string());
    }

    // 1. Missing K_new.priv MUST be refused with exact constant and zero DB or anchor change (R-8).
    let db_bytes_before = std::fs::read(&db_path).unwrap();
    let dir_before = snapshot_dir_bytes(&dir_path);
    let missing_err = run_action(
        &mut env,
        &dir_path,
        IdentityAction::Recover {
            agent_id: Some(agent.to_string()),
            successor_pubkey: k_new.public_base64(),
            not_before: not_before.clone(),
            from_seq: None,
            recovery_pubkey: None,
            successor_key_id: None,
            verify_only: false,
            attestations: attestations.clone(),
        },
        true,
    )
    .expect_err("recovery without K_new.priv in key dir must be refused (#10112 R-8)");
    let missing_msg = format!("{missing_err:#}");
    assert!(
        missing_msg.contains(REFUSE_RECOVERY_MISSING_PRIV),
        "expected exact REFUSE_RECOVERY_MISSING_PRIV refusal, got: {missing_msg}"
    );
    assert_eq!(
        std::fs::read(&db_path).unwrap(),
        db_bytes_before,
        "refused recovery must leave DB byte-identical"
    );
    assert_eq!(
        snapshot_dir_bytes(&dir_path),
        dir_before,
        "refused recovery must leave anchor dir byte-identical"
    );

    // 2. Stage K_new.{pub,priv} inside key dir and complete recovery.
    keypair::save(&k_new, &dir_path).unwrap();
    env.stdout.clear();
    run_action(
        &mut env,
        &dir_path,
        IdentityAction::Recover {
            agent_id: Some(agent.to_string()),
            successor_pubkey: k_new.public_base64(),
            not_before,
            from_seq: None,
            recovery_pubkey: None,
            successor_key_id: None,
            verify_only: false,
            attestations,
        },
        true,
    )
    .unwrap();

    // K_old must be archived under anchor as `<agent>.pub.<ts>` and K_new
    // installed as `<agent>.pub`.
    let archived: Vec<_> = std::fs::read_dir(&dir_path)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("{agent}.pub."))
        })
        .collect();
    assert_eq!(
        archived.len(),
        1,
        "retired K_old must be archived as <agent>.pub.<ts> under anchor"
    );
    assert_eq!(
        std::fs::read(archived[0].path()).unwrap(),
        k_old.public.to_bytes().as_slice(),
        "archived retired key bytes must equal K_old"
    );
    assert_eq!(
        keypair::load_public(agent, &dir_path).unwrap().to_bytes(),
        k_new.public.to_bytes(),
        "current anchor key <agent>.pub must equal K_new"
    );

    // Pre-recovery row (K_old) AND rebind row (K_new) must verify Clean!
    {
        let conn = crate::db::open(&db_path).unwrap();
        let anchor = TrustAnchor::load_dir(&dir_path);
        let post_report = verify_sqlite_with(&conn, &anchor).unwrap();
        assert!(
            matches!(post_report.outcome(), Outcome::Clean),
            "post-recovery store must verify Clean: {:?}",
            post_report.outcome()
        );
    }

    // 3. A later `identity succeed` must pass without REFUSE_ROW_DRIFT (R-10).
    env.stdout.clear();
    run_action(
        &mut env,
        &dir_path,
        IdentityAction::Succeed {
            agent_id: Some(agent.to_string()),
        },
        true,
    )
    .expect("later identity succeed after recovery must pass without REFUSE_ROW_DRIFT");

    // 4. Direct-file tampering of the pre-recovery row is STILL detected as Defective.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute(
            "UPDATE memories SET content = 'tampered-after-recovery' WHERE id = ?1",
            [&pre_mem_id],
        )
        .unwrap();
        drop(raw);
        let conn = crate::db::open(&db_path).unwrap();
        let anchor = TrustAnchor::load_dir(&dir_path);
        let tampered = verify_sqlite_with(&conn, &anchor).unwrap();
        assert!(
            matches!(tampered.outcome(), Outcome::Defective { .. }),
            "tampered pre-recovery row must still be detected as Defective: {:?}",
            tampered.outcome()
        );
    }

    let marker = std::env::var_os(MARKER_ENV).expect("marker env");
    let durability = crate::storage::snapshot_file::write_replacing(
        std::path::Path::new(&marker),
        "hermetic child marker",
        b"ran",
    )
    .expect("write marker");
    crate::storage::snapshot_file::require_durable(durability).expect("durable marker");
}

pub(super) const EXPECTED_NO_LINEAGE_SUFFIX_10118: &str = "run enroll-lineage first";
pub(super) const EXPECTED_PUBLIC_ONLY_SUFFIX_10118: &str =
    "is public-only — cannot sign a succession";
pub(super) const EXPECTED_NOT_HEAD_SUFFIX_10118: &str =
    "only the head key can hand the identity off (key-LOSS recovery lands in v1.0)";
pub(super) const ATTESTATION_FAILED_MARKER_10118: &str = "ATTESTATION_FAILED";

pub(super) fn lineage_row_count(db_path: &Path, agent_id: &str) -> i64 {
    let conn = crate::db::open(db_path).expect("open db for lineage count");
    conn.query_row(
        "SELECT COUNT(*) FROM agent_lineage WHERE agent_id = ?1",
        [agent_id],
        |r| r.get(0),
    )
    .expect("count agent_lineage rows")
}

pub(super) fn signed_attestation_count(db_path: &Path) -> i64 {
    let conn = crate::db::open(db_path).expect("open db for attestation count");
    conn.query_row(
        "SELECT COUNT(*) FROM row_attestations WHERE signature IS NOT NULL",
        [],
        |r| r.get(0),
    )
    .expect("count signed row_attestations")
}

pub(super) fn seal_state_for(
    anchor_dir: &Path,
    db_path: &Path,
) -> crate::storage::row_attest::seal::SealState {
    let anchor = crate::storage::row_attest::anchor::TrustAnchor::load_dir(anchor_dir);
    assert!(
        matches!(
            anchor,
            crate::storage::row_attest::anchor::AnchorLoad::Anchored(_)
        ),
        "#10147: sandbox anchor_dir {} must be Anchored before checking seal state, got: {:?}",
        anchor_dir.display(),
        anchor
    );
    let seal_path = crate::storage::row_attest::seal::path_for(&anchor, Some(db_path))
        .expect("#10147: anchored sandbox db must resolve a seal path");
    crate::storage::row_attest::seal::read(&seal_path)
}

#[test]
fn run_dispatches_delegate_and_hub_cache_arms() {
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let db_path = env.db_path.clone();
    let cache_out = dir_path.join("hub-allowlist.json");

    // HubCache arm dispatches cleanly and writes the allowlist file.
    {
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::HubCache(crate::cli::identity_hub_cache::HubCacheArgs {
                    agents: Vec::new(),
                    out: cache_out.clone(),
                    store_url: None,
                    daemon_producer: false,
                }),
            },
            false,
            &mut out,
        )
        .expect("hub-cache empty allowlist");
    }
    assert!(cache_out.exists(), "hub-cache must write --out file");

    // Delegate arm dispatches and refuses an unrecognized scope fail-closed.
    {
        let mut out = env.output();
        let err = run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path),
                action: IdentityAction::Delegate {
                    store_url: None,
                    agent_id: Some("del-agent".to_string()),
                    scope: "invalid-scope".to_string(),
                    hub_id: "hub-1".to_string(),
                    ttl_secs: 60,
                    out: None,
                },
            },
            false,
            &mut out,
        )
        .expect_err("invalid delegation scope must be refused");
        assert!(
            format!("{err:#}").contains("invalid-scope") || format!("{err:#}").contains("a2a-hub"),
            "got: {err:#}"
        );
    }
}
