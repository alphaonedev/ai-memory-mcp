// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use super::*;
use crate::db;
use crate::identity::keypair::{self, AgentKeypair};
use crate::identity::lineage::{
    RECOVERY_GUARDIAN_PUBKEYS_ENV, RECOVERY_THRESHOLD_ENV, RecoveryAttestation,
};
use crate::models::Memory;
use crate::storage::connection::WriteTxn;
use crate::storage::row_attest::Outcome;
use crate::storage::row_attest::sqlite::{TxnArmed, verify_sqlite_with};
use ed25519_dalek::Signer as _;

const FAULT_CHILD_ROOT_ENV: &str = "AI_MEMORY_TEST_RECOVERY_FAULT_ROOT";
const FAULT_CHILD_AGENT_ENV: &str = "AI_MEMORY_TEST_RECOVERY_FAULT_AGENT";
const FAULT_CHILD_POINT_ENV: &str = "AI_MEMORY_TEST_RECOVERY_FAULT_POINT";

fn mkdir_0700(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
}

fn spawn_fault_child(test_path: &str, agent: &str, point_idx: Option<usize>) {
    let sandbox = crate::test_support::TestSandbox::new();
    let anchor_dir = sandbox.root().join("keys");
    let guardians_dir = sandbox.root().join("guardians");
    for d in [&anchor_dir, &guardians_dir] {
        mkdir_0700(d);
    }
    let g0 = keypair::generate("g0").expect("g0");
    let g1 = keypair::generate("g1").expect("g1");
    let g2 = keypair::generate("g2").expect("g2");
    for g in [&g0, &g1, &g2] {
        keypair::save(g, &guardians_dir).expect("save guardian");
    }
    let gpubs = format!(
        "{},{},{}",
        g0.public_base64(),
        g1.public_base64(),
        g2.public_base64()
    );
    let mut child = crate::test_support::SandboxedTestChild::new(
        "storage::recovery_rebind::fault_child",
        &sandbox,
    )
    .args(["--exact", test_path, "--nocapture"])
    .env(RECOVERY_GUARDIAN_PUBKEYS_ENV, &gpubs)
    .env(RECOVERY_THRESHOLD_ENV, "2")
    .env(FAULT_CHILD_ROOT_ENV, sandbox.root())
    .env(FAULT_CHILD_AGENT_ENV, agent);
    if let Some(idx) = point_idx {
        child = child.env(FAULT_CHILD_POINT_ENV, idx.to_string());
    }
    let out = child
        .run_bounded(
            crate::test_support::TEST_CHILD_TIMEOUT,
            "recovery_rebind_fault_child",
        )
        .expect("spawn hermetic recovery fault child");
    assert!(
        out.status.success(),
        "hermetic child {test_path} (agent={agent}) failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(cur).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if p.is_file() {
                let rel = p.strip_prefix(base).expect("strip_prefix").to_path_buf();
                out.insert(rel, fs::read(&p).expect("read file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

struct FaultFixture {
    db_path: PathBuf,
    anchor_dir: PathBuf,
    agent: String,
    guardians: [AgentKeypair; 3],
}

impl FaultFixture {
    fn from_child_env() -> Self {
        let root = PathBuf::from(std::env::var_os(FAULT_CHILD_ROOT_ENV).expect("child root env"));
        let agent = std::env::var(FAULT_CHILD_AGENT_ENV).expect("child agent env");
        let anchor_dir = root.join("keys");
        let guardians_dir = root.join("guardians");
        let db_path = root.join("store.db");
        let g0 = keypair::load("g0", &guardians_dir).expect("load g0");
        let g1 = keypair::load("g1", &guardians_dir).expect("load g1");
        let g2 = keypair::load("g2", &guardians_dir).expect("load g2");
        let k_old = keypair::generate(&agent).expect("k_old");
        keypair::save(&k_old, &anchor_dir).expect("save k_old");
        let cold = keypair::generate("cold").expect("cold");
        let conn = db::open(&db_path).expect("open");
        db::register_agent(&conn, &agent, "ai:test", &[]).expect("register");
        db::enroll_lineage(&conn, &agent, &k_old, Some(&cold.public_base64())).expect("enroll");
        let txn = WriteTxn::begin(&conn).expect("begin arm tx");
        let proof = crate::storage::row_attest::sqlite::BoundArmProof::verify_in_tx_in_dir(
            &txn,
            &agent,
            k_old.private.as_ref().expect("priv"),
            Some(&anchor_dir),
        )
        .expect("verify proof");
        let armed = TxnArmed::arm_with_bound_proof(txn, proof).expect("arm");
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            namespace: "recovery-fault".to_string(),
            title: "pre-loss".to_string(),
            content: "pre-loss attested".to_string(),
            created_at: now.clone(),
            updated_at: now,
            ..Memory::default()
        };
        db::insert(armed.conn(), &mem).expect("insert");
        armed
            .commit()
            .expect("commit arm tx")
            .into_result()
            .expect("clean commit");
        drop(conn);
        fs::remove_file(anchor_dir.join(format!("{agent}.priv"))).expect("lose k_old.priv");
        Self {
            db_path,
            anchor_dir,
            agent,
            guardians: [g0, g1, g2],
        }
    }

    fn prepare_and_sign(&self, k_new: &AgentKeypair) -> (String, Vec<RecoveryAttestation>) {
        let conn = db::open(&self.db_path).expect("open");
        let nb = Utc::now().to_rfc3339();
        let (rec, input) = db::prepare_recovery_challenge(
            &conn,
            &self.agent,
            &k_new.public_base64(),
            None,
            None,
            &nb,
        )
        .expect("prepare");
        let atts = [0, 1]
            .into_iter()
            .map(|i| RecoveryAttestation {
                guardian_pubkey_b64: self.guardians[i].public_base64(),
                signature: self.guardians[i]
                    .private
                    .as_ref()
                    .expect("g priv")
                    .sign(&input)
                    .to_bytes()
                    .to_vec(),
            })
            .collect();
        (rec.not_before, atts)
    }

    fn verify_clean(&self) {
        let conn = db::open(&self.db_path).expect("open");
        let anchor = TrustAnchor::load_dir(&self.anchor_dir);
        let rep = verify_sqlite_with(&conn, &anchor).expect("verify");
        assert!(
            matches!(rep.outcome(), Outcome::Clean),
            "expected Clean, got: {:?}",
            rep.outcome()
        );
    }
}

/// R-5 (moved into `#[cfg(test)]` per C-F13 / S-F3 #10161): failure inside
/// the single SQLite transaction rolls back ALL FOUR tables and leaves the
/// anchor directory untouched.
#[test]
fn r5_single_tx_rollback_on_before_db_commit_fault_10112() {
    if std::env::var_os(FAULT_CHILD_ROOT_ENV).is_none() {
        spawn_fault_child(
            "storage::recovery_rebind::tests::r5_single_tx_rollback_on_before_db_commit_fault_10112",
            "unit-r5-agent",
            None,
        );
        return;
    }
    let fx = FaultFixture::from_child_env();
    let k_new = keypair::generate("unit-r5-new").expect("k_new");
    let (nb, atts) = fx.prepare_and_sign(&k_new);
    let conn = db::open(&fx.db_path).expect("open");
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).expect("count") };
    let lin_before = count("SELECT COUNT(*) FROM agent_lineage");
    let hist_before = count("SELECT COUNT(*) FROM agent_pubkey_history");
    let att_before = count("SELECT COUNT(*) FROM row_attestations");
    let pub_before = db::agent_pubkey(&conn, &fx.agent)
        .expect("pub")
        .expect("set");
    let dir_before = snapshot_tree(&fx.anchor_dir);

    let req = RecoveryRequest {
        agent_id: &fx.agent,
        successor_pubkey_b64: &k_new.public_base64(),
        quorum: &atts,
        suspected_compromise_from_seq: None,
        recovery_pubkey_b64: None,
        not_before: &nb,
        staged_key_label: None,
    };
    let checked = recovery_preconditions(
        &conn,
        &fx.anchor_dir,
        &req,
        RecoveryArm::Signing(k_new.private.as_ref().expect("priv")),
    )
    .expect("preconditions");
    let err =
        execute_recovery_rebind_with_fault(&conn, checked, RecoveryFaultPoint::BeforeDbCommit)
            .expect_err("BeforeDbCommit must abort");
    assert_eq!(format!("{err:#}"), "injected fault: BeforeDbCommit");

    assert_eq!(count("SELECT COUNT(*) FROM agent_lineage"), lin_before);
    assert_eq!(
        count("SELECT COUNT(*) FROM agent_pubkey_history"),
        hist_before
    );
    assert_eq!(count("SELECT COUNT(*) FROM row_attestations"), att_before);
    assert_eq!(
        db::agent_pubkey(&conn, &fx.agent)
            .expect("pub")
            .expect("set"),
        pub_before
    );
    assert_eq!(snapshot_tree(&fx.anchor_dir), dir_before);
    drop(conn);
    fx.verify_clean();
}

/// R-6 (moved into `#[cfg(test)]` per C-F13 / S-F3 #10161): fault injection
/// at every post-commit step converges cleanly on idempotent re-run, and a
/// third run refuses as exact `REFUSE_RECOVERY_REPLAY`.
#[test]
fn r6_fault_injection_every_step_converges_cleanly_on_rerun_10112() {
    let points = [
        (
            "after_db_commit",
            RecoveryFaultPoint::AfterDbCommitBeforeArchive,
        ),
        (
            "after_archive",
            RecoveryFaultPoint::AfterArchiveBeforePrivInstall,
        ),
        (
            "after_priv",
            RecoveryFaultPoint::AfterPrivInstallBeforePubInstall,
        ),
        (
            "after_pub_before_cleanup",
            RecoveryFaultPoint::AfterPubInstallBeforeStagedCleanup,
        ),
        (
            "after_pub_before_seal",
            RecoveryFaultPoint::AfterPubInstallBeforeSealAdvance,
        ),
    ];
    if std::env::var_os(FAULT_CHILD_ROOT_ENV).is_none() {
        for (idx, (label, _)) in points.iter().enumerate() {
            let agent = format!("unit-r6-{label}");
            spawn_fault_child(
                "storage::recovery_rebind::tests::r6_fault_injection_every_step_converges_cleanly_on_rerun_10112",
                &agent,
                Some(idx),
            );
        }
        return;
    }
    let idx: usize = std::env::var(FAULT_CHILD_POINT_ENV)
        .expect("fault point idx")
        .parse()
        .expect("valid point idx");
    let (label, fault) = points[idx];
    let fx = FaultFixture::from_child_env();
    let agent = fx.agent.clone();
    {
        let staged_label = format!("{agent}-staged");
        let k_new = keypair::generate(&staged_label).expect("k_new");
        keypair::save(&k_new, &fx.anchor_dir).expect("stage");
        let (nb, atts) = fx.prepare_and_sign(&k_new);
        let req = RecoveryRequest {
            agent_id: &fx.agent,
            successor_pubkey_b64: &k_new.public_base64(),
            quorum: &atts,
            suspected_compromise_from_seq: None,
            recovery_pubkey_b64: None,
            not_before: &nb,
            staged_key_label: Some(&staged_label),
        };
        {
            let conn = db::open(&fx.db_path).expect("open");
            let checked = recovery_preconditions(
                &conn,
                &fx.anchor_dir,
                &req,
                RecoveryArm::Signing(k_new.private.as_ref().expect("priv")),
            )
            .expect("preconditions 1");
            let err = execute_recovery_rebind_with_fault(&conn, checked, fault)
                .expect_err("fault must fail");
            assert!(
                format!("{err:#}").starts_with("injected fault: "),
                "{err:#}"
            );
        }
        {
            let conn = db::open(&fx.db_path).expect("open resume");
            let checked = recovery_preconditions(
                &conn,
                &fx.anchor_dir,
                &req,
                RecoveryArm::Signing(k_new.private.as_ref().expect("priv")),
            )
            .unwrap_or_else(|e| panic!("{label}: resume preconditions failed: {e:#}"));
            let outcome = execute_recovery_rebind(&conn, checked)
                .unwrap_or_else(|e| panic!("{label}: resume execute failed: {e:#}"));
            assert!(outcome.resumed_from_committed_db);
        }
        fx.verify_clean();
        let entries: Vec<String> = fs::read_dir(&fx.anchor_dir)
            .expect("read anchor dir")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let archives: Vec<_> = entries
            .iter()
            .filter(|n| n.starts_with(&format!("{agent}.pub.")))
            .collect();
        assert_eq!(
            archives.len(),
            1,
            "{label}: expected 1 archive, got {archives:?}"
        );
        assert!(
            !entries.iter().any(|n| n.starts_with(".recover-")),
            "{label}: leftover temp file in {entries:?}"
        );
        assert!(
            !entries.iter().any(|n| n.starts_with(&staged_label)),
            "{label}: staged sibling not cleaned up in {entries:?}"
        );
        {
            let conn = db::open(&fx.db_path).expect("open replay");
            let err = recovery_preconditions(
                &conn,
                &fx.anchor_dir,
                &req,
                RecoveryArm::Signing(k_new.private.as_ref().expect("priv")),
            )
            .err()
            .expect("replay after convergence must refuse");
            assert_eq!(format!("{err:#}"), REFUSE_RECOVERY_REPLAY);
        }
    }
}

/// C-F4 / S-F4 (#10162): error returned by `restore_post_recovery_funnel`
/// is propagated (never silently discarded with `let _ =`).
#[test]
fn cf4_sf4_restore_post_recovery_funnel_error_propagates_10162() {
    if std::env::var_os(FAULT_CHILD_ROOT_ENV).is_none() {
        spawn_fault_child(
            "storage::recovery_rebind::tests::cf4_sf4_restore_post_recovery_funnel_error_propagates_10162",
            "unit-cf4-agent",
            None,
        );
        return;
    }
    let fx = FaultFixture::from_child_env();
    let k_new = keypair::generate("unit-cf4-new").expect("k_new");
    let (nb, atts) = fx.prepare_and_sign(&k_new);
    let conn = db::open(&fx.db_path).expect("open");
    let req = RecoveryRequest {
        agent_id: &fx.agent,
        successor_pubkey_b64: &k_new.public_base64(),
        quorum: &atts,
        suspected_compromise_from_seq: None,
        recovery_pubkey_b64: None,
        not_before: &nb,
        staged_key_label: None,
    };
    let checked = recovery_preconditions(
        &conn,
        &fx.anchor_dir,
        &req,
        RecoveryArm::Signing(k_new.private.as_ref().expect("priv")),
    )
    .expect("preconditions");
    let err = execute_recovery_rebind_with_fault(
        &conn,
        checked,
        RecoveryFaultPoint::RestoreFunnelFailure,
    )
    .expect_err("restore_post_recovery_funnel error must propagate");
    let err_msg = format!("{err:#}");
    assert!(
        err_msg.contains("injected fault: RestoreFunnelFailure")
            && err_msg.contains(crate::storage::row_attest::sqlite::REFUSE_FUNNEL_POISONED),
        "expected RestoreFunnelFailure + REFUSE_FUNNEL_POISONED, got: {err_msg}"
    );
    // #10141 F2: DB commit was durable, so disk anchor swap MUST have completed
    // (K_new installed on disk, no DB/disk divergence) AND conn must be poisoned.
    let disk_key = keypair::load(&fx.agent, &fx.anchor_dir).expect("load active key");
    assert_eq!(disk_key.public_base64(), k_new.public_base64());
    let now = Utc::now().to_rfc3339();
    let probe = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "recovery-fault".to_string(),
        title: "probe-poisoned-after-restore-fail".to_string(),
        content: "must be refused".to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    };
    let write_err = db::insert(&conn, &probe).expect_err("poisoned conn must refuse write");
    assert!(
        format!("{write_err:#}")
            .contains(crate::storage::row_attest::sqlite::REFUSE_FUNNEL_POISONED),
        "expected REFUSE_FUNNEL_POISONED, got: {write_err:#}"
    );

    // Also pin `merge_commit_and_restore` when BOTH commit and restore fail.
    let both = merge_commit_and_restore(
        Err(anyhow::anyhow!("commit failed")),
        Err(anyhow::anyhow!("restore failed")),
    )
    .expect_err("both errors must surface");
    let msg = format!("{both:#}");
    assert!(msg.contains("commit failed"), "{msg}");
    assert!(msg.contains("restore failed"), "{msg}");
}
