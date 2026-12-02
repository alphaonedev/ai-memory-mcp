// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10375 / #10141 — exit-table tests proving that every `TxnArmed` exit
//! leaves the connection either armed/reconciled or poisoned with a typed
//! refusal (never silently accepting unattested writes and never discarding a
//! reconcile/restore error).

use super::*;
use crate::identity::keypair;
use crate::models::Memory;
use crate::storage::connection::WriteTxn;
use std::fs;
use std::path::PathBuf;

const CHILD_ROOT_ENV_10375: &str = "AI_MEMORY_TEST_10375_ROOT";
const CHILD_CASE_ENV_10375: &str = "AI_MEMORY_TEST_10375_CASE";

fn spawn_10375_case(case_idx: usize) {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let root = builder.prefix("txn-armed-10375-").tempdir().expect("root");
    let anchor_dir = root.path().join("keys");
    let witness_dir = root.path().join("witness");
    let home_dir = root.path().join("home");
    for d in [&anchor_dir, &witness_dir, &home_dir] {
        fs::create_dir_all(d).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
    }
    let exe = std::env::current_exe().expect("current test binary");
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "storage::row_attest::sqlite::sqlite_tests::txn_armed_reconcile_failure_poisons_connection_every_exit_10375",
            "--nocapture",
        ])
        .env("HOME", &home_dir)
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_KEY_DIR", &anchor_dir)
        .env("AI_MEMORY_WITNESS_KEY_DIR", &witness_dir)
        .env(CHILD_ROOT_ENV_10375, root.path())
        .env(CHILD_CASE_ENV_10375, case_idx.to_string())
        .output()
        .expect("spawn 10375 child");
    assert!(
        out.status.success(),
        "10375 child case {case_idx} failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

struct ArmedFixture {
    db_path: PathBuf,
    anchor_dir: PathBuf,
    agent: String,
    k0: keypair::AgentKeypair,
}

impl ArmedFixture {
    fn from_child_env(agent: &str) -> Self {
        let root = PathBuf::from(std::env::var_os(CHILD_ROOT_ENV_10375).expect("child root"));
        let anchor_dir = root.join("keys");
        let db_path = root.join("store.db");

        let k0 = keypair::generate(agent).expect("k0");
        keypair::save(&k0, &anchor_dir).expect("save k0");
        let cold = keypair::generate("cold-10375").expect("cold");
        let conn = crate::db::open(&db_path).expect("open");
        crate::db::register_agent(&conn, agent, "ai:test", &[]).expect("register");
        crate::db::enroll_lineage(&conn, agent, &k0, Some(&cold.public_base64())).expect("enroll");

        // Arm the store once so signed cutovers + seal exist.
        let txn = WriteTxn::begin(&conn).expect("begin arm");
        let proof = BoundArmProof::verify_in_tx(&txn, agent, k0.private.as_ref().expect("priv"))
            .expect("verify initial proof");
        let armed = TxnArmed::arm_with_bound_proof(txn, proof).expect("initial arm");
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: "ns-10375".to_string(),
            title: "seeded".to_string(),
            content: "seeded attested".to_string(),
            created_at: now.clone(),
            updated_at: now,
            ..Memory::default()
        };
        crate::db::insert(armed.conn(), &mem).expect("seed insert");
        armed
            .commit()
            .expect("commit seed arm")
            .into_result()
            .expect("clean commit");
        drop(conn);

        Self {
            db_path,
            anchor_dir,
            agent: agent.to_string(),
            k0,
        }
    }

    fn bare_swap_anchor(&self) {
        let swapped = keypair::generate(&self.agent).expect("swapped");
        keypair::save(&swapped, &self.anchor_dir).expect("overwrite anchor pub/priv");
    }

    fn break_install_after_disarm(&self, conn: &Connection) {
        let anchor = crate::storage::row_attest::anchor::TrustAnchor::load_dir(&self.anchor_dir);
        if let Some(seal_path) = seal::path_for(&anchor, Some(&self.db_path)) {
            let _ = fs::remove_file(seal_path);
        }
        conn.execute_batch(
            "DROP TABLE IF EXISTS row_attestations;
             CREATE TABLE row_attestations (broken_col INTEGER);",
        )
        .expect("corrupt row_attestations schema to force install() error");
    }
}

fn arm_verified<'c>(
    txn: WriteTxn<'c>,
    agent: &str,
    signing: &ed25519_dalek::SigningKey,
) -> Result<TxnArmed<'c>> {
    let proof = BoundArmProof::verify_in_tx(&txn, agent, signing)?;
    TxnArmed::arm_with_bound_proof(txn, proof)
}

fn assert_write_refused_poisoned(conn: &Connection, label: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "ns-10375".to_string(),
        title: format!("probe-{label}"),
        content: "must not land unsigned".to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    };
    let err = crate::db::insert(conn, &mem).expect_err(&format!(
        "#10375 ({label}): next write after failed disarm/reconcile MUST be refused, not land unsigned!"
    ));
    let msg = format!("{err:#}");
    assert!(
        msg.contains(REFUSE_FUNNEL_POISONED),
        "#10375 ({label}): expected poisoned-connection typed refusal `{REFUSE_FUNNEL_POISONED}`, got: {msg}"
    );
}

/// #10375 MEDIUM — full exit table covering EVERY `TxnArmed` exit where funnel
/// disarm or restore fails:
/// (1) `rollback_with_restore` with failing `restore_fn` -> poisoned;
/// (2) `rollback_with_restore` with failing `disarm_temp_funnel` -> `restore_fn`
///     MUST still execute (item 2), both errors merged, conn poisoned;
/// (3) `commit_with_restore` with failing `restore_fn` -> returns typed
///     `Ok(TxnCommitOutcome::CommittedPostCommitFailed { .. })` AND poisons conn;
/// (4) `arm_for_succession` error arm when `install` fails after disarm ->
///     merges both causes (no `let _ =`) AND poisons conn;
/// (5) `arm_for_recovery` error arm when `install` fails after disarm ->
///     merges both causes (no `let _ =`) AND poisons conn;
/// (6) `Drop` (normal early drop) when `install` fails after disarm -> poisons conn;
/// (7) `Drop` during panic unwind when `install` fails after disarm -> rolls
///     back and poisons conn without aborting.
#[test]
fn txn_armed_reconcile_failure_poisons_connection_every_exit_10375() {
    if std::env::var_os(CHILD_ROOT_ENV_10375).is_none() {
        for case_idx in 0..3 {
            spawn_10375_case(case_idx);
        }
        return;
    }
    let case_idx: usize = std::env::var(CHILD_CASE_ENV_10375)
        .expect("case env")
        .parse()
        .expect("case idx");
    if case_idx == 1 {
        let fx4 = ArmedFixture::from_child_env("agent-10375-succerr");
        let conn = crate::db::open(&fx4.db_path).expect("open 4");
        fx4.bare_swap_anchor();
        fx4.break_install_after_disarm(&conn);
        let txn = WriteTxn::begin(&conn).expect("begin 4");
        let checked =
            crate::db::succession_preconditions_in_tx(&txn, &fx4.agent, &fx4.k0).expect("checked");
        let err = TxnArmed::arm_for_succession(txn, &checked)
            .err()
            .expect("arm_for_succession must fail on bare-swapped anchor");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(REFUSE_ANCHOR_UNATTESTED_KEY_SWAP),
            "primary anchor-swap error must remain present: {msg}"
        );
        assert!(
            msg.contains(REFUSE_FUNNEL_POISONED),
            "#10375 (arm_for_succession err): reconcile error must be merged, not discarded: {msg}"
        );
        assert_write_refused_poisoned(&conn, "arm_for_succession_error_arm");
        return;
    }
    if case_idx == 2 {
        let fx5 = ArmedFixture::from_child_env("agent-10375-recerr");
        let k_new = keypair::generate("k-new-10375").expect("k_new");
        let conn = crate::db::open(&fx5.db_path).expect("open 5");
        fx5.bare_swap_anchor();
        fx5.break_install_after_disarm(&conn);
        let txn = WriteTxn::begin(&conn).expect("begin 5");
        let err = TxnArmed::arm_for_recovery(
            txn,
            &fx5.agent,
            k_new.private.as_ref().expect("k_new priv"),
            &fx5.anchor_dir,
            "2026-11-28T18:00:00Z",
        )
        .err()
        .expect("arm_for_recovery must fail on bare-swapped anchor");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(REFUSE_ANCHOR_UNATTESTED_KEY_SWAP),
            "primary anchor-swap error must remain present: {msg}"
        );
        assert!(
            msg.contains(REFUSE_FUNNEL_POISONED),
            "#10375 (arm_for_recovery err): reconcile error must be merged, not discarded: {msg}"
        );
        assert_write_refused_poisoned(&conn, "arm_for_recovery_error_arm");
        return;
    }

    let fx = ArmedFixture::from_child_env("agent-10375");
    let k0_priv = fx.k0.private.as_ref().expect("k0 priv");

    // Exit 1: rollback_with_restore with failing restore_fn -> must poison conn.
    {
        let conn = crate::db::open(&fx.db_path).expect("open 1");
        let txn = WriteTxn::begin(&conn).expect("begin 1");
        let armed = arm_verified(txn, &fx.agent, k0_priv).expect("arm 1");
        let err = armed
            .rollback_with_restore(|_| anyhow::bail!("injected rollback restore failure"))
            .expect_err("rollback restore failure must propagate");
        let msg = format!("{err:#}");
        assert!(msg.contains("injected rollback restore failure"), "{msg}");
        assert!(msg.contains(REFUSE_FUNNEL_POISONED), "{msg}");
        assert_write_refused_poisoned(&conn, "rollback_with_restore_restore_fail");
    }

    // Exit 2 (item 2): rollback_with_restore when disarm_temp_funnel fails ->
    // `restore_fn` MUST STILL RUN and both errors must surface + conn poisoned.
    {
        let conn = crate::db::open(&fx.db_path).expect("open 2");
        let txn = WriteTxn::begin(&conn).expect("begin 2");
        let armed = arm_verified(txn, &fx.agent, k0_priv).expect("arm 2");
        let restore_ran = std::cell::Cell::new(false);
        TEST_INJECT_DISARM_FAILURE.with(|f| f.set(true));
        let err = armed
            .rollback_with_restore(|_| {
                restore_ran.set(true);
                anyhow::bail!("restore also observed failure")
            })
            .expect_err("disarm + restore failure must propagate");
        assert!(
            restore_ran.get(),
            "#10141 item 2: failed disarm MUST NOT skip restore_fn"
        );
        let msg = format!("{err:#}");
        assert!(msg.contains("injected disarm_temp_funnel failure"), "{msg}");
        assert!(msg.contains("restore also observed failure"), "{msg}");
        assert!(msg.contains(REFUSE_FUNNEL_POISONED), "{msg}");
        assert_write_refused_poisoned(&conn, "rollback_with_restore_disarm_fail");
    }

    // Exit 3 (item 3 / F2): commit_with_restore with failing restore_fn ->
    // returns `Ok(TxnCommitOutcome::CommittedPostCommitFailed)` AND poisons conn.
    {
        let conn = crate::db::open(&fx.db_path).expect("open 3");
        let txn = WriteTxn::begin(&conn).expect("begin 3");
        let armed = arm_verified(txn, &fx.agent, k0_priv).expect("arm 3");
        let outcome = armed
            .commit_with_restore(|_| anyhow::bail!("injected commit restore failure"))
            .expect("durable commit must return Ok(TxnCommitOutcome), not Err");
        match outcome {
            TxnCommitOutcome::CommittedPostCommitFailed { error } => {
                let msg = format!("{error:#}");
                assert!(msg.contains("injected commit restore failure"), "{msg}");
                assert!(msg.contains(REFUSE_FUNNEL_POISONED), "{msg}");
            }
            TxnCommitOutcome::Clean => panic!("expected CommittedPostCommitFailed"),
        }
        assert_write_refused_poisoned(&conn, "commit_with_restore");
    }

    // Exit 4 & Exit 5 run in isolated child cases 1 & 2 above.

    // Exit 6: `Drop` (normal early drop without commit) when `install` fails
    // after disarm -> Drop must poison conn, NEVER only log.
    {
        let conn = crate::db::open(&fx.db_path).expect("open 6");
        let txn = WriteTxn::begin(&conn).expect("begin 6");
        let armed = arm_verified(txn, &fx.agent, k0_priv).expect("arm 6");
        TEST_INJECT_RECONCILE_FAILURE.with(|f| f.set(true));
        drop(armed);
        assert!(conn.is_autocommit());
        assert_write_refused_poisoned(&conn, "drop_early_return");
    }

    // Exit 7: `Drop` during panic unwind when `install` fails after disarm ->
    // rolls back and poisons conn without aborting.
    {
        let conn = crate::db::open(&fx.db_path).expect("open 7");
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let txn = WriteTxn::begin(&conn).expect("begin 7");
            let armed = arm_verified(txn, &fx.agent, k0_priv).expect("arm 7");
            TEST_INJECT_RECONCILE_FAILURE.with(|f| f.set(true));
            let _keep = armed;
            panic!("simulated panic unwind with reconcile failure (#10375)");
        }));
        assert!(unwind.is_err());
        assert!(conn.is_autocommit());
        assert_write_refused_poisoned(&conn, "drop_panic_unwind");
    }
}
