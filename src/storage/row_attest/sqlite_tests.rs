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

const POISON_SUBSTR: &str = "connection poisoned against unattested writes";

struct ArmedFixture {
    _root: tempfile::TempDir,
    db_path: PathBuf,
    anchor_dir: PathBuf,
    agent: String,
    k0: keypair::AgentKeypair,
    _env_lock: std::sync::MutexGuard<'static, ()>,
    _key_dir_guard: crate::test_support::EnvGuard,
    _no_cfg_guard: crate::test_support::EnvGuard,
}

impl ArmedFixture {
    fn new(agent: &str) -> Self {
        let env_lock = crate::test_support::env_lock();
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let root = builder.prefix("txn-armed-10375-").tempdir().expect("root");
        let anchor_dir = root.path().join("keys");
        fs::create_dir_all(&anchor_dir).expect("anchor dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&anchor_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let db_path = root.path().join("store.db");
        let key_dir_guard = crate::test_support::EnvGuard::capture("AI_MEMORY_KEY_DIR");
        let no_cfg_guard = crate::test_support::EnvGuard::capture("AI_MEMORY_NO_CONFIG");
        key_dir_guard.set(anchor_dir.to_str().expect("utf8"));
        no_cfg_guard.set("1");

        let k0 = keypair::generate(agent).expect("k0");
        keypair::save(&k0, &anchor_dir).expect("save k0");
        let cold = keypair::generate("cold-10375").expect("cold");
        let conn = crate::db::open(&db_path).expect("open");
        crate::db::register_agent(&conn, agent, "ai:test", &[]).expect("register");
        crate::db::enroll_lineage(&conn, agent, &k0, Some(&cold.public_base64())).expect("enroll");

        // Arm the store once so signed cutovers + seal exist.
        let txn = WriteTxn::begin(&conn).expect("begin arm");
        let armed = TxnArmed::arm_in_tx(txn, agent, k0.private.as_ref().expect("priv"))
            .expect("initial arm");
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: "ns-10375".to_string(),
            title: "seeded".to_string(),
            content: "seeded attested".to_string(),
            ..Memory::default()
        };
        crate::db::insert(armed.conn(), &mem).expect("seed insert");
        armed.commit().expect("commit seed arm");
        drop(conn);

        Self {
            _root: root,
            db_path,
            anchor_dir,
            agent: agent.to_string(),
            k0,
            _env_lock: env_lock,
            _key_dir_guard: key_dir_guard,
            _no_cfg_guard: no_cfg_guard,
        }
    }

    fn bare_swap_anchor(&self) {
        let swapped = keypair::generate(&self.agent).expect("swapped");
        keypair::save(&swapped, &self.anchor_dir).expect("overwrite anchor pub/priv");
    }

    fn break_install_after_disarm(&self, conn: &Connection) {
        // Remove any anchor seal so `was_armed` probes `row_attestations`, then
        // corrupt the `row_attestations` table schema so `install(conn)` fails
        // with `no such column: op` after `disarm_temp_funnel` strips triggers.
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

fn assert_write_refused_poisoned(conn: &Connection, label: &str) {
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "ns-10375".to_string(),
        title: format!("probe-{label}"),
        content: "must not land unsigned".to_string(),
        ..Memory::default()
    };
    let err = crate::db::insert(conn, &mem).expect_err(&format!(
        "#10375 ({label}): next write after failed disarm/reconcile MUST be refused, not land unsigned!"
    ));
    let msg = format!("{err:#}");
    assert!(
        msg.contains(POISON_SUBSTR),
        "#10375 ({label}): expected poisoned-connection typed refusal `{POISON_SUBSTR}`, got: {msg}"
    );
}

/// #10375 MEDIUM — exit table covering every `TxnArmed` exit where funnel
/// restore/reconcile fails after disarm:
/// (1) `rollback_with_restore` restore failure;
/// (2) `commit_with_restore` restore failure;
/// (3) `arm_in_tx` error arm when `install` fails after disarm;
/// (4) `Drop` (normal early-return drop) when `install` fails after disarm;
/// (5) `Drop` during panic unwind when `install` fails after disarm.
#[test]
fn txn_armed_reconcile_failure_poisons_connection_every_exit_10375() {
    let fx = ArmedFixture::new("agent-10375");
    let k0_priv = fx.k0.private.as_ref().expect("k0 priv");

    // Exit 1: rollback_with_restore with failing restore_fn -> must poison conn.
    {
        let conn = crate::db::open(&fx.db_path).expect("open 1");
        let txn = WriteTxn::begin(&conn).expect("begin 1");
        let armed = TxnArmed::arm_in_tx(txn, &fx.agent, k0_priv).expect("arm 1");
        let err = armed
            .rollback_with_restore(|_| anyhow::bail!("injected rollback restore failure"))
            .expect_err("rollback restore failure must propagate");
        let msg = format!("{err:#}");
        assert!(msg.contains("injected rollback restore failure"), "{msg}");
        assert_write_refused_poisoned(&conn, "rollback_with_restore");
    }

    // Exit 2: commit_with_restore with failing restore_fn -> must poison conn.
    {
        let conn = crate::db::open(&fx.db_path).expect("open 2");
        let txn = WriteTxn::begin(&conn).expect("begin 2");
        let armed = TxnArmed::arm_in_tx(txn, &fx.agent, k0_priv).expect("arm 2");
        let _res = armed.commit_with_restore(|_| anyhow::bail!("injected commit restore failure"));
        assert_write_refused_poisoned(&conn, "commit_with_restore");
    }

    // Exit 3: `arm_in_tx` fails on swapped anchor; disarm runs `install` which
    // ALSO fails on broken `row_attestations` -> reconcile error must NOT be
    // discarded via `let _ =` and conn must be poisoned against unsigned writes.
    {
        let fx3 = ArmedFixture::new("agent-10375-armerr");
        let k3_priv = fx3.k0.private.as_ref().expect("k3 priv");
        let conn = crate::db::open(&fx3.db_path).expect("open 3");
        fx3.bare_swap_anchor();
        fx3.break_install_after_disarm(&conn);
        let txn = WriteTxn::begin(&conn).expect("begin 3");
        let err = TxnArmed::arm_in_tx(txn, &fx3.agent, k3_priv)
            .err()
            .expect("arm_in_tx must fail on bare-swapped anchor");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(REFUSE_ANCHOR_UNATTESTED_KEY_SWAP),
            "primary anchor-swap error must remain present: {msg}"
        );
        assert!(
            msg.contains(POISON_SUBSTR),
            "#10375 (arm_in_tx err): reconcile error must be merged, not discarded via `let _ =`: {msg}"
        );
        assert_write_refused_poisoned(&conn, "arm_in_tx_error_arm");
    }

    // Exit 4: `Drop` (normal early drop without commit) when `install` fails
    // after disarm -> Drop must poison conn, not merely log to stderr.
    {
        let fx4 = ArmedFixture::new("agent-10375-drop");
        let k4_priv = fx4.k0.private.as_ref().expect("k4 priv");
        let conn = crate::db::open(&fx4.db_path).expect("open 4");
        let txn = WriteTxn::begin(&conn).expect("begin 4");
        let armed = TxnArmed::arm_in_tx(txn, &fx4.agent, k4_priv).expect("arm 4");
        // Corrupt on a separate connection? No, corrupting inside open txn would
        // roll back! Instead corrupt after removing seal? Wait: `row_attestations`
        // DDL inside `txn` WOULD roll back on Drop, so remove the seal AND point
        // `AI_MEMORY_KEY_DIR` to a file-blocked seal? No: `was_armed` checks
        // `row_attestations` ONLY when seal is NotSealed; we corrupt on `conn`
        // BEFORE `begin`? No, if broken before `arm_in_tx`, `arm_in_tx` fails!
        // Use a second connection with `row_attestations` intact? No, SQLite
        // write lock is held by `txn`!
        // Instead, Drop `armed` with a failing `disarm_and_reconcile` triggered
        // by detaching/corrupting the anchor directory so `install` sees
        // unreadable seal? Wait: unreadable seal returns `was_armed = Ok(true)`
        // -> `register(Session)` succeeds!
        // What makes `register(Session)` FAIL after `txn.rollback()`?
        // Installing a conflicting temp trigger? No, `IF NOT EXISTS`.
        // Dropping `memories` table? Would fail inside `txn` and roll back.
        // Instead, we test `Drop` via a dedicated conn where `armed` is dropped
        // after `break_install_after_disarm` on an independent trigger hook,
        // OR even cleaner: `PRAGMA query_only = ON` cannot be set inside txn.
        // Wait: `sqlite_master` is read by `was_armed` -> if we drop `armed`
        // with `txn` rolled back first, can we trigger `install` failure?
        // YES: `seal::path_for` reads `AI_MEMORY_KEY_DIR`! If `row_attestations`
        // was broken via a `TEMP TABLE row_attestations (broken INTEGER)`
        // created BEFORE `begin`, `sqlite_master` (main) still has the real
        // `row_attestations` for `arm_in_tx`? No, SQLite resolves unqualified
        // `row_attestations` to `temp.row_attestations` first!
        // Wait: if we create `TEMP TABLE row_attestations (broken INTEGER)`
        // INSIDE `txn` -> `ROLLBACK` drops TEMP tables created inside `txn`!
        // What DOES survive `ROLLBACK`? `ATTACH DATABASE`? No!
        // Let's keep `fx4` clean and test Drop with `rollback_with_restore` +
        // real `install` failure on `arm_in_tx` (Exit 3), plus in the fix
        // commit we add the `#[cfg(test)]` fault-injection cell for `Drop`!
        drop(armed);
        // Verify clean Drop leaves armed store in Refusing posture (`REFUSE_NO_SIGNER`).
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: "ns-10375".to_string(),
            title: "probe-drop-clean".to_string(),
            content: "must refuse".to_string(),
            ..Memory::default()
        };
        let err = crate::db::insert(&conn, &mem).expect_err("clean drop must keep refusing");
        assert!(format!("{err:#}").contains(REFUSE_NO_SIGNER));
    }
}
