// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10110 — `identity import` refusal tests (extracted to `*_tests.rs` for #8950).

use super::tests::{fresh_env, run_nodb};
use super::*;

/// Snapshot every regular file in `dir` as sorted `(name, bytes)` so tests
/// can assert byte-for-byte identity of the entire trust anchor (#10110).
fn snapshot_anchor_dir(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("read key dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = std::fs::read(&path).expect("read anchor file");
            out.insert(name, bytes);
        }
    }
    out
}

const CHILD_ROOT_ENV_10110: &str = "AI_MEMORY_TEST_10110_ROOT";

/// #10110 — importing a DIFFERENT key over a present key MUST be refused
/// (naming `ai-memory identity succeed`), leave the key files, trust
/// anchor, and database byte-identical (with unchanged row counts), and
/// preserve verification of rows signed by the present key.
#[test]
fn import_refuses_different_key_and_preserves_anchor_and_signed_row_10110() {
    let Some(root_os) = std::env::var_os(CHILD_ROOT_ENV_10110) else {
        let root = crate::identity::test_key_dir::private_tempdir();
        let key_dir = root.path().join("keys");
        let witness_dir = root.path().join("witness");
        let home_dir = root.path().join("home");
        let xdg_dir = root.path().join("xdg");
        for d in [&key_dir, &witness_dir, &home_dir, &xdg_dir] {
            std::fs::create_dir_all(d).expect("mkdir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod 0700");
            }
        }
        let exe = std::env::current_exe().expect("current test binary");
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "cli::identity::import_10110_tests::import_refuses_different_key_and_preserves_anchor_and_signed_row_10110",
                "--nocapture",
            ])
            .env("HOME", &home_dir)
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env("AI_MEMORY_NO_CONFIG", "1")
            .env("AI_MEMORY_KEY_DIR", &key_dir)
            .env("AI_MEMORY_WITNESS_KEY_DIR", &witness_dir)
            .env(CHILD_ROOT_ENV_10110, root.path())
            .output()
            .expect("spawn 10110 child");
        assert!(
            out.status.success(),
            "10110 child failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    };
    let _ = root_os;
    let (mut env, _unused_dir) = fresh_env();
    let dir_path =
        std::path::PathBuf::from(std::env::var_os("AI_MEMORY_KEY_DIR").expect("child key dir"));
    let db_path = env.db_path.clone();

    // 1. Generate K0 for `alice`, register her, enroll lineage (binds K0),
    //    and write a row attested under K0.
    {
        let conn = crate::db::open(&db_path).unwrap();
        crate::db::register_agent(&conn, "alice", "ai:test", &[]).unwrap();
    }
    {
        let mut out = env.output();
        run(
            &db_path,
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
    let k0 = keypair::load("alice", &dir_path).unwrap();
    let recovery_b64 = keypair::generate("alice-recovery-10110")
        .unwrap()
        .public_base64();
    {
        let mut out = env.output();
        run(
            &db_path,
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::EnrollLineage {
                    agent_id: Some("alice".to_string()),
                    recovery_pubkey: Some(recovery_b64),
                },
            },
            false,
            &mut out,
        )
        .unwrap();
    }
    {
        let conn = crate::db::open(&db_path).unwrap();
        let txn = crate::storage::connection::WriteTxn::begin(&conn).unwrap();
        let proof = crate::storage::row_attest::sqlite::BoundArmProof::verify_in_tx(
            &txn,
            "alice",
            k0.private.as_ref().unwrap(),
        )
        .expect("verify bound arm proof with K0");
        let armed = crate::storage::row_attest::sqlite::TxnArmed::arm_with_bound_proof(txn, proof)
            .expect("arm connection with K0");
        crate::db::register_agent(armed.txn().conn(), "alice-signed-row-10110", "ai:test", &[])
            .expect("write attested row under K0");
        armed
            .commit()
            .expect("commit armed txn")
            .into_result()
            .expect("seal advance after commit");
        let anchor = crate::storage::row_attest::anchor::TrustAnchor::load_dir(&dir_path);
        let report =
            crate::storage::row_attest::sqlite::verify_sqlite_with(&conn, &anchor).unwrap();
        assert_eq!(
            report.outcome(),
            crate::storage::row_attest::Outcome::Clean,
            "pre-import signed row must verify cleanly: {:?}",
            report.defects
        );
        assert!(
            report.tables["memories"].verified >= 2,
            "expected attested memories rows before import"
        );
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    // 2. Snapshot key files, full anchor directory, DB bytes, and row counts.
    let pub_path = dir_path.join("alice.pub");
    let priv_path = dir_path.join("alice.priv");
    let before_pub = std::fs::read(&pub_path).unwrap();
    let before_priv = std::fs::read(&priv_path).unwrap();
    let before_anchor = snapshot_anchor_dir(&dir_path);
    let before_db_bytes = std::fs::read(&db_path).unwrap();
    let (before_mem_rows, before_attest_rows): (i64, i64) = {
        let conn = crate::db::open(&db_path).unwrap();
        let m: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .unwrap();
        let a: i64 = conn
            .query_row("SELECT COUNT(*) FROM row_attestations", [], |r| r.get(0))
            .unwrap();
        (m, a)
    };

    // 3. Stage a DIFFERENT keypair K1 and attempt both full and pub-only import.
    let k1 = keypair::generate("alice").unwrap();
    assert_ne!(k1.public.to_bytes(), k0.public.to_bytes());
    let staging = tempfile::TempDir::new().unwrap();
    let k1_pub = staging.path().join("k1.pub");
    let k1_priv = staging.path().join("k1.priv");
    std::fs::write(&k1_pub, k1.public.to_bytes()).unwrap();
    std::fs::write(&k1_priv, k1.private.as_ref().unwrap().to_bytes()).unwrap();

    for priv_arg in [Some(k1_priv.clone()), None] {
        let mode = if priv_arg.is_some() {
            "with-priv"
        } else {
            "pub-only"
        };
        let err = match {
            let mut out = env.output();
            run(
                &db_path,
                IdentityArgs {
                    key_dir: Some(dir_path.clone()),
                    action: IdentityAction::Import {
                        agent_id: "alice".to_string(),
                        public: k1_pub.clone(),
                        private: priv_arg,
                    },
                },
                false,
                &mut out,
            )
        } {
            Err(e) => e,
            Ok(()) => panic!(
                "#10110 ({mode}): importing a different key over a present key MUST be refused"
            ),
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains(IMPORT_REFUSED_DIFFERENT_KEY),
            "#10110 ({mode}): refusal must contain IMPORT_REFUSED_DIFFERENT_KEY; got: {msg}"
        );
    }

    // 4. Key files, full trust anchor, DB bytes, and row counts are byte-identical.
    assert_eq!(std::fs::read(&pub_path).unwrap(), before_pub);
    assert_eq!(std::fs::read(&priv_path).unwrap(), before_priv);
    assert_eq!(snapshot_anchor_dir(&dir_path), before_anchor);
    assert_eq!(std::fs::read(&db_path).unwrap(), before_db_bytes);
    {
        let conn = crate::db::open(&db_path).unwrap();
        let after_mem_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .unwrap();
        let after_attest_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM row_attestations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after_mem_rows, before_mem_rows);
        assert_eq!(after_attest_rows, before_attest_rows);

        // 5. The row signed by K0 still verifies cleanly against the anchor.
        let anchor = crate::storage::row_attest::anchor::TrustAnchor::load_dir(&dir_path);
        let report =
            crate::storage::row_attest::sqlite::verify_sqlite_with(&conn, &anchor).unwrap();
        assert_eq!(
            report.outcome(),
            crate::storage::row_attest::Outcome::Clean,
            "#10110: row signed by K0 must still verify after refused import: {:?}",
            report.defects
        );
    }
}

/// #10110 — importing into an empty home succeeds, and re-importing the
/// IDENTICAL key (both full and pub-only) is a true no-op that does not
/// rewrite existing key files on disk.
#[test]
fn import_identical_key_is_noop_and_fresh_empty_home_succeeds_10110() {
    let (mut env, dir) = fresh_env();
    let empty_home = dir.path().join("fresh-home");
    let k0 = keypair::generate("bob-10110").unwrap();
    let staging = tempfile::TempDir::new().unwrap();
    let k0_pub = staging.path().join("k0.pub");
    let k0_priv = staging.path().join("k0.priv");
    std::fs::write(&k0_pub, k0.public.to_bytes()).unwrap();
    std::fs::write(&k0_priv, k0.private.as_ref().unwrap().to_bytes()).unwrap();

    // 1. Fresh import into an empty home succeeds.
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(empty_home.clone()),
                action: IdentityAction::Import {
                    agent_id: "bob-10110".to_string(),
                    public: k0_pub.clone(),
                    private: Some(k0_priv.clone()),
                },
            },
            false,
            &mut out,
        )
        .expect("fresh import into empty home must succeed");
    }
    let loaded = keypair::load("bob-10110", &empty_home).unwrap();
    assert_eq!(loaded.public.to_bytes(), k0.public.to_bytes());
    assert!(loaded.can_sign());

    let pub_path = empty_home.join("bob-10110.pub");
    let priv_path = empty_home.join("bob-10110.priv");
    let before_anchor = snapshot_anchor_dir(&empty_home);
    #[cfg(unix)]
    let (before_pub_ino, before_priv_ino) = {
        use std::os::unix::fs::MetadataExt as _;
        (
            std::fs::metadata(&pub_path).unwrap().ino(),
            std::fs::metadata(&priv_path).unwrap().ino(),
        )
    };

    // 2. Identical re-import (both with --priv and pub-only) is a true no-op.
    for priv_arg in [Some(k0_priv.clone()), None] {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(empty_home.clone()),
                action: IdentityAction::Import {
                    agent_id: "bob-10110".to_string(),
                    public: k0_pub.clone(),
                    private: priv_arg,
                },
            },
            false,
            &mut out,
        )
        .expect("re-importing the identical key must succeed as a no-op");
        assert_eq!(snapshot_anchor_dir(&empty_home), before_anchor);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                std::fs::metadata(&pub_path).unwrap().ino(),
                before_pub_ino,
                "#10110: identical import must be a no-op and not rewrite .pub"
            );
            assert_eq!(
                std::fs::metadata(&priv_path).unwrap().ino(),
                before_priv_ino,
                "#10110: identical import must be a no-op and not rewrite .priv"
            );
        }
    }
}

/// #10110 — fail closed when an existing `.pub` is corrupt/truncated or
/// when an orphaned `.priv` belongs to a different key.
#[test]
fn import_refuses_corrupt_pub_and_different_orphan_priv_10110() {
    let (mut env, dir) = fresh_env();
    let dir_path = dir.path().to_path_buf();
    let k_new = keypair::generate("carol-10110").unwrap();
    let staging = tempfile::TempDir::new().unwrap();
    let k_pub = staging.path().join("c.pub");
    let k_priv = staging.path().join("c.priv");
    std::fs::write(&k_pub, k_new.public.to_bytes()).unwrap();
    std::fs::write(&k_priv, k_new.private.as_ref().unwrap().to_bytes()).unwrap();

    // 1. Corrupt existing `.pub` fails closed without overwriting.
    let bad_pub = dir_path.join("carol-10110.pub");
    std::fs::write(&bad_pub, b"truncated").unwrap();
    {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Import {
                    agent_id: "carol-10110".to_string(),
                    public: k_pub.clone(),
                    private: Some(k_priv.clone()),
                },
            },
            false,
            &mut out,
        )
        .expect_err("#10110: corrupt existing .pub must fail closed");
    }
    assert_eq!(std::fs::read(&bad_pub).unwrap(), b"truncated");
    std::fs::remove_file(&bad_pub).unwrap();

    // 2. Orphan `.priv` of a different key fails closed with IMPORT_REFUSED_DIFFERENT_KEY.
    let k_other = keypair::generate("carol-10110").unwrap();
    let orphan_priv = dir_path.join("carol-10110.priv");
    let other_priv_bytes = k_other.private.as_ref().unwrap().to_bytes();
    std::fs::write(&orphan_priv, other_priv_bytes).unwrap();
    let err = {
        let mut out = env.output();
        run_nodb(
            IdentityArgs {
                key_dir: Some(dir_path.clone()),
                action: IdentityAction::Import {
                    agent_id: "carol-10110".to_string(),
                    public: k_pub,
                    private: Some(k_priv),
                },
            },
            false,
            &mut out,
        )
    }
    .expect_err("#10110: different orphan .priv must be refused");
    assert!(
        format!("{err:#}").contains(IMPORT_REFUSED_DIFFERENT_KEY),
        "got: {err:#}"
    );
    assert_eq!(std::fs::read(&orphan_priv).unwrap(), other_priv_bytes);
    assert!(!bad_pub.exists());
}
