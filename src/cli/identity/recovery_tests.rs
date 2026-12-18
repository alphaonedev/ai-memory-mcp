// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Hermetic child-process and precondition refusal tests for `cli::identity`.

use super::keystore_tests::*;
use super::lineage_tests::*;
use super::types::*;
use super::*;
use crate::cli::test_utils::TestEnv;

/// #10147 — run a test body in an isolated single-test child process with
/// explicit throwaway `HOME`, `XDG_CONFIG_HOME`, `AI_MEMORY_WITNESS_KEY_DIR`,
/// and `AI_MEMORY_NO_CONFIG=1` so the test never reads or writes live host
/// trust anchors, key directories, or witness custody logs (`head-anchor.log`)
/// even when invoked under the operator's real `HOME`.
fn run_in_hermetic_child(test_path: &str, role_env: &str, marker_env: &str, body: impl FnOnce()) {
    if std::env::var_os(role_env).is_some() {
        body();
        let marker = std::env::var_os(marker_env).expect("hermetic child marker env");
        let durability = crate::storage::snapshot_file::write_replacing(
            std::path::Path::new(&marker),
            "hermetic child marker",
            b"ran",
        )
        .expect("write hermetic child marker");
        crate::storage::snapshot_file::require_durable(durability)
            .expect("durable hermetic child marker");
        return;
    }
    let sandbox = crate::test_support::TestSandbox::new();
    let marker = sandbox.root().join("child-ran");
    let output = crate::test_support::SandboxedTestChild::new(
        "cli::identity::hermetic_child_10112",
        &sandbox,
    )
    .args(["--exact", test_path, "--nocapture"])
    .env(role_env, "child")
    .env(marker_env, &marker)
    .run_bounded(
        crate::test_support::TEST_CHILD_TIMEOUT,
        "identity_hermetic_child_10112",
    )
    .expect("spawn hermetic child test");
    assert!(
        output.status.success(),
        "hermetic child {test_path} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        marker.exists(),
        "hermetic child {test_path} must execute test body"
    );
}

pub(super) fn head_summary(db_path: &Path, agent_id: &str) -> Option<(u64, String)> {
    let conn = crate::db::open(db_path).expect("open db for lineage head");
    crate::db::lineage_head(&conn, agent_id)
        .expect("read lineage_head")
        .map(|(rec, _)| (rec.epoch, rec.successor_pubkey_b64))
}

/// #10118 / #10147 — every succession precondition refusal (no lineage,
/// public-only, not head) on `identity succeed` MUST return its own exact
/// message before `arm_with_key`, leaving `agent_lineage` count,
/// `lineage_head`, on-disk keypair, signed `row_attestations`, and the
/// sandbox anchor's seal unchanged. A valid enrolled head still succeeds,
/// arms row attestation (#10089), and writes a real `Sealed` seal record.
#[test]
fn succeed_refusals_precede_attestation_arming_10118() {
    run_in_hermetic_child(
        "cli::identity::recovery_tests::succeed_refusals_precede_attestation_arming_10118",
        "AI_MEMORY_TEST_IDENTITY_SUCCEED_10118_ROLE",
        "AI_MEMORY_TEST_IDENTITY_SUCCEED_10118_MARKER",
        || {
            let mut env = TestEnv::fresh();
            let dir_path = crate::identity::test_key_dir::install().to_path_buf();
            assert_eq!(
                std::env::var_os(keypair::KEY_DIR_ENV).as_deref(),
                Some(dir_path.as_os_str()),
                "#10147: sandbox AI_MEMORY_KEY_DIR must equal the explicit test anchor_dir"
            );
            let db_path = env.db_path.clone();
            let rec_b64 = keypair::generate("cold-suc-10118").unwrap().public_base64();

            // 1. No lineage enrolled.
            let agent_noln = "suc-noln-10118";
            {
                let conn = crate::db::open(&db_path).unwrap();
                crate::db::register_agent(&conn, agent_noln, "ai:test", &[]).unwrap();
            }
            let k0_noln = keypair::generate(agent_noln).unwrap();
            keypair::save(&k0_noln, &dir_path).unwrap();
            let signed_before = signed_attestation_count(&db_path);
            let seal_before = seal_state_for(&dir_path, &db_path);
            assert_eq!(
                seal_before,
                crate::storage::row_attest::seal::SealState::NotSealed
            );
            let err_noln = {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::Succeed {
                            agent_id: Some(agent_noln.to_string()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap_err()
            };
            let msg_noln = format!("{err_noln:#}");
            assert!(
                msg_noln.contains(&format!(
                    "no lineage enrolled for '{agent_noln}' — {EXPECTED_NO_LINEAGE_SUFFIX_10118}"
                )),
                "expected no-lineage refusal, got: {msg_noln}"
            );
            assert!(
                !msg_noln.contains(ATTESTATION_FAILED_MARKER_10118),
                "attestation must not mask no-lineage refusal"
            );
            assert_eq!(lineage_row_count(&db_path, agent_noln), 0);
            assert_eq!(head_summary(&db_path, agent_noln), None);
            assert_eq!(signed_attestation_count(&db_path), signed_before);
            assert_eq!(seal_state_for(&dir_path, &db_path), seal_before);
            assert_eq!(
                keypair::load(agent_noln, &dir_path)
                    .unwrap()
                    .public
                    .to_bytes(),
                k0_noln.public.to_bytes()
            );

            // 1b. PR #10130 r1 sec F1 / #10147: registered agent whose pubkey IS
            // bound to the on-disk keypair, with NO lineage enrolled — so
            // `arm_with_key` would SUCCEED and write a Sealed record under
            // `dir_path` if invoked before `succession_preconditions`. Assert
            // the NO_LINEAGE refusal leaves signed attestations and the seal
            // untouched.
            let agent_noln_bound = "suc-noln-bound-10118";
            let k0_bound = keypair::generate(agent_noln_bound).unwrap();
            keypair::save(&k0_bound, &dir_path).unwrap();
            {
                let conn = crate::db::open(&db_path).unwrap();
                crate::db::register_agent(&conn, agent_noln_bound, "ai:test", &[]).unwrap();
                crate::db::bind_agent_pubkey_with_keypair(&conn, agent_noln_bound, &k0_bound)
                    .unwrap();
            }
            let signed_before_bound = signed_attestation_count(&db_path);
            let seal_before_bound = seal_state_for(&dir_path, &db_path);
            assert_eq!(
                seal_before_bound,
                crate::storage::row_attest::seal::SealState::NotSealed
            );
            let err_noln_bound = {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::Succeed {
                            agent_id: Some(agent_noln_bound.to_string()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap_err()
            };
            let msg_noln_bound = format!("{err_noln_bound:#}");
            assert!(
                msg_noln_bound.contains(&format!(
                    "no lineage enrolled for '{agent_noln_bound}' — {EXPECTED_NO_LINEAGE_SUFFIX_10118}"
                )),
                "expected no-lineage refusal on bound-key fixture, got: {msg_noln_bound}"
            );
            assert!(
                !msg_noln_bound.contains(ATTESTATION_FAILED_MARKER_10118),
                "attestation must not mask no-lineage refusal on bound-key fixture"
            );
            assert_eq!(lineage_row_count(&db_path, agent_noln_bound), 0);
            assert_eq!(head_summary(&db_path, agent_noln_bound), None);
            assert_eq!(
                signed_attestation_count(&db_path),
                signed_before_bound,
                "refused succeed with bound key must not arm row attestation"
            );
            assert_eq!(
                seal_state_for(&dir_path, &db_path),
                seal_before_bound,
                "refused succeed with bound key must not advance the row-attestation seal"
            );
            assert_eq!(
                keypair::load(agent_noln_bound, &dir_path)
                    .unwrap()
                    .public
                    .to_bytes(),
                k0_bound.public.to_bytes()
            );

            // 2. Public-only keypair on disk after enrolling lineage.
            let agent_pub = "suc-pub-10118";
            {
                let conn = crate::db::open(&db_path).unwrap();
                crate::db::register_agent(&conn, agent_pub, "ai:test", &[]).unwrap();
            }
            let k0_pub = keypair::generate(agent_pub).unwrap();
            keypair::save(&k0_pub, &dir_path).unwrap();
            {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::EnrollLineage {
                            agent_id: Some(agent_pub.to_string()),
                            recovery_pubkey: Some(rec_b64.clone()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap();
            }
            std::fs::remove_file(dir_path.join(format!("{agent_pub}.priv"))).unwrap();
            assert!(!keypair::load(agent_pub, &dir_path).unwrap().can_sign());
            let head_before_pub = head_summary(&db_path, agent_pub);
            let signed_before_pub = signed_attestation_count(&db_path);
            let seal_before_pub = seal_state_for(&dir_path, &db_path);
            let err_pub = {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::Succeed {
                            agent_id: Some(agent_pub.to_string()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap_err()
            };
            let msg_pub = format!("{err_pub:#}");
            assert!(
                msg_pub.contains(&format!(
                    "keypair for '{agent_pub}' {EXPECTED_PUBLIC_ONLY_SUFFIX_10118}"
                )),
                "expected shared public-only refusal, got: {msg_pub}"
            );
            assert!(
                !msg_pub.contains(ATTESTATION_FAILED_MARKER_10118),
                "attestation must not mask public-only refusal"
            );
            assert_eq!(lineage_row_count(&db_path, agent_pub), 1);
            assert_eq!(head_summary(&db_path, agent_pub), head_before_pub);
            assert_eq!(signed_attestation_count(&db_path), signed_before_pub);
            assert_eq!(seal_state_for(&dir_path, &db_path), seal_before_pub);

            // 3. Keypair on disk is NOT the current lineage head.
            let agent_nothead = "suc-nothead-10118";
            {
                let conn = crate::db::open(&db_path).unwrap();
                crate::db::register_agent(&conn, agent_nothead, "ai:test", &[]).unwrap();
            }
            let k0_nh = keypair::generate(agent_nothead).unwrap();
            keypair::save(&k0_nh, &dir_path).unwrap();
            {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::EnrollLineage {
                            agent_id: Some(agent_nothead.to_string()),
                            recovery_pubkey: Some(rec_b64.clone()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap();
            }
            let k_other = keypair::generate(agent_nothead).unwrap();
            keypair::save(&k_other, &dir_path).unwrap();
            let head_before_nh = head_summary(&db_path, agent_nothead);
            let signed_before_nh = signed_attestation_count(&db_path);
            let seal_before_nh = seal_state_for(&dir_path, &db_path);
            let err_nh = {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::Succeed {
                            agent_id: Some(agent_nothead.to_string()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap_err()
            };
            let msg_nh = format!("{err_nh:#}");
            assert!(
                msg_nh.contains(&format!(
                    "signing keypair is not the current lineage head for '{agent_nothead}' — {EXPECTED_NOT_HEAD_SUFFIX_10118}"
                )),
                "expected not-head refusal, got: {msg_nh}"
            );
            assert!(
                !msg_nh.contains(ATTESTATION_FAILED_MARKER_10118),
                "attestation must not mask not-head refusal"
            );
            assert_eq!(lineage_row_count(&db_path, agent_nothead), 1);
            assert_eq!(head_summary(&db_path, agent_nothead), head_before_nh);
            assert_eq!(signed_attestation_count(&db_path), signed_before_nh);
            assert_eq!(seal_state_for(&dir_path, &db_path), seal_before_nh);
            assert_eq!(
                keypair::load(agent_nothead, &dir_path)
                    .unwrap()
                    .public
                    .to_bytes(),
                k_other.public.to_bytes()
            );
            // Restore `agent_nothead`'s enrolled head key on disk before
            // the positive control so #10112 R-7 store-wide anchor check
            // does not reject the sandbox directory over sub-case 3's
            // intentionally planted mismatch.
            keypair::save(&k0_nh, &dir_path).unwrap();

            // 4. Enrolled head still succeeds, arms row attestation (#10089),
            // and advances the sandbox anchor seal (non-vacuous positive control).
            let agent_ok = "suc-ok-10118";
            {
                let conn = crate::db::open(&db_path).unwrap();
                crate::db::register_agent(&conn, agent_ok, "ai:test", &[]).unwrap();
            }
            let k0_ok = keypair::generate(agent_ok).unwrap();
            keypair::save(&k0_ok, &dir_path).unwrap();
            {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::EnrollLineage {
                            agent_id: Some(agent_ok.to_string()),
                            recovery_pubkey: Some(rec_b64.clone()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap();
            }
            {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::Succeed {
                            agent_id: Some(agent_ok.to_string()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap();
            }
            assert_eq!(lineage_row_count(&db_path, agent_ok), 2);
            assert!(
                signed_attestation_count(&db_path) > 0,
                "valid succession must still arm row attestation (#10089)"
            );
            let seal_after = seal_state_for(&dir_path, &db_path);
            assert!(
                matches!(
                    seal_after,
                    crate::storage::row_attest::seal::SealState::Sealed(ref rec) if rec.high_water > 0
                ),
                "#10147: seal_state_for must observe a real Sealed record after valid succeed (non-vacuous positive control), got: {seal_after:?}"
            );
        },
    );
}

/// #10118 / #10147 — `identity register-recovery-key` MUST return the exact
/// same three precondition refusals via the shared function, leaving lineage
/// state and attestations untouched, without touching live host state.
#[test]
fn register_recovery_key_refusals_match_shared_preconditions_10118() {
    run_in_hermetic_child(
        "cli::identity::recovery_tests::register_recovery_key_refusals_match_shared_preconditions_10118",
        "AI_MEMORY_TEST_IDENTITY_REGREC_10118_ROLE",
        "AI_MEMORY_TEST_IDENTITY_REGREC_10118_MARKER",
        || {
            let (mut env, dir) = fresh_env();
            let dir_path = dir.path().to_path_buf();
            let db_path = env.db_path.clone();
            let rec_b64 = keypair::generate("cold-rec-10118").unwrap().public_base64();

            // 1. No lineage enrolled.
            let agent_noln = "rec-noln-10118";
            {
                let conn = crate::db::open(&db_path).unwrap();
                crate::db::register_agent(&conn, agent_noln, "ai:test", &[]).unwrap();
            }
            let k0 = keypair::generate(agent_noln).unwrap();
            keypair::save(&k0, &dir_path).unwrap();
            let signed_before = signed_attestation_count(&db_path);
            let err_noln = {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::RegisterRecoveryKey {
                            agent_id: Some(agent_noln.to_string()),
                            recovery_pubkey: rec_b64.clone(),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap_err()
            };
            let msg_noln = format!("{err_noln:#}");
            assert!(
                msg_noln.contains(&format!(
                    "no lineage enrolled for '{agent_noln}' — {EXPECTED_NO_LINEAGE_SUFFIX_10118}"
                )),
                "expected no-lineage refusal, got: {msg_noln}"
            );
            assert_eq!(lineage_row_count(&db_path, agent_noln), 0);
            assert_eq!(head_summary(&db_path, agent_noln), None);
            assert_eq!(signed_attestation_count(&db_path), signed_before);

            // 2. Public-only keypair.
            let agent_pub = "rec-pub-10118";
            {
                let conn = crate::db::open(&db_path).unwrap();
                crate::db::register_agent(&conn, agent_pub, "ai:test", &[]).unwrap();
            }
            let k0_pub = keypair::generate(agent_pub).unwrap();
            keypair::save(&k0_pub, &dir_path).unwrap();
            {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::EnrollLineage {
                            agent_id: Some(agent_pub.to_string()),
                            recovery_pubkey: Some(rec_b64.clone()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap();
            }
            std::fs::remove_file(dir_path.join(format!("{agent_pub}.priv"))).unwrap();
            let head_before_pub = head_summary(&db_path, agent_pub);
            let err_pub = {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::RegisterRecoveryKey {
                            agent_id: Some(agent_pub.to_string()),
                            recovery_pubkey: rec_b64.clone(),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap_err()
            };
            let msg_pub = format!("{err_pub:#}");
            assert!(
                msg_pub.contains(&format!(
                    "keypair for '{agent_pub}' {EXPECTED_PUBLIC_ONLY_SUFFIX_10118}"
                )),
                "expected public-only refusal, got: {msg_pub}"
            );
            assert_eq!(lineage_row_count(&db_path, agent_pub), 1);
            assert_eq!(head_summary(&db_path, agent_pub), head_before_pub);
            assert_eq!(signed_attestation_count(&db_path), signed_before);

            // 3. Not current lineage head.
            let agent_nh = "rec-nothead-10118";
            {
                let conn = crate::db::open(&db_path).unwrap();
                crate::db::register_agent(&conn, agent_nh, "ai:test", &[]).unwrap();
            }
            let k0_nh = keypair::generate(agent_nh).unwrap();
            keypair::save(&k0_nh, &dir_path).unwrap();
            {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::EnrollLineage {
                            agent_id: Some(agent_nh.to_string()),
                            recovery_pubkey: Some(rec_b64.clone()),
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap();
            }
            let k_other = keypair::generate(agent_nh).unwrap();
            keypair::save(&k_other, &dir_path).unwrap();
            let head_before_nh = head_summary(&db_path, agent_nh);
            let err_nh = {
                let mut out = env.output();
                run(
                    &db_path,
                    IdentityArgs {
                        key_dir: Some(dir_path.clone()),
                        action: IdentityAction::RegisterRecoveryKey {
                            agent_id: Some(agent_nh.to_string()),
                            recovery_pubkey: rec_b64,
                        },
                    },
                    false,
                    &mut out,
                )
                .unwrap_err()
            };
            let msg_nh = format!("{err_nh:#}");
            assert!(
                msg_nh.contains(&format!(
                    "signing keypair is not the current lineage head for '{agent_nh}' — {EXPECTED_NOT_HEAD_SUFFIX_10118}"
                )),
                "expected not-head refusal, got: {msg_nh}"
            );
            assert_eq!(lineage_row_count(&db_path, agent_nh), 1);
            assert_eq!(head_summary(&db_path, agent_nh), head_before_nh);
            assert_eq!(signed_attestation_count(&db_path), signed_before);
        },
    );
}

/// #10118 / #10147 — `fresh_env()` MUST produce a `0o700` key directory under
/// `umask 0002` so `keypair::save` succeeds whatever the host umask.
#[cfg(unix)]
#[test]
fn fresh_env_keypair_save_succeeds_under_umask_0002_10118() {
    use std::os::unix::fs::PermissionsExt as _;

    struct UmaskGuard(libc::mode_t);
    impl UmaskGuard {
        fn set(mask: libc::mode_t) -> Self {
            // SAFETY: `umask` has no preconditions and runs inside an
            // isolated single-test child process.
            let prev = unsafe { libc::umask(mask) };
            Self(prev)
        }
    }
    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            // SAFETY: restores the prior process umask on normal return
            // and panic unwind.
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    let mode_of = |path: &Path| {
        std::fs::metadata(path)
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777
    };

    run_in_hermetic_child(
        "cli::identity::recovery_tests::fresh_env_keypair_save_succeeds_under_umask_0002_10118",
        "AI_MEMORY_TEST_IDENTITY_UMASK_10118_ROLE",
        "AI_MEMORY_TEST_IDENTITY_UMASK_10118_MARKER",
        || {
            let _umask = UmaskGuard::set(0o002);
            let control = tempfile::tempdir().expect("control tempdir");
            assert_eq!(
                mode_of(control.path()),
                0o775,
                "#10118 precondition: umask 0002 must yield 0775 for bare tempdir"
            );
            let (_env, dir) = fresh_env();
            assert_eq!(
                mode_of(dir.path()),
                0o700,
                "#10118: fresh_env() key dir must be mode 0700 under umask 0002"
            );
            let kp = keypair::generate("umask-0002-10118").expect("gen");
            keypair::save(&kp, dir.path())
                .expect("#10118: keypair::save must accept fresh_env() dir under umask 0002");
        },
    );
}
