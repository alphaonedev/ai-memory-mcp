// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10141 — WriteTxn-scoped succession arming & race/poison/ratchet tests
//! (extracted to `*_tests.rs` for #8950 & qual_10).

use super::tests::{head_summary, lineage_row_count, seal_state_for, signed_attestation_count};
use super::*;

const CHILD_ROOT_ENV_10141: &str = "AI_MEMORY_TEST_10141_ROOT";

/// Spawn an isolated single-test child process with `AI_MEMORY_KEY_DIR`,
/// `AI_MEMORY_NO_CONFIG=1`, `AI_MEMORY_WITNESS_KEY_DIR`, and `HOME` set via
/// `Command::env` so zero process-global env mutations occur in the lib test
/// binary (`check-test-env-lock.sh` Arm e).
fn run_10141_in_child(test_path: &str, body: impl FnOnce(std::path::PathBuf, std::path::PathBuf)) {
    if let Some(root_os) = std::env::var_os(CHILD_ROOT_ENV_10141) {
        let root = std::path::PathBuf::from(root_os);
        let key_dir =
            std::path::PathBuf::from(std::env::var_os("AI_MEMORY_KEY_DIR").expect("child key dir"));
        let db_path = root.join("store.db");
        body(key_dir, db_path);
        return;
    }
    let root = crate::identity::test_key_dir::private_tempdir();
    let key_dir = root.path().join("keys");
    let witness_dir = root.path().join("witness");
    let home_dir = root.path().join("home");
    for d in [&key_dir, &witness_dir, &home_dir] {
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
        .args(["--exact", test_path, "--nocapture"])
        .env("HOME", &home_dir)
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_KEY_DIR", &key_dir)
        .env("AI_MEMORY_WITNESS_KEY_DIR", &witness_dir)
        .env(CHILD_ROOT_ENV_10141, root.path())
        .output()
        .expect("spawn 10141 child");
    assert!(
        out.status.success(),
        "10141 child {test_path} failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn count_ra10040_temp_triggers(conn: &rusqlite::Connection) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_temp_master \
         WHERE type = 'trigger' AND name LIKE 'ra10040_%'",
        [],
        |r| r.get(0),
    )
    .expect("count ra10040 temp triggers")
}

fn attest_fn_is_registered(conn: &rusqlite::Connection) -> bool {
    let sql = format!("SELECT {}()", crate::storage::row_attest::sqlite::ATTEST_FN);
    match conn.query_row(&sql, [], |_| Ok(())) {
        Ok(()) => true,
        Err(err) => !err.to_string().contains("no such function"),
    }
}

/// #10141 / PR #10207 F3 — allowlist source ratchet over EVERY tracked
/// `.rs` file in the repository (excluding only explicitly documented
/// third-party vendor paths). Any production call to a row-attestation
/// arming entry point, `create_scalar_function` with `ATTEST_FN` or its
/// literal `"ra10040_attest"`, alias/`use ... as` rename of arming symbols,
/// or `ActiveArmed`/`TxnArmed {` struct literal MUST reside in the explicit
/// allowlist below. Tracks `#[cfg(test)]` block brace depth per item and
/// resets per file so production code placed after a `#[cfg(test)] mod`
/// block is never skipped.
const RATCHET_LEFT_OUT_PATHS: &[(&str, &str)] = &[(
    "vendor/",
    "third-party vendored crate (paste proc-macro); no rusqlite or row_attest dependency",
)];

const RATCHET_ALLOWED_ARMING_FILES: &[&str] = &[
    "src/storage/row_attest/sqlite.rs",
    "src/storage/connection.rs",
    "src/identity/session_signer.rs",
    "src/cli/identity.rs",
    "src/storage/recovery_rebind.rs",
];

fn check_arming_allowlist_10141(files: &[(String, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    for (rel_path, content) in files {
        if RATCHET_LEFT_OUT_PATHS
            .iter()
            .any(|(prefix, _reason)| rel_path.starts_with(prefix))
        {
            continue;
        }
        let is_sqlite_impl = rel_path == "src/storage/row_attest/sqlite.rs";
        let is_test_only_file = rel_path.starts_with("tests/")
            || rel_path.ends_with("_tests.rs")
            || rel_path.ends_with("/tests.rs");
        let allowed_in_prod = RATCHET_ALLOWED_ARMING_FILES.contains(&rel_path.as_str());

        let lines: Vec<&str> = content.lines().collect();
        let mut pending_cfg_test = false;
        let mut cfg_test_brace_depth: usize = 0;

        for (idx, raw_line) in lines.iter().enumerate() {
            let code = raw_line.split("//").next().unwrap_or("").trim();
            let in_cfg_test = cfg_test_brace_depth > 0;

            if !in_cfg_test && code.contains("#[cfg(test)]") {
                pending_cfg_test = true;
            }

            let opens = code.chars().filter(|&c| c == '{').count();
            let closes = code.chars().filter(|&c| c == '}').count();
            if pending_cfg_test {
                if opens > 0 {
                    cfg_test_brace_depth = cfg_test_brace_depth
                        .saturating_add(opens)
                        .saturating_sub(closes);
                    pending_cfg_test = false;
                } else if code.ends_with(';') && !code.starts_with("#[") {
                    // Single-statement `#[cfg(test)] mod tests;` or `#[cfg(test)] use ...;`
                    pending_cfg_test = false;
                }
                continue;
            }
            if in_cfg_test {
                cfg_test_brace_depth = cfg_test_brace_depth
                    .saturating_add(opens)
                    .saturating_sub(closes);
                continue;
            }
            if code.is_empty() {
                continue;
            }

            // 1. Direct `create_scalar_function` for ATTEST_FN (constant OR literal)
            //    and `ActiveArmed` / `TxnArmed {` struct construction are allowed
            //    ONLY inside `src/storage/row_attest/sqlite.rs`.
            if !is_sqlite_impl && !is_test_only_file {
                for (form, hit) in [
                    (
                        "create_scalar_function(ATTEST_FN)",
                        code.contains("create_scalar_function") && code.contains("ATTEST_FN"),
                    ),
                    (
                        "create_scalar_function(\"ra10040_attest\")",
                        code.contains("create_scalar_function") && code.contains("ra10040_attest"),
                    ),
                    (
                        "ActiveArmed/TxnArmed literal",
                        code.contains("ActiveArmed") || code.contains("TxnArmed {"),
                    ),
                    (
                        "unproved arm_in_tx / legacy unwrapped arming",
                        code.contains("arm_in_tx(")
                            || code.contains("arm_with_key(")
                            || code.contains("arm_for_recovery_in_tx(")
                            || code.contains("row_attest::sqlite::arm(")
                            || code.contains("row_attest::sqlite::register("),
                    ),
                    (
                        "aliased row_attest::sqlite import",
                        code.contains("row_attest::sqlite") && code.contains(" as "),
                    ),
                ] {
                    if hit {
                        violations.push(format!("{rel_path}:{}: {form}: {code}", idx + 1));
                    }
                }
            }

            // 2. Any call to a production arming funnel entry point outside
            //    the explicit allowlist (including files outside `src/`!).
            if !allowed_in_prod && !is_test_only_file {
                for sym in [
                    "arm_for_succession(",
                    "arm_for_recovery(",
                    "arm_with_bound_proof(",
                    "row_attest::sqlite::install(",
                    "refuse_attested_writes(",
                ] {
                    if code.contains(sym) {
                        violations.push(format!(
                            "{rel_path}:{}: non-allowlisted arming call `{sym}`: {code}",
                            idx + 1
                        ));
                    }
                }
            }
        }
    }
    violations
}

#[test]
fn source_ratchet_no_unwrapped_arming_calls_10141() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let out = std::process::Command::new("git")
        .args(["ls-files", "*.rs"])
        .current_dir(manifest_dir)
        .output()
        .expect("git ls-files *.rs");
    assert!(out.status.success(), "git ls-files *.rs failed");
    let stdout = String::from_utf8(out.stdout).expect("utf8");

    let mut files = Vec::new();
    for rel in stdout.lines().filter(|l| !l.is_empty()) {
        let full = manifest_dir.join(rel);
        if full.is_file() {
            let content = std::fs::read_to_string(&full).expect("read tracked rs file");
            files.push((rel.to_string(), content));
        }
    }
    assert!(
        files.iter().any(|(p, _)| p.starts_with("tests/"))
            && files.iter().any(|(p, _)| p.starts_with("examples/")),
        "ratchet must scan tracked files outside src/ too"
    );

    let violations = check_arming_allowlist_10141(&files);
    assert!(
        violations.is_empty(),
        "source ratchet violations outside TxnArmed allowlist:\n{}",
        violations.join("\n")
    );

    // Per-form red-mutant pins proving each syntactic form is caught:
    let mutant_cases: &[(&str, &str, &str)] = &[
        (
            "literal form",
            "src/handlers/sneaky.rs",
            "fn f(c: &Connection) { let _ = c.create_scalar_function(\"ra10040_attest\", -1, flags, |_| Ok(0)); }",
        ),
        (
            "constant form",
            "src/handlers/sneaky.rs",
            "fn f(c: &Connection) { let _ = c.create_scalar_function(ATTEST_FN, -1, flags, |_| Ok(0)); }",
        ),
        (
            "alias use-as form",
            "src/handlers/sneaky.rs",
            "use crate::storage::row_attest::sqlite::install as sneaky_install;",
        ),
        (
            "code after #[cfg(test)] mod block",
            "src/handlers/sneaky.rs",
            "#[cfg(test)]\nmod tests {\n    fn ok() {}\n}\nfn prod_after_test(c: &Connection) { let _ = row_attest::sqlite::install(c); }",
        ),
        (
            "file outside src/",
            "examples/sneaky_arm.rs",
            "fn main() { let _ = TxnArmed::arm_for_succession(txn, &checked); }",
        ),
    ];
    for (label, path, src) in mutant_cases {
        let hits = check_arming_allowlist_10141(&[(path.to_string(), src.to_string())]);
        assert!(
            !hits.is_empty(),
            "source ratchet mutant ({label}) MUST be caught"
        );
    }
}

/// #10141 — deterministic two-connection race on the `identity succeed`
/// check-arm-append path (no sleeps; `busy_handler` + `Barrier`): when
/// conn A commits K0 -> K1_A while conn B races, conn B MUST receive the
/// exact `SUCCESSION_ERR_NOT_HEAD` refusal, its connection MUST NOT be left
/// armed afterwards (zero `ra10040_*` temp triggers and `ATTEST_FN` not
/// registered), signed attestations and the anchor seal MUST be unchanged,
/// and no extra lineage row may be written.
#[test]
fn succeed_two_conn_race_refuses_not_head_and_leaves_conn_unarmed_10141() {
    run_10141_in_child(
        "cli::identity::succession_txn_10141_tests::succeed_two_conn_race_refuses_not_head_and_leaves_conn_unarmed_10141",
        |dir_a_path, db_path| {
            use std::sync::{Arc, Barrier};

            let agent = "succeed-race-10141";

            let k0 = keypair::generate(agent).unwrap();
            keypair::save(&k0, &dir_a_path).unwrap();
            let cold = keypair::generate("cold-10141").unwrap();
            let conn_a = crate::db::open(&db_path).unwrap();
            crate::db::register_agent(&conn_a, agent, "ai:test", &[]).unwrap();
            crate::db::enroll_lineage(&conn_a, agent, &k0, Some(&cold.public_base64())).unwrap();

            // Separate key dir for process B holding the same K0.
            let dir_b = crate::identity::test_key_dir::private_tempdir();
            keypair::save(&k0, dir_b.path()).unwrap();

            let signed_before = signed_attestation_count(&db_path);
            let seal_before = seal_state_for(&dir_a_path, &db_path);
            assert_eq!(signed_before, 0);
            assert_eq!(
                seal_before,
                crate::storage::row_attest::seal::SealState::NotSealed
            );

            let k1_a = keypair::generate(agent).unwrap();
            let entered_busy = Arc::new(Barrier::new(2));
            let a_committed = Arc::new(Barrier::new(2));
            let conn_b = crate::db::open(&db_path).unwrap();

            conn_a.execute_batch("BEGIN IMMEDIATE").unwrap();

            let dir_b_path = dir_b.path().to_path_buf();
            let entered_busy_b = Arc::clone(&entered_busy);
            let a_committed_b = Arc::clone(&a_committed);

            let handle_b = std::thread::spawn(move || {
                thread_local! {
                    static RACE_BARRIERS: std::cell::RefCell<
                        Option<(Arc<Barrier>, Arc<Barrier>)>,
                    > = const { std::cell::RefCell::new(None) };
                }
                fn race_busy_handler(_retries: i32) -> bool {
                    RACE_BARRIERS.with(|slot| {
                        if let Some((entered, committed)) = slot.borrow_mut().take() {
                            entered.wait();
                            committed.wait();
                        }
                    });
                    true
                }
                RACE_BARRIERS.with(|slot| {
                    *slot.borrow_mut() = Some((entered_busy_b, a_committed_b));
                });
                conn_b.busy_handler(Some(race_busy_handler)).unwrap();

                // Run the real production `succeed_on_conn` path on `conn_b`.
                let res = succeed_on_conn(&conn_b, &dir_b_path, agent).map(|_| ());
                let triggers_after = count_ra10040_temp_triggers(&conn_b);
                let fn_after = attest_fn_is_registered(&conn_b);
                (res, triggers_after, fn_after)
            });

            entered_busy.wait();
            conn_a.execute_batch("ROLLBACK").unwrap();
            let rec_a =
                crate::db::append_succession(&conn_a, agent, &k0, &k1_a.public_base64(), None)
                    .unwrap();
            assert_eq!(rec_a.epoch, 1);
            a_committed.wait();

            let (res_b, triggers_after, fn_after) = handle_b.join().unwrap();
            let err_b = res_b.expect_err("conn_b must lose succession race");
            let msg = format!("{err_b:#}");
            assert!(
                msg.contains(crate::db::SUCCESSION_ERR_NOT_HEAD),
                "conn_b must receive exact SUCCESSION_ERR_NOT_HEAD, got: {msg}"
            );
            assert_eq!(
                triggers_after, 0,
                "conn_b must have zero ra10040 temp triggers after refused succession"
            );
            assert!(
                !fn_after,
                "conn_b must not retain ATTEST_FN registration after refused succession"
            );
            assert_eq!(
                signed_attestation_count(&db_path),
                signed_before,
                "signed attestation count must be unchanged after refused race"
            );
            assert_eq!(
                seal_state_for(&dir_a_path, &db_path),
                seal_before,
                "anchor seal must be unchanged after refused race"
            );
            assert_eq!(lineage_row_count(&db_path, agent), 2);
            assert_eq!(
                head_summary(&db_path, agent),
                Some((1, k1_a.public_base64()))
            );
            assert_eq!(
                keypair::load(agent, dir_b.path())
                    .unwrap()
                    .public
                    .to_bytes(),
                k0.public.to_bytes(),
                "dir_b keypair must remain K0 on refusal"
            );
        },
    );
}

/// #10141 — every early-return, refusal, error, and panic path AFTER
/// `TxnArmed` arms the connection MUST roll back all writes & cutovers,
/// leave the anchor seal untouched, and disarm/reconcile `conn`:
/// (a) unarmed store + injected error after arm -> 0 temp triggers,
///     `ATTEST_FN` absent, 0 signed cutovers, `NotSealed`;
/// (b) already-armed store (no session signer) + injected error after arm
///     -> `Fixed(K_old)` disarmed and restored to `ArmState::Refusing`
///     (subsequent write refused with `REFUSE_NO_SIGNER`);
/// (c) invalid successor/recovery key refusal after arm -> rolled back &
///     disarmed;
/// (d) panic unwind (`catch_unwind`) after arm -> `TxnArmed::Drop` rolls
///     back & disarms cleanly without aborting;
/// (e) `TxnArmed` guard contract (standing order): dropping without commit
///     rolls back & disarms; committing advances seal & strips `Fixed` so
///     a subsequent write without a session signer refuses with
///     `REFUSE_NO_SIGNER`.
#[test]
fn succeed_early_return_error_panic_and_guard_contract_10141() {
    run_10141_in_child(
        "cli::identity::succession_txn_10141_tests::succeed_early_return_error_panic_and_guard_contract_10141",
        |dir_path, db_path| {
            let agent = "early-return-10141";

            let k0 = keypair::generate(agent).unwrap();
            keypair::save(&k0, &dir_path).unwrap();
            let cold = keypair::generate("cold-er-10141").unwrap();
            let conn = crate::db::open(&db_path).unwrap();
            crate::db::register_agent(&conn, agent, "ai:test", &[]).unwrap();
            crate::db::enroll_lineage(&conn, agent, &k0, Some(&cold.public_base64())).unwrap();

            // (a) Unarmed store: injected error after arming inside `succeed_on_conn_with_hook`.
            let err = succeed_on_conn_with_hook(&conn, &dir_path, agent, |tx_conn| {
                // Confirm conn IS armed while inside the open WriteTxn!
                assert!(
                    count_ra10040_temp_triggers(tx_conn) > 0,
                    "triggers must be active inside TxnArmed"
                );
                assert!(attest_fn_is_registered(tx_conn));
                anyhow::bail!("injected early error after arm (#10141)")
            })
            .expect_err("injected error must propagate");
            assert!(
                format!("{err:#}").contains("injected early error after arm"),
                "got: {err:#}"
            );
            assert_eq!(
                count_ra10040_temp_triggers(&conn),
                0,
                "(a) unarmed conn must have 0 temp triggers after error rollback"
            );
            assert!(
                !attest_fn_is_registered(&conn),
                "(a) unarmed conn must not retain ATTEST_FN after error rollback"
            );
            assert_eq!(signed_attestation_count(&db_path), 0);
            assert_eq!(
                seal_state_for(&dir_path, &db_path),
                crate::storage::row_attest::seal::SealState::NotSealed
            );
            assert_eq!(lineage_row_count(&db_path, agent), 1);
            assert_eq!(
                keypair::load(agent, &dir_path).unwrap().public.to_bytes(),
                k0.public.to_bytes()
            );

            // (c) Refusal inside `append_succession_in_tx` (bad successor / bad recovery key)
            // after `TxnArmed::arm_for_succession` armed `conn` — assert exact refusal text.
            for (succ, rec, label, expected_reason) in [
                (
                    "not-valid-base64!!!",
                    None,
                    "invalid successor",
                    "decoding successor pubkey",
                ),
                (
                    &k0.public_base64(),
                    Some("not-valid-rec!!!"),
                    "invalid recovery",
                    "decoding recovery pubkey",
                ),
            ] {
                let txn = crate::storage::connection::WriteTxn::begin(&conn).unwrap();
                let checked = crate::db::succession_preconditions_in_tx(&txn, agent, &k0).unwrap();
                let armed =
                    crate::storage::row_attest::sqlite::TxnArmed::arm_for_succession(txn, &checked)
                        .unwrap();
                let err = crate::db::append_succession_in_tx(armed.txn(), checked, succ, rec)
                    .expect_err(&format!("(c) {label} must refuse"));
                let err_msg = format!("{err:#}");
                assert!(
                    err_msg.contains(expected_reason),
                    "(c) {label} must contain exact refusal `{expected_reason}`, got: {err_msg}"
                );
                drop(armed);
                assert_eq!(
                    count_ra10040_temp_triggers(&conn),
                    0,
                    "(c) {label} drop must remove all temp triggers"
                );
                assert!(
                    !attest_fn_is_registered(&conn),
                    "(c) {label} drop must unregister ATTEST_FN"
                );
                assert_eq!(signed_attestation_count(&db_path), 0);
                assert_eq!(
                    seal_state_for(&dir_path, &db_path),
                    crate::storage::row_attest::seal::SealState::NotSealed
                );
            }

            // (d) Panic unwind after arming inside `succeed_on_conn_with_hook`.
            let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = succeed_on_conn_with_hook(&conn, &dir_path, agent, |_tx_conn| {
                    panic!("simulated panic after TxnArmed (#10141)");
                });
            }));
            assert!(panic_res.is_err(), "(d) panic must unwind");
            assert!(
                conn.is_autocommit(),
                "(d) panic unwind must roll back WriteTxn back to autocommit"
            );
            assert_eq!(
                count_ra10040_temp_triggers(&conn),
                0,
                "(d) panic unwind must remove temp triggers"
            );
            assert!(
                !attest_fn_is_registered(&conn),
                "(d) panic unwind must unregister ATTEST_FN"
            );
            assert_eq!(signed_attestation_count(&db_path), 0);
            assert_eq!(
                seal_state_for(&dir_path, &db_path),
                crate::storage::row_attest::seal::SealState::NotSealed
            );

            // (e) Guard contract: commit arms & advances seal AND strips Fixed(K_old),
            // leaving a no-session-signer connection in `Refusing` posture so a
            // subsequent raw write refuses with `REFUSE_NO_SIGNER` (NOT silently
            // signed by K_old).
            {
                let txn = crate::storage::connection::WriteTxn::begin(&conn).unwrap();
                let proof = crate::storage::row_attest::sqlite::BoundArmProof::verify_in_tx(
                    &txn,
                    agent,
                    k0.private.as_ref().unwrap(),
                )
                .unwrap();
                let armed =
                    crate::storage::row_attest::sqlite::TxnArmed::arm_with_bound_proof(txn, proof)
                        .unwrap();
                armed.commit().unwrap().into_result().unwrap();
            }
            let signed_armed = signed_attestation_count(&db_path);
            assert!(
                signed_armed > 0,
                "(e) committed TxnArmed must sign cutovers"
            );
            assert!(
                matches!(
                    seal_state_for(&dir_path, &db_path),
                    crate::storage::row_attest::seal::SealState::Sealed(_)
                ),
                "(e) committed TxnArmed must advance anchor seal"
            );
            let probe_mem = crate::models::Memory {
                namespace: "probe-10141".to_string(),
                title: "must-refuse-no-signer".to_string(),
                content: "post-commit Fixed binding must be stripped".to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                updated_at: "2026-01-01T00:00:00Z".to_string(),
                ..crate::models::Memory::default()
            };
            let post_commit_err = crate::db::insert(&conn, &probe_mem)
                .expect_err("(e) post-commit conn with no session signer must refuse writes");
            assert!(
                format!("{post_commit_err:#}")
                    .contains(crate::storage::row_attest::sqlite::REFUSE_NO_SIGNER),
                "(e) expected REFUSE_NO_SIGNER (proving Fixed(K_old) was stripped), got: {post_commit_err:#}"
            );

            // (b) Already-armed store + injected error after arming: MUST restore
            // `Refusing` posture (proving `Fixed(K_old)` was disarmed on rollback!).
            let seal_armed = seal_state_for(&dir_path, &db_path);
            let err_armed = succeed_on_conn_with_hook(&conn, &dir_path, agent, |_tx_conn| {
                anyhow::bail!("injected error on already-armed store (#10141)")
            })
            .expect_err("(b) injected error must propagate");
            assert!(format!("{err_armed:#}").contains("injected error on already-armed store"));
            assert_eq!(signed_attestation_count(&db_path), signed_armed);
            assert_eq!(seal_state_for(&dir_path, &db_path), seal_armed);
            assert_eq!(lineage_row_count(&db_path, agent), 1);
            let post_rollback_err = crate::db::insert(&conn, &probe_mem).expect_err(
                "(b) post-rollback armed conn must refuse writes with REFUSE_NO_SIGNER",
            );
            assert!(
                format!("{post_rollback_err:#}")
                    .contains(crate::storage::row_attest::sqlite::REFUSE_NO_SIGNER),
                "(b) Fixed(K_old) leaked across rollback! got: {post_rollback_err:#}"
            );
        },
    );
}

/// #10141 / PR #10207 item 5: when another connection holds `BEGIN IMMEDIATE`
/// and `WriteTxn::begin` times out with `SQLITE_BUSY`/`SQLITE_LOCKED`,
/// `succeed_on_conn` MUST return the named typed refusal
/// (`store write lock is busy`), leave the connection unarmed, and keep
/// the on-disk keypair untouched.
#[test]
fn succeed_busy_begin_returns_typed_refusal_10141() {
    run_10141_in_child(
        "cli::identity::succession_txn_10141_tests::succeed_busy_begin_returns_typed_refusal_10141",
        |dir_a_path, db_path| {
            let agent = "succeed-busy-10141";

            let k0 = keypair::generate(agent).unwrap();
            keypair::save(&k0, &dir_a_path).unwrap();
            let cold = keypair::generate("cold-busy-10141").unwrap();
            let conn_a = crate::db::open(&db_path).unwrap();
            crate::db::register_agent(&conn_a, agent, "ai:test", &[]).unwrap();
            crate::db::enroll_lineage(&conn_a, agent, &k0, Some(&cold.public_base64())).unwrap();

            let conn_b = crate::db::open(&db_path).unwrap();
            conn_b
                .busy_timeout(std::time::Duration::ZERO)
                .expect("zero busy_timeout");
            conn_a.execute_batch("BEGIN IMMEDIATE").unwrap();

            let err = succeed_on_conn(&conn_b, &dir_a_path, agent)
                .expect_err("busy begin must fail with typed refusal");
            conn_a.execute_batch("ROLLBACK").unwrap();

            let msg = format!("{err:#}");
            assert!(
                err.downcast_ref::<crate::storage::connection::StoreBusyRefusal>()
                    .is_some(),
                "#10141 item 5: busy begin must return typed StoreBusyRefusal, got: {msg}"
            );
            assert!(
                msg.contains(crate::storage::connection::SUCCESSION_ERR_STORE_BUSY),
                "#10141 item 5: busy begin must return named refusal constant, got: {msg}"
            );
            assert_eq!(count_ra10040_temp_triggers(&conn_b), 0);
            assert!(!attest_fn_is_registered(&conn_b));
            assert_eq!(
                keypair::load(agent, &dir_a_path).unwrap().public.to_bytes(),
                k0.public.to_bytes()
            );
        },
    );
}

/// #10141 / PR #10207 F2: when `TxnArmed::commit` commits the DB lineage
/// succession durably but post-commit seal advance fails,
/// `succeed_on_conn_with_hook` MUST still let `rotate_with_succession`
/// rotate the on-disk keypair to K_new (preventing DB/disk divergence) and
/// still return `Err` surfacing the post-commit failure.
#[test]
fn succeed_post_commit_seal_failure_still_rotates_disk_key_10141() {
    run_10141_in_child(
        "cli::identity::succession_txn_10141_tests::succeed_post_commit_seal_failure_still_rotates_disk_key_10141",
        |anchor_path, db_path| {
            let dir_a = crate::identity::test_key_dir::private_tempdir();
            let dir_a_path = dir_a.path().to_path_buf();
            let agent = "succeed-postcommit-10141";

            let k0 = keypair::generate(agent).unwrap();
            keypair::save(&k0, &dir_a_path).unwrap();
            keypair::save(&k0, &anchor_path).unwrap();
            let cold = keypair::generate("cold-pc-10141").unwrap();
            let conn = crate::db::open(&db_path).unwrap();
            crate::db::register_agent(&conn, agent, "ai:test", &[]).unwrap();
            crate::db::enroll_lineage(&conn, agent, &k0, Some(&cold.public_base64())).unwrap();

            let err = succeed_on_conn_with_hook(&conn, &dir_a_path, agent, move |tx_conn| {
                // After arming read `SealState::NotSealed`, occupy the seal path
                // with a directory so post-commit `seal::advance` fails AFTER COMMIT.
                let anchor =
                    crate::storage::row_attest::anchor::TrustAnchor::load_dir(&anchor_path);
                let seal_path = crate::storage::row_attest::seal::path_for(
                    &anchor,
                    crate::storage::row_attest::seal::db_of(tx_conn).as_deref(),
                )
                .expect("seal path");
                std::fs::create_dir_all(&seal_path).expect("block seal path with directory");
                Ok(())
            })
            .expect_err("post-commit seal failure must still surface Err to operator");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("row attestation seal"),
                "post-commit error must surface seal failure: {msg}"
            );
            // DB lineage committed at epoch 1 -> K1.
            let (head_epoch, head_pk) = head_summary(&db_path, agent).expect("lineage head");
            assert_eq!(head_epoch, 1, "DB commit landed epoch 1");
            // Disk keypair MUST have been rotated to match DB head K1 (no divergence!).
            let on_disk = keypair::load(agent, &dir_a_path).unwrap();
            assert_eq!(
                on_disk.public_base64(),
                head_pk,
                "#10141 F2: on-disk keypair MUST match committed DB head K1 (must not remain K0)"
            );
        },
    );
}
