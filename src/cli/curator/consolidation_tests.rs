// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Curator consolidation sweep and store-backed daemon-loop tests.

#![allow(clippy::field_reassign_with_default)]
use super::daemon_tests::*;
use super::reports::*;
use super::sweep::*;
use super::sweep_tests::*;
use super::*;
use crate::cli::test_utils::TestEnv;
use crate::identity::keypair as identity_keypair;

#[cfg(feature = "sal")]
#[tokio::test]
async fn consolidation_sweep_no_llm_folds_into_report() {
    let env = TestEnv::fresh();
    seed_two_dup_memories(&env.db_path);
    let store = crate::store::sqlite::SqliteStore::open(&env.db_path).expect("open store");
    let cfg = curator::CuratorConfig {
        compaction: curator::CompactionConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };
    // No LLM → folds an error into the report, never panics.
    let report = store_backed_consolidation_sweep(&store, None, &cfg).await;
    assert_eq!(report.memories_consolidated, 0);
    assert!(
        report.errors.iter().any(|e| e.contains("no LLM")),
        "no-LLM error surfaced: {:?}",
        report.errors
    );
}

/// #9220 — `store_backed_consolidation_sweep` MUST read candidates through
/// the curator principal (`CallerContext::for_agent(AI_CURATOR)`), never
/// `for_admin`: owner-private memories belonging to another principal must
/// not be read, clustered, or sent to the LLM.
#[cfg(feature = "sal")]
#[tokio::test]
async fn consolidation_sweep_skips_owner_private_memories_9220() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let dup = "kubernetes rolling canary deploy strategy notes with enough length";
    let now = chrono::Utc::now().to_rfc3339();
    let space = crate::embeddings::embedding_space_fingerprint("test-space");
    for (id, title, meta) in [
        (
            "priv9220-a",
            "alice private one",
            serde_json::json!({ "agent_id": "ai:alice", "scope": "private" }),
        ),
        (
            "priv9220-b",
            "alice private two",
            serde_json::json!({ "agent_id": "ai:alice", "scope": "private" }),
        ),
    ] {
        let m = crate::models::Memory {
            id: id.to_string(),
            namespace: "ns-priv-9220".to_string(),
            title: title.to_string(),
            content: dup.to_string(),
            tier: crate::models::Tier::Mid,
            access_count: 5,
            created_at: now.clone(),
            updated_at: now.clone(),
            metadata: meta,
            ..Default::default()
        };
        db::insert(&conn, &m).unwrap();
        db::set_embedding(&conn, id, &[1.0, 0.0], &space).unwrap();
    }
    drop(conn);

    let store = crate::store::sqlite::SqliteStore::open(&env.db_path).expect("open store");
    let stub = CovStubLlm;
    let cfg = curator::CuratorConfig {
        max_ops_per_cycle: 100,
        compaction: curator::CompactionConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let report = store_backed_consolidation_sweep(
        &store,
        Some(&stub as &dyn crate::autonomy::AutonomyLlm),
        &cfg,
    )
    .await;
    assert_eq!(
        report.memories_consolidated, 0,
        "#9220: owner-private rows of ai:alice must not be consolidated by sweep"
    );
    assert_eq!(
        report.clusters_formed, 0,
        "#9220: owner-private rows of ai:alice must not even be read into sweep candidates"
    );
}

#[cfg(all(feature = "sal", unix))]
#[tokio::test(flavor = "multi_thread")]
async fn store_url_sqlite_daemon_loop_returns_on_shutdown() {
    // Covers the SAL daemon-loop arm of run_store_backed_sweep.
    // #3585: the watcher is spawned AFTER build_curator_store, so a
    // fixed sleep races llvm-cov; wait on the handler handshake
    // instead, in a subprocess so a lost race cannot SIGINT the
    // whole `--lib` binary.
    if crate::config::run_env_isolated_child_or_spawn(
        "cli::curator::consolidation_tests::store_url_sqlite_daemon_loop_returns_on_shutdown",
    ) {
        return;
    }
    super::shutdown_handlers_ready::reset();
    use std::path::PathBuf;
    let env = TestEnv::fresh();
    let db: PathBuf = env.db_path.clone();
    let mut cfg = config::AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let mut args = default_args();
    args.store_url = Some(format!("sqlite://{}", db.display()));
    args.daemon = true;
    args.interval_secs = 60;
    args.dry_run = true;
    let kicker = tokio::spawn(kick_after_shutdown_handlers_ready(ShutdownSignal::Int));
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        run(&db, &args, &cfg, &mut out),
    )
    .await;
    let fired = kicker.await.expect("kicker join");
    assert!(
        fired,
        "kicker must not fire before shutdown handlers are ready"
    );
    assert!(res.is_ok(), "SAL daemon did not return within timeout");
    assert!(res.unwrap().is_ok());
}

#[test]
fn print_reflection_report_emits_proposals_and_errors() {
    let r = crate::curator::reflection_pass::ReflectionPassReport {
        started_at: "2026-01-01T00:00:00Z".into(),
        completed_at: "2026-01-01T00:00:01Z".into(),
        namespaces_visited: 2,
        observations_scanned: 5,
        clusters_formed: 1,
        clusters_eligible: 1,
        reflections_persisted: 0,
        depth_refusals: 0,
        errors: vec!["a problem".to_string()],
        dry_run_proposals: vec![crate::curator::reflection_pass::DryRunProposal {
            namespace: "app".to_string(),
            proposed_title: "[reflection] pattern".to_string(),
            source_ids: vec!["a".to_string(), "b".to_string(), "c".to_string()],
        }],
        dry_run: true,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    {
        let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
        print_reflection_report(&r, &mut out).unwrap();
    }
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("reflection pass report"));
    assert!(s.contains("namespaces_visited:"));
    assert!(s.contains("observations_scanned:"));
    assert!(s.contains("- a problem"));
    assert!(s.contains("proposal: ns='app'"));
    assert!(s.contains("sources=3"));
}

/// #8863 — a key that sorts before the curator key. Any agent that ever
/// opened a session can leave one of these in the shared key directory.
const KEY_SORTING_FIRST_8863: &str = "aaa-8863-first";
/// #8863 — a second ordinary agent key in the same directory.
const OTHER_AGENT_KEY_8863: &str = "alice-8863";
/// #8863 — the cause carried by an unusable key directory.
const UNUSABLE_KEY_DIR_CAUSE_8863: &str = "key directory refused for test 8863";

fn save_full_key_8863(dir: &Path, agent_id: &str) -> identity_keypair::AgentKeypair {
    let kp = identity_keypair::generate(agent_id).unwrap();
    identity_keypair::save(&kp, dir).unwrap();
    kp
}

fn key_dir_8863() -> tempfile::TempDir {
    let tmp = tempfile::TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    tmp
}

/// Signer and owner are the curator key, never the first-sorted key, under
/// both postures.
#[test]
fn multi_key_dir_signs_as_curator_key_not_first_sorted_8863() {
    for asi_hard in [false, true] {
        let tmp = key_dir_8863();
        let first = save_full_key_8863(tmp.path(), KEY_SORTING_FIRST_8863);
        save_full_key_8863(tmp.path(), OTHER_AGENT_KEY_8863);
        let curator = save_full_key_8863(tmp.path(), identity_keypair::DAEMON_KEYPAIR_LABEL);
        let kp = curator_signing_keypair_in(Ok(tmp.path().to_path_buf()), asi_hard)
            .unwrap()
            .expect("curator key resolves");
        assert_eq!(kp.agent_id, identity_keypair::DAEMON_KEYPAIR_LABEL);
        assert!(kp.can_sign(), "curator key signs");
        assert_eq!(kp.public, curator.public, "the on-disk curator key");
        assert_ne!(kp.public, first.public, "never the first-sorted key");
    }
}

/// A directory with only ordinary agent keys mints the curator key; it
/// never adopts the first-sorted agent key.
#[test]
fn dir_without_curator_key_mints_it_never_adopts_first_sorted_8863() {
    let tmp = key_dir_8863();
    let first = save_full_key_8863(tmp.path(), KEY_SORTING_FIRST_8863);
    save_full_key_8863(tmp.path(), OTHER_AGENT_KEY_8863);
    let kp = curator_signing_keypair_in(Ok(tmp.path().to_path_buf()), false)
        .unwrap()
        .expect("curator key minted");
    assert_eq!(kp.agent_id, identity_keypair::DAEMON_KEYPAIR_LABEL);
    assert!(kp.can_sign());
    assert_ne!(kp.public, first.public);
    let reloaded =
        identity_keypair::load(identity_keypair::DAEMON_KEYPAIR_LABEL, tmp.path()).unwrap();
    assert_eq!(reloaded.public, kp.public, "the minted key is persisted");
}

/// A public-only curator key fails closed with the exact refusal under
/// `asi-hard`, and never falls through to another key under any posture.
#[test]
fn public_only_curator_key_refused_exactly_never_falls_through_8863() {
    let tmp = key_dir_8863();
    save_full_key_8863(tmp.path(), KEY_SORTING_FIRST_8863);
    let curator = identity_keypair::generate(identity_keypair::DAEMON_KEYPAIR_LABEL).unwrap();
    identity_keypair::save_public_only(&curator, tmp.path()).unwrap();
    let outcome = identity_keypair::EnsureOutcome::PublicOnlyDegraded {
        pub_path: identity_keypair::agent_pub_path(
            tmp.path(),
            identity_keypair::DAEMON_KEYPAIR_LABEL,
        ),
        priv_path: identity_keypair::agent_priv_path(
            tmp.path(),
            identity_keypair::DAEMON_KEYPAIR_LABEL,
        ),
    };
    let expected = identity_keypair::public_only_refusal(&outcome, true).unwrap();
    let err = curator_signing_keypair_in(Ok(tmp.path().to_path_buf()), true).unwrap_err();
    assert_eq!(format!("{err:#}"), expected);
    let degraded = curator_signing_keypair_in(Ok(tmp.path().to_path_buf()), false).unwrap();
    assert!(
        degraded.is_none(),
        "default posture degrades to unsigned, never to another key: {:?}",
        degraded.map(|k| k.agent_id)
    );
}

/// An unusable key directory fails closed with the exact refusal under
/// `asi-hard` and degrades to unsigned otherwise.
#[test]
fn unusable_key_dir_refused_exactly_under_asi_hard_8863() {
    let expected =
        identity_keypair::no_signing_identity_refusal(true, UNUSABLE_KEY_DIR_CAUSE_8863).unwrap();
    let err = curator_signing_keypair_in(Err(anyhow::anyhow!(UNUSABLE_KEY_DIR_CAUSE_8863)), true)
        .unwrap_err();
    assert_eq!(format!("{err:#}"), expected);
    let degraded =
        curator_signing_keypair_in(Err(anyhow::anyhow!(UNUSABLE_KEY_DIR_CAUSE_8863)), false)
            .unwrap();
    assert!(degraded.is_none());
}

#[test]
fn build_curator_llm_with_autonomous_tier() {
    // Autonomous tier — exercises the autonomous arm of the
    // configured llm_model match. Will likely return None when
    // Ollama isn't running.
    //
    // TEST-5 — pin `AI_MEMORY_NO_CONFIG=1` so the resolver always
    // returns the Ollama compiled default rather than the host's
    // configured backend.
    crate::cli::test_utils::ensure_no_config_env();
    let dir = tempfile::tempdir().unwrap();
    let _ = build_curator_llm(config::FeatureTier::Autonomous, &dir.path().join("c.db"));
}

// N7 (#2388) — the inference-egress gate must refuse to construct the
// curator LLM client under AI_MEMORY_INFERENCE_EGRESS=deny, so no memory
// content can egress to a vendor for curation. Smart tier has an llm_model
// preset (so the CompiledDefault short-circuit does NOT fire) — pre-fix this
// returned a live network client; post-fix it returns None because the
// egress gate refuses BEFORE `build_from_resolved`.
#[test]
fn build_curator_llm_deny_egress_returns_none_n7_2388() {
    crate::cli::test_utils::ensure_no_config_env();
    let _guard = config::test_env_lock();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("c.db");
    let prior = std::env::var(crate::egress::ENV_INFERENCE_EGRESS).ok();
    // SAFETY: serialized by `test_env_lock`; restored below.
    unsafe { std::env::set_var(crate::egress::ENV_INFERENCE_EGRESS, "deny") };
    let result = build_curator_llm(config::FeatureTier::Smart, &db_path);
    // SAFETY: serialized by `test_env_lock` (see above).
    match &prior {
        Some(v) => unsafe { std::env::set_var(crate::egress::ENV_INFERENCE_EGRESS, v) },
        None => unsafe { std::env::remove_var(crate::egress::ENV_INFERENCE_EGRESS) },
    }
    assert!(
        result.is_none(),
        "under AI_MEMORY_INFERENCE_EGRESS=deny the curator LLM builder must return \
         None (no constructed network client) — N7 (#2388)"
    );
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn reflect_with_seeded_observations_and_no_llm() {
    // Seed observations so list_namespaces returns a namespace,
    // then run reflect with --all-namespaces + no LLM. Hits the
    // namespace enumeration + "no LLM" path.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let _id = crate::cli::test_utils::seed_memory(&db, "myns", "T", "C");
    let mut cfg = config::AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let mut args = default_args();
    args.reflect = true;
    args.all_namespaces = true;
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    assert!(env.stdout_str().contains("reflection pass report"));
}

/// QUAL-2 regression — `run_rollback` must `bail!()` (typed error)
/// instead of `unreachable!()` (process panic) when neither
/// `--rollback` nor `--rollback-last` is set. The caller-side guard
/// at `run()` short-circuits this case, but the function-level
/// recovery path must remain typed so a future guard regression
/// surfaces as a CLI exit, not a crash.
#[test]
fn qual_2_run_rollback_returns_error_when_no_mode_set() {
    let env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = default_args();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let res = run_rollback(&db, &args, &mut out);
    assert!(
        res.is_err(),
        "run_rollback must return Err when both --rollback and --rollback-last are None"
    );
    let msg = res.unwrap_err().to_string();
    assert!(
        msg.contains("run_rollback entered without --rollback or --rollback-last"),
        "unexpected error message: {msg}"
    );
}
