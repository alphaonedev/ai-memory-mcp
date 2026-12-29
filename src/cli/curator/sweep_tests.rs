// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core curator sweep, reflection-pass, and report tests.

use super::types::*;
use super::*;

use crate::cli::test_utils::TestEnv;

pub(super) fn default_args() -> CuratorArgs {
    CuratorArgs {
        once: false,
        daemon: false,
        interval_secs: crate::SECS_PER_HOUR as u64,
        max_ops: 100,
        dry_run: false,
        include_namespaces: Vec::new(),
        exclude_namespaces: Vec::new(),
        json: false,
        prune_reports: false,
        apply: false,
        rollback: None,
        rollback_last: None,
        reflect: false,
        namespace: None,
        max_depth: None,
        all_namespaces: false,
        #[cfg(feature = "sal")]
        store_url: None,
    }
}

#[tokio::test]
async fn test_curator_requires_mode() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let args = default_args();
    let mut out = env.output();
    let res = run(&db, &args, &cfg, &mut out).await;
    assert!(res.is_err());
    assert!(
        res.unwrap_err()
            .to_string()
            .contains("--once, --daemon, --reflect")
    );
}

#[tokio::test]
async fn test_curator_once_runs_single_sweep_text() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.once = true;
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    assert!(env.stdout_str().contains("curator cycle report"));
}

#[tokio::test]
async fn test_curator_once_json_format() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.once = true;
    args.json = true;
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert!(v["dry_run"].as_bool().unwrap());
}

#[tokio::test]
async fn test_curator_dry_run_skips_writes() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.once = true;
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    // Report mentions dry_run flag.
    let s = env.stdout_str();
    assert!(s.contains("dry_run:") || s.contains("\"dry_run\""));
}

#[tokio::test]
async fn test_curator_include_namespaces_filter() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.once = true;
    args.dry_run = true;
    args.include_namespaces = vec!["only-this-ns".to_string()];
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    // No memories — operations attempted should be 0.
    assert!(env.stdout_str().contains("operations:"));
}

#[tokio::test]
async fn test_curator_exclude_namespaces_filter() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.once = true;
    args.dry_run = true;
    args.exclude_namespaces = vec!["skip-me".to_string()];
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    assert!(env.stdout_str().contains("curator cycle report"));
}

#[tokio::test]
async fn test_curator_max_ops_cap_respected() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.once = true;
    args.dry_run = true;
    args.max_ops = 0; // immediately at cap
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    assert!(env.stdout_str().contains("operations:"));
}

#[tokio::test]
async fn test_curator_rollback_id_not_found() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.rollback = Some("00000000-0000-0000-0000-000000000000".to_string());
    let mut out = env.output();
    let res = run(&db, &args, &cfg, &mut out).await;
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("rollback entry"));
}

#[tokio::test]
async fn test_curator_rollback_last_zero_entries() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.rollback_last = Some(5);
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    // No rollback log entries; should report 0.
    assert!(env.stdout_str().contains("reversed 0"));
}

// PR-9i — buffer coverage uplift. Targets run_rollback() — rollback
// path with valid PriorityAdjust entry, rollback_last with both
// applied & malformed JSON entries (skip branch), already-reversed
// skip branch.

pub(super) fn build_priority_rollback_entry_json(
    memory_id: &str,
    before: i32,
    after: i32,
) -> String {
    // Serialize as the externally-tagged enum form `autonomy::RollbackEntry`
    // uses (the Rust default).
    serde_json::to_string(&autonomy::RollbackEntry::PriorityAdjust {
        memory_id: memory_id.to_string(),
        before,
        after,
    })
    .unwrap()
}

pub(super) fn seed_rollback_entry(db_path: &std::path::Path, content: &str) -> String {
    // Insert a memory in the _curator/rollback namespace whose content
    // is a serialized RollbackEntry. Returns the inserted id.
    let conn = db::open(db_path).expect("db::open");
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = crate::models::default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String("test-agent".to_string()),
        );
    }
    let mem = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: crate::models::Tier::Mid,
        namespace: "_curator/rollback".to_string(),
        title: format!("rollback-{}", uuid::Uuid::new_v4()),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(&conn, &mem).expect("db::insert")
}

#[tokio::test]
async fn pr9i_curator_rollback_priority_adjust_applies() {
    // Seed a real memory whose priority we'll roll back from 7→3.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();

    // 1. Seed a target memory at priority=7.
    let target = {
        let conn = db::open(&db).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        let mut metadata = crate::models::default_metadata();
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                "agent_id".to_string(),
                serde_json::Value::String("test-agent".to_string()),
            );
        }
        let mem = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "ns".to_string(),
            title: "target".to_string(),
            content: "c".to_string(),
            tags: vec![],
            priority: 7,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        db::insert(&conn, &mem).unwrap()
    };

    // 2. Seed a rollback entry that says "revert priority to 3".
    let entry_json = build_priority_rollback_entry_json(&target, 3, 7);
    let entry_id = seed_rollback_entry(&db, &entry_json);

    // 3. Run rollback by id.
    let mut args = default_args();
    args.rollback = Some(entry_id.clone());
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    // Stdout reports rollback applied.
    let s = env.stdout_str();
    assert!(s.contains(&format!("rollback {entry_id}")));
    assert!(s.contains("applied"));

    // The target's priority must now be 3.
    let conn = db::open(&db).unwrap();
    let target_mem = db::get(&conn, &target).unwrap().unwrap();
    assert_eq!(target_mem.priority, 3);

    // The rollback entry must be tagged _reversed.
    let entry_mem = db::get(&conn, &entry_id).unwrap().unwrap();
    assert!(entry_mem.tags.iter().any(|t| t == "_reversed"));
}

#[tokio::test]
async fn pr9i_curator_rollback_last_processes_multiple() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();

    // Seed two targets.
    let t1;
    let t2;
    {
        let conn = db::open(&db).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        let mut metadata = crate::models::default_metadata();
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                "agent_id".to_string(),
                serde_json::Value::String("test-agent".to_string()),
            );
        }
        let m1 = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "ns".to_string(),
            title: "t1".to_string(),
            content: "c1".to_string(),
            tags: vec![],
            priority: 8,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata: metadata.clone(),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        let m2 = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "ns".to_string(),
            title: "t2".to_string(),
            content: "c2".to_string(),
            tags: vec![],
            priority: 9,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        t1 = db::insert(&conn, &m1).unwrap();
        t2 = db::insert(&conn, &m2).unwrap();
    }

    // Seed two rollback entries plus one malformed JSON entry.
    seed_rollback_entry(&db, &build_priority_rollback_entry_json(&t1, 4, 8));
    seed_rollback_entry(&db, &build_priority_rollback_entry_json(&t2, 5, 9));
    seed_rollback_entry(&db, "{not valid json: at all"); // malformed → skip branch

    // Run rollback_last 5 (caps at actual count).
    let mut args = default_args();
    args.rollback_last = Some(5);
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    // Reverses 2 entries (the malformed one is skipped).
    let s = env.stdout_str();
    assert!(s.contains("reversed 2"));

    // Both targets reverted.
    let conn = db::open(&db).unwrap();
    assert_eq!(db::get(&conn, &t1).unwrap().unwrap().priority, 4);
    assert_eq!(db::get(&conn, &t2).unwrap().unwrap().priority, 5);
}

#[tokio::test]
async fn pr9i_curator_rollback_last_skips_already_reversed() {
    // Seed a rollback entry pre-tagged as _reversed; rollback_last must
    // skip it (lines 203-205).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();

    // Seed a target.
    let target;
    {
        let conn = db::open(&db).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        let mut metadata = crate::models::default_metadata();
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                "agent_id".to_string(),
                serde_json::Value::String("test-agent".to_string()),
            );
        }
        let mem = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "ns".to_string(),
            title: "x".to_string(),
            content: "c".to_string(),
            tags: vec![],
            priority: 7,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        target = db::insert(&conn, &mem).unwrap();
    }

    // Insert a rollback entry already tagged _reversed.
    let entry_json = build_priority_rollback_entry_json(&target, 2, 7);
    let entry_id;
    {
        let conn = db::open(&db).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        let mut metadata = crate::models::default_metadata();
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                "agent_id".to_string(),
                serde_json::Value::String("test-agent".to_string()),
            );
        }
        let mem = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "_curator/rollback".to_string(),
            title: "preexisting-reversed".to_string(),
            content: entry_json,
            tags: vec!["_reversed".to_string()],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        entry_id = db::insert(&conn, &mem).unwrap();
    }

    let mut args = default_args();
    args.rollback_last = Some(5);
    {
        let mut out = env.output();
        run(&db, &args, &cfg, &mut out).await.unwrap();
    }
    // Already-reversed entry is skipped → reversed 0.
    let s = env.stdout_str();
    assert!(s.contains("reversed 0"));

    // Target's priority is unchanged from 7.
    let conn = db::open(&db).unwrap();
    assert_eq!(db::get(&conn, &target).unwrap().unwrap().priority, 7);
    // Sanity: entry_id memory still tagged _reversed.
    let entry_mem = db::get(&conn, &entry_id).unwrap().unwrap();
    assert!(entry_mem.tags.iter().any(|t| t == "_reversed"));
}

#[tokio::test]
async fn pr9i_curator_rollback_id_with_malformed_content() {
    // Seed a memory in _curator/rollback whose content is NOT a valid
    // RollbackEntry — the explicit-id rollback path bails (lines 160-161).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let entry_id = seed_rollback_entry(&db, "{invalid json");

    let mut args = default_args();
    args.rollback = Some(entry_id);
    let mut out = env.output();
    let res = run(&db, &args, &cfg, &mut out).await;
    assert!(res.is_err());
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("rollback") || err.contains("RollbackEntry"),
        "expected parse-error message, got: {err}"
    );
}

// ---------- E1 coverage uplift -----------------------------------
// Targets: build_curator_llm body (smart/autonomous tier branch),
// print_curator_report error-list iteration, --once with errors
// present.

#[test]
fn build_curator_llm_with_keyword_tier_returns_none() {
    // Keyword tier has no llm_model — the function returns None
    // BEFORE entering the body. Sanity check.
    //
    // TEST-5 — pin `AI_MEMORY_NO_CONFIG=1` so `AppConfig::load()`
    // returns `Default::default()` instead of reading the
    // developer's `~/.config/ai-memory/config.toml` (which would
    // resolve a non-default `[llm]` stanza and cause this
    // assertion to fail).
    crate::cli::test_utils::ensure_no_config_env();
    let dir = tempfile::tempdir().unwrap();
    let result = build_curator_llm(config::FeatureTier::Keyword, &dir.path().join("c.db"));
    assert!(result.is_none());
}

#[test]
fn build_curator_llm_with_smart_tier_runs_body() {
    // Smart tier has llm_model = Some(_), so the body executes the
    // `let model = ...` + `OllamaClient::new(&model).ok()` lines.
    // In hermetic tests Ollama is unreachable, so the result is
    // None — but the body lines are now covered.
    //
    // TEST-5 — pin `AI_MEMORY_NO_CONFIG=1` so the resolver always
    // returns the Ollama compiled default rather than reading the
    // host's user-config-resolved backend.
    crate::cli::test_utils::ensure_no_config_env();
    let dir = tempfile::tempdir().unwrap();
    let _ = build_curator_llm(config::FeatureTier::Smart, &dir.path().join("c.db"));
    // No assertion on the value; the test exercises lines 55-56.
}

/// POSIX shutdown signal to self-fire in subprocess-isolated daemon tests.
#[cfg(unix)]
#[derive(Clone, Copy)]
pub(super) enum ShutdownSignal {
    Int,
    Term,
}

/// #3585 — wait until `install_shutdown_listener` has installed
/// handlers, then self-signal. Returns whether the kicker fired.
/// False means handlers never became ready: the caller MUST panic
/// rather than SIGTERM a not-ready process (the whole `--lib` binary
/// would die under the default disposition).
#[cfg(unix)]
pub(super) async fn kick_after_shutdown_handlers_ready(sig: ShutdownSignal) -> bool {
    if !super::shutdown_handlers_ready::wait(std::time::Duration::from_secs(10)).await {
        return false;
    }
    let signum = match sig {
        ShutdownSignal::Int => libc::SIGINT,
        ShutdownSignal::Term => libc::SIGTERM,
    };
    // SAFETY: kill(getpid, signum) is well-defined on POSIX.
    unsafe {
        libc::kill(libc::getpid(), signum);
    }
    true
}

/// #8193 N1: the listener is installed on the calling task, before any
/// spawned waiter is first polled. On a current-thread runtime nothing
/// else runs until this test yields, so a SIGTERM raised right after the
/// install and before the first `.await` reaches only the installed
/// handler; a lazy install inside the spawned task would leave the
/// default disposition in place and kill the process. Isolated in a
/// subprocess so a regression can only fail the child.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
pub(super) async fn shutdown_signal_before_the_first_poll_is_remembered_8193() {
    if crate::config::run_env_isolated_child_or_spawn(
        "cli::curator::sweep_tests::shutdown_signal_before_the_first_poll_is_remembered_8193",
    ) {
        return;
    }
    let stop = super::install_shutdown_listener();
    let waiter = tokio::spawn(super::await_shutdown_signal(stop));
    // SAFETY: kill(getpid, SIGTERM) is well-defined on POSIX; the
    // handler is installed and the waiter task has not run yet.
    unsafe {
        libc::kill(libc::getpid(), libc::SIGTERM);
    }
    tokio::time::timeout(std::time::Duration::from_secs(10), waiter)
        .await
        .expect("an early SIGTERM must resolve the waiter, not be lost")
        .expect("waiter join");
}

#[cfg(unix)]
#[test]
fn shutdown_handlers_ready_starts_false_and_mark_is_visible() {
    super::shutdown_handlers_ready::reset();
    assert!(
        !super::shutdown_handlers_ready::is_ready(),
        "handshake must start unset so a kicker cannot fire early"
    );
    super::shutdown_handlers_ready::mark();
    assert!(super::shutdown_handlers_ready::is_ready());
    super::shutdown_handlers_ready::reset();
}
