// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::bool_assert_comparison)]
use super::*;
use crate::cli::test_utils::{TestEnv, seed_memory};

fn list_args() -> ListArgs {
    ListArgs {
        namespace: None,
        tier: None,
        limit: 20,
        since: None,
        until: None,
        valid_at: None,
        tags: None,
        offset: 0,
        agent_id: None,
        review_due_before: None,
    }
}

// ---------------- get ---------------------------------------------

#[test]
fn test_get_by_full_id() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "title", "content");
    {
        let mut out = env.output();
        cmd_get(&db, &GetArgs { id: id.clone() }, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["memory"]["id"].as_str().unwrap(), id);
    assert_eq!(v["memory"]["title"].as_str().unwrap(), "title");
}

#[test]
fn test_get_by_prefix() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "title", "content");
    let prefix = id[..8].to_string();
    {
        let mut out = env.output();
        cmd_get(&db, &GetArgs { id: prefix }, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["memory"]["id"].as_str().unwrap(), id);
}

// process::exit kills the test runner. Use a child-style sentinel
// by validating the id-format error path, which `cmd_get` raises
// before the not-found exit branch.
#[test]
fn test_get_invalid_id_validation_error() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Malformed id with embedded null byte fails validate_id before
    // the lookup, so we never hit process::exit.
    let bad = "bad\0id".to_string();
    let mut out = env.output();
    let res = cmd_get(&db, &GetArgs { id: bad }, false, &mut out);
    assert!(res.is_err());
}

// Non-existent id triggers process::exit; covered by integration
// suite that spawns the binary. In-process we can only assert the
// helper returned with the not-found stderr message before exiting,
// which is unreachable here.

#[test]
fn test_get_includes_links() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id1 = seed_memory(&db, "ns", "a", "ca");
    let id2 = seed_memory(&db, "ns", "b", "cb");
    {
        let conn = db::open(&db).unwrap();
        db::create_link(&conn, &id1, &id2, "supersedes").unwrap();
    }
    {
        let mut out = env.output();
        cmd_get(&db, &GetArgs { id: id1.clone() }, false, &mut out).unwrap();
    }
    let stdout = env.stdout_str();
    // Pretty text branch prints "links:" + each pair.
    assert!(stdout.contains("links:"), "got: {stdout}");
    assert!(stdout.contains("supersedes"), "got: {stdout}");
}

#[test]
fn test_get_json_output() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns-j", "tt", "cc");
    {
        let mut out = env.output();
        cmd_get(&db, &GetArgs { id }, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert!(v["memory"].is_object());
    assert!(v["links"].is_array());
}

#[test]
fn test_get_text_output_when_no_links() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns-t", "tt", "cc");
    {
        let mut out = env.output();
        cmd_get(&db, &GetArgs { id }, false, &mut out).unwrap();
    }
    let stdout = env.stdout_str();
    // Pretty-printed body has 2-space indents.
    assert!(stdout.contains("\"title\": \"tt\""), "got: {stdout}");
    // No links section when there are no links.
    assert!(!stdout.contains("links:"));
}

// ---------------- list --------------------------------------------

#[test]
fn test_list_empty_db() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Materialize schema with a row, then forget it so the db has 0 rows.
    let _ = seed_memory(&db, "ns", "t", "c");
    {
        let conn = db::open(&db).unwrap();
        db::forget(&conn, Some("ns"), None, None, false).unwrap();
    }
    let cfg = config::AppConfig::default();
    let args = list_args();
    {
        let mut out = env.output();
        cmd_list(&db, &args, false, &cfg, &mut out).unwrap();
    }
    // text branch writes the empty-state message to stderr.
    assert!(
        env.stderr_str().contains("no memories stored"),
        "got: {}",
        env.stderr_str()
    );
}

#[test]
fn test_list_with_namespace_filter() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let _ = seed_memory(&db, "alpha", "a", "ca");
    let _ = seed_memory(&db, "beta", "b", "cb");
    let cfg = config::AppConfig::default();
    let mut args = list_args();
    args.namespace = Some("alpha".to_string());
    {
        let mut out = env.output();
        cmd_list(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let mems = v["memories"].as_array().unwrap();
    assert_eq!(mems.len(), 1);
    assert_eq!(mems[0]["namespace"].as_str().unwrap(), "alpha");
}

#[test]
fn test_list_with_tier_filter() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let _ = seed_memory(&db, "ns", "a", "ca");
    // Promote one to long via direct update so we have a tier mix.
    let id_long = seed_memory(&db, "ns", "b-long", "cb");
    {
        let conn = db::open(&db).unwrap();
        db::update(
            &conn,
            &id_long,
            None,
            None,
            Some(&Tier::Long),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
    }
    let cfg = config::AppConfig::default();
    let mut args = list_args();
    args.tier = Some(Tier::Long.as_str().to_string());
    {
        let mut out = env.output();
        cmd_list(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let mems = v["memories"].as_array().unwrap();
    assert_eq!(mems.len(), 1);
    assert_eq!(mems[0]["tier"].as_str().unwrap(), Tier::Long.as_str());
}

#[test]
fn test_list_with_pagination_offset_limit() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    for i in 0..5 {
        let _ = seed_memory(&db, "ns", &format!("t-{i}"), "c");
    }
    let cfg = config::AppConfig::default();
    let mut args = list_args();
    args.limit = 2;
    args.offset = 1;
    {
        let mut out = env.output();
        cmd_list(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let mems = v["memories"].as_array().unwrap();
    assert_eq!(mems.len(), 2);
}

#[test]
fn test_list_invalid_agent_id_validation_error() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = list_args();
    args.agent_id = Some("has spaces".to_string());
    let mut out = env.output();
    let res = cmd_list(&db, &args, false, &cfg, &mut out);
    assert!(res.is_err());
}

#[test]
fn list_malformed_since_until_refused_3413() {
    let cfg = config::AppConfig::default();
    for (since, until) in [(Some("garbage"), None), (None, Some("not-a-date"))] {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let _ = seed_memory(&db, "ns", "kept", "c");
        let mut args = list_args();
        args.since = since.map(str::to_string);
        args.until = until.map(str::to_string);
        let err = cmd_list(&db, &args, true, &cfg, &mut env.output()).unwrap_err();
        assert!(
            err.to_string().contains("RFC3339"),
            "expected RFC3339 refusal, got: {err}"
        );
        assert!(
            env.stdout_str().is_empty(),
            "denied path must not emit a zero-row success: {}",
            env.stdout_str()
        );
    }
}

#[test]
fn list_valid_since_until_filters_3413() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "old", "c");
    seed_memory(&db, "ns", "new", "c");
    {
        let conn = db::open(&db).unwrap();
        conn.execute(
            "UPDATE memories SET created_at = ?1 WHERE title = ?2",
            rusqlite::params!["2026-01-01T00:00:00.000000Z", "old"],
        )
        .unwrap();
        conn.execute(
            "UPDATE memories SET created_at = ?1 WHERE title = ?2",
            rusqlite::params!["2026-03-01T02:00:00.000000Z", "new"],
        )
        .unwrap();
    }
    let cfg = config::AppConfig::default();
    let mut args = list_args();
    args.since = Some("2026-03-01T00:00:00+00:00".to_string());
    args.until = Some("2026-03-02T00:00:00Z".to_string());
    {
        let mut out = env.output();
        cmd_list(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let mems = v["memories"].as_array().unwrap();
    assert_eq!(mems.len(), 1, "got: {v}");
    assert_eq!(mems[0]["title"].as_str().unwrap(), "new");
}

#[test]
fn test_list_text_output_includes_short_id_and_age() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let _ = seed_memory(&db, "ns-t", "the-title", "c");
    let cfg = config::AppConfig::default();
    let args = list_args();
    {
        let mut out = env.output();
        cmd_list(&db, &args, false, &cfg, &mut out).unwrap();
    }
    let stdout = env.stdout_str();
    assert!(stdout.contains("the-title"), "got: {stdout}");
    assert!(stdout.contains("ns=ns-t"), "got: {stdout}");
    assert!(stdout.contains("memory(ies)"), "got: {stdout}");
}

// ---------------- delete ------------------------------------------

#[test]
fn test_delete_happy_path() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    {
        let mut out = env.output();
        cmd_delete(
            &db,
            &DeleteArgs {
                id: id.clone(),
                capability: None,
                capability_file: None,
                hard: false,
            },
            false,
            Some("test-agent"),
            &mut out,
        )
        .unwrap();
    }
    assert!(
        env.stdout_str().contains("deleted"),
        "got: {}",
        env.stdout_str()
    );
    let conn = db::open(&db).unwrap();
    assert!(db::get(&conn, &id).unwrap().is_none());
}

// ---- #3012 — targeted delete is ARCHIVE-FIRST -----------------------

/// Pre-#3012 this exact sequence returned `not found in archive`: the
/// TARGETED verb destroyed the last copy of the memory's current text
/// while the BULK `forget` stayed restorable, and `docs/CLI_REFERENCE.md`
/// claimed the opposite. The row must now round-trip through the archive.
#[test]
fn delete_archives_and_is_restorable_3012() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "keepable", "durable text");
    {
        let mut out = env.output();
        cmd_delete(
            &db,
            &DeleteArgs {
                id: id.clone(),
                capability: None,
                capability_file: None,
                hard: false,
            },
            true,
            Some("test-agent"),
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["deleted"].as_bool().unwrap(), true);
    assert_eq!(v["archived"].as_bool().unwrap(), true, "got: {v}");

    let conn = db::open(&db).unwrap();
    // Gone from the live set...
    assert!(db::get(&conn, &id).unwrap().is_none());
    // ...but the durable TEXT survives in the archive, stamped with the
    // reason that says WHICH destructive verb produced it.
    let archived = db::list_archived(&conn, Some("ns"), 10, 0).unwrap();
    assert_eq!(archived.len(), 1, "got: {archived:?}");
    assert_eq!(archived[0]["id"].as_str().unwrap(), id);
    assert_eq!(
        archived[0][crate::models::field_names::ARCHIVE_REASON]
            .as_str()
            .unwrap(),
        crate::models::field_names::ARCHIVE_REASON_DELETE
    );
    // And it restores.
    assert!(db::restore_archived(&conn, &id).unwrap());
    let back = db::get(&conn, &id).unwrap().expect("restored");
    assert_eq!(back.content, "durable text");
}

/// #3012 — the stale-snapshot correction. `db::delete` is `DELETE FROM
/// memories` only (no FK, no trigger onto `archived_memories`), so where a
/// #1725 `in_place_edit` snapshot existed a hard delete LEFT it behind and
/// `archive restore <id>` resurrected the STALE pre-edit content under that
/// id — a restore that reads as successful and returns the wrong text. The
/// archive-first path must replace that snapshot with what was actually
/// LIVE at delete time.
#[test]
fn delete_replaces_a_stale_in_place_edit_snapshot_3012() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "t", "v1 pre-edit");

    // Edit in place: #1725 snapshots the PRE-EDIT content into
    // `archived_memories` under the SAME id.
    {
        let conn = db::open(&db).unwrap();
        db::update(
            &conn,
            &id,
            None,
            Some("v2 live at delete"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let archived = db::list_archived(&conn, Some("ns"), 10, 0).unwrap();
        assert_eq!(
            archived.len(),
            1,
            "the #1725 snapshot must exist: {archived:?}"
        );
        assert_eq!(
            archived[0][crate::models::field_names::ARCHIVE_REASON]
                .as_str()
                .unwrap(),
            crate::models::field_names::ARCHIVE_REASON_IN_PLACE_EDIT
        );
        assert_eq!(archived[0]["content"].as_str().unwrap(), "v1 pre-edit");
    }

    {
        let mut out = env.output();
        cmd_delete(
            &db,
            &DeleteArgs {
                id: id.clone(),
                capability: None,
                capability_file: None,
                hard: false,
            },
            true,
            Some("test-agent"),
            &mut out,
        )
        .unwrap();
    }

    let conn = db::open(&db).unwrap();
    let archived = db::list_archived(&conn, Some("ns"), 10, 0).unwrap();
    assert_eq!(archived.len(), 1, "one archive row per id: {archived:?}");
    assert_eq!(
        archived[0][crate::models::field_names::ARCHIVE_REASON]
            .as_str()
            .unwrap(),
        crate::models::field_names::ARCHIVE_REASON_DELETE,
        "the delete must own the archive slot, not the stale edit snapshot"
    );
    assert!(db::restore_archived(&conn, &id).unwrap());
    assert_eq!(
        db::get(&conn, &id).unwrap().expect("restored").content,
        "v2 live at delete",
        "a restore must return what was LIVE at delete time, not the \
         pre-edit snapshot"
    );
}

/// `--hard` is the explicit, documented opt-in to the pre-#3012
/// destroy-in-place behaviour: nothing lands in the archive.
#[test]
fn delete_hard_destroys_without_archiving_3012() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "gone", "unrecoverable");
    {
        let mut out = env.output();
        cmd_delete(
            &db,
            &DeleteArgs {
                id: id.clone(),
                capability: None,
                capability_file: None,
                hard: true,
            },
            true,
            Some("test-agent"),
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["deleted"].as_bool().unwrap(), true);
    assert_eq!(v["archived"].as_bool().unwrap(), false, "got: {v}");

    let conn = db::open(&db).unwrap();
    assert!(db::get(&conn, &id).unwrap().is_none());
    assert!(
        db::list_archived(&conn, Some("ns"), 10, 0)
            .unwrap()
            .is_empty(),
        "--hard must NOT archive"
    );
}

#[test]
fn test_delete_by_prefix() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let prefix = id[..8].to_string();
    {
        let mut out = env.output();
        cmd_delete(
            &db,
            &DeleteArgs {
                id: prefix,
                capability: None,
                capability_file: None,
                hard: false,
            },
            true,
            Some("test-agent"),
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["deleted"].as_bool().unwrap(), true);
    assert_eq!(v["id"].as_str().unwrap(), id);
}

#[test]
fn test_delete_governance_pending_returns_pending_status() {
    // v0.7.0 K3 — pin Enforce so delete-Pending still drives the
    // strict path (Advisory is the v0.7.0 default and would Allow
    // the delete unconditionally). Holds the central gate-mode
    // Mutex from `config::lock_permissions_mode_for_test`.
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );

    use crate::models::{ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy};
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Seed a memory in 'gov-ns' first so resolve_id finds something.
    let id = seed_memory(&db, "gov-ns", "tt", "cc");
    // Now seed a governance policy that gates delete behind Approve.
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Approve,
            approver: ApproverType::Human,
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    let conn = db::open(&db).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = models::default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String("alice".to_string()),
        );
        obj.insert(
            "governance".to_string(),
            serde_json::to_value(&policy).unwrap(),
        );
    }
    let standard = models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "_standards-gov-ns".to_string(),
        title: "standard for gov-ns".to_string(),
        content: "policy".to_string(),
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
    let standard_id = db::insert(&conn, &standard).unwrap();
    db::set_namespace_standard(&conn, "gov-ns", &standard_id, None).unwrap();
    drop(conn);

    {
        let mut out = env.output();
        cmd_delete(
            &db,
            &DeleteArgs {
                id: id.clone(),
                capability: None,
                capability_file: None,
                hard: false,
            },
            true,
            Some("bob"),
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["status"].as_str().unwrap(), "pending");
    assert_eq!(v["action"].as_str().unwrap(), "delete");
    // Memory must NOT be deleted on Pending.
    let conn = db::open(&db).unwrap();
    assert!(db::get(&conn, &id).unwrap().is_some());
}

/// #1927-class — the argv token and the non-argv file channel are
/// contradictory ways to present ONE credential, so clap must refuse them
/// together at parse rather than silently preferring one.
#[test]
fn capability_and_capability_file_conflict_at_parse() {
    use clap::Parser as _;
    #[derive(clap::Parser)]
    struct TestCli {
        #[command(flatten)]
        args: DeleteArgs,
    }
    assert!(
        TestCli::try_parse_from([
            "x",
            "some-id",
            "--capability",
            "cap1:abc",
            "--capability-file",
            "/tmp/cap.tok",
        ])
        .is_err(),
        "--capability + --capability-file must conflict at parse"
    );
    let ok = TestCli::try_parse_from(["x", "some-id", "--capability-file", "/tmp/cap.tok"])
        .expect("--capability-file alone must parse");
    assert_eq!(
        ok.args.capability_file.as_deref(),
        Some(std::path::Path::new("/tmp/cap.tok"))
    );
    let plain = TestCli::try_parse_from(["x", "some-id"]).expect("plain parse");
    assert!(plain.args.capability.is_none() && plain.args.capability_file.is_none());
}
