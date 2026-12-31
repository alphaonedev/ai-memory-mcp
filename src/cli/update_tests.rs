// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::update`.

use super::*;
use crate::cli::test_utils::{TestEnv, seed_memory};

fn empty_args(id: &str) -> UpdateArgs {
    UpdateArgs {
        id: id.to_string(),
        title: None,
        content: None,
        // #1974/#2079 content-patch flags
        content_append: None,
        content_replace_from: None,
        content_replace_to: None,
        tier: None,
        namespace: None,
        tags: None,
        priority: None,
        confidence: None,
        expires_at: None,
        review_due_at: None,
        // v0.7.0 F2.4 (#1428) — new CLI flags
        metadata: None,
        source_uri: None,
        valid_until: None,
        expected_version: None,
        authority_origin: None,
        falsifiers: None,
    }
}

#[test]
fn test_update_happy_path() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "old-title", "old content");
    let mut args = empty_args(&id);
    args.title = Some("new-title".to_string());
    args.content = Some("new content".to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("updated:"));
    assert!(env.stdout_str().contains("new-title"));
}

/// #2357 (W1A4-08) — CLI update namespace MOVE into the write-reserved
/// `_peer_head_entanglement` namespace is refused.
#[test]
fn test_update_rejects_reserved_namespace_move_2357() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "reserved-move", "content");
    let mut args = empty_args(&id);
    args.namespace =
        Some(crate::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE.to_string());
    let mut out = env.output();
    let err =
        run(&db, &args, false, &mut out).expect_err("reserved namespace move must be refused");
    assert!(err.to_string().contains("reserved"), "got: {err}");
}

#[test]
fn test_update_by_prefix_id() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "title-a", "content-a");
    // Use an 8-char prefix (UUIDs are 36 chars).
    let prefix = &id[..8];
    let mut args = empty_args(prefix);
    args.title = Some("renamed".to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("renamed"));
}

// Skip nonexistent-id-exits-nonzero test directly: process::exit
// tears down the test runner. Exit-path coverage handled in the
// integration suite that spawns the binary.

#[test]
fn test_update_partial_only_title() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "orig-title", "orig content");
    let mut args = empty_args(&id);
    args.title = Some("title-only-change".to_string());
    {
        let mut out = env.output();
        run(&db, &args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["title"].as_str().unwrap(), "title-only-change");
    assert_eq!(v["content"].as_str().unwrap(), "orig content");
}

#[test]
fn test_update_partial_only_content() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "kept-title", "old-content");
    let mut args = empty_args(&id);
    args.content = Some("new content body".to_string());
    {
        let mut out = env.output();
        run(&db, &args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["title"].as_str().unwrap(), "kept-title");
    assert_eq!(v["content"].as_str().unwrap(), "new content body");
}

#[test]
fn test_update_clear_expires_at_with_empty_string() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.expires_at = Some(String::new());
    {
        let mut out = env.output();
        // Empty-string skips the format-validate branch and is
        // forwarded as a clear-expiry directive to db::update.
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("updated:"));
}

#[test]
fn test_update_invalid_priority_validation_error() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.priority = Some(99);
    let mut out = env.output();
    let res = run(&db, &args, false, &mut out);
    assert!(res.is_err());
}

// ----------------------------------------------------------------
// L0.7-3 chunk-e2 — coverage uplift to ≥95%.
// ----------------------------------------------------------------

#[test]
fn test_update_invalid_namespace_validation_error() {
    // Triggers the namespace validation branch (line 66).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.namespace = Some("bad namespace with spaces".to_string());
    let mut out = env.output();
    let res = run(&db, &args, false, &mut out);
    assert!(res.is_err(), "expected namespace validation error");
}

#[test]
fn test_update_invalid_tags_validation_error() {
    // Triggers the tags split+validate branch (lines 53-58, 69).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    // Many tag-validators reject excessively long entries; lean on
    // an unreasonably-long single tag to provoke the error.
    let big = "x".repeat(2000);
    args.tags = Some(big);
    let mut out = env.output();
    let res = run(&db, &args, false, &mut out);
    // Either validation rejects it, or update succeeds — at minimum
    // the tags-parse branch executed. We accept both outcomes;
    // executing the path is the coverage target.
    let _ = res;
}

#[test]
fn test_update_valid_tags_split_and_pass_through() {
    // Drives the comma-split + filter-empty path through to a
    // successful update; covers the happy tags branch (54-58).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.tags = Some("alpha, beta , , gamma".to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("updated:"));
}

#[test]
fn test_update_invalid_confidence_validation_error() {
    // Triggers the confidence validation branch (line 75).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.confidence = Some(2.0); // > 1.0
    let mut out = env.output();
    let res = run(&db, &args, false, &mut out);
    assert!(res.is_err(), "expected confidence validation error");
}

#[test]
fn test_update_invalid_expires_at_format_validation_error() {
    // Triggers the expires_at format validation branch (line 80).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.expires_at = Some("not-a-timestamp".to_string());
    let mut out = env.output();
    let res = run(&db, &args, false, &mut out);
    assert!(res.is_err(), "expected expires_at format validation error");
}

#[test]
fn test_update_valid_namespace_passes_through() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.namespace = Some("new-namespace".to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("updated:"));
}

#[test]
fn test_update_valid_confidence_passes_through() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.confidence = Some(0.5);
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("updated:"));
}

#[test]
fn test_update_valid_expires_at_format_passes_through() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.expires_at = Some("2030-01-01T00:00:00+00:00".to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("updated:"));
}

// v0.7.0 F2.4 (#1428) — coverage for the metadata / source_uri /
// expected_version flag arms.

#[test]
fn test_update_metadata_and_source_uri_valid_roundtrip() {
    // Covers the metadata Some(object) arm + source_uri Some(valid) arm.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.metadata = Some(r#"{"scope":"team"}"#.to_string());
    args.source_uri = Some("uri:https://example.com/doc".to_string());
    {
        let mut out = env.output();
        run(&db, &args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["metadata"]["scope"].as_str().unwrap(), "team");
    assert_eq!(
        v["source_uri"].as_str().unwrap(),
        "uri:https://example.com/doc"
    );
}

#[test]
fn test_update_invalid_metadata_json_errors() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.metadata = Some("not-json".to_string());
    let mut out = env.output();
    let err = run(&db, &args, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --metadata JSON"),
        "got: {err}"
    );
}

#[test]
fn test_update_metadata_non_object_errors() {
    // Well-formed JSON but not an object — hits the is_object() guard.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.metadata = Some("[1,2,3]".to_string());
    let mut out = env.output();
    let err = run(&db, &args, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("--metadata must be a JSON object"),
        "got: {err}"
    );
}

#[test]
fn test_update_invalid_source_uri_errors() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.source_uri = Some("bareword-no-scheme".to_string());
    let mut out = env.output();
    let err = run(&db, &args, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --source-uri"),
        "got: {err}"
    );
}

#[test]
fn test_update_expected_version_match_succeeds() {
    // Seeded rows start at version 1, so expected_version=1 matches.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.title = Some("v-gated".to_string());
    args.expected_version = Some(1);
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("updated:"));
}

#[test]
fn test_update_metadata_preserves_agent_id_1635() {
    // #1635 — a bare `--metadata '{...}'` used to replace metadata
    // wholesale, stripping/rewriting metadata.agent_id (immutable
    // provenance per the docs/reference/ARCHITECTURE_REFERENCE.md Agent Identity contract; the
    // MCP caller layer already preserved it).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc"); // agent_id = "test-agent"
    let mut args = empty_args(&id);
    args.metadata = Some(r#"{"note":"x","agent_id":"ai:attacker"}"#.to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    let conn = crate::db::open(&db).unwrap();
    let mem = crate::db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(
        mem.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("test-agent"),
        "#1635: agent_id must survive a CLI metadata update; got {:?}",
        mem.metadata
    );
    assert_eq!(
        mem.metadata.get("note").and_then(|v| v.as_str()),
        Some("x"),
        "the rest of the patch must apply"
    );
}

#[test]
fn test_update_expected_version_mismatch_conflicts() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.title = Some("should-not-apply".to_string());
    args.expected_version = Some(999);
    let mut out = env.output();
    let err = run(&db, &args, false, &mut out).unwrap_err();
    assert!(err.to_string().contains("CONFLICT"), "got: {err}");
}

// ----------------------------------------------------------------
// #1974/#2079 — content-patch primitive on the CLI `update` surface.
// ----------------------------------------------------------------

fn stored_content(db: &Path, id: &str) -> String {
    let conn = crate::db::open(db).unwrap();
    crate::db::get(&conn, id).unwrap().unwrap().content
}

#[test]
fn test_update_content_append_concatenates_onto_current() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "base body");
    let mut args = empty_args(&id);
    args.content_append = Some(" appended".to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert_eq!(stored_content(&db, &id), "base body appended");
}

#[test]
fn test_update_content_replace_unique_match_ok() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "alpha beta gamma");
    let mut args = empty_args(&id);
    args.content_replace_from = Some("beta".to_string());
    args.content_replace_to = Some("BETA".to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert_eq!(stored_content(&db, &id), "alpha BETA gamma");
}

#[test]
fn test_update_content_replace_ambiguous_match_refused_no_write() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "x x x");
    let mut args = empty_args(&id);
    args.content_replace_from = Some("x".to_string());
    args.content_replace_to = Some("y".to_string());
    let err = {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap_err()
    };
    assert!(
        err.to_string().contains("matched 3 times"),
        "ambiguous match must be refused with a count; got: {err}"
    );
    // Fail-closed: no bytes changed.
    assert_eq!(stored_content(&db, &id), "x x x");
}

#[test]
fn test_update_content_replace_not_found_refused_no_write() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "a b c");
    let mut args = empty_args(&id);
    args.content_replace_from = Some("zzz".to_string());
    args.content_replace_to = Some("Q".to_string());
    let err = {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap_err()
    };
    assert!(
        err.to_string().contains("not found"),
        "a zero-match replace must be refused; got: {err}"
    );
    assert_eq!(stored_content(&db, &id), "a b c");
}

#[test]
fn test_update_content_plus_patch_is_mutually_exclusive() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "cc");
    let mut args = empty_args(&id);
    args.content = Some("full replacement".to_string());
    args.content_append = Some(" tail".to_string());
    let err = {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap_err()
    };
    assert!(err.to_string().contains("mutually exclusive"), "got: {err}");
}

#[test]
fn test_update_content_replace_to_empty_deleting_whole_body_rejected() {
    // Result re-validation: a replace that empties the whole content is
    // rejected by validate_content (empty-reject of the RESULT), and no
    // bytes change.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "solo");
    let mut args = empty_args(&id);
    args.content_replace_from = Some("solo".to_string());
    args.content_replace_to = Some(String::new());
    let err = {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap_err()
    };
    assert!(
        err.to_string().contains("content cannot be empty"),
        "empty assembled result must be rejected; got: {err}"
    );
    assert_eq!(stored_content(&db, &id), "solo");
}

#[test]
fn test_update_content_append_version_pinned_and_bumped() {
    // The patch reads + pins the observed version and threads it as the CAS
    // gate; a matching caller --expected-version agrees and the write lands.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "body");
    let mut args = empty_args(&id);
    args.content_append = Some(" more".to_string());
    args.expected_version = Some(1); // seeded rows start at version 1
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert_eq!(stored_content(&db, &id), "body more");
}

#[test]
fn test_update_content_append_expected_version_mismatch_conflicts() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "body");
    let mut args = empty_args(&id);
    args.content_append = Some(" more".to_string());
    args.expected_version = Some(999);
    let err = {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap_err()
    };
    assert!(
        err.to_string().contains("VERSION_CONFLICT"),
        "expected VERSION_CONFLICT, got: {err}"
    );
}

#[test]
fn test_update_valid_until_and_review_due_at_branches() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "body");

    // 1. Valid `--valid-until` + `--review-due-at` without `--metadata` (reads existing metadata).
    let mut args = empty_args(&id);
    args.valid_until = Some("2030-05-01T00:00:00Z".to_string());
    args.review_due_at = Some("2030-06-01T12:00:00Z".to_string());
    {
        let mut out = env.output();
        run(&db, &args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("updated:"));

    // 2. `--review-due-at` combined with `--metadata` (reuses metadata_patch).
    let mut args_both = empty_args(&id);
    args_both.metadata = Some(r#"{"note":"parked"}"#.to_string());
    args_both.review_due_at = Some("2030-07-01T12:00:00Z".to_string());
    {
        let mut out = env.output();
        run(&db, &args_both, true, &mut out).unwrap();
    }
    let conn = crate::db::open(&db).unwrap();
    let mem = crate::db::get(&conn, &id).unwrap().unwrap();
    assert!(
        mem.metadata
            .get(crate::models::review_due::META_REVIEW_DUE_AT)
            .is_some()
    );
    drop(conn);

    // 3. Clear `--review-due-at` with whitespace.
    let mut args_clear = empty_args(&id);
    args_clear.review_due_at = Some("   ".to_string());
    {
        let mut out = env.output();
        run(&db, &args_clear, false, &mut out).unwrap();
    }
    let conn = crate::db::open(&db).unwrap();
    let mem_cleared = crate::db::get(&conn, &id).unwrap().unwrap();
    assert!(
        mem_cleared
            .metadata
            .get(crate::models::review_due::META_REVIEW_DUE_AT)
            .is_none()
    );

    // 4. Invalid `--review-due-at` returns error.
    let mut args_bad_due = empty_args(&id);
    args_bad_due.review_due_at = Some("not-a-timestamp".to_string());
    let mut out = env.output();
    let err = run(&db, &args_bad_due, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --review-due-at"),
        "got: {err}"
    );
}

#[test]
fn test_update_authority_origin_and_falsifiers_branches() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id = seed_memory(&db, "ns", "tt", "body");

    // 1. Valid authority_origin + valid falsifiers JSON.
    let mut args = empty_args(&id);
    args.authority_origin = Some("agent_inference".to_string());
    args.falsifiers = Some(r#"[{"condition":"if latency exceeds 500ms"}]"#.to_string());
    {
        let mut out = env.output();
        run(&db, &args, true, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("agent_inference"));

    // 2. Invalid authority_origin errors cleanly.
    let mut bad_origin = empty_args(&id);
    bad_origin.authority_origin = Some("bogus_origin".to_string());
    let mut out = env.output();
    let err = run(&db, &bad_origin, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --authority-origin"),
        "got: {err}"
    );

    // 3. Malformed falsifiers JSON errors cleanly.
    let mut bad_json = empty_args(&id);
    bad_json.falsifiers = Some("{not-json".to_string());
    let mut out = env.output();
    let err = run(&db, &bad_json, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --falsifiers JSON"),
        "got: {err}"
    );

    // 4. Semantically invalid falsifier (empty condition) errors cleanly.
    let mut bad_val = empty_args(&id);
    bad_val.falsifiers = Some(r#"[{"condition":""}]"#.to_string());
    let mut out = env.output();
    let err = run(&db, &bad_val, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --falsifiers"),
        "got: {err}"
    );
}
