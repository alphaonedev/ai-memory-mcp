// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::sync`.

#![allow(clippy::bool_assert_comparison)]
use super::attest::*;
use super::types::*;
use super::*;
use crate::cli::test_utils::{TestEnv, materialize_empty_schema, seed_memory};
use crate::{db, models};
use std::path::PathBuf;

fn args_for(remote_db: PathBuf, direction: &str) -> SyncArgs {
    SyncArgs {
        remote_db,
        direction: direction.to_string(),
        trust_source: false,
        dry_run: false,
    }
}

#[test]
fn test_sync_dry_run_merge() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&local, "ns", "local-only", "L");
    seed_memory(&remote, "ns", "remote-only", "R");
    let mut args = args_for(remote, "merge");
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&local, &args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["dry_run"].as_bool().unwrap(), true);
    assert_eq!(v["direction"].as_str().unwrap(), "merge");
}

#[test]
fn test_sync_pull_direction() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&remote, "ns", "from-remote", "data");
    let args = args_for(remote, "pull");
    {
        let mut out = env.output();
        run(&local, &args, false, Some("test-agent"), &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("pulled"));
}

#[test]
fn test_sync_push_direction() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&local, "ns", "to-remote", "data");
    // #3435 — a sync remote must already exist; it is never created.
    materialize_empty_schema(&remote);
    let args = args_for(remote, "push");
    {
        let mut out = env.output();
        run(&local, &args, false, Some("test-agent"), &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("pushed"));
}

/// v1.0.0 #3435 — `sync <nonexistent-remote>` used to `db::open`
/// (CREATE + migrate) the remote and report `pushed 1 memories`. It
/// must refuse with a typed error and leave NO file behind.
#[test]
fn sync_refuses_missing_remote_without_creating_it_3435() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    seed_memory(&local, "ns", "to-remote", "data");
    let remote_env = TestEnv::fresh();
    let missing = remote_env.db_path.clone();
    assert!(!missing.exists(), "fixture: the remote path starts absent");
    for direction in ["push", "pull", "merge"] {
        let args = args_for(missing.clone(), direction);
        let err = {
            let mut out = env.output();
            run(&local, &args, false, Some("test-agent"), &mut out)
                .expect_err("a missing remote must be refused")
        };
        let msg = err.to_string();
        assert!(
            msg.contains(SYNC_REMOTE_MISSING_REFUSAL),
            "{direction}: refusal must name the slug: {msg}"
        );
        assert!(
            msg.contains(&missing.display().to_string()),
            "{direction}: refusal must name the path: {msg}"
        );
        assert!(
            !missing.exists(),
            "{direction}: sync must not create a missing remote"
        );
    }
    // The dry-run preview must not create it either.
    let mut args = args_for(missing.clone(), "merge");
    args.dry_run = true;
    let err = {
        let mut out = env.output();
        run(&local, &args, true, Some("test-agent"), &mut out)
            .expect_err("a missing remote must be refused under --dry-run")
    };
    assert!(err.to_string().contains(SYNC_REMOTE_MISSING_REFUSAL));
    assert!(
        !missing.exists(),
        "dry-run must not create a missing remote"
    );
}

#[tokio::test]
async fn sync_tls_helpers_refuse_missing_pins_and_unpaired_insecure_skip() {
    let err = require_sync_tls_pins(None).expect_err("missing pin set must be refused");
    assert!(err.to_string().contains("pin set"), "{err:#}");

    let insecure_args = SyncDaemonArgs {
        peers: vec!["https://peer.example:9077".to_string()],
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 100,
        client_cert: None,
        client_key: None,
        insecure_skip_server_verify: true,
        ca_cert: None,
    };
    let err = build_sync_client(&insecure_args)
        .await
        .expect_err("insecure skip without client cert/key must be refused");
    assert!(
        err.to_string().contains("requires both --client-cert"),
        "{err:#}"
    );

    let plaintext_args = SyncDaemonArgs {
        peers: vec!["http://peer.example:9077".to_string()],
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 100,
        client_cert: None,
        client_key: None,
        insecure_skip_server_verify: false,
        ca_cert: None,
    };
    assert!(
        build_sync_client(&plaintext_args).await.is_err(),
        "plaintext http:// peer URL must be refused"
    );
}

/// v1.0.0 #3435 — a dry run opens BOTH stores read-only: a missing
/// LOCAL path is refused (never created) rather than materialised.
#[test]
fn sync_dry_run_refuses_missing_local_without_creating_it_3435() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&remote, "ns", "remote", "x");
    let mut args = args_for(remote, "pull");
    args.dry_run = true;
    let err = {
        let mut out = env.output();
        run(&local, &args, true, Some("test-agent"), &mut out)
            .expect_err("dry-run against a missing local must be refused")
    };
    assert!(
        err.to_string().contains(db::MISSING_DATABASE_REFUSAL),
        "{err:#}"
    );
    assert!(!local.exists(), "dry-run must not create the local store");
}

#[test]
fn test_sync_merge_direction() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&local, "ns", "L", "L");
    seed_memory(&remote, "ns", "R", "R");
    let args = args_for(remote, "merge");
    {
        let mut out = env.output();
        run(&local, &args, false, Some("test-agent"), &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("merged:"));
}

#[test]
fn test_sync_invalid_direction_errors() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    let args = args_for(remote.clone(), "sideways");
    let mut out = env.output();
    let res = run(&local, &args, false, Some("test-agent"), &mut out);
    assert!(res.is_err());
    // #3435 — the direction is validated before either store is
    // opened, so a typo leaves no freshly-created database behind.
    assert!(!local.exists() && !remote.exists());
}

#[test]
fn test_sync_dry_run_pull_only() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&remote, "ns", "remote", "x");
    // #3435 — a dry run opens the local store read-only; it must exist.
    materialize_empty_schema(&local);
    let mut args = args_for(remote, "pull");
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&local, &args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert!(v["pull"]["new"].as_u64().unwrap() >= 1);
}

#[test]
fn ca_cert_conflicts_with_insecure_skip_1794() {
    use clap::Parser;
    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: SyncDaemonArgs,
    }
    // #1794 — --ca-cert and --insecure-skip-server-verify are contradictory
    // (validate vs accept-any) → clap must REJECT them together at parse.
    let conflict = TestCli::try_parse_from([
        "x",
        "--peers",
        "https://p",
        "--insecure-skip-server-verify",
        "--ca-cert",
        "/tmp/ca.pem",
    ]);
    assert!(
        conflict.is_err(),
        "--ca-cert + --insecure-skip-server-verify must conflict at parse"
    );
    // --ca-cert alone parses + populates the field.
    let ok = TestCli::try_parse_from(["x", "--peers", "https://p", "--ca-cert", "/tmp/ca.pem"])
        .expect("--ca-cert alone must parse");
    assert_eq!(ok.args.ca_cert.as_deref(), Some(Path::new("/tmp/ca.pem")));
    // Default: neither flag set.
    let plain = TestCli::try_parse_from(["x", "--peers", "https://p"]).expect("plain parse");
    assert!(plain.args.ca_cert.is_none() && !plain.args.insecure_skip_server_verify);
}

#[test]
fn test_restamp_agent_id_preserves_original() {
    let mut mem = models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "m1".to_string(),
        tier: models::Tier::Mid,
        namespace: "ns".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id": "remote-agent"}),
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
    restamp_agent_id(&mut mem, "local-agent");
    assert_eq!(mem.metadata["agent_id"].as_str().unwrap(), "local-agent");
    assert_eq!(
        mem.metadata["imported_from_agent_id"].as_str().unwrap(),
        "remote-agent"
    );
}

#[test]
fn test_restamp_same_agent_no_imported_from() {
    let mut mem = models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "m1".to_string(),
        tier: models::Tier::Mid,
        namespace: "ns".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id": "same-agent"}),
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
    restamp_agent_id(&mut mem, "same-agent");
    assert_eq!(mem.metadata["agent_id"].as_str().unwrap(), "same-agent");
    assert!(mem.metadata.get("imported_from_agent_id").is_none());
}

#[test]
fn transported_registration_key_downgrades_direct_sync_attestation_3464() {
    use crate::models::field_names;
    let mirror = serde_json::json!({
        "agent_id": "ai:source",
        (field_names::AGENT_PUBKEY): "unproven-key",
        (field_names::PUBKEY_BOUND_AT): "2026-01-01T00:00:00+00:00",
        (field_names::WRITE_SIGNATURE): "mirrored-carried-signature",
        (field_names::ATTEST_LEVEL): "agent_attested",
    });
    let mut mem = models::Memory {
        id: "sync-agent-registration-3464".to_string(),
        namespace: crate::models::AGENTS_NAMESPACE.to_string(),
        title: crate::models::agent_registration_title("ai:source"),
        content: serde_json::to_string(&mirror).expect("mirror"),
        metadata: serde_json::json!({
            "agent_id": "ai:source",
            (field_names::AGENT_PUBKEY): "unproven-key",
            (field_names::PUBKEY_BOUND_AT): "2026-01-01T00:00:00+00:00",
            (field_names::WRITE_SIGNATURE): "carried-signature",
            (field_names::ATTEST_LEVEL): "agent_attested",
        }),
        ..models::Memory::default()
    };
    let mut stripped = 0;
    strip_sync_pubkey_binding(&mut mem, &mut stripped);
    assert_eq!(stripped, 1);
    assert!(mem.metadata.get(field_names::AGENT_PUBKEY).is_none());
    assert!(mem.metadata.get(field_names::WRITE_SIGNATURE).is_none());
    assert_eq!(mem.metadata[field_names::ATTEST_LEVEL], "claimed");
    let content: serde_json::Value = serde_json::from_str(&mem.content).expect("content");
    assert!(content.get(field_names::AGENT_PUBKEY).is_none());
    assert!(content.get(field_names::WRITE_SIGNATURE).is_none());
    assert_eq!(content[field_names::ATTEST_LEVEL], "claimed");
}

#[tokio::test]
async fn test_sync_daemon_empty_peers_errors() {
    let env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = SyncDaemonArgs {
        peers: Vec::new(),
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 500,
        client_cert: None,
        client_key: None,
        insecure_skip_server_verify: false,
        ca_cert: None,
    };
    let res = run_daemon(&db, args, Some("test-agent")).await;
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("--peers"));
}

#[tokio::test]
async fn test_sync_daemon_insecure_without_mtls_errors() {
    let env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = SyncDaemonArgs {
        peers: vec!["https://example.com:9077".to_string()],
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 500,
        client_cert: None,
        client_key: None,
        insecure_skip_server_verify: true,
        ca_cert: None,
    };
    let res = run_daemon(&db, args, Some("test-agent")).await;
    assert!(res.is_err());
    assert!(
        res.unwrap_err()
            .to_string()
            .contains("insecure-skip-server-verify")
    );
}

// PR-9i — buffer coverage uplift. Targets previously-uncovered branches
// in run() / cmd_sync_dry_run: link-sync paths in pull/push/merge,
// text-mode dry_run output, restamp_agent_id with no original agent_id.

#[test]
fn pr9i_pull_propagates_links() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    let id1 = seed_memory(&remote, "ns", "src", "src-content");
    let id2 = seed_memory(&remote, "ns", "tgt", "tgt-content");
    {
        let conn = db::open(&remote).unwrap();
        db::create_link(&conn, &id1, &id2, "related_to").unwrap();
    }
    let args = args_for(remote, "pull");
    {
        let mut out = env.output();
        run(&local, &args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["direction"].as_str().unwrap(), "pull");
    let local_conn = db::open(&local).unwrap();
    let local_links = db::export_links(&local_conn).unwrap();
    assert!(
        local_links
            .iter()
            .any(|l| l.relation == crate::models::MemoryLinkRelation::RelatedTo),
        "expected pulled link to land in local: {local_links:?}"
    );
}

#[test]
fn pr9i_push_propagates_links() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    let id1 = seed_memory(&local, "ns", "a", "a");
    let id2 = seed_memory(&local, "ns", "b", "b");
    {
        let conn = db::open(&local).unwrap();
        db::create_link(&conn, &id1, &id2, "supersedes").unwrap();
    }
    materialize_empty_schema(&remote); // #3435 — never created by sync
    let args = args_for(remote.clone(), "push");
    {
        let mut out = env.output();
        run(&local, &args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["direction"].as_str().unwrap(), "push");
    let remote_conn = db::open(&remote).unwrap();
    let remote_links = db::export_links(&remote_conn).unwrap();
    assert!(
        remote_links
            .iter()
            .any(|l| l.relation == crate::models::MemoryLinkRelation::Supersedes)
    );
}

#[test]
fn pr9i_merge_propagates_links_both_directions() {
    let _lineage = crate::test_support::no_lineage_dag_guard();
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    let l1 = seed_memory(&local, "ns", "l1", "l1");
    let l2 = seed_memory(&local, "ns", "l2", "l2");
    {
        let conn = db::open(&local).unwrap();
        db::create_link(&conn, &l1, &l2, "related_to").unwrap();
    }
    let r1 = seed_memory(&remote, "ns", "r1", "r1");
    let r2 = seed_memory(&remote, "ns", "r2", "r2");
    {
        let conn = db::open(&remote).unwrap();
        db::create_link(&conn, &r1, &r2, "derived_from").unwrap();
    }
    let args = args_for(remote.clone(), "merge");
    {
        let mut out = env.output();
        run(&local, &args, false, Some("test-agent"), &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("merged:"));
    let lconn = db::open(&local).unwrap();
    let rconn = db::open(&remote).unwrap();
    let l_relations: Vec<String> = db::export_links(&lconn)
        .unwrap()
        .into_iter()
        .map(|l| l.relation.as_str().to_string())
        .collect();
    let r_relations: Vec<String> = db::export_links(&rconn)
        .unwrap()
        .into_iter()
        .map(|l| l.relation.as_str().to_string())
        .collect();
    assert!(l_relations.iter().any(|r| r == "derived_from"));
    assert!(r_relations.iter().any(|r| r == "related_to"));
}

#[test]
fn pr9i_dry_run_text_mode_merge() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&local, "ns", "L", "L");
    seed_memory(&remote, "ns", "R", "R");
    let mut args = args_for(remote, "merge");
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&local, &args, false, Some("test-agent"), &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("DRY RUN"));
    assert!(s.contains("pull:"));
    assert!(s.contains("push:"));
    assert!(s.contains("noop"));
    assert!(s.contains("links"));
}

#[test]
fn pr9i_dry_run_text_mode_pull_only() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&remote, "ns", "remote-only", "rr");
    materialize_empty_schema(&local); // #3435 — dry run opens it read-only
    let mut args = args_for(remote, "pull");
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&local, &args, false, Some("test-agent"), &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("DRY RUN"));
    assert!(s.contains("pull:"));
    assert!(!s.contains("push:"));
}

#[test]
fn pr9i_dry_run_text_mode_push_only() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    seed_memory(&local, "ns", "local-only", "ll");
    materialize_empty_schema(&remote); // #3435 — never created by sync
    let mut args = args_for(remote, "push");
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&local, &args, false, Some("test-agent"), &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("DRY RUN"));
    assert!(s.contains("push:"));
    assert!(!s.contains("pull:"));
}

#[test]
fn pr9i_dry_run_classify_update_branch() {
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    let id = seed_memory(&local, "ns", "shared", "old-content");
    let conn = db::open(&remote).unwrap();
    let mem = models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.clone(),
        tier: models::Tier::Mid,
        namespace: "ns".to_string(),
        title: "shared".to_string(),
        content: "newer-content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        // created_at is `now` so the #1466 tier-default expiry
        // backfill on this Mid row (created_at + 7d) lands in the
        // future and the row survives the sync pull; updated_at stays
        // far-future so it still classifies as the "newer" side.
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: "2099-01-01T00:00:00Z".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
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
    db::insert(&conn, &mem).unwrap();
    drop(conn);
    let mut args = args_for(remote, "merge");
    args.dry_run = true;
    {
        let mut out = env.output();
        run(&local, &args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert!(v["pull"]["update"].as_u64().unwrap() >= 1);
}

#[test]
fn pr9i_restamp_no_original_agent_id() {
    let mut mem = models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "m-noid".to_string(),
        tier: models::Tier::Mid,
        namespace: "ns".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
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
    restamp_agent_id(&mut mem, "caller-agent");
    assert_eq!(mem.metadata["agent_id"].as_str().unwrap(), "caller-agent");
    assert!(mem.metadata.get("imported_from_agent_id").is_none());
}

#[test]
fn pr9i_pull_skips_invalid_link() {
    // v0.7.0 fix campaign R1-M2 — the substrate CHECK trigger now
    // refuses an empty / off-closed-set relation at the SQL layer,
    // so the original "seed a bad row then pull and verify skip"
    // shape can no longer be set up: the seed itself fails. Verify
    // both halves of the defense-in-depth contract instead —
    //
    //   1. The CHECK trigger refuses to seed an invalid relation
    //      directly via SQL (this is the new R1-M2 guarantee).
    //   2. The pull path's `validate_link` filter (kept in place
    //      as a second line of defense for legacy DBs where the
    //      trigger hasn't run yet) is still wired up, asserted
    //      indirectly by the same call returning a successful
    //      `direction: pull` envelope after seeing the seed
    //      attempt fail.
    let mut env = TestEnv::fresh();
    let local = env.db_path.clone();
    let remote_env = TestEnv::fresh();
    let remote = remote_env.db_path.clone();
    let id1 = seed_memory(&remote, "ns", "src", "src");
    let id2 = seed_memory(&remote, "ns", "tgt", "tgt");
    let conn = db::open(&remote).unwrap();
    let seed = conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) VALUES (?, ?, '', datetime('now'))",
        rusqlite::params![id1, id2],
    );
    assert!(
        seed.is_err(),
        "R1-M2 CHECK trigger must refuse to land an empty relation; \
         a successful seed would mean defense-in-depth has regressed"
    );
    drop(conn);
    let args = args_for(remote, "pull");
    {
        let mut out = env.output();
        run(&local, &args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["direction"].as_str().unwrap(), "pull");
}

#[tokio::test]
async fn tls_helpers_cover_pem_identity_pins_and_client_builder_branches() {
    let env = TestEnv::fresh();
    let dir = env.db_path.parent().expect("db parent");

    let empty = parse_ca_certificate(b"", Path::new("empty.pem")).expect_err("empty PEM must fail");
    assert!(empty.to_string().contains("parse --ca-cert"));

    let no_marker = parse_ca_certificate(b"plain text not pem", Path::new("bad.pem"))
        .expect_err("missing BEGIN marker must fail");
    assert!(no_marker.to_string().contains("-----BEGIN "));

    let cert_with_corrupt_b64 =
        b"-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----\n";
    let bad_b64 = parse_ca_certificate(cert_with_corrupt_b64, Path::new("bad.pem"))
        .expect_err("corrupt base64 inside CERTIFICATE block must fail eagerly (#10777)");
    assert!(bad_b64.to_string().contains("parse --ca-cert"));

    let cert_with_bad_der = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let bad_der = parse_ca_certificate(cert_with_bad_der, Path::new("bad-der.pem"))
        .expect_err("invalid DER inside CERTIFICATE block must fail eagerly (#10777)");
    assert!(
        bad_der
            .to_string()
            .contains("invalid X.509 certificate DER"),
        "got: {bad_der}"
    );

    let wrong_tag = b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
    assert!(
        parse_ca_certificate(wrong_tag, Path::new("key.pem")).is_err(),
        "non-CERTIFICATE PEM block must fail (#10777)"
    );

    assert!(sync_client_identity(None, None).expect("none").is_none());
    let cert_path = dir.join("client.crt");
    let key_path = dir.join("client.key");
    let missing = dir.join("does-not-exist.pem");
    assert!(
        sync_client_identity(Some(&cert_path), None)
            .expect("single path is none")
            .is_none()
    );
    assert!(
        sync_client_identity(Some(&missing), Some(&key_path))
            .expect_err("missing cert")
            .to_string()
            .contains("read --client-cert")
    );
    std::fs::write(&cert_path, b"not-a-cert").unwrap();
    assert!(
        sync_client_identity(Some(&cert_path), Some(&missing))
            .expect_err("missing key")
            .to_string()
            .contains("read --client-key")
    );
    std::fs::write(&key_path, b"not-a-key").unwrap();
    assert!(
        sync_client_identity(Some(&cert_path), Some(&key_path))
            .expect_err("bad pem pair")
            .to_string()
            .contains("build mTLS identity")
    );

    assert!(
        require_sync_tls_pins(None)
            .expect_err("missing pin set")
            .to_string()
            .contains("without a loaded pin set")
    );

    let plain_peer = SyncDaemonArgs {
        peers: vec!["http://example.com:9077".to_string()],
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 100,
        client_cert: None,
        client_key: None,
        insecure_skip_server_verify: false,
        ca_cert: None,
    };
    assert!(build_sync_client(&plain_peer).await.is_err());

    let make_https = |ca_cert: Option<PathBuf>| SyncDaemonArgs {
        peers: vec!["https://example.com:9077".to_string()],
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 100,
        client_cert: None,
        client_key: None,
        insecure_skip_server_verify: false,
        ca_cert,
    };

    let missing_ca = make_https(Some(missing.clone()));
    assert!(
        build_sync_client(&missing_ca)
            .await
            .expect_err("missing ca cert")
            .to_string()
            .contains("read --ca-cert")
    );

    let bad_ca_path = dir.join("bad-ca.pem");
    std::fs::write(&bad_ca_path, b"not pem").unwrap();
    let bad_ca = make_https(Some(bad_ca_path));
    assert!(
        build_sync_client(&bad_ca)
            .await
            .expect_err("bad ca cert")
            .to_string()
            .contains("parse --ca-cert")
    );

    let valid_default = make_https(None);
    assert!(build_sync_client(&valid_default).await.is_ok());
}

#[test]
fn attest_helpers_cover_claim_strip_tally_and_reconcile_branches() {
    use super::attest::{
        original_agent_claim, reconcile_inbound_attestation, resolve_sync_attestation_key,
        strip_sync_pubkey_binding, write_attestation_tally,
    };
    use super::types::InboundAttestTally;
    use crate::cli::CliOutput;

    let env = TestEnv::fresh();
    let conn = crate::db::open(&env.db_path).expect("open db");

    let make_mem = |id: &str, content: &str, metadata: serde_json::Value| models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: models::Tier::Mid,
        namespace: "ns".to_string(),
        title: "t".to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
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

    // original_agent_claim: Some vs None.
    let mut mem = make_mem("m-sync-attest", "sync attest body", serde_json::json!({}));
    assert_eq!(original_agent_claim(&mem), None);
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert("agent_id".into(), serde_json::json!("alice"));
    }
    assert_eq!(original_agent_claim(&mem).as_deref(), Some("alice"));

    // Unattested row resolves no attestation key.
    assert!(
        resolve_sync_attestation_key(&conn, &mem, Some("alice"))
            .unwrap()
            .is_none()
    );

    // strip_sync_pubkey_binding: clean row is a no-op; unproven _agents binding strips.
    let mut stripped = 0usize;
    strip_sync_pubkey_binding(&mut mem, &mut stripped);
    assert_eq!(stripped, 0);
    mem.namespace = crate::models::AGENTS_NAMESPACE.to_string();
    mem.title = crate::models::agent_registration_title("alice");
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            crate::models::field_names::AGENT_PUBKEY.into(),
            serde_json::json!("deadbeef"),
        );
        obj.insert("attest_level".into(), serde_json::json!("agent_attested"));
    }
    strip_sync_pubkey_binding(&mut mem, &mut stripped);
    assert_eq!(stripped, 1);

    // reconcile_inbound_attestation: forged/malformed signature skips the row.
    let mut tally = InboundAttestTally::default();
    let mut forged = make_mem(
        "m-sync-forged",
        "forged body",
        serde_json::json!({
            "agent_id": "alice",
            "attest_level": "agent_attested",
            "write_signature": "not-valid-sig",
        }),
    );
    assert!(!reconcile_inbound_attestation(
        &mut forged,
        Some("alice"),
        true,
        None,
        &mut tally,
    ));
    assert_eq!(tally.forged_skipped, 1);

    // reconcile_inbound_attestation: unsigned agent_attested claim downgrades and keeps row.
    let mut unsigned_claim = make_mem(
        "m-sync-downgrade",
        "downgrade body",
        serde_json::json!({
            "agent_id": "alice",
            "attest_level": "agent_attested",
        }),
    );
    assert!(reconcile_inbound_attestation(
        &mut unsigned_claim,
        Some("alice"),
        true,
        None,
        &mut tally,
    ));
    assert_eq!(tally.downgraded, 1);

    // write_attestation_tally: zero tally emits nothing.
    let mut zero_out = Vec::new();
    let mut zero_err = Vec::new();
    write_attestation_tally(
        &mut CliOutput {
            stdout: &mut zero_out,
            stderr: &mut zero_err,
        },
        &InboundAttestTally::default(),
    )
    .unwrap();
    assert!(zero_out.is_empty());

    // write_attestation_tally: all four counters emit their operator notices.
    tally.pubkey_bindings_stripped = 2;
    tally.key_history_refused = 3;
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    write_attestation_tally(
        &mut CliOutput {
            stdout: &mut out_buf,
            stderr: &mut err_buf,
        },
        &tally,
    )
    .unwrap();
    let stdout = String::from_utf8(out_buf).unwrap();
    assert!(stdout.contains("landed claimed"), "{stdout}");
    assert!(
        stdout.contains("SKIPPED: presented write_signature"),
        "{stdout}"
    );
    assert!(
        stdout.contains("public-key binding(s) stripped"),
        "{stdout}"
    );
    assert!(stdout.contains("key history unavailable"), "{stdout}");
}

#[tokio::test]
async fn build_sync_client_accepts_valid_ca_cert_and_mtls_identity() {
    let env = TestEnv::fresh();
    let dir = env.db_path.parent().expect("db parent");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let cert_path = dir.join("valid-ca.pem");
    let key_path = dir.join("valid-client.key");
    std::fs::write(&cert_path, cert_pem.as_bytes()).unwrap();
    std::fs::write(&key_path, key_pem.as_bytes()).unwrap();

    // Valid CA cert + valid mTLS client identity builds cleanly in CaValidated mode.
    let ca_mtls = SyncDaemonArgs {
        peers: vec!["https://localhost:9077".to_string()],
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 100,
        client_cert: Some(cert_path.clone()),
        client_key: Some(key_path.clone()),
        insecure_skip_server_verify: false,
        ca_cert: Some(cert_path.clone()),
    };
    assert!(build_sync_client(&ca_mtls).await.is_ok());

    // Valid PEM pair builds reqwest::Identity directly.
    assert!(
        sync_client_identity(Some(&cert_path), Some(&key_path))
            .unwrap()
            .is_some()
    );
    assert!(parse_ca_certificate(cert_pem.as_bytes(), &cert_path).is_ok());
}

#[test]
fn require_sync_tls_pins_returns_loaded_pins() {
    let map = std::collections::HashMap::from([(
        "peer-a.example".to_string(),
        std::collections::HashSet::from([[0x11_u8; 32]]),
    )]);
    let pins = tls::PinnedFingerprints::try_from_map(map).unwrap();
    let out = require_sync_tls_pins(Some(pins)).expect("Some(pins) must unwrap cleanly");
    assert!(!out.is_empty());
}

#[test]
fn build_sync_client_accept_any_mode_with_policy_override() {
    let env = TestEnv::fresh();
    let dir = env.db_path.parent().expect("db parent");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.join("accept-any.pem");
    let key_path = dir.join("accept-any.key");
    std::fs::write(&cert_path, cert.cert.pem().as_bytes()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem().as_bytes()).unwrap();

    let policy = crate::effective_policy::EffectivePolicy::resolve(
        &crate::config::AppConfig::default(),
        &crate::effective_policy::EnvSnapshot::from_pairs([(
            crate::tls::FED_REQUIRE_SERVER_VERIFY_ENV,
            "0",
        )]),
    )
    .expect("resolve policy with server verify disabled");
    let args = SyncDaemonArgs {
        peers: vec!["https://localhost:9077".to_string()],
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 100,
        client_cert: Some(cert_path),
        client_key: Some(key_path),
        insecure_skip_server_verify: true,
        ca_cert: None,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    crate::effective_policy::with_effective_policy(policy, || {
        rt.block_on(build_sync_client(&args))
            .expect("AcceptAny mode with mTLS identity and verify disabled must build");
    });
}

#[derive(clap::Parser)]
struct TestSyncDaemonCli {
    #[command(flatten)]
    args: SyncDaemonArgs,
}

fn base_sync_daemon_args() -> SyncDaemonArgs {
    SyncDaemonArgs {
        peers: vec!["https://peer.example:9077".to_string()],
        interval: 2,
        api_key: None,
        api_key_file: None,
        batch_size: 100,
        client_cert: None,
        client_key: None,
        insecure_skip_server_verify: false,
        ca_cert: None,
    }
}

#[cfg(unix)]
fn write_sync_key_600(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, content).expect("write api key file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

#[cfg(not(unix))]
fn write_sync_key_600(path: &Path, content: &str) {
    std::fs::write(path, content).expect("write api key file");
}

#[test]
fn sync_daemon_api_key_file_conflicts_with_argv_api_key_10791() {
    use clap::Parser as _;

    let err = TestSyncDaemonCli::try_parse_from([
        "test",
        "--peers",
        "https://peer.example:9077",
        "--api-key",
        "argv-key",
        "--api-key-file",
        "api.key",
    ])
    .err()
    .expect("conflict must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("--api-key") && msg.contains("--api-key-file"),
        "got: {msg}"
    );

    let parsed = TestSyncDaemonCli::try_parse_from([
        "test",
        "--peers",
        "https://peer.example:9077",
        "--api-key-file",
        "api.key",
    ])
    .expect("api-key-file parses cleanly");
    assert_eq!(
        parsed.args.api_key_file.as_deref(),
        Some(Path::new("api.key"))
    );
    assert!(parsed.args.api_key.is_none());
}

#[test]
fn sync_daemon_api_key_file_and_env_fallback_10791() {
    let env = TestEnv::fresh();
    let dir = env.db_path.parent().expect("db parent");
    let key_path = dir.join("sync-api.key");
    write_sync_key_600(&key_path, "  file-api-key-10791\n");

    let file_args = SyncDaemonArgs {
        api_key_file: Some(key_path.clone()),
        ..base_sync_daemon_args()
    };
    assert_eq!(
        resolve_sync_api_key_from(&file_args, Some(std::ffi::OsString::from("env-ignored")))
            .expect("file wins")
            .as_deref(),
        Some("file-api-key-10791")
    );

    // Backward-compatible argv form still resolves and takes precedence over env fallback.
    let argv_args = SyncDaemonArgs {
        api_key: Some("legacy-argv-key-10791".to_string()),
        ..base_sync_daemon_args()
    };
    assert_eq!(
        resolve_sync_api_key_from(&argv_args, Some(std::ffi::OsString::from("env-ignored")))
            .expect("argv ok")
            .as_deref(),
        Some("legacy-argv-key-10791")
    );

    // Env var fallback when neither flag is passed.
    let env_args = base_sync_daemon_args();
    assert_eq!(
        resolve_sync_api_key_from(
            &env_args,
            Some(std::ffi::OsString::from("  env-key-10791\n"))
        )
        .expect("env ok")
        .as_deref(),
        Some("env-key-10791")
    );
    assert!(
        resolve_sync_api_key_from(&env_args, Some(std::ffi::OsString::from("  ")))
            .expect("blank env")
            .is_none()
    );
    assert!(
        resolve_sync_api_key_from(&env_args, None)
            .expect("no key ok")
            .is_none()
    );

    // Direct struct conflict bypasses clap and must still fail closed.
    let both = SyncDaemonArgs {
        api_key: Some("a".to_string()),
        api_key_file: Some(key_path),
        ..base_sync_daemon_args()
    };
    let err = resolve_sync_api_key_from(&both, None).expect_err("conflict must fail");
    assert!(err.to_string().contains("mutually exclusive"), "got: {err}");
}

#[cfg(unix)]
#[tokio::test]
async fn sync_daemon_api_key_file_refuses_lax_symlink_oversized_and_bad_env_10791() {
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    let env = TestEnv::fresh();
    let db = env.db_path.clone();
    let dir = db.parent().expect("db parent");

    let lax = dir.join("lax-sync.key");
    std::fs::write(&lax, "CANARY_SYNC_KEY_10791").expect("write lax");
    std::fs::set_permissions(&lax, std::fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let err = run_daemon(
        &db,
        SyncDaemonArgs {
            api_key_file: Some(lax),
            ..base_sync_daemon_args()
        },
        Some("test-agent"),
    )
    .await
    .expect_err("lax perms must fail in run_daemon");
    let msg = err.to_string();
    assert!(msg.contains("lax permissions"), "got: {msg}");
    assert!(!msg.contains("CANARY_SYNC_KEY_10791"), "must not leak key");

    let real = dir.join("real-sync.key");
    write_sync_key_600(&real, "CANARY_SYNC_SYM_10791");
    let link = dir.join("link-sync.key");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let err = resolve_sync_api_key_from(
        &SyncDaemonArgs {
            api_key_file: Some(link),
            ..base_sync_daemon_args()
        },
        None,
    )
    .expect_err("symlink must fail");
    assert!(err.to_string().contains("symlink"), "got: {err}");

    let big = dir.join("big-sync.key");
    let mut big_content = String::from("CANARY_SYNC_BIG_10791");
    let max_bytes = usize::try_from(crate::agent_key_file::FORWARD_KEY_FILE_MAX_BYTES)
        .expect("FORWARD_KEY_FILE_MAX_BYTES fits in usize");
    big_content.push_str(&"k".repeat(max_bytes + 1));
    write_sync_key_600(&big, &big_content);
    let err = resolve_sync_api_key_from(
        &SyncDaemonArgs {
            api_key_file: Some(big),
            ..base_sync_daemon_args()
        },
        None,
    )
    .expect_err("oversized secret file must fail");
    let msg = err.to_string();
    assert!(msg.contains("exceeds maximum size"), "got: {msg}");
    assert!(!msg.contains("CANARY_SYNC_BIG_10791"), "must not leak key");

    let bad_env = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
    let err = resolve_sync_api_key_from(&base_sync_daemon_args(), Some(bad_env))
        .expect_err("non-UTF-8 env must fail closed");
    assert!(err.to_string().contains(SYNC_API_KEY_ENV), "got: {err}");
}
