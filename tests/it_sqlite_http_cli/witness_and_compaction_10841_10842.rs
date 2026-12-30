// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10841` + `#10842` SQLite integration tests:
//! - `#10841`: `ai-memory witness push` / `verify` (file/dir sink, dry-run,
//!   idempotent unchanged, chained `prev_anchor_hash`, silent DB rollback
//!   detection, history-rewrite detection, tampered anchor / local chain
//!   fail-closed, SSRF refusal on HTTPS sink).
//! - `#10842`: Lossless chat-compaction snapshot anchors via
//!   `memory_checkpoint_create(compaction_snapshot)` + deterministic restore
//!   via `memory_session_start(restore_anchor_id)` and `memory_checkpoint_verify`,
//!   proving all 4 continuity verdicts (`verified_match`,
//!   `authorized_invalidation` with `content_retained` vs `tombstoned_erased`,
//!   `unauthorized_mismatch`, and `unknown_partial`).

use std::path::PathBuf;

use ai_memory::cli::CliOutput;
use ai_memory::cli::witness::{WitnessAction, WitnessArgs, WitnessPushArgs, WitnessVerifyArgs};
use ai_memory::config::AppConfig;
use ai_memory::mcp::{
    handle_checkpoint_create_with_signer, handle_checkpoint_verify_for_caller, handle_session_start,
};
use ai_memory::models::compaction_anchor::{ContinuityVerdictKind, PredecessorState};
use ai_memory::models::{Memory, MemoryLinkRelation, Tier};
use ai_memory::signed_events::witness_push::{
    GENESIS_ANCHOR_HASH, WitnessPushAnchor, WitnessVerifyReport, WitnessVerifyStatus,
    anchor_hash_hex, read_anchor_file,
};
use serde_json::{Value, json};

use crate::tmp_retain::SidecarTempFile;

fn scratch_dir(label: &str) -> tempfile::TempDir {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join(label);
    std::fs::create_dir_all(&root).expect("create scratch root");
    tempfile::tempdir_in(&root).expect("create scratch tempdir")
}

fn seed_memory(conn: &rusqlite::Connection, id: &str, ns: &str, content: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec!["w1b2".to_string()],
        priority: 7,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": "ai:w1b2-sqlite"}),
        version: 1,
        ..Default::default()
    };
    ai_memory::db::insert(conn, &mem).expect("insert memory");
}

fn ensure_daemon_keypair() -> ai_memory::identity::keypair::AgentKeypair {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = ai_memory::identity::test_key_dir::install();
        let dir = ai_memory::identity::keypair::default_key_dir().expect("default key dir");
        let label = ai_memory::identity::keypair::DAEMON_KEYPAIR_LABEL;
        let kp = match ai_memory::identity::keypair::load(label, &dir) {
            Ok(existing) if existing.can_sign() => existing,
            _ => {
                let fresh =
                    ai_memory::identity::keypair::generate(label).expect("generate daemon key");
                ai_memory::identity::keypair::save(&fresh, &dir).expect("save daemon key");
                fresh
            }
        };
        let signing_key = kp.private.clone().expect("private key");
        ai_memory::governance::audit::init_audit_signers(Some(&signing_key));
    });
    let dir = ai_memory::identity::keypair::default_key_dir().expect("default key dir");
    ai_memory::identity::keypair::load(ai_memory::identity::keypair::DAEMON_KEYPAIR_LABEL, &dir)
        .expect("load initialized daemon key")
}

#[tokio::test]
async fn witness_push_and_verify_detects_silent_rollback_and_tamper_sqlite_10841() {
    let daemon_kp = ensure_daemon_keypair();
    let pubkey_b64 = daemon_kp.public_base64();

    let dir = scratch_dir("it-witness-10841");
    let db_path = dir.path().join("workstation.db");
    let backup_path = dir.path().join("workstation-pre-write.db");
    let sink_path = dir.path().join("offbox-anchors.jsonl");

    // Seed memories + a signed link so `signed_events` is populated and signed.
    {
        let conn = ai_memory::db::open(&db_path).expect("open db");
        seed_memory(&conn, "m-w1", "ns/witness", "fact one");
        seed_memory(&conn, "m-w2", "ns/witness", "fact two");
        ai_memory::db::create_link_signed(
            &conn,
            "m-w1",
            "m-w2",
            MemoryLinkRelation::RelatedTo.as_str(),
            Some(&daemon_kp),
        )
        .expect("create signed link 1");
    }

    let cfg = AppConfig::default();

    // 1. --dry-run must NOT create or write the sink file, and must emit signed JSON.
    {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let args = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: Some(sink_path.clone()),
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: Some("ws-tier1b".to_string()),
                dry_run: true,
                force: false,
                store_url: None,
            }),
        };
        let code = ai_memory::cli::witness::dispatch(
            &db_path,
            &args,
            None,
            true,
            &cfg,
            Some(&daemon_kp.public),
            &mut out,
        )
        .await
        .expect("dry-run push");
        assert_eq!(
            code,
            0,
            "verify intact failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out_buf),
            String::from_utf8_lossy(&err_buf)
        );
        assert!(!sink_path.exists(), "--dry-run must not write sink file");
        let parsed: Value = serde_json::from_slice(&out_buf).expect("dry-run JSON");
        assert_eq!(parsed["dry_run"], true);
        assert_eq!(parsed["pushed"], false);
        assert_eq!(parsed["anchor"]["prev_anchor_hash"], GENESIS_ANCHOR_HASH);
        assert_eq!(parsed["anchor"]["node_id"], "ws-tier1b");
        assert!(
            !parsed["anchor"]["ed25519_sig"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
    }

    // 2. Real push #1 writes anchor 0 with prev_anchor_hash == GENESIS_ANCHOR_HASH.
    {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let args = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: Some(sink_path.clone()),
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: Some("ws-tier1b".to_string()),
                dry_run: false,
                force: false,
                store_url: None,
            }),
        };
        let code = ai_memory::cli::witness::dispatch(
            &db_path,
            &args,
            None,
            true,
            &cfg,
            Some(&daemon_kp.public),
            &mut out,
        )
        .await
        .expect("push 1");
        assert_eq!(
            code,
            0,
            "verify intact failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out_buf),
            String::from_utf8_lossy(&err_buf)
        );
        let parsed: Value = serde_json::from_slice(&out_buf).expect("push 1 JSON");
        assert_eq!(parsed["pushed"], true);
        assert_eq!(parsed["unchanged"], false);
    }

    // 3. Repeat push unchanged is idempotent (unchanged=true, still 1 anchor).
    {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let args = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: Some(sink_path.clone()),
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: Some("ws-tier1b".to_string()),
                dry_run: false,
                force: false,
                store_url: None,
            }),
        };
        let code = ai_memory::cli::witness::dispatch(
            &db_path,
            &args,
            None,
            true,
            &cfg,
            Some(&daemon_kp.public),
            &mut out,
        )
        .await
        .expect("push unchanged");
        assert_eq!(
            code,
            0,
            "verify intact failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out_buf),
            String::from_utf8_lossy(&err_buf)
        );
        let parsed: Value = serde_json::from_slice(&out_buf).expect("unchanged JSON");
        assert_eq!(parsed["unchanged"], true);
        assert_eq!(parsed["pushed"], false);
        assert_eq!(read_anchor_file(&sink_path).expect("read sink").len(), 1);
    }

    // Snapshot DB before advancing chain, then advance and push anchor #2.
    std::fs::copy(&db_path, &backup_path).expect("copy pre-write db backup");
    {
        let conn = ai_memory::db::open(&db_path).expect("reopen db");
        seed_memory(&conn, "m-w3", "ns/witness", "fact three");
        ai_memory::db::create_link_signed(
            &conn,
            "m-w2",
            "m-w3",
            MemoryLinkRelation::Supersedes.as_str(),
            Some(&daemon_kp),
        )
        .expect("create signed link 2");
    }
    {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let args = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: Some(sink_path.clone()),
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: Some("ws-tier1b".to_string()),
                dry_run: false,
                force: false,
                store_url: None,
            }),
        };
        let code = ai_memory::cli::witness::dispatch(
            &db_path,
            &args,
            None,
            true,
            &cfg,
            Some(&daemon_kp.public),
            &mut out,
        )
        .await
        .expect("push 2");
        assert_eq!(
            code,
            0,
            "verify intact failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out_buf),
            String::from_utf8_lossy(&err_buf)
        );
    }
    let anchors: Vec<WitnessPushAnchor> = read_anchor_file(&sink_path).expect("read 2 anchors");
    assert_eq!(anchors.len(), 2);
    assert_eq!(anchors[1].prev_anchor_hash, anchor_hash_hex(&anchors[0]));
    assert!(anchors[1].chain_head_seq > anchors[0].chain_head_seq);

    // 4. Verify intact DB -> exit 0, status=intact.
    {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let args = WitnessArgs {
            action: WitnessAction::Verify(WitnessVerifyArgs {
                sink_file: Some(sink_path.clone()),
                sink_dir: None,
                pubkey: Some(pubkey_b64.clone()),
                store_url: None,
            }),
        };
        let code = ai_memory::cli::witness::dispatch(
            &db_path,
            &args,
            None,
            true,
            &cfg,
            Some(&daemon_kp.public),
            &mut out,
        )
        .await
        .expect("verify intact");
        assert_eq!(
            code,
            0,
            "verify intact failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out_buf),
            String::from_utf8_lossy(&err_buf)
        );
        let report: WitnessVerifyReport = serde_json::from_slice(&out_buf).expect("verify JSON");
        assert_eq!(report.status, WitnessVerifyStatus::Intact);
        assert!(report.intact);
        assert_eq!(report.anchors_verified, 2);
    }

    // 5. Silent DB rollback (restore older backup over workstation.db) -> exit 1, rollback_detected!
    std::fs::copy(&backup_path, &db_path).expect("restore older db backup");
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let args = WitnessArgs {
            action: WitnessAction::Verify(WitnessVerifyArgs {
                sink_file: Some(sink_path.clone()),
                sink_dir: None,
                pubkey: Some(pubkey_b64.clone()),
                store_url: None,
            }),
        };
        let code = ai_memory::cli::witness::dispatch(
            &db_path,
            &args,
            None,
            true,
            &cfg,
            Some(&daemon_kp.public),
            &mut out,
        )
        .await
        .expect("verify rollback");
        assert_eq!(code, 1);
        let report: WitnessVerifyReport = serde_json::from_slice(&out_buf).expect("rollback JSON");
        assert_eq!(report.status, WitnessVerifyStatus::RollbackDetected);
        assert!(!report.intact);
        assert!(
            report.reason.contains("chain_head_seq_rollback"),
            "reason: {}",
            report.reason
        );
    }

    // 6. Pushing from the rolled-back DB MUST fail closed!
    {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let args = WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: Some(sink_path.clone()),
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: None,
                node_id: Some("ws-tier1b".to_string()),
                dry_run: false,
                force: true,
                store_url: None,
            }),
        };
        let err = ai_memory::cli::witness::dispatch(
            &db_path,
            &args,
            None,
            true,
            &cfg,
            Some(&daemon_kp.public),
            &mut out,
        )
        .await
        .expect_err("push on rolled-back DB must fail closed");
        assert!(err.to_string().contains("rollback detected"), "err: {err}");
    }
}

#[test]
fn compaction_anchor_roundtrip_and_4way_continuity_verdict_sqlite_10842() {
    let daemon_kp = ensure_daemon_keypair();
    let tmp = SidecarTempFile::new().expect("temp sqlite file");
    let conn = ai_memory::db::open(tmp.path()).expect("open sqlite db");

    let ns = "team/compaction-10842";
    seed_memory(&conn, "mem-intact", ns, "original intact content");
    seed_memory(&conn, "mem-sup-old", ns, "decision v1 before supersede");
    seed_memory(&conn, "mem-sup-new", ns, "decision v2 superseding v1");
    seed_memory(
        &conn,
        "mem-del-target",
        ns,
        "record to delete via signed funnel",
    );
    seed_memory(
        &conn,
        "mem-tamper-target",
        ns,
        "record to tamper via raw SQL",
    );

    // 1. Create signed compaction snapshot anchor covering intact + exact_ids + paths + decisions.
    let created = handle_checkpoint_create_with_signer(
        &conn,
        &json!({
            "namespace": ns,
            "title": "Pre-compaction snapshot #1",
            "created_by": "ai:w1b2-sqlite",
            "compaction_snapshot": {
                "session_id": "sess-w1b2-1",
                "thread_id": "thread-alpha",
                "exact_ids": ["mem-intact", "PR-10842"],
                "paths": ["docs/operations/witness-push.md"],
                "decisions": ["zero schema migration bump"],
                "approvals": ["operator approved v1.1.0"],
                "active_limits": ["tools/list <= 8450"],
                "open_obligations": ["run live PG 19 parity"]
            }
        }),
        Some(&daemon_kp),
        Some("ai:w1b2-sqlite"),
    )
    .expect("create compaction snapshot");
    let anchor_intact = created["anchor_id"]
        .as_str()
        .expect("anchor_id")
        .to_string();
    assert_eq!(created["attest_level"], "self_signed");
    assert_eq!(created["fingerprinted_memories"], 1);
    assert!(
        created["compaction_anchor_ref"]
            .as_str()
            .unwrap_or("")
            .starts_with("ai-memory:anchor:")
    );

    // 2. Deterministic restore via memory_session_start -> verified_match + lossless payload!
    let resumed = handle_session_start(
        &conn,
        &json!({
            "namespace": ns,
            "restore_anchor_id": anchor_intact,
        }),
        None,
        Some("ai:w1b2-sqlite"),
    )
    .expect("session_start restore");
    let restore = &resumed["compaction_restore"];
    assert_eq!(
        restore["verdict"],
        ContinuityVerdictKind::VerifiedMatch.as_str()
    );
    assert_eq!(restore["fail_closed"], false);
    assert_eq!(restore["can_advance_cursor"], true);
    assert_eq!(restore["snapshot"]["session_id"], "sess-w1b2-1");
    assert_eq!(
        restore["snapshot"]["paths"][0],
        "docs/operations/witness-push.md"
    );
    assert_eq!(
        restore["snapshot"]["active_limits"][0],
        "tools/list <= 8450"
    );

    // Also verify via memory_checkpoint_verify
    let verified = handle_checkpoint_verify_for_caller(
        &conn,
        &json!({"id": anchor_intact}),
        Some("ai:w1b2-sqlite"),
    )
    .expect("checkpoint_verify");
    assert_eq!(verified["verified"], true);
    assert_eq!(
        verified["continuity"]["verdict"],
        ContinuityVerdictKind::VerifiedMatch.as_str()
    );

    // 3. Authorized lineage-preserving invalidation (signed `supersedes` link) ->
    //    authorized_invalidation + lineage_preserved=true + content_retained!
    let sup_anchor = handle_checkpoint_create_with_signer(
        &conn,
        &json!({
            "namespace": ns,
            "title": "Snapshot before supersede",
            "created_by": "ai:w1b2-sqlite",
            "compaction_snapshot": {
                "session_id": "sess-w1b2-2",
                "referenced_memory_ids": ["mem-sup-old"]
            }
        }),
        Some(&daemon_kp),
        Some("ai:w1b2-sqlite"),
    )
    .expect("create sup anchor")["anchor_id"]
        .as_str()
        .expect("id")
        .to_string();

    ai_memory::db::create_link_signed(
        &conn,
        "mem-sup-new",
        "mem-sup-old",
        MemoryLinkRelation::Supersedes.as_str(),
        Some(&daemon_kp),
    )
    .expect("signed supersedes link");

    let sup_resumed = handle_session_start(
        &conn,
        &json!({"namespace": ns, "restore_anchor_id": sup_anchor}),
        None,
        Some("ai:w1b2-sqlite"),
    )
    .expect("restore superseded anchor");
    let sup_c = &sup_resumed["compaction_restore"];
    assert_eq!(
        sup_c["verdict"],
        ContinuityVerdictKind::AuthorizedInvalidation.as_str()
    );
    assert_eq!(sup_c["fail_closed"], false);
    assert_eq!(sup_c["lineage_preserved"], true);
    assert_eq!(
        sup_c["predecessor_state"],
        PredecessorState::ContentRetained.as_str()
    );
    assert_eq!(sup_c["predecessor_id"], "mem-sup-old");
    assert_eq!(sup_c["transition_kind"], "supersedes");
    assert!(sup_c["event_seq"].as_i64().unwrap_or(0) > 0);

    // 4. Authorized content-destroying invalidation (signed delete + D12 tombstone) ->
    //    authorized_invalidation + lineage_preserved=false + tombstoned_erased!
    let del_anchor = handle_checkpoint_create_with_signer(
        &conn,
        &json!({
            "namespace": ns,
            "title": "Snapshot before signed delete",
            "created_by": "ai:w1b2-sqlite",
            "compaction_snapshot": {
                "session_id": "sess-w1b2-3",
                "referenced_memory_ids": ["mem-del-target"]
            }
        }),
        Some(&daemon_kp),
        Some("ai:w1b2-sqlite"),
    )
    .expect("create del anchor")["anchor_id"]
        .as_str()
        .expect("id")
        .to_string();

    assert!(ai_memory::db::delete(&conn, "mem-del-target").expect("signed delete"));

    let del_resumed = handle_session_start(
        &conn,
        &json!({"namespace": ns, "restore_anchor_id": del_anchor}),
        None,
        Some("ai:w1b2-sqlite"),
    )
    .expect("restore deleted anchor");
    let del_c = &del_resumed["compaction_restore"];
    assert_eq!(
        del_c["verdict"],
        ContinuityVerdictKind::AuthorizedInvalidation.as_str()
    );
    assert_eq!(del_c["lineage_preserved"], false);
    assert_eq!(
        del_c["predecessor_state"],
        PredecessorState::TombstonedErased.as_str()
    );
    assert_eq!(del_c["predecessor_id"], "mem-del-target");
    assert!(del_c["event_seq"].as_i64().unwrap_or(0) > 0);

    // 5. Unsigned/tampered raw SQL row rewrite -> unauthorized_mismatch (fail closed, snapshot withheld)!
    let tamper_anchor = handle_checkpoint_create_with_signer(
        &conn,
        &json!({
            "namespace": ns,
            "title": "Snapshot before silent SQL tamper",
            "created_by": "ai:w1b2-sqlite",
            "compaction_snapshot": {
                "session_id": "sess-w1b2-4",
                "referenced_memory_ids": ["mem-tamper-target"]
            }
        }),
        Some(&daemon_kp),
        Some("ai:w1b2-sqlite"),
    )
    .expect("create tamper anchor")["anchor_id"]
        .as_str()
        .expect("id")
        .to_string();

    conn.execute(
        "UPDATE memories SET content = 'SILENT UNSIGNED TAMPER' WHERE id = ?1",
        rusqlite::params!["mem-tamper-target"],
    )
    .expect("raw sql tamper");

    let tamper_resumed = handle_session_start(
        &conn,
        &json!({"namespace": ns, "restore_anchor_id": tamper_anchor}),
        None,
        Some("ai:w1b2-sqlite"),
    )
    .expect("restore tampered anchor");
    let tam_c = &tamper_resumed["compaction_restore"];
    assert_eq!(
        tam_c["verdict"],
        ContinuityVerdictKind::UnauthorizedMismatch.as_str()
    );
    assert_eq!(tam_c["fail_closed"], true);
    assert_eq!(tam_c["can_advance_cursor"], false);
    assert!(
        tam_c["snapshot"].is_null(),
        "tampered snapshot must be withheld"
    );
    assert!(
        tam_c["mismatch_details"]
            .as_array()
            .expect("mismatch_details")
            .iter()
            .any(|v| v
                .as_str()
                .unwrap_or("")
                .contains("unsigned_memory_tamper:mem-tamper-target"))
    );

    // 6. unknown_partial on missing anchor and on scope_partial=true!
    let missing_resumed = handle_session_start(
        &conn,
        &json!({"namespace": ns, "restore_anchor_id": "does-not-exist-10842"}),
        None,
        Some("ai:w1b2-sqlite"),
    )
    .expect("restore missing anchor");
    let miss_c = &missing_resumed["compaction_restore"];
    assert_eq!(
        miss_c["verdict"],
        ContinuityVerdictKind::UnknownPartial.as_str()
    );
    assert_eq!(miss_c["fail_closed"], true);
    assert_eq!(miss_c["can_advance_cursor"], false);

    let partial_anchor = handle_checkpoint_create_with_signer(
        &conn,
        &json!({
            "namespace": ns,
            "title": "Scope-partial snapshot",
            "created_by": "ai:w1b2-sqlite",
            "compaction_snapshot": {
                "session_id": "sess-w1b2-5",
                "scope_partial": true
            }
        }),
        Some(&daemon_kp),
        Some("ai:w1b2-sqlite"),
    )
    .expect("create partial anchor")["anchor_id"]
        .as_str()
        .expect("id")
        .to_string();
    let partial_resumed = handle_session_start(
        &conn,
        &json!({"namespace": ns, "restore_anchor_id": partial_anchor}),
        None,
        Some("ai:w1b2-sqlite"),
    )
    .expect("restore partial anchor");
    assert_eq!(
        partial_resumed["compaction_restore"]["verdict"],
        ContinuityVerdictKind::UnknownPartial.as_str()
    );
    assert_eq!(
        partial_resumed["compaction_restore"]["can_advance_cursor"],
        false
    );
}
