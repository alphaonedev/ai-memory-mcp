// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`v1.0.5`, `#10830`) — Wave 2E end-to-end tests covering all 9 P1
//! items (`S3-P1-1..4` incl. `S3-NHI-P1-4`, `NHI-P1-1,2,4,5,8`) on SQLite
//! and pure-Rust surfaces.

use std::path::{Path, PathBuf};

use crate::common::MultiEnvVarGuard;

use ai_memory::actions;
use ai_memory::autonomy::AutonomyLlm;
use ai_memory::checkpoints;
use ai_memory::config::{ResolvedTtl, TranscriptsConfig};
use ai_memory::db;
use ai_memory::identity::keypair::AgentKeypair;
use ai_memory::identity::object_owner::MutationPrincipal;
use ai_memory::mcp::dispatch_test_hook::handle_request_for_test;
use ai_memory::mcp::{
    CAPTURE_TURN_TTL_SECS_ENV, DEFAULT_CAPTURE_TURN_TTL_SECS, SignableCaptureTurnV2,
    ToolCallSummary, handle_capture_turn, handle_notify, handle_session_start, handle_skill_export,
    handle_skill_get, handle_skill_register, handle_skill_retire,
};
use ai_memory::models::{
    Action, ActionState, Checkpoint, CheckpointState, ConditionType, ConfidenceSource,
    LifecycleState, Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Signal, SignalType, Tier,
};
use ai_memory::offload::{
    ContextOffloader, DEFAULT_OFFLOAD_TTL_SECONDS, OffloadConfig, OffloadError,
    canonical_payload_v2, sweep_orphans,
};
use ai_memory::persona::{PersonaConfig, PersonaGenerator, get_latest_persona};
use ai_memory::signals;
use ai_memory::signed_events::{
    AuditKeyRing, SignedEvent, event_types, payload_hash, verify_chain_with_keyring,
    with_daemon_signature,
};
use ai_memory::subscriptions::{self, NewSubscription};
use ai_memory::transcripts;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use chrono::Utc;
use ed25519_dalek::{Signer as _, SigningKey};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

fn local_runs_root() -> PathBuf {
    let p = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("patch5-w2e-10830");
    let _ = std::fs::create_dir_all(&p);
    p
}

fn fresh_db() -> (tempfile::TempDir, PathBuf, Connection) {
    let dir = tempfile::tempdir_in(local_runs_root()).expect("tempdir under .local-runs");
    let db_path = dir.path().join("w2e.db");
    let conn = db::open(&db_path).expect("open sqlite db");
    (dir, db_path, conn)
}

fn mcp_tool_call(conn: &Connection, db_path: &Path, name: &str, args: &Value) -> Value {
    handle_request_for_test(
        conn,
        db_path,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": args
            }
        }),
    )
}

fn sample_memory(ns: &str, title: &str, content: &str, agent: &str) -> Memory {
    let now = Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["w2e".to_string()],
        priority: 5,
        confidence: 0.85,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({ "agent_id": agent, "scope": "collective" }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

fn count_events(conn: &Connection, event_type: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
        params![event_type],
        |r| r.get(0),
    )
    .expect("count signed_events")
}

struct StubLlm(String);

impl AutonomyLlm for StubLlm {
    fn auto_tag(&self, _title: &str, _content: &str) -> anyhow::Result<Vec<String>> {
        Ok(vec!["stub".to_string()])
    }

    fn detect_contradiction(&self, _mem_a: &str, _mem_b: &str) -> anyhow::Result<bool> {
        Ok(false)
    }

    fn summarize_memories(&self, _inputs: &[(String, String)]) -> anyhow::Result<String> {
        Ok(self.0.clone())
    }
}

fn mcp_error_text(resp: &Value) -> String {
    if let Some(msg) = resp["error"]["message"].as_str() {
        return msg.to_string();
    }
    if resp["result"]["isError"].as_bool() == Some(true) {
        return resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Item 1: S3-P1-1 — Attestation enforcement across bypassed surfaces + notify
// ---------------------------------------------------------------------------

fn assert_bypassed_surfaces_require_attestation(env_key: &str, env_val: &str) {
    let (_dir, db_path, conn) = fresh_db();
    let mem = sample_memory("w2e-ns", "base-mem", "initial body", "agent-a");
    let mem_id = db::insert(&conn, &mem).expect("insert seed memory");

    // 1. memory_update refused when unsigned
    let upd = mcp_tool_call(
        &conn,
        &db_path,
        "memory_update",
        &json!({ "id": mem_id, "content": "tampered" }),
    );
    let upd_err = mcp_error_text(&upd);
    assert!(
        upd_err.contains("ATTESTATION_FAILED"),
        "{env_key}={env_val}: update resp={upd}"
    );

    // 2. memory_capture_turn refused when unsigned
    let cap_err = handle_capture_turn(
        &conn,
        &json!({
        "host_session_id": format!("sess-{env_key}"),
            "host_turn_index": 0,
            "role": "user",
            "content": "unsigned turn"
        }),
        Some("agent-a"),
    )
    .expect_err("unsigned capture_turn must be refused");
    assert!(
        cap_err.contains("ATTESTATION_FAILED"),
        "{env_key}={env_val}: capture_turn err={cap_err}"
    );

    // 3. memory_share refused when unsigned
    let share = mcp_tool_call(
        &conn,
        &db_path,
        "memory_share",
        &json!({ "source_memory_id": mem_id, "target_agent_id": "agent-b" }),
    );
    let share_err = mcp_error_text(&share);
    assert!(
        share_err.contains("ATTESTATION_FAILED"),
        "{env_key}={env_val}: share resp={share}"
    );

    // 4. memory_promote refused when unsigned
    let promote = mcp_tool_call(
        &conn,
        &db_path,
        "memory_promote",
        &json!({ "id": mem_id, "target_tier": "long" }),
    );
    let promote_err = mcp_error_text(&promote);
    assert!(
        promote_err.contains("ATTESTATION_FAILED"),
        "{env_key}={env_val}: promote resp={promote}"
    );

    // 5. memory_skill_register refused when unsigned
    let skill_err = handle_skill_register(
            &conn,
            &json!({
                "namespace": "w2e-ns",
                "inline_skill": "---\nname: unsigned-skill\nnamespace: w2e-ns\ndescription: must fail\n---\n# skill\n"
            }),
            None,
            &MutationPrincipal::from_resolved(Some("agent-a")),
        )
        .expect_err("unsigned skill_register must be refused");
    assert!(
        skill_err.contains("ATTESTATION_FAILED"),
        "{env_key}={env_val}: skill_register err={skill_err}"
    );

    // 6. memory_notify refused when unsigned
    let notify_err = handle_notify(
        &conn,
        &db_path,
        &json!({
            "target_agent_id": "agent-recv",
            "title": "blocked",
            "payload": "unsigned notify"
        }),
        &ResolvedTtl::default(),
        Some("agent-a"),
    )
    .expect_err("unsigned notify must be refused");
    assert!(
        notify_err.contains("ATTESTATION_FAILED"),
        "{env_key}={env_val}: notify err={notify_err}"
    );
}

#[test]
fn s3_p1_1_require_attestation_closes_bypassed_surfaces() {
    let _env = MultiEnvVarGuard::apply(&[("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("1"))]);
    assert_bypassed_surfaces_require_attestation("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "1");
}

#[test]
fn s3_p1_1_asi_hard_closes_bypassed_surfaces() {
    let _env = MultiEnvVarGuard::apply(&[("AI_MEMORY_SECURITY_PROFILE", Some("asi-hard"))]);
    assert_bypassed_surfaces_require_attestation("AI_MEMORY_SECURITY_PROFILE", "asi-hard");
}

#[test]
fn s3_p1_1_notify_always_stamps_metadata_attest_level() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, db_path, conn) = fresh_db();
    let res = handle_notify(
        &conn,
        &db_path,
        &json!({
            "target_agent_id": "agent-recv",
            "title": "hello",
            "payload": "payload body"
        }),
        &ResolvedTtl::default(),
        Some("agent-sender"),
    )
    .expect("handle_notify succeeds in permissive mode");
    let id = res["id"].as_str().expect("notify id");
    let row = db::get(&conn, id)
        .expect("read notify row")
        .expect("notify row exists");
    assert_eq!(
        row.metadata.get("attest_level").and_then(Value::as_str),
        Some("claimed"),
        "notify must always stamp metadata.attest_level"
    );
}

// ---------------------------------------------------------------------------
// Item 2: S3-P1-2 — Atomic in-tx signed_events + fail-closed audit errors
// ---------------------------------------------------------------------------

#[test]
fn s3_p1_2_atomic_in_tx_signed_events_on_all_sqlite_mutations() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, _db_path, conn) = fresh_db();

    // Memory CRUD: create -> update -> archive -> restore -> purge & hard delete
    let m1 = sample_memory("w2e-audit", "crud-1", "v1", "agent-a");
    let m1_id = db::insert(&conn, &m1).expect("insert m1");
    assert!(count_events(&conn, event_types::MEMORY_STORED) >= 1);

    let (updated, _) = db::update(
        &conn,
        &m1_id,
        None,
        Some("v2"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("update m1");
    assert!(updated);
    assert!(count_events(&conn, event_types::MEMORY_UPDATED) >= 1);

    assert!(db::archive_memory(&conn, &m1_id, Some("test")).expect("archive m1"));
    assert!(count_events(&conn, event_types::MEMORY_ARCHIVED) >= 1);

    assert!(db::restore_archived(&conn, &m1_id).expect("restore m1"));
    assert!(count_events(&conn, event_types::MEMORY_RESTORED) >= 1);

    // Archive again then purge
    assert!(db::archive_memory(&conn, &m1_id, Some("purge-me")).expect("re-archive m1"));
    let purged = db::purge_archive(&conn, ai_memory::validate::ArchivePurgeBound::AllRows)
        .expect("purge archive");
    assert!(purged >= 1);
    assert!(count_events(&conn, event_types::ARCHIVE_PURGED) >= 1);

    // Hard delete
    let m2 = sample_memory("w2e-audit", "crud-2", "delete-me", "agent-a");
    let m2_id = db::insert(&conn, &m2).expect("insert m2");
    assert!(db::delete(&conn, &m2_id).expect("delete m2"));
    assert!(count_events(&conn, event_types::MEMORY_DELETED) >= 1);

    // Link delete
    let la = db::insert(&conn, &sample_memory("w2e-audit", "la", "a", "agent-a")).expect("la");
    let lb = db::insert(&conn, &sample_memory("w2e-audit", "lb", "b", "agent-a")).expect("lb");
    db::create_link(&conn, &la, &lb, MemoryLinkRelation::RelatedTo.as_str()).expect("link");
    assert!(db::delete_link(&conn, &la, &lb).expect("delete_link"));
    assert!(count_events(&conn, event_types::MEMORY_LINK_DELETED) >= 1);

    // Agent register + API key bind
    let _ = db::register_agent(&conn, "agent-reg", "worker", &[]).expect("register_agent");
    assert!(count_events(&conn, event_types::AGENT_REGISTERED) >= 1);
    let _ = db::bind_agent_api_key(&conn, "agent-reg", &"a".repeat(64)).expect("bind api key");
    assert!(count_events(&conn, event_types::AGENT_API_KEY_BOUND) >= 1);

    // Subscriptions create + delete
    let sub_id = subscriptions::insert(
        &conn,
        &NewSubscription {
            url: "https://hooks.example.test/w2e",
            events: "memory.stored",
            event_types: None,
            secret: None,
            namespace_filter: Some("w2e-audit"),
            agent_filter: None,
            created_by: Some("agent-reg"),
        },
    )
    .expect("subscription insert");
    assert!(count_events(&conn, event_types::SUBSCRIPTION_CREATED) >= 1);
    assert!(subscriptions::delete(&conn, &sub_id, Some("agent-reg")).expect("subscription delete"));
    assert!(count_events(&conn, event_types::SUBSCRIPTION_DELETED) >= 1);

    // namespace_meta set + clear
    db::set_namespace_standard(&conn, "w2e-audit", &la, None).expect("set_namespace_standard");
    assert!(count_events(&conn, event_types::NAMESPACE_STANDARD_SET) >= 1);
    assert!(db::clear_namespace_standard(&conn, "w2e-audit").expect("clear_namespace_standard"));
    assert!(count_events(&conn, event_types::NAMESPACE_STANDARD_CLEARED) >= 1);

    // Coordination: signal send/ack, action create/transition/add_edge, checkpoint create/resolve
    let now = Utc::now().timestamp();
    let sig = Signal {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "w2e-audit".to_string(),
        from_agent: "agent-a".to_string(),
        to_agent: Some("agent-b".to_string()),
        subject: "ping".to_string(),
        body: json!({"ok": true}),
        signal_type: SignalType::Notify,
        in_reply_to: None,
        correlation_id: None,
        reference_ids: json!([]),
        created_at: now,
        expires_at: None,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        signature: Vec::new(),
        sender_pubkey: Vec::new(),
    };
    signals::insert(&conn, &sig).expect("signal insert");
    assert!(count_events(&conn, ai_memory::coordination_audit::SIGNAL_SEND) >= 1);
    assert!(signals::mark_acked_by(&conn, &sig.id, now + 1, "agent-b").expect("signal ack"));
    assert!(count_events(&conn, ai_memory::coordination_audit::SIGNAL_ACK) >= 1);

    let act1 = Action {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "w2e-audit".to_string(),
        kind: "task".to_string(),
        state: ActionState::Pending,
        title: "a1".to_string(),
        payload: json!({}),
        priority: 5,
        agent_id: Some("agent-a".to_string()),
        claimed_by: None,
        vector_clock: json!({}),
        metadata: json!({}),
        created_at: now,
        updated_at: now,
    };
    let act2 = Action {
        id: uuid::Uuid::new_v4().to_string(),
        title: "a2".to_string(),
        ..act1.clone()
    };
    actions::create(&conn, &act1).expect("action create 1");
    actions::create(&conn, &act2).expect("action create 2");
    assert!(count_events(&conn, ai_memory::coordination_audit::ACTION_CREATE) >= 2);
    let _ = actions::transition(
        &conn,
        &act1.id,
        ActionState::Claimed,
        Some("agent-a"),
        now + 1,
    )
    .expect("action transition");
    assert!(count_events(&conn, ai_memory::coordination_audit::ACTION_TRANSITION) >= 1);
    let _ = actions::add_edge(
        &conn,
        &act1.id,
        &act2.id,
        ai_memory::models::EdgeType::Blocks,
        now + 1,
    )
    .expect("action add_edge");
    assert!(count_events(&conn, ai_memory::coordination_audit::ACTION_ADD_EDGE) >= 1);

    let cp = Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "w2e-audit".to_string(),
        title: "cp1".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({}),
        state: CheckpointState::Pending,
        created_by: "agent-a".to_string(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: None,
        metadata: json!({}),
    };
    checkpoints::insert(&conn, &cp).expect("checkpoint create");
    assert!(count_events(&conn, ai_memory::coordination_audit::CHECKPOINT_CREATE) >= 1);
    let _ = checkpoints::resolve(
        &conn,
        &cp.id,
        CheckpointState::Resolved,
        "agent-b",
        Some("ok"),
        None,
        now + 2,
        None,
    )
    .expect("checkpoint resolve");
    assert!(count_events(&conn, ai_memory::coordination_audit::CHECKPOINT_RESOLVE) >= 1);
}

#[test]
fn s3_p1_2_audit_failure_rolls_back_never_swallowed() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, db_path, conn) = fresh_db();
    let now = Utc::now().timestamp();
    let act = Action {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "w2e-fail".to_string(),
        kind: "task".to_string(),
        state: ActionState::Pending,
        title: "rollback-me".to_string(),
        payload: json!({}),
        priority: 5,
        agent_id: Some("agent-a".to_string()),
        claimed_by: None,
        vector_clock: json!({}),
        metadata: json!({}),
        created_at: now,
        updated_at: now,
    };
    actions::create(&conn, &act).expect("seed action");
    let principal = MutationPrincipal::from_resolved(Some("agent-a"));
    let skill_reg = handle_skill_register(
        &conn,
        &json!({
            "namespace": "w2e-fail",
            "inline_skill": "---\nname: s-rollback\nnamespace: w2e-fail\ndescription: rollback test\n---\n# body\n"
        }),
        None,
        &principal,
    )
    .expect("seed skill");
    let skill_id = skill_reg["skill_id"]
        .as_str()
        .or_else(|| skill_reg["id"].as_str())
        .expect("skill id")
        .to_string();

    let link_src_id =
        db::insert(&conn, &sample_memory("w2e-fail", "x1", "a", "agent-a")).expect("la");
    let link_dst_id =
        db::insert(&conn, &sample_memory("w2e-fail", "x2", "b", "agent-a")).expect("lb");

    // Inject deterministic audit-append failure on `signed_events`.
    conn.execute_batch(
        "CREATE TRIGGER fail_signed_events_insert
         BEFORE INSERT ON signed_events
         BEGIN
             SELECT RAISE(ABORT, 'injected_audit_failure');
         END;",
    )
    .expect("install fault trigger");

    // 1. Coordination action transition must FAIL and ROLL BACK state to Pending.
    assert!(
        actions::transition(
            &conn,
            &act.id,
            ActionState::Claimed,
            Some("agent-a"),
            now + 1
        )
        .is_err(),
        "action transition must fail closed when signed_events append fails"
    );
    let reloaded_act = actions::get(&conn, &act.id).expect("get").expect("exists");
    assert_eq!(
        reloaded_act.state,
        ActionState::Pending,
        "action state must have rolled back"
    );

    // 2. Skill retire must FAIL and ROLL BACK retired_at to NULL.
    assert!(
        handle_skill_retire(
            &conn,
            &json!({ "namespace": "w2e-fail", "name": "s-rollback", "reason": "test" }),
            None,
            &principal,
        )
        .is_err(),
        "skill_retire must fail closed when signed_events append fails"
    );
    let retired_at: Option<i64> = conn
        .query_row(
            "SELECT retired_at FROM skills WHERE id = ?1",
            params![skill_id],
            |r| r.get(0),
        )
        .expect("check retired_at");
    assert!(retired_at.is_none(), "skill retire must roll back");

    // 3. Skill get and skill export must fail closed on audit error (not swallow).
    assert!(
        handle_skill_get(&conn, &json!({ "skill_id": skill_id }), None).is_err(),
        "skill_get must not swallow SKILL_INVOKED audit failure"
    );
    let export_dir = tempfile::tempdir_in(local_runs_root()).expect("export dir");
    assert!(
        handle_skill_export(
            &conn,
            &db_path,
            &json!({
                "skill_id": skill_id,
                "target_folder": export_dir.path().to_string_lossy()
            }),
            None,
            None,
        )
        .is_err(),
        "skill_export must not swallow SKILL_EXPORTED audit failure"
    );

    // 4. Inbound link insert must FAIL and ROLL BACK (not swallow).
    let link = MemoryLink {
        source_id: link_src_id.clone(),
        target_id: link_dst_id.clone(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: Utc::now().to_rfc3339(),
        signature: None,
        valid_from: None,
        valid_until: None,
        observed_by: Some("agent-a".to_string()),
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    assert!(
        db::create_link_inbound(&conn, &link, "unsigned").is_err(),
        "create_link_inbound must fail closed on audit failure"
    );
    let link_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
            params![link_src_id, link_dst_id],
            |r| r.get(0),
        )
        .expect("count links");
    assert_eq!(link_cnt, 0, "inbound link must roll back on audit failure");
}

// ---------------------------------------------------------------------------
// Item 3: S3-P1-3 — SignableCaptureTurnV2 CBOR + MCP caller pubkey binding + v1 NUL
// ---------------------------------------------------------------------------

#[test]
fn s3_p1_3_capture_turn_v2_cbor_tamper_nul_and_mcp_pubkey_binding() {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let pub_b64 = B64_STD.encode(sk.verifying_key().to_bytes());
    let _allow = MultiEnvVarGuard::apply(&[("AI_MEMORY_L4_HOST_PUBKEY_ALLOWLIST", Some(&pub_b64))]);
    let (_dir, _db_path, conn) = fresh_db();

    // 1. Bind pubkey to `agent-bound` in `_agents`.
    db::register_agent(&conn, "agent-bound", "host", &[]).expect("register agent");
    db::bind_agent_pubkey_with_signing_key(&conn, "agent-bound", &sk).expect("bind pubkey");

    // 2. Build SignableCaptureTurnV2 covering namespace, agent_id, timestamp_iso, tool_calls, metadata.
    let tool_calls = vec![ToolCallSummary {
        tool: "read_file".to_string(),
        brief: "README.md".to_string(),
    }];
    let meta = json!({ "agent_id": "agent-bound", "k": "v" });
    let v2 = SignableCaptureTurnV2 {
        host_session_id: "sess-v2",
        host_turn_index: 1,
        role: "user",
        content: "hello v2",
        namespace: "w2e-v2",
        agent_id: "agent-bound",
        timestamp_iso: Some("2026-06-01T00:00:00Z"),
        tool_calls: &tool_calls,
        metadata: Some(&meta),
    };
    let cbor = v2.canonical_cbor().expect("cbor");
    let sig_b64 = B64_STD.encode(sk.sign(&cbor).to_bytes());

    // Valid v2 signature with bound caller succeeds.
    let ok = handle_capture_turn(
        &conn,
        &json!({
            "host_session_id": "sess-v2",
            "host_turn_index": 1,
            "role": "user",
            "content": "hello v2",
            "namespace": "w2e-v2",
            "timestamp_iso": "2026-06-01T00:00:00Z",
            "tool_calls": [{ "tool": "read_file", "brief": "README.md" }],
            "metadata": { "agent_id": "agent-bound", "k": "v" },
            "host_signature_b64": sig_b64,
            "host_pubkey_b64": pub_b64,
        }),
        Some("agent-bound"),
    )
    .expect("valid v2 bound capture_turn");
    assert_eq!(ok["attest_level"].as_str(), Some("signed_by_peer"));

    // Tampering namespace invalidates v2 signature.
    assert!(
        handle_capture_turn(
            &conn,
            &json!({
                "host_session_id": "sess-v2",
                "host_turn_index": 1,
                "role": "user",
                "content": "hello v2",
                "namespace": "w2e-TAMPERED",
                "timestamp_iso": "2026-06-01T00:00:00Z",
                "tool_calls": [{ "tool": "read_file", "brief": "README.md" }],
                "metadata": { "agent_id": "agent-bound", "k": "v" },
                "host_signature_b64": sig_b64,
                "host_pubkey_b64": pub_b64,
            }),
            Some("agent-bound"),
        )
        .is_err(),
        "tampered namespace must fail v2 verification"
    );

    // Unbound caller presenting an allowlisted host key is refused on MCP!
    let unbound_err = handle_capture_turn(
        &conn,
        &json!({
            "host_session_id": "sess-v2-unbound",
            "host_turn_index": 2,
            "role": "user",
            "content": "hijack",
            "host_signature_b64": B64_STD.encode(
                sk.sign(format!("{}\0{}\0{}\0{}", "sess-v2-unbound", 2, "user", "hijack").as_bytes()).to_bytes()
            ),
            "host_pubkey_b64": pub_b64,
        }),
        Some("agent-unbound"),
    )
    .expect_err("unbound caller must be refused");
    assert!(
        unbound_err.contains("ATTESTATION_FAILED"),
        "expected ATTESTATION_FAILED, got {unbound_err}"
    );

    // Embedded NUL byte in v1 canonical fields is rejected.
    let nul_err = handle_capture_turn(
        &conn,
        &json!({
            "host_session_id": "sess\0nul",
            "host_turn_index": 3,
            "role": "user",
            "content": "hi",
            "host_signature_b64": sig_b64,
            "host_pubkey_b64": pub_b64,
        }),
        Some("agent-bound"),
    )
    .expect_err("NUL byte in v1 signed fields must be rejected");
    assert!(
        nul_err.contains("NUL") || nul_err.contains("signature_verification_failed"),
        "got: {nul_err}"
    );
}

// ---------------------------------------------------------------------------
// Item 4: S3-NHI-P1-4 — Context offload hardening
// ---------------------------------------------------------------------------

#[test]
fn s3_nhi_p1_4_offload_hardening_fail_closed_v2_pk_record_stop_and_orphan_gc() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, _db_path, conn) = fresh_db();
    let cfg = OffloadConfig::default();
    assert_eq!(
        cfg.default_offload_ttl_seconds,
        Some(DEFAULT_OFFLOAD_TTL_SECONDS),
        "default offload TTL must be finite 7 days"
    );

    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let kp = AgentKeypair {
        agent_id: "agent-a".to_string(),
        public: sk.verifying_key(),
        private: Some(sk),
    };
    let store = ContextOffloader::new(&conn, Some(&kp), cfg);

    let payload = "A".repeat(5_000);
    let off_a = store
        .offload(&payload, "w2e-offload", Some(3600), "agent-a")
        .expect("offload agent-a");
    // Same content for agent-b gets isolated under composite PK (agent_id, namespace, ref_id)
    let off_b = store
        .offload(&payload, "w2e-offload", Some(3600), "agent-b")
        .expect("offload agent-b");
    assert_eq!(off_a.ref_id, off_b.ref_id);

    // Atomic audit rows emitted for offload
    assert!(count_events(&conn, "context_offloaded") >= 2);

    // Normal deref verifies v2 CBOR strictly and emits audit row
    let got_a = store
        .deref(&off_a.ref_id, Some("agent-a"))
        .expect("deref agent-a");
    assert_eq!(got_a.content, payload);
    assert!(count_events(&conn, "context_dereferenced") >= 1);

    // Tamper ttl_seconds -> v2 verify_strict MUST reject!
    conn.execute(
        "UPDATE offloaded_blobs SET ttl_seconds = 99999 WHERE ref_id = ?1 AND agent_id = 'agent-a'",
        params![off_a.ref_id],
    )
    .expect("tamper ttl_seconds");
    let tamper_err = store
        .deref(&off_a.ref_id, Some("agent-a"))
        .expect_err("tampered ttl_seconds must fail v2 signature check");
    assert!(
        tamper_err.downcast_ref::<OffloadError>().is_some()
            || tamper_err.to_string().to_lowercase().contains("signature"),
        "expected OffloadError::SignatureFailed, got {tamper_err:#}"
    );

    // Empty signature_b64 -> MUST fail closed (never bypass verify!)
    conn.execute(
        "UPDATE offloaded_blobs SET signature_b64 = '' WHERE ref_id = ?1 AND agent_id = 'agent-b'",
        params![off_b.ref_id],
    )
    .expect("clear signature_b64");
    let empty_sig_err = store
        .deref(&off_b.ref_id, Some("agent-b"))
        .expect_err("empty signature_b64 must fail closed");
    assert!(
        empty_sig_err.downcast_ref::<OffloadError>().is_some()
            || empty_sig_err
                .to_string()
                .to_lowercase()
                .contains("signature"),
        "expected OffloadError::SignatureFailed, got {empty_sig_err:#}"
    );

    // Verify canonical_payload_v2 binds agent_id and ttl_seconds
    let p1 = canonical_payload_v2("r1", "agent-a", 100, "ns", "aa", Some(60)).expect("cbor");
    let p2 = canonical_payload_v2("r1", "agent-b", 100, "ns", "aa", Some(60)).expect("cbor");
    let p3 = canonical_payload_v2("r1", "agent-a", 100, "ns", "aa", Some(61)).expect("cbor");
    assert_ne!(p1, p2);
    assert_ne!(p1, p3);

    // Legacy ttl_seconds IS NULL orphan GC reaps old unreferenced blobs
    let now_ts = Utc::now().timestamp();
    let old_ts = now_ts - (60 * 86_400);
    conn.execute(
        "INSERT INTO offloaded_blobs
            (ref_id, agent_id, namespace, content_zstd, content_sha256, stored_at, ttl_seconds, signature_b64)
         VALUES ('orphan-ref-1', 'agent-z', 'w2e-offload', X'00', 'sha', ?1, NULL, '')",
        params![old_ts],
    )
    .expect("insert legacy orphan");
    let swept = sweep_orphans(&conn, now_ts, 30 * 86_400, 100, std::time::Duration::ZERO)
        .expect("sweep_orphans");
    assert_eq!(swept, 1, "legacy unreferenced orphan must be swept");

    // Engaging record-stop refuses offload()
    ai_memory::storage::record_stop::actuate_sqlite(&conn, true, "op", "record-plane")
        .expect("engage record-stop");
    let stopped_err = store
        .offload(&"B".repeat(5_000), "w2e-offload", Some(60), "agent-a")
        .expect_err("offload must refuse under record-stop");
    assert!(
        stopped_err.to_string().to_lowercase().contains("record")
            || stopped_err.to_string().to_lowercase().contains("stop"),
        "expected record-stop error, got {stopped_err}"
    );
}

// ---------------------------------------------------------------------------
// Item 5: NHI-P1-1 — Stratified session_start boot slots
// ---------------------------------------------------------------------------

#[test]
fn nhi_p1_1_session_start_retains_long_attested_anchors_and_surfaces_slots() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, _db_path, conn) = fresh_db();
    let ns = "w2e-boot";

    // 1. Namespace standard
    let std_mem = sample_memory(ns, "ns-standard", "follow rules", "agent-a");
    let std_id = db::insert(&conn, &std_mem).expect("insert std");
    db::set_namespace_standard(&conn, ns, &std_id, None).expect("bind std");

    // 2. Two Tier::Long cryptographically attested anchors (older timestamps)
    for i in 0..2 {
        let mut anchor = sample_memory(
            ns,
            &format!("anchor-{i}"),
            &format!("critical invariant {i}"),
            "agent-a",
        );
        anchor.tier = Tier::Long;
        anchor.created_at = format!("2026-01-01T00:0{i}:00Z");
        anchor.updated_at = anchor.created_at.clone();
        anchor.metadata["attest_level"] = json!("agent_attested");
        db::insert(&conn, &anchor).expect("insert anchor");
    }

    // 3. Active Persona for agent-a
    let mut persona_mem = sample_memory(ns, "persona:agent-a:v1", "# Active Persona", "agent-a");
    persona_mem.memory_kind = MemoryKind::Persona;
    persona_mem.entity_id = Some("agent-a".to_string());
    persona_mem.persona_version = Some(1);
    persona_mem.tier = Tier::Long;
    persona_mem.metadata["persona"] = json!({
        "entity_id": "agent-a",
        "sources": [],
        "version": 1,
        "attest_level": "self_signed",
        "generated_at": Utc::now().to_rfc3339()
    });
    db::insert(&conn, &persona_mem).expect("insert persona");

    // 4. Open action + open checkpoint
    let now = Utc::now().timestamp();
    actions::create(
        &conn,
        &Action {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: ns.to_string(),
            kind: "task".to_string(),
            state: ActionState::Pending,
            title: "open-frontier-task".to_string(),
            payload: json!({}),
            priority: 8,
            agent_id: Some("agent-a".to_string()),
            claimed_by: None,
            vector_clock: json!({}),
            metadata: json!({}),
            created_at: now,
            updated_at: now,
        },
    )
    .expect("create open action");
    checkpoints::insert(
        &conn,
        &Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: ns.to_string(),
            title: "pending-gate".to_string(),
            condition_type: ConditionType::Approval,
            condition: json!({}),
            state: CheckpointState::Pending,
            created_by: "agent-a".to_string(),
            resolved_by: None,
            resolution: None,
            resolution_note: None,
            signature: Vec::new(),
            resolver_pubkey: Vec::new(),
            created_at: now,
            deadline_at: None,
            resolved_at: None,
            metadata: json!({}),
        },
    )
    .expect("create pending checkpoint");

    // 5. Flood 55 noisy recent Tier::Short memories
    for i in 0..55 {
        let mut noisy = sample_memory(
            ns,
            &format!("noisy-turn-{i}"),
            &format!("ephemeral chatter number {i} with distinct tokens x{i}y{i}"),
            "agent-a",
        );
        noisy.tier = Tier::Short;
        db::insert(&conn, &noisy).expect("insert noisy");
    }

    let resp = handle_session_start(
        &conn,
        &json!({ "namespace": ns, "agent_id": "agent-a", "limit": 10 }),
        None,
        Some("agent-a"),
    )
    .expect("session_start");

    assert!(
        resp["standard"].is_object(),
        "standard slot must be present"
    );
    assert!(resp["persona"].is_object(), "persona slot must be present");
    assert_eq!(
        resp["action_frontier"].as_array().map(Vec::len),
        Some(1),
        "action_frontier slot must surface open action"
    );
    assert_eq!(
        resp["open_checkpoints"].as_array().map(Vec::len),
        Some(1),
        "open_checkpoints slot must surface pending checkpoint"
    );
    let titles: Vec<&str> = resp["memories"]
        .as_array()
        .expect("memories array")
        .iter()
        .filter_map(|m| m["title"].as_str())
        .collect();
    assert!(
        titles.contains(&"anchor-0") && titles.contains(&"anchor-1"),
        "both Tier::Long attested anchors must survive 55 noisy turns; got {titles:?}"
    );
}

// ---------------------------------------------------------------------------
// Item 6: NHI-P1-2 — capture_turn Tier::Mid + TTL + G-03b + SwarmGuard
// ---------------------------------------------------------------------------

#[test]
fn nhi_p1_2_capture_turn_defaults_mid_ttl_enforces_g03b_and_swarm_guard() {
    let _ttl_guard = MultiEnvVarGuard::apply(&[(CAPTURE_TURN_TTL_SECS_ENV, Some("7200"))]);
    let (_dir, _db_path, conn) = fresh_db();
    assert_eq!(DEFAULT_CAPTURE_TURN_TTL_SECS, 30 * 86_400);

    let resp = handle_capture_turn(
        &conn,
        &json!({
            "host_session_id": "sess-nhi-2",
            "host_turn_index": 0,
            "role": "user",
            "content": "turn with spoofed corroboration",
            "namespace": "w2e-nhi2",
            "metadata": {
                "corroboration": { "status": "established", "confidence": 0.99 }
            }
        }),
        Some("agent-non-op"),
    )
    .expect("capture_turn ok");
    let mem_id = resp["memory_id"].as_str().expect("memory_id");
    let mem = db::get(&conn, mem_id).expect("get").expect("exists");
    assert_eq!(
        mem.tier,
        Tier::Mid,
        "capture_turn must default to Tier::Mid"
    );
    assert!(
        mem.expires_at.is_some(),
        "capture_turn must set retention expires_at"
    );
    let corr_status = mem
        .metadata
        .get("corroboration")
        .and_then(|c| c.get("status"))
        .and_then(Value::as_str);
    assert_ne!(
        corr_status,
        Some("established"),
        "G-03b must cap non-operator corroboration on capture_turn"
    );

    // Trip SwarmGuard for a dedicated namespace and confirm capture_turn refuses
    let tripped_ns = format!("w2e-trip-{}", uuid::Uuid::new_v4());
    let guard = ai_memory::swarm_guard::global_guard();
    let mut tripped = false;
    for _ in 0..500 {
        if guard.record_write(&tripped_ns, 100_000).is_some() {
            tripped = true;
            break;
        }
    }
    if tripped {
        let err = handle_capture_turn(
            &conn,
            &json!({
                "host_session_id": "sess-tripped",
                "host_turn_index": 0,
                "role": "user",
                "content": "blocked by swarm guard",
                "namespace": tripped_ns
            }),
            Some("agent-non-op"),
        )
        .expect_err("capture_turn must refuse when SwarmGuard is tripped");
        assert!(
            err.contains(ai_memory::swarm_guard::CODE_SWARM_GUARD_TRIPPED),
            "expected SWARM_GUARD_TRIPPED, got {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// Item 7 & Item 9: NHI-P1-4 & NHI-P1-8 — Persona visibility, contradiction
// exclusion, min(confidence), chunked transcript sweep, enforce decorrelation
// ---------------------------------------------------------------------------

#[test]
fn nhi_p1_4_and_nhi_p1_8_persona_visibility_quality_confidence_and_transcript_sweep() {
    let _dec_guard =
        MultiEnvVarGuard::apply(&[("AI_MEMORY_REFLECT_DECORRELATION_MODE", Some("enforce"))]);
    let (_dir, db_path, conn) = fresh_db();
    let ns = "w2e-persona";

    // Seed two reflections for entity "e-1":
    //   r1: confidence 0.40, agent_attested
    //   r2: confidence 0.90, contradicted by r3 -> MUST be excluded!
    let mut r1 = sample_memory(ns, "refl-good", "good insight", "agent-a");
    r1.memory_kind = MemoryKind::Reflection;
    r1.entity_id = Some("e-1".to_string());
    r1.confidence = 0.40;
    r1.metadata["entity_id"] = json!("e-1");
    r1.metadata["attest_level"] = json!("agent_attested");
    let r1_id = db::insert(&conn, &r1).expect("r1");

    let mut r2 = sample_memory(ns, "refl-bad", "contradicted insight", "agent-a");
    r2.memory_kind = MemoryKind::Reflection;
    r2.entity_id = Some("e-1".to_string());
    r2.confidence = 0.90;
    r2.metadata["entity_id"] = json!("e-1");
    let r2_id = db::insert(&conn, &r2).expect("r2");

    let r3_id =
        db::insert(&conn, &sample_memory(ns, "contra", "refutes r2", "agent-a")).expect("r3");
    db::create_link(
        &conn,
        &r3_id,
        &r2_id,
        MemoryLinkRelation::Contradicts.as_str(),
    )
    .expect("contradicts link");

    let llm = StubLlm("## Summary\nDerived persona body".to_string());
    let pgen = PersonaGenerator::new(&conn, &llm, None, PersonaConfig::default());
    let p1 = pgen.generate("e-1", ns).expect("generate persona v1");
    assert_eq!(
        p1.sources,
        vec![r1_id],
        "contradicted reflection must be excluded"
    );

    let p1_row = db::get(&conn, &p1.id).expect("get").expect("exists");
    assert!(
        (p1_row.confidence - 0.40).abs() < 1e-6,
        "persona confidence must propagate min(source.confidence)=0.40, got {}",
        p1_row.confidence
    );

    // Quarantine p1 -> BOTH get_latest_persona and MCP memory_persona must hide it!
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
        params![p1.id],
    )
    .expect("quarantine persona");
    assert!(
        get_latest_persona(&conn, "e-1", ns)
            .expect("get_latest_persona")
            .is_none(),
        "quarantined persona must NEVER be returned by get_latest_persona"
    );
    let mcp_persona = mcp_tool_call(
        &conn,
        &db_path,
        "memory_persona",
        &json!({ "entity_id": "e-1", "namespace": ns }),
    );
    let persona_text = mcp_persona["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("{}");
    let persona_json: Value = serde_json::from_str(persona_text).unwrap_or(json!({}));
    assert!(
        persona_json["persona"].is_null(),
        "quarantined persona must NEVER be served by memory_persona: {mcp_persona}"
    );

    // Chunked transcript lifecycle sweep with NOT EXISTS pushdown
    let linked_mem = db::insert(&conn, &sample_memory(ns, "cited", "cites t0", "agent-a"))
        .expect("insert cited mem");
    let mut tids = Vec::new();
    for i in 0..5 {
        let tr = transcripts::store(&conn, ns, &format!("turn {i}"), None).expect("store tr");
        conn.execute(
            "UPDATE memory_transcripts SET created_at = '2020-01-01T00:00:00Z', expires_at = '2020-01-02T00:00:00Z' WHERE id = ?1",
            params![tr.id],
        )
        .expect("backdate transcript");
        tids.push(tr.id);
    }
    transcripts::link_transcript(&conn, &linked_mem, &tids[0], None, None)
        .expect("link transcript 0");
    let cfg = TranscriptsConfig {
        default_ttl_secs: Some(60),
        archive_grace_secs: Some(86_400),
        ..TranscriptsConfig::default()
    };
    let sweep =
        transcripts::sweep_transcript_lifecycle(&conn, &cfg).expect("sweep_transcript_lifecycle");
    assert_eq!(
        sweep.archived, 4,
        "only 4 unreferenced transcripts archived"
    );

    // NHI-P1-8: ReflectDecorrelationMode::Enforce refuses unattested monoculture
    let mono_ns = "w2e-mono";
    let src_id = db::insert(
        &conn,
        &sample_memory(mono_ns, "obs-seed", "seed", "agent-a"),
    )
    .expect("seed obs");
    for i in 0..5 {
        let mut refl = sample_memory(mono_ns, &format!("unatt-r-{i}"), "echo", "agent-a");
        refl.memory_kind = MemoryKind::Reflection;
        db::insert(&conn, &refl).expect("insert unattested refl");
    }
    let reflect_res = db::reflect(
        &conn,
        &db::ReflectInput {
            title: "monoculture-next".to_string(),
            content: "should be refused".to_string(),
            namespace: Some(mono_ns.to_string()),
            source_ids: vec![src_id],
            agent_id: "agent-a".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 0.7,
            metadata: json!({ "agent_id": "agent-a" }),
            tier: Tier::Long,
            source: "nhi".to_string(),
        },
    );
    assert!(
        matches!(
            reflect_res,
            Err(db::ReflectError::DecorrelationRefused {
                distinct_attested_families: 0,
                ..
            })
        ),
        "Enforce mode must fail closed on unattested monoculture, got {reflect_res:?}"
    );
}

// ---------------------------------------------------------------------------
// Item 8: NHI-P1-5 — signed_events.key_id + multi-epoch key rotation
// ---------------------------------------------------------------------------

#[test]
fn nhi_p1_5_signed_events_key_id_and_multi_epoch_key_rotation() {
    use ai_memory::governance::daemon_signer::{DaemonDomain, preimage};
    use ai_memory::signed_events::{
        ZERO_HASH, canonical_chain_bytes_v2, daemon_row_signing_input_v2,
    };
    use sha2::{Digest as _, Sha256};

    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, _db_path, conn) = fresh_db();
    let sk_old = SigningKey::from_bytes(&[11u8; 32]);
    let sk_new = SigningKey::from_bytes(&[22u8; 32]);
    let vk_old = sk_old.verifying_key();
    let vk_new = sk_new.verifying_key();

    let mut prev_hash = ZERO_HASH.to_vec();
    let mut seq = 0i64;
    let mut append_rotated = |sk: &SigningKey, label: &str| {
        seq += 1;
        let vk = sk.verifying_key();
        let kid = ai_memory::identity::row_attest_anchor::key_id_of(&vk);
        let ts = Utc::now().to_rfc3339();
        let ph = payload_hash(label.as_bytes());
        let mut ev = SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: "daemon".to_string(),
            event_type: "test.rotation".to_string(),
            payload_hash: ph,
            signature: None,
            attest_level: ai_memory::models::AttestLevel::DaemonSigned
                .as_str()
                .to_string(),
            timestamp: ts,
            prev_hash: prev_hash.clone(),
            sequence: seq,
            cause_hash: None,
            key_id: Some(kid.clone()),
            suite_id: 0,
        };
        let input = daemon_row_signing_input_v2(&ev);
        let sig = sk
            .sign(&preimage(DaemonDomain::EventRow, &input))
            .to_bytes()
            .to_vec();
        ev.signature = Some(sig.clone());
        conn.execute(
            "INSERT INTO signed_events
                (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp,
                 prev_hash, sequence, cause_hash, key_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                ev.id,
                ev.agent_id,
                ev.event_type,
                ev.payload_hash,
                sig,
                ev.attest_level,
                ev.timestamp,
                ev.prev_hash,
                ev.sequence,
                ev.cause_hash,
                kid,
            ],
        )
        .expect("insert rotated signed_event");
        let mut h = Sha256::new();
        h.update(canonical_chain_bytes_v2(&ev));
        prev_hash = h.finalize().to_vec();
    };

    append_rotated(&sk_old, "epoch-1-event");
    append_rotated(&sk_new, "epoch-2-event");

    // Verify with active=vk_new + historical=vk_old -> zero chain_break, zero signature_failures!
    let raw_hist = format!("daemon:{}", B64_STD.encode(vk_old.to_bytes()));
    let ring = AuditKeyRing::from_raw_historical(Some(&vk_new), None, None, Some(&raw_hist))
        .expect("build keyring");
    let report = verify_chain_with_keyring(&conn, None, &ring).expect("verify_chain_with_keyring");
    assert!(
        report.chain_break.is_none() && report.signature_failures.is_empty(),
        "chain with rotated historical daemon key must verify intact: {report:?}"
    );
    assert_eq!(report.rows_positively_verified, 2);

    // Verify WITHOUT historical vk_old -> unknown key_id MUST fail closed!
    let ring_missing_old = AuditKeyRing::from_primaries(Some(&vk_new), None, None);
    let report_missing = verify_chain_with_keyring(&conn, None, &ring_missing_old)
        .expect("verify_chain_with_keyring");
    assert!(
        !report_missing.signature_failures.is_empty(),
        "unknown historical key_id must fail closed: {report_missing:?}"
    );

    let _ = with_daemon_signature(
        payload_hash(b"probe"),
        "daemon".to_string(),
        "test.probe".to_string(),
        Utc::now().to_rfc3339(),
        None,
    );
}

// ---------------------------------------------------------------------------
// Round-2 Regression Tests (Items 1, 3, 4, 5, 8, 9, 10, 11c, 11d + nits)
// ---------------------------------------------------------------------------

#[cfg(feature = "sal")]
#[test]
fn r2_sqlite_sal_notify_permissive_stamps_claimed() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, db_path, _conn) = fresh_db();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    rt.block_on(async {
        use ai_memory::store::sqlite::SqliteStore;
        use ai_memory::store::{CallerContext, MemoryStoreArchivePortability, MemoryStoreCore};
        let store = SqliteStore::open(&db_path).expect("open SqliteStore");
        let sender = CallerContext::for_agent("sal-notify-sender");
        let id = store
            .notify(
                &sender,
                "sal-notify-recv",
                "hi",
                "body",
                Some(5),
                None,
                None,
            )
            .await
            .expect("permissive SqliteStore::notify succeeds");
        let mem = store
            .get(&CallerContext::for_agent("sal-notify-recv"), &id)
            .await
            .expect("read notified memory");
        assert_eq!(
            mem.metadata.get("attest_level").and_then(Value::as_str),
            Some("claimed"),
            "SqliteStore::notify must always stamp metadata.attest_level"
        );
    });
}

#[cfg(feature = "sal")]
#[test]
fn r2_sqlite_sal_notify_strict_refuses_unsigned() {
    let _env = MultiEnvVarGuard::apply(&[("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("1"))]);
    let (_dir, db_path, _conn) = fresh_db();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    rt.block_on(async {
        use ai_memory::store::sqlite::SqliteStore;
        use ai_memory::store::{CallerContext, MemoryStoreArchivePortability, StoreError};
        let store = SqliteStore::open(&db_path).expect("open SqliteStore");
        let sender = CallerContext::for_agent("sal-notify-sender");
        let err = store
            .notify(
                &sender,
                "sal-notify-recv",
                "hi",
                "body",
                Some(5),
                None,
                None,
            )
            .await
            .expect_err("strict SqliteStore::notify must refuse unsigned");
        assert!(
            matches!(err, StoreError::PermissionDenied { .. }),
            "expected PermissionDenied, got {err:?}"
        );
    });
}

#[test]
fn r2_offload_sweep_encrypted_fail_safe_archived_ref_record_stop_and_mismatched_signer() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, _db_path, conn) = fresh_db();
    let sk_a = SigningKey::from_bytes(&[31u8; 32]);
    let kp_a = AgentKeypair {
        agent_id: "agent-a".to_string(),
        public: sk_a.verifying_key(),
        private: Some(sk_a),
    };
    let sk_b = SigningKey::from_bytes(&[32u8; 32]);
    let kp_b = AgentKeypair {
        agent_id: "agent-b".to_string(),
        public: sk_b.verifying_key(),
        private: Some(sk_b),
    };
    let payload = "Z".repeat(5_000);
    let store_a = ContextOffloader::new(&conn, Some(&kp_a), OffloadConfig::default());
    let off_a = store_a
        .offload(&payload, "w2e-r2-offload", Some(3600), "agent-a")
        .expect("offload agent-a");

    // Item 4: deref with caller_agent_id=None MUST NOT trust mismatched signer kp_b!
    let store_b = ContextOffloader::new(&conn, Some(&kp_b), OffloadConfig::default());
    let mismatch_err = store_b
        .deref(&off_a.ref_id, None)
        .expect_err("mismatched signer keypair must not verify another agent's blob");
    assert!(
        mismatch_err.downcast_ref::<OffloadError>().is_some()
            || mismatch_err
                .to_string()
                .to_lowercase()
                .contains("signature"),
        "expected SignatureFailed, got {mismatch_err:#}"
    );

    // Item 3: archived_memories reference protects legacy orphan from deletion
    let now_ts = Utc::now().timestamp();
    let old_ts = now_ts - (60 * 86_400);
    conn.execute(
        "INSERT INTO offloaded_blobs
            (ref_id, agent_id, namespace, content_zstd, content_sha256, stored_at, ttl_seconds, signature_b64)
         VALUES ('arch-kept-ref', 'agent-a', 'w2e-r2-offload', X'00', 'sha', ?1, NULL, '')",
        params![old_ts],
    )
    .expect("insert legacy orphan referenced by archive");
    let mem_ref = sample_memory(
        "w2e-r2-offload",
        "archived-ref",
        "holds arch-kept-ref safely",
        "agent-a",
    );
    let mem_ref_id = db::insert(&conn, &mem_ref).expect("insert mem");
    db::archive_memory(&conn, &mem_ref_id, Some("test")).expect("archive mem");
    let swept = sweep_orphans(&conn, now_ts, 30 * 86_400, 100, std::time::Duration::ZERO)
        .expect("sweep_orphans");
    assert_eq!(
        swept, 0,
        "blob referenced by archived_memories must survive"
    );

    // Item 3: encrypted_envelope presence fails safe (returns Ok(0), deletes nothing)
    conn.execute(
        "INSERT INTO offloaded_blobs
            (ref_id, agent_id, namespace, content_zstd, content_sha256, stored_at, ttl_seconds, signature_b64)
         VALUES ('enc-safe-ref', 'agent-a', 'w2e-r2-offload', X'00', 'sha', ?1, NULL, '')",
        params![old_ts],
    )
    .expect("insert unreferenced legacy orphan");
    let enc_mem = sample_memory("w2e-r2-offload", "enc-row", "ciphertext", "agent-a");
    let enc_id = db::insert(&conn, &enc_mem).expect("insert enc mem");
    conn.execute(
        "UPDATE memories SET encrypted_envelope = X'deadbeef' WHERE id = ?1",
        params![enc_id],
    )
    .expect("mark encrypted_envelope");
    let swept_enc = sweep_orphans(&conn, now_ts, 30 * 86_400, 100, std::time::Duration::ZERO)
        .expect("sweep_orphans fails safe on encrypted db");
    assert_eq!(
        swept_enc, 0,
        "sweep_orphans must return 0 when encrypted rows exist"
    );

    // Item 3 & 4: under record_stop, sweep_expired & sweep_orphans refuse,
    // while read-only deref() remains available!
    ai_memory::storage::record_stop::actuate_sqlite(&conn, true, "op", "record-plane")
        .expect("engage record-stop");
    assert!(
        ai_memory::offload::sweep_expired(&conn, now_ts, 100, std::time::Duration::ZERO).is_err(),
        "sweep_expired must refuse under record_stop"
    );
    assert!(
        sweep_orphans(&conn, now_ts, 30 * 86_400, 100, std::time::Duration::ZERO).is_err(),
        "sweep_orphans must refuse under record_stop"
    );
    let got = store_a
        .deref(&off_a.ref_id, Some("agent-a"))
        .expect("read-only deref must still succeed under record_stop");
    assert_eq!(got.content, payload);
}

#[test]
fn r2_stratify_boot_attested_anchor_wins_over_higher_priority_unattested_at_limit_1() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let mut unattested_high = sample_memory("w2e-boot-r2", "unatt-high", "body hi", "agent-a");
    unattested_high.tier = Tier::Long;
    unattested_high.priority = 10;

    let mut attested_low = sample_memory("w2e-boot-r2", "att-low", "body lo", "agent-a");
    attested_low.tier = Tier::Long;
    attested_low.priority = 1;
    attested_low.metadata["attest_level"] = json!("agent_attested");

    let clustered = ai_memory::boot_cluster::stratify_boot_memories(
        vec![unattested_high, attested_low],
        Vec::new(),
        1,
        None,
    );
    assert_eq!(clustered.len(), 1);
    assert_eq!(
        clustered[0].memory.title, "att-low",
        "attested Tier::Long anchor must beat higher-priority unattested Tier::Long at limit == 1"
    );
}

#[test]
fn r2_capture_turn_ttl_zero_and_overflow_fail_closed_and_no_panic() {
    let _env = MultiEnvVarGuard::apply(&[(CAPTURE_TURN_TTL_SECS_ENV, Some("9223372036854775807"))]);
    assert_eq!(
        ai_memory::mcp::resolve_capture_turn_ttl_secs(Some("0")),
        Some(DEFAULT_CAPTURE_TURN_TTL_SECS),
        "0 must fail closed to 30-day default"
    );
    assert_eq!(
        ai_memory::mcp::resolve_capture_turn_ttl_secs(Some("-5")),
        Some(DEFAULT_CAPTURE_TURN_TTL_SECS),
        "negative must fail closed to 30-day default"
    );
    let (_dir, _db_path, conn) = fresh_db();
    let resp = handle_capture_turn(
        &conn,
        &json!({
            "host_session_id": "sess-overflow",
            "host_turn_index": 0,
            "role": "user",
            "content": "must not panic on i64::MAX TTL",
            "namespace": "w2e-ttl-overflow"
        }),
        Some("agent-a"),
    )
    .expect("oversized TTL must fall back cleanly without panicking");
    let mem_id = resp["memory_id"].as_str().expect("memory_id");
    let mem = db::get(&conn, mem_id).expect("get").expect("exists");
    assert!(
        mem.expires_at.is_some(),
        "fallback expires_at must be populated"
    );
}

#[cfg(feature = "sal")]
#[test]
fn r2_persona_two_sided_contradiction_corroboration_path_nan_confidence_and_record_stop() {
    let _env = MultiEnvVarGuard::apply(&[]);
    let (_dir, db_path, conn) = fresh_db();
    let ns = "w2e-r2-persona";
    let entity = "ent-r2";

    // r_est: corroborated established (low priority=1), confidence=0.50
    let mut r_est = sample_memory(ns, "refl-established", "established fact", "agent-a");
    r_est.memory_kind = MemoryKind::Reflection;
    r_est.entity_id = Some(entity.to_string());
    r_est.priority = 1;
    r_est.confidence = 0.50;
    r_est.metadata["entity_id"] = json!(entity);
    r_est.metadata["corroboration"] = json!({ "status": "established" });
    let r_est_id = db::insert(&conn, &r_est).expect("insert r_est");

    // r_plain: uncorroborated (higher priority=9), confidence=0.90
    let mut r_plain = sample_memory(ns, "refl-plain", "plain fact", "agent-a");
    r_plain.memory_kind = MemoryKind::Reflection;
    r_plain.entity_id = Some(entity.to_string());
    r_plain.priority = 9;
    r_plain.confidence = 0.90;
    r_plain.metadata["entity_id"] = json!(entity);
    let _r_plain_id = db::insert(&conn, &r_plain).expect("insert r_plain");

    // r_src_contra: reflection that is SOURCE of a `contradicts` edge -> MUST be excluded!
    let mut r_src_contra = sample_memory(ns, "refl-src-contra", "contradicting src", "agent-a");
    r_src_contra.memory_kind = MemoryKind::Reflection;
    r_src_contra.entity_id = Some(entity.to_string());
    r_src_contra.priority = 10;
    r_src_contra.confidence = 0.95;
    r_src_contra.metadata["entity_id"] = json!(entity);
    let r_src_contra_id = db::insert(&conn, &r_src_contra).expect("insert r_src_contra");

    let opposing = sample_memory(ns, "opposing-live", "live opponent", "agent-a");
    let opposing_id = db::insert(&conn, &opposing).expect("insert opposing");
    db::create_link(
        &conn,
        &r_src_contra_id,
        &opposing_id,
        MemoryLinkRelation::Contradicts.as_str(),
    )
    .expect("create contradicts link with reflection as source_id");

    // Check SQLite SAL `load_reflections_for_entity` + `SalPersonaGenerator` + `get_latest_persona_via_store`
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    rt.block_on(async {
        use ai_memory::persona::{SalPersonaGenerator, get_latest_persona_via_store};
        use ai_memory::store::sqlite::SqliteStore;
        use ai_memory::store::{CallerContext, MemoryStoreCognition};
        let store = SqliteStore::open(&db_path).expect("open SqliteStore");
        let pool = store
            .load_reflections_for_entity(
                &CallerContext::for_agent("agent-a"),
                entity,
                Some(ns),
                10,
                Some("agent-a"),
            )
            .await
            .expect("load_reflections_for_entity");
        assert!(
            !pool.iter().any(|m| m.id == r_src_contra_id),
            "reflection as source_id of live contradicts link must be excluded"
        );
        assert_eq!(
            pool.first().map(|m| m.id.as_str()),
            Some(r_est_id.as_str()),
            "$.corroboration.status == 'established' must rank ahead of higher-priority plain reflection"
        );

        let llm = StubLlm("synthesized r2 persona".to_string());
        let generator = SalPersonaGenerator::new(&store, &llm, None, PersonaConfig::default())
            .reading_as(Some("agent-a"));
        let generated = generator
            .generate(entity, ns)
            .await
            .expect("SalPersonaGenerator");
        assert_eq!(generated.version, 1);
        let latest = get_latest_persona_via_store(
            &store,
            &CallerContext::for_agent("agent-a"),
            entity,
            ns,
        )
        .await
        .expect("get_latest_persona_via_store")
        .expect("latest persona present");
        assert_eq!(latest.id, generated.id);

        // Engage record_stop: BOTH sweep_transcript_lifecycle AND persist_persona_atomic must refuse!
        ai_memory::storage::record_stop::actuate_sqlite(&conn, true, "op", "record-plane")
            .expect("engage record-stop");
        assert!(
            transcripts::sweep_transcript_lifecycle(&conn, &TranscriptsConfig::default()).is_err(),
            "sweep_transcript_lifecycle must refuse under record_stop"
        );
        let p_err = store
            .persist_persona_atomic(
                &CallerContext::for_agent("agent-a"),
                &sample_memory(ns, "blocked-p", "body", "agent-a"),
                &[],
                "agent-a",
                None,
                "unsigned",
                None,
            )
            .await
            .expect_err("SqliteStore::persist_persona_atomic must refuse under record_stop");
        assert!(
            p_err.to_string().to_lowercase().contains("record")
                || p_err.to_string().to_lowercase().contains("stop"),
            "expected record-stop refusal, got {p_err}"
        );
    });
}

#[test]
fn r2_audit_keyring_max_historical_cap_and_rotated_cutoff() {
    use ai_memory::governance::daemon_signer::{DaemonDomain, preimage};
    use ai_memory::signed_events::{
        LEGACY_CUTOFF_EVENT_TYPE, ZERO_HASH, daemon_row_signing_input_v2, db_id_from_genesis_parts,
        resolve_sqlite_legacy_cutoff_with_keyring,
    };

    let _env = MultiEnvVarGuard::apply(&[]);
    // Item 11d: 65 historical keys MUST fail closed (`MAX_HISTORICAL_KEYS == 64`).
    let mut entries = Vec::new();
    for i in 0..=ai_memory::signed_events::MAX_HISTORICAL_KEYS {
        let mut seed = [0u8; 32];
        seed[0] = u8::try_from(i & 0xff).unwrap_or(0);
        seed[1] = u8::try_from((i >> 8) & 0xff).unwrap_or(0);
        let vk = SigningKey::from_bytes(&seed).verifying_key();
        entries.push(format!("daemon:{}", B64_STD.encode(vk.to_bytes())));
    }
    let too_many = entries.join(",");
    let err = AuditKeyRing::from_raw_historical(None, None, None, Some(&too_many))
        .expect_err("exceeding MAX_HISTORICAL_KEYS must fail closed");
    assert!(
        err.to_string().contains("64"),
        "expected cap error mentioning 64, got {err}"
    );

    // Item 11c: legacy cutoff signed by a rotated historical daemon key resolves cleanly.

    let (_dir, _db_path, conn) = fresh_db();
    let sk_old = SigningKey::from_bytes(&[51u8; 32]);
    let sk_new = SigningKey::from_bytes(&[52u8; 32]);
    let vk_old = sk_old.verifying_key();
    let vk_new = sk_new.verifying_key();
    let kid_old = ai_memory::identity::row_attest_anchor::key_id_of(&vk_old);

    // Row 1: unsigned genesis row
    let ph1 = payload_hash(b"genesis-1");
    let ts1 = "2026-01-01T00:00:00Z".to_string();
    let ev1 = SignedEvent {
        id: "gen-1".to_string(),
        agent_id: "agent-a".to_string(),
        event_type: "memory.stored".to_string(),
        payload_hash: ph1.clone(),
        signature: None,
        attest_level: "unsigned".to_string(),
        timestamp: ts1.clone(),
        prev_hash: ZERO_HASH.to_vec(),
        sequence: 1,
        cause_hash: None,
        key_id: None,
        suite_id: 0,
    };
    conn.execute(
        "INSERT INTO signed_events
            (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp,
             prev_hash, sequence, cause_hash, key_id)
         VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, 1, NULL, NULL)",
        params![
            ev1.id,
            ev1.agent_id,
            ev1.event_type,
            ev1.payload_hash,
            ev1.attest_level,
            ev1.timestamp,
            ev1.prev_hash
        ],
    )
    .expect("insert genesis");

    let db_id = db_id_from_genesis_parts(&ev1.id, &ev1.agent_id, &ev1.payload_hash);
    let mut cutoff_ev = SignedEvent {
        id: "cutoff-2".to_string(),
        agent_id: "daemon".to_string(),
        event_type: LEGACY_CUTOFF_EVENT_TYPE.to_string(),
        payload_hash: Vec::new(),
        signature: None,
        attest_level: ai_memory::models::AttestLevel::DaemonSigned
            .as_str()
            .to_string(),
        timestamp: "2026-01-01T00:01:00Z".to_string(),
        prev_hash: Vec::new(),
        sequence: 2,
        cause_hash: None,
        key_id: Some(kid_old.clone()),
        suite_id: 0,
    };
    let mut mint_res = ai_memory::signed_events::LegacyCutoffResolver::new(
        &cutoff_ev,
        Some(&vk_old),
        Some(&db_id),
    );
    mint_res.feed(&ev1);
    let (cutoff_ph, prev_hash_v2) = mint_res.mint_payload_hash().expect("mint_payload_hash");
    cutoff_ev.payload_hash = cutoff_ph;
    cutoff_ev.prev_hash = prev_hash_v2;
    let cutoff_sig = sk_old
        .sign(&preimage(
            DaemonDomain::LegacyCutoff,
            &daemon_row_signing_input_v2(&cutoff_ev),
        ))
        .to_bytes()
        .to_vec();
    cutoff_ev.signature = Some(cutoff_sig.clone());
    conn.execute(
        "INSERT INTO signed_events
            (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp,
             prev_hash, sequence, cause_hash, key_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2, NULL, ?9)",
        params![
            cutoff_ev.id,
            cutoff_ev.agent_id,
            cutoff_ev.event_type,
            cutoff_ev.payload_hash,
            cutoff_sig,
            cutoff_ev.attest_level,
            cutoff_ev.timestamp,
            cutoff_ev.prev_hash,
            kid_old
        ],
    )
    .expect("insert rotated cutoff");

    let raw_hist = format!("daemon:{}", B64_STD.encode(vk_old.to_bytes()));
    let ring = AuditKeyRing::from_raw_historical(Some(&vk_new), None, None, Some(&raw_hist))
        .expect("build rotated ring");
    let resolved = resolve_sqlite_legacy_cutoff_with_keyring(&conn, &ring)
        .expect("resolve_sqlite_legacy_cutoff_with_keyring");
    assert_eq!(
        resolved.row_sequence(),
        Some(2),
        "rotated historical daemon key must certify pre-rotation legacy cutoff row"
    );
}
