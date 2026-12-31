// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 Wave 1B-1 regression tests for `#10839`, `#10840`, and `#10843`
//! (SQLite + MCP + Engine + Doctor + Security).

use ai_memory::cli::CliOutput;
use ai_memory::cli::doctor::{self, DoctorArgs};
use ai_memory::config::{ResolvedScoring, ResolvedTtl};
use ai_memory::corroboration::{
    CorroborateInput, CorroborationStatus, ResolvedCorroborationConfig, corroborate_sqlite,
};
use ai_memory::db;
use ai_memory::decision::{DecisionProvider, HeuristicDecisionProvider};
use ai_memory::errors::MemoryError;
use ai_memory::llm::OllamaClient;
use ai_memory::mcp::{
    handle_capture_turn, handle_expand_query, handle_forget, handle_link, handle_offload,
    tool_definitions_for_profile, tools::recall::handle_recall_caller,
};
use ai_memory::models::{ConfidenceSource, LifecycleState, Memory, MemoryKind, Tier};
use ai_memory::profile::Profile;
use ai_memory::storage::StorageError;
use serde_json::{Value, json};

fn make_mem(
    id: &str,
    ns: &str,
    title: &str,
    content: &str,
    priority: i32,
    created_at: &str,
    metadata: Value,
) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["w1b1".to_string()],
        priority,
        confidence: 0.9,
        source: "test".to_string(),
        access_count: 0,
        created_at: created_at.to_string(),
        updated_at: created_at.to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata,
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

fn scratch_dir(prefix: &str) -> tempfile::TempDir {
    let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join("v110-w1b1-continuity");
    let _ = std::fs::create_dir_all(&base);
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&base)
        .expect("scratch tempdir")
}

#[test]
fn issue_10839_corrections_win_at_recall_and_coverage_envelope() {
    let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
    let dir = scratch_dir("continuity-");
    let db_path = dir.path().join("recall_10839.db");
    let conn = db::open(&db_path).expect("open db");

    let ns = "ns-10839-recall";
    let stale_id = "00000000-0000-0000-0000-000000010839";
    let corr_id = "00000000-0000-0000-0000-000000010840";
    let dissent_id = "00000000-0000-0000-0000-000000010841";
    let private_corr_id = "00000000-0000-0000-0000-000000010842";

    let stale = make_mem(
        stale_id,
        ns,
        "Database port config",
        "Primary aurora gateway port is 5432 in production",
        10,
        "2026-01-01T00:00:00Z",
        json!({"agent_id": "ai:alice", "scope": "collective"}),
    );
    let correction = make_mem(
        corr_id,
        ns,
        "Corrected port 5445",
        "Production gateway migrated to 5445",
        1,
        "2026-01-02T00:00:00Z",
        json!({"agent_id": "ai:alice", "scope": "collective"}),
    );
    let dissent = make_mem(
        dissent_id,
        ns,
        "Staging uses 5446",
        "Staging disagrees with 5432 default",
        1,
        "2026-01-03T00:00:00Z",
        json!({"agent_id": "ai:alice", "scope": "collective"}),
    );
    let private_corr = make_mem(
        private_corr_id,
        ns,
        "Bob secret correction",
        "Bob private note superseding aurora",
        1,
        "2026-01-04T00:00:00Z",
        json!({"agent_id": "ai:bob", "scope": "private"}),
    );
    db::insert(&conn, &stale).expect("insert stale");
    db::insert(&conn, &correction).expect("insert correction");
    db::insert(&conn, &dissent).expect("insert dissent");
    db::insert(&conn, &private_corr).expect("insert private_corr");

    db::create_link(&conn, corr_id, stale_id, "supersedes").expect("link supersedes");
    db::create_link(&conn, dissent_id, stale_id, "contradicts").expect("link contradicts");
    db::create_link(&conn, private_corr_id, stale_id, "supersedes")
        .expect("link private supersedes");

    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall_caller(
        &conn,
        &json!({
            "context": "aurora gateway port 5432",
            "namespace": ns,
            "limit": 10,
        }),
        None,
        None,
        None,
        true,
        &ttl,
        &scoring,
        None,
        Some("ai:alice"),
    )
    .expect("recall ok");

    let memories = resp["memories"].as_array().expect("memories array");
    let stale_row = memories
        .iter()
        .find(|m| m["id"].as_str() == Some(stale_id))
        .unwrap_or_else(|| panic!("stale claim returned; resp={resp}"));

    let superseded_by = stale_row["superseded_by"]
        .as_array()
        .expect("superseded_by attached");
    assert_eq!(
        superseded_by.len(),
        1,
        "private cross-tenant correction must NOT leak to alice: {superseded_by:?}"
    );
    assert_eq!(superseded_by[0]["id"].as_str(), Some(corr_id));

    let contradicted_by = stale_row["contradicted_by"]
        .as_array()
        .expect("contradicted_by attached");
    assert_eq!(contradicted_by.len(), 1);
    assert_eq!(contradicted_by[0]["id"].as_str(), Some(dissent_id));

    let cov = &resp["recall_coverage"];
    assert_eq!(cov["returned"].as_u64(), Some(memories.len() as u64));
    assert!(cov["superseded_annotated"].as_u64().unwrap_or(0) >= 1);
    assert!(cov["contradictions_attached"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(cov["scan_completeness"].as_str(), Some("complete"));
    assert!(cov.get("cutoff_reason").is_none());

    // Exhaustive empty scan -> checked_empty
    let empty_resp = handle_recall_caller(
        &conn,
        &json!({
            "context": "nonexistent_zzyzx_token_99999",
            "namespace": ns,
            "limit": 10,
        }),
        None,
        None,
        None,
        true,
        &ttl,
        &scoring,
        None,
        Some("ai:alice"),
    )
    .expect("empty recall ok");
    assert_eq!(
        empty_resp["recall_coverage"]["scan_completeness"].as_str(),
        Some("checked_empty")
    );

    // Post-filter drop to 0 via high min_score -> scope_partial + post_filter
    let filtered_resp = handle_recall_caller(
        &conn,
        &json!({
            "context": "aurora gateway port 5432",
            "namespace": ns,
            "limit": 10,
            "min_score": 9999.0,
        }),
        None,
        None,
        None,
        true,
        &ttl,
        &scoring,
        None,
        Some("ai:alice"),
    )
    .expect("min_score recall ok");
    assert_eq!(filtered_resp["count"].as_u64(), Some(0));
    assert_eq!(
        filtered_resp["recall_coverage"]["scan_completeness"].as_str(),
        Some("scope_partial")
    );
    assert_eq!(
        filtered_resp["recall_coverage"]["cutoff_reason"].as_str(),
        Some("post_filter")
    );
    assert!(
        filtered_resp["recall_coverage"]["omitted"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    // Page limit hit -> scope_partial + page_limit
    let capped_resp = handle_recall_caller(
        &conn,
        &json!({
            "context": "aurora gateway port 5432",
            "namespace": ns,
            "limit": 1,
        }),
        None,
        None,
        None,
        true,
        &ttl,
        &scoring,
        None,
        Some("ai:alice"),
    )
    .expect("capped recall ok");
    assert_eq!(
        capped_resp["recall_coverage"]["scan_completeness"].as_str(),
        Some("scope_partial")
    );
    assert_eq!(
        capped_resp["recall_coverage"]["cutoff_reason"].as_str(),
        Some("page_limit")
    );
}

#[test]
fn issue_10839_auto_close_superseded_and_retracted_only_recall() {
    let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
    let _agent_unset = ai_memory::identity::agent_id_env_unset_guard();
    let dir = scratch_dir("continuity-");
    let db_path = dir.path().join("auto_close_10839.db");
    let conn = db::open(&db_path).expect("open db");

    let ns = "ns-10839-close";
    let old_id = "00000000-0000-0000-0000-000000020839";
    let new_id = "00000000-0000-0000-0000-000000020840";
    let old_mem = make_mem(
        old_id,
        ns,
        "Deprecated TLS cipher",
        "Legacy quantumcipher protocol enabled on edge proxy",
        8,
        "2026-01-01T00:00:00Z",
        json!({"agent_id": "ai:alice", "scope": "collective"}),
    );
    let new_mem = make_mem(
        new_id,
        ns,
        "TLS 1.3 only",
        "Edge proxy enforces TLS 1.3 exclusively",
        5,
        "2026-01-02T00:00:00Z",
        json!({"agent_id": "ai:alice", "scope": "collective"}),
    );
    db::insert(&conn, &old_mem).expect("insert old");
    db::insert(&conn, &new_mem).expect("insert new");

    let receipt = handle_link(
        &conn,
        &db_path,
        &json!({
            "source_id": new_id,
            "target_id": old_id,
            "relation": "supersedes",
            "auto_close_superseded": true,
        }),
        None,
    )
    .expect("auto_close link ok");
    assert_eq!(receipt["linked"].as_bool(), Some(true));
    assert_eq!(receipt["superseded_closed"].as_bool(), Some(true));
    assert!(receipt["superseded_valid_until"].as_str().is_some());
    assert!(
        receipt.get("warning").is_none(),
        "auto-closed target must not emit active-target warning"
    );

    let after = db::get_any(&conn, old_id)
        .expect("get_any")
        .expect("old row present");
    assert_eq!(after.lifecycle_state, LifecycleState::Tombstoned);
    assert!(after.valid_until.is_some());

    // Normal recall hides closed/abandoned old claim; retracted_only surfaces it!
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let normal = handle_recall_caller(
        &conn,
        &json!({"context": "quantumcipher edge proxy", "namespace": ns}),
        None,
        None,
        None,
        true,
        &ttl,
        &scoring,
        None,
        None,
    )
    .expect("normal recall");
    assert!(
        !normal["memories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"].as_str() == Some(old_id)),
        "closed claim must stay out of default recall"
    );

    let retracted = handle_recall_caller(
        &conn,
        &json!({
            "context": "quantumcipher edge proxy",
            "namespace": ns,
            "retracted_only": true,
        }),
        None,
        None,
        None,
        true,
        &ttl,
        &scoring,
        None,
        None,
    )
    .expect("retracted_only recall");
    assert_eq!(retracted["mode"].as_str(), Some("retracted_only"));
    let ret_mems = retracted["memories"].as_array().expect("retracted array");
    let found = ret_mems
        .iter()
        .find(|m| m["id"].as_str() == Some(old_id))
        .unwrap_or_else(|| {
            panic!("retracted_only must surface closed claim; retracted={retracted}")
        });
    assert_eq!(
        found["superseded_by"][0]["id"].as_str(),
        Some(new_id),
        "retracted claim still carries its superseding correction ref"
    );
}

#[test]
fn issue_10839_heuristic_contradiction_precision() {
    let provider = HeuristicDecisionProvider;
    let verdict_unrelated = provider
        .judge_contradiction(
            "Re-stored memory record about database backups in region us-east",
            "Re-stored memory record does not apply to frontend CSS typography",
            0.55,
        )
        .expect("judge unrelated");
    assert!(
        verdict_unrelated.abstained || verdict_unrelated.verdict != "contradicts",
        "unrelated topics sharing boilerplate must abstain, got: {verdict_unrelated:?}"
    );

    let verdict_real = provider
        .judge_contradiction(
            "PostgreSQL synchronous replication is enabled for cluster primary",
            "PostgreSQL synchronous replication is not enabled for cluster primary",
            0.55,
        )
        .expect("judge real");
    assert!(
        !verdict_real.abstained && verdict_real.verdict == "contradicts",
        "genuine contradiction must still be detected, got: {verdict_real:?}"
    );
}

#[test]
fn issue_10840_corroboration_source_uri_dedup_sqlite() {
    let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
    let dir = scratch_dir("continuity-");
    let db_path = dir.path().join("corrob_10840.db");
    let conn = db::open(&db_path).expect("open db");

    let mut claim = make_mem(
        "00000000-0000-0000-0000-000000030840",
        "ns-corrob",
        "Release date claim",
        "Service v2 launches Friday",
        5,
        "2026-01-01T00:00:00Z",
        json!({"agent_id": "ai:author", "scope": "collective"}),
    );
    claim.source_uri = Some("https://docs.example.com/launch-plan/".to_string());
    db::insert(&conn, &claim).expect("insert claim");
    // CV-B1 / M-13: enroll operator-signed model attestations for distinct
    // model families so independent writers earn non-zero corroboration weight.
    for (agent, provider, model_ref, family) in [
        ("ai:author", "anthropic", "claude-sonnet-4", "claude"),
        ("ai:bot-1", "anthropic", "claude-sonnet-4", "claude"),
        ("ai:bot-2", "anthropic", "claude-sonnet-4", "claude"),
        ("ai:bot-3", "anthropic", "claude-sonnet-4", "claude"),
        ("ai:bot-4", "openai", "gpt-5", "gpt"),
        ("ai:bot-5", "google", "gemini-2.5-pro", "gemini"),
        ("ai:bot-6", "google", "gemini-2.5-pro", "gemini"),
    ] {
        ai_memory::storage::model_attest::enroll_operator_signed(
            &conn,
            provider,
            model_ref,
            family,
            agent,
            format!("sig-{agent}").as_bytes(),
        )
        .expect("enroll model attestation");
    }
    let policy = ResolvedCorroborationConfig::default();

    // 3 bots citing canonical variants of the SAME source_uri as the claim ->
    // zero added corroboration weight, duplicate_source=true, stays Asserted.
    for (bot, uri) in [
        (
            "ai:bot-1",
            "https://docs.example.com/launch-plan?utm_source=slack#top",
        ),
        ("ai:bot-2", "https://DOCS.EXAMPLE.COM/launch-plan/"),
        ("ai:bot-3", "https://docs.example.com/launch-plan#summary"),
    ] {
        let input = CorroborateInput {
            memory_id: claim.id.clone(),
            writer_id: bot.to_string(),
            model_family: Some("claude".to_string()),
            evidence: Some(format!("source_uri: {uri}")),
            source_memory_id: None,
            operator_endorsed: false,
        };
        let out = corroborate_sqlite(&conn, &input, policy).expect("corroborate dup");
        let last = out.record.corroborations.last().expect("entry");
        assert!(
            last.duplicate_source,
            "bot {bot} must be flagged duplicate_source"
        );
        assert!(
            last.weight.abs() < f64::EPSILON,
            "duplicate source must contribute 0.0 weight, got {}",
            last.weight
        );
        assert_eq!(out.status, CorroborationStatus::Asserted);
        assert_eq!(out.record.distinct_source_digests.len(), 1);
    }

    // Independent source #1 -> non-zero weight.
    let ind1 = CorroborateInput {
        memory_id: claim.id.clone(),
        writer_id: "ai:bot-4".to_string(),
        model_family: Some("gpt".to_string()),
        evidence: Some("source_uri: https://independent.example.org/report-a".to_string()),
        source_memory_id: None,
        operator_endorsed: false,
    };
    let out1 = corroborate_sqlite(&conn, &ind1, policy).expect("independent 1");
    let last1 = out1.record.corroborations.last().expect("entry1");
    assert!(!last1.duplicate_source);
    assert!(last1.weight > 0.0);
    assert_eq!(out1.record.distinct_source_digests.len(), 2);

    // Another bot citing the SAME independent URL as bot-4 is deduplicated!
    let dup_ind1 = CorroborateInput {
        memory_id: claim.id.clone(),
        writer_id: "ai:bot-5".to_string(),
        model_family: Some("gemini".to_string()),
        evidence: Some("source_uri: https://independent.example.org/report-a#sec3".to_string()),
        source_memory_id: None,
        operator_endorsed: false,
    };
    let out_dup = corroborate_sqlite(&conn, &dup_ind1, policy).expect("dup of ind1");
    let last_dup = out_dup.record.corroborations.last().expect("entry_dup");
    assert!(last_dup.duplicate_source);
    assert!(last_dup.weight.abs() < f64::EPSILON);

    // Independent source #2 -> promotes to Corroborated (or Established).
    let ind2 = CorroborateInput {
        memory_id: claim.id.clone(),
        writer_id: "ai:bot-6".to_string(),
        model_family: Some("gemini".to_string()),
        evidence: Some("source_uri: https://audit.example.net/verification-2".to_string()),
        source_memory_id: None,
        operator_endorsed: false,
    };
    let out2 = corroborate_sqlite(&conn, &ind2, policy).expect("independent 2");
    let last2 = out2.record.corroborations.last().expect("entry2");
    assert!(!last2.duplicate_source);
    assert!(last2.weight > 0.0);
    assert_eq!(out2.record.distinct_source_digests.len(), 3);
    assert!(out2.status.is_corroborated_or_higher());
}

#[cfg(unix)]
#[test]
fn issue_10840_sqlite_0600_and_doctor_housekeeping_readonly() {
    use std::os::unix::fs::PermissionsExt as _;

    let _env_guard =
        crate::common::MultiEnvVarGuard::apply(&[("AI_MEMORY_CONFIDENCE_DECAY", None)]);
    let dir = scratch_dir("continuity-");
    let db_path = dir.path().join("mode_10840.db");
    {
        let conn = db::open(&db_path).expect("open fresh db");
        let m = make_mem(
            "00000000-0000-0000-0000-000000040840",
            "ns-doc",
            "Doctor test",
            "Body",
            5,
            "2026-01-01T00:00:00Z",
            json!({}),
        );
        db::insert(&conn, &m).expect("insert");
    }

    let mode = std::fs::metadata(&db_path)
        .expect("stat db")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "fresh SQLite DB must be created with 0o600");

    // Capture signed_events count before running doctor.
    let before_events: i64 = {
        let conn = db::open_read_only(&db_path).expect("ro open");
        conn.query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
            .unwrap_or(0)
    };

    let mut json_buf = Vec::new();
    let mut err_buf = Vec::new();
    let args = DoctorArgs {
        json: true,
        ..DoctorArgs::default()
    };
    let mut out = CliOutput::from_std(&mut json_buf, &mut err_buf);
    let _exit = doctor::run(&db_path, &args, &mut out).expect("doctor json run");
    let report: Value = serde_json::from_slice(&json_buf).expect("doctor json parse");
    let sections = report["sections"].as_array().expect("sections array");

    let hk = sections
        .iter()
        .find(|s| s["name"].as_str() == Some("Swarm Guard & Housekeeping"))
        .expect("Swarm Guard & Housekeeping section present");
    let facts = hk["facts"].as_array().expect("hk facts");
    let fact_keys: Vec<&str> = facts.iter().filter_map(|f| f[0].as_str()).collect();
    assert!(fact_keys.contains(&"swarm_guard_enabled"));
    assert!(fact_keys.contains(&"corroboration_gate_enabled"));
    assert!(fact_keys.contains(&"corroboration_require_threshold"));
    assert!(fact_keys.contains(&"last_confidence_decay_at"));
    assert!(fact_keys.contains(&"last_curator_sweep_at"));
    assert!(fact_keys.contains(&"unfolded_recall_observations"));

    let after_events: i64 = {
        let conn = db::open_read_only(&db_path).expect("ro open after");
        conn.query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
            .unwrap_or(0)
    };
    assert_eq!(
        before_events, after_events,
        "doctor must be strictly read-only and never append signed_events"
    );

    // Loosening DB permissions to 0o644 must surface a warning recommending chmod 0600.
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let mut warn_buf = Vec::new();
    let mut warn_err = Vec::new();
    let mut warn_out = CliOutput::from_std(&mut warn_buf, &mut warn_err);
    let _ = doctor::run(&db_path, &args, &mut warn_out).expect("doctor warn run");
    let warn_report: Value = serde_json::from_slice(&warn_buf).expect("warn json");
    let storage = warn_report["sections"]
        .as_array()
        .expect("sections")
        .iter()
        .find(|s| s["name"].as_str() == Some("Storage"))
        .expect("Storage section");
    assert_eq!(storage["severity"].as_str(), Some("warning"));
    assert!(
        storage["note"]
            .as_str()
            .is_some_and(|n| n.contains("chmod 0600")),
        "Storage note must recommend chmod 0600, got: {:?}",
        storage["note"]
    );

    // Text-mode (`json: false`) rendering must also surface Swarm Guard & Housekeeping.
    let mut text_buf = Vec::new();
    let mut text_err = Vec::new();
    let text_args = DoctorArgs {
        json: false,
        ..DoctorArgs::default()
    };
    let mut text_out = CliOutput::from_std(&mut text_buf, &mut text_err);
    let _ = doctor::run(&db_path, &text_args, &mut text_out).expect("doctor text run");
    let text_rendered = String::from_utf8(text_buf).expect("doctor text utf8");
    assert!(
        text_rendered.contains("Swarm Guard & Housekeeping")
            && text_rendered.contains("swarm_guard_enabled"),
        "doctor text mode must render Swarm Guard & Housekeeping section, got:\n{text_rendered}"
    );

    // Enabling AI_MEMORY_CONFIDENCE_DECAY=1 with no decay run recorded must raise a Warning.
    {
        // SAFETY: top-level MultiEnvVarGuard holds `common::ENV_LOCK` for this test fn
        // and already snapshotted `AI_MEMORY_CONFIDENCE_DECAY` for restoration on drop.
        unsafe {
            std::env::set_var("AI_MEMORY_CONFIDENCE_DECAY", "1");
        }
        let mut decay_buf = Vec::new();
        let mut decay_err = Vec::new();
        let mut decay_out = CliOutput::from_std(&mut decay_buf, &mut decay_err);
        let _ = doctor::run(&db_path, &args, &mut decay_out).expect("doctor decay warn run");
        // SAFETY: top-level MultiEnvVarGuard still holds `common::ENV_LOCK`.
        unsafe {
            std::env::remove_var("AI_MEMORY_CONFIDENCE_DECAY");
        }
        let decay_report: Value = serde_json::from_slice(&decay_buf).expect("decay json");
        let decay_hk = decay_report["sections"]
            .as_array()
            .expect("sections")
            .iter()
            .find(|s| s["name"].as_str() == Some("Swarm Guard & Housekeeping"))
            .expect("Swarm Guard & Housekeeping section");
        assert_eq!(
            decay_hk["severity"].as_str(),
            Some("warning"),
            "enabled confidence decay with no prior run must warn in doctor: {decay_hk}"
        );
    }

    // Non-existent DB path must NOT be created by doctor.
    let missing_path = dir.path().join("never_created.db");
    let mut missing_buf = Vec::new();
    let mut missing_err = Vec::new();
    let mut missing_out = CliOutput::from_std(&mut missing_buf, &mut missing_err);
    let _ = doctor::run(&missing_path, &args, &mut missing_out).expect("doctor missing");
    assert!(
        !missing_path.exists(),
        "doctor must never create a missing DB file"
    );
}

#[test]
fn issue_10843_stdio_fold_schema_enums_backend_and_input_validations() {
    let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
    let dir = scratch_dir("continuity-");
    let db_path = dir.path().join("audit_10843.db");
    let conn = db::open(&db_path).expect("open db");

    // (1) Stdio opportunistic fold fires when oldest unfolded observation >= interval.
    let mem_id = "00000000-0000-0000-0000-000000050843";
    let mem = make_mem(
        mem_id,
        "ns-10843",
        "Opportunistic fold target",
        "Stale recall observation should fold during stdio recall",
        5,
        "2026-01-01T00:00:00Z",
        json!({}),
    );
    db::insert(&conn, &mem).expect("insert mem");
    let old_ts = (chrono::Utc::now() - chrono::Duration::seconds(180)).to_rfc3339();
    conn.execute(
        "INSERT INTO recall_observations \
         (recall_id, memory_id, retriever, rank, score, agent_id, observed_at, consumed, folded) \
         VALUES ('r-old-10843', ?1, 'keyword', 1, 1.0, 'ai:alice', ?2, 0, 0)",
        rusqlite::params![mem_id, old_ts],
    )
    .expect("seed stale observation");

    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let _ = handle_recall_caller(
        &conn,
        &json!({"context": "Opportunistic fold target", "namespace": "ns-10843"}),
        None,
        None,
        None,
        true,
        &ttl,
        &scoring,
        None,
        None,
    )
    .expect("recall ok");

    let folded_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM recall_observations WHERE recall_id = 'r-old-10843' AND folded = 1",
            [],
            |r| r.get(0),
        )
        .expect("query folded");
    assert_eq!(
        folded_count, 1,
        "stale observation must be folded on stdio recall"
    );
    let updated_mem = db::get(&conn, mem_id).expect("get").expect("exists");
    assert!(
        updated_mem.access_count >= 1,
        "opportunistic fold must bump access_count"
    );

    // (2) Under AI_MEMORY_APPEND_ONLY=1, MCP handle_delete routes through
    // archive-first (preserving recoverable copy) while forget(archive=false) erases.
    let del_id = "00000000-0000-0000-0000-000000050844";
    db::insert(
        &conn,
        &make_mem(
            del_id,
            "ns-10843",
            "Append-only row",
            "Recoverable via archive",
            5,
            "2026-01-01T00:00:00Z",
            json!({}),
        ),
    )
    .expect("insert del_id");
    {
        let prev = ai_memory::config::append_only_enabled();
        ai_memory::config::set_append_only(true);
        let del_res =
            ai_memory::mcp::handle_delete(&conn, &db_path, &json!({"id": del_id}), None, None);
        ai_memory::config::set_append_only(prev);
        let del_val = del_res.expect("MCP handle_delete under append_only=1");
        assert_eq!(del_val["deleted"], true);
    }
    assert!(db::get(&conn, del_id).expect("get").is_none());
    db::restore_archived(&conn, del_id).expect("restore archive-first deleted row");
    assert!(db::get(&conn, del_id).expect("get restored").is_some());

    // GDPR crypto-erase via memory_forget(archive=false) still permanently removes.
    let forget_resp = handle_forget(
        &conn,
        &json!({"namespace": "ns-10843", "pattern": "Append-only row"}),
        false,
        None,
    )
    .expect("forget ok");
    assert!(forget_resp["deleted"].as_u64().unwrap_or(0) >= 1);

    // (3) tools/list schema carries inline enums + tightened consolidate description.
    let defs = tool_definitions_for_profile(&Profile::full());
    let tools = defs["tools"].as_array().expect("tools");
    let find_tool = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing tool {name}"))
    };
    let check_action = find_tool("memory_check_agent_action");
    let kind_enum = check_action["inputSchema"]["properties"]["kind"]["enum"]
        .as_array()
        .expect("check_agent_action.kind enum");
    assert!(kind_enum.iter().any(|v| v.as_str() == Some("bash")));
    assert!(
        kind_enum
            .iter()
            .any(|v| v.as_str() == Some("filesystem_write"))
    );

    let capture_turn = find_tool("memory_capture_turn");
    let role_enum = capture_turn["inputSchema"]["properties"]["role"]["enum"]
        .as_array()
        .expect("capture_turn.role enum");
    assert_eq!(role_enum.len(), 6);
    assert!(role_enum.iter().any(|v| v.as_str() == Some("assistant")));

    let consolidate = find_tool("memory_consolidate");
    let cons_desc = consolidate["description"]
        .as_str()
        .expect("consolidate desc");
    assert!(
        cons_desc.len() <= 32,
        "consolidate desc > 32 chars: {cons_desc:?}"
    );
    assert!(
        cons_desc.to_lowercase().contains("tombstone"),
        "consolidate desc must warn about tombstoning: {cons_desc:?}"
    );

    // (4) StorageError::LinkForwardTimestamp carries actual relation & maps to HTTP 409 Conflict.
    let fwd_err = StorageError::LinkForwardTimestamp {
        source_id: "src".into(),
        target_id: "tgt".into(),
        relation: "derived_from".into(),
    };
    assert!(
        fwd_err
            .to_string()
            .starts_with(db::LINK_FORWARD_TIMESTAMP_ERR_PREFIX)
    );
    assert!(fwd_err.to_string().contains("--derived_from-->"));
    let mem_err = MemoryError::from(anyhow::Error::new(fwd_err));
    assert!(matches!(mem_err, MemoryError::Conflict(_)));

    // (5) LLM client preserves configured backend alias (not hardcoded "ollama").
    let custom_llm = OllamaClient::new_with_url_no_health_check("http://127.0.0.1:1", "model-x")
        .expect("ollama client")
        .with_backend_name("openrouter");
    assert_eq!(custom_llm.backend_name(), "openrouter");
    let cloned_llm = custom_llm.with_model("model-y");
    assert_eq!(cloned_llm.backend_name(), "openrouter");

    // (6) Input validation gaps + in_place_edit archive collision hint.
    // Pass `Some(&custom_llm)` so the test exercises the trim/empty guard in
    // `expand_query.rs:19-23` rather than short-circuiting on `llm = None`.
    let empty_q_err = handle_expand_query(Some(&custom_llm), &json!({"query": ""}))
        .expect_err("empty query must be refused");
    assert!(
        !empty_q_err.contains("requires smart or autonomous tier"),
        "empty query must hit query validation, not llm-none: {empty_q_err}"
    );
    let ws_q_err = handle_expand_query(Some(&custom_llm), &json!({"query": "   \t\n "}))
        .expect_err("whitespace-only query must be refused");
    assert!(
        !ws_q_err.contains("requires smart or autonomous tier"),
        "whitespace query must hit query validation, not llm-none: {ws_q_err}"
    );
    assert!(
        handle_capture_turn(
            &conn,
            &json!({"session_id": "s1", "role": "alien", "content": "hi"}),
            None,
        )
        .is_err()
    );
    assert!(handle_offload(&conn, &json!({"content": ""}), "ai:test").is_err());
    assert!(handle_offload(&conn, &json!({"content": "   "}), "ai:test").is_err());

    // Trigger in_place_edit archive collision -> actionable hint naming undo_in_place_edit / memory_update.
    let editable = make_mem(
        "00000000-0000-0000-0000-000000050845",
        "ns-10843",
        "Editable v1",
        "Original body",
        5,
        "2026-01-01T00:00:00Z",
        json!({}),
    );
    db::insert(&conn, &editable).expect("insert editable");
    db::update(
        &conn,
        &editable.id,
        None,
        Some("Edited v2"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("in-place update archives v1");
    let restore_err = db::restore_archived(&conn, &editable.id)
        .expect_err("restoring in_place_edit while active exists must fail");
    let msg = restore_err.to_string();
    assert!(
        msg.contains("undo_in_place_edit") && msg.contains("memory_update"),
        "collision must guide caller to undo_in_place_edit / memory_update, got: {msg}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn v110_p0_4_p0_5_p0_13_live_source_ref_verify_contradiction_and_cli_parity() {
    use ai_memory::cli::{recall as cli_recall, store as cli_store, update as cli_update};
    use ai_memory::config::AppConfig;
    use ai_memory::mcp::{handle_detect_contradiction, handle_verify};
    use ai_memory::models::{AuthorityOrigin, Falsifier, FalsifierStatus};

    let _src_ref_guard = crate::common::MultiEnvVarGuard::apply(&[(
        ai_memory::models::ACTIVE_SOURCE_REFS_ENV,
        None,
    )]);

    let dir = scratch_dir("continuity-");
    let db_path = dir.path().join("p0_4_5_13.db");
    let cfg = AppConfig::default();

    // P0-13: CLI `store` accepts `--authority-origin` and `--falsifiers`.
    let store_args = cli_store::StoreArgs {
        tier: "long".to_string(),
        namespace: Some("ns-p0".to_string()),
        title: "Stale latency claim".to_string(),
        content: "Query latency is always under 1ms on git commit aaa1111".to_string(),
        tags: "perf".to_string(),
        priority: 7,
        confidence: Some(0.9),
        source: "cli".to_string(),
        expires_at: None,
        review_due_at: None,
        ttl_secs: None,
        scope: Some("collective".to_string()),
        kind: None,
        citations: None,
        source_uri: None,
        source_span: None,
        valid_from: None,
        valid_until: None,
        entity_id: None,
        sign: false,
        allow_claimed: false,
        write_v2: None,
        capability: None,
        capability_file: None,
        authority_origin: Some("verified_evidence".to_string()),
        falsifiers: Some(
            json!([{
                "condition": "HEAD moved past aaa1111",
                "evidence_kind": "git",
                "status": "active",
                "source_ref": "git:aaa1111"
            }])
            .to_string(),
        ),
        on_conflict: None,
    };
    let (mut so, mut se) = (Vec::new(), Vec::new());
    {
        let mut out = CliOutput::from_std(&mut so, &mut se);
        cli_store::run(&db_path, store_args, true, &cfg, None, &mut out).expect("cli store p0-13");
    }
    let stored_json: Value = serde_json::from_slice(&so).expect("parse store json");
    let mem_a_id = stored_json["id"].as_str().expect("stored id").to_string();

    // Store a second memory with a triggered falsifier and supersede mem_a.
    let store_args_2 = cli_store::StoreArgs {
        tier: "long".to_string(),
        namespace: Some("ns-p0".to_string()),
        title: "Updated latency claim".to_string(),
        content: "Query latency is NOT always under 1ms after refactor".to_string(),
        tags: "perf".to_string(),
        priority: 7,
        confidence: Some(0.9),
        source: "cli".to_string(),
        expires_at: None,
        review_due_at: None,
        ttl_secs: None,
        scope: Some("collective".to_string()),
        kind: None,
        citations: None,
        source_uri: None,
        source_span: None,
        valid_from: None,
        valid_until: None,
        entity_id: None,
        sign: false,
        allow_claimed: false,
        write_v2: None,
        capability: None,
        capability_file: None,
        authority_origin: Some("peer_agent".to_string()),
        falsifiers: Some(
            json!([{
                "condition": "Regression observed in load test",
                "status": "triggered"
            }])
            .to_string(),
        ),
        on_conflict: None,
    };
    let (mut so2, mut se2) = (Vec::new(), Vec::new());
    {
        let mut out = CliOutput::from_std(&mut so2, &mut se2);
        cli_store::run(&db_path, store_args_2, true, &cfg, None, &mut out).expect("cli store 2");
    }
    let stored_json2: Value = serde_json::from_slice(&so2).expect("parse store 2 json");
    let updated_id = stored_json2["id"]
        .as_str()
        .expect("stored id 2")
        .to_string();

    // P0-13: CLI `update` accepts `--falsifiers` and preserves non-laundering on `--authority-origin`.
    let upd_args = cli_update::UpdateArgs {
        id: updated_id.clone(),
        title: None,
        content: None,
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
        metadata: None,
        source_uri: None,
        valid_until: None,
        expected_version: None,
        authority_origin: None,
        falsifiers: Some(
            json!([{
                "condition": "Regression observed in load test v2",
                "status": "triggered"
            }])
            .to_string(),
        ),
    };
    let (mut uo, mut ue) = (Vec::new(), Vec::new());
    {
        let mut out = CliOutput::from_std(&mut uo, &mut ue);
        cli_update::run(&db_path, &upd_args, true, &mut out).expect("cli update falsifiers");
    }

    let conn = db::open(&db_path).expect("open db");
    let mem_a = db::get(&conn, &mem_a_id).expect("get a").expect("a exists");
    let updated_mem = db::get(&conn, &updated_id)
        .expect("get b")
        .expect("b exists");
    assert_eq!(mem_a.authority_origin, AuthorityOrigin::VerifiedEvidence);
    assert_eq!(updated_mem.authority_origin, AuthorityOrigin::PeerAgent);
    assert_eq!(
        updated_mem.falsifiers,
        vec![Falsifier {
            condition: "Regression observed in load test v2".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Triggered,
            source_ref: None,
        }]
    );

    // P0-4: Set AI_MEMORY_ACTIVE_SOURCE_REFS to a diverged git SHA so live
    // `source_ref` resolution automatically flags `needs_recheck: true` on
    // MCP recall, memory_verify, memory_detect_contradiction, and CLI recall!
    // SAFETY: top-level MultiEnvVarGuard holds `common::ENV_LOCK` for this test fn
    // and already snapshotted `ACTIVE_SOURCE_REFS_ENV` for restoration on drop.
    unsafe {
        std::env::set_var(ai_memory::models::ACTIVE_SOURCE_REFS_ENV, "git:bbb2222");
    }

    // 1. MCP memory_detect_contradiction (before auto-close supersedes mem_a)
    //    surfaces falsifiers_triggered + needs_recheck on endpoints & top-level.
    let contra_val = handle_detect_contradiction(
        &conn,
        None,
        &json!({"id_a": mem_a_id, "id_b": updated_id}),
        None,
    )
    .expect("memory_detect_contradiction");
    assert_eq!(contra_val["memory_a"]["needs_recheck"], json!(true));
    assert_eq!(contra_val["memory_b"]["falsifiers_triggered"], json!(1));
    assert_eq!(contra_val["needs_recheck"], json!(true));
    assert_eq!(contra_val["falsifiers_triggered"], json!(1));

    // Link updated_mem supersedes mem_a (with auto_close_superseded=true).
    handle_link(
        &conn,
        &db_path,
        &json!({
            "source_id": updated_id,
            "target_id": mem_a_id,
            "relation": "supersedes",
            "auto_close_superseded": true
        }),
        None,
    )
    .expect("link supersedes");

    // 2. MCP recall_decorate resolves live source_ref -> falsifiers_triggered on updated_mem
    let mcp_rec = handle_recall_caller(
        &conn,
        &json!({"context": "latency claim", "namespace": "ns-p0", "limit": 5}),
        None,
        None,
        None,
        false,
        &ResolvedTtl::default(),
        &ResolvedScoring::default(),
        None,
        None,
    )
    .expect("mcp recall");
    let mcp_mems = mcp_rec["memories"].as_array().expect("mcp memories");
    let b_hit = mcp_mems
        .iter()
        .find(|m| m["id"].as_str() == Some(updated_id.as_str()))
        .expect("updated_mem recalled");
    assert_eq!(b_hit["falsifiers_triggered"], json!(1));

    // 3. MCP memory_verify surfaces falsifiers_triggered + needs_recheck on endpoints.
    let verify_val = handle_verify(
        &conn,
        &json!({
            "source_id": updated_id,
            "target_id": mem_a_id,
            "relation": "supersedes"
        }),
        None,
    )
    .expect("memory_verify");
    assert_eq!(verify_val["falsifiers_triggered"], json!(1));
    assert_eq!(verify_val["needs_recheck"], json!(true));

    // 4. P0-5: CLI `recall --retracted-only` returns superseded mem_a with
    //    `superseded_by`, `recall_coverage`, and `needs_recheck: true`!
    let cli_rec_args = cli_recall::RecallArgs {
        context: "latency".to_string(),
        namespace: Some("ns-p0".to_string()),
        limit: 5,
        tags: None,
        since: None,
        until: None,
        valid_at: None,
        tier: Some("keyword".to_string()),
        as_agent: None,
        budget_tokens: None,
        context_tokens: None,
        session_default: false,
        include_archived: false,
        has_citations: false,
        source_uri_prefix: None,
        kind: None,
        confidence_tier: None,
        verbose_provenance: false,
        format: "json".to_string(),
        session_id: None,
        min_score: None,
        retracted_only: true,
    };
    let (mut ro, mut re) = (Vec::new(), Vec::new());
    {
        let mut out = CliOutput::from_std(&mut ro, &mut re);
        cli_recall::run(&db_path, &cli_rec_args, true, &cfg, &mut out)
            .expect("cli recall --retracted-only");
    }
    let rec_json: Value = serde_json::from_slice(&ro).expect("parse cli recall json");
    assert_eq!(rec_json["mode"], "retracted_only");
    assert!(rec_json["recall_coverage"].is_object());
    let cli_mems = rec_json["memories"].as_array().expect("cli memories");
    let cli_a = cli_mems
        .iter()
        .find(|m| m["id"].as_str() == Some(mem_a_id.as_str()))
        .expect("superseded mem_a returned by --retracted-only");
    assert_eq!(cli_a["needs_recheck"], json!(true));
    assert!(
        cli_a["superseded_by"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|r| r["id"].as_str() == Some(updated_id.as_str()))),
        "CLI recall must attach superseded_by annotations: {cli_a}"
    );
}
