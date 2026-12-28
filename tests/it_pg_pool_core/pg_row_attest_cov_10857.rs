// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live-PG coverage suite (`#10857` / `#10830`) exercising every armed
//! `row_attest_runtime()` write path across `ai-memory-store-postgres` on a
//! fresh `ScratchDb`, verifying `Outcome::Clean` at the end of every wave.

use crate::pg_barrier::ScratchDb;
use ai_memory::config::TranscriptsConfig;
use ai_memory::identity::pubkey_bind::{PossessionProof, sign_bind_challenge};
use ai_memory::identity::row_attest_anchor::{AnchorLoad, TrustAnchor};
use ai_memory::identity::sign::SignableTransition;
use ai_memory::models::federation_store_dto::InboundTaintOp;
use ai_memory::models::layer_consts::CURATOR_REPORTS_NAMESPACE;
use ai_memory::models::{
    Action, ActionState, AgentRegistration, EdgeType, EditSource, LifecycleState, Memory,
    MemoryKind, MemoryLink, MemoryLinkRelation, PendingAction, RecoverTurnWrite, Routine,
    RoutineRun, RoutineRunState, RoutineState, Tier,
};
use ai_memory::storage::row_attest::Outcome;
use ai_memory::store::postgres::{DEFAULT_EMBEDDING_DIM, PostgresStore};
use ai_memory::store::sal_quarantine::OperatorDecontaminateKey;
use ai_memory::store::sal_signals::{CorroborateInput, ResolvedCorroborationConfig};
use ai_memory::store::sal_types::BindApiKeyOutcome;
use ai_memory::store::sal_workflows::{OpDigest, OpNonce, RemoteTransition};
use ai_memory::store::{
    AtomColumnsDto, CallerContext, GovernedAction, MemoryStoreArchivePortability,
    MemoryStoreBatchEmbed, MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore,
    MemoryStoreFederation, MemoryStoreGovernance, MemoryStoreIdentity, MemoryStoreIntrospectionKg,
    MemoryStoreOffload, MemoryStoreSafety, OffloadPutRequest, UpdatePatch,
};
use ai_memory::validate::RetentionDays;
use ai_memory_sal::sal_embed::DocumentSnapshot;
use base64::Engine as _;
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use serde_json::json;

const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";
const ADMIN: &str = "ai:pg-ra-cov-admin-10857";
const APPROVER: &str = "ai:pg-ra-cov-approver-10857";
const PEER_WRITER: &str = "ai:pg-ra-cov-peer-10857";

fn pg_url() -> Option<String> {
    match std::env::var(PG_URL_ENV) {
        Ok(u) if !u.trim().is_empty() => Some(u),
        _ => {
            eprintln!("SKIP pg_row_attest_cov_10857: {PG_URL_ENV} unset");
            None
        }
    }
}

fn scratch_anchor_base() -> std::path::PathBuf {
    std::env::var_os("TMPDIR").map_or_else(
        || {
            let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join(".local-runs/ra-cov-10857");
            let _ = std::fs::create_dir_all(&p);
            p
        },
        std::path::PathBuf::from,
    )
}

fn make_anchor(seed: u8, agent_id: &str) -> (tempfile::TempDir, SigningKey, AnchorLoad) {
    let dir = tempfile::Builder::new()
        .prefix("pg-ra-anchor-")
        .tempdir_in(scratch_anchor_base())
        .expect("anchor tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 anchor");
    }
    let signing = SigningKey::from_bytes(&[seed; 32]);
    std::fs::write(
        dir.path().join(format!("{agent_id}.pub")),
        signing.verifying_key().to_bytes(),
    )
    .expect("write attester pubkey");
    let load = TrustAnchor::load_dir(dir.path());
    assert!(
        matches!(load, AnchorLoad::Anchored(_)),
        "expected anchored dir: {load:?}"
    );
    (dir, signing, load)
}

fn make_mem(id: &str, ns: &str, content: &str) -> Memory {
    let now = Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        memory_kind: MemoryKind::Observation,
        confidence: 0.9,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": ADMIN}),
        ..Memory::default()
    }
}

fn make_link(src: &str, dst: &str, relation: MemoryLinkRelation) -> MemoryLink {
    MemoryLink {
        source_id: src.to_string(),
        target_id: dst.to_string(),
        relation,
        created_at: Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: Some(ADMIN.to_string()),
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

async fn assert_clean(store: &PostgresStore, anchor_load: &AnchorLoad, stage: &str) {
    let report = store
        .verify_row_attestations(anchor_load)
        .await
        .expect("verify_row_attestations");
    assert_eq!(
        report.outcome(),
        Outcome::Clean,
        "expected Clean after {stage}, got defects: {:?}",
        report.defects
    );
}

#[tokio::test]
async fn pg_row_attest_cov_core_recall_gc_governance_10857() {
    let Some(url) = pg_url() else {
        return;
    };
    let _decay_env =
        crate::common::MultiEnvVarGuard::apply(&[("AI_MEMORY_CONFIDENCE_DECAY", Some("1"))]);

    let scratch = ScratchDb::create(&url, "pg_ra_cov_a_10857")
        .await
        .expect("create scratch db A");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect pg A");
    let ctx = CallerContext::for_admin_checked(ADMIN.to_string(), true);
    let approver_ctx = CallerContext::for_admin_checked(APPROVER.to_string(), true);

    // ------------------------------------------------------------------
    // Pre-arming seeds: aged rows that will be swept/decayed/purged once
    // armed so every armed diff branch executes with rows_affected > 0.
    // ------------------------------------------------------------------
    let mut decay_mem = make_mem("ra-decay-1", "ns-cov-recall", "decay candidate body");
    decay_mem.created_at = (Utc::now() - Duration::days(45)).to_rfc3339();
    decay_mem.updated_at = (Utc::now() - Duration::days(45)).to_rfc3339();
    store.store(&ctx, &decay_mem).await.expect("seed decay_mem");
    sqlx::query("UPDATE memories SET updated_at = NOW() - INTERVAL '45 days', created_at = NOW() - INTERVAL '45 days' WHERE id = $1")
        .bind(&decay_mem.id)
        .execute(store.pool())
        .await
        .expect("backdate decay_mem");

    // Seed aged quota row for `reset_daily_agent_quotas`.
    let _ = store.quota_status(ADMIN).await.expect("seed quota");
    sqlx::query(
        "UPDATE agent_quotas SET current_memories_today = 5, day_started_at = NOW() - INTERVAL '2 days' \
         WHERE agent_id = $1",
    )
    .bind(ADMIN)
    .execute(store.pool())
    .await
    .expect("backdate quota");

    // Seed two aged transcripts: one live (to be archived), one already archived (to be pruned).
    let tr_old_live = store
        .store_transcript("ns-cov-tr", "aged live transcript")
        .await
        .expect("seed tr_old_live");
    sqlx::query(
        "UPDATE memory_transcripts SET created_at = NOW() - INTERVAL '40 days' WHERE id = $1",
    )
    .bind(&tr_old_live.id)
    .execute(store.pool())
    .await
    .expect("backdate tr_old_live");
    let tr_old_arch = store
        .store_transcript("ns-cov-tr", "aged archived transcript")
        .await
        .expect("seed tr_old_arch");
    sqlx::query(
        "UPDATE memory_transcripts SET created_at = NOW() - INTERVAL '80 days', \
         archived_at = NOW() - INTERVAL '40 days' WHERE id = $1",
    )
    .bind(&tr_old_arch.id)
    .execute(store.pool())
    .await
    .expect("backdate tr_old_arch");

    // Seed an aged pending action for `sweep_pending_action_timeouts`.
    let aged_pending = store
        .queue_pending_action(
            &ctx,
            GovernedAction::Store,
            "ns-cov-gov",
            None,
            ADMIN,
            &json!({"op": "aged"}),
        )
        .await
        .expect("seed aged pending");
    sqlx::query(
        "UPDATE pending_actions SET requested_at = NOW() - INTERVAL '2 days' WHERE id = $1",
    )
    .bind(&aged_pending)
    .execute(store.pool())
    .await
    .expect("backdate pending");

    // Seed an archived memory and backdate `archived_at` for bounded `archive_purge`.
    let pre_arch = make_mem("ra-pre-arch-1", "ns-cov-arch", "pre-archived body");
    store.store(&ctx, &pre_arch).await.expect("seed pre_arch");
    let arch_n = store
        .archive_by_ids(&ctx, std::slice::from_ref(&pre_arch.id), Some("cov-seed"))
        .await
        .expect("archive pre_arch");
    assert_eq!(arch_n, 1);
    sqlx::query(
        "UPDATE archived_memories SET archived_at = NOW() - INTERVAL '10 days' WHERE id = $1",
    )
    .bind(&pre_arch.id)
    .execute(store.pool())
    .await
    .expect("backdate archived_at");

    // Seed curator report memory (Mid tier) for `prune_curator_reports`.
    let curator_rep = make_mem(
        "ra-curator-rep-1",
        CURATOR_REPORTS_NAMESPACE,
        "curator pass report body",
    );
    store
        .store(&ctx, &curator_rep)
        .await
        .expect("seed curator_rep");

    // Seed two expired memories (one for run_gc(true), one for run_gc(false)).
    let mut exp1 = make_mem("ra-exp-arch", "ns-cov-gc", "expired for archive gc");
    exp1.tier = Tier::Short;
    store.store(&ctx, &exp1).await.expect("seed exp1");
    sqlx::query("UPDATE memories SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1")
        .bind(&exp1.id)
        .execute(store.pool())
        .await
        .expect("expire exp1");

    // Register approver agent so governance approval paths accept it.
    let now_rfc = Utc::now().to_rfc3339();
    for aid in [ADMIN, APPROVER] {
        store
            .register_agent(
                &ctx,
                &AgentRegistration {
                    agent_id: aid.to_string(),
                    agent_type: "nhi".to_string(),
                    capabilities: vec!["approve".to_string()],
                    registered_at: now_rfc.clone(),
                    last_seen_at: now_rfc.clone(),
                },
            )
            .await
            .expect("register agent");
    }

    // ------------------------------------------------------------------
    // ARM ROW ATTESTATIONS! Every mutation below runs under armed triggers.
    // ------------------------------------------------------------------
    let (_anchor_dir, signing, anchor_load) = make_anchor(41, ADMIN);
    let AnchorLoad::Anchored(ref anchor) = anchor_load else {
        unreachable!();
    };
    store
        .arm_row_attestations(ADMIN, &signing, anchor)
        .await
        .expect("arm store A");
    assert_clean(&store, &anchor_load, "arming").await;

    // ------------------------------------------------------------------
    // 1. Recall observations + consumed + fold + decay + touch + prune
    // ------------------------------------------------------------------
    let obs_n = store
        .record_recall_observation(
            "rec-cov-1",
            &[(decay_mem.id.clone(), "fts".to_string(), 1, 0.92)],
            Some(ADMIN),
            Some("ns-cov-recall"),
        )
        .await
        .expect("record_recall_observation");
    assert_eq!(obs_n, 1);
    let consumer = make_mem("ra-consumer-1", "ns-cov-recall", "consumer body");
    store.store(&ctx, &consumer).await.expect("store consumer");
    let cons_n = store
        .mark_recall_consumed(
            "rec-cov-1",
            std::slice::from_ref(&decay_mem.id),
            &consumer.id,
            Some(ADMIN),
        )
        .await
        .expect("mark_recall_consumed");
    assert_eq!(cons_n, 1);
    let folded = store
        .fold_recall_accesses()
        .await
        .expect("fold_recall_accesses");
    assert!(folded >= 1);
    store
        .touch_after_recall(std::slice::from_ref(&decay_mem.id))
        .await
        .expect("touch_after_recall");
    let pruned_obs = store
        .recall_observation_prune_guarded(Utc::now() + Duration::days(1), 100)
        .await
        .expect("recall_observation_prune_guarded");
    assert!(pruned_obs >= 1);

    // ------------------------------------------------------------------
    // 2. Arch parity (transcripts lifecycle + daily quota reset) & Quotas
    // ------------------------------------------------------------------
    let tr_new = store
        .store_transcript("ns-cov-tr", "fresh armed transcript")
        .await
        .expect("store_transcript");
    store
        .link_memory_transcript(&consumer.id, &tr_new.id, Some(0), Some(12))
        .await
        .expect("link_memory_transcript");
    let tr_cfg = TranscriptsConfig {
        default_ttl_secs: Some(86_400),
        archive_grace_secs: Some(86_400),
        namespaces: None,
        max_decompressed_bytes: None,
    };
    let sweep_rep = store
        .sweep_transcript_lifecycle(&tr_cfg)
        .await
        .expect("sweep_transcript_lifecycle");
    assert!(sweep_rep.archived >= 1);
    assert!(sweep_rep.pruned >= 1);

    let _ = store
        .quota_status_ns(ADMIN, "ns-cov-quota")
        .await
        .expect("quota_status_ns");
    let reset_n = store
        .reset_daily_agent_quotas()
        .await
        .expect("reset_daily_agent_quotas");
    assert!(reset_n >= 1);

    // ------------------------------------------------------------------
    // 3. Batch, embeddings, update (grow + shrink refund), metadata,
    //    reclassify, atom columns, archive/restore/purge, GC, consolidate, forget
    // ------------------------------------------------------------------
    let b1 = make_mem("ra-batch-1", "ns-cov-write", "batch memory one");
    let b2 = make_mem("ra-batch-2", "ns-cov-write", "batch memory two");
    let batch_ids = store
        .store_batch(&ctx, &[b1.clone(), b2.clone()])
        .await
        .expect("store_batch");
    assert_eq!(batch_ids.len(), 2);

    let emb = vec![0.25_f32; DEFAULT_EMBEDDING_DIM as usize];
    let em_mem = make_mem("ra-emb-1", "ns-cov-write", "embedded memory body");
    store
        .store_with_embedding(&ctx, &em_mem, Some(&emb), Some("test-space:384"))
        .await
        .expect("store_with_embedding");
    store
        .update_embedding(&ctx, &b1.id, Some(&emb), "test-space:384")
        .await
        .expect("update_embedding");
    let batch_emb_n = store
        .set_embeddings_batch(&ctx, &[(b2.id.clone(), emb.clone())], "test-space:384")
        .await
        .expect("set_embeddings_batch");
    assert_eq!(batch_emb_n, 1);
    let cas_emb = store
        .update_embedding_if_document(
            &em_mem.id,
            &emb,
            "test-space:384",
            &DocumentSnapshot {
                title: em_mem.title.clone(),
                content: em_mem.content.clone(),
                envelope: None,
            },
        )
        .await
        .expect("update_embedding_if_document");
    assert_eq!(cas_emb, 1);

    // Grow then shrink content to hit both `update_with_expected_version` and `refund_update_growth`.
    let big_content = "x".repeat(4096);
    let v2 = store
        .update_with_expected_version(
            &ctx,
            &b1.id,
            UpdatePatch {
                content: Some(big_content),
                ..UpdatePatch::default()
            },
            Some(1),
        )
        .await
        .expect("update grow");
    let _v3 = store
        .update_with_expected_version(
            &ctx,
            &b1.id,
            UpdatePatch {
                content: Some("tiny".to_string()),
                ..UpdatePatch::default()
            },
            Some(v2),
        )
        .await
        .expect("update shrink");
    store
        .refund_update_growth(ADMIN, "ns-cov-write", -1024)
        .await;

    assert!(
        store
            .reclassify_memory_kind(&ctx, &b1.id, MemoryKind::Decision)
            .await
            .expect("reclassify_memory_kind")
    );
    store
        .set_row_metadata(
            &ctx,
            &b1.id,
            r#"{"agent_id":"ai:pg-ra-cov-admin-10857","tag":"v"}"#,
        )
        .await
        .expect("set_row_metadata");
    let atom_applied = store
        .apply_atom_columns(
            &ctx,
            &[AtomColumnsDto {
                id: b1.id.clone(),
                atomised_into: Some(2),
                atom_of: None,
                mentioned_entity_id: None,
                kind_provenance: Some("explicit".to_string()),
            }],
        )
        .await
        .expect("apply_atom_columns");
    assert_eq!(atom_applied.applied, 1);

    // Archive + restore + bounded archive_purge + import_archived + update_with_archive_on_supersede.
    assert_eq!(
        store
            .archive_by_ids(&ctx, std::slice::from_ref(&b2.id), Some("cov-arch"))
            .await
            .expect("archive_by_ids"),
        1
    );
    let mut exported_arch = store
        .export_archived_page(Some("ns-cov-write"), 10, 0)
        .await
        .expect("export_archived_page");
    assert!(
        store
            .archive_restore(&ctx, &b2.id)
            .await
            .expect("archive_restore")
    );
    if let Some(mut row) = exported_arch.pop() {
        row.memory.id = "ra-imported-arch-1".to_string();
        let imp = store
            .import_archived(&[row])
            .await
            .expect("import_archived");
        assert_eq!(imp.written, 1);
    }
    let purged = store
        .archive_purge(&ctx, RetentionDays::new(1).expect("retention days"))
        .await
        .expect("archive_purge");
    assert!(purged >= 1);

    let sup_mem = make_mem("ra-sup-src-1", "ns-cov-write", "before supersede");
    store.store(&ctx, &sup_mem).await.expect("store sup_mem");
    let (_new_id, _arch_id) = store
        .update_with_archive_on_supersede(
            &sup_mem.id,
            UpdatePatch {
                content: Some("after supersede".to_string()),
                ..UpdatePatch::default()
            },
            Some(1),
            EditSource::Llm,
        )
        .await
        .expect("update_with_archive_on_supersede");

    // GC (archive=true on pre-seeded expired exp1, then archive=false on a fresh expired row).
    let gc1 = store.run_gc(true).await.expect("run_gc archive=true");
    assert!(gc1 >= 1);
    let mut exp2 = make_mem("ra-exp-hard", "ns-cov-gc", "expired for hard gc");
    exp2.tier = Tier::Short;
    exp2.expires_at = Some((Utc::now() - Duration::minutes(5)).to_rfc3339());
    store.store(&ctx, &exp2).await.expect("store exp2");
    let gc2 = store.run_gc(false).await.expect("run_gc archive=false");
    assert!(gc2 >= 1);

    // Size GC (archive=true & archive=false).
    for (ns, arch) in [("ns-sgc-arch", true), ("ns-sgc-hard", false)] {
        let m_big = make_mem(&format!("ra-{ns}-1"), ns, &"s".repeat(512));
        store
            .store(&ctx, &m_big)
            .await
            .expect("store size_gc victim");
        let ev = store.size_gc(ns, 10, arch).await.expect("size_gc");
        assert_eq!(ev, 1);
    }

    // Prune curator reports.
    let prune_rep = store
        .prune_curator_reports(&ctx, true)
        .await
        .expect("prune_curator_reports");
    assert!(prune_rep.backlog >= 1);

    // Consolidate two memories.
    let c1 = make_mem("ra-cons-1", "ns-cov-cons", "consolidate source 1");
    let c2 = make_mem("ra-cons-2", "ns-cov-cons", "consolidate source 2");
    store.store(&ctx, &c1).await.expect("store c1");
    store.store(&ctx, &c2).await.expect("store c2");
    let _cons_id = store
        .consolidate_with_expected_versions(
            &ctx,
            &[c1.id.clone(), c2.id.clone()],
            "consolidated-summary",
            "merged summary text",
            "ns-cov-cons",
            &Tier::Long,
            "curator",
            ADMIN,
            Some(&[1, 1]),
        )
        .await
        .expect("consolidate_with_expected_versions");

    // Forget (archive=true and archive=false).
    let f1 = make_mem("ra-forget-arch", "ns-cov-f1", "forget with archive");
    let f2 = make_mem("ra-forget-hard", "ns-cov-f2", "forget hard delete");
    store.store(&ctx, &f1).await.expect("store f1");
    store.store(&ctx, &f2).await.expect("store f2");
    assert_eq!(
        store
            .forget(&ctx, Some("ns-cov-f1"), None, None, true)
            .await
            .expect("forget archive=true"),
        1
    );
    assert_eq!(
        store
            .forget(&ctx, Some("ns-cov-f2"), None, None, false)
            .await
            .expect("forget archive=false"),
        1
    );

    // ------------------------------------------------------------------
    // 4. Governance: namespace_meta (set/clear/sever), pending_actions
    //    (decide, consensus approve, approve_execute, sweep timeouts)
    // ------------------------------------------------------------------
    let std_mem = make_mem("ra-std-mem", "ns-cov-std", "namespace standard body");
    store.store(&ctx, &std_mem).await.expect("store std_mem");
    store
        .set_namespace_standard(&ctx, "ns-cov-std", &std_mem.id, None)
        .await
        .expect("set_namespace_standard");
    assert!(
        store
            .clear_namespace_standard(&ctx, "ns-cov-std")
            .await
            .expect("clear_namespace_standard")
    );
    // Re-bind and sever via delete so sever_namespace_standards runs armed.
    store
        .set_namespace_standard(&ctx, "ns-cov-std", &std_mem.id, None)
        .await
        .expect("rebind std");
    store
        .delete(&ctx, &std_mem.id)
        .await
        .expect("delete std_mem");

    let pa_rej = store
        .queue_pending_action(
            &ctx,
            GovernedAction::Store,
            "ns-cov-gov",
            Some(&b1.id),
            ADMIN,
            &json!({"op": "reject-me"}),
        )
        .await
        .expect("queue pa_rej");
    assert!(
        store
            .pending_decide(&approver_ctx, &pa_rej, false, APPROVER)
            .await
            .expect("pending_decide reject")
    );

    let pa_cons = store
        .queue_pending_action(
            &ctx,
            GovernedAction::Store,
            "ns-cov-gov",
            Some(&b1.id),
            ADMIN,
            &json!({"op": "consensus-me"}),
        )
        .await
        .expect("queue pa_cons");
    let _ = store
        .governance_approve_with_consensus(&approver_ctx, &pa_cons, APPROVER)
        .await
        .expect("governance_approve_with_consensus");

    let pa_exec_target = make_mem("ra-pa-exec-del", "ns-cov-gov", "to be deleted by pending");
    store
        .store(&ctx, &pa_exec_target)
        .await
        .expect("store pa_exec_target");
    let pa_exec = store
        .queue_pending_action(
            &ctx,
            GovernedAction::Delete,
            "ns-cov-gov",
            Some(&pa_exec_target.id),
            ADMIN,
            &json!({"memory_id": pa_exec_target.id}),
        )
        .await
        .expect("queue pa_exec");
    let _ = store
        .approve_execute_pending_action(&approver_ctx, &pa_exec, APPROVER)
        .await
        .expect("approve_execute_pending_action");

    let swept_pa = store
        .sweep_pending_action_timeouts(60)
        .await
        .expect("sweep_pending_action_timeouts");
    assert!(
        swept_pa.iter().any(|(id, _)| !id.is_empty()),
        "expected swept pending action"
    );

    // Final cryptographic verification across all 23 attested PG tables!
    assert_clean(&store, &anchor_load, "core+recall+gc+governance wave").await;

    store.pool().close().await;
    drop(store);
    drop(scratch);
}

#[tokio::test]
async fn pg_row_attest_cov_coord_identity_swarm_fed_10857() {
    let Some(url) = pg_url() else {
        return;
    };
    let op_signing = SigningKey::from_bytes(&[55_u8; 32]);
    let op_pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(op_signing.verifying_key().to_bytes());
    let _env = crate::common::MultiEnvVarGuard::apply(&[(
        "AI_MEMORY_OPERATOR_PUBKEY",
        Some(op_pub_b64.as_str()),
    )]);

    let scratch = ScratchDb::create(&url, "pg_ra_cov_b_10857")
        .await
        .expect("create scratch db B");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect pg B");
    let ctx = CallerContext::for_admin_checked(ADMIN.to_string(), true);

    let (_anchor_dir, signing, anchor_load) = make_anchor(52, ADMIN);
    let AnchorLoad::Anchored(ref anchor) = anchor_load else {
        unreachable!();
    };
    store
        .arm_row_attestations(ADMIN, &signing, anchor)
        .await
        .expect("arm store B");
    assert_clean(&store, &anchor_load, "arming B").await;

    let now_ts = Utc::now().timestamp();
    let now_rfc = Utc::now().to_rfc3339();

    // ------------------------------------------------------------------
    // 1. Identity ops: register_agent, bind_agent_pubkey (+ history),
    //    revoke_agent_pubkey, bind_agent_api_key, revoke_unless_last, revoke
    // ------------------------------------------------------------------
    store
        .register_agent(
            &ctx,
            &AgentRegistration {
                agent_id: PEER_WRITER.to_string(),
                agent_type: "nhi".to_string(),
                capabilities: vec!["write".to_string()],
                registered_at: now_rfc.clone(),
                last_seen_at: now_rfc.clone(),
            },
        )
        .await
        .expect("register peer");
    let peer_sk = SigningKey::from_bytes(&[63_u8; 32]);
    let peer_pub_b64 =
        base64::engine::general_purpose::STANDARD.encode(peer_sk.verifying_key().to_bytes());
    let chall = store
        .issue_pubkey_bind_challenge(&ctx, PEER_WRITER, &peer_pub_b64, "test:10857")
        .await
        .expect("issue_pubkey_bind_challenge");
    let sig = sign_bind_challenge(&peer_sk, &chall);
    let taken = store
        .consume_pubkey_bind_challenge(&ctx, PEER_WRITER, &chall.nonce_b64)
        .await
        .expect("consume challenge")
        .expect("challenge present");
    let proof = PossessionProof::verify_challenge_response(taken, PEER_WRITER, &peer_pub_b64, &sig)
        .expect("verify possession proof");
    store
        .bind_agent_pubkey(&ctx, PEER_WRITER, &peer_pub_b64, proof)
        .await
        .expect("bind_agent_pubkey");
    store
        .revoke_agent_pubkey(&ctx, PEER_WRITER)
        .await
        .expect("revoke_agent_pubkey");

    let tok1 = "1".repeat(64);
    let tok2 = "2".repeat(64);
    assert_eq!(
        store
            .bind_agent_api_key(&ctx, PEER_WRITER, &tok1)
            .await
            .expect("bind key 1"),
        BindApiKeyOutcome::Bound
    );
    assert_eq!(
        store
            .bind_agent_api_key(&ctx, ADMIN, &tok2)
            .await
            .expect("bind key 2"),
        BindApiKeyOutcome::Bound
    );
    let _ = store
        .revoke_agent_api_key_unless_last(&ctx, PEER_WRITER)
        .await
        .expect("revoke_agent_api_key_unless_last");
    assert_eq!(
        store
            .revoke_agent_api_key(&ctx, ADMIN)
            .await
            .expect("revoke_agent_api_key"),
        1
    );

    // ------------------------------------------------------------------
    // 2. Coordination: actions, edges, transitions (plain, CAS, leased,
    //    cas_once), leases (acquire/renew/release/sweep), routines & runs
    // ------------------------------------------------------------------
    let mk_action = |id: &str| Action {
        id: id.to_string(),
        namespace: "ns-cov-coord".to_string(),
        kind: "task".to_string(),
        state: ActionState::Pending,
        title: format!("act-{id}"),
        payload: json!({"k": 1}),
        priority: 5,
        agent_id: Some(ADMIN.to_string()),
        claimed_by: None,
        vector_clock: json!({}),
        metadata: json!({}),
        created_at: now_ts,
        updated_at: now_ts,
    };
    let a1 = mk_action("act-cov-1");
    let a2 = mk_action("act-cov-2");
    let a3 = mk_action("act-cov-3");
    let a4 = mk_action("act-cov-4");
    for a in [&a1, &a2, &a3, &a4] {
        store.action_create(&ctx, a).await.expect("action_create");
    }
    store
        .action_add_edge(&ctx, &a2.id, &a1.id, EdgeType::Requires, now_ts)
        .await
        .expect("action_add_edge");
    let _ = store
        .action_transition(&ctx, &a1.id, ActionState::Claimed, Some(ADMIN), now_ts + 1)
        .await
        .expect("action_transition");
    let _ = store
        .action_transition_cas(
            &ctx,
            &a2.id,
            ActionState::Pending,
            ActionState::Claimed,
            Some(ADMIN),
            now_ts + 1,
        )
        .await
        .expect("action_transition_cas");

    // Leased transition + lease renew + release.
    let _ = store
        .lease_acquire(&ctx, &a3.id, ADMIN, now_ts, now_ts + 300)
        .await
        .expect("lease_acquire a3");
    let _ = store
        .lease_renew(&ctx, &a3.id, ADMIN, now_ts + 5, now_ts + 600)
        .await
        .expect("lease_renew a3");
    let _ = store
        .action_transition_leased(&ctx, &a3.id, ActionState::Claimed, Some(ADMIN), now_ts + 6)
        .await
        .expect("action_transition_leased");
    assert!(
        store
            .lease_release(&ctx, &a3.id, ADMIN)
            .await
            .expect("lease_release a3")
    );

    // Remote transition CAS-once (#4024).
    let nonce_bytes = [7_u8; 16];
    let signable = SignableTransition {
        action_id: &a4.id,
        namespace: &a4.namespace,
        from_state: ActionState::Pending.as_str(),
        to_state: ActionState::Claimed.as_str(),
        claimed_by: Some(ADMIN),
        nonce: &nonce_bytes,
        created_at: now_ts + 1,
    };
    let digest = OpDigest::of(&signable).expect("op digest");
    let remote_t = RemoteTransition {
        action_id: &a4.id,
        from: ActionState::Pending,
        to: ActionState::Claimed,
        claimed_by: Some(ADMIN),
        now: now_ts + 1,
        nonce: OpNonce::new(&nonce_bytes).expect("op nonce"),
        digest,
    };
    let _ = store
        .action_transition_cas_once(&ctx, &remote_t)
        .await
        .expect("action_transition_cas_once");

    // Expired lease sweep.
    let _ = store
        .lease_acquire(&ctx, &a4.id, ADMIN, now_ts - 600, now_ts - 10)
        .await
        .expect("acquire expired lease");
    let (swept_leases, _) = store
        .lease_sweep_expired_requeued(now_ts)
        .await
        .expect("lease_sweep_expired_requeued");
    assert!(swept_leases >= 1);

    // Routine + RoutineRun create & state update.
    let routine = Routine {
        id: "rtn-cov-1".to_string(),
        namespace: "ns-cov-coord".to_string(),
        name: "cov-routine".to_string(),
        template: json!({"actions": []}),
        parameters: json!([]),
        state: RoutineState::Draft,
        created_by: ADMIN.to_string(),
        created_at: now_ts,
        frozen_at: None,
        signature: Vec::new(),
        signer_pubkey: Vec::new(),
        metadata: json!({}),
    };
    store
        .routine_create(&ctx, &routine)
        .await
        .expect("routine_create");
    let run = RoutineRun {
        id: "run-cov-1".to_string(),
        routine_id: routine.id.clone(),
        namespace: routine.namespace.clone(),
        arguments: json!({}),
        state: RoutineRunState::Pending,
        created_action_ids: json!([]),
        started_at: now_ts,
        finished_at: None,
        error: None,
        metadata: json!({}),
    };
    store
        .routine_run_create(&ctx, &run)
        .await
        .expect("routine_run_create");
    let _ = store
        .routine_run_set_state(
            &ctx,
            &run.id,
            RoutineRunState::Completed,
            Some(now_ts + 5),
            Some(&json!(["act-cov-1"])),
            None,
        )
        .await
        .expect("routine_run_set_state");

    // ------------------------------------------------------------------
    // 3. Swarm rewind, release_contaminated, operator_dequarantine,
    //    decontaminate_subtree, dequarantine, inbound_taint_op
    // ------------------------------------------------------------------
    let op_key = OperatorDecontaminateKey::from_signing_key(op_signing);
    let sw_root1 = make_mem("ra-sw-root-1", "ns-cov-sw", "swarm root 1");
    let sw_child1 = make_mem("ra-sw-child-1", "ns-cov-sw", "swarm child 1");
    store.store(&ctx, &sw_root1).await.expect("store sw_root1");
    store
        .store(&ctx, &sw_child1)
        .await
        .expect("store sw_child1");
    store
        .link(
            &ctx,
            &make_link(&sw_child1.id, &sw_root1.id, MemoryLinkRelation::DerivedFrom),
        )
        .await
        .expect("link sw1");
    let rw1 = store
        .swarm_rewind(&ctx, &sw_root1.id, 4, "memory", &[], false)
        .await
        .expect("swarm_rewind 1");
    assert!(rw1.root_contaminated);
    assert!(
        store
            .operator_dequarantine_with_key(&ctx, &sw_root1.id, Some(&op_key))
            .await
            .expect("operator_dequarantine_with_key")
    );

    let sw_root2 = make_mem("ra-sw-root-2", "ns-cov-sw", "swarm root 2");
    let sw_child2 = make_mem("ra-sw-child-2", "ns-cov-sw", "swarm child 2");
    store.store(&ctx, &sw_root2).await.expect("store sw_root2");
    store
        .store(&ctx, &sw_child2)
        .await
        .expect("store sw_child2");
    store
        .link(
            &ctx,
            &make_link(&sw_child2.id, &sw_root2.id, MemoryLinkRelation::DerivedFrom),
        )
        .await
        .expect("link sw2");
    let _ = store
        .swarm_rewind(&ctx, &sw_root2.id, 4, "memory", &[], false)
        .await
        .expect("swarm_rewind 2");
    let dec = store
        .decontaminate_subtree(&ctx, &sw_root2.id, 4, false, Some(&op_key))
        .await
        .expect("decontaminate_subtree");
    assert!(dec.released_count >= 1);

    let mut q_mem = make_mem("ra-quar-1", "ns-cov-sw", "quarantined memory");
    q_mem.lifecycle_state = LifecycleState::Quarantined;
    q_mem.metadata = json!({"agent_id": ADMIN, "attest_level": "agent_attested"});
    store.store(&ctx, &q_mem).await.expect("store q_mem");
    assert!(store.dequarantine(&q_mem.id).await.expect("dequarantine"));

    let mut q_mem2 = make_mem("ra-quar-ver-1", "ns-cov-sw", "quarantined verified memory");
    q_mem2.lifecycle_state = LifecycleState::Quarantined;
    store.store(&ctx, &q_mem2).await.expect("store q_mem2");
    let mut verified_in = q_mem2.clone();
    verified_in.metadata = json!({"agent_id": ADMIN, "attest_level": "agent_attested"});
    assert!(
        store
            .dequarantine_verified(&q_mem2.id, &verified_in)
            .await
            .expect("dequarantine_verified")
    );

    let mut persona_mem = make_mem("ra-persona-1", "ns-cov-sw", "synthesized persona");
    persona_mem.memory_kind = MemoryKind::Persona;
    persona_mem.tier = Tier::Long;
    let _persona_id = store
        .persist_persona_atomic(
            &ctx,
            &persona_mem,
            std::slice::from_ref(&sw_root1.id),
            ADMIN,
            None,
            "claimed",
            None,
        )
        .await
        .expect("persist_persona_atomic");

    let taint_target = make_mem("ra-taint-1", "ns-cov-sw", "inbound taint target");
    store
        .store(&ctx, &taint_target)
        .await
        .expect("store taint_target");
    let stamped = store
        .inbound_taint_op(InboundTaintOp::StampContaminated {
            memory_id: &taint_target.id,
            contaminated_from: &sw_root1.id,
        })
        .await
        .expect("inbound_taint_op");
    assert!(stamped.is_some());

    // ------------------------------------------------------------------
    // 4. Contradiction conserve/reverse, corroboration, kg_invalidate,
    //    entity_register, recover_turn_idempotent
    // ------------------------------------------------------------------
    let cw = make_mem("ra-cw-1", "ns-cov-cog", "winner fact");
    let cl = make_mem("ra-cl-1", "ns-cov-cog", "loser fact");
    store.store(&ctx, &cw).await.expect("store cw");
    store.store(&ctx, &cl).await.expect("store cl");
    assert!(
        store
            .conserve_contradiction_pg(&cl.id, &cw.id, Some(0.85))
            .await
            .expect("conserve_contradiction_pg")
    );
    store
        .reverse_conserve_contradiction_pg(&cl.id, &cw.id)
        .await
        .expect("reverse_conserve_contradiction_pg");

    let _ = store
        .corroborate_memory(
            &ctx,
            &CorroborateInput {
                memory_id: cw.id.clone(),
                writer_id: PEER_WRITER.to_string(),
                model_family: Some("gemini".to_string()),
                evidence: Some("independent check".to_string()),
                source_memory_id: None,
                operator_endorsed: true,
            },
            ResolvedCorroborationConfig {
                require_corroboration: 2,
                cap_non_operator_writes: true,
                same_model_family_discount: 0.5,
                non_operator_max_confidence: 0.85,
                non_operator_max_priority: 7,
            },
        )
        .await
        .expect("corroborate_memory");

    store
        .link(
            &ctx,
            &make_link(&cw.id, &cl.id, MemoryLinkRelation::RelatedTo),
        )
        .await
        .expect("link for kg_invalidate");
    let _ = store
        .invalidate_link(&cw.id, &cl.id, "related_to", None, Some(ADMIN))
        .await
        .expect("invalidate_link");

    let ent = store
        .entity_register(
            &ctx,
            "Cov Entity",
            "ns-cov-cog",
            &["cov-alias-1".to_string()],
            &json!({}),
            Some(ADMIN),
        )
        .await
        .expect("entity_register");
    assert!(
        ent.aliases.iter().any(|a| a == "cov-alias-1"),
        "expected cov-alias-1 in entity aliases"
    );

    let rec_mem = make_mem("ra-rec-turn-1", "ns-cov-cog", "recovered turn content");
    let _ = store
        .recover_turn_idempotent(
            &ctx,
            &RecoverTurnWrite {
                memory: rec_mem,
                normalized_sha256: vec![9_u8; 32],
                raw_sha256: vec![10_u8; 32],
                host_kind: "codex".to_string(),
                transcript_path: "/nonexistent/cov.jsonl".to_string(),
                host_session_id: Some("sess-cov-1".to_string()),
                host_turn_index: Some(1),
                recovered_at_ms: now_ts * 1000,
            },
        )
        .await
        .expect("recover_turn_idempotent");

    // ------------------------------------------------------------------
    // 5. Offload (put + sweep), Subscription DLQ, Federation by-id /
    //    merge_inbound / apply_remote_{memory,link,archive,restore,deletion,pending}
    // ------------------------------------------------------------------
    for (ref_id, stored_at, ttl) in [
        ("off-cov-live", now_ts, Some(3600)),
        ("off-cov-exp", now_ts - 7200, Some(60)),
    ] {
        let raw = format!("payload-{ref_id}");
        let zstd_bytes = zstd::stream::encode_all(raw.as_bytes(), 3).expect("zstd");
        let sha = {
            use sha2::{Digest as _, Sha256};
            hex::encode(Sha256::digest(raw.as_bytes()))
        };
        store
            .offload_put(&OffloadPutRequest {
                namespace: "ns-cov-off".to_string(),
                content: raw,
                agent_id: ADMIN.to_string(),
                ttl_seconds: ttl,
                max_blob_bytes: 1024 * 1024,
                signature_b64: String::new(),
                stored_at,
                ref_id: ref_id.to_string(),
                content_sha256: sha,
                content_zstd: zstd_bytes,
                audit_payload: ref_id.as_bytes().to_vec(),
            })
            .await
            .expect("offload_put");
    }
    let swept_off = store
        .offload_sweep_expired(now_ts, 60)
        .await
        .expect("offload_sweep_expired");
    assert!(swept_off >= 1);

    assert!(
        store
            .record_subscription_dlq(
                &ctx,
                "sub-cov-1",
                "corr-cov-1",
                "memory.stored",
                r#"{"id":"x"}"#,
                1,
                "timeout",
                &now_rfc,
                &now_rfc,
            )
            .await
            .expect("record_subscription_dlq")
    );

    let fed_a = make_mem("ra-fed-1", "ns-cov-fed", "remote memory 1");
    let fed_b = make_mem("ra-fed-2", "ns-cov-fed", "remote memory 2");
    let _ = store
        .apply_remote_memory_outcome(&ctx, &fed_a)
        .await
        .expect("apply_remote_memory_outcome");
    let _ = store
        .merge_inbound(&ctx, &fed_b, true)
        .await
        .expect("merge_inbound insert");
    let mut fed_b_v2 = fed_b.clone();
    fed_b_v2.content = "remote memory 2 updated".to_string();
    fed_b_v2.updated_at = (Utc::now() + Duration::seconds(5)).to_rfc3339();
    let _ = store
        .merge_inbound(&ctx, &fed_b_v2, true)
        .await
        .expect("merge_inbound update");

    store
        .apply_remote_link_authorized(
            &ctx,
            &make_link(&fed_a.id, &fed_b.id, MemoryLinkRelation::RelatedTo),
            "claimed",
            &|_src_ns, _dst_ns| true,
        )
        .await
        .expect("apply_remote_link_authorized");
    assert!(
        store
            .apply_remote_archive(&ctx, &fed_b.id)
            .await
            .expect("apply_remote_archive")
    );
    assert!(
        store
            .apply_remote_restore(&ctx, &fed_b.id)
            .await
            .expect("apply_remote_restore")
    );
    assert!(
        store
            .apply_remote_deletion(&ctx, &fed_b.id)
            .await
            .expect("apply_remote_deletion")
    );

    let remote_pa = PendingAction {
        id: "pa-remote-cov-1".to_string(),
        action_type: "store".to_string(),
        memory_id: Some(fed_a.id.clone()),
        namespace: "ns-cov-fed".to_string(),
        payload: json!({"remote": true}),
        requested_by: PEER_WRITER.to_string(),
        requested_at: now_rfc,
        status: "pending".to_string(),
        decided_by: None,
        decided_at: None,
        approvals: Vec::new(),
        decision_attestation: None,
    };
    store
        .apply_remote_pending_action(&ctx, &remote_pa)
        .await
        .expect("apply_remote_pending_action");

    // Final cryptographic verification across all 23 attested PG tables!
    assert_clean(&store, &anchor_load, "coord+identity+swarm+fed wave").await;

    store.pool().close().await;
    drop(store);
    drop(scratch);
}
