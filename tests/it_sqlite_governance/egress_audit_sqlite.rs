// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::egress::audit::tests` (#10749 Phase 3c):
//! SQLite-backed egress refusal audit tests.

use ai_memory::egress::{
    EgressClass, EgressDecision, NO_DECISION_REASON, emit_inference_egress_refusal, refusal_of,
};

#[test]
fn emit_inference_egress_refusal_appends_a_row() {
    let dir = ai_memory::workspace_paths::workspace_local_runs();
    std::fs::create_dir_all(&dir).expect("mkdir .local-runs");
    let path = dir.join(format!("egress-refusal-{}.db", uuid::Uuid::new_v4()));
    let conn = ai_memory::db::open(&path).expect("open db");
    emit_inference_egress_refusal(
        &conn,
        EgressClass::InferenceLlm,
        "https://api.openai.com/v1",
        "daemon",
        "test refusal",
    )
    .expect("append signed refusal");
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            [ai_memory::signed_events::event_types::EGRESS_INFERENCE_REFUSED],
            |r| r.get(0),
        )
        .expect("count rows");
    assert_eq!(n, 1, "exactly one inference-egress refusal row");
    drop(conn);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn refusal_of_audits_the_no_decision_arm_4122() {
    let url = "https://embed.example.invalid/v1";
    let (class, target, reason) =
        refusal_of(EgressDecision::Allow, EgressClass::InferenceEmbedding, url);
    assert_eq!(
        (class, target.as_str(), reason.as_str()),
        (EgressClass::InferenceEmbedding, url, NO_DECISION_REASON)
    );
    let refused = EgressDecision::Refuse {
        class: EgressClass::InferenceLlm,
        target: "https://llm.example.invalid".to_string(),
        reason: "posture".to_string(),
    };
    assert_eq!(
        refusal_of(refused, EgressClass::InferenceEmbedding, url),
        (
            EgressClass::InferenceLlm,
            "https://llm.example.invalid".to_string(),
            "posture".to_string()
        )
    );
    let dir = ai_memory::workspace_paths::workspace_local_runs();
    std::fs::create_dir_all(&dir).expect("mkdir .local-runs");
    let path = dir.join(format!("egress-no-decision-{}.db", uuid::Uuid::new_v4()));
    drop(ai_memory::db::open(&path).expect("create db"));
    ai_memory::storage::egress_audit::refuse_inference_egress_audited(
        &path, class, &target, &reason,
    );
    let conn = ai_memory::db::open(&path).expect("reopen db");
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            [ai_memory::signed_events::event_types::EGRESS_INFERENCE_REFUSED],
            |r| r.get(0),
        )
        .expect("count rows");
    assert_eq!(n, 1, "the no-decision arm is audited exactly once");
    drop(conn);
    let _ = std::fs::remove_file(&path);
}
