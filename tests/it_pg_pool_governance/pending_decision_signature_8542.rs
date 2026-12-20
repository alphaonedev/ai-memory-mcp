// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8542 — stored approval decisions (`pending_actions.decided_by`, `status`,
//! `decided_at`, `approvals`) are signed at rest under
//! `DaemonDomain::PendingDecision` and verified on read (`decision_attestation`).
//!
//! Pins SQLite + live PostgreSQL (`#[cfg(feature = "sal-postgres")]`) parity:
//!   1. Undecided `pending` row -> `decision_attestation == None`.
//!   2. Decide as X (approve, reject, `approve_execute`, and consensus partial
//!      vote) -> `decision_attestation == Some("verified")`.
//!   3. Tampering `decided_by`, `status`, `decided_at`, or `approvals` at rest
//!      -> `decision_attestation == Some("invalid")`.
//!   4. Pre-migration NULL-sig decided row -> `Some("legacy_unsigned")`.
//!   5. Malformed/partial sig metadata (NULL sig with version=1, non-NULL sig
//!      with NULL version, unknown version, or cross-domain signature) ->
//!      `Some("invalid")`.

// consolidated: promoted inner attribute to parent module

use ai_memory::governance::daemon_signer::{self, DaemonDomain};
use ai_memory::models::{
    ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy, GovernedAction, Memory, Tier,
    default_metadata,
};
use ai_memory::storage::pending_decision_sig_8542::{DECISION_SIG_VERSION_V1, DecisionAttestation};
use ai_memory::storage::{self, ApproveOutcome, ApproveSurface};
use ed25519_dalek::SigningKey;
use serde_json::json;
use tempfile::TempDir;

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)]
use crate::pg_barrier;

const FIXTURE_DAEMON_SEED: [u8; 32] = [0x85; 32];
const FIXTURE_REQUESTER: &str = "requester-8542";
const FIXTURE_APPROVER_X: &str = "approver-x-8542";
const FIXTURE_APPROVER_Y: &str = "approver-y-8542";
const FIXTURE_NS: &str = "ns-8542";
const FIXTURE_CONSENSUS_NS: &str = "ns-consensus-8542";

fn init_test_daemon_signer() {
    let _ = key_dir_sandbox::pin();
    let key = SigningKey::from_bytes(&FIXTURE_DAEMON_SEED);
    ai_memory::governance::audit::init_audit_signers(Some(&key));
}

fn open_sqlite_fixture() -> (TempDir, rusqlite::Connection) {
    init_test_daemon_signer();
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("pending-sig-8542.db");
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    (dir, conn)
}

fn queue_sqlite_pending(conn: &rusqlite::Connection, ns: &str) -> String {
    storage::queue_pending_action(
        conn,
        GovernedAction::Delete,
        ns,
        Some("mem-8542"),
        FIXTURE_REQUESTER,
        &json!({ "memory_id": "mem-8542" }),
    )
    .expect("queue_pending_action")
}

#[test]
fn sqlite_undecided_row_has_no_attestation() {
    let (_dir, conn) = open_sqlite_fixture();
    let id = queue_sqlite_pending(&conn, FIXTURE_NS);

    let got = storage::get_pending_action(&conn, &id)
        .expect("get_pending_action")
        .expect("row exists");
    assert_eq!(got.status, "pending");
    assert_eq!(got.decision_attestation, None);

    let listed =
        storage::list_pending_actions(&conn, Some("pending"), 50).expect("list_pending_actions");
    assert_eq!(1, listed.len());
    assert_eq!(listed[0].id, id);
    assert_eq!(listed[0].decision_attestation, None);
}

#[test]
fn sqlite_decide_approve_and_reject_verify_and_detect_tampering() {
    let (_dir, conn) = open_sqlite_fixture();

    // 1. Approve as X -> verified.
    let id_approve = queue_sqlite_pending(&conn, FIXTURE_NS);
    let updated = storage::decide_pending_action(&conn, &id_approve, true, FIXTURE_APPROVER_X)
        .expect("decide approved");
    assert!(updated);

    let fetched = storage::get_pending_action(&conn, &id_approve)
        .expect("get")
        .expect("exists");
    assert_eq!(fetched.status, "approved");
    assert_eq!(fetched.decided_by.as_deref(), Some(FIXTURE_APPROVER_X));
    assert_eq!(
        fetched.decision_attestation.as_deref(),
        Some(DecisionAttestation::Verified.as_str())
    );

    // 2. Tamper decided_by X -> Y at rest -> invalid.
    conn.execute(
        "UPDATE pending_actions SET decided_by = ?1 WHERE id = ?2",
        rusqlite::params![FIXTURE_APPROVER_Y, &id_approve],
    )
    .expect("tamper decided_by");

    let tampered = storage::get_pending_action(&conn, &id_approve)
        .expect("get tampered")
        .expect("exists");
    assert_eq!(tampered.decided_by.as_deref(), Some(FIXTURE_APPROVER_Y));
    assert_eq!(
        tampered.decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );

    let listed = storage::list_pending_actions(&conn, Some("approved"), 50).expect("list");
    assert_eq!(1, listed.len());
    assert_eq!(
        listed[0].decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );

    // Restore decided_by, tamper status -> invalid.
    conn.execute(
        "UPDATE pending_actions SET decided_by = ?1, status = 'rejected' WHERE id = ?2",
        rusqlite::params![FIXTURE_APPROVER_X, &id_approve],
    )
    .expect("tamper status");
    let tampered_status = storage::get_pending_action(&conn, &id_approve)
        .expect("get tampered status")
        .expect("exists");
    assert_eq!(
        tampered_status.decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );

    // 3. Reject as X -> verified; tamper decided_at -> invalid.
    let id_reject = queue_sqlite_pending(&conn, FIXTURE_NS);
    assert!(
        storage::decide_pending_action(&conn, &id_reject, false, FIXTURE_APPROVER_X)
            .expect("decide rejected")
    );
    let rejected = storage::get_pending_action(&conn, &id_reject)
        .expect("get rejected")
        .expect("exists");
    assert_eq!(rejected.status, "rejected");
    assert_eq!(
        rejected.decision_attestation.as_deref(),
        Some(DecisionAttestation::Verified.as_str())
    );

    conn.execute(
        "UPDATE pending_actions SET decided_at = '2026-01-01T00:00:00.000000Z' WHERE id = ?1",
        rusqlite::params![&id_reject],
    )
    .expect("tamper decided_at");
    let tampered_at = storage::get_pending_action(&conn, &id_reject)
        .expect("get tampered_at")
        .expect("exists");
    assert_eq!(
        tampered_at.decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );
}

#[test]
fn sqlite_legacy_unsigned_and_malformed_sig_metadata() {
    let (_dir, conn) = open_sqlite_fixture();
    let id = queue_sqlite_pending(&conn, FIXTURE_NS);
    assert!(storage::decide_pending_action(&conn, &id, true, FIXTURE_APPROVER_X).expect("decide"));

    // Pre-v109 legacy row: both NULL -> legacy_unsigned (never verified).
    conn.execute(
        "UPDATE pending_actions SET decision_sig = NULL, decision_sig_version = NULL WHERE id = ?1",
        rusqlite::params![&id],
    )
    .expect("clear sig");
    let legacy = storage::get_pending_action(&conn, &id)
        .expect("get legacy")
        .expect("exists");
    assert_eq!(
        legacy.decision_attestation.as_deref(),
        Some(DecisionAttestation::LegacyUnsigned.as_str())
    );

    // Partial metadata: NULL sig with version=1 -> invalid.
    conn.execute(
        "UPDATE pending_actions SET decision_sig = NULL, decision_sig_version = ?1 WHERE id = ?2",
        rusqlite::params![DECISION_SIG_VERSION_V1, &id],
    )
    .expect("set version only");
    let half_a = storage::get_pending_action(&conn, &id)
        .expect("get half_a")
        .expect("exists");
    assert_eq!(
        half_a.decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );

    // Partial metadata: non-NULL sig with NULL version -> invalid.
    conn.execute(
        "UPDATE pending_actions SET decision_sig = ?1, decision_sig_version = NULL WHERE id = ?2",
        rusqlite::params![vec![0xAAu8; 64], &id],
    )
    .expect("set sig only");
    let half_b = storage::get_pending_action(&conn, &id)
        .expect("get half_b")
        .expect("exists");
    assert_eq!(
        half_b.decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );

    // Unsupported version -> invalid.
    conn.execute(
        "UPDATE pending_actions SET decision_sig = ?1, decision_sig_version = 99 WHERE id = ?2",
        rusqlite::params![vec![0xBBu8; 64], &id],
    )
    .expect("set unknown version");
    let bad_ver = storage::get_pending_action(&conn, &id)
        .expect("get bad_ver")
        .expect("exists");
    assert_eq!(
        bad_ver.decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );

    // Cross-domain signature (signed under EventRow instead of PendingDecision) -> invalid.
    let (wrong_domain_sig, _alg) =
        daemon_signer::sign(DaemonDomain::EventRow, b"cross-domain-payload")
            .expect("sign wrong domain");
    conn.execute(
        "UPDATE pending_actions SET decision_sig = ?1, decision_sig_version = ?2 WHERE id = ?3",
        rusqlite::params![wrong_domain_sig, DECISION_SIG_VERSION_V1, &id],
    )
    .expect("set wrong-domain sig");
    let wrong_domain = storage::get_pending_action(&conn, &id)
        .expect("get wrong_domain")
        .expect("exists");
    assert_eq!(
        wrong_domain.decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );
}

#[test]
fn sqlite_consensus_partial_vote_is_signed_and_tamper_evident() {
    let (_dir, conn) = open_sqlite_fixture();

    // Register voter X and configure consensus quorum=2 namespace via standard.
    let _ =
        storage::register_agent(&conn, FIXTURE_APPROVER_X, "voter", &[]).expect("register voter X");
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Approve,
            delete: GovernanceLevel::Approve,
            approver: ApproverType::Consensus(2),
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert("agent_id".to_string(), json!("test-owner-8542"));
        obj.insert(
            "governance".to_string(),
            serde_json::to_value(&policy).expect("serialize policy"),
        );
    }
    let now = chrono::Utc::now().to_rfc3339();
    let standard = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: format!("_standards-{FIXTURE_CONSENSUS_NS}"),
        title: "consensus-2 standard".to_string(),
        content: "policy".to_string(),
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata,
        ..Memory::default()
    };
    let standard_id = ai_memory::db::insert(&conn, &standard).expect("insert standard");
    ai_memory::db::set_namespace_standard(&conn, FIXTURE_CONSENSUS_NS, &standard_id, None)
        .expect("set_namespace_standard");

    let id_consensus = queue_sqlite_pending(&conn, FIXTURE_CONSENSUS_NS);
    let outcome = storage::approve_with_approver_type(
        &conn,
        &id_consensus,
        FIXTURE_APPROVER_X,
        ApproveSurface::Http,
    )
    .expect("partial vote");
    assert!(
        matches!(
            outcome,
            ApproveOutcome::Pending {
                votes: 1,
                quorum: 2
            }
        ),
        "unexpected outcome: {outcome:?}"
    );

    let partial = storage::get_pending_action(&conn, &id_consensus)
        .expect("get partial")
        .expect("exists");
    assert_eq!(partial.status, "pending");
    assert_eq!(1, partial.approvals.len());
    assert_eq!(
        partial.decision_attestation.as_deref(),
        Some(DecisionAttestation::Verified.as_str())
    );

    // Tamper approvals JSON at rest -> invalid.
    let forged_approvals =
        json!([{ "agent_id": FIXTURE_APPROVER_Y, "approved_at": "2026-01-01T00:00:00.000000Z" }])
            .to_string();
    conn.execute(
        "UPDATE pending_actions SET approvals = ?1 WHERE id = ?2",
        rusqlite::params![forged_approvals, &id_consensus],
    )
    .expect("tamper approvals");
    let tampered = storage::get_pending_action(&conn, &id_consensus)
        .expect("get tampered consensus")
        .expect("exists");
    assert_eq!(
        tampered.decision_attestation.as_deref(),
        Some(DecisionAttestation::Invalid.as_str())
    );
}

#[cfg(feature = "sal-postgres")]
mod postgres_parity {
    use super::*;
    use ai_memory::store::CallerContext;
    use ai_memory::store::MemoryStoreGovernance;
    use ai_memory::store::postgres::PostgresStore;

    const PG_SCRATCH_PREFIX: &str = "pending_sig_8542";

    fn pg_admin_url() -> Option<String> {
        let required = std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE").is_ok_and(|v| v == "1");
        if let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
            && !url.trim().is_empty()
        {
            return Some(url);
        }
        assert!(
            !required,
            "AI_MEMORY_TEST_POSTGRES_REQUIRE=1 is set but AI_MEMORY_TEST_POSTGRES_URL is missing"
        );
        None
    }

    #[tokio::test]
    async fn postgres_decide_verify_tamper_and_legacy_parity() {
        let Some(admin_url) = pg_admin_url() else {
            return;
        };
        init_test_daemon_signer();

        let scratch = pg_barrier::ScratchDb::create(&admin_url, PG_SCRATCH_PREFIX)
            .await
            .expect("create scratch pg db");
        let store = PostgresStore::connect(&scratch.url())
            .await
            .expect("connect PostgresStore");
        let ctx = CallerContext::for_admin(FIXTURE_APPROVER_X);

        // 1. Undecided pending row -> None.
        let id = store
            .queue_pending_action(
                &ctx,
                GovernedAction::Delete.into(),
                FIXTURE_NS,
                Some("mem-pg-8542"),
                FIXTURE_REQUESTER,
                &json!({ "memory_id": "mem-pg-8542" }),
            )
            .await
            .expect("pg queue_pending_action");

        let undecided = store
            .get_pending(&ctx, &id)
            .await
            .expect("pg get undecided")
            .expect("exists");
        assert_eq!(undecided.decision_attestation, None);

        // 2. Decide as X -> verified.
        let updated = store
            .decide_pending_action(&ctx, &id, true, FIXTURE_APPROVER_X)
            .await
            .expect("pg decide_pending_action");
        assert!(updated);

        let decided = store
            .get_pending(&ctx, &id)
            .await
            .expect("pg get decided")
            .expect("exists");
        assert_eq!(decided.status, "approved");
        assert_eq!(decided.decided_by.as_deref(), Some(FIXTURE_APPROVER_X));
        assert_eq!(
            decided.decision_attestation.as_deref(),
            Some(DecisionAttestation::Verified.as_str())
        );

        let listed = ai_memory::store::MemoryStoreIntrospectionKg::list_pending_actions(
            &store,
            Some("approved"),
            50,
        )
        .await
        .expect("pg list");
        assert_eq!(1, listed.len());
        assert_eq!(
            listed[0].decision_attestation.as_deref(),
            Some(DecisionAttestation::Verified.as_str())
        );

        let listed_json = store
            .list_pending_actions(Some("approved"), Some(FIXTURE_NS), 50)
            .await
            .expect("pg list json");
        assert_eq!(1, listed_json.len());
        assert_eq!(
            listed_json[0]["decision_attestation"].as_str(),
            Some(DecisionAttestation::Verified.as_str())
        );

        // 3. Tamper decided_by at rest via raw SQL -> invalid.
        sqlx::query("UPDATE pending_actions SET decided_by = $1 WHERE id = $2")
            .bind(FIXTURE_APPROVER_Y)
            .bind(&id)
            .execute(store.pool())
            .await
            .expect("pg tamper decided_by");

        let tampered = store
            .get_pending(&ctx, &id)
            .await
            .expect("pg get tampered")
            .expect("exists");
        assert_eq!(
            tampered.decision_attestation.as_deref(),
            Some(DecisionAttestation::Invalid.as_str())
        );

        // 4. Legacy unsigned row (both NULL) -> legacy_unsigned.
        sqlx::query(
            "UPDATE pending_actions SET decision_sig = NULL, decision_sig_version = NULL WHERE id = $1",
        )
        .bind(&id)
        .execute(store.pool())
        .await
        .expect("pg clear sig");

        let legacy = store
            .get_pending(&ctx, &id)
            .await
            .expect("pg get legacy")
            .expect("exists");
        assert_eq!(
            legacy.decision_attestation.as_deref(),
            Some(DecisionAttestation::LegacyUnsigned.as_str())
        );

        // 5. Partial metadata (NULL sig + version=1) -> invalid.
        sqlx::query(
            "UPDATE pending_actions SET decision_sig = NULL, decision_sig_version = $1 WHERE id = $2",
        )
        .bind(DECISION_SIG_VERSION_V1)
        .bind(&id)
        .execute(store.pool())
        .await
        .expect("pg half sig");

        let half = store
            .get_pending(&ctx, &id)
            .await
            .expect("pg get half")
            .expect("exists");
        assert_eq!(
            half.decision_attestation.as_deref(),
            Some(DecisionAttestation::Invalid.as_str())
        );

        drop(store);
        drop(scratch);
    }
}
