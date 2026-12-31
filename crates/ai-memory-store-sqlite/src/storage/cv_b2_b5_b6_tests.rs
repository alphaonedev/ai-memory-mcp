// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit and regression tests for `storage::cv_b2_b5_b6` (`v112`, `#10765`, `#10806`).
//!
//! Uses [`crate::storage::open_armed`] on a disk-backed `tempfile::TempDir`
//! (zero raw `Connection::open_in_memory()`, passes `armed_connection_ratchet_10091`).

use super::*;
use ai_memory_sal::sal_v110::{DEFAULT_DELTA_CLAMP_FIXED, DEFAULT_QUARANTINE_COOLDOWN_SECS};

fn open_armed_migrated() -> Result<(tempfile::TempDir, Connection)> {
    let dir = tempfile::TempDir::new()?;
    let db_path = dir.path().join("cv_b2_b5_b6_test.db");
    let conn = crate::storage::open_armed(&db_path)?;
    conn.execute_batch(crate::storage::migrations::SCHEMA)?;
    conn.execute("DELETE FROM schema_version", [])?;
    conn.execute("INSERT INTO schema_version (version) VALUES (0)", [])?;
    crate::storage::migrations::migrate(&conn)?;
    Ok((dir, conn))
}

fn insert_base_memory(conn: &Connection, id: &str, content: &str) {
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES (?1, 'long', 'global', ?1, ?2, '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z')",
        params![id, content],
    )
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn insert_skill(
    conn: &Connection,
    id: &str,
    ns: &str,
    name: &str,
    desc: &str,
    body: &[u8],
    operator_signed: bool,
    superseded_by: Option<&str>,
    created_at: i64,
) {
    conn.execute(
        "INSERT INTO skills \
             (id, namespace, name, description, body_blob, digest, created_at, \
              superseded_by, operator_signed) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            id,
            ns,
            name,
            desc,
            body,
            &[0xaa_u8; 32][..],
            created_at,
            superseded_by,
            i64::from(operator_signed)
        ],
    )
    .unwrap();
}

fn llm_sample(
    family: Option<&str>,
    pk: &[u8],
    attested: bool,
    pass: bool,
    delta: i64,
) -> SkillOutcomeSample {
    SkillOutcomeSample {
        verifier_kind: VerifierKind::DistinctModelFamily,
        model_family: family.map(ToOwned::to_owned),
        verifier_pubkey: pk.to_vec(),
        family_attested: attested,
        pass,
        score_delta_fixed: delta,
    }
}

#[test]
fn v112_migration_is_idempotent_and_keeps_content_column() {
    let (_dir, conn) = open_armed_migrated().unwrap();
    migrate_v112(&conn).unwrap();
    migrate_v112(&conn).unwrap();

    let cols = existing_columns(&conn, "memories").unwrap();
    for required in [
        "content",
        COL_PAYLOAD_ENCODING,
        COL_PAYLOAD_BLAKE3_DIGEST,
        COL_SOVEREIGN_CLASS,
        COL_VERIFIER_KIND,
        COL_VERIFIER_MODEL_FAMILY,
    ] {
        assert!(cols.contains(required), "missing memories.{required}");
    }
}

#[test]
fn cv_b2_payload_sidecar_cascade_triggers_and_attestation_fold() {
    let (_dir, conn) = open_armed_migrated().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    insert_base_memory(&conn, "m-bin", "old");

    let raw = vec![0xde, 0xad, 0xbe, 0xef];
    let payload = MemoryPayload::BinaryBlob(raw);
    let stored = store_memory_payload(
        &conn,
        "m-bin",
        &payload,
        ClassificationLevel::Restricted,
        Some(VerifierKind::DistinctModelFamily),
        Some("anthropic/claude-opus-4"),
    )
    .unwrap();
    assert_eq!(stored.content_projection, "");
    assert_eq!(
        stored.attestation_fold,
        compute_payload_attest_fold(PayloadEncoding::BinaryBlob, &stored.payload_blake3_digest)
    );

    // W2-S7/C7: updating payload_encoding to utf8_text while a sidecar row exists MUST abort.
    assert!(
        conn.execute(
            "UPDATE memories SET payload_encoding = 'utf8_text' WHERE id = 'm-bin'",
            [],
        )
        .is_err()
    );

    // W2-S2/C3: refused downgrade during store_memory_payload(Text, Internal) MUST roll back
    // the DELETE so the existing binary sidecar row survives intact!
    assert!(
        store_memory_payload(
            &conn,
            "m-bin",
            &MemoryPayload::Text("downgraded".to_string()),
            ClassificationLevel::Internal,
            None,
            None,
        )
        .is_err()
    );
    let (survived, srec) = load_memory_payload(&conn, "m-bin").unwrap().unwrap();
    assert_eq!(survived, payload);
    assert_eq!(srec.payload_encoding, PayloadEncoding::BinaryBlob);
    assert_eq!(srec.sovereign_class, ClassificationLevel::Restricted);

    let (loaded, lrec) = load_memory_payload(&conn, "m-bin").unwrap().unwrap();
    assert_eq!(loaded, payload);
    assert_eq!(lrec.content_projection, "");
    assert_eq!(lrec.verifier_model_family.as_deref(), Some("claude"));
    assert_eq!(lrec.attestation_fold, stored.attestation_fold);

    // Tampered sidecar bytes must fail closed on load (BLAKE3 mismatch).
    conn.execute(
        "UPDATE memory_payloads SET payload_bytes = ?1 WHERE memory_id = 'm-bin'",
        params![&[0xde_u8, 0xad, 0xbe, 0x00][..]],
    )
    .unwrap();
    assert!(load_memory_payload(&conn, "m-bin").is_err());

    // ON DELETE CASCADE drops the 1:1 sidecar row automatically.
    conn.execute("DELETE FROM memories WHERE id = 'm-bin'", [])
        .unwrap();
    let sidecar_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_payloads WHERE memory_id = 'm-bin'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(sidecar_count, 0);

    // Trigger refuses attaching a sidecar row to a utf8_text memory.
    insert_base_memory(&conn, "m-txt", "plain");
    assert!(
        conn.execute(
            "INSERT INTO memory_payloads (memory_id, payload_bytes) VALUES ('m-txt', X'0102')",
            [],
        )
        .is_err()
    );
    // Trigger refuses invalid verifier_kind and digest length.
    assert!(
        conn.execute(
            "UPDATE memories SET verifier_kind = 9 WHERE id = 'm-txt'",
            [],
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "UPDATE memories SET payload_blake3_digest = X'0102' WHERE id = 'm-txt'",
            [],
        )
        .is_err()
    );
}

#[test]
fn cv_b5_sovereign_class_trigger_append_only_and_single_use_grant() {
    let (_dir, conn) = open_armed_migrated().unwrap();
    insert_base_memory(&conn, "m-sov", "secret");

    // Default is restricted; silent downgrade to internal MUST abort.
    assert!(
        conn.execute(
            "UPDATE memories SET sovereign_class = 'internal' WHERE id = 'm-sov'",
            [],
        )
        .is_err()
    );

    use ai_memory_sal::sal_v110::{ClearanceGrantAuthorization, sign_clearance_grant};
    use ed25519_dalek::SigningKey;

    let sk1 = SigningKey::from_bytes(&[0x11; 32]);
    let sk2 = SigningKey::from_bytes(&[0x22; 32]);
    let sk_rogue = SigningKey::from_bytes(&[0x99; 32]);
    let pk1 = sk1.verifying_key().to_bytes();
    let pk2 = sk2.verifying_key().to_bytes();
    let pk_rogue = sk_rogue.verifying_key().to_bytes();
    let enrolled: [&[u8]; 2] = [&pk1, &pk2];

    // Raw SQL CHECK rejects whitespace-only audit_event_id (W2R2-S3).
    assert!(
        conn.execute(
            "INSERT INTO sovereign_clearance_grants \
                 (id, memory_id, target_class, op1_pubkey, op2_pubkey, audit_event_id, created_at) \
             VALUES ('g-ws', 'm-sov', 'internal', ?1, ?2, '   ', '2026-12-22T00:00:00Z')",
            rusqlite::params![&pk1[..], &pk2[..]],
        )
        .is_err()
    );

    // Same-operator, blank audit, unenrolled operator, and forged sig MUST be rejected.
    let s1_dup = sign_clearance_grant(
        &sk1,
        "g-bad-1",
        "m-sov",
        ClassificationLevel::Internal,
        "evt-1",
    );
    assert!(
        record_clearance_grant(
            &conn,
            "g-bad-1",
            "m-sov",
            ClassificationLevel::Internal,
            "evt-1",
            &ClearanceGrantAuthorization {
                op1_pubkey: &pk1,
                op1_signature: &s1_dup,
                op2_pubkey: &pk1,
                op2_signature: &s1_dup,
                enrolled_operators: &enrolled,
            },
        )
        .is_err()
    );
    let s1_ws = sign_clearance_grant(
        &sk1,
        "g-bad-2",
        "m-sov",
        ClassificationLevel::Internal,
        "   ",
    );
    let s2_ws = sign_clearance_grant(
        &sk2,
        "g-bad-2",
        "m-sov",
        ClassificationLevel::Internal,
        "   ",
    );
    assert!(
        record_clearance_grant(
            &conn,
            "g-bad-2",
            "m-sov",
            ClassificationLevel::Internal,
            "   ",
            &ClearanceGrantAuthorization {
                op1_pubkey: &pk1,
                op1_signature: &s1_ws,
                op2_pubkey: &pk2,
                op2_signature: &s2_ws,
                enrolled_operators: &enrolled,
            },
        )
        .is_err()
    );
    let s1_rogue = sign_clearance_grant(
        &sk1,
        "g-bad-3",
        "m-sov",
        ClassificationLevel::Internal,
        "evt-3",
    );
    let s_rogue = sign_clearance_grant(
        &sk_rogue,
        "g-bad-3",
        "m-sov",
        ClassificationLevel::Internal,
        "evt-3",
    );
    assert!(
        record_clearance_grant(
            &conn,
            "g-bad-3",
            "m-sov",
            ClassificationLevel::Internal,
            "evt-3",
            &ClearanceGrantAuthorization {
                op1_pubkey: &pk1,
                op1_signature: &s1_rogue,
                op2_pubkey: &pk_rogue,
                op2_signature: &s_rogue,
                enrolled_operators: &enrolled,
            },
        )
        .is_err()
    );
    let s1_forged = sign_clearance_grant(
        &sk1,
        "g-bad-4",
        "m-sov",
        ClassificationLevel::Internal,
        "evt-4",
    );
    let mut s2_forged = sign_clearance_grant(
        &sk2,
        "g-bad-4",
        "m-sov",
        ClassificationLevel::Internal,
        "evt-4",
    );
    s2_forged[0] ^= 0xff;
    assert!(
        record_clearance_grant(
            &conn,
            "g-bad-4",
            "m-sov",
            ClassificationLevel::Internal,
            "evt-4",
            &ClearanceGrantAuthorization {
                op1_pubkey: &pk1,
                op1_signature: &s1_forged,
                op2_pubkey: &pk2,
                op2_signature: &s2_forged,
                enrolled_operators: &enrolled,
            },
        )
        .is_err()
    );

    // Valid dual distinct enrolled operator clearance grant allows ONLY that target class, ONCE.
    let s1_ok = sign_clearance_grant(
        &sk1,
        "g-ok",
        "m-sov",
        ClassificationLevel::Internal,
        "audit-evt-42",
    );
    let s2_ok = sign_clearance_grant(
        &sk2,
        "g-ok",
        "m-sov",
        ClassificationLevel::Internal,
        "audit-evt-42",
    );
    record_clearance_grant(
        &conn,
        "g-ok",
        "m-sov",
        ClassificationLevel::Internal,
        "audit-evt-42",
        &ClearanceGrantAuthorization {
            op1_pubkey: &pk1,
            op1_signature: &s1_ok,
            op2_pubkey: &pk2,
            op2_signature: &s2_ok,
            enrolled_operators: &enrolled,
        },
    )
    .unwrap();

    // W2-S4: sovereign_clearance_grants is append-only (UPDATE/DELETE refused).
    assert!(
        conn.execute(
            "UPDATE sovereign_clearance_grants SET target_class = 'public' WHERE id = 'g-ok'",
            [],
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "DELETE FROM sovereign_clearance_grants WHERE id = 'g-ok'",
            [],
        )
        .is_err()
    );

    // Wrong target class is still refused.
    assert!(
        conn.execute(
            "UPDATE memories SET sovereign_class = 'public' WHERE id = 'm-sov'",
            [],
        )
        .is_err()
    );
    // Matching target class succeeds and consumes the grant.
    conn.execute(
        "UPDATE memories SET sovereign_class = 'internal' WHERE id = 'm-sov'",
        [],
    )
    .unwrap();

    // Consumption ledger is append-only.
    assert!(
        conn.execute(
            "DELETE FROM sovereign_clearance_consumptions WHERE grant_id = 'g-ok'",
            [],
        )
        .is_err()
    );

    // Upgrades (internal -> restricted) are always permitted without a grant.
    conn.execute(
        "UPDATE memories SET sovereign_class = 'restricted' WHERE id = 'm-sov'",
        [],
    )
    .unwrap();

    // Replaying the already-consumed grant for a second downgrade MUST abort!
    assert!(
        conn.execute(
            "UPDATE memories SET sovereign_class = 'internal' WHERE id = 'm-sov'",
            [],
        )
        .is_err()
    );
}

#[test]
fn cv_b6_forward_only_rollback_clones_v1_protects_m15_and_handles_cycles() {
    let (_dir, conn) = open_armed_migrated().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    insert_skill(
        &conn, "sk-v2", "global", "deploy", "v2-desc", b"v2-body", false, None, 1002,
    );
    insert_skill(
        &conn,
        "sk-v1",
        "global",
        "deploy",
        "v1-desc",
        b"v1-body",
        false,
        Some("sk-v2"),
        1001,
    );
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob) \
         VALUES ('sk-v1', 'scripts/run.sh', 'script', X'aabb')",
        [],
    )
    .unwrap();

    // Only 2 independent outcomes -> refused, zero writes.
    record_skill_outcome(
        &conn,
        "o1",
        "sk-v2",
        2,
        &llm_sample(Some("claude"), b"k1", true, false, -5_000),
        "bench",
        "gen-1",
        0,
        None,
    )
    .unwrap();
    record_skill_outcome(
        &conn,
        "o2",
        "sk-v2",
        2,
        &llm_sample(Some("claude-haiku-4"), b"k2", true, false, -5_000),
        "bench",
        "gen-1",
        0,
        None,
    )
    .unwrap();
    record_skill_outcome(
        &conn,
        "o3",
        "sk-v2",
        2,
        &llm_sample(Some("gemini"), b"k3", true, false, -5_000),
        "bench",
        "gen-1",
        0,
        None,
    )
    .unwrap();

    // skill_outcomes is append-only (UPDATE/DELETE refused) and ON DELETE RESTRICT.
    assert!(
        conn.execute("UPDATE skill_outcomes SET pass = 1 WHERE id = 'o1'", [])
            .is_err()
    );
    assert!(
        conn.execute("DELETE FROM skill_outcomes WHERE id = 'o1'", [])
            .is_err()
    );
    assert!(
        conn.execute("DELETE FROM skills WHERE id = 'sk-v2'", [])
            .is_err()
    );

    let refused = append_skill_rollback_v3(
        &conn,
        "global",
        "deploy",
        QuorumProfile::HardEnforced,
        2_000,
        DEFAULT_QUARANTINE_COOLDOWN_SECS,
        DEFAULT_DELTA_CLAMP_FIXED,
    )
    .unwrap();
    assert_eq!(
        refused,
        SkillRollbackPersistence::Refused(RollbackDecision::InsufficientIndependentEvidence {
            independent_count: 2,
            required: 3,
        })
    );

    // Add 3rd independent outcome (deterministic tool) -> forward-only append v3.
    record_skill_outcome(
        &conn,
        "o4",
        "sk-v2",
        2,
        &SkillOutcomeSample {
            verifier_kind: VerifierKind::DeterministicTool,
            model_family: None,
            verifier_pubkey: b"tool-1".to_vec(),
            family_attested: false,
            pass: true,
            score_delta_fixed: 1_000,
        },
        "bench",
        "gen-1",
        0,
        None,
    )
    .unwrap();

    let rolled = append_skill_rollback_v3(
        &conn,
        "global",
        "deploy",
        QuorumProfile::HardEnforced,
        2_000,
        DEFAULT_QUARANTINE_COOLDOWN_SECS,
        DEFAULT_DELTA_CLAMP_FIXED,
    )
    .unwrap();
    let SkillRollbackPersistence::RolledBack {
        new_skill_id,
        rollback_of,
        prior_head_id,
        independent_count,
        negative_count,
        net_delta_fixed,
        quarantine_until_epoch_secs,
    } = rolled
    else {
        panic!("expected RolledBack, got {rolled:?}");
    };
    assert_eq!(rollback_of, "sk-v1");
    assert_eq!(prior_head_id, "sk-v2");
    assert_eq!(independent_count, 3);
    assert_eq!(negative_count, 2);
    assert_eq!(net_delta_fixed, -9_000);
    assert_eq!(quarantine_until_epoch_secs, 5_600);

    // M2: when walking backward past a rolled-back row, skip rollback_of IS NOT NULL.
    insert_skill(
        &conn, "sk-v4", "global", "deploy", "v4-desc", b"v4-body", false, None, 2001,
    );
    conn.execute(
        "UPDATE skills SET superseded_by = 'sk-v4' WHERE id = ?1",
        params![new_skill_id],
    )
    .unwrap();
    assert_eq!(
        immediate_predecessor_cycle_safe(&conn, "sk-v4").as_deref(),
        Some("sk-v2")
    );

    // Restore head to v3 to assert cooldown on v3.
    conn.execute(
        "UPDATE skills SET superseded_by = NULL WHERE id = ?1",
        params![new_skill_id],
    )
    .unwrap();
    conn.execute("DELETE FROM skills WHERE id = 'sk-v4'", [])
        .unwrap();

    // Verify v3 clones v1 verbatim, v3.superseded_by IS NULL, v2.superseded_by = v3,
    // and v1 is untouched.
    let (v3_desc, v3_body, v3_sup, v3_rb): (String, Vec<u8>, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT description, body_blob, superseded_by, rollback_of FROM skills WHERE id = ?1",
            params![new_skill_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(v3_desc, "v1-desc");
    assert_eq!(v3_body, b"v1-body");
    assert_eq!(v3_sup, None);
    assert_eq!(v3_rb.as_deref(), Some("sk-v1"));

    let v2_sup: Option<String> = conn
        .query_row(
            "SELECT superseded_by FROM skills WHERE id = 'sk-v2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(v2_sup.as_deref(), Some(new_skill_id.as_str()));

    let v1_sup: Option<String> = conn
        .query_row(
            "SELECT superseded_by FROM skills WHERE id = 'sk-v1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(v1_sup.as_deref(), Some("sk-v2"));

    // v1 resources were copied to v3.
    let v3_res_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM skill_resources WHERE skill_id = ?1",
            params![new_skill_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(v3_res_count, 1);

    // Cooldown refuses immediate re-rollback on v3.
    let cooling = append_skill_rollback_v3(
        &conn,
        "global",
        "deploy",
        QuorumProfile::HardEnforced,
        2_500,
        DEFAULT_QUARANTINE_COOLDOWN_SECS,
        DEFAULT_DELTA_CLAMP_FIXED,
    )
    .unwrap();
    assert_eq!(
        cooling,
        SkillRollbackPersistence::Refused(RollbackDecision::InCooldown {
            quarantined_until_epoch_secs: 5_600
        })
    );

    // M-15: operator_signed skill is NEVER rolled back.
    insert_skill(
        &conn,
        "op-v2",
        "global",
        "const-skill",
        "v2",
        b"2",
        true,
        None,
        1002,
    );
    insert_skill(
        &conn,
        "op-v1",
        "global",
        "const-skill",
        "v1",
        b"1",
        true,
        Some("op-v2"),
        1001,
    );
    let m15 = append_skill_rollback_v3(
        &conn,
        "global",
        "const-skill",
        QuorumProfile::HardEnforced,
        2_000,
        DEFAULT_QUARANTINE_COOLDOWN_SECS,
        DEFAULT_DELTA_CLAMP_FIXED,
    )
    .unwrap();
    assert_eq!(
        m15,
        SkillRollbackPersistence::Refused(RollbackDecision::ProtectedConstitutional)
    );

    // Cycle safety: self-loop returns None instead of looping.
    insert_skill(
        &conn,
        "cyc-1",
        "global",
        "cyc",
        "c",
        b"c",
        false,
        Some("cyc-1"),
        1000,
    );
    assert_eq!(immediate_predecessor_cycle_safe(&conn, "cyc-1"), None);
}

#[test]
fn memory_sovereign_classifications_batch_handles_empty_mixed_and_multi_chunk() {
    let (_dir, conn) = open_armed_migrated().unwrap();

    // Empty slice short-circuits cleanly.
    let empty = memory_sovereign_classifications_batch(&conn, &[]).unwrap();
    assert!(empty.is_empty());

    // Insert default row (`restricted`, no digest), explicitly-classified row
    // (inserted as `public`, upgraded to `confidential` via `store_memory_payload`),
    // a `restricted` row with explicit payload digest, and a row past chunk 500.
    insert_base_memory(&conn, "m-default", "default text");
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, sovereign_class, created_at, updated_at) \
         VALUES ('m-explicit', 'long', 'global', 'm-explicit', 'classified text', 'public', '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z')",
        [],
    )
    .unwrap();
    store_memory_payload(
        &conn,
        "m-explicit",
        &MemoryPayload::Text("classified text".to_string()),
        ClassificationLevel::Confidential,
        None,
        None,
    )
    .unwrap();

    insert_base_memory(&conn, "m-digest-only", "restricted with digest");
    store_memory_payload(
        &conn,
        "m-digest-only",
        &MemoryPayload::Text("restricted with digest".to_string()),
        ClassificationLevel::Restricted,
        None,
        None,
    )
    .unwrap();

    let mut ids = Vec::with_capacity(520);
    ids.push("m-default".to_string());
    ids.push("m-explicit".to_string());
    ids.push("m-digest-only".to_string());
    ids.push("m-missing".to_string());
    for i in 0..515 {
        let id = format!("m-chunk-{i:04}");
        if i == 510 {
            conn.execute(
                "INSERT INTO memories (id, tier, namespace, title, content, sovereign_class, created_at, updated_at) \
                 VALUES (?1, 'long', 'global', ?1, 'chunk tail row', 'public', '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z')",
                params![&id],
            )
            .unwrap();
            store_memory_payload(
                &conn,
                &id,
                &MemoryPayload::Text("chunk tail row".to_string()),
                ClassificationLevel::Internal,
                None,
                None,
            )
            .unwrap();
        }
        ids.push(id);
    }

    let batch = memory_sovereign_classifications_batch(&conn, &ids).unwrap();
    assert_eq!(
        batch.get("m-default").copied(),
        Some((ClassificationLevel::Restricted, false))
    );
    assert_eq!(
        batch.get("m-explicit").copied(),
        Some((ClassificationLevel::Confidential, true))
    );
    assert_eq!(
        batch.get("m-digest-only").copied(),
        Some((ClassificationLevel::Restricted, true))
    );
    assert_eq!(
        batch.get("m-chunk-0510").copied(),
        Some((ClassificationLevel::Internal, true))
    );
    assert!(!batch.contains_key("m-missing"));

    // Exact parity with single-row lookup for every present ID.
    for id in ["m-default", "m-explicit", "m-digest-only", "m-chunk-0510"] {
        assert_eq!(
            batch.get(id).copied().unwrap(),
            memory_sovereign_classification(&conn, id).unwrap()
        );
    }
}
