// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! End-to-end SQLite & CLI integration tests for `#10830` Patch 5 Wave 1A:
//! - `S3-P0-1`: transitive `signed_events` & `memory_revisions` chains
//! - `S3-P0-2`: fail-closed `verify-audit-trail` & `verify-signed-events-chain`
//! - `S3-P0-3`: `SignableWrite` v2 attribute coverage, v1 rolling-upgrade compat,
//!   and unsigned mutation invalidation (including `set_lifecycle_state`)
//! - `NHI-P0-2`: `LineageReason::Revocation` write-path teeth against backdated writes
//! - `NHI-P0-3`: history-aware verification across key rotation on non-memory surfaces

use ai_memory::cli::CliOutput;
use ai_memory::cli::verify_audit_trail::VerifyAuditTrailArgs;
use ai_memory::cli::verify_signed_events::VerifySignedEventsChainArgs;
use ai_memory::db;
use ai_memory::identity::attest::{
    ImportAttestDisposition, ImportSkipCause, content_sha256, now_attestable_rfc3339,
    reconcile_imported_attestation, sign_memory_write,
};
use ai_memory::identity::keypair;
use ai_memory::identity::lineage::LineageRecord;
use ai_memory::identity::sign::{
    SignableCheckpointResolution, SignableLink, SignableWrite, sign, sign_checkpoint_resolution,
    sign_succession, sign_write,
};
use ai_memory::identity::verify::{
    lookup_verifying_keys_at_in, verify_link_with_any_key, verify_strict_with_any_key,
};
use ai_memory::models::{LifecycleState, Memory, MemoryKind, MemoryScope, Tier, field_names};
use ai_memory::revisions::{
    RecordKind, RevisionLeaf, append_revision_leaf, verify_revisions_chain,
};
use ai_memory::signed_events::{
    SignedEvent, append_signed_event, payload_hash, verify_audit_trail,
};
use base64::Engine as _;
use ed25519_dalek::Signer as _;
use rusqlite::{Connection, params};

fn open_temp_db(tag: &str) -> (tempfile::TempDir, std::path::PathBuf, Connection) {
    let dir = tempfile::Builder::new()
        .prefix(&format!("p5-w1a-{tag}-"))
        .tempdir()
        .expect("tempdir");
    let path = dir.path().join("test.db");
    let conn = db::open(&path).expect("open sqlite db");
    (dir, path, conn)
}

fn make_signed_memory(kp: &keypair::AgentKeypair, author: &str, id: &str, content: &str) -> Memory {
    let mut mem = Memory {
        id: id.to_string(),
        namespace: "team/alpha".to_string(),
        title: format!("Patch 5 security test ({id})"),
        content: content.to_string(),
        memory_kind: MemoryKind::default(),
        tier: Tier::Mid,
        priority: 5,
        confidence: 0.85,
        tags: vec!["security".to_string(), "p5".to_string()],
        created_at: now_attestable_rfc3339(),
        updated_at: now_attestable_rfc3339(),
        source_uri: Some("https://example.invalid/doc".to_string()),
        valid_from: Some("2026-01-01T00:00:00+00:00".to_string()),
        valid_until: Some("2027-01-01T00:00:00+00:00".to_string()),
        lifecycle_state: LifecycleState::Open,
        metadata: serde_json::json!({
            "agent_id": author,
            "scope": MemoryScope::Team.as_str(),
            "custom_flag": "v1",
        }),
        ..Memory::default()
    };
    let sig = sign_memory_write(kp, &mem, author).expect("sign v2 memory write");
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&sig);
    let obj = mem.metadata.as_object_mut().expect("metadata object");
    obj.insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::Value::String(sig_b64),
    );
    obj.insert(
        field_names::ATTEST_LEVEL.to_string(),
        serde_json::Value::String("agent_attested".to_string()),
    );
    mem
}

#[test]
fn s3_p0_1_and_2_revisions_chain_tamper_fails_verify_audit_trail_closed() {
    let (_dir, path, conn) = open_temp_db("rev-tamper");
    for seq in 1..=3 {
        let leaf = RevisionLeaf {
            id: format!("rev-{seq}"),
            memory_id: "mem-rev-1".to_string(),
            kind: RecordKind::Supersede,
            prior_version: Some(seq),
            namespace: "team/alpha".to_string(),
            agent_id: Some("alice".to_string()),
            created_at: now_attestable_rfc3339(),
            signature: None,
        };
        append_revision_leaf(&conn, &leaf).expect("append revision leaf");
    }

    let rev_clean = verify_revisions_chain(&conn, None).expect("verify revisions");
    assert!(
        rev_clean.is_clean(),
        "expected clean revisions chain: {rev_clean:?}"
    );
    assert_eq!(rev_clean.rows_checked, 3, "expected 3 revision rows");

    // Tamper the earliest revision's memory_id in place: transitive v2 chain must catch it.
    conn.execute(
        "UPDATE memory_revisions SET memory_id = 'TAMPERED' WHERE sequence = 1",
        [],
    )
    .expect("tamper revision 1");

    let rev_dirty = verify_revisions_chain(&conn, None).expect("verify tampered revisions");
    assert!(
        !rev_dirty.is_clean(),
        "tampering revision 1 must fail revisions chain verification: {rev_dirty:?}"
    );

    let report = verify_audit_trail(&conn, None, None).expect("verify_audit_trail");
    assert!(
        !report.is_clean(),
        "AuditTrailReport::is_clean() must fail closed when memory_revisions is tampered"
    );

    // CLI verify-audit-trail must exit 1 and render memory_revisions failure.
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut cli_out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let args = VerifyAuditTrailArgs {
        since: None,
        json: false,
        store_url: None,
        audit_pubkey: None,
    };
    let code = ai_memory::cli::verify_audit_trail::run(&path, &args, None, &mut cli_out)
        .expect("run verify-audit-trail");
    let stdout = String::from_utf8(out_buf).expect("utf8");
    assert_eq!(code, 1, "CLI must exit 1 on tampered revisions: {stdout}");
    assert!(
        stdout.contains("memory_revisions chain FAIL"),
        "CLI output must name memory_revisions chain failure: {stdout}"
    );
}

#[test]
fn s3_p0_2_signature_failure_and_bad_since_fail_closed() {
    let (_dir, path, conn) = open_temp_db("sig-fail");
    for i in 0..2 {
        let ev = SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: "alice".to_string(),
            event_type: ai_memory::signed_events::event_types::MEMORY_LINK_CREATED.to_string(),
            payload_hash: payload_hash(format!("payload-{i}").as_bytes()),
            signature: None,
            attest_level: "unsigned".to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            ..SignedEvent::default()
        };
        append_signed_event(&conn, &ev).expect("append");
    }

    // Corrupt row 2's daemon signature (length 64 bytes of 0xAA) and verify
    // against an explicit audit pubkey so this test is self-contained under
    // single-test process isolation (nextest).
    let audit_kp = keypair::generate("ai:audit-pin-10830").expect("gen audit key");
    let audit_vk = audit_kp.public;
    let audit_pk_b64 = audit_kp.public_base64();
    let bad_sig = vec![0xAAu8; 64];
    conn.execute(
        "UPDATE signed_events SET signature = ?1, attest_level = 'daemon_signed' WHERE sequence = 2",
        params![bad_sig],
    )
    .expect("corrupt signature");

    let report = verify_audit_trail(&conn, None, Some(&audit_vk)).expect("verify_audit_trail");
    assert!(
        !report.signature_failures.is_empty(),
        "corrupted signature must populate signature_failures"
    );
    assert!(
        !report.is_clean(),
        "AuditTrailReport::is_clean() MUST fail closed on non-empty signature_failures"
    );

    // CLI verify-audit-trail must exit 1 and render signature failure details.
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut cli_out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let args = VerifyAuditTrailArgs {
        since: None,
        json: false,
        store_url: None,
        audit_pubkey: Some(audit_pk_b64),
    };
    let code = ai_memory::cli::verify_audit_trail::run(&path, &args, Some(&audit_vk), &mut cli_out)
        .expect("run verify-audit-trail");
    let stdout = String::from_utf8(out_buf).expect("utf8");
    assert_eq!(code, 1, "CLI must exit 1 on signature failure: {stdout}");
    assert!(
        stdout.contains("signature verification FAIL"),
        "CLI output must render signature_failures: {stdout}"
    );

    // verify-signed-events-chain refuses negative --since and missing --since boundary.
    let mut o2 = Vec::new();
    let mut e2 = Vec::new();
    let mut cli2 = CliOutput::from_std(&mut o2, &mut e2);
    let neg_args = VerifySignedEventsChainArgs {
        since: -5,
        format: ai_memory::cli::verify_signed_events::VerifyOutputFormat::Json,
        ..Default::default()
    };
    let neg_err = ai_memory::cli::verify_signed_events::run(&path, &neg_args, None, &mut cli2)
        .expect_err("negative --since must fail closed");
    assert!(
        neg_err.to_string().contains("--since must be non-negative"),
        "expected non-negative --since error, got: {neg_err}"
    );

    let missing_args = VerifySignedEventsChainArgs {
        since: 99,
        format: ai_memory::cli::verify_signed_events::VerifyOutputFormat::Json,
        ..Default::default()
    };
    let missing_err =
        ai_memory::cli::verify_signed_events::run(&path, &missing_args, None, &mut cli2)
            .expect_err("missing --since boundary row must fail closed");
    assert!(
        missing_err.to_string().contains("verify_chain")
            || missing_err.to_string().contains("missing --since boundary"),
        "expected missing --since boundary error, got: {missing_err}"
    );
}

#[test]
fn s3_p0_3_attribute_and_lifecycle_mutations_invalidate_attestation_and_v1_still_verifies() {
    let (_dir, _path, conn) = open_temp_db("s3-p0-3");
    let kp = keypair::generate("alice").expect("gen alice");

    // 1. Mutating tier on an agent_attested memory must downgrade to claimed + strip write_signature.
    let mem_tier = make_signed_memory(&kp, "alice", "mem-attr-tier", "tier mutation target");
    let tier_id = db::insert(&conn, &mem_tier).expect("insert mem_tier");
    db::update(
        &conn,
        &tier_id,
        None,
        None,
        Some(&Tier::Long),
        None,
        None,
        None,
        None,
        None,
        Some(&mem_tier.metadata),
    )
    .expect("update tier");
    let after_tier = db::get(&conn, &tier_id)
        .expect("get after_tier")
        .expect("exists");
    assert_eq!(
        after_tier
            .metadata
            .get(field_names::ATTEST_LEVEL)
            .and_then(serde_json::Value::as_str),
        Some("claimed"),
        "unsigned tier mutation must downgrade agent_attested -> claimed"
    );
    assert!(
        after_tier
            .metadata
            .get(field_names::WRITE_SIGNATURE)
            .is_none(),
        "unsigned tier mutation must strip stale write_signature"
    );

    // 2. Mutating lifecycle_state via set_lifecycle_state must also downgrade + strip.
    let mem_lc = make_signed_memory(&kp, "alice", "mem-attr-lc", "lifecycle mutation target");
    let lc_id = db::insert(&conn, &mem_lc).expect("insert mem_lc");
    let changed =
        db::set_lifecycle_state(&conn, &lc_id, LifecycleState::Active).expect("set lifecycle");
    assert!(changed);
    let after_lc = db::get(&conn, &lc_id)
        .expect("get after_lc")
        .expect("exists");
    assert_eq!(after_lc.lifecycle_state, LifecycleState::Active);
    assert_eq!(
        after_lc
            .metadata
            .get(field_names::ATTEST_LEVEL)
            .and_then(serde_json::Value::as_str),
        Some("claimed"),
        "unsigned lifecycle_state mutation must downgrade agent_attested -> claimed"
    );
    assert!(
        after_lc
            .metadata
            .get(field_names::WRITE_SIGNATURE)
            .is_none(),
        "unsigned lifecycle_state mutation must strip stale write_signature"
    );

    // 3. Rolling-upgrade compat: a v1 (`ai-memory/write/v1`) signature still verifies cleanly.
    let mut mem_v1 = Memory {
        id: "mem-v1-compat".to_string(),
        namespace: "team/alpha".to_string(),
        title: "Legacy v1 peer write".to_string(),
        content: "Signed by v1.0.4 SDK".to_string(),
        memory_kind: MemoryKind::default(),
        created_at: now_attestable_rfc3339(),
        metadata: serde_json::json!({
            "agent_id": "alice",
            "attest_level": "agent_attested",
        }),
        ..Memory::default()
    };
    let hash = content_sha256(&mem_v1.content);
    let sig_v1 = sign_write(
        &kp,
        &SignableWrite {
            agent_id: "alice",
            namespace: &mem_v1.namespace,
            title: &mem_v1.title,
            kind: mem_v1.memory_kind.as_str(),
            created_at: &mem_v1.created_at,
            content_sha256: &hash,
        },
    )
    .expect("sign v1");
    mem_v1.metadata.as_object_mut().expect("obj").insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(&sig_v1)),
    );
    let resolved = ai_memory::storage::AttestationPubkeyAt {
        candidate_pubkeys_b64: vec![kp.public_base64()],
        revoked_pubkeys_b64: Vec::new(),
        history_exists: false,
    };
    let outcome =
        reconcile_imported_attestation(&mut mem_v1, Some("alice"), false, Some(&resolved));
    assert_eq!(
        outcome.disposition,
        ImportAttestDisposition::Attested,
        "v1.0.4 rolling-upgrade signature MUST continue to verify"
    );
}

#[test]
fn nhi_p0_2_revoked_key_cannot_mint_backdated_agent_attested_writes() {
    let (_dir, _path, conn) = open_temp_db("nhi-p0-2");
    let author = "alice-revoked";
    let k1 = keypair::generate(author).expect("gen k1");
    let k2 = keypair::generate(author).expect("gen k2");
    let recovery = keypair::generate("alice-recovery").expect("gen recovery");

    // 1. Register agent and enroll lineage genesis with recovery pubkey (binds k1).
    db::register_agent(&conn, author, "test", &[]).expect("register agent");
    let genesis = db::enroll_lineage(&conn, author, &k1, Some(&recovery.public_base64()))
        .expect("enroll genesis");

    // 2. Mint a write signed by k1 with a canonical timestamp BEFORE revocation.
    let backdated = make_signed_memory(
        &k1,
        author,
        "mem-backdated-revoked",
        "backdated revoked-key write",
    );

    // 3. Revoke k1 via LineageReason::Revocation signed by k1, succeeding to k2.
    let revoke_at = (chrono::Utc::now() + chrono::Duration::seconds(60)).to_rfc3339();
    let rev_rec = LineageRecord::revocation(
        &genesis,
        &k2.public_base64(),
        0,
        Some(recovery.public_base64()),
        &revoke_at,
    )
    .expect("build revocation record");
    let rev_sig = sign_succession(&k1, &rev_rec.to_signable()).expect("sign revocation");
    db::append_lineage_record(&conn, author, &rev_rec, &rev_sig)
        .expect("append revocation lineage");

    // 4. Key lookup at backdated timestamp MUST exclude k1 and report k1 in revoked_pubkeys_b64.
    let resolved = db::agent_pubkey_for_attestation_at(&conn, author, &backdated.created_at)
        .expect("lookup at backdated ts");
    assert!(
        !resolved.candidate_pubkeys_b64.contains(&k1.public_base64()),
        "revoked key k1 MUST NOT be an active candidate: {resolved:?}"
    );
    assert!(
        resolved.revoked_pubkeys_b64.contains(&k1.public_base64()),
        "revoked key k1 MUST be surfaced in revoked_pubkeys_b64: {resolved:?}"
    );

    // 5. Import reconciliation MUST skip (never mint agent_attested or downgrade silently).
    let mut import_row = backdated.clone();
    let outcome =
        reconcile_imported_attestation(&mut import_row, Some(author), false, Some(&resolved));
    assert_eq!(
        outcome.disposition,
        ImportAttestDisposition::Skipped(ImportSkipCause::ForgedSignature),
        "backdated write signed by revoked key MUST be refused on import"
    );

    // 6. Federation inbound attestation MUST also refuse the revoked-key write.
    let mut fed_row = backdated.clone();
    let fed_err = ai_memory::federation::inbound_attest::apply_inbound_write_attestation(
        &mut fed_row,
        author,
        "ai:relay",
        Some(author),
        Some(&resolved),
        false,
    )
    .expect_err("backdated write signed by revoked key MUST be refused on federation receive");
    assert!(
        fed_err.to_string().contains("revoked"),
        "expected revoked-key refusal, got: {fed_err}"
    );
}

#[test]
fn s3_p0_3_short_tier_default_ttl_round_trips_through_sqlite_and_verifies() {
    let (_dir, _path, conn) = open_temp_db("short-ttl-rt");
    let author = "ai:ttl-tester";
    let kp = keypair::generate(author).expect("gen key");
    let mut mem = Memory {
        id: "mem-short-ttl-rt".to_string(),
        namespace: "team/alpha".to_string(),
        title: "short tier default TTL".to_string(),
        content: "signed before db::insert backfills expires_at".to_string(),
        memory_kind: MemoryKind::default(),
        tier: Tier::Short,
        expires_at: None,
        valid_from: Some("2026-06-01T12:00:00Z".to_string()),
        valid_until: Some("2026-07-01T12:00:00-02:00".to_string()),
        created_at: now_attestable_rfc3339(),
        updated_at: now_attestable_rfc3339(),
        metadata: serde_json::json!({ "agent_id": author }),
        ..Memory::default()
    };
    let sig = sign_memory_write(&kp, &mem, author).expect("sign short-tier memory");
    mem.metadata.as_object_mut().expect("obj").insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(&sig)),
    );
    mem.metadata.as_object_mut().expect("obj").insert(
        field_names::ATTEST_LEVEL.to_string(),
        serde_json::Value::String("agent_attested".to_string()),
    );

    let id = db::insert(&conn, &mem).expect("insert short-tier memory");
    let mut persisted = db::get(&conn, &id).expect("get").expect("row exists");
    assert!(
        persisted.expires_at.is_some(),
        "storage must backfill effective_expires_at for Short tier"
    );

    let resolved = ai_memory::storage::AttestationPubkeyAt {
        candidate_pubkeys_b64: vec![kp.public_base64()],
        revoked_pubkeys_b64: Vec::new(),
        history_exists: false,
    };
    let outcome =
        reconcile_imported_attestation(&mut persisted, Some(author), false, Some(&resolved));
    assert_eq!(
        outcome.disposition,
        ImportAttestDisposition::Attested,
        "persisted Short-tier row with backfilled TTL and canonicalized valid_from/valid_until must verify"
    );
}

#[test]
fn s3_p0_3_explicit_clear_expires_at_invalidates_attestation() {
    let (_dir, _path, conn) = open_temp_db("clear-expires-at");
    let author = "ai:ttl-clear-tester";
    let kp = keypair::generate(author).expect("gen key");
    let mut mem = Memory {
        id: "mem-short-clear-exp".to_string(),
        namespace: "team/alpha".to_string(),
        title: "short tier explicit expiry".to_string(),
        content: "signed with explicit expires_at then cleared via empty string".to_string(),
        memory_kind: MemoryKind::default(),
        tier: Tier::Short,
        expires_at: Some("2027-01-01T00:00:00+00:00".to_string()),
        created_at: now_attestable_rfc3339(),
        updated_at: now_attestable_rfc3339(),
        metadata: serde_json::json!({ "agent_id": author }),
        ..Memory::default()
    };
    let sig = sign_memory_write(&kp, &mem, author).expect("sign short-tier memory");
    mem.metadata.as_object_mut().expect("obj").insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(&sig)),
    );
    mem.metadata.as_object_mut().expect("obj").insert(
        field_names::ATTEST_LEVEL.to_string(),
        serde_json::Value::String("agent_attested".to_string()),
    );

    let id = db::insert(&conn, &mem).expect("insert");
    let (found, _) = db::update_with_expected_version(
        &conn,
        &id,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(""),
        None,
        None,
        None,
        None,
    )
    .expect("update clearing expires_at");
    assert!(found);

    let after = db::get(&conn, &id).expect("get").expect("row exists");
    assert_eq!(after.expires_at, None, "expires_at must be cleared to None");
    assert_eq!(
        after
            .metadata
            .get(field_names::ATTEST_LEVEL)
            .and_then(serde_json::Value::as_str),
        Some("claimed"),
        "S3-P0-3: clearing expires_at with Some(\"\") MUST downgrade agent_attested -> claimed"
    );
    assert!(
        after.metadata.get(field_names::WRITE_SIGNATURE).is_none(),
        "S3-P0-3: clearing expires_at MUST strip stale write_signature"
    );
}

#[test]
fn nhi_p0_3_key_rotation_preserves_historical_non_memory_verifications() {
    let dir = tempfile::Builder::new()
        .prefix("p5-nhi-p0-3-")
        .tempdir()
        .expect("tempdir");
    let agent = "bob-rotated";
    let k1 = keypair::generate(agent).expect("gen k1");
    keypair::save(&k1, dir.path()).expect("save k1");

    // Sign historical link, checkpoint resolution, and raw payload with k1 BEFORE rotation.
    let link_ts = "2026-06-01T10:00:00+00:00";
    let link_ts_unix = chrono::DateTime::parse_from_rfc3339(link_ts)
        .expect("parse")
        .timestamp();
    let signable_link = SignableLink {
        src_id: "m1",
        dst_id: "m2",
        relation: "supports",
        observed_by: Some(agent),
        created_at: Some(link_ts),
        valid_from: None,
        valid_until: None,
    };
    let link_sig = sign(&k1, &signable_link).expect("sign link with k1");

    let signable_cp = SignableCheckpointResolution {
        checkpoint_id: "cp-1",
        namespace: "team/alpha",
        state: "resolved",
        resolved_by: agent,
        resolution: Some("approved"),
        resolved_at: link_ts_unix,
    };
    let cp_sig = sign_checkpoint_resolution(&k1, &signable_cp).expect("sign cp with k1");

    let skill_digest = b"skill-canonical-digest-bytes";
    let skill_sig = k1
        .private
        .as_ref()
        .expect("k1 priv")
        .sign(skill_digest)
        .to_bytes();

    // Rotate bob's keypair: k2 becomes active, k1 is archived as `bob-rotated.pub.<ts>`.
    let _k2 = keypair::rotate(agent, dir.path()).expect("rotate k1 -> k2");

    // History-aware lookup at t1 returns keys including archived k1.
    let keys = lookup_verifying_keys_at_in(agent, Some(link_ts_unix), dir.path());
    assert!(
        keys.len() >= 2,
        "expected active k2 + archived k1 after rotation, got {} key(s)",
        keys.len()
    );

    // All three non-memory surfaces still verify cleanly after rotation!
    assert!(
        verify_link_with_any_key(&keys, &signable_link, &link_sig).is_ok(),
        "historical link MUST still verify after key rotation"
    );
    let cp_verdict =
        ai_memory::federation::receive_auth::authorize_remote_checkpoint_resolution_any(
            &signable_cp,
            &cp_sig,
            &keys,
            true,
        );
    assert!(
        matches!(
            cp_verdict,
            ai_memory::federation::receive_auth::CheckpointResolutionAuthz::Accept(_)
        ),
        "historical checkpoint resolution MUST still verify after key rotation: {cp_verdict:?}"
    );
    assert!(
        verify_strict_with_any_key(&keys, skill_digest, &skill_sig).is_some(),
        "historical strict signature (skill/offload/bundle) MUST still verify after key rotation"
    );
}
