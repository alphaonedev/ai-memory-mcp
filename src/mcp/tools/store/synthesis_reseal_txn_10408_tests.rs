// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10408 — pin `apply_synthesis_updates_and_deletes` (`src/mcp/tools/store/synthesis.rs`
//! lines 481 & 546): both the merged-candidate `reseal_merged_row` AND the
//! provenance-row `reseal_merged_row` run inside `WriteTxn`, so a post-reseal
//! failure (e.g. a queued delete aborted by a trigger before COMMIT) rolls back
//! BOTH `attested_write_ledger` rows atomically alongside the candidate update
//! and provenance row.

use std::path::Path;

use rusqlite::Connection;
use serde_json::json;

use crate::db;
use crate::identity::{attest, keypair, session_signer};
use crate::models::{Memory, Tier};

mod synthesis_reseal_txn_10408_pending_tests {
    include!("synthesis_reseal_txn_10408_pending_tests.rs");
}

mod synthesis_reseal_txn_10408_store_tests {
    include!("synthesis_reseal_txn_10408_store_tests.rs");
}

const AGENT_SYNTH_10408: &str = "ai:synth-reseal-10408";

fn ledger_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM attested_write_ledger", [], |r| {
        r.get(0)
    })
    .expect("count attested_write_ledger")
}

/// Open a fresh file-backed DB in a `TempDir`, anchor + bind `AGENT_SYNTH_10408`
/// BEFORE installing the session signer (#10012 / #10171), then re-open so the
/// returned `Connection` is armed with the `#10012` write-seal funnel.
fn open_armed_bound_db() -> (tempfile::TempDir, std::path::PathBuf, Connection) {
    let kp = keypair::generate(AGENT_SYNTH_10408).expect("keypair");
    let anchor_dir = keypair::resolved_default_key_dir_path().expect("child key dir");
    keypair::save(&kp, &anchor_dir).expect("anchor keypair");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("synth-10408.db");
    {
        let boot = db::open(&path).expect("boot open");
        db::register_agent(&boot, AGENT_SYNTH_10408, "nhi", &[]).expect("register");
        db::bind_agent_pubkey_with_keypair(&boot, AGENT_SYNTH_10408, &kp).expect("bind");
    }
    assert_eq!(
        session_signer::install_for_lib_test(AGENT_SYNTH_10408, kp),
        AGENT_SYNTH_10408
    );
    let conn = db::open(&path).expect("open armed db");
    (dir, path, conn)
}

/// Revoke `agent_id`'s bound pubkey on an out-of-band unarmed SQLite handle
/// (simulating an operator CLI revoke; an armed session handle refuses revoking
/// its own key at `#10040` commit time).
fn revoke_agent_pubkey_out_of_band(db_path: &Path, agent_id: &str) {
    let admin = crate::storage::connection::open_unarmed_for_test(db_path);
    db::revoke_agent_pubkey(&admin, agent_id).expect("revoke bound key out-of-band");
}

fn call_mcp_store(
    conn: &Connection,
    params: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let ttl = crate::config::ResolvedTtl::default();
    super::super::handle_store(
        conn,
        Path::new(":memory:"),
        params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
        crate::hooks::pre_store::AtomiseWiring::default(),
    )
}

fn assert_signature_verifies(conn: &Connection, mem: &Memory, what: &str) {
    use base64::Engine as _;
    assert_eq!(
        mem.metadata["attest_level"].as_str(),
        Some("agent_attested"),
        "{what}: attest_level"
    );
    let sig_b64 = mem.metadata["write_signature"]
        .as_str()
        .unwrap_or_else(|| panic!("{what}: missing write_signature"));
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .expect("decode base64 sig");
    let bound = db::agent_pubkey(conn, AGENT_SYNTH_10408)
        .expect("bound pubkey")
        .expect("pubkey exists");
    let mut check = mem.clone();
    let level = attest::stamp_attestation(
        &mut check,
        AGENT_SYNTH_10408,
        Some(&bound),
        Some(&sig),
        true,
    )
    .unwrap_or_else(|e| panic!("{what}: strict signature verification failed: {e}"));
    assert_eq!(
        level,
        crate::identity::verify::AttestLevel::AgentAttested,
        "{what}: strict verify must yield AgentAttested"
    );
}

/// #10408 (P3-SEC-1, P3-SEC-2, P3-SEC-3): verify `execute_pending_action_gated`
/// `"store"` session-signer path enforces:
/// 1. `AI_MEMORY_REQUIRE_WHY_TRACE=1` on same-owner `(title, namespace)` collisions.
/// 2. `metadata.agent_id` parity with `pa.requested_by` (refuses mismatched
///    `metadata.agent_id` even when top-level `agent_id` matches, and stamps
///    `metadata.agent_id` when omitted).
/// 3. Pre-lookup `redact_before_sign` so idempotent replay matches the redacted
///    title under `AI_MEMORY_SECRET_SCREEN_MODE=redact`.
#[test]
fn pending_store_collision_enforces_why_trace_agent_id_and_redaction_10408() {
    const CHILD_ROLE_ENV: &str = "AI_MEMORY_TEST_10408_PENDING_P3_CHILD";
    const CHILD_DB_ENV: &str = "AI_MEMORY_TEST_10408_PENDING_P3_DB";
    const EXACT_PATH: &str = "mcp::store::synthesis::reseal_txn_10408_tests::pending_store_collision_enforces_why_trace_agent_id_and_redaction_10408";
    let approver = "ai:approver-p3-10408";
    let unkeyed_strict_agent = "ai:unkeyed-strict-10408";
    if std::env::var(CHILD_ROLE_ENV).as_deref() != Ok("child") {
        let _ = crate::identity::test_key_dir::install();
        let sandbox = crate::test_support::TestSandbox::new();
        let db_file = sandbox.root().join("p3_pending_10408.db");
        {
            let conn = db::open(&db_file).expect("open seed db");
            db::register_agent(&conn, AGENT_SYNTH_10408, "nhi", &[]).expect("register");
            db::register_agent(&conn, approver, "nhi", &[]).expect("register approver");
            db::register_agent(&conn, unkeyed_strict_agent, "nhi", &[])
                .expect("register unkeyed strict agent");
        }
        let output = crate::test_support::SandboxedTestChild::new(
            "tests::pending_store_collision_enforces_why_trace_agent_id_and_redaction_10408",
            &sandbox,
        )
        .args(["--exact", EXACT_PATH, "--nocapture", "--test-threads=1"])
        .env(CHILD_ROLE_ENV, "child")
        .env(CHILD_DB_ENV, &db_file)
        .env(db::REQUIRE_WHY_TRACE_ENV, "1")
        .env("AI_MEMORY_SECRET_SCREEN_MODE", "redact")
        .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "1")
        .run_bounded(
            crate::test_support::TEST_CHILD_TIMEOUT,
            "pending_store_collision_10408",
        )
        .expect("spawn isolated child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed") && !stdout.contains("0 passed"),
            "child test failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        return;
    }

    let kp = keypair::generate(AGENT_SYNTH_10408).expect("keypair");
    // #10171: provision the agent's public key in the child's isolated
    // out-of-database trust anchor (empty key dir is refused fail-closed).
    let anchor_dir = keypair::resolved_default_key_dir_path().expect("child key dir");
    keypair::save(&kp, &anchor_dir).expect("anchor keypair");
    crate::secret_screen::set_screen_mode(crate::secret_screen::SecretScreenMode::Redact);
    let db_path = std::env::var(CHILD_DB_ENV).expect("child db path");
    let ns = "approve-p3-10408";
    let entity_probe = format!("{}-{}-{}", "sk", "proj", "ZyXwVu9876543210ZyXwVu9876");
    let victim_raw = format!("victim-entity-secret-{entity_probe}");
    let victim_redacted = crate::secret_screen::redact_for_storage(&victim_raw)
        .expect("secret screen must redact victim_raw");
    // #10012: bind BEFORE installing the session signer, and seed the foreign
    // victim row on the unkeyed setup connection before arming the write-seal
    // funnel (under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 an armed connection
    // refuses writing a row owned by a different agent).
    let victim_id = {
        let boot = db::open(Path::new(&db_path)).expect("open seeded db for bind");
        db::bind_agent_pubkey_with_keypair(&boot, AGENT_SYNTH_10408, &kp).expect("bind");
        let victim_now = attest::now_attestable_rfc3339();
        let victim_mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: ns.to_string(),
            title: victim_redacted,
            content: "Victim non-entity body untouched.".to_string(),
            created_at: victim_now.clone(),
            updated_at: victim_now,
            metadata: json!({
                crate::META_KEY_AGENT_ID: "ai:victim-owner-10408",
                "why_trace": "victim row"
            }),
            ..Memory::default()
        };
        db::insert(&boot, &victim_mem).expect("seed victim non-entity row")
    };
    assert_eq!(
        session_signer::install_for_lib_test(AGENT_SYNTH_10408, kp.clone()),
        AGENT_SYNTH_10408
    );
    let conn = db::open(Path::new(&db_path)).expect("open seeded db");

    let mk_payload = |title: &str, content: &str, metadata: serde_json::Value| {
        let now = attest::now_attestable_rfc3339();
        serde_json::to_value(Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: content.to_string(),
            metadata,
            created_at: now.clone(),
            updated_at: now,
            ..Memory::default()
        })
        .expect("serialize memory payload")
    };

    // P3-SEC-2 + P3-SEC-3: direct pending store with omitted `metadata.agent_id`
    // and a credential-shaped value in title + valid `why_trace` stamps
    // `metadata.agent_id == requested_by`, redacts title, and seals cleanly.
    let redacted_probe = format!("{}-{}-{}", "sk", "proj", "AbCdEf0123456789AbCdEf0123");
    let raw_title = format!("pending-secret-title {redacted_probe}");
    let seed_payload = mk_payload(
        &raw_title,
        "Initial approved body with why_trace.",
        json!({ "why_trace": "approved seed for P3-SEC-1/2/3" }),
    );
    let pa_seed = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &seed_payload,
    )
    .expect("create seed pending");
    db::decide_pending_action(&conn, &pa_seed, true, approver).expect("approve seed");
    let stored_id = db::execute_pending_action(&conn, &pa_seed)
        .expect("execute seed pending")
        .expect("stored id");
    let stored = db::get(&conn, &stored_id).expect("get").expect("exists");
    assert_eq!(
        stored
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(AGENT_SYNTH_10408),
        "P3-SEC-2: omitted metadata.agent_id must be stamped with pa.requested_by"
    );
    assert!(
        !stored.title.contains(&redacted_probe),
        "P3-SEC-3: title must be redacted before persisting: {}",
        stored.title
    );
    assert_signature_verifies(&conn, &stored, "P3-SEC-2/3 seed store");
    assert_eq!(ledger_count(&conn), 1);

    // P3-SEC-1 + P3-SEC-3: same-owner collision WITHOUT `why_trace` (using raw
    // unredacted title!) must hit the collision branch via pre-lookup redaction
    // AND be refused by `consult_why_trace_gate` under `AI_MEMORY_REQUIRE_WHY_TRACE=1`.
    let no_trace_payload = mk_payload(
        &raw_title,
        "Attempted overwrite without why_trace.",
        json!({ "agent_id": AGENT_SYNTH_10408 }),
    );
    let pa_no_trace = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &no_trace_payload,
    )
    .expect("create no-trace pending");
    db::decide_pending_action(&conn, &pa_no_trace, true, approver).expect("approve no-trace");
    let err_why = db::execute_pending_action(&conn, &pa_no_trace)
        .expect_err("P3-SEC-1: collision without why_trace must be refused");
    assert!(
        format!("{err_why:#}").contains("why_trace"),
        "expected why_trace refusal, got: {err_why:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        1,
        "P3-SEC-1: refused collision must leave 0 new ledger rows"
    );
    let after_refusal = db::get(&conn, &stored_id).expect("get").expect("exists");
    assert_eq!(
        after_refusal.content,
        "Initial approved body with why_trace."
    );

    // P3-SEC-3 positive replay: same raw unredacted title WITH `why_trace` matches
    // the redacted row in place, updates it, and re-seals cleanly.
    let replay_payload = mk_payload(
        &raw_title,
        "Updated approved body with why_trace.",
        json!({ "why_trace": "legit replay update" }),
    );
    let pa_replay = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &replay_payload,
    )
    .expect("create replay pending");
    db::decide_pending_action(&conn, &pa_replay, true, approver).expect("approve replay");
    let replayed_id = db::execute_pending_action(&conn, &pa_replay)
        .expect("P3-SEC-3: redacted title replay with why_trace must succeed")
        .expect("replayed id");
    assert_eq!(replayed_id, stored_id);
    let replayed = db::get(&conn, &replayed_id).expect("get").expect("exists");
    assert_eq!(replayed.content, "Updated approved body with why_trace.");
    assert_signature_verifies(&conn, &replayed, "P3-SEC-3 redacted replay");
    assert_eq!(ledger_count(&conn), 2);

    // P3-SEC-2 negative: mismatched `metadata.agent_id` alongside matching top-level
    // `agent_id` (which short-circuits `verify_payload_agent_id`) must fail closed
    // with `ApproverLaundering` and add 0 ledger rows.
    let mut spoofed_payload = mk_payload(
        "spoofed-meta-agent-10408",
        "Spoofed metadata.agent_id body.",
        json!({
            "agent_id": "ai:impersonated-victim-10408",
            "why_trace": "spoof attempt"
        }),
    );
    spoofed_payload
        .as_object_mut()
        .expect("payload obj")
        .insert("agent_id".to_string(), json!(AGENT_SYNTH_10408));
    let pa_spoof = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &spoofed_payload,
    )
    .expect("create spoofed pending");
    db::decide_pending_action(&conn, &pa_spoof, true, approver).expect("approve spoofed");
    let err_spoof = db::execute_pending_action(&conn, &pa_spoof)
        .expect_err("P3-SEC-2: mismatched metadata.agent_id must fail closed");
    assert!(
        err_spoof
            .downcast_ref::<db::StorageError>()
            .is_some_and(|e| matches!(e, db::StorageError::ApproverLaundering { .. })),
        "expected StorageError::ApproverLaundering, got: {err_spoof:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        2,
        "P3-SEC-2: spoofed write adds 0 ledger rows"
    );
    // P4-CODE-M1 / P4-SEC-2: refusal must also append the S5-H4 signed audit event.
    let audit_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params!["pending_action.refused_agent_id_mismatch"],
            |r| r.get(0),
        )
        .expect("count signed_events");
    assert_eq!(
        audit_rows, 1,
        "P4-CODE-M1: metadata.agent_id mismatch refusal must emit signed_events audit row"
    );

    // P4-SEC-1: entity_register under SecretScreenMode::Redact must:
    // (a) match its own redacted canonical_name on idempotent re-register (0 extra ledger rows,
    //     signature stays strictly valid), and
    // (b) detect a non-entity row occupying the redacted title, returning UniqueConflict (409)
    //     without overwriting the victim row or spending a ledger row.
    let entity_raw = format!("entity-secret-{entity_probe}");
    let ent_reg = db::entity_register(
        &conn,
        &entity_raw,
        ns,
        &[],
        &json!({ "why_trace": "P4-SEC-1 redact entity seed" }),
        Some(AGENT_SYNTH_10408),
    )
    .expect("P4-SEC-1: initial secret-bearing entity_register must succeed");
    assert!(ent_reg.created);
    assert_eq!(ledger_count(&conn), 3);
    let ent_row = db::get(&conn, &ent_reg.entity_id)
        .expect("get ent")
        .expect("ent exists");
    assert!(
        !ent_row.title.contains(&entity_probe),
        "P4-SEC-1: entity title must be redacted: {}",
        ent_row.title
    );
    assert_signature_verifies(&conn, &ent_row, "P4-SEC-1 initial entity");

    let ent_reg_2 = db::entity_register(
        &conn,
        &entity_raw,
        ns,
        &[],
        &json!({ "why_trace": "P4-SEC-1 redact entity idempotent replay" }),
        Some(AGENT_SYNTH_10408),
    )
    .expect("P4-SEC-1: re-registering raw secret-bearing entity must be idempotent");
    assert_eq!(ent_reg_2.entity_id, ent_reg.entity_id);
    assert!(!ent_reg_2.created);
    assert_eq!(
        ledger_count(&conn),
        3,
        "P4-SEC-1: idempotent redacted entity_register must spend 0 extra ledger rows"
    );
    let ent_after = db::get(&conn, &ent_reg.entity_id)
        .expect("get ent")
        .expect("ent exists");
    assert_signature_verifies(&conn, &ent_after, "P4-SEC-1 post-replay entity");

    // Victim non-entity row was seeded above before arming the session signer.
    let err_collision = db::entity_register(
        &conn,
        &victim_raw,
        ns,
        &[],
        &json!({ "why_trace": "P4-SEC-1 collision attempt" }),
        Some(AGENT_SYNTH_10408),
    )
    .expect_err("P4-SEC-1: entity_register colliding with redacted non-entity row must fail");
    assert!(
        err_collision
            .downcast_ref::<db::StorageError>()
            .is_some_and(|e| matches!(e, db::StorageError::UniqueConflict { .. })),
        "expected StorageError::UniqueConflict, got: {err_collision:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        3,
        "P4-SEC-1: colliding redacted entity_register must spend 0 ledger rows"
    );
    let victim_after = db::get(&conn, &victim_id)
        .expect("get victim")
        .expect("victim exists");
    assert_eq!(victim_after.content, "Victim non-entity body untouched.");
    assert_eq!(
        victim_after
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some("ai:victim-owner-10408")
    );

    // #10408 strict-attestation regression: an unsigned pending store for an
    // unkeyed agent carrying `attest_level="claimed"` + a stray forged
    // `write_signature` MUST NOT bypass `gate_unsigned_surface_attestation`
    // under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`.
    let stray_unkeyed_payload = mk_payload(
        "unkeyed-stray-sig-strict-10408",
        "Claimed pending row carrying stray write_signature under strict mode.",
        json!({
            crate::META_KEY_AGENT_ID: unkeyed_strict_agent,
            "attest_level": "claimed",
            "write_signature": "Zm9yZ2VkLXN0cmljdA==",
            "why_trace": "strict stray-sig bypass regression"
        }),
    );
    let pa_strict_stray = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        unkeyed_strict_agent,
        &stray_unkeyed_payload,
    )
    .expect("queue unkeyed stray-sig pending");
    db::decide_pending_action(&conn, &pa_strict_stray, true, approver)
        .expect("approve unkeyed stray-sig pending");
    let err_strict_stray = db::execute_pending_action(&conn, &pa_strict_stray)
        .expect_err("stray write_signature on claimed pending row must refuse under REQUIRE=1");
    assert!(
        format!("{err_strict_stray:#}").contains("ATTESTATION_FAILED"),
        "expected ATTESTATION_FAILED under strict mode, got: {err_strict_stray:#}"
    );
    assert!(
        db::find_by_title_namespace(&conn, "unkeyed-stray-sig-strict-10408", ns, None)
            .expect("lookup strict stray")
            .is_none(),
        "refused strict stray-sig pending row must not land in memories"
    );
}

/// #10408 / #9953 F2: direct SQLite+Postgres parity unit test for
/// `storage::prepare_pending_store_memory`.
#[test]
fn prepare_pending_store_memory_enforces_metadata_scrub_and_signed_preservation_10408() {
    let requester = "ai:parity-requester-10408";

    // 1. Null metadata coerces to `{}` and stamps `metadata.agent_id = requested_by`.
    let mut null_mem = Memory {
        metadata: serde_json::Value::Null,
        ..Memory::default()
    };
    let is_signed_null = crate::storage::prepare_pending_store_memory(&mut null_mem, requester)
        .expect("null metadata coerces cleanly");
    assert!(!is_signed_null);
    assert_eq!(
        null_mem
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(requester)
    );

    // 2. Non-object metadata fails closed with `StorageError::InvalidArgument`.
    let mut bad_mem = Memory {
        metadata: json!(["not", "an", "object"]),
        ..Memory::default()
    };
    let bad_err = crate::storage::prepare_pending_store_memory(&mut bad_mem, requester)
        .expect_err("non-object metadata must fail closed");
    assert!(
        bad_err
            .downcast_ref::<db::StorageError>()
            .is_some_and(|e| matches!(e, db::StorageError::InvalidArgument { .. })),
        "expected StorageError::InvalidArgument, got: {bad_err:#}"
    );

    // 3. `claimed` payload carrying a stray `write_signature` returns `Ok(false)`
    // and scrubs BOTH `attest_level` and `write_signature` in place (protecting
    // both SQLite and PostgreSQL callers).
    let mut stray_mem = Memory {
        metadata: json!({
            "attest_level": "claimed",
            "write_signature": "Zm9yZ2VkLXBnLXN0cmF5"
        }),
        ..Memory::default()
    };
    let is_signed_stray = crate::storage::prepare_pending_store_memory(&mut stray_mem, requester)
        .expect("stray claimed payload prepares cleanly");
    assert!(!is_signed_stray);
    assert!(stray_mem.metadata.get("attest_level").is_none());
    assert!(stray_mem.metadata.get("write_signature").is_none());
    assert_eq!(
        stray_mem
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(requester)
    );

    // 4. Verified `agent_attested` payload with valid RFC3339 `created_at`
    // returns `Ok(true)` and preserves `created_at` and `write_signature` verbatim.
    let signed_ts = "2026-12-01T12:00:00.123456+00:00";
    let mut signed_mem = Memory {
        created_at: signed_ts.to_string(),
        metadata: json!({
            "attest_level": "agent_attested",
            "write_signature": "dmFsaWQtc2ln"
        }),
        ..Memory::default()
    };
    let is_signed = crate::storage::prepare_pending_store_memory(&mut signed_mem, requester)
        .expect("signed payload prepares cleanly");
    assert!(is_signed);
    assert_eq!(signed_mem.created_at, signed_ts);
    assert_eq!(
        signed_mem
            .metadata
            .get("write_signature")
            .and_then(serde_json::Value::as_str),
        Some("dmFsaWQtc2ln")
    );
    assert_eq!(
        signed_mem
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(requester)
    );
}
