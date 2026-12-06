// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! GA per-module coverage floor tests for the MCP `memory_store` handler
//! (`apply_exact_dup_merge` owner & reseal refusal paths, in-txn signed merge
//! race recovery for both non-owner and owned occupants, and synthesis
//! candidate ownership filtering).
//!
//! Pure in-process `:memory:` SQLite with zero process-environment mutations.

use std::path::Path;
use std::sync::Mutex;

use ai_memory::config::ResolvedTtl;
use ai_memory::identity::attest::{content_sha256, now_attestable_rfc3339};
use ai_memory::identity::keypair::{self, AgentKeypair};
use ai_memory::identity::sign::{SignableWrite, sign_write};
use ai_memory::identity::test_agent_id::AgentIdOverride;
use ai_memory::mcp::tools::handle_store_for_tests;
use ai_memory::models::{Memory, MemoryKind, Tier};
use base64::Engine as _;
use serde_json::{Value, json};

/// Serialize `AgentIdOverride` (thread/process-wide caller override) across tests.
static CALLER_LOCK: Mutex<()> = Mutex::new(());

fn open_mem_db() -> rusqlite::Connection {
    ai_memory::db::open(Path::new(":memory:")).expect("open in-memory sqlite db")
}

fn provision_signed_agent(conn: &rusqlite::Connection, agent_id: &str) -> AgentKeypair {
    let kp = keypair::generate(agent_id).expect("generate agent keypair");
    ai_memory::storage::register_agent(conn, agent_id, "nhi", &[]).expect("register agent");
    ai_memory::storage::bind_agent_pubkey_with_keypair(conn, agent_id, &kp)
        .expect("bind agent pubkey");
    kp
}

fn signed_store_params(
    kp: &AgentKeypair,
    agent_id: &str,
    namespace: &str,
    title: &str,
    content: &str,
    on_conflict: &str,
) -> Value {
    let created_at = now_attestable_rfc3339();
    let content_hash = content_sha256(content);
    let write = SignableWrite {
        agent_id,
        namespace,
        title,
        kind: MemoryKind::Observation.as_str(),
        created_at: &created_at,
        content_sha256: &content_hash,
    };
    let sig_bytes = sign_write(kp, &write).expect("sign canonical write");
    let sig = base64::engine::general_purpose::STANDARD.encode(sig_bytes);
    json!({
        "title": title,
        "content": content,
        "namespace": namespace,
        "tier": "mid",
        "kind": "observation",
        "agent_id": agent_id,
        "created_at": created_at,
        "signature": sig,
        "on_conflict": on_conflict,
        "why_trace": "cov_ga_mcp_store_mod test write",
        "metadata": {
            "scope": "collective",
            "why_trace": "cov_ga_mcp_store_mod test write"
        }
    })
}

fn call_store(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    handle_store_for_tests(
        conn,
        Path::new(":memory:"),
        params,
        None,
        None,
        None,
        &ResolvedTtl::default(),
        false,
        None,
        None,
    )
}

fn seed_collective_memory(
    conn: &rusqlite::Connection,
    id: &str,
    namespace: &str,
    title: &str,
    owner: &str,
) {
    let now = now_attestable_rfc3339();
    let mem = Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: format!("seeded content for {title}"),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({
            "agent_id": owner,
            "scope": "collective"
        }),
        ..Memory::default()
    };
    ai_memory::db::insert(conn, &mem).expect("seed collective memory");
}

#[test]
fn exact_dup_merge_refuses_non_owner_on_collective_row() {
    let _guard = CALLER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = open_mem_db();
    let ns = "cov-mcp-store-nonowner";
    let title = "Shared Ownership Title";
    seed_collective_memory(&conn, "dup-owner-1", ns, title, "ai:owner-alpha");

    let _caller = AgentIdOverride::set("ai:intruder-beta");
    let params = json!({
        "title": title,
        "content": "intruder overwrite attempt",
        "namespace": ns,
        "tier": "mid",
        "kind": "observation",
        "agent_id": "ai:intruder-beta",
        "on_conflict": "merge",
        "why_trace": "test non-owner merge refusal",
        "metadata": {
            "scope": "collective",
            "why_trace": "test non-owner merge refusal"
        }
    });
    let err = call_store(&conn, &params).expect_err("non-owner exact-dup merge must refuse");
    assert!(
        err.contains(ai_memory::errors::msg::CALLER_DOES_NOT_OWN_MEMORY),
        "expected ownership refusal, got: {err}"
    );
}

#[test]
fn exact_dup_merge_caller_signed_without_session_signer_refuses_reseal() {
    let _guard = CALLER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = open_mem_db();
    let agent = "ai:caller-signed-owner";
    let kp = provision_signed_agent(&conn, agent);
    let ns = "cov-mcp-store-reseal";
    let title = "Signed Merge Reseal Target";
    seed_collective_memory(&conn, "dup-signed-1", ns, title, agent);

    let _caller = AgentIdOverride::set(agent);
    let params = signed_store_params(&kp, agent, ns, title, "updated signed content", "merge");
    let err = call_store(&conn, &params)
        .expect_err("caller-signed merge without session signer must fail closed on reseal");
    assert!(!err.is_empty(), "expected non-empty reseal refusal message");
    // Original content must remain intact (atomic rollback of update + reseal).
    let row = ai_memory::db::get(&conn, "dup-signed-1")
        .expect("read original row")
        .expect("original row still exists");
    assert_eq!(row.content, format!("seeded content for {title}"));
}

#[test]
fn in_write_txn_racing_signed_merge_refuses_non_owner_occupant() {
    let _guard = CALLER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = open_mem_db();
    let agent = "ai:racing-intruder";
    let kp = provision_signed_agent(&conn, agent);
    let ns = "cov-mcp-store-race-nonowner";
    let title = "Raced Non-Owner Slot";

    // Deterministically simulate a concurrent writer landing `(title, ns)`
    // between the pre-quota `find_by_title_namespace` check and `in_write_txn`
    // by inserting the racing occupant when `quotas::check_and_record` writes
    // into `agent_quotas`.
    conn.execute_batch(&format!(
        "CREATE TEMP TRIGGER race_insert_nonowner AFTER INSERT ON agent_quotas \
         WHEN NEW.namespace = '{ns}' \
         BEGIN \
           INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
                                 confidence, source, access_count, created_at, updated_at, metadata) \
           VALUES ('raced-other-1', 'mid', '{ns}', '{title}', 'other owner body', '[]', 2, \
                   1.0, 'test', 0, '2026-06-01T00:00:00.000000+00:00', \
                   '2026-06-01T00:00:00.000000+00:00', \
                   '{{\"agent_id\":\"ai:other-owner\",\"scope\":\"collective\"}}'); \
         END;"
    ))
    .expect("install racing non-owner trigger");

    let _caller = AgentIdOverride::set(agent);
    let params = signed_store_params(&kp, agent, ns, title, "intruder racing content", "merge");
    let err = call_store(&conn, &params)
        .expect_err("in-txn racing signed merge must refuse non-owner occupant");
    assert!(
        err.contains(ai_memory::errors::msg::CALLER_DOES_NOT_OWN_MEMORY),
        "expected ownership refusal on racing occupant, got: {err}"
    );
    let row = ai_memory::db::get(&conn, "raced-other-1")
        .expect("read raced row")
        .expect("raced row must remain");
    assert_eq!(row.content, "other owner body");
}

#[test]
fn in_write_txn_racing_signed_merge_rolls_back_on_reseal_refusal() {
    let _guard = CALLER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = open_mem_db();
    let agent = "ai:racing-owner";
    let kp = provision_signed_agent(&conn, agent);
    let ns = "cov-mcp-store-race-owner";
    let title = "Raced Owned Slot";

    // Same deterministic race window, but the racing occupant is owned by
    // `agent` so the in-txn branch passes the owner gate, executes the
    // why-trace gate + `db::update`, and then refuses + rolls back when
    // `CallerSigned::reseal_merged_row` fails closed without a session signer.
    conn.execute_batch(&format!(
        "CREATE TEMP TRIGGER race_insert_owner AFTER INSERT ON agent_quotas \
         WHEN NEW.namespace = '{ns}' \
         BEGIN \
           INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
                                 confidence, source, access_count, created_at, updated_at, metadata) \
           VALUES ('raced-own-1', 'mid', '{ns}', '{title}', 'original owned body', '[]', 2, \
                   1.0, 'test', 0, '2026-06-01T00:00:00.000000+00:00', \
                   '2026-06-01T00:00:00.000000+00:00', \
                   '{{\"agent_id\":\"{agent}\",\"scope\":\"collective\"}}'); \
         END;"
    ))
    .expect("install racing owner trigger");

    let _caller = AgentIdOverride::set(agent);
    let params = signed_store_params(&kp, agent, ns, title, "new racing content", "merge");
    let err = call_store(&conn, &params)
        .expect_err("in-txn racing signed merge must refuse & roll back when reseal fails");
    assert!(
        !err.is_empty(),
        "expected non-empty reseal refusal on racing owned merge"
    );
    let row = ai_memory::db::get(&conn, "raced-own-1")
        .expect("read raced owned row")
        .expect("raced owned row must remain");
    assert_eq!(row.content, "original owned body");
}

#[test]
fn synthesis_withholds_non_owned_candidates_on_new_store() {
    let _guard = CALLER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = open_mem_db();
    let ns = "cov-mcp-store-synth-filter";
    seed_collective_memory(
        &conn,
        "synth-other-1",
        ns,
        "Architecture decision record for synthesis filter",
        "ai:owner-gamma",
    );

    let _caller = AgentIdOverride::set("ai:writer-delta");
    let params = json!({
        "title": "Architecture decision record for synthesis filter followup",
        "content": "distinct content from writer-delta",
        "namespace": ns,
        "tier": "mid",
        "kind": "observation",
        "agent_id": "ai:writer-delta",
        "on_conflict": "merge",
        "why_trace": "test synthesis candidate filter",
        "metadata": {
            "scope": "collective",
            "why_trace": "test synthesis candidate filter"
        }
    });
    let res = call_store(&conn, &params).expect("new store succeeds while withholding non-owned");
    assert!(res.get("id").and_then(Value::as_str).is_some(), "{res}");
    // Verify the other owner's row was untouched.
    let other = ai_memory::db::get(&conn, "synth-other-1")
        .expect("read other row")
        .expect("other row preserved");
    assert_eq!(
        other.content,
        "seeded content for Architecture decision record for synthesis filter"
    );
}
