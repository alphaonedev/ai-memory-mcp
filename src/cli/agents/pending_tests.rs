// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Registration, list, and `ai-memory pending` CLI tests.

#![allow(clippy::bool_assert_comparison)]
use super::manage_tests::seed_memory_local;
use super::*;
use crate::cli::test_utils::TestEnv;
use crate::db;

#[test]
fn test_agents_list_empty() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::List),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("no registered agents"));
}

#[test]
fn test_agents_list_empty_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::List),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 0);
}

#[test]
fn test_agents_register_happy_path() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: "agent-1".to_string(),
            agent_type: "human".to_string(),
            capabilities: "alpha,beta".to_string(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("registered agent-1"));
}

#[test]
fn test_agents_register_then_list() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let reg = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: "agent-2".to_string(),
            agent_type: "system".to_string(),
            capabilities: String::new(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, reg, false, &mut out).unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    let list = AgentsArgs {
        action: Some(AgentsAction::List),
    };
    {
        let mut out = env.output();
        run_agents(&db, list, false, &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("agent-2"));
    assert!(s.contains("type=system"));
}

#[test]
fn test_agents_register_invalid_agent_id() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: String::new(), // empty -> validation error
            agent_type: "human".to_string(),
            capabilities: String::new(),
        }),
    };
    let mut out = env.output();
    let res = run_agents(&db, args, false, &mut out);
    assert!(res.is_err());
}

#[test]
fn test_agents_default_action_is_list() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs { action: None };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("no registered agents"));
}

#[test]
fn test_pending_list_empty() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = PendingArgs {
        action: PendingAction::List {
            status: None,
            limit: 100,
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, false, Some("test-agent"), &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("no pending actions"));
}

#[test]
fn test_pending_list_empty_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = PendingArgs {
        action: PendingAction::List {
            status: Some("pending".to_string()),
            limit: 100,
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 0);
}

// ---------- E1 coverage uplift: register-json + pending-with-items
// + approve happy + reject happy + consensus pending. The
// `process::exit` branches (Approve::Rejected, Reject not-found) stay
// uncovered intentionally — they call `std::process::exit(1)` which
// would terminate the test process.

#[test]
fn test_agents_register_json_output() {
    // Covers the `if json_out` arm inside Register (lines 112-123)
    // which is not exercised by `test_agents_register_happy_path`.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: "agent-json".to_string(),
            agent_type: "human".to_string(),
            capabilities: "x,y,z".to_string(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["registered"].as_bool().unwrap(), true);
    assert_eq!(v["agent_id"].as_str().unwrap(), "agent-json");
    assert_eq!(v["agent_type"].as_str().unwrap(), "human");
    // Capabilities round-trip as a JSON array of length 3.
    assert_eq!(v["capabilities"].as_array().unwrap().len(), 3);
}

#[test]
fn test_agents_register_empty_caps_human_text_dash() {
    // Hits the `if caps.is_empty()` true branch in the text-output
    // path (line 128 → "-").
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: "agent-no-caps".to_string(),
            agent_type: "system".to_string(),
            capabilities: String::new(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, args, false, &mut out).unwrap();
    }
    // The "-" sentinel appears when capabilities is empty.
    assert!(env.stdout_str().contains("capabilities=-"));
}

#[test]
fn test_agents_list_with_registered_agent_text_includes_caps() {
    // Drives the for-loop body (lines 82-94) — including the
    // `caps.is_empty() == false` branch where capabilities are
    // printed `[a,b]`.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let reg = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: "agent-with-caps".to_string(),
            agent_type: "ai:claude-opus-4.7".to_string(),
            capabilities: "alpha,beta".to_string(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, reg, false, &mut out).unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    let list = AgentsArgs {
        action: Some(AgentsAction::List),
    };
    {
        let mut out = env.output();
        run_agents(&db, list, false, &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("agent-with-caps"));
    assert!(s.contains("type=ai:claude-opus-4.7"));
    assert!(s.contains("[alpha,beta]"));
    assert!(s.contains("1 registered agents"));
}

#[test]
fn test_agents_list_json_with_items() {
    // Drives the JSON branch of list when there *are* agents
    // (lines 73-78) with a non-empty agents array.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let reg = AgentsArgs {
        action: Some(AgentsAction::Register {
            agent_id: "agent-jsonlist".to_string(),
            agent_type: "human".to_string(),
            capabilities: String::new(),
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, reg, false, &mut out).unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    let list = AgentsArgs {
        action: Some(AgentsAction::List),
    };
    {
        let mut out = env.output();
        run_agents(&db, list, true, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 1);
    assert_eq!(
        v["agents"][0]["agent_id"].as_str().unwrap(),
        "agent-jsonlist"
    );
}

// ---- Pending list-with-items + decision paths -----------------

/// Seed one `pending_actions` row directly via SQL. The CLI's
/// `Approve` arm reads & writes through `db::*` helpers which
/// validate this shape.
fn seed_pending_action(
    db_path: &std::path::Path,
    id: &str,
    ns: &str,
    action_type: &str,
    requested_by: &str,
) {
    use rusqlite::params;
    let conn = db::open(db_path).expect("db::open");
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO pending_actions \
         (id, action_type, namespace, payload, requested_by, requested_at, status) \
         VALUES (?1, ?2, ?3, '{}', ?4, ?5, 'pending')",
        params![id, action_type, ns, requested_by, now],
    )
    .expect("insert pending_actions");
}

#[test]
fn test_pending_list_text_with_items() {
    // Hits the for-loop body (lines 161-171) + count footer (line 173).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_pending_action(&db, "pa-1", "ns-x", "store", "test-agent");
    seed_pending_action(&db, "pa-2", "ns-y", "delete", "test-agent");
    let args = PendingArgs {
        action: PendingAction::List {
            status: None,
            limit: 100,
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, false, Some("test-agent"), &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("pa-1") || s.contains("pa-2"));
    assert!(s.contains("pending action"));
}

#[test]
fn test_pending_list_json_with_items() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_pending_action(&db, "pa-json-1", "ns-x", "store", "test-agent");
    let args = PendingArgs {
        action: PendingAction::List {
            status: None,
            limit: 100,
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 1);
    assert!(v["pending"].is_array());
}

/// Seed a `delete`-shaped pending action whose memory_id is a real,
/// existing memory. `execute_pending_action`'s delete arm reads
/// `pa.memory_id` (the dedicated column, not the payload) and calls
/// `db::delete`. With a valid target row, execution succeeds and the
/// CLI's Approved arm reaches the "approved + executed" branch.
fn seed_delete_pending(db_path: &std::path::Path, pa_id: &str, ns: &str) -> String {
    use rusqlite::params;
    let target = seed_memory_local(db_path, ns, &format!("t-{pa_id}"), "c");
    let conn = db::open(db_path).expect("db::open");
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO pending_actions \
         (id, action_type, memory_id, namespace, payload, requested_by, requested_at, status) \
         VALUES (?1, 'delete', ?2, ?3, '{}', 'test-agent', ?4, 'pending')",
        params![pa_id, target, ns, now],
    )
    .expect("seed pending");
    target
}

/// Seed an escalation-routed (`requires_signed_approval`) STORE pending, as
/// the L1-6 producer would, into the CLI's sqlite DB. Returns the pending id.
fn seed_escalated_store_pending_cli(db_path: &std::path::Path, ns: &str, content: &str) -> String {
    let conn = db::open(db_path).expect("db::open");
    let mem = crate::models::Memory {
        namespace: ns.to_string(),
        title: "cli-esc".to_string(),
        content: content.to_string(),
        metadata: serde_json::json!({ "agent_id": "ai:worker" }),
        ..crate::models::Memory::default()
    };
    crate::storage::escalation_deferral::route_escalation_to_approval_gate(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        "ai:worker",
        &serde_json::to_value(&mem).expect("memory to value"),
        "cli-esc-rule",
        "escalated for signed approval (cli test)",
    )
    .expect("route escalation")
}

/// #2991/#2355 — the CLI approve funnel enforces the R40 gate: an
/// escalation-routed pending is REFUSED without a signed quorum (fail-closed
/// nonzero exit) and NOT executed. Env-independent: with no key enrolled the
/// verdict is `NoEnrolledApprovers`, with a concurrent test's key it is
/// `NoSignatures` — either way `Refused`.
#[test]
fn cli_approve_refuses_escalated_pending_without_signatures() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let pid = seed_escalated_store_pending_cli(&db, "cli-esc-ns", "cli-body");
    let args = PendingArgs {
        action: PendingAction::Approve {
            id: pid.clone(),
            approvals: Vec::new(),
        },
    };
    let res = {
        let mut out = env.output();
        run_pending(&db, args, false, Some("test-agent"), &mut out)
    };
    assert!(
        res.is_err(),
        "an escalated pending must be REFUSED on the CLI without a signed quorum"
    );
    assert!(
        res.unwrap_err().to_string().contains("signed approval"),
        "the CLI refusal must name the signed-approval gate"
    );
    // The row must NOT have transitioned or executed.
    let conn = db::open(&db).expect("reopen");
    let row = db::get_pending_action(&conn, &pid)
        .expect("get_pending_action")
        .expect("row exists");
    assert_eq!(
        row.status, "pending",
        "a refused approve must not transition the row"
    );
}

/// #2991/#2355 — the CLI approve funnel ADMITS an escalation-routed pending
/// once an m-of-n signed quorum is presented (approve + execute). Env-
/// isolated: enrolls an approver key.
#[test]
fn cli_approve_admits_escalated_pending_with_met_quorum() {
    if crate::config::run_env_isolated_child_or_spawn(
        "cli::agents::pending_tests::cli_approve_admits_escalated_pending_with_met_quorum",
    ) {
        return;
    }
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let sk = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
    let pk_b64 = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
    unsafe {
        std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY");
        std::env::set_var(crate::approvals::signed::APPROVER_PUBKEYS_ENV, &pk_b64);
    }
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let pid = seed_escalated_store_pending_cli(&db, "cli-esc-ns2", "cli-body-2");
    let msg =
        crate::approvals::signed::approval_signing_bytes(&pid, crate::approvals::Decision::Approve);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sk.sign(&msg).to_bytes());
    let args = PendingArgs {
        action: PendingAction::Approve {
            id: pid.clone(),
            approvals: vec![format!("{pk_b64}:{sig_b64}")],
        },
    };
    let res = {
        let mut out = env.output();
        run_pending(&db, args, false, Some("test-agent"), &mut out)
    };
    assert!(res.is_ok(), "a met signed quorum must approve on the CLI");
    assert!(
        env.stdout_str().contains("approved + executed"),
        "stdout must confirm approve+execute: {}",
        env.stdout_str()
    );
    let conn = db::open(&db).expect("reopen");
    let row = db::get_pending_action(&conn, &pid)
        .expect("get_pending_action")
        .expect("row exists");
    assert_eq!(
        row.status, "approved",
        "the row must transition to approved"
    );
    unsafe {
        std::env::remove_var(crate::approvals::signed::APPROVER_PUBKEYS_ENV);
    }
}

#[test]
fn test_pending_approve_happy_text() {
    // Default namespace policy (no governance row) → approver = Human →
    // `approve_with_approver_type` writes `Approved` and the CLI's
    // Approved arm calls `execute_pending_action`. With action_type=delete
    // and a valid memory_id, the delete arm succeeds and we hit the
    // "approved + executed" line.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_delete_pending(&db, "pa-approve-1", "ns-app");
    let args = PendingArgs {
        action: PendingAction::Approve {
            id: "pa-approve-1".to_string(),
            approvals: Vec::new(),
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, false, Some("test-agent"), &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(
        s.contains("approved + executed: pa-approve-1"),
        "expected approved+executed line, got: {s}"
    );
}

#[test]
fn test_pending_approve_happy_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_delete_pending(&db, "pa-approve-json", "ns-app2");
    let args = PendingArgs {
        action: PendingAction::Approve {
            id: "pa-approve-json".to_string(),
            approvals: Vec::new(),
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["approved"].as_bool().unwrap(), true);
    assert_eq!(v["id"].as_str().unwrap(), "pa-approve-json");
    assert_eq!(v["decided_by"].as_str().unwrap(), "test-agent");
}

#[test]
fn test_pending_reject_happy_text() {
    // Happy `Reject` text path (lines 226-245).
    // #3448 — this is ALSO the pin for "the single-operator trust-all
    // default is unchanged": the approver gate is armed by
    // `AI_MEMORY_AGENT_ID`, so the #1874 unset guard both asserts the
    // unarmed posture and stops a sibling test's leaked value from arming
    // it (the decider here IS the requester).
    let _envg = crate::identity::agent_id_env_unset_guard();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_pending_action(&db, "pa-reject-1", "ns-r", "store", "test-agent");
    let args = PendingArgs {
        action: PendingAction::Reject {
            id: "pa-reject-1".to_string(),
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, false, Some("test-agent"), &mut out).unwrap();
    }
    assert!(env.stdout_str().contains("rejected: pa-reject-1"));
}

#[test]
fn test_pending_reject_happy_json() {
    // #3448 — see the sibling text test: unarmed single-operator posture.
    let _envg = crate::identity::agent_id_env_unset_guard();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_pending_action(&db, "pa-reject-j", "ns-r", "store", "test-agent");
    let args = PendingArgs {
        action: PendingAction::Reject {
            id: "pa-reject-j".to_string(),
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, true, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["rejected"].as_bool().unwrap(), true);
    assert_eq!(v["id"].as_str().unwrap(), "pa-reject-j");
    assert_eq!(v["decided_by"].as_str().unwrap(), "test-agent");
}

/// Install a Consensus(2) governance policy on `namespace`. The
/// policy lives inside a "standard" memory's metadata; we seed the
/// memory then point `namespace_meta` at it.
fn install_consensus_policy(db_path: &std::path::Path, namespace: &str, quorum: u32) {
    let conn = db::open(db_path).expect("db::open");
    let policy = serde_json::json!({
        "write": "approve",
        "promote": "any",
        "delete": "owner",
        "approver": {"consensus": quorum},
        "inherit": true,
    });
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = crate::models::default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String("test-agent".to_string()),
        );
        obj.insert("governance".to_string(), policy);
    }
    let mem = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: crate::models::Tier::Long,
        namespace: namespace.to_string(),
        title: format!("standard:{namespace}"),
        content: "policy standard".to_string(),
        tags: vec![],
        priority: 9,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let id = db::insert(&conn, &mem).expect("db::insert standard");
    db::set_namespace_standard(&conn, namespace, &id, None).expect("set_namespace_standard");
}

#[test]
fn test_pending_approve_consensus_pending_branch() {
    // Drives the `ApproveOutcome::Pending { votes, quorum }` arm
    // (lines 199-219). Path:
    //   1. Register two agents so they qualify as consensus voters.
    //   2. Set a namespace standard whose policy demands Consensus(2).
    //   3. Seed a pending action under that namespace.
    //   4. Have agent A approve — quorum not met → Pending response.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();

    // Step 1: register voters.
    for who in ["voter-a", "voter-b"] {
        let reg = AgentsArgs {
            action: Some(AgentsAction::Register {
                agent_id: who.to_string(),
                agent_type: "human".to_string(),
                capabilities: String::new(),
            }),
        };
        let mut out = env.output();
        run_agents(&db, reg, false, &mut out).expect("register voter");
    }
    env.stdout.clear();

    // Step 2: install a Consensus(2) policy via the standard
    // memory + namespace_meta path.
    install_consensus_policy(&db, "ns-cons", 2);

    // Step 3: seed a pending action.
    seed_pending_action(&db, "pa-cons-1", "ns-cons", "store", "voter-a");

    // Step 4: voter-a approves.
    let args = PendingArgs {
        action: PendingAction::Approve {
            id: "pa-cons-1".to_string(),
            approvals: Vec::new(),
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, false, Some("voter-a"), &mut out).expect("approve voter-a");
    }
    // Text branch — "approval recorded".
    assert!(
        env.stdout_str().contains("approval recorded: pa-cons-1"),
        "expected `approval recorded` text, got: {}",
        env.stdout_str()
    );
}

#[test]
fn test_pending_approve_consensus_pending_json() {
    // JSON variant of the same path (lines 200-212).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    for who in ["voter-a", "voter-b"] {
        let reg = AgentsArgs {
            action: Some(AgentsAction::Register {
                agent_id: who.to_string(),
                agent_type: "human".to_string(),
                capabilities: String::new(),
            }),
        };
        let mut out = env.output();
        run_agents(&db, reg, false, &mut out).expect("register voter");
    }
    env.stdout.clear();
    install_consensus_policy(&db, "ns-cons-j", 2);
    seed_pending_action(&db, "pa-cons-j", "ns-cons-j", "store", "voter-a");
    let args = PendingArgs {
        action: PendingAction::Approve {
            id: "pa-cons-j".to_string(),
            approvals: Vec::new(),
        },
    };
    {
        let mut out = env.output();
        run_pending(&db, args, true, Some("voter-a"), &mut out).expect("approve voter-a");
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["approved"].as_bool().unwrap(), false);
    assert_eq!(v["status"].as_str().unwrap(), "pending");
    assert_eq!(v["quorum"].as_u64().unwrap(), 2);
}

#[test]
fn test_pending_reject_invalid_id_validation_error() {
    // validate_id rejects an obviously-invalid id (empty / contains
    // disallowed chars). The CLI returns the error via `?`.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = PendingArgs {
        action: PendingAction::Reject { id: String::new() },
    };
    let mut out = env.output();
    let res = run_pending(&db, args, false, Some("test-agent"), &mut out);
    assert!(res.is_err());
}

#[test]
fn test_pending_approve_invalid_id_validation_error() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = PendingArgs {
        action: PendingAction::Approve {
            id: String::new(),
            approvals: Vec::new(),
        },
    };
    let mut out = env.output();
    let res = run_pending(&db, args, false, Some("test-agent"), &mut out);
    assert!(res.is_err());
}

// ---- #626 Layer-3 (C5): bind-key / revoke-key CLI commands -----
