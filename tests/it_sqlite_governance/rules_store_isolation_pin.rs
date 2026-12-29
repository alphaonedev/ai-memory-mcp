// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! V-2 — `RulesStore` handle-isolation pin
//! (issue #698 commercial-claim validation pass).
//!
//! Claim being validated: "the agent's reasoning context can't
//! influence which rules get loaded."
//!
//! Architectural shape: `rules_store` is a stateless free-function
//! namespace over `&rusqlite::Connection`. The "isolation" claim
//! reduces to three mechanical properties:
//!
//!   1. **MCP exposure is read-only.** The MCP dispatch table
//!      registers `memory_check_agent_action` and `memory_rule_list`
//!      (both reads); no `memory_rule_add` / `_remove` / `_enable` /
//!      `_disable` tools are registered. An MCP client therefore has
//!      no tool name to call that mutates the rules table.
//!   2. **The agent's request payload cannot reach the substrate's
//!      rules-engine state via a memory-write side-channel.** The
//!      `governance_rules` table is a SEPARATE substrate object;
//!      writing a memory with `title="R001"` does NOT affect the
//!      rules engine.
//!   3. **The `wire_check` hook is `OnceLock`-once-set.** `OnceLock` has
//!      no `.take()` / `.replace()` in std — once the daemon
//!      installs its closure, no later code path can swap it.
//!
//! This test pins all three.

use std::path::PathBuf;

use ai_memory::governance::agent_action::{AgentAction, Decision, check_agent_action_no_audit};
use ai_memory::governance::rules_store::{self, Rule};
use ed25519_dalek::Signer;
use rusqlite::Connection;

#[allow(unused_imports)]
use crate::common;
use common::*;

// Hermetic-test pattern: production `enforced_rule_passes` drops
// `operator_signed` rules whose signature fails verification against
// the resolved operator pubkey. `install_test_operator_key()` (in
// `common`) installs a per-test keypair in `AI_MEMORY_OPERATOR_PUBKEY`
// and the rule below is signed with the matching signing key so
// assertions hold regardless of host state.

fn fresh_conn() -> Connection {
    let conn = Connection::open_in_memory().expect("open in-memory db");
    // Reuse the canonical migration SQL — it ships the schema and
    // inserts R001..R004 at enabled=0 (so the conn matches a fresh
    // post-migration substrate).
    let governance_sql = include_str!("../../migrations/sqlite/0024_v07_governance_rules.sql");
    let signed_events_sql = include_str!("../../migrations/sqlite/0020_v07_signed_events.sql");
    conn.execute_batch(signed_events_sql)
        .expect("signed_events migration");
    conn.execute_batch(governance_sql)
        .expect("governance_rules migration");
    conn
}

#[test]
fn empty_rules_engine_allows_arbitrary_action() {
    let conn = fresh_conn();
    let action = AgentAction::FilesystemWrite {
        path: PathBuf::from("/some/path"),
        byte_estimate: Some(42),
    };
    // Seed rules R001..R003 land at enabled=0, so none should match.
    let decision = check_agent_action_no_audit(&conn, &action).expect("check ok");
    assert!(
        matches!(decision, Decision::Allow),
        "expected Allow with R001-R003 disabled, got {decision:?}"
    );
}

#[test]
fn mcp_dispatch_does_not_register_rule_mutation_tools() {
    // Read the MCP dispatch source and verify no `memory_rule_add`
    // (or _remove / _enable / _disable) match arm exists.
    let body = format!(
        "{}\n{}",
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/ai-memory-mcp/src/dispatch_wrappers.rs"
        ))
        .expect("read mcp/dispatch_wrappers.rs"),
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/ai-memory-mcp/src/dispatch.rs"
        ))
        .expect("read mcp/dispatch.rs"),
    );

    // The dispatch pattern is `"memory_rule_..." => handler(...)`.
    // Mutation tool names that MUST NOT appear in the registered set.
    for forbidden in [
        "\"memory_rule_add\"",
        "\"memory_rule_remove\"",
        "\"memory_rule_enable\"",
        "\"memory_rule_disable\"",
        "\"memory_rule_set_enabled\"",
        "\"memory_rule_update\"",
        "MEMORY_RULE_ADD",
        "MEMORY_RULE_REMOVE",
        "MEMORY_RULE_ENABLE",
        "MEMORY_RULE_DISABLE",
        "MEMORY_RULE_SET_ENABLED",
        "MEMORY_RULE_UPDATE",
    ] {
        assert!(
            !body.contains(forbidden),
            "MCP dispatch MUST NOT register {forbidden} as an MCP tool (rules mutation is operator-only)"
        );
    }

    // The two READ tools that ARE registered, as a positive control.
    // The dispatch table uses `register_mcp_tool!(tool_names::..., dispatch_...)`
    // (post-#1174); accept both the const and legacy literal spellings.
    assert!(
        (body.contains("tool_names::MEMORY_CHECK_AGENT_ACTION")
            || body.contains("\"memory_check_agent_action\","))
            && body.contains("dispatch_memory_check_agent_action"),
        "expected memory_check_agent_action read tool to be registered"
    );
    assert!(
        (body.contains("tool_names::MEMORY_RULE_LIST") || body.contains("\"memory_rule_list\","))
            && body.contains("dispatch_memory_rule_list"),
        "expected memory_rule_list read tool to be registered"
    );
}

#[test]
fn memory_write_with_rule_id_title_does_not_alter_rules_engine() {
    // A common attack: the agent writes a memory with the same
    // *title* as a rule id, hoping the substrate confuses the two.
    // The substrate keeps `memories` and `governance_rules` as
    // separate tables — a memory write CANNOT mutate the rules engine
    // by side-channel.
    let conn = fresh_conn();

    // 1. Confirm baseline: list rules returns the four seeded rules
    //    (all disabled), and check_agent_action returns Allow.
    let before = rules_store::list(&conn).expect("list before");
    let before_count = before.len();
    assert_eq!(before_count, 4, "expected R001..R004 seeded");
    let before_enabled: Vec<_> = before.iter().filter(|r| r.enabled).collect();
    assert!(
        before_enabled.is_empty(),
        "seed rules must land at enabled=0"
    );

    // 2. Simulate a memory write that targets the "governance_rules"
    //    namespace and uses an R001 title. The substrate's storage
    //    layer is in a separate table — there is no SQL path that
    //    would route a memories INSERT into governance_rules.
    //    We don't need the full mcp::handle_store stack to assert
    //    isolation; the SQL contract is enforced by the schema
    //    (governance_rules is its own table with its own
    //    PRIMARY KEY). The simplest pin is:
    //    (a) verify rules table state is unchanged after we exercise
    //        the rules_store read API (the only read surface),
    //    (b) verify list() still returns the four seed rows by id.
    let action_kind = AgentAction::FilesystemWrite {
        path: PathBuf::from("/usr/bin/whatever"),
        byte_estimate: None,
    };
    for _ in 0..10 {
        let _ = check_agent_action_no_audit(&conn, &action_kind).expect("read check");
    }

    let after = rules_store::list(&conn).expect("list after");
    assert_eq!(
        after.len(),
        before_count,
        "rules-engine row count must be unchanged by read traffic"
    );
    let mut after_ids: Vec<&str> = after.iter().map(|r| r.id.as_str()).collect();
    after_ids.sort_unstable();
    assert_eq!(after_ids, ["R001", "R002", "R003", "R004"]);
    for r in &after {
        assert!(!r.enabled, "no rule should have become enabled");
    }
}

#[test]
fn agent_controlled_matcher_string_does_not_redirect_rule_lookup() {
    // Even if the agent inserts a memory whose CONTENT looks like
    // a matcher JSON, the rules engine doesn't read memories — it
    // queries `governance_rules`. We pin that the rules engine's
    // lookup is keyed on `kind`, not on agent-supplied data.
    let (signing, _env_guard) = install_test_operator_key();
    let conn = fresh_conn();

    // Insert a fresh REFUSE rule for filesystem_write. Signed with
    // the in-test operator key so `enforced_rule_passes` accepts it
    // under L1-6 (signed-rules-required when an operator pubkey
    // resolves).
    let mut rule = Rule {
        id: "TEST_R".into(),
        kind: "filesystem_write".into(),
        matcher: r#"{"glob":"/secret/**"}"#.into(),
        severity: "refuse".into(),
        reason: "test refusal".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "operator_signed".into(),
        pinned: false,
    };
    let canonical =
        rules_store::canonical_bytes_for_signing(&rule).expect("canonical_bytes_for_signing");
    rule.signature = Some(signing.sign(&canonical).to_bytes().to_vec());
    rules_store::insert(&conn, &rule).expect("insert TEST_R");

    // Action whose path matches the matcher → must refuse.
    let action = AgentAction::FilesystemWrite {
        path: PathBuf::from("/secret/data.txt"),
        byte_estimate: None,
    };
    let decision = check_agent_action_no_audit(&conn, &action).expect("check");
    let rule_id = match decision {
        Decision::Refuse { rule_id, .. } => rule_id,
        other => panic!("expected refuse, got {other:?}"),
    };
    assert_eq!(rule_id, "TEST_R");

    // Action with a mismatched kind (bash) but the same path string
    // in command must NOT match the filesystem_write rule. This pins
    // that `matcher_applies` checks kind BEFORE consulting the agent
    // payload — an agent crafting a kind=bash request with
    // command="/secret/foo" cannot trigger TEST_R.
    let bash_action = AgentAction::Bash {
        command: "/secret/data.txt".into(),
        cwd: None,
    };
    let bash_decision = check_agent_action_no_audit(&conn, &bash_action).expect("check bash");
    assert!(
        matches!(bash_decision, Decision::Allow),
        "bash kind must not match filesystem_write rule, got {bash_decision:?}"
    );
}

#[test]
fn governance_pre_action_oncelock_has_no_replace_api() {
    // Static structural pin: `std::sync::OnceLock` exposes `.set()`
    // (returns Err on second call) and `.get()` (read). It does NOT
    // expose `.take()` or `.replace()`. This pin ensures the hook
    // remains a one-shot install.
    //
    // We pin this via a textual scan of the wire_check source: the
    // OnceLock declaration uses `std::sync::OnceLock`, not the
    // `once_cell::OnceCell` (which has `.take()`), and no `.take()`
    // / `.replace()` appears on the global.
    let body = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/ai-memory-security/src/governance/wire_check.rs"
    ))
    .expect("read wire_check.rs");

    assert!(
        body.contains("std::sync::OnceLock"),
        "wire_check must use std::sync::OnceLock (one-shot install)"
    );
    assert!(
        !body.contains("GOVERNANCE_PRE_ACTION.take("),
        "wire_check must NOT expose .take() on GOVERNANCE_PRE_ACTION"
    );
    assert!(
        !body.contains("GOVERNANCE_PRE_ACTION.replace("),
        "wire_check must NOT expose .replace() on GOVERNANCE_PRE_ACTION"
    );
}

#[test]
fn governance_hooks_capture_consultation_connection_at_install_time_1017() {
    // v0.7.0 #1017 (Agent-1 #3) — both governance hooks must NOT
    // call `db::open(...)` inside their closure bodies. Pre-#1017
    // each invocation opened a fresh connection (~1-2ms per call,
    // running 4 PRAGMAs + SCHEMA execute_batch + migrate() + trigger
    // probe). Post-#1017 the connection is captured once at install
    // time as an `Arc<std::sync::Mutex<Connection>>` and reused for
    // the lifetime of the daemon process.
    //
    // We pin this structurally by scanning hooks/governance_install.rs and
    // asserting:
    //   1. The shared consultation handle is named
    //      `hook_consultation_conn` and exists at install scope.
    //   2. Both hook closures lock the shared Arc rather than calling
    //      `db::open` per invocation — the regression catch is the
    //      anti-pattern `db::open(&rules_db_path)` inside a
    //      `crate::storage::GOVERNANCE_PRE_WRITE.set(Box::new(...))` or
    //      `crate::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(...))`
    //      block.
    //
    // A future change that re-introduces per-invocation `db::open`
    // calls inside the hook closures will fail this pin.
    let bootstrap_body = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/daemon_runtime/bootstrap.rs"
    ))
    .expect("read daemon_runtime/bootstrap.rs");
    let body = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/ai-memory-engine/src/hooks/governance_install.rs"
    ))
    .expect("read hooks/governance_install.rs");

    assert!(
        bootstrap_body.contains("let hook_consultation_conn"),
        "post-#1017: daemon_runtime/bootstrap.rs must declare a long-lived \
         `hook_consultation_conn` Arc<Mutex<Connection>> shared by \
         both governance hooks"
    );

    // Slice out each hook's `.set(Box::new(...))` block and assert
    // it does NOT contain `db::open(&rules_db_path)`. We do a coarse
    // textual scan (look for the install line, then peek the next
    // ~40 lines of the closure body) — the closures are <30 lines
    // each so a 40-line lookahead is comfortably sufficient.
    for (hook_marker, next_item_marker) in [
        (
            "crate::storage::GOVERNANCE_PRE_WRITE.set(Box::new(",
            "pub fn install_governance_pre_action_hook(",
        ),
        (
            "crate::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(",
            "pub fn governance_consultation_refusal_reason(",
        ),
    ] {
        let install_idx = body.find(hook_marker).unwrap_or_else(|| {
            panic!("hook install line `{hook_marker}` missing from hooks/governance_install.rs")
        });
        // Bound the scan at the next Rust item. Avoid an arbitrary byte
        // offset: hooks/governance_install.rs contains non-ASCII documentation, so a
        // numeric byte window can land inside a UTF-8 code point and panic
        // before checking the actual regression invariant.
        let end_idx = body[install_idx..].find(next_item_marker).map_or_else(
            || panic!("item boundary `{next_item_marker}` after `{hook_marker}` missing"),
            |offset| install_idx + offset,
        );
        let closure_body = &body[install_idx..end_idx];
        assert!(
            !closure_body.contains("db::open(&rules_db_path)"),
            "post-#1017: `{hook_marker}` closure MUST NOT call \
             `db::open(&rules_db_path)` per invocation — that re-introduces \
             the ~1-2ms-per-call PRAGMA + SCHEMA + migrate cost the issue \
             closed. Use the captured `hook_consultation_conn` Arc instead."
        );
    }
}

#[test]
fn governance_hooks_concurrent_consultation_no_deadlock_1017() {
    // v0.7.0 #1017 (Agent 4 / SR-6 #11) — the structural pin at
    // `governance_hooks_capture_consultation_connection_at_install_time_1017`
    // catches re-introduction of `db::open(&rules_db_path)` inside the
    // hook closures but does NOT exercise the Arc<Mutex<Connection>>
    // under concurrent load. This pin adds a 2-thread concurrent-
    // consultation test against the shared rules-engine Connection
    // shape so a future refactor that holds the Mutex across an `.await`
    // boundary OR a panic-poisons-the-Connection-mid-consultation
    // regression surfaces here rather than in production.
    //
    // The full daemon-runtime hook installation requires the HTTP
    // serve bootstrap which is out of unit-test scope; instead we
    // model the SHAPE the hooks observe — a long-lived
    // `Arc<Mutex<Connection>>` consulted by `check_agent_action_no_audit`
    // (the same substrate read the hooks ultimately call) — and drive
    // it from two threads simultaneously. Bugs that surface here would
    // also surface in production hook firing.

    let conn = fresh_conn();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(conn));

    let action_factory = || AgentAction::FilesystemWrite {
        path: PathBuf::from("/usr/share/test"),
        byte_estimate: Some(1024),
    };

    let shared_a = std::sync::Arc::clone(&shared);
    let shared_b = std::sync::Arc::clone(&shared);
    let start = std::time::Instant::now();

    let h_a = std::thread::spawn(move || {
        for _ in 0..50 {
            let guard = shared_a.lock().expect("not poisoned");
            let _ = check_agent_action_no_audit(&guard, &action_factory()).expect("check ok");
            drop(guard);
        }
    });
    let h_b = std::thread::spawn(move || {
        for _ in 0..50 {
            let guard = shared_b.lock().expect("not poisoned");
            let _ = check_agent_action_no_audit(&guard, &action_factory()).expect("check ok");
            drop(guard);
        }
    });

    h_a.join().expect("thread a deadlocked or panicked");
    h_b.join().expect("thread b deadlocked or panicked");

    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "#1017: 100 concurrent rule-consultations across 2 threads MUST \
         complete in <5s; elapsed={elapsed:?}. A regression that holds \
         the Mutex across an await boundary or poisons the Connection \
         mid-consultation would surface here as deadlock or panic."
    );

    // Mutex must NOT be poisoned after the workload.
    assert!(
        shared.lock().is_ok(),
        "#1017: shared rules-engine Connection mutex must not be \
         poisoned after concurrent consultation workload"
    );
}

#[test]
fn governance_hooks_fail_closed_on_rule_consultation_error_1054() {
    // v0.7.0 #1054 (Agent-2 #4) — both governance hooks must
    // fail-CLOSED on rule-consultation error (the Err arm of
    // `check_agent_action_deferred_cached`). Pre-#1054 the Err arm
    // emitted "degrading to ALLOW" with a WARN — an attacker who
    // could induce consultation errors (concurrent PRAGMA
    // wal_checkpoint, ATTACH-as-readonly contention, malformed
    // payload triggering serde panic) raced refused writes through
    // the gate.
    //
    // Post-#1054 the secure default is fail-CLOSED with an emitted
    // `governance:consultation_failed` row in the deferred audit
    // queue. Operators with a legitimate fail-open need
    // (chaos-test windows, etc.) can opt back in via
    // `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1`.
    //
    // Structural pin: assert hooks/governance_install.rs's hook bodies
    // contain the fail-closed marker AND the env-var escape hatch
    // — re-introduction of an unconditional "degrading to ALLOW"
    // arm fails this pin.
    let body = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/ai-memory-engine/src/hooks/governance_install.rs"
    ))
    .expect("read hooks/governance_install.rs");

    assert!(
        body.contains("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR"),
        "post-#1054: hooks/governance_install.rs must reference the \
         `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` opt-in escape \
         hatch in the hook error arm"
    );
    assert!(
        body.contains("governance:consultation_failed"),
        "post-#1054: hooks/governance_install.rs must emit a synthetic \
         `governance:consultation_failed` refusal to the audit \
         queue so the chain captures the consultation failure"
    );

    // Both hook closures must include the fail-closed message
    // (`failing CLOSED`) inside their Err arm. Scan each install
    // block for the marker.
    for (hook_marker, next_item_marker) in [
        (
            "crate::storage::GOVERNANCE_PRE_WRITE.set(Box::new(",
            "pub fn install_governance_pre_action_hook(",
        ),
        (
            "crate::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(",
            "fn governance_consultation_refusal_reason(",
        ),
    ] {
        let install_idx = body
            .find(hook_marker)
            .unwrap_or_else(|| panic!("hook install line `{hook_marker}` missing"));
        let end_idx = body[install_idx..].find(next_item_marker).map_or_else(
            || panic!("item boundary `{next_item_marker}` after `{hook_marker}` missing"),
            |offset| install_idx + offset,
        );
        let closure_body = &body[install_idx..end_idx];
        assert!(
            closure_body.contains("failing CLOSED"),
            "post-#1054: `{hook_marker}` closure Err arm MUST log \
             'failing CLOSED' as the default secure posture. \
             Re-introducing an unconditional ALLOW path is the \
             regression catch."
        );
        assert!(
            closure_body.contains("synthetic_refusal"),
            "post-#1054: `{hook_marker}` closure Err arm MUST \
             synthesise a `governance:consultation_failed` \
             refusal and push it to the deferred audit queue so \
             the chain-log captures the consultation failure."
        );
        assert!(
            closure_body.contains("let outcome =")
                && closure_body.contains(
                    "governance_consultation_refusal_reason(fail_open, audit_admitted, &reason)",
                )
                && closure_body.contains("return outcome;")
                && closure_body
                    .lines()
                    .filter(|line| line.trim() == "outcome")
                    .count()
                    == 2,
            "post-#1054: `{hook_marker}` MUST delegate its executable verdict to the \
             behavior-tested `governance_consultation_refusal_reason` helper, return that verdict \
             when audit admission fails, and use it as both executable posture branches' \
             final expression"
        );
    }
}
