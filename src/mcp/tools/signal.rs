// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.0 Pillar 1 (#1709) — `memory_signal_*` MCP stdio tools. Thin
//! wrappers over the `crate::signals` sqlite free-functions that expose the
//! signed-signal coordination substrate to MCP callers. Mirrors the
//! `crate::actions` / `mcp::tools::action` split: the handlers hold a bare
//! `rusqlite::Connection` (not a SAL store), so they call the free-functions
//! directly. `handle_signal_send` additionally takes the dispatch context's
//! `active_keypair` so an outbound signal is Ed25519-signed in place via
//! [`crate::signals::sign_into`] when a signing keypair is available.

#[path = "signal/handlers.rs"]
mod handlers;
#[path = "signal/hooks.rs"]
mod hooks;
#[path = "signal/schema.rs"]
mod schema;

// Preserves the exact `crate::mcp::signal::*` / `crate::mcp::tools::signal::*`
// re-export paths while `mod signal` is private in `src/mcp/mod.rs`.
pub use handlers::{
    handle_signal_ack, handle_signal_ack_with_hooks, handle_signal_inbox, handle_signal_read,
    handle_signal_send, handle_signal_send_with_hooks, handle_signal_thread,
};
pub use hooks::{SignalHookDecision, SignalHooks};
#[allow(unused_imports)]
pub use schema::{
    SignalAckRequest, SignalAckTool, SignalInboxRequest, SignalInboxTool, SignalReadRequest,
    SignalReadTool, SignalSendRequest, SignalSendTool, SignalThreadRequest, SignalThreadTool,
};

#[cfg(test)]
use crate::hooks::events::{SignalAck, SignalDelta};
#[cfg(test)]
use crate::mcp::param_names;
#[cfg(test)]
use crate::mcp::tool_schema::McpTool;
#[cfg(test)]
use serde_json::{Value, json};

#[cfg(test)]
#[path = "signal/tests_schema.rs"]
mod d1_6_1709_tests;

#[cfg(test)]
mod handler_tests {
    use super::*;

    fn fresh() -> rusqlite::Connection {
        crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    /// #3364 — the identity `handle_signal_ack` resolves for THIS process, so
    /// a test can address a signal to its own caller and exercise the ALLOWED
    /// path. Same shape as the `subscribe` handler tests' owner resolution.
    fn caller_id() -> String {
        crate::identity::resolve_agent_id(None, None).expect("resolve test caller identity")
    }

    #[test]
    fn send_read_inbox_ack_roundtrips_over_mcp() {
        let conn = fresh();
        // #3364 — address the signal to THIS caller so the ack at the end of
        // the roundtrip is the ALLOWED (addressee) path.
        let me = caller_id();
        // Send with no keypair → unsigned.
        let sent = handle_signal_send(
            &conn,
            &json!({
                "namespace": "_sig",
                "from_agent": "agent-from",
                "to_agent": me,
                "subject": "hello",
                "body": {"k": "v"},
                "signal_type": "request",
                "correlation_id": "corr-1",
            }),
            None,
        )
        .expect("send ok");
        assert_eq!(sent["attest_level"].as_str(), Some("unsigned"));
        let id = sent[param_names::ID]
            .as_str()
            .expect("id present")
            .to_string();
        assert_eq!(sent["signal"]["signal_type"].as_str(), Some("request"));

        // Read marks it read + reports verify=false (unsigned).
        let read = handle_signal_read(&conn, &json!({ "id": id })).expect("read ok");
        assert_eq!(read["signal"]["subject"].as_str(), Some("hello"));
        assert_eq!(read["verified"].as_bool(), Some(false));
        assert!(
            read["signal"]["read_at"].is_null(),
            "read returns pre-stamp snapshot"
        );
        // A second read confirms the stamp landed on the row.
        let reread = handle_signal_read(&conn, &json!({ "id": id })).expect("read ok");
        assert!(reread["signal"]["read_at"].as_i64().is_some());

        // Inbox for the recipient finds it.
        let inbox = handle_signal_inbox(&conn, &json!({ "namespace": "_sig", "to_agent": me }))
            .expect("inbox ok");
        let arr = inbox["signals"].as_array().expect("signals array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"].as_str(), Some(id.as_str()));

        // Thread groups by correlation id.
        let thread =
            handle_signal_thread(&conn, &json!({ "correlation_id": "corr-1" })).expect("thread ok");
        assert_eq!(thread["signals"].as_array().expect("array").len(), 1);

        // Ack flips once, then is a no-op.
        let acked = handle_signal_ack(&conn, &json!({ "id": id }), None).expect("ack ok");
        assert_eq!(acked["acknowledged"].as_bool(), Some(true));
        let reacked = handle_signal_ack(&conn, &json!({ "id": id }), None).expect("ack ok");
        assert_eq!(reacked["acknowledged"].as_bool(), Some(false));
    }

    /// Minor (A6-13) — an unknown `signal_type` is REJECTED, not coerced to
    /// `notify` (mirrors the #3007 `condition_type` fix).
    #[test]
    fn send_rejects_unknown_signal_type() {
        let conn = fresh();
        let err = handle_signal_send(
            &conn,
            &json!({ "namespace": "_sig", "from_agent": "a", "subject": "s", "signal_type": "bogus" }),
            None,
        )
        .expect_err("unknown signal_type must reject");
        assert!(err.contains("invalid signal_type"), "{err}");
    }

    /// #2996 — the caller-asserted `from_agent` is DISCARDED (mirrors the HTTP
    /// handler): with no keypair the authorship binds to the resolved process
    /// identity, so a co-located agent cannot forge another's authorship, and a
    /// spaces / empty / control-char `from_agent` can never be stored.
    #[test]
    fn send_discards_caller_asserted_from_agent_2996() {
        let conn = fresh();
        let sent = handle_signal_send(
            &conn,
            &json!({ "namespace": "_sig", "from_agent": "ai:IMPERSONATED-VICTIM", "subject": "s" }),
            None,
        )
        .expect("send ok");
        assert_ne!(
            sent["signal"]["from_agent"].as_str(),
            Some("ai:IMPERSONATED-VICTIM"),
            "the caller-asserted from_agent is discarded, never stored"
        );
        assert!(
            sent["signal"]["from_agent"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "authorship is bound to the resolved caller identity"
        );
    }

    /// #3011 — an optional `ttl_secs` sets `signals.expires_at = now + ttl` so
    /// the gc pruner can reap the caller-declared-ephemeral signal.
    #[test]
    fn send_ttl_secs_sets_expires_at_3011() {
        let conn = fresh();
        let sent = handle_signal_send(
            &conn,
            &json!({ "namespace": "_sig", "from_agent": "a", "subject": "s", "ttl_secs": 3600 }),
            None,
        )
        .expect("send ok");
        let expires_at = sent["signal"]["expires_at"]
            .as_i64()
            .expect("expires_at is set from ttl_secs");
        assert!(
            expires_at > chrono::Utc::now().timestamp(),
            "expires_at is in the future"
        );
        // A signal without ttl_secs has no expiry.
        let no_ttl = handle_signal_send(
            &conn,
            &json!({ "namespace": "_sig", "from_agent": "a", "subject": "s" }),
            None,
        )
        .expect("send ok");
        assert!(no_ttl["signal"]["expires_at"].is_null());
    }

    #[test]
    fn read_absent_returns_null_signal() {
        let conn = fresh();
        let got = handle_signal_read(&conn, &json!({ "id": "missing" })).expect("read ok");
        assert!(got["signal"].is_null());
    }

    #[test]
    fn send_with_keypair_self_signs_and_verifies() {
        let conn = fresh();
        let kp = crate::identity::keypair::generate("ai:curator").expect("generate");
        let sent = handle_signal_send(
            &conn,
            &json!({
                "namespace": "_sig",
                "from_agent": "ai:curator",
                "subject": "signed",
            }),
            Some(&kp),
        )
        .expect("send ok");
        assert_eq!(sent["attest_level"].as_str(), Some("self_signed"));
        let id = sent[param_names::ID].as_str().expect("id present");

        // The stored signal verifies.
        let read = handle_signal_read(&conn, &json!({ "id": id })).expect("read ok");
        assert_eq!(read["verified"].as_bool(), Some(true));
    }

    #[test]
    fn send_defaults_signal_type_to_notify() {
        let conn = fresh();
        let sent = handle_signal_send(
            &conn,
            &json!({ "namespace": "_sig", "from_agent": "a", "subject": "s" }),
            None,
        )
        .expect("send ok");
        assert_eq!(sent["signal"]["signal_type"].as_str(), Some("notify"));
        // Broadcast (no to_agent) round-trips with a null recipient.
        assert!(sent["signal"]["to_agent"].is_null());
        assert!(sent["signal"]["created_at"].as_i64().expect("created_at") > 0);
    }

    /// #1714 — a signal send appends a `coordination.signal_send` audit row
    /// to the `signed_events` chain (attributed to the sender), and the
    /// append-only chain still verifies after it. This is the coordination
    /// substrate's first tamper-evident observability record.
    #[test]
    fn send_emits_signed_events_audit_row_1714() {
        let conn = fresh();
        // #2996 — authorship is BOUND to the signing keypair's agent_id, so the
        // audit row is attributed to the bound sender (`ai:alice`), NOT any
        // caller-asserted `from_agent` body value.
        let kp = crate::identity::keypair::generate("ai:alice").expect("generate");
        let sent = handle_signal_send(
            &conn,
            &json!({
                "namespace": "_sig",
                "from_agent": "ai:IMPERSONATED-VICTIM",
                "to_agent": "ai:bob",
                "subject": "coordinate",
            }),
            Some(&kp),
        )
        .expect("send ok");
        assert!(sent[param_names::ID].as_str().is_some());
        assert_eq!(
            sent["signal"]["from_agent"].as_str(),
            Some("ai:alice"),
            "from_agent is bound to the keypair, not the caller-asserted body value"
        );

        // Exactly one coordination.signal_send row, attributed to the sender.
        let (count, agent): (i64, String) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(agent_id), '') FROM signed_events \
                 WHERE event_type = ?1",
                rusqlite::params![crate::coordination_audit::SIGNAL_SEND],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("query audit row");
        assert_eq!(count, 1, "expected one coordination.signal_send audit row");
        assert_eq!(agent, "ai:alice", "audit row attributed to the sender");

        // The append-only chain verifies over the new row.
        let report = crate::signed_events::verify_audit_trail(&conn, None, None).expect("verify");
        assert!(report.chain_intact, "chain must verify; report={report:?}");
        assert!(report.total_events >= 1);
    }

    /// #1722 — a signal ack that actually flips `acknowledged` appends one
    /// `coordination.signal_ack` audit row, and a no-op re-ack appends NO
    /// further row. The append-only chain stays intact across both.
    ///
    /// #3364 — the row is now attributed to the RESOLVED CALLER. Pre-fix it
    /// was attributed to the signal's `to_agent` on the assumption that the
    /// recipient is who acks; nothing enforced that, so the tamper-evident
    /// record named whoever the signal was addressed to, not whoever acked.
    #[test]
    fn ack_emits_signed_events_audit_row_1722() {
        let conn = fresh();
        let me = caller_id();
        let sent = handle_signal_send(
            &conn,
            &json!({
                "namespace": "_sig",
                "from_agent": "ai:alice",
                "to_agent": me,
                "subject": "coordinate",
            }),
            None,
        )
        .expect("send ok");
        let id = sent[param_names::ID]
            .as_str()
            .expect("id present")
            .to_string();

        // First ack flips it → exactly one signal_ack row, attributed to the
        // resolved caller (the agent that actually acked).
        let acked = handle_signal_ack(&conn, &json!({ "id": id }), None).expect("ack ok");
        assert_eq!(acked["acknowledged"].as_bool(), Some(true));

        let (count, agent): (i64, String) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(agent_id), '') FROM signed_events \
                 WHERE event_type = ?1",
                rusqlite::params![crate::coordination_audit::SIGNAL_ACK],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("query audit row");
        assert_eq!(count, 1, "expected one coordination.signal_ack audit row");
        assert_eq!(
            agent, me,
            "#3364: the ack row names the RESOLVED CALLER, not the signal's to_agent"
        );

        // A no-op re-ack writes NO further signal_ack row.
        let reacked = handle_signal_ack(&conn, &json!({ "id": id }), None).expect("ack ok");
        assert_eq!(reacked["acknowledged"].as_bool(), Some(false));
        let count2: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
                rusqlite::params![crate::coordination_audit::SIGNAL_ACK],
                |r| r.get(0),
            )
            .expect("query audit row");
        assert_eq!(count2, 1, "a no-op re-ack must not write another audit row");

        let report = crate::signed_events::verify_audit_trail(&conn, None, None).expect("verify");
        assert!(report.chain_intact, "chain must verify; report={report:?}");
    }

    // ---- #1729 Pillar-1 signal hooks ----------------------------------------

    fn send_params() -> Value {
        json!({
            "namespace": "_sig",
            "from_agent": "agent-from",
            "to_agent": "agent-to",
            "subject": "original-subject",
            "body": {"k": "v"},
            "signal_type": "request",
            "correlation_id": "corr-hook",
        })
    }

    #[test]
    fn pre_signal_send_deny_refuses_the_insert_1729() {
        let conn = fresh();
        let hooks = SignalHooks {
            pre_signal_send: Some(Box::new(|_d: &SignalDelta| SignalHookDecision::Deny {
                reason: "policy: no signals on _sig".to_string(),
                code: 403,
            })),
            post_signal_ack: None,
        };
        let err = handle_signal_send_with_hooks(&conn, &send_params(), None, &hooks)
            .expect_err("Deny must refuse the send");
        assert!(
            err.contains("refused by pre_signal_send hook"),
            "got: {err}"
        );
        // Nothing was persisted.
        let inbox = handle_signal_inbox(
            &conn,
            &json!({ "namespace": "_sig", "to_agent": "agent-to" }),
        )
        .expect("inbox ok");
        assert_eq!(
            inbox["signals"].as_array().expect("array").len(),
            0,
            "a denied signal must not be inserted"
        );
    }

    #[test]
    fn pre_signal_send_askuser_refuses_fail_closed_1729() {
        let conn = fresh();
        let hooks = SignalHooks {
            pre_signal_send: Some(Box::new(|_d: &SignalDelta| SignalHookDecision::AskUser {
                prompt: "approve this signal?".to_string(),
                options: vec!["yes".to_string(), "no".to_string()],
                default: None,
            })),
            post_signal_ack: None,
        };
        let err = handle_signal_send_with_hooks(&conn, &send_params(), None, &hooks)
            .expect_err("AskUser is fail-closed on the sync path");
        assert!(err.contains("pending operator decision"), "got: {err}");
    }

    #[test]
    fn pre_signal_send_modify_rewrites_field_and_persists_1729() {
        let conn = fresh();
        let hooks = SignalHooks {
            pre_signal_send: Some(Box::new(|d: &SignalDelta| {
                // Rewrite the subject; carry every other field through verbatim.
                let mut rewritten = d.clone();
                rewritten.subject = "rewritten-by-hook".to_string();
                SignalHookDecision::Modify(Box::new(rewritten))
            })),
            post_signal_ack: None,
        };
        let sent = handle_signal_send_with_hooks(&conn, &send_params(), None, &hooks)
            .expect("modified send ok");
        assert_eq!(
            sent["signal"]["subject"].as_str(),
            Some("rewritten-by-hook"),
            "the Modify rewrite must be reflected in the returned signal"
        );
        // The rewrite is durable — re-read the stored row.
        let id = sent[param_names::ID].as_str().expect("id").to_string();
        let read = handle_signal_read(&conn, &json!({ "id": id })).expect("read ok");
        assert_eq!(
            read["signal"]["subject"].as_str(),
            Some("rewritten-by-hook"),
            "the Modify rewrite must be persisted, not just echoed"
        );
    }

    #[test]
    fn post_signal_ack_fires_post_commit_1729() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let conn = fresh();
        // Send (no hooks) so there is a signal to ack. #3364 — address it to
        // THIS caller so the ack below takes the ALLOWED (addressee) path.
        let mut params = send_params();
        params[param_names::TO_AGENT] = Value::String(caller_id());
        let sent = handle_signal_send(&conn, &params, None).expect("send ok");
        let id = sent[param_names::ID].as_str().expect("id").to_string();

        let fired = AtomicUsize::new(0);
        let seen_subject = std::sync::Mutex::new(String::new());
        let hooks = SignalHooks {
            pre_signal_send: None,
            post_signal_ack: Some(Box::new(|ack: &SignalAck| {
                fired.fetch_add(1, Ordering::SeqCst);
                *seen_subject.lock().unwrap() = ack.subject.clone();
                assert!(
                    ack.acknowledged_at > 0,
                    "post hook sees the committed ack timestamp"
                );
            })),
        };
        let acked = handle_signal_ack_with_hooks(&conn, &json!({ "id": id }), None, &hooks)
            .expect("ack ok");
        assert_eq!(acked["acknowledged"].as_bool(), Some(true));
        assert_eq!(
            fired.load(Ordering::SeqCst),
            1,
            "post_signal_ack fires once"
        );
        assert_eq!(*seen_subject.lock().unwrap(), "original-subject");

        // A no-op re-ack must NOT fire the post hook again (no state change).
        let reacked = handle_signal_ack_with_hooks(&conn, &json!({ "id": id }), None, &hooks)
            .expect("re-ack ok");
        assert_eq!(reacked["acknowledged"].as_bool(), Some(false));
        assert_eq!(
            fired.load(Ordering::SeqCst),
            1,
            "a no-op re-ack must not re-fire post_signal_ack"
        );
    }

    /// #3171 — schema-REQUIRED `correlation_id` is refused when
    /// missing/blank. Pre-fix an `unwrap_or_default()` read threaded on
    /// `""` and returned an empty `signals` array: a plausible "this
    /// thread has no messages" answer to a question never asked.
    #[test]
    fn signal_thread_refuses_missing_or_blank_correlation_id_3171() {
        let conn = fresh();
        for bad in [
            json!({}),
            json!({ "correlation_id": "" }),
            json!({ "correlation_id": "  " }),
            json!({ "correlation_id": 1 }),
        ] {
            let e = handle_signal_thread(&conn, &bad).expect_err("refused");
            assert_eq!(e, "correlation_id is required", "{bad}");
        }
        // CONTROL: a well-formed call still succeeds.
        let ok = handle_signal_thread(&conn, &json!({ "correlation_id": "corr-x" })).expect("ok");
        assert_eq!(ok["signals"].as_array().expect("array").len(), 0);
    }

    // ---- #3364 signal_ack authorization -----------------------------------

    /// Send one signal addressed to `to_agent`, returning its id.
    fn send_to(conn: &rusqlite::Connection, to_agent: Value) -> String {
        let sent = handle_signal_send(
            conn,
            &json!({
                "namespace": "_ack",
                "from_agent": "ai:sender",
                "to_agent": to_agent,
                "subject": "coordinate",
            }),
            None,
        )
        .expect("send ok");
        sent[param_names::ID]
            .as_str()
            .expect("id present")
            .to_string()
    }

    /// THE regression, DENIED half (#3364). A signal addressed to somebody
    /// else must not be acknowledgeable by this caller.
    ///
    /// Pre-fix `handle_signal_ack` had no authorization at all: it stamped
    /// `acknowledged_at` for anyone who knew the id, and — because the handler
    /// carried no actor — attributed the `coordination.signal_ack` audit row
    /// to the signal's `to_agent`, i.e. the tamper-evident chain NAMED THE
    /// VICTIM as the acknowledger. Since `memory_signal_inbox` is
    /// UNACKED-ONLY (#3171), the wrongful ack also made the message disappear
    /// from its real addressee's inbox.
    ///
    /// Every assertion below FAILS against the unfixed handler: it returned
    /// `Ok({"acknowledged": true})`, wrote the stamp, and wrote an audit row.
    #[test]
    fn ack_refuses_a_caller_that_is_not_the_addressee_3364() {
        let conn = fresh();
        // Deterministic: no resolved caller identity can equal this literal.
        let victim = "ai:alice-not-this-caller";
        let id = send_to(&conn, json!(victim));

        let err = handle_signal_ack(&conn, &json!({ "id": id }), None)
            .expect_err("a non-addressee ack must be REFUSED, not answered");
        assert!(
            err.contains("is not the addressee of this signal"),
            "got: {err}"
        );
        assert!(
            !err.contains(victim),
            "the refusal must not disclose the addressee to a caller that may not ack: {err}"
        );

        // The signal is UNTOUCHED — a refused ack writes nothing.
        let stored = crate::signals::get(&conn, &id)
            .expect("get")
            .expect("row still present");
        assert_eq!(
            stored.acknowledged_at, None,
            "a refused ack must leave acknowledged_at unset"
        );

        // ...and no audit row was appended (no state change to observe).
        let acks: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
                rusqlite::params![crate::coordination_audit::SIGNAL_ACK],
                |r| r.get(0),
            )
            .expect("query audit rows");
        assert_eq!(acks, 0, "a refused ack must not write an audit row");

        // The message is still in its real addressee's (unacked-only) inbox.
        let inbox = handle_signal_inbox(&conn, &json!({ "namespace": "_ack", "to_agent": victim }))
            .expect("inbox ok");
        assert_eq!(
            inbox["signals"].as_array().expect("array").len(),
            1,
            "a refused ack must not hide the message from its addressee"
        );
    }

    /// #3364 — a namespace BROADCAST has no addressee, and `acknowledged_at`
    /// is one column on the row, so one agent acking it would hide it from
    /// every other recipient's unacked-only inbox. Fail closed.
    #[test]
    fn ack_refuses_a_namespace_broadcast_3364() {
        let conn = fresh();
        for to_agent in [Value::Null, json!("   ")] {
            // #4408 — a blank recipient is now REFUSED at send time, so the
            // blank-recipient case seeds the LEGACY row (written before the
            // fix) directly; the ack gate must still refuse to stamp it.
            let id = send_to(&conn, Value::Null);
            if to_agent.is_string() {
                let changed = conn
                    .execute(
                        "UPDATE signals SET to_agent = ?1 WHERE id = ?2",
                        rusqlite::params![to_agent.as_str(), id],
                    )
                    .expect("seed legacy blank recipient");
                assert_eq!(changed, 1, "seeding must update exactly one row");
            }
            let err = handle_signal_ack(&conn, &json!({ "id": id }), None)
                .expect_err("a broadcast ack must be REFUSED");
            assert!(
                err.contains("a namespace broadcast has no addressee"),
                "to_agent={to_agent}: {err}"
            );
            let stored = crate::signals::get(&conn, &id).expect("get").expect("row");
            assert_eq!(stored.acknowledged_at, None);
        }
    }

    /// THE regression, ALLOWED half (#3364). The addressee itself still acks
    /// exactly as before — the gate must not be satisfiable by refusing
    /// everything. Also pins the missing-id refusal and the untouched
    /// absent-row shape.
    #[test]
    fn ack_still_allows_the_addressee_3364() {
        let conn = fresh();
        let me = caller_id();
        let id = send_to(&conn, json!(me));

        let acked = handle_signal_ack(&conn, &json!({ "id": id }), None).expect("addressee ack ok");
        assert_eq!(acked["acknowledged"].as_bool(), Some(true));
        let stored = crate::signals::get(&conn, &id).expect("get").expect("row");
        assert!(stored.acknowledged_at.is_some(), "the stamp landed");

        // A re-ack by the same addressee is still the documented no-op.
        let reacked = handle_signal_ack(&conn, &json!({ "id": id }), None).expect("re-ack ok");
        assert_eq!(reacked["acknowledged"].as_bool(), Some(false));

        // The id must be identified before it can be authorized.
        for bad in [json!({}), json!({ "id": "" }), json!({ "id": 7 })] {
            let e = handle_signal_ack(&conn, &bad, None).expect_err("refused");
            assert_eq!(e, "id is required", "{bad}");
        }

        // An id naming no row is NOT an authorization verdict: reporting one
        // would leak which signal ids exist. Unchanged pre-#3364 shape.
        let absent =
            handle_signal_ack(&conn, &json!({ "id": "sig-nope" }), None).expect("absent is Ok");
        assert_eq!(absent["acknowledged"].as_bool(), Some(false));
    }

    /// #10785 — `memory_signal_inbox` `unread_only` actually excludes read
    /// signals (`read_at IS NOT NULL`) and refuses non-boolean values.
    #[test]
    fn signal_inbox_unread_only_filters_read_signals_10785() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh();
        let me = caller_id();
        let unread_id = send_to(&conn, json!(me));
        let read_id = send_to(&conn, json!(me));

        // Reading marks read_at on read_id.
        let _ = handle_signal_read(&conn, &json!({ "id": read_id })).expect("read ok");

        // Omitted / false returns both unacked signals.
        for params in [
            json!({ "namespace": "_ack", "to_agent": me }),
            json!({ "namespace": "_ack", "to_agent": me, "unread_only": false }),
        ] {
            let inbox = handle_signal_inbox(&conn, &params).expect("inbox ok");
            let ids: Vec<&str> = inbox["signals"]
                .as_array()
                .expect("signals array")
                .iter()
                .filter_map(|s| s["id"].as_str())
                .collect();
            assert_eq!(ids.len(), 2, "params={params}: {ids:?}");
            assert!(ids.contains(&unread_id.as_str()));
            assert!(ids.contains(&read_id.as_str()));
        }

        // unread_only=true excludes the read signal and keeps only the unread one.
        let filtered = handle_signal_inbox(
            &conn,
            &json!({ "namespace": "_ack", "to_agent": me, "unread_only": true }),
        )
        .expect("filtered inbox ok");
        let filtered_ids: Vec<&str> = filtered["signals"]
            .as_array()
            .expect("signals array")
            .iter()
            .filter_map(|s| s["id"].as_str())
            .collect();
        assert_eq!(filtered_ids, vec![unread_id.as_str()]);

        // Non-boolean unread_only fails closed instead of silently becoming false.
        let err = handle_signal_inbox(
            &conn,
            &json!({ "namespace": "_ack", "to_agent": me, "unread_only": "yes" }),
        )
        .expect_err("non-boolean unread_only must be refused");
        assert!(err.contains("unread_only must be a boolean"), "got: {err}");
    }

    /// #10786 — `from_agent` is optional in the schema and always resolved
    /// server-side (keypair agent_id or durable caller identity), never forged.
    #[test]
    fn signal_send_allows_omitted_from_agent_and_resolves_server_side_10786() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = fresh();
        let me = caller_id();

        // Unsigned without from_agent -> bound to resolved caller identity.
        let unsigned = handle_signal_send(
            &conn,
            &json!({ "namespace": "_sig", "subject": "no-from-unsigned" }),
            None,
        )
        .expect("omitting from_agent must succeed");
        assert_eq!(unsigned["signal"]["from_agent"].as_str(), Some(me.as_str()));

        // Signed without from_agent -> bound to signing keypair agent_id.
        let kp = crate::identity::keypair::generate("ai:signer-10786").expect("keypair");
        let signed = handle_signal_send(
            &conn,
            &json!({ "namespace": "_sig", "subject": "no-from-signed" }),
            Some(&kp),
        )
        .expect("omitting from_agent with keypair must succeed");
        assert_eq!(
            signed["signal"]["from_agent"].as_str(),
            Some("ai:signer-10786")
        );
        assert_eq!(signed["attest_level"].as_str(), Some("self_signed"));

        // Forged from_agent with keypair -> discarded, bound to keypair.
        let forged = handle_signal_send(
            &conn,
            &json!({
                "namespace": "_sig",
                "from_agent": "ai:forged-10786",
                "subject": "forged-from"
            }),
            Some(&kp),
        )
        .expect("forged from_agent is discarded");
        assert_eq!(
            forged["signal"]["from_agent"].as_str(),
            Some("ai:signer-10786")
        );
    }

    /// #10800 — `memory_signal_send` schema `required` set matches exactly the
    /// fields the handler refuses when absent (`namespace`, `subject`).
    #[test]
    fn signal_send_schema_required_matches_handler_refusals_10800() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let schema = SignalSendTool::input_schema();
        let mut required: Vec<&str> = schema["required"]
            .as_array()
            .expect("required array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        required.sort_unstable();
        assert_eq!(required, vec!["namespace", "subject"]);

        let conn = fresh();
        // Missing namespace -> refused.
        assert!(
            handle_signal_send(&conn, &json!({ "subject": "hello" }), None).is_err(),
            "missing namespace must be refused"
        );
        // Missing, null, blank, or non-string subject -> refused with fixed error.
        for bad in [
            json!({ "namespace": "_sig" }),
            json!({ "namespace": "_sig", "subject": null }),
            json!({ "namespace": "_sig", "subject": "" }),
            json!({ "namespace": "_sig", "subject": "   " }),
            json!({ "namespace": "_sig", "subject": 123 }),
            json!({ "namespace": "_sig", "subject": true }),
        ] {
            let err = handle_signal_send(&conn, &bad, None)
                .expect_err(&format!("must refuse bad subject: {bad}"));
            assert_eq!(err, "subject is required", "bad={bad}");
        }
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM signals", [], |r| r.get(0))
            .expect("count signals");
        assert_eq!(rows, 0, "refused calls must not persist rows");

        // Control: providing ONLY the schema-required fields succeeds.
        let ok = handle_signal_send(
            &conn,
            &json!({ "namespace": "_sig", "subject": "valid" }),
            None,
        )
        .expect("required fields alone must succeed");
        assert_eq!(ok["signal"]["subject"].as_str(), Some("valid"));
    }
}

#[cfg(test)]
#[path = "signal_4408_tests.rs"]
mod recipient_4408_tests;
