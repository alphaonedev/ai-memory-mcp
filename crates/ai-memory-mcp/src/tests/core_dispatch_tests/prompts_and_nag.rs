// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn prompt_definitions_returns_2() {
    let defs = prompt_definitions();
    let prompts = defs["prompts"].as_array().unwrap();
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0]["name"], "recall-first");
    assert_eq!(prompts[1]["name"], "memory-workflow");
}

#[test]
fn prompt_definitions_recall_first_has_arguments() {
    let defs = prompt_definitions();
    let prompts = defs["prompts"].as_array().unwrap();
    let recall_first = &prompts[0];
    let args = recall_first["arguments"].as_array().unwrap();
    assert_eq!(args.len(), 1);
    assert_eq!(args[0]["name"], "namespace");
}

#[test]
fn prompt_content_recall_first() {
    let params = json!({});
    let result = prompt_content("recall-first", &params).unwrap();
    let msgs = result["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 1);
    let text = msgs[0]["content"]["text"].as_str().unwrap();
    assert!(text.contains("RECALL FIRST"));
    assert!(text.contains("TOON"));
    assert!(text.contains("memory_recall"));
    assert!(text.contains("memory_store"));
    assert!(text.contains("DEDUP"));
}

#[test]
fn prompt_content_recall_first_with_namespace() {
    let params = json!({"arguments": {"namespace": "my-project"}});
    let result = prompt_content("recall-first", &params).unwrap();
    let text = result["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(text.contains("my-project"));
}

#[test]
fn prompt_content_memory_workflow() {
    let params = json!({});
    let result = prompt_content("memory-workflow", &params).unwrap();
    let text = result["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(text.contains("STORE"));
    assert!(text.contains("RECALL"));
    assert!(text.contains("SEARCH"));
    assert!(text.contains("CONSOLIDATE"));
    assert!(text.contains("TOON"));
}

#[test]
fn prompt_content_unknown() {
    let params = json!({});
    let result = prompt_content("nonexistent", &params);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("unknown prompt"));
}

#[test]
fn prompt_content_role_is_user() {
    let params = json!({});
    let result = prompt_content("recall-first", &params).unwrap();
    assert_eq!(result["messages"][0]["role"], "user");
}

#[test]
fn ok_response_structure() {
    let resp = ok_response(json!(1), json!({"test": true}));
    assert_eq!(resp.jsonrpc, "2.0");
    assert_eq!(resp.id, json!(1));
    assert!(resp.result.is_some());
    assert!(resp.error.is_none());
}

#[test]
fn err_response_structure() {
    let resp = err_response(json!(1), -32600, "test error".to_string());
    assert_eq!(resp.jsonrpc, "2.0");
    assert!(resp.error.is_some());
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32600);
    assert_eq!(err.message, "test error");
}

// ----- #1389 / #1398 L1 — capture-nag dispatch wiring -----

/// A `None` watcher is a no-op: `observe_capture_nag` returns
/// `NagAction::None` and never touches the audit sink. Guards the
/// "L1 disabled" path that the test helpers + opt-out transports take.
#[test]
fn observe_capture_nag_none_watcher_is_noop() {
    use crate::recover::nag::NagAction;
    let action = observe_capture_nag(None, "s", "memory_recall", Some("c"));
    assert_eq!(action, NagAction::None);
}

/// The dispatch loop honours the watcher: N consecutive non-capture
/// `tools/call`s cross the threshold and emit exactly one
/// `capture_lag` audit event; a `memory_store`-class call resets the
/// streak so a later drift re-arms the WARN. Drives the real
/// `handle_request` path, proving the wiring (not just the watcher).
#[test]
fn dispatch_loop_emits_capture_lag_past_threshold_and_resets_on_write() {
    let _g = crate::audit::sink_test_lock();
    let buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    crate::audit::init_for_test(buf.clone());

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Primary threshold 3, escalation disabled so we isolate the
    // primary tier. `memory_capabilities` is always loaded under the
    // full profile, needs no DB rows, and classifies as `Other`.
    let watcher = crate::recover::nag::CaptureNagWatcher::new(3, 0);
    let session = "sess-1398";
    let client = Some("testclient");

    let cap = make_tools_call("memory_capabilities", json!({}));
    // Two non-capture calls — under threshold, no event yet.
    for _ in 0..2 {
        let resp = invoke_handle_request_with_nag(&conn, &cap, &watcher, session, client);
        assert!(resp.error.is_none());
    }
    assert_eq!(
        count_capture_lag_lines(&buf),
        0,
        "no capture_lag before the threshold is crossed"
    );

    // Third call crosses threshold 3 → exactly one capture_lag event.
    let resp = invoke_handle_request_with_nag(&conn, &cap, &watcher, session, client);
    assert!(resp.error.is_none());
    assert_eq!(
        count_capture_lag_lines(&buf),
        1,
        "primary threshold crossing emits exactly one capture_lag event"
    );

    // Fourth call must NOT re-emit (idempotent per session/tier).
    invoke_handle_request_with_nag(&conn, &cap, &watcher, session, client);
    assert_eq!(
        count_capture_lag_lines(&buf),
        1,
        "no duplicate capture_lag while still in the same warned tier"
    );

    // A write-class capture resets the streak, then a fresh run of
    // non-capture calls re-arms and fires a second, distinct event.
    let store = make_tools_call(
        "memory_store",
        json!({"title": "t", "content": "c", "tier": "short", "agent_id": "ai:testclient"}),
    );
    let store_resp = invoke_handle_request_with_nag(&conn, &store, &watcher, session, client);
    assert!(
        store_resp.error.is_none(),
        "store should succeed: {store_resp:?}"
    );
    for _ in 0..3 {
        invoke_handle_request_with_nag(&conn, &cap, &watcher, session, client);
    }
    assert_eq!(
        count_capture_lag_lines(&buf),
        2,
        "re-armed WARN after a write reset fires a second capture_lag"
    );

    crate::audit::shutdown_for_test();
}

/// The audit chain stays intact across `capture_lag` emissions — the
/// new action is a first-class hash-chained event, not a side-channel.
#[test]
fn capture_lag_events_are_chained() {
    let _g = crate::audit::sink_test_lock();
    let buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    crate::audit::init_for_test(buf.clone());

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let watcher = crate::recover::nag::CaptureNagWatcher::new(1, 2);
    let cap = make_tools_call("memory_capabilities", json!({}));
    // Two calls: first crosses primary (1), second crosses escalation (2).
    invoke_handle_request_with_nag(&conn, &cap, &watcher, "s", Some("c"));
    invoke_handle_request_with_nag(&conn, &cap, &watcher, "s", Some("c"));
    assert_eq!(
        count_capture_lag_lines(&buf),
        2,
        "primary + escalation each emit a capture_lag event"
    );

    let bytes = buf.lock().unwrap().clone();
    let report = crate::audit::verify_chain_from_reader(bytes.as_slice()).unwrap();
    assert!(
        report.first_failure.is_none(),
        "capture_lag emissions must keep the hash chain intact: {:?}",
        report.first_failure
    );

    crate::audit::shutdown_for_test();
}
