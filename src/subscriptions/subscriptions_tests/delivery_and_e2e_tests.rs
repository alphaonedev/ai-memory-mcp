// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::subscriptions::{open_test_conn, send};

#[tokio::test(flavor = "multi_thread")]
async fn send_returns_true_on_2xx() {
    // K6: receivers MUST return a JSON ack body — the AckEcho reply
    // echoes the request's correlation_id header so the
    // ack-correlation-id check in `send` passes. #3705: TLS receiver.
    let receiver = spawn_tls_receiver(Reply::AckEcho).await;
    let url = receiver.hook_url();
    let corr = uuid::Uuid::now_v7().to_string();
    let res = tokio::task::spawn_blocking(move || {
        send(
            &url,
            "{\"event\":\"x\"}",
            "1700000000",
            Some("deadbeef"),
            &corr,
        )
    })
    .await
    .unwrap();
    assert!(res.is_ok(), "2xx + matching ack must succeed: {res:?}");
    assert_eq!(
        receiver.received().len(),
        1,
        "exactly one POST reached the hook"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn send_returns_false_on_5xx() {
    let receiver = spawn_tls_receiver(Reply::Status(500)).await;
    let url = receiver.hook_url();
    let corr = uuid::Uuid::now_v7().to_string();
    let res = tokio::task::spawn_blocking(move || {
        send(&url, "{\"event\":\"x\"}", "1700000000", None, &corr)
    })
    .await
    .unwrap();
    assert!(res.is_err(), "5xx must return Err (no retry inside send)");
    assert_eq!(
        receiver.received().len(),
        1,
        "the 5xx must come from the receiver, not from a refused URL (#3705)"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn send_returns_false_on_4xx() {
    let receiver = spawn_tls_receiver(Reply::Status(404)).await;
    let url = receiver.hook_url();
    let corr = uuid::Uuid::now_v7().to_string();
    let res = tokio::task::spawn_blocking(move || send(&url, "{}", "1700000000", None, &corr))
        .await
        .unwrap();
    assert!(res.is_err(), "4xx must return Err");
    assert_eq!(
        receiver.received().len(),
        1,
        "the 4xx must come from the receiver, not from a refused URL (#3705)"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn send_does_not_follow_redirect_ssrf_pin_bypass() {
    // SR-W3 (HIGH) regression. The webhook client pins reqwest's
    // DNS to the SSRF-validated address set of the *original* host.
    // A malicious endpoint could return a 3xx whose Location points
    // at an internal address the guard never cleared; reqwest's
    // default redirect policy would follow it and re-resolve DNS for
    // the new host, bypassing the pin. With redirects disabled the
    // 3xx is surfaced as a non-success status and the dispatch fails
    // safely. We assert BOTH that send returns Err AND that the
    // redirect target was never requested.
    // The hook returns a redirect to a path that, if followed, the
    // receiver would happily answer (it records and answers EVERY
    // path) — proving the failure is the un-followed redirect, not a
    // missing target.
    let receiver = spawn_tls_receiver(Reply::Redirect("/internal-rebind-target")).await;
    let url = receiver.hook_url();
    let corr = uuid::Uuid::now_v7().to_string();
    let res = tokio::task::spawn_blocking(move || send(&url, "{}", "1700000000", None, &corr))
        .await
        .unwrap();
    assert!(
        res.is_err(),
        "redirect must not be followed; 3xx surfaces as a failed dispatch: {res:?}"
    );
    // Exactly one request — the hook itself — and never the redirect
    // target; a clear failure message if reqwest ever regains
    // redirect-following behavior.
    let received = receiver.received();
    assert_eq!(received.len(), 1, "one request: the hook, nothing else");
    assert_eq!(received[0].path, "/hook");
    let hits = received
        .iter()
        .filter(|r| r.path == "/internal-rebind-target")
        .count();
    assert_eq!(hits, 0, "redirect target was requested — SSRF pin bypassed");
}

#[tokio::test(flavor = "multi_thread")]
async fn send_signature_header_set_when_provided() {
    // Assert the `x-ai-memory-signature` header is `sha256=<sig>`
    // and the timestamp + correlation-id headers are set (on the
    // recorded request, below).
    let receiver = spawn_tls_receiver(Reply::AckEcho).await;
    let url = receiver.hook_url();
    let corr = uuid::Uuid::now_v7().to_string();
    let res =
        tokio::task::spawn_blocking(move || send(&url, "{}", "1700000000", Some("abc123"), &corr))
            .await
            .unwrap();
    assert!(
        res.is_ok(),
        "2xx with matched signature header + ack must succeed: {res:?}"
    );
    let received = receiver.received();
    assert_eq!(received.len(), 1, "exactly one POST reached the hook");
    let req = &received[0];
    assert_eq!(
        req.headers
            .get("x-ai-memory-signature")
            .and_then(|v| v.to_str().ok()),
        Some("sha256=abc123")
    );
    assert!(req.headers.get("x-ai-memory-timestamp").is_some());
    assert!(req.headers.get("x-ai-memory-correlation-id").is_some());
    assert_eq!(
        req.headers
            .get(crate::HEADER_CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(crate::MIME_JSON)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn send_no_signature_header_when_secret_absent() {
    let receiver = spawn_tls_receiver(Reply::AckEcho).await;
    let url = receiver.hook_url();
    let corr = uuid::Uuid::now_v7().to_string();
    let res = tokio::task::spawn_blocking({
        let url = url.clone();
        let corr = corr.clone();
        move || send(&url, "{}", "1700000000", None, &corr)
    })
    .await
    .unwrap();
    assert!(res.is_ok(), "ack-echo must succeed: {res:?}");
    // Inspect the recorded request to confirm no signature header.
    let received = receiver.received();
    assert_eq!(received.len(), 1);
    let req = &received[0];
    assert!(
        req.headers.get("x-ai-memory-signature").is_none(),
        "no signature should be sent when secret absent"
    );
    assert!(
        req.headers.get("x-ai-memory-timestamp").is_some(),
        "timestamp header must always be set"
    );
}

#[test]
fn send_rejects_ssrf_url_without_network() {
    // `send` is the public dispatch path. A private-network URL must
    // be rejected by the `validate_url` guard before any HTTP attempt.
    // We don't need a server — the guard fails fast and returns Err.
    let res = send(
        "https://10.0.0.1/hook",
        "{}",
        "1700000000",
        None,
        "some-corr",
    );
    assert!(
        res.is_err(),
        "send must reject SSRF URL via validate_url guard"
    );
}

#[test]
fn send_rejects_invalid_scheme_without_network() {
    // ftp:// is rejected by validate_url; send returns Err.
    let res = send("ftp://example.com/hook", "{}", "1700000000", None, "x");
    assert!(res.is_err(), "send must reject non-http(s) URL");
}

// ---------------- end-to-end dispatch_event with HTTP mock ----------------

#[tokio::test(flavor = "multi_thread")]
async fn dispatch_event_e2e_increments_dispatch_count_on_2xx() {
    let receiver = spawn_tls_receiver(Reply::AckEcho).await;

    let (_keep, db_path) = fresh_db();
    // Insert a wildcard subscription pointing at the mock.
    let id = {
        let conn = open_test_conn(&db_path);
        let url = receiver.hook_url();
        insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "*",
                secret: Some("mysecret"),
                namespace_filter: None,
                agent_filter: None,
                created_by: None,
                event_types: None,
            },
        )
        .unwrap()
    };

    // Run dispatch, then wait on the dispatcher's completion signal
    // (#3759 — same shape as the 5xx sibling: `wait_dispatch_idle`
    // returns after the worker's guard drops, i.e. after the counter
    // write, so no wall-clock poll bound is needed here either).
    {
        let conn = open_test_conn(&db_path);
        dispatch_event(&conn, "memory_store", "m1", "ns", None, &db_path);
    }

    wait_dispatch_idle().await;
    let dc: i64 = {
        let conn = open_test_conn(&db_path);
        conn.query_row(
            "SELECT dispatch_count FROM subscriptions WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(dc, 1, "successful dispatch must increment dispatch_count");
}

#[tokio::test(flavor = "multi_thread")]
async fn dispatch_event_e2e_increments_failure_count_on_5xx() {
    let receiver = spawn_tls_receiver(Reply::Status(500)).await;

    let (_keep, db_path) = fresh_db();
    let id = {
        let conn = open_test_conn(&db_path);
        let url = receiver.hook_url();
        insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "*",
                secret: None,
                namespace_filter: None,
                agent_filter: None,
                created_by: None,
                event_types: None,
            },
        )
        .unwrap()
    };

    {
        let conn = open_test_conn(&db_path);
        dispatch_event(&conn, "memory_store", "m2", "ns", None, &db_path);
    }

    // #3759 — observe the dispatcher's completion signal, not a wall-clock
    // poll. `dispatch_event` increments `DISPATCH_IN_FLIGHT` SYNCHRONOUSLY
    // (the `DispatchInFlightGuard` is created before the worker is spawned),
    // and the guard drops only AFTER `work()` -> `record_dispatch` writes the
    // terminal counter, so `wait_dispatch_idle` returns exactly when the bump
    // is durable — regardless of how long the worker takes to be SCHEDULED.
    // That scheduling latency, NOT the K6 retry ladder, is the real 1-in-5
    // cause: this cell has `secret: None` and no server-wide hmac, so the
    // delivery is unsigned-refused (`DeliveryOutcome::unsigned_refused`,
    // attempts: 0) — it never sends and never enters the ladder; the bump is a
    // ~28 ms local decision on an idle host (measured, #3759). The old 12 s
    // poll red 1-in-5 only when a saturated blocking pool delayed the worker's
    // start past the window. No magic number now — the wait ends on the actual
    // worker completion (CONCURRENCY-08 SeqCst pairs with the in-flight load).
    wait_dispatch_idle().await;
    let (dc, fc): (i64, i64) = {
        let conn = open_test_conn(&db_path);
        conn.query_row(
            "SELECT dispatch_count, failure_count FROM subscriptions WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    assert_eq!(dc, 1, "5xx still increments dispatch_count");
    assert_eq!(fc, 1, "5xx must increment failure_count");
}

#[tokio::test(flavor = "multi_thread")]
async fn dispatch_event_e2e_signature_present_when_secret_set() {
    let receiver = spawn_tls_receiver(Reply::AckEcho).await;

    let (_keep, db_path) = fresh_db();
    let _id = {
        let conn = open_test_conn(&db_path);
        let url = receiver.hook_url();
        insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "*",
                secret: Some("the-secret"),
                namespace_filter: None,
                agent_filter: None,
                created_by: None,
                event_types: None,
            },
        )
        .unwrap()
    };

    {
        let conn = open_test_conn(&db_path);
        dispatch_event(&conn, "memory_store", "m3", "ns", None, &db_path);
    }

    // Wait for the dispatch thread to fire & the receiver to record.
    // We poll the receiver instead of the DB so the assertion stays
    // specific to "signature header present".
    let received = tokio::task::block_in_place(|| {
        poll_until(K6_ACK_DEADLINE, DISPATCH_POLL_INTERVAL, || {
            Some(receiver.received()).filter(|r| !r.is_empty())
        })
    })
    .unwrap_or_else(|elapsed| {
        panic!("dispatch thread never reached the TLS receiver after {elapsed:?}")
    });
    let req = &received[0];
    assert!(
        req.headers.get("x-ai-memory-signature").is_some(),
        "signature header must be present when secret set"
    );
    assert!(
        req.headers.get("x-ai-memory-timestamp").is_some(),
        "timestamp header must be present"
    );
}

// ----------------------------------------------------------------
// v0.7.0 K4 — approval-event routing through subscriptions.
//
// Closes the v0.6.3.1 honest-Capabilities-v2 disclosure that the
// approval surface was advertised but unwired. The four tests below
// pin:
//   1. canonical event constant + capabilities parity
//   2. opt-in subscriber receives the event end-to-end (HTTP mock)
//   3. filter-mismatched subscriber does NOT receive the event
//   4. missing pending row is logged + best-effort no-op
// ----------------------------------------------------------------

#[test]
fn approval_requested_event_in_canonical_list() {
    // K4: the new lifecycle event must surface in the canonical
    // constant — that's the integration contract the K10 Approval
    // API and external SDK consumers pin against.
    assert!(
        WEBHOOK_EVENT_TYPES.contains(&"approval_requested"),
        "K4: WEBHOOK_EVENT_TYPES must include approval_requested"
    );
}

/// v1.0.0 #3465 — the enforcement the `webhook_events` module doc
/// has always CLAIMED ("statically-asserted to contain every const
/// here via the unit test `webhook_event_consts_appear_in_array`")
/// but which did not exist anywhere in the tree: a const added to
/// `mod webhook_events` and forgotten in [`WEBHOOK_EVENT_TYPES`] is
/// silently unsubscribable — `insert` refuses it with "unknown
/// webhook event type" while the emitter fires it into the void,
/// and no test says a word.
///
/// Rather than restate the list (which would drift the same way),
/// this parses `mod webhook_events` out of THIS file and asserts
/// every `pub const` string literal in it appears in the array.
/// Unit tests run with the crate root as CWD.
#[test]
fn webhook_event_consts_appear_in_array() {
    let mut found = Vec::new();
    for path in ["src/subscriptions.rs", "src/models/config_defaults.rs"] {
        let src = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read {path}: {e}"))
            .replace("\r\n", "\n");
        let start = src
            .find("\npub mod webhook_events {")
            .unwrap_or_else(|| panic!("locate `pub mod webhook_events` in {path}"));
        let body = &src[start..];
        let end = body
            .find("\n}\n")
            .unwrap_or_else(|| panic!("locate end of webhook_events mod in {path}"));
        for line in body[..end].lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("pub const ") else {
                continue;
            };
            let Some((_, literal)) = rest.split_once("= \"") else {
                continue;
            };
            let Some((value, _)) = literal.split_once('"') else {
                continue;
            };
            found.push(value.to_string());
        }
    }
    assert!(
        found.len() >= 5,
        "parser found only {found:?} — the extraction broke, not the invariant"
    );
    for value in &found {
        assert!(
            WEBHOOK_EVENT_TYPES.contains(&value.as_str()),
            "webhook_events::* const {value:?} is missing from WEBHOOK_EVENT_TYPES; \
             subscribers cannot opt in to an event the canonical list omits"
        );
    }
    // And the array must not name an event no const backs (the
    // MCP tool-name entries are the deliberate exception).
    for event in WEBHOOK_EVENT_TYPES {
        let backed = found.iter().any(|f| f == event)
            || crate::mcp::registry::tool_names::ALL.contains(event);
        assert!(
            backed,
            "WEBHOOK_EVENT_TYPES entry {event:?} is backed by neither a \
             webhook_events const nor an MCP tool name"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn approval_requested_dispatches_to_opt_in_subscriber() {
    // K4: end-to-end. Insert a subscription opt-ed in to
    // `approval_requested` only; queue a pending action via the
    // db layer; call the dispatch helper; assert the TLS receiver
    // saw the POST and the body shape carries the K4 details.
    let receiver = spawn_tls_receiver(Reply::AckEcho).await;

    let (_keep, db_path) = fresh_db();
    let url = receiver.hook_url();
    let opt_in: Vec<String> = vec!["approval_requested".to_string()];
    let sub_id = {
        let conn = open_test_conn(&db_path);
        insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "approval_requested",
                // R3-S1.HMAC (2026-05-13): dispatch refuses
                // unsigned bodies; supply a per-sub secret.
                secret: Some("test-sub-secret"),
                namespace_filter: None,
                agent_filter: None,
                created_by: None,
                event_types: Some(&opt_in),
            },
        )
        .unwrap()
    };

    // Queue a pending action through the canonical db helper so
    // the row exists when dispatch_approval_requested looks it up.
    let pending_id = {
        let conn = open_test_conn(&db_path);
        crate::db::queue_pending_action(
            &conn,
            crate::models::GovernedAction::Store,
            "k4-ns",
            None,
            "agent-requestor",
            &serde_json::json!({"title": "k4 approval routing"}),
        )
        .unwrap()
    };

    // Fire the dispatcher.
    {
        let conn = open_test_conn(&db_path);
        dispatch_approval_requested(&conn, &pending_id, &db_path);
    }

    // Poll the receiver for the dispatch — std::thread::spawn is
    // detached so we cannot join. Polls to K6_ACK_DEADLINE (#8128).
    let mut last_count = 0_usize;
    let polled = tokio::task::block_in_place(|| {
        poll_until(K6_ACK_DEADLINE, DISPATCH_POLL_INTERVAL, || {
            let seen = receiver.received();
            last_count = seen.len();
            Some(seen).filter(|r| !r.is_empty())
        })
    });
    let received = polled.unwrap_or_else(|elapsed| {
        panic!(
            "K4: no approval_requested POST after {elapsed:?}; last received count = {last_count}"
        )
    });
    assert_eq!(
        received.len(),
        1,
        "K4: opt-in subscriber must receive exactly one approval_requested POST"
    );
    let body: serde_json::Value =
        serde_json::from_slice(&received[0].body).expect("dispatch body must be JSON");
    assert_eq!(body["event"], "approval_requested");
    assert_eq!(body["memory_id"], pending_id);
    assert_eq!(body["namespace"], "k4-ns");
    assert_eq!(body["agent_id"], "agent-requestor");
    // K4 details block flattened into the envelope.
    assert_eq!(body["action_type"], "store");
    assert_eq!(body["status"], "pending");
    assert!(
        body["requested_at"].is_string(),
        "requested_at must round-trip from the row"
    );

    // Sanity: the dispatch_count was bumped on the subscription
    // row (proves we went through record_dispatch on success).
    // Poll up to 2s — dispatch_count is written back AFTER the HTTP
    // POST is acked, so seeing the receiver request above does not
    // imply the row update has landed yet (race observed on Linux
    // and Windows runners under load).
    let conn = open_test_conn(&db_path);
    let mut dc: i64 = 0;
    for _ in 0..40 {
        dc = conn
            .query_row(
                "SELECT dispatch_count FROM subscriptions WHERE id = ?1",
                params![sub_id],
                |r| r.get(0),
            )
            .unwrap();
        if dc == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(dc, 1, "dispatch_count must be 1 after successful dispatch");
}

#[test]
fn approval_requested_skipped_for_filtered_subscriber() {
    // K4: a subscriber opted in to a *different* event type must
    // NOT see approval_requested. Exercises the matches_filters
    // structured-opt-in branch from the K4 dispatch path. We can't
    // observe "no thread spawned" directly, but we can assert
    // dispatch_count stays at zero because no HTTP send occurred.
    let (_keep, db_path) = fresh_db();
    let opt_in_other: Vec<String> = vec!["memory_store".to_string()];
    let sub_id = {
        let conn = open_test_conn(&db_path);
        insert(
            &conn,
            &NewSubscription {
                url: "https://example.com/hook",
                events: "memory_store",
                secret: None,
                namespace_filter: None,
                agent_filter: None,
                created_by: None,
                event_types: Some(&opt_in_other),
            },
        )
        .unwrap()
    };
    let pending_id = {
        let conn = open_test_conn(&db_path);
        crate::db::queue_pending_action(
            &conn,
            crate::models::GovernedAction::Delete,
            "k4-ns-2",
            Some("memory-xyz"),
            "agent-requestor",
            &serde_json::json!({"id": "memory-xyz"}),
        )
        .unwrap()
    };
    {
        let conn = open_test_conn(&db_path);
        dispatch_approval_requested(&conn, &pending_id, &db_path);
    }
    // Mismatched filter: matches_filters returns false → no
    // dispatch thread spawned → counters stay at zero. Sleep a
    // beat so we'd notice an unintended dispatch racing in.
    std::thread::sleep(std::time::Duration::from_millis(200));
    let conn = open_test_conn(&db_path);
    let (dc, fc): (i64, i64) = conn
        .query_row(
            "SELECT dispatch_count, failure_count FROM subscriptions WHERE id = ?1",
            params![sub_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(dc, 0, "filter mismatch must skip dispatch");
    assert_eq!(fc, 0);
}

#[test]
fn approval_requested_missing_pending_row_is_noop() {
    // K4: defensive — the helper looks up the row before
    // dispatching. A bogus id must NOT panic, NOT spawn a thread,
    // and NOT touch any subscriber row. Exercises the early-return
    // branches in dispatch_approval_requested.
    let (_keep, db_path) = fresh_db();
    let sub_id = {
        let conn = open_test_conn(&db_path);
        insert(
            &conn,
            &NewSubscription {
                url: "https://example.com/hook",
                events: "*",
                secret: None,
                namespace_filter: None,
                agent_filter: None,
                created_by: None,
                event_types: None,
            },
        )
        .unwrap()
    };
    let conn = open_test_conn(&db_path);
    // Bogus id — pending_actions table is empty.
    dispatch_approval_requested(&conn, "nonexistent-id", &db_path);
    let (dc, fc): (i64, i64) = conn
        .query_row(
            "SELECT dispatch_count, failure_count FROM subscriptions WHERE id = ?1",
            params![sub_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(dc, 0, "missing pending row must not dispatch");
    assert_eq!(fc, 0);
}

// ----------------------------------------------------------------
// v0.7.0 K6 — A2A correlation IDs + ACK / retry / DLQ tests.
//
// Pinned behaviours:
//   1. correlation_id is a UUIDv7 string and lands in
//      `subscription_events.correlation_id`
//   2. successful delivery transitions the audit row to 'ack' and
//      the dispatched body's `correlation_id` field matches
//   3. a 500-only mock exhausts the [200ms, 1s, 5s] retry ladder
//      and the row lands in `subscription_dlq`
//   4. `replay_subscription_events` returns audit rows ordered by
//      delivered_at since a cursor timestamp
// ----------------------------------------------------------------
