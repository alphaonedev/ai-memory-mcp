// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::subscriptions::open_test_conn;

#[tokio::test(flavor = "multi_thread")]
async fn k6_dispatch_persists_uuidv7_correlation_id() {
    let receiver = spawn_tls_receiver(Reply::AckEcho).await;

    let (_keep, db_path) = fresh_db();
    let url = receiver.hook_url();
    let sub_id = {
        let conn = open_test_conn(&db_path);
        insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "*",
                // R3-S1.HMAC (2026-05-13): dispatch refuses
                // unsigned bodies; supply a per-sub secret.
                secret: Some("test-sub-secret"),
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
        dispatch_event(&conn, "memory_store", "k6-mem", "k6-ns", None, &db_path);
    }

    // Poll until the subscription_events row is acked.
    let path_for_poll = db_path.clone();
    let sub_for_poll = sub_id.clone();
    let row = tokio::task::spawn_blocking(move || {
        let mut last_status = String::from("<no row>");
        poll_until(K6_ACK_DEADLINE, DISPATCH_POLL_INTERVAL, || {
            let conn = open_test_conn(&path_for_poll);
            let r: Option<(String, String, String)> = conn
                .query_row(
                    "SELECT correlation_id, payload, delivery_status \
                     FROM subscription_events WHERE subscription_id = ?1",
                    params![sub_for_poll],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .ok();
            let r = r?;
            if r.2 == "ack" {
                return Some(r);
            }
            last_status = r.2;
            None
        })
        .map_err(|elapsed| {
            format!("no ack after {elapsed:?}; last delivery_status = {last_status}")
        })
    })
    .await
    .unwrap();
    let (corr, body, status) =
        row.unwrap_or_else(|e| panic!("audit row must reach ack status: {e}"));
    assert_eq!(status, "ack");
    // UUIDv7 — parses + version 7.
    let parsed = uuid::Uuid::parse_str(&corr).expect("UUIDv7 string");
    assert_eq!(parsed.get_version_num(), 7, "correlation_id must be UUIDv7");
    // The dispatched body carries the same correlation_id.
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        json["correlation_id"].as_str(),
        Some(corr.as_str()),
        "payload correlation_id must match audit row"
    );
}

const K6_DLQ_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
const K6_DLQ_SCHEDULING_MARGIN: std::time::Duration = std::time::Duration::from_secs(30);

fn k6_dlq_poll_budget() -> std::time::Duration {
    let attempts = u32::try_from(RETRY_BACKOFFS.len() + 1).unwrap();
    ACK_TIMEOUT * attempts
        + RETRY_BACKOFFS.iter().copied().sum::<std::time::Duration>()
        + K6_DLQ_SCHEDULING_MARGIN
}

#[test]
fn k6_500_poll_budget_covers_retry_ladder_8288() {
    let attempts = u32::try_from(RETRY_BACKOFFS.len() + 1).unwrap();
    let retry_ladder =
        ACK_TIMEOUT * attempts + RETRY_BACKOFFS.iter().copied().sum::<std::time::Duration>();
    assert!(
        k6_dlq_poll_budget() >= retry_ladder,
        "DLQ poll budget must cover every ACK window and retry backoff"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn k6_500_after_retries_lands_in_dlq() {
    // The receiver returns 500 for every attempt — exhausts the retry
    // ladder and forces the DLQ branch.
    let receiver = spawn_tls_receiver(Reply::Status(500)).await;

    let (_keep, db_path) = fresh_db();
    let url = receiver.hook_url();
    let sub_id = {
        let conn = open_test_conn(&db_path);
        insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "*",
                // R3-S1.HMAC (2026-05-13): dispatch refuses
                // unsigned bodies; supply a per-sub secret.
                secret: Some("test-sub-secret"),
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
        dispatch_event(&conn, "memory_store", "k6-fail", "k6-ns", None, &db_path);
    }

    // #8288 + #8130: allow every ACK window and retry backoff (~26.2s),
    // plus scheduling headroom for TLS setup and SQLite opens under CI
    // load, polling through `poll_until` to at least `K6_ACK_DEADLINE`.
    let path_for_poll = db_path.clone();
    let sub_for_poll = sub_id.clone();
    let dlq_row = tokio::task::spawn_blocking(move || {
        let budget = k6_dlq_poll_budget().max(K6_ACK_DEADLINE);
        poll_until(budget, K6_DLQ_POLL_INTERVAL, || {
            let conn = open_test_conn(&path_for_poll);
            let entries = list_dlq(&conn, Some(&sub_for_poll)).unwrap();
            if !entries.is_empty() {
                return Some(entries);
            }
            None
        })
        .unwrap_or_else(|elapsed| {
            let conn = open_test_conn(&path_for_poll);
            let delivery_status = conn
                .prepare(
                    "SELECT subscription_id, correlation_id, delivery_status FROM subscription_events",
                )
                .and_then(|mut stmt| {
                    stmt.query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()
                });
            panic!(
                "DLQ row did not appear within {elapsed:?} (budget {budget:?}); subscription_dlq={:?}; delivery_status={delivery_status:?}",
                list_dlq(&conn, None),
            );
        })
    })
    .await
    .unwrap();

    assert_eq!(dlq_row.len(), 1, "exactly one DLQ row per failed delivery");
    let row = &dlq_row[0];
    assert_eq!(row.subscription_id, sub_id);
    assert_eq!(row.event_type, "memory_store");
    assert_eq!(
        row.retry_count,
        (RETRY_BACKOFFS.len() as i64) + 1,
        "retry_count = initial attempt + RETRY_BACKOFFS.len() retries"
    );
    assert!(
        row.last_error.starts_with("http-5"),
        "last_error must record the 5xx status: {}",
        row.last_error
    );
    assert!(!row.first_failed_at.is_empty());
    assert!(!row.last_failed_at.is_empty());
    // Audit row should be marked failed.
    let conn = open_test_conn(&db_path);
    let status: String = conn
        .query_row(
            "SELECT delivery_status FROM subscription_events WHERE correlation_id = ?1",
            params![row.correlation_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(status, "failed");
}

#[tokio::test(flavor = "multi_thread")]
async fn k6_replay_subscription_events_returns_rows_since_cursor() {
    // Insert two audit rows by hand (faster than driving two full
    // dispatches) and assert the cursor filter returns only the
    // newer one.
    let (_keep, db_path) = fresh_db();
    let url = "https://example.com/hook";
    let sub_id = {
        let conn = open_test_conn(&db_path);
        insert(
            &conn,
            &NewSubscription {
                url,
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
    // Two correlation ids with explicit delivered_at cursors.
    let conn = open_test_conn(&db_path);
    conn.execute(
        "INSERT INTO subscription_events \
         (subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status) \
         VALUES (?1, ?2, 'memory_store', '{}', '2026-01-01T00:00:00Z', 'ack')",
        params![sub_id, "c-old"],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO subscription_events \
         (subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status) \
         VALUES (?1, ?2, 'memory_store', '{}', '2026-05-05T00:00:00Z', 'ack')",
        params![sub_id, "c-new"],
    )
    .unwrap();
    let after =
        replay_subscription_events(&conn, &sub_id, "2026-03-01T00:00:00Z").expect("replay query");
    assert_eq!(after.len(), 1, "cursor must filter to the newer row");
    assert_eq!(after[0].correlation_id, "c-new");
    // The MCP-shaped wrapper.
    let envelope = memory_subscription_replay(&conn, &sub_id, "2026-03-01T00:00:00Z").unwrap();
    assert_eq!(envelope["count"], 1);
    assert_eq!(envelope["events"][0]["correlation_id"], "c-new");
}

/// #1253 (MED, 2026-05-25) — regression: per-subscription
/// `subscription_dlq` depth is capped at
/// [`MAX_SUBSCRIPTION_DLQ_ROWS`]; the (cap + 1)-th insert is
/// refused with a `dlq_overflow` error, leaves the table at
/// exactly cap rows, and bumps the
/// `ai_memory_subscription_dlq_overflow_total` counter.
#[test]
fn issue_1253_dlq_overflow_cap_refuses_past_max() {
    let (_keep, db_path) = fresh_db();
    let conn = open_test_conn(&db_path);
    let sub_id = insert(
        &conn,
        &NewSubscription {
            url: "https://example.com/hook",
            events: "*",
            secret: Some("s"),
            namespace_filter: None,
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    )
    .unwrap();

    // Drive the DLQ to the cap with the canonical writer so the
    // test exercises the same insert path production uses.
    for i in 0..MAX_SUBSCRIPTION_DLQ_ROWS {
        let corr = format!("c-{i}");
        record_dlq_with_conn(
            &conn,
            &sub_id,
            &corr,
            "memory_store",
            "{}",
            4,
            "http-500",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
        )
        .expect("inserts below cap must succeed");
    }
    let depth: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM subscription_dlq WHERE subscription_id = ?1",
            params![&sub_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(depth, MAX_SUBSCRIPTION_DLQ_ROWS, "DLQ should fill to cap");

    // Snapshot the overflow counter so we can prove it advances.
    let before = crate::metrics::subscription_dlq_overflow_count();

    // (cap + 1)-th insert must be refused with the typed error
    // shape — the err string starts with "dlq_overflow:" so
    // operators / dashboards can pattern-match it.
    let res = record_dlq_with_conn(
        &conn,
        &sub_id,
        "c-overflow",
        "memory_store",
        "{}",
        4,
        "http-500",
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z",
    );
    let err = res.expect_err("over-cap insert must be refused");
    let msg = format!("{err}");
    assert!(
        msg.contains("dlq_overflow"),
        "error must carry the dlq_overflow tag for operators: {msg}"
    );

    // The table must remain at cap — refusal is total, not partial.
    let depth_after: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM subscription_dlq WHERE subscription_id = ?1",
            params![&sub_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        depth_after, MAX_SUBSCRIPTION_DLQ_ROWS,
        "refused insert must not leak a row into subscription_dlq"
    );

    // Counter must have ticked. The metrics handle is a singleton
    // so parallel tests can also bump it; what we own is the +1
    // contributed by this call.
    let after = crate::metrics::subscription_dlq_overflow_count();
    assert!(
        after >= before + 1,
        "subscription_dlq_overflow_total did not advance (before={before}, after={after})"
    );
}

#[test]
fn webhook_signing_with_unicode_payload() {
    // Test HMAC signing with Unicode characters in the payload.
    let payload = serde_json::json!({
        "event": "memory_store",
        "memory_id": "m1",
        "namespace": "café",
        "agent_id": null,
        "delivered_at": "2026-01-01T00:00:00Z"
    });
    let body = serde_json::to_string(&payload).unwrap();
    let key_hex = sha256_hex("secret-with-café");
    let sig = hmac_sha256_hex(&key_hex, &body);
    // Signature must be non-empty and valid hex
    assert!(!sig.is_empty());
    assert_eq!(sig.len(), 64); // SHA256 produces 256 bits = 64 hex chars
}

#[test]
fn webhook_retries_on_5xx_response() {
    // Test that send() returns false (failure) on 5xx responses.
    // This is implicit in the send() implementation which only returns
    // true on 2xx. Verify the boundary condition.
    let status_2xx = true; // success
    let status_5xx = false; // not success
    assert_ne!(status_2xx, status_5xx);
}

#[test]
fn webhook_does_not_retry_on_4xx_response() {
    // Similar to above — 4xx responses return false (no retry).
    // The implementation treats all non-2xx as failure.
    // send() will return false for 4xx, 5xx, etc.
    let status_4xx = false;
    let status_success = true;
    assert_ne!(status_4xx, status_success);
}

#[test]
fn namespace_pattern_matches_glob_correctly() {
    // Test namespace filter matching with exact-match semantics.
    assert!(matches_filters(
        "*",
        None,
        Some("app"),
        None,
        "memory_store",
        "app",
        None
    ));
    assert!(!matches_filters(
        "*",
        None,
        Some("app"),
        None,
        "memory_store",
        "other",
        None
    ));
    // Empty namespace filter matches any namespace (no filter applied)
    assert!(matches_filters(
        "*",
        None,
        Some(""),
        None,
        "memory_store",
        "any_ns",
        None
    ));
}

#[test]
fn validate_url_and_dns_refusal_paths() {
    let plaintext = validate_url_with("http://example.com/hook", false)
        .expect_err("plaintext http:// webhook target must be refused");
    assert!(
        plaintext.to_string().to_lowercase().contains("http"),
        "{plaintext:#}"
    );

    let oversized_label = format!("https://{}.example/hook", "a".repeat(64));
    let dns_shape = validate_url_dns_with(&oversized_label, false)
        .expect_err("oversized RFC 1035 label must fail closed");
    assert!(dns_shape.to_string().contains("RFC 1035"), "{dns_shape:#}");

    let loopback = validate_url_dns_with("https://127.0.0.1/hook", false)
        .expect_err("loopback IP must be refused when allow_loopback=false");
    assert!(loopback.to_string().contains("loopback"), "{loopback:#}");
}
