// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::subscriptions::dlq::{load_secret_hash, record_dispatch, update_event_status};
use crate::subscriptions::open_test_conn;

// ---------------- insert / delete / list ----------------

#[test]
fn insert_persists_and_list_returns_row() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    let id = insert(
        &conn,
        &NewSubscription {
            url: "https://example.com/hook",
            events: "memory_store",
            secret: Some("s3cret"),
            namespace_filter: Some("ns1"),
            agent_filter: Some("alice"),
            created_by: Some("op"),
            event_types: None,
        },
    )
    .unwrap();
    assert!(!id.is_empty());

    let subs = list(&conn, None).unwrap();
    assert_eq!(subs.len(), 1);
    let s = &subs[0];
    assert_eq!(s.id, id);
    assert_eq!(s.url, "https://example.com/hook");
    assert_eq!(s.events, "memory_store");
    assert_eq!(s.namespace_filter.as_deref(), Some("ns1"));
    assert_eq!(s.agent_filter.as_deref(), Some("alice"));
    assert_eq!(s.created_by.as_deref(), Some("op"));
    assert_eq!(s.dispatch_count, 0);
    assert_eq!(s.failure_count, 0);
}

#[test]
fn insert_rejects_invalid_url() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    let res = insert(
        &conn,
        &NewSubscription {
            url: "not-a-url",
            events: "*",
            secret: None,
            namespace_filter: None,
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    );
    assert!(res.is_err(), "insert must reject invalid URL");
}

#[test]
fn insert_hashes_secret_before_persisting() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    let plaintext = "super-shared-secret";
    let id = insert(
        &conn,
        &NewSubscription {
            url: "https://example.com/h",
            events: "*",
            secret: Some(plaintext),
            namespace_filter: None,
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    )
    .unwrap();
    let stored: Option<String> = conn
        .query_row(
            "SELECT secret_hash FROM subscriptions WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    let hash = stored.expect("secret_hash should be set");
    assert_ne!(hash, plaintext, "plaintext secret must not be stored");
    assert_eq!(hash, sha256_hex(plaintext));
}

#[test]
fn insert_no_secret_stores_null() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    let id = insert(
        &conn,
        &NewSubscription {
            url: "https://example.com/h",
            events: "*",
            secret: None,
            namespace_filter: None,
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    )
    .unwrap();
    let stored: Option<String> = conn
        .query_row(
            "SELECT secret_hash FROM subscriptions WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(stored.is_none(), "missing secret must persist as NULL");
}

#[test]
fn delete_returns_true_when_row_removed() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    let id = insert(
        &conn,
        &NewSubscription {
            url: "https://example.com/h",
            events: "*",
            secret: None,
            namespace_filter: None,
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    )
    .unwrap();
    assert!(delete(&conn, &id, None).unwrap());
    assert!(list(&conn, None).unwrap().is_empty());
}

#[test]
fn delete_returns_false_when_row_missing() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    assert!(!delete(&conn, "nope", None).unwrap());
}

#[test]
fn list_orders_by_created_at_desc() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    // Insert three subs with sleeps so created_at is monotonically
    // increasing (rfc3339 to second-or-better resolution).
    let id1 = insert(
        &conn,
        &NewSubscription {
            url: "https://a.example.com/",
            events: "*",
            secret: None,
            namespace_filter: None,
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let id2 = insert(
        &conn,
        &NewSubscription {
            url: "https://b.example.com/",
            events: "*",
            secret: None,
            namespace_filter: None,
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    )
    .unwrap();
    let subs = list(&conn, None).unwrap();
    assert_eq!(subs.len(), 2);
    // Most recent first.
    assert_eq!(subs[0].id, id2);
    assert_eq!(subs[1].id, id1);
}

// ---------------- HMAC / sha256 helpers ----------------

/// #2455 — PIN `sdk/fixtures/webhook_hmac_vector.json`, the ONLY thing
/// binding the Python + TypeScript verifiers to this signer. Asserts
/// against the fixture FILE, never inlined copies of its values: a test
/// pinning the signer to literals still passes after someone regenerates
/// the JSON, so the SDKs would read bytes nothing compares to this code —
/// the #2453 defect one layer up. On failure REGENERATE the fixture and
/// re-run both SDK suites; never edit the expectation to match it.
#[test]
fn webhook_hmac_fixture_matches_the_shipped_signer_2455() {
    let fx: serde_json::Value =
        serde_json::from_str(crate::subscriptions::WEBHOOK_HMAC_VECTOR_JSON)
            .expect("webhook fixture is valid JSON");
    let f = |k: &str| fx[k].as_str().expect("fixture field is a string");
    // key = SHA256(plaintext secret), message "{ts}.{body}". `timestamp`
    // is a JSON STRING — as_str, not Value::to_string (which re-quotes).
    let secret_hash = sha256_hex(f("secret"));
    assert_eq!(
        secret_hash,
        f("secret_sha256_hex"),
        "fixture secret_sha256_hex disagrees with the shipped signer"
    );
    let sig = hmac_sha256_hex(&secret_hash, &format!("{}.{}", f("timestamp"), f("body")));
    assert_eq!(
        format!("sha256={sig}"),
        f("signature_header"),
        "fixture signature_header disagrees with the shipped signer — REGENERATE the \
         fixture and re-run both SDK suites; do NOT edit the expectation to match"
    );
}

#[test]
fn sha256_hex_known_vector() {
    // SHA256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    assert_eq!(
        sha256_hex(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // SHA256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    assert_eq!(
        sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn hex_decode_round_trip_and_invalid() {
    // Round-trip an even-length valid hex string.
    let s = "deadbeef";
    let bytes = hex_decode(s).expect("valid hex");
    assert_eq!(bytes, vec![0xde, 0xad, 0xbe, 0xef]);
    // Odd-length must return None (invariant in the helper).
    assert!(hex_decode("abc").is_none());
    // Non-hex chars must return None.
    assert!(hex_decode("zz").is_none());
}

#[test]
fn validate_hmac_secret_hex_accepts_none_1048() {
    // v0.7.0 #1048 — no secret configured = no-op (Ok).
    assert!(validate_hmac_secret_hex(None).is_ok());
}

#[test]
fn validate_hmac_secret_hex_accepts_valid_hex_1048() {
    // v0.7.0 #1048 — even-length all-hex string passes.
    assert!(validate_hmac_secret_hex(Some("deadbeef")).is_ok());
    assert!(validate_hmac_secret_hex(Some("0123456789abcdef")).is_ok());
    // 64-char (32 byte) — the recommended `openssl rand -hex 32` shape.
    let long = "a".repeat(64);
    assert!(validate_hmac_secret_hex(Some(&long)).is_ok());
}

#[test]
fn validate_hmac_secret_hex_rejects_non_hex_1048() {
    // v0.7.0 #1048 — non-hex secret (operator typo / passphrase
    // instead of hex) is rejected at boot validator. The
    // production `main.rs` boot path treats this as fatal.
    let err = validate_hmac_secret_hex(Some("not-a-hex-key!!"))
        .expect_err("non-hex MUST fail validation");
    assert!(
        err.contains("not valid hex") && err.contains("openssl rand -hex 32"),
        "#1048: failure msg MUST reference invalid hex + remediation; got: {err}"
    );
}

#[test]
fn validate_hmac_secret_hex_rejects_odd_length_1048() {
    // v0.7.0 #1048 — odd-length hex is not parseable; rejected.
    let err = validate_hmac_secret_hex(Some("abc")).expect_err("odd-length MUST fail");
    assert!(err.contains("not valid hex"));
}

#[test]
fn hmac_sha256_hex_output_is_fixed_64_chars_1039() {
    // v0.7.0 #1039 (Agent-5 #6) — HMAC-SHA256 output is ALWAYS
    // 32 bytes = 64 hex chars regardless of input. The
    // `constant_time_eq` early-return on length mismatch in
    // `src/handlers/transport.rs` (used by /api/v1/approvals
    // signature verification) leaks the length of the EXPECTED
    // sig — but the expected sig is the fixed 64-char output
    // of this function, so the leak conveys zero attacker-
    // useful entropy. This test pins the fixed-length contract
    // so a future hash-agility refactor doesn't accidentally
    // produce variable-length output that re-opens the timing
    // oracle.
    for body in &["", "x", "x".repeat(1024).as_str(), "🦀"] {
        let sig = hmac_sha256_hex("deadbeef", body);
        assert_eq!(
            sig.len(),
            64,
            "#1039: HMAC-SHA256 hex output MUST be fixed 64 chars; got len={} for body={:?}",
            sig.len(),
            body
        );
        assert!(
            sig.chars().all(|c| c.is_ascii_hexdigit()),
            "#1039: HMAC hex output MUST be all-hex; got {sig}"
        );
    }
}

#[test]
fn hmac_long_key_is_hashed_to_fit_block() {
    // Construct a hex key whose decoded length exceeds the SHA-256
    // block size (64 bytes). The HMAC pre-step hashes overlong keys
    // to fit; we exercise that branch by giving it a 200-hex-char
    // (100-byte) key.
    let long_key: String = std::iter::repeat_n('a', 200).collect();
    let sig = hmac_sha256_hex(&long_key, "hello");
    assert_eq!(sig.len(), 64); // 32-byte SHA-256 in hex
}

#[test]
fn hmac_invalid_hex_key_falls_back_to_raw_bytes() {
    // Hex with a non-hex char must trigger the fallback branch
    // (use `key_hex.as_bytes()` directly). The signature must still
    // be a valid 64-char SHA-256 hex string.
    let sig = hmac_sha256_hex("not-a-hex-key!!", "hello");
    assert_eq!(sig.len(), 64);
    assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
}

// ---------------- matches_filters edge cases ----------------

#[test]
fn matches_filters_event_with_whitespace_and_star() {
    // `*` inside a comma list still matches anything.
    assert!(matches_filters(
        "memory_store, *",
        None,
        None,
        None,
        "anything",
        "ns",
        None,
    ));
    // Whitespace around tokens is trimmed.
    assert!(matches_filters(
        "  memory_delete , memory_store ",
        None,
        None,
        None,
        "memory_store",
        "ns",
        None,
    ));
}

#[test]
fn matches_filters_agent_filter_requires_some() {
    // sub_agent set, but event has no agent → reject.
    assert!(!matches_filters(
        "*",
        None,
        None,
        Some("alice"),
        "memory_store",
        "ns",
        None,
    ));
}

// ---------------- record_dispatch / load_secret_hash ----------------

#[test]
fn record_dispatch_increments_counts_on_success() {
    let (_keep, path) = fresh_db();
    let id = {
        let conn = open_test_conn(&path);
        insert(
            &conn,
            &NewSubscription {
                url: "https://example.com/h",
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
    record_dispatch(&path, &id, "cid-3659", true);
    record_dispatch(&path, &id, "cid-3659", true);
    let conn = open_test_conn(&path);
    let (dc, fc): (i64, i64) = conn
        .query_row(
            "SELECT dispatch_count, failure_count FROM subscriptions WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(dc, 2, "two successful dispatches must bump dispatch_count");
    assert_eq!(fc, 0, "successes must not bump failure_count");
}

#[test]
fn record_dispatch_increments_failure_on_err() {
    let (_keep, path) = fresh_db();
    let id = {
        let conn = open_test_conn(&path);
        insert(
            &conn,
            &NewSubscription {
                url: "https://example.com/h",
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
    record_dispatch(&path, &id, "cid-3659", false);
    let conn = open_test_conn(&path);
    let (dc, fc): (i64, i64) = conn
        .query_row(
            "SELECT dispatch_count, failure_count FROM subscriptions WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(dc, 1, "failed dispatch still bumps dispatch_count");
    assert_eq!(fc, 1, "failure must bump failure_count");
}

#[test]
fn record_dispatch_nonexistent_id_does_not_panic() {
    let (_keep, path) = fresh_db();
    // No subscription with this id; the UPDATE simply matches zero
    // rows. Function must not panic and must not poison the DB.
    record_dispatch(&path, "no-such-id", "cid-3659", true);
    record_dispatch(&path, "no-such-id", "cid-3659", false);
    // Sanity: subscriptions table still queryable.
    let conn = open_test_conn(&path);
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM subscriptions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn record_dispatch_unopenable_db_path_is_noop() {
    // Pointing at a directory that does not exist exercises the
    // `Connection::open` early-return branch (let-Err shortcut).
    // Must not panic.
    let bad = std::path::PathBuf::from("/nonexistent-dir-w12c/does-not-exist.db");
    // #3659 — the open failure is no longer silent: both bookkeeping
    // writers count it at stage `open` (a global counter; other tests
    // may add to it, so the bound is at-least, not exact).
    let before = audit_status::failures(audit_status::AuditStage::Open);
    record_dispatch(&bad, "x", "cid-3659", true);
    update_event_status(&bad, "x", "cid-3659", true);
    assert!(audit_status::failures(audit_status::AuditStage::Open) >= before + 2);
}

#[test]
fn load_secret_hash_returns_stored_hash() {
    let (_keep, path) = fresh_db();
    let id = {
        let conn = open_test_conn(&path);
        insert(
            &conn,
            &NewSubscription {
                url: "https://example.com/h",
                events: "*",
                secret: Some("topsecret"),
                namespace_filter: None,
                agent_filter: None,
                created_by: None,
                event_types: None,
            },
        )
        .unwrap()
    };
    let got = load_secret_hash(&path, &id).unwrap();
    assert_eq!(got, Some(sha256_hex("topsecret")));
}

#[test]
fn load_secret_hash_missing_id_errs() {
    let (_keep, path) = fresh_db();
    // No row → query_row returns Err(QueryReturnedNoRows), which
    // is wrapped via `.context()`.
    let res = load_secret_hash(&path, "missing-id");
    assert!(res.is_err(), "missing subscription id must surface as Err");
}

// ---------------- dispatch_event thread plumbing ----------------

#[test]
fn dispatch_event_no_subs_is_noop() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    // Empty subscriptions table — must return without spawning
    // any threads or panicking.
    dispatch_event(&conn, "memory_store", "m1", "ns", None, &path);
}

#[test]
fn dispatch_event_filter_mismatch_skips_send() {
    // Subscriber registered for `memory_delete` only — a
    // `memory_store` event must NOT match. We don't have a way to
    // observe "no thread spawned" directly without polling, but the
    // function returning quickly without panicking exercises the
    // matches_filters early-return branch and the `if matching.is_empty
    // { return; }` short-circuit.
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    insert(
        &conn,
        &NewSubscription {
            url: "https://example.com/h",
            events: "memory_delete",
            secret: None,
            namespace_filter: None,
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    )
    .unwrap();
    dispatch_event(&conn, "memory_store", "m1", "ns", None, &path);
    // Counters must remain zero — no dispatch happened.
    let (dc, fc): (i64, i64) = conn
        .query_row(
            "SELECT dispatch_count, failure_count FROM subscriptions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(dc, 0);
    assert_eq!(fc, 0);
}

#[test]
fn dispatch_event_namespace_filter_mismatch_skips() {
    let (_keep, path) = fresh_db();
    let conn = open_test_conn(&path);
    insert(
        &conn,
        &NewSubscription {
            url: "https://example.com/h",
            events: "*",
            secret: None,
            namespace_filter: Some("only-this-ns"),
            agent_filter: None,
            created_by: None,
            event_types: None,
        },
    )
    .unwrap();
    // Wrong namespace → no dispatch.
    dispatch_event(&conn, "memory_store", "m1", "other-ns", None, &path);
    let (dc, fc): (i64, i64) = conn
        .query_row(
            "SELECT dispatch_count, failure_count FROM subscriptions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(dc, 0);
    assert_eq!(fc, 0);
}

#[tokio::test]
async fn dispatch_idle_guard_and_drain_helpers_track_in_flight() {
    assert!(shutdown_drain_timeout() > std::time::Duration::ZERO);
    let before = dispatch_in_flight();
    {
        let _guard = DispatchInFlightGuard::new();
        assert_eq!(dispatch_in_flight(), before + 1);
    }
    assert_eq!(dispatch_in_flight(), before);
    if before == 0 {
        wait_dispatch_idle().await;
        assert!(drain_dispatches(std::time::Duration::from_millis(50)).await);
    }
}

#[test]
fn validate_url_with_enforces_transit_and_ssrf_rules() {
    assert!(validate_url_with("http://127.0.0.1:8080/hook", true).is_err());
    let private_url = format!("https://{}/hook", std::net::Ipv4Addr::new(10, 0, 0, 1));
    assert!(validate_url_with(&private_url, true).is_err());
    assert!(validate_url_with("https://127.0.0.1/hook", false).is_err());
    assert!(validate_url_with("https://127.0.0.1/hook", true).is_ok());
}

#[test]
fn install_dispatch_root_certificate_rejects_bad_pem_without_latching_10777() {
    let was_unset = dispatch_root_certificate().is_none();
    let cases: &[(&str, &[u8])] = &[
        ("empty", b""),
        ("no-marker", b"not a pem certificate"),
        (
            "corrupt-base64",
            b"-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----\n",
        ),
        (
            "bad-der",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ),
        (
            "wrong-tag",
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        ),
    ];
    for (label, bytes) in cases {
        let err = install_dispatch_root_certificate(bytes)
            .expect_err(&format!("{label}: invalid PEM must fail eagerly (#10777)"));
        assert!(
            err.to_string().contains("#3705"),
            "{label}: unexpected error: {err}"
        );
        if was_unset {
            assert!(
                dispatch_root_certificate().is_none(),
                "{label}: rejected PEM must never latch DISPATCH_ROOT_CA (#10777)"
            );
        }
    }
}

// ---------------- send() — TLS-receiver-driven HTTP tests (#3705) ----------------
