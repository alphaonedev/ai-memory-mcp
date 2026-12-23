// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::storage as db;
use std::path::Path;

fn fresh_db() -> Connection {
    db::open(Path::new(":memory:")).expect("open in-memory db")
}

#[test]
fn ref_id_is_stable_for_identical_content() {
    let a = ref_id_from_sha(&sha256_hex(b"hello world"));
    let b = ref_id_from_sha(&sha256_hex(b"hello world"));
    assert_eq!(a, b);
    assert!(a.starts_with("ofl_"));
    // 8 bytes = 64 bits = 13 base32 chars (8 * 8 / 5 = 12.8, ceil = 13).
    assert_eq!(a.len(), "ofl_".len() + 13);
}

#[test]
fn ref_id_differs_for_distinct_content() {
    let a = ref_id_from_sha(&sha256_hex(b"alpha"));
    let b = ref_id_from_sha(&sha256_hex(b"beta"));
    assert_ne!(a, b);
}

#[test]
fn canonical_payload_is_deterministic() {
    let p1 = canonical_payload("ofl_X", "deadbeef", 1234, "ns").unwrap();
    let p2 = canonical_payload("ofl_X", "deadbeef", 1234, "ns").unwrap();
    assert_eq!(p1, p2);
}

#[test]
fn offload_deref_round_trip_no_signer() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    let content = "the quick brown fox jumps over the lazy dog";
    let r = off
        .offload(content, "ns/test", None, "ai:alice")
        .expect("offload");
    let back = off.deref(&r.ref_id, None).expect("deref");
    assert_eq!(back.content, content);
    assert_eq!(back.sha256, r.content_sha256);
}

#[test]
fn offload_refuses_oversize_blob() {
    let conn = fresh_db();
    let cfg = OffloadConfig {
        max_offload_blob_bytes: 16,
        ..Default::default()
    };
    let off = ContextOffloader::new(&conn, None, cfg);
    let err = off
        .offload("0123456789ABCDEF_extra", "ns", None, "ai:alice")
        .err()
        .expect("size error");
    let downcast = err
        .downcast_ref::<OffloadError>()
        .expect("OffloadError variant");
    matches!(downcast, OffloadError::SizeLimitExceeded { .. });
}

#[test]
fn deref_refuses_when_content_tampered() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    let r = off
        .offload("hello world", "ns", None, "ai:alice")
        .expect("offload");

    // Swap the stored zstd blob for one whose decompressed bytes
    // do NOT match the stored sha256.
    let tampered = zstd_compress(b"GOODBYE WORLD").expect("compress");
    conn.execute(
        "UPDATE offloaded_blobs SET content_zstd = ?1 WHERE ref_id = ?2",
        params![tampered, r.ref_id],
    )
    .expect("tamper");

    let err = off.deref(&r.ref_id, None).err().expect("deref must reject");
    let downcast = err.downcast_ref::<OffloadError>().expect("OffloadError");
    assert!(matches!(downcast, OffloadError::IntegrityFailed { .. }));
}

/// #3392 — the retention refusal does not key on caller presence: the
/// `None` path (the operator CLI, the only production caller passing
/// `None`) is refused an expired blob exactly like the MCP path, while an
/// unexpired blob is still served to it.
#[test]
fn deref_refuses_expired_blob_for_the_none_caller_3392() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    conn.execute(
        "INSERT INTO offloaded_blobs
            (ref_id, namespace, content_zstd, content_sha256,
             stored_at, ttl_seconds, agent_id, signature_b64)
         VALUES ('expired-none', 'ns', X'00', 'deadbeef', 1000, 60, 'ai:alice', '')",
        [],
    )
    .expect("seed expired blob");
    let err = off
        .deref("expired-none", None)
        .expect_err("#3392: an expired blob is refused on the None (CLI) path too");
    let downcast = err
        .downcast_ref::<OffloadError>()
        .expect("OffloadError variant");
    assert!(
        matches!(downcast, OffloadError::NotFound { .. }),
        "leak-resistant NotFound, got {downcast:?}"
    );
    // CONTROL — an unexpired blob is still served to the None caller.
    let live = off
        .offload("still here", "ns", Some(3600), "ai:alice")
        .expect("offload live");
    let back = off
        .deref(&live.ref_id, None)
        .expect("#3392: unexpired blob served");
    assert_eq!(back.content, "still here");
}

/// #3392 (review flag 2) — an explicitly-zero TTL means "expire
/// immediately", exactly as the sweep reads it; the read gate must not
/// treat `0` as "no TTL".
#[test]
fn deref_refuses_zero_ttl_blob_immediately_3392() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    let now = now_unix_seconds();
    conn.execute(
        "INSERT INTO offloaded_blobs
            (ref_id, namespace, content_zstd, content_sha256,
             stored_at, ttl_seconds, agent_id, signature_b64)
         VALUES ('zero-ttl', 'ns', X'00', 'deadbeef', ?1, 0, 'ai:alice', '')",
        params![now],
    )
    .expect("seed zero-ttl blob");
    for caller in [None, Some("ai:alice")] {
        let err = off
            .deref("zero-ttl", caller)
            .expect_err("#3392: ttl_seconds = 0 expires immediately on every caller path");
        let downcast = err
            .downcast_ref::<OffloadError>()
            .expect("OffloadError variant");
        assert!(
            matches!(downcast, OffloadError::NotFound { .. }),
            "leak-resistant NotFound for caller {caller:?}, got {downcast:?}"
        );
    }
    // CONTROL — `ttl_seconds = NULL` (no TTL) stored at the same instant is served.
    let forever = off
        .offload("kept", "ns", None, "ai:alice")
        .expect("offload no-ttl");
    assert_eq!(
        off.deref(&forever.ref_id, None).expect("served").content,
        "kept"
    );
}

#[test]
fn deref_refuses_unknown_ref_id() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    let err = off
        .deref("ofl_DOESNOTEXIST", None)
        .err()
        .expect("not found");
    let downcast = err.downcast_ref::<OffloadError>().expect("OffloadError");
    assert!(matches!(downcast, OffloadError::NotFound { .. }));
}

/// SEC-4 (Cluster D, issue #767) — cross-agent deref must surface
/// `NotFound` (leak-resistant), NOT a typed permission error that
/// would let a probe enumerate ref_ids by message differentiation.
#[test]
fn deref_refuses_cross_agent_caller_with_notfound() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    let r = off
        .offload("alice's secret", "ns", None, "ai:alice")
        .expect("offload");
    // Bob tries to deref Alice's blob — must fail with NotFound.
    let err = off
        .deref(&r.ref_id, Some("ai:bob"))
        .err()
        .expect("cross-agent deref must reject");
    let downcast = err.downcast_ref::<OffloadError>().expect("OffloadError");
    assert!(
        matches!(downcast, OffloadError::NotFound { .. }),
        "cross-agent deref must map to NotFound (leak-resistant), got: {downcast:?}"
    );
    // Owner can still read.
    let owner_back = off
        .deref(&r.ref_id, Some("ai:alice"))
        .expect("owner deref ok");
    assert_eq!(owner_back.content, "alice's secret");
    // Substrate-internal callers (None) BYPASS the ownership gate.
    let internal_back = off
        .deref(&r.ref_id, None)
        .expect("substrate-internal deref ok");
    assert_eq!(internal_back.content, "alice's secret");
}

#[test]
fn sweep_purges_expired_rows() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    // Two TTL'd rows, one permanent row.
    let a = off
        .offload("alpha", "ns", Some(60), "ai:alice")
        .expect("offload a");
    let b = off
        .offload("beta", "ns", Some(60), "ai:alice")
        .expect("offload b");
    let c = off
        .offload("gamma", "ns", None, "ai:alice")
        .expect("offload c");

    // Sweep with `now` well beyond stored_at + 60s.
    let future = a.stored_at + 60 * 60;
    let deleted = sweep_expired(&conn, future, 1000, std::time::Duration::ZERO).expect("sweep");
    assert_eq!(deleted, 2);

    // a + b are gone; c (permanent) remains.
    assert!(off.deref(&a.ref_id, None).is_err());
    assert!(off.deref(&b.ref_id, None).is_err());
    assert!(off.deref(&c.ref_id, None).is_ok());
}

/// Regression for #1264 — TOCTOU race between `sweep_expired` SELECT
/// and DELETE. If a concurrent `offload()` refreshes `stored_at` after
/// the row is selected but before its DELETE runs, the per-row DELETE
/// must re-evaluate the TTL predicate and SKIP the now-fresh row.
#[test]
fn sweep_does_not_drop_blob_refreshed_after_select() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    let r = off
        .offload("racy", "ns", Some(60), "ai:alice")
        .expect("offload");
    let original_stored_at = r.stored_at;
    let sweep_now = original_stored_at + 60 * 60;

    // Simulate the race: between sweep's SELECT and DELETE the row gets
    // its `stored_at` bumped to `sweep_now` (e.g. a concurrent
    // `offload()` calling `ON CONFLICT DO UPDATE SET stored_at =
    // excluded.stored_at`). Bumping stored_at to `sweep_now` makes the
    // row's expiry `sweep_now + 60` — i.e. NOT expired against
    // `sweep_now`.
    conn.execute(
        "UPDATE offloaded_blobs SET stored_at = ?1 WHERE ref_id = ?2",
        params![sweep_now, r.ref_id],
    )
    .expect("simulate concurrent refresh");

    // Sweep with the same `now` the SELECT phase used. Pre-fix, the
    // DELETE drops the row because the predicate is only `ref_id = ?`.
    // Post-fix, the DELETE re-checks `(stored_at + ttl_seconds) < now`
    // and the refreshed row survives.
    let deleted = sweep_expired(&conn, sweep_now, 1000, std::time::Duration::ZERO).expect("sweep");
    assert_eq!(
        deleted, 0,
        "sweep must not drop a row whose stored_at was refreshed past expiry"
    );
    let back = off.deref(&r.ref_id, None).expect("blob must still exist");
    assert_eq!(back.content, "racy");
}

#[test]
fn signed_events_chain_captures_offload_and_deref() {
    let conn = fresh_db();
    let off = ContextOffloader::new(&conn, None, OffloadConfig::default());
    let r = off
        .offload("traced", "ns", None, "ai:alice")
        .expect("offload");
    let _ = off.deref(&r.ref_id, None).expect("deref");
    let rows = crate::signed_events::list_signed_events(&conn, None, 100, 0).expect("list");
    let kinds: Vec<&str> = rows.iter().map(|r| r.event_type.as_str()).collect();
    assert!(kinds.contains(&"context_offloaded"));
    assert!(kinds.contains(&"context_dereferenced"));
}
