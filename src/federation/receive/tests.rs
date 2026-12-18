// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for federation `/sync/since` catch-up admission, cursor tracking,
//! response caps, and URL construction.

use super::helpers::{
    MAX_SYNC_RESPONSE_BYTES, catchup_memory_namespace_authorized, catchup_probe_existing_ns_sqlite,
    catchup_take_ns_probe, log_catchup_sync_state_observe_failed, read_capped_sync_json_inner,
    sync_since_url,
};

#[cfg(test)]
mod issue_2480_tests {
    //! #2480 — catchup PULL must refuse out-of-scope namespaces under enrolled
    //! allowlist (admin visibility bypass is not a namespace-scope bypass).
    use super::{catchup_memory_namespace_authorized, catchup_take_ns_probe};
    use crate::federation::peer_attestation::{PeerAttestationConfig, PeerScope};
    use crate::models::Memory;

    fn mem(ns: &str) -> Memory {
        Memory {
            id: "m-2480".to_string(),
            namespace: ns.to_string(),
            title: "t".to_string(),
            content: "c".to_string(),
            created_at: "2026-08-03T00:00:00Z".to_string(),
            ..Memory::default()
        }
    }

    #[test]
    fn no_allowlist_catchup_requires_explicit_scope_opt_out_3582() {
        let cfg = PeerAttestationConfig::default();
        assert!(
            !catchup_memory_namespace_authorized(&cfg, true, "peer-1", &mem("secure/ops"), None),
            "required scope must refuse catchup without an allowlist"
        );
        assert!(
            catchup_memory_namespace_authorized(&cfg, false, "peer-1", &mem("secure/ops"), None),
            "explicit Standard rollout opt-out retains legacy catchup"
        );
    }

    #[test]
    fn enrolled_scoped_peer_refuses_out_of_scope_pull_2480() {
        let mut cfg = PeerAttestationConfig::default();
        cfg.peers.insert(
            "peer-1".to_string(),
            PeerScope {
                allowed_sender_agent_ids: vec![],
                allowed_namespaces: vec!["public/*".to_string()],
            },
        );
        assert!(
            catchup_memory_namespace_authorized(&cfg, true, "peer-1", &mem("public/ok"), None),
            "in-scope pull accepted"
        );
        assert!(
            !catchup_memory_namespace_authorized(&cfg, true, "peer-1", &mem("secure/ops"), None),
            "#2480: out-of-scope catchup row must be refused"
        );
    }

    #[test]
    fn stored_namespace_out_of_scope_refuses_claimed_in_scope_3195() {
        // #3195 — the merge-clobber variant: claimed namespace is in
        // scope (`public/x`) but the LIVE row is `secure/ops`. The
        // push lane refuses this; catch-up must too.
        let mut cfg = PeerAttestationConfig::default();
        cfg.peers.insert(
            "peer-1".to_string(),
            PeerScope {
                allowed_sender_agent_ids: vec![],
                allowed_namespaces: vec!["public/*".to_string()],
            },
        );
        let claimed_in_scope = mem("public/x");
        assert!(
            catchup_memory_namespace_authorized(&cfg, true, "peer-1", &claimed_in_scope, None),
            "claimed-only (no stored row) in-scope still accepted"
        );
        assert!(
            !catchup_memory_namespace_authorized(
                &cfg,
                true,
                "peer-1",
                &claimed_in_scope,
                Some("secure/ops")
            ),
            "#3195: stored out-of-scope namespace must refuse even when claimed is in-scope"
        );
    }

    #[test]
    fn probe_error_halts_watermark_3195() {
        // Probe Err is transient → skip AND hold so the row is re-pulled.
        // A scope refusal is a different path (recorded, #8788); this pins the
        // helper both SAL and sqlite catch-up branches now share.
        const ROW_TS: &str = "2026-06-15T00:00:01Z";
        let mut tracker = crate::federation::pull_cursor::PullCursorTracker::new(None, 500);
        let probe_err: Result<Option<String>, &str> = Err("io timeout");
        assert!(
            catchup_take_ns_probe(probe_err, "peer-1", "mem-1", &mut tracker, ROW_TS).is_none(),
            "probe Err must skip the row"
        );
        assert_eq!(
            tracker.outcome().deferred,
            1,
            "probe Err must hold the cursor"
        );
        let probe_ok: Result<Option<String>, &str> = Ok(Some("secure/ops".to_string()));
        assert_eq!(
            catchup_take_ns_probe(probe_ok, "peer-1", "mem-1", &mut tracker, ROW_TS),
            Some(Some("secure/ops".to_string()))
        );
        assert_eq!(
            tracker.outcome().deferred,
            1,
            "Ok probe must not hold the cursor"
        );
        assert_eq!(tracker.resolve(Some(ROW_TS), 1, "peer-1"), None);
    }
}

#[cfg(test)]
mod issue_1687_2714_2441_tests {
    //! #1687 / #2714 (CB-10) row-loss guard + #2441 / #2715 (CB-11) stall fix
    //! + #3233 skip-halts, now resolved by the #8743 `PullCursorTracker`
    //! against a pinned clock.
    use crate::federation::pull_cursor::PullCursorTracker;

    const NOW: &str = "2026-06-15T00:01:00+00:00";
    const T1: &str = "2026-06-15T00:00:01Z";
    const T2: &str = "2026-06-15T00:00:02Z";
    const T3: &str = "2026-06-15T00:00:03Z";
    const PAGE: usize = 500;
    const PEER: &str = "peer-x";

    fn tracker(current: Option<&str>) -> PullCursorTracker {
        let now = chrono::DateTime::parse_from_rfc3339(NOW)
            .expect("NOW parses")
            .with_timezone(&chrono::Utc);
        PullCursorTracker::new_at(current.map(str::to_string), PAGE, now)
    }

    #[test]
    fn advances_to_newest_applied_row_1687() {
        let mut t = tracker(None);
        t.applied(T1, "t1-1687");
        t.applied(T2, "t2-1687");
        assert_eq!(t.resolve(None, 2, PEER).as_deref(), Some(T2));
    }

    #[test]
    fn does_not_advance_past_a_failed_row_1687() {
        let mut t = tracker(None);
        t.applied(T1, "t1-1687");
        t.deferred(T2, "t2-1687");
        t.applied(T3, "t3-1687");
        assert_eq!(
            t.resolve(None, 3, PEER).as_deref(),
            Some(T1),
            "the cursor must stop below the un-applied row"
        );
    }

    #[test]
    fn catchup_does_not_leap_skipped_ns_3233() {
        let mut t = tracker(Some(T1));
        t.deferred(T2, "t2-1687");
        assert_eq!(
            t.resolve(Some(T3), 1, PEER),
            None,
            "an all-skipped delivered window holds the cursor so the row re-pulls"
        );
    }

    #[test]
    fn halted_never_advances_to_next_since_2714() {
        let mut t = tracker(None);
        t.applied(T1, "t1-1687");
        t.deferred(T2, "t2-1687");
        assert_eq!(t.resolve(Some(T3), 2, PEER).as_deref(), Some(T1));
    }

    #[test]
    fn clean_window_consumes_next_since_2441() {
        let mut t = tracker(Some(T1));
        t.applied(T2, "t2-1687");
        assert_eq!(t.resolve(Some(T3), 1, PEER).as_deref(), Some(T3));
    }

    #[test]
    fn empty_filtered_window_still_advances_via_next_since_2441() {
        let mut t = tracker(Some(T1));
        assert_eq!(t.resolve(Some(T3), 0, PEER).as_deref(), Some(T3));
    }

    #[test]
    fn poisoned_far_future_next_since_falls_back_to_applied_2718() {
        let mut t = tracker(Some(T1));
        t.applied(T2, "t2-1687");
        assert_eq!(
            t.resolve(Some("2999-01-01T00:00:00Z"), 1, PEER).as_deref(),
            Some(T2)
        );
    }

    #[test]
    fn legacy_peer_without_next_since_uses_applied_2441() {
        let mut t = tracker(Some(T1));
        t.applied(T2, "t2-1687");
        assert_eq!(t.resolve(None, 1, PEER).as_deref(), Some(T2));
        let mut empty = tracker(Some(T1));
        assert_eq!(empty.resolve(None, 0, PEER), None);
    }
}

#[cfg(test)]
mod issue_1928_tests {
    //! #1928 (CWE-770) — ADVERSARIAL: a hostile-but-enrolled federation peer
    //! answers a `/sync/since` pull with a body far larger than any legitimate
    //! delta, driving the daemon toward OOM. The catchup path used the
    //! unbounded `resp.json().await`; the cap now rejects it.
    use super::{MAX_SYNC_RESPONSE_BYTES, read_capped_sync_json_inner};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// v1.0.0 #3140 — a bounded client for the hostile-peer probes.
    ///
    /// `reqwest::Client::new()` has NO request timeout. A HOSTILE peer that
    /// accepts the connection and then stalls would park the test forever —
    /// the very posture these tests exist to prove we survive.
    fn bounded_test_client() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("bounded test client builds")
    }

    /// Spawn a one-shot TCP "peer" that returns `body` under a crafted
    /// `Content-Length: content_length_hdr` and returns its address.
    async fn hostile_peer(content_length_hdr: u64, body: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut scratch = [0u8; 2048];
                let _ = sock.read(&mut scratch).await; // drain request line/headers
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {content_length_hdr}\r\n\r\n"
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn oversize_sync_body_rejected_before_buffering() {
        // Advertise 100 MiB — the exact multi-gigabyte-class OOM vector.
        let advertised = 100 * 1024 * 1024u64;
        let addr = hostile_peer(advertised, b"{").await;
        let client = bounded_test_client();
        let resp = client
            .get(format!("http://{addr}/sync/since"))
            .send()
            .await
            .expect("connect to hostile peer");
        // Cap far below the advertised length → rejected on the Content-Length
        // pre-check, before a single body byte is buffered.
        let out = read_capped_sync_json_inner(resp, 4096).await;
        assert!(
            out.is_err(),
            "oversize federation sync body (Content-Length {advertised}) must be rejected (#1928)"
        );
    }

    #[tokio::test]
    async fn legitimate_small_sync_body_still_parses() {
        let body = br#"{"memories":[]}"#;
        let addr = hostile_peer(body.len() as u64, body).await;
        let client = bounded_test_client();
        let resp = client
            .get(format!("http://{addr}/sync/since"))
            .send()
            .await
            .expect("connect to peer");
        let out = read_capped_sync_json_inner(resp, MAX_SYNC_RESPONSE_BYTES)
            .await
            .expect("a legitimate under-cap body parses");
        assert!(out.get("memories").is_some());
    }
}

/// #3521 — catch-up helper pins (per-module coverage floor).
///
/// Three small helpers on the catch-up path had no direct test: the
/// stored-namespace probe's "we DO need the row" arm, the transient
/// `sync_state_observe` WARN, and the `/sync/since` URL builder. The URL
/// builder is the one that matters most for integrity: the three catch-up
/// paths share it precisely so a cursor can never be dropped on one path
/// and kept on another (a dropped `since` silently re-pulls, or worse,
/// re-anchors, the whole peer corpus).
#[cfg(test)]
mod cov_catchup_helpers_3521 {
    use super::{
        catchup_probe_existing_ns_sqlite, log_catchup_sync_state_observe_failed, sync_since_url,
    };

    /// With `needs = true` the probe actually READS: a row the substrate
    /// does not hold is `Ok(None)` (no live row), never an `Err` — an
    /// `Err` here would halt the watermark, so the distinction is load
    /// bearing.
    #[test]
    fn ns_probe_reads_when_needed_and_reports_no_live_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("catchup-probe-3521.db");
        let conn = crate::db::open(&db).expect("db::open");
        let got = catchup_probe_existing_ns_sqlite(&conn, "no-such-memory", true)
            .expect("a missing row is not a probe failure");
        assert!(got.is_none(), "no live row must be Ok(None), got {got:?}");
    }

    /// The transient-observe WARN must not panic on any peer id / error
    /// pair — it runs inside the catch-up loop's hot path.
    #[test]
    fn sync_state_observe_warning_is_infallible() {
        log_catchup_sync_state_observe_failed("peer-3521", "connection reset");
    }

    /// The `since` cursor is carried EXACTLY once, percent-encoded, and
    /// the local peer id is always present. Dropping either would turn a
    /// bounded delta pull into a full-corpus re-pull.
    #[test]
    fn sync_since_url_carries_the_cursor_and_the_local_peer_id() {
        let with_cursor = sync_since_url(
            "https://peer.test",
            "local-1",
            Some("2026-01-01T00:00:00Z"),
            None,
        );
        assert!(
            with_cursor.contains("since=2026-01-01T00%3A00%3A00Z"),
            "the cursor must be percent-encoded; got {with_cursor}"
        );
        assert!(
            with_cursor.contains("peer=local-1"),
            "the local peer id must be present; got {with_cursor}"
        );

        let without_cursor = sync_since_url("https://peer.test", "local-1", None, None);
        assert!(
            !without_cursor.contains("since="),
            "no cursor must mean no since= parameter"
        );
        assert!(
            without_cursor.contains("peer=local-1"),
            "the local peer id must be present without a cursor; got {without_cursor}"
        );
        assert!(
            !with_cursor.contains("after_seq=") && !without_cursor.contains("after_seq="),
            "no sequence cursor must mean no after_seq= parameter"
        );
    }

    /// #9082 — `after_seq` is carried exactly once, beside `since`, so a peer
    /// that knows the sequence walks it and an older peer still sees `since`.
    #[test]
    fn sync_since_url_carries_after_seq_9082() {
        let url = sync_since_url(
            "https://peer.test",
            "local-1",
            Some("2026-01-01T00:00:00Z"),
            Some(0),
        );
        assert_eq!(
            url,
            "https://peer.test/api/v1/sync/since?peer=local-1&since=2026-01-01T00%3A00%3A00Z&after_seq=0"
        );
        let url = sync_since_url("https://peer.test", "local-1", None, Some(42));
        assert_eq!(
            url,
            "https://peer.test/api/v1/sync/since?peer=local-1&after_seq=42"
        );
    }
}
