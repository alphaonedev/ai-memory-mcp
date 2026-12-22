// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 K7 — server-wide webhook HMAC override.
//!
//! K6-and-earlier signed outbound webhook payloads with the
//! per-subscription `secret` registered via `memory_subscribe`. K7
//! adds a server-wide `[hooks.subscription] hmac_secret` config knob
//! that signs EVERY outbound payload — even subscriptions that didn't
//! register a per-subscription secret — so a paranoid operator can
//! attach a fleet-wide signing key without round-tripping each
//! receiver through `memory_subscribe`.
//!
//! These tests pin:
//!   1. configuration plumbing — `set_active_hooks_hmac_secret` /
//!      `active_hooks_hmac_secret` round-trip cleanly;
//!   2. effective dispatch — when the override is set and a
//!      subscription has no per-sub secret, the wiremock POST carries
//!      the `x-ai-memory-signature: sha256=<hex>` header;
//!   3. the signature payload matches `HMAC-SHA256(SHA256(secret),
//!      "<timestamp>.<body>")` — the same construction the
//!      per-subscription path produces, so receiver verification is
//!      identical regardless of which path configured the secret.
//!
//! The K7 wiring lives in `crates/ai-memory-engine/src/subscriptions.rs::dispatch_event_with_details`
//! (the `signature = match secret_hash {...}` block).

use crate::tmp_retain::SidecarTempFile;
use ai_memory::config::{
    HooksConfig, HooksSubscriptionConfig, active_hooks_hmac_secret, set_active_hooks_hmac_secret,
};
use ai_memory::subscriptions::{self, NewSubscription};
#[allow(unused_imports)]
use common::tmp_retain;
use rusqlite::Connection;
use std::sync::Mutex;
use std::time::Duration;

#[allow(unused_imports)]
use crate::common;
use common::tls_receiver::{Recorded, TlsReceiver, ack_echo};

/// Serialize the four tests that mutate the process-wide K7 HMAC
/// override. `cargo test` parallelizes by default; without this lock,
/// `..._signed` and `..._unsigned` race on the global state and one of
/// them sees stale config when its dispatch thread runs.
static K7_HMAC_GLOBAL_LOCK: Mutex<()> = Mutex::new(());

fn fresh_db() -> (SidecarTempFile, std::path::PathBuf) {
    // H11 (#628 blocker): wiremock binds to 127.0.0.1; loopback
    // webhook URLs are rejected by default, so opt in here.
    ai_memory::config::set_allow_loopback_webhooks(true);
    // Pay the one-time reqwest::blocking TLS-connector cold init here,
    // synchronously in setup, so it lands BEFORE the timed
    // `poll_for_first_request` window rather than inside the dispatch
    // worker's ACK_TIMEOUT retry budget. See
    // `ai_memory::subscriptions::prewarm_dispatch_tls`.
    ai_memory::subscriptions::prewarm_dispatch_tls();
    let f = SidecarTempFile::new().expect("tempfile");
    let p = f.path().to_path_buf();
    let _ = ai_memory::db::open(&p).expect("db::open");
    (f, p)
}

#[test]
fn k7_hooks_subscription_config_round_trips_through_serde() {
    #[derive(serde::Deserialize)]
    struct Wrapper {
        hooks: HooksConfig,
    }

    // Operator-visible TOML deserializes cleanly into the K7
    // `HooksConfig` shape. Asserting this here pins the wire format
    // operators are expected to put in `~/.config/ai-memory/config.toml`.
    let toml_src = r#"
[hooks.subscription]
hmac_secret = "fleet-wide-secret"
"#;
    let cfg: Wrapper = toml::from_str(toml_src).expect("parse [hooks.subscription]");
    let secret = cfg
        .hooks
        .subscription
        .as_ref()
        .and_then(|s| s.hmac_secret.clone());
    assert_eq!(secret.as_deref(), Some("fleet-wide-secret"));

    // The constructor compiles cleanly when used programmatically —
    // mirrors how AppConfig serializes the field.
    let _ = HooksConfig {
        subscription: Some(HooksSubscriptionConfig {
            hmac_secret: Some("x".into()),
        }),
        enforce_mode: None,
        required_events: None,
    };
}

#[test]
fn k7_active_hmac_secret_setter_and_getter_round_trip() {
    let _guard = K7_HMAC_GLOBAL_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_active_hooks_hmac_secret(Some("k7-test-secret".into()));
    assert_eq!(
        active_hooks_hmac_secret().as_deref(),
        Some("k7-test-secret")
    );

    set_active_hooks_hmac_secret(None);
    assert_eq!(active_hooks_hmac_secret(), None);
}

// Justification for `#[allow(clippy::await_holding_lock)]` on the two
// async K7 tests: we deliberately hold a `std::sync::Mutex` across
// `.await` points to serialize tests that mutate the process-wide
// `ACTIVE_HOOKS_HMAC_SECRET` static. The lint exists to prevent
// deadlocks when async tasks are scheduled on the same OS thread, but
// these tests run with `flavor = "multi_thread"` and never call back
// into themselves while the guard is held. A `tokio::sync::Mutex` would
// satisfy the lint but would also force the synchronous setter test
// (`k7_active_hmac_secret_setter_and_getter_round_trip`) into an
// async context for no semantic gain.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread")]
async fn k7_hmac_signature_header_present_when_global_secret_configured() {
    let _guard = K7_HMAC_GLOBAL_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // ----------------------------------------------------------------
    // Setup: stand up a wiremock POST listener with the K6 ACK
    // responder. Register a subscription pointing at it WITHOUT a
    // per-subscription secret. Configure the K7 server-wide HMAC
    // override and dispatch one event. Assert the recorded request
    // carries a `x-ai-memory-signature: sha256=<hex>` header even
    // though the subscription itself was unsigned.
    // ----------------------------------------------------------------
    // #1201 — dedicated TcpListener + UUID-suffixed path keeps the
    // mock server out of wiremock's MOCK_SERVER_POOL and ensures
    // straggler dispatches from prior tests can't land on a
    // recycled port + path collision.
    // #3705 — the receiver serves TLS (every `http://` target is refused,
    // loopback included); the dispatcher trusts the per-binary leaf as its
    // operator root. Per-test UUID path (#1201).
    let tls = common::tls_receiver::dispatch_tls(&std::env::temp_dir());
    let server = TlsReceiver::start_with(tls, ack_echo()).await;
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let path_str = format!("/k7-hmac/{unique}");

    let (_keep, db_path) = fresh_db();
    let url = format!("{}{}", server.uri(), path_str);
    let _sub_id = {
        let conn = Connection::open(&db_path).unwrap();
        subscriptions::insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "*",
                // No per-sub secret — the K7 global override is the
                // only signing key. Pre-K7 this would have produced an
                // unsigned payload.
                secret: None,
                namespace_filter: None,
                agent_filter: None,
                created_by: Some("k7-hmac-test"),
                event_types: None,
            },
        )
        .expect("insert subscription")
    };

    set_active_hooks_hmac_secret(Some("k7-fleet-secret".into()));

    // Dispatch a `memory_store` event. The dispatcher spawns a
    // background thread for the actual HTTP send + retry ladder.
    {
        let conn = Connection::open(&db_path).unwrap();
        subscriptions::dispatch_event(
            &conn,
            "memory_store",
            "memory-k7-hmac",
            "ns-k7",
            None,
            &db_path,
        );
    }

    // Poll the mock server for ~5s for the dispatch thread to land
    // a request on OUR per-test path (#1201 — straggler-resilient).
    let req: Recorded = poll_for_first_request(&server, &path_str).await;

    // The header must be present and shaped `sha256=<64-hex-chars>`.
    let sig_header = req
        .headers
        .get("x-ai-memory-signature")
        .expect("signature header must be present when global secret is set")
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        sig_header.starts_with("sha256="),
        "signature header malformed: {sig_header}"
    );
    let hex_part = sig_header.trim_start_matches("sha256=");
    assert_eq!(
        hex_part.len(),
        64,
        "sha256 hex digest must be 64 chars; got {hex_part:?}"
    );
    assert!(
        hex_part.chars().all(|c| c.is_ascii_hexdigit()),
        "sha256 digest must be lowercase hex; got {hex_part:?}"
    );

    // Assert the digest matches the K7 canonical construction:
    // HMAC-SHA256(SHA256(secret), "<timestamp>.<body>"). We
    // reconstruct the canonical string from the recorded request
    // headers (timestamp) + body and the configured secret, then
    // expect bit-for-bit equality.
    let timestamp = req
        .headers
        .get("x-ai-memory-timestamp")
        .expect("timestamp header must be present")
        .to_str()
        .unwrap();
    let body = std::str::from_utf8(&req.body).expect("request body utf8");
    let canonical = format!("{timestamp}.{body}");
    let expected = expected_k7_signature("k7-fleet-secret", &canonical);
    assert_eq!(
        hex_part, expected,
        "K7 server-wide signature must equal HMAC-SHA256(SHA256(secret), \"<ts>.<body>\")"
    );

    // Tear down the override so subsequent tests in the same process
    // don't observe stale state.
    set_active_hooks_hmac_secret(None);
}

#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread")]
async fn k7_hmac_unset_refuses_dispatch_when_no_per_sub_secret() {
    // R3-S1.HMAC (v0.7.0 fix campaign 2026-05-13): the dispatcher
    // refuses to deliver an unsigned payload. With no per-sub secret
    // AND no server-wide override the dispatch must NOT reach the
    // wiremock — instead it lands a DLQ row with an explicit
    // "dispatch refused" error message.
    //
    // Replaces the legacy "unsigned dispatch is allowed" sanity
    // counter-test that pinned the v0.6 posture pre-fix.
    let _guard = K7_HMAC_GLOBAL_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // #1201 — dedicated TcpListener + UUID-suffixed path keeps the
    // mock server out of wiremock's MOCK_SERVER_POOL.
    // #3705 — the receiver serves TLS (every `http://` target is refused,
    // loopback included); the dispatcher trusts the per-binary leaf as its
    // operator root. Per-test UUID path (#1201).
    let tls = common::tls_receiver::dispatch_tls(&std::env::temp_dir());
    let server = TlsReceiver::start_with(tls, ack_echo()).await;
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let path_str = format!("/k7-unsigned/{unique}");

    let (_keep, db_path) = fresh_db();
    let url = format!("{}{}", server.uri(), path_str);
    let sub_id = {
        let conn = Connection::open(&db_path).unwrap();
        subscriptions::insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "*",
                secret: None,
                namespace_filter: None,
                agent_filter: None,
                created_by: Some("k7-unsigned-test"),
                event_types: None,
            },
        )
        .expect("insert subscription")
    };

    set_active_hooks_hmac_secret(None);

    {
        let conn = Connection::open(&db_path).unwrap();
        subscriptions::dispatch_event(
            &conn,
            "memory_store",
            "memory-k7-unsigned",
            "ns-k7",
            None,
            &db_path,
        );
    }

    // #3908 — observe the refusal through the dispatcher's own idle signal,
    // not a fixed wall-clock window. The refusal + `record_dlq` run INSIDE
    // the fire-and-forget `work` closure (`subscriptions.rs`, the R3-S1.HMAC
    // arm), and `dispatch_event` increments `DISPATCH_IN_FLIGHT` SYNCHRONOUSLY
    // before spawning that worker, so `drain_dispatches` waits on the
    // dispatcher's `DISPATCH_IDLE` notify until the worker has dropped its
    // `DispatchInFlightGuard`. Once it returns, the DLQ row is materialised —
    // or the refusal genuinely wrote none, which the assertions below catch.
    // The old 40 x 100 ms poll could give up before a loaded runner's worker
    // landed the row (#3908); the `SHUTDOWN_DRAIN_TIMEOUT` here is a hang
    // detector (> the retry ladder), not an observation window — a worker
    // still in flight fails loudly with exactly that meaning, and the six
    // sibling webhook tests already observe dispatch this way.
    let drained = subscriptions::drain_dispatches(subscriptions::shutdown_drain_timeout()).await;

    // The wiremock must NOT have seen the unsigned body (the refusal is
    // correct). #1201 — filter by per-test path against any straggler from a
    // sibling test landing on this server (with the dedicated listener this is
    // essentially impossible; the filter is defense in depth).
    let received: Vec<_> = server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path() == path_str)
        .collect();
    assert!(
        received.is_empty(),
        "dispatcher must NOT post an unsigned body — got {} request(s)",
        received.len()
    );
    assert!(
        drained,
        "dispatch worker never drained within {:?} (subscriptions::wait_dispatch_idle) — the refusal + record_dlq run inside the worker, so a stuck worker means no DLQ row",
        subscriptions::shutdown_drain_timeout(),
    );
    // The worker has drained: the DLQ row is now present (or the refusal wrote
    // none, which the assertions below catch).
    let conn = Connection::open(&db_path).unwrap();
    let dlq = subscriptions::list_dlq(&conn, Some(&sub_id)).unwrap();
    assert_eq!(dlq.len(), 1, "exactly one DLQ row for the refused dispatch");
    assert!(
        dlq[0].last_error.contains("dispatch refused")
            || dlq[0].last_error.contains("R3-S1.HMAC")
            || dlq[0].last_error.contains("hmac_secret"),
        "DLQ row must carry an explicit refusal message: {}",
        dlq[0].last_error
    );
}

/// #3941 — the dispatch worker must sign with the server-wide HMAC secret as
/// it stood WHEN THE DISPATCH WAS DECIDED, not with whatever a sibling has set
/// by the time the fire-and-forget worker happens to run. On a `current_thread`
/// runtime the `rt.spawn`'d worker cannot execute until this cell first awaits,
/// so the `set_active_hooks_hmac_secret(None)` below is provably in effect
/// before the worker's read. Pre-fix (the worker reads `active_hooks_hmac_secret`
/// lazily inside `work`) it sees `None` and REFUSES, so no request lands — RED.
/// With the dispatch-time snapshot (#3941 fix A) it signs with the captured
/// secret — GREEN. Deterministic red-first pin (author != reviewer; f2r's shape).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn k7_hmac_worker_signs_with_dispatch_time_secret_snapshot_3941() {
    let _guard = K7_HMAC_GLOBAL_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // #3941 — the red-first determinism REQUIRES current_thread: the spawned
    // worker must not be runnable until this cell first awaits, so the
    // `set_active_hooks_hmac_secret(None)` below is provably before the worker's
    // read. Two `flavor = "multi_thread"` siblings live in this file; asserting
    // the flavour makes a copy-pasted `flavor` a LOUD failure instead of
    // silently turning the RED half into decoration (f2r).
    assert_eq!(
        tokio::runtime::Handle::current().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::CurrentThread,
        "#3941: the red-first determinism requires the current_thread runtime",
    );
    let tls = common::tls_receiver::dispatch_tls(&std::env::temp_dir());
    let server = TlsReceiver::start_with(tls, ack_echo()).await;
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let path_str = format!("/k7-snapshot/{unique}");

    let (_keep, db_path) = fresh_db();
    let url = format!("{}{}", server.uri(), path_str);
    {
        let conn = Connection::open(&db_path).unwrap();
        subscriptions::insert(
            &conn,
            &NewSubscription {
                url: &url,
                events: "*",
                // No per-sub secret: the server-wide override is the only key,
                // which is exactly the arm that reads the process-global.
                secret: None,
                namespace_filter: None,
                agent_filter: None,
                created_by: Some("k7-snapshot-test"),
                event_types: None,
            },
        )
        .expect("insert subscription");
    }

    // The secret in effect WHEN the dispatch is decided.
    set_active_hooks_hmac_secret(Some("k7-snapshot-secret".into()));
    {
        let conn = Connection::open(&db_path).unwrap();
        subscriptions::dispatch_event(
            &conn,
            "memory_store",
            "memory-k7-snap",
            "ns-k7",
            None,
            &db_path,
        );
    }
    // A sibling flips it to None BEFORE the worker runs. On current_thread the
    // spawned worker has not executed yet — this synchronous line precedes the
    // first `.await`.
    set_active_hooks_hmac_secret(None);

    // Drive the worker to completion via the dispatcher's own idle signal.
    let drained = subscriptions::drain_dispatches(subscriptions::shutdown_drain_timeout()).await;
    assert!(drained, "dispatch worker never drained");

    // It must have SIGNED with the dispatch-time snapshot and POSTed, not
    // refused on the now-None global. drain guarantees the worker finished, so
    // the receiver has already recorded the request.
    let received: Vec<_> = server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path() == path_str)
        .collect();
    assert_eq!(
        received.len(),
        1,
        "worker must SIGN and POST with the dispatch-time secret snapshot \
         (#3941), not refuse on the sibling's None — got {} request(s)",
        received.len()
    );
    let req = &received[0];
    let sig_header = req
        .headers
        .get("x-ai-memory-signature")
        .expect("signed request must carry x-ai-memory-signature")
        .to_str()
        .unwrap();
    let hex_part = sig_header.trim_start_matches("sha256=");
    let timestamp = req
        .headers
        .get("x-ai-memory-timestamp")
        .expect("timestamp header")
        .to_str()
        .unwrap();
    let body = std::str::from_utf8(&req.body).expect("request body utf8");
    let canonical = format!("{timestamp}.{body}");
    assert_eq!(
        hex_part,
        expected_k7_signature("k7-snapshot-secret", &canonical),
        "signature must be keyed by the SNAPSHOTTED secret, not the sibling's None"
    );

    set_active_hooks_hmac_secret(None);
}

/// Poll the wiremock server for ~5s waiting for at least one request to
/// land on `expected_path`. Panics on timeout so the failure mode is
/// loud. The path filter (#1201) makes the poll resilient to
/// stragglers from concurrent webhook tests in the same binary.
async fn poll_for_first_request(server: &TlsReceiver, expected_path: &str) -> Recorded {
    for _ in 0..50 {
        let received = server.received_requests().await.unwrap_or_default();
        if let Some(req) = received.into_iter().find(|r| r.url.path() == expected_path) {
            return req;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("K7 dispatch thread never reached the receiver");
}

/// Independent reference implementation of the K7 canonical signature
/// — `HMAC-SHA256(SHA256(secret), canonical)` — using `sha2` directly
/// so the test can't accidentally pass by sharing the production
/// `hmac_sha256_hex` with itself.
fn expected_k7_signature(plaintext_secret: &str, canonical: &str) -> String {
    use sha2::{Digest, Sha256};

    // Step 2: RFC 2104 HMAC-SHA256 block size.
    const BLOCK: usize = 64;

    // Step 1: SHA-256 the plaintext secret to produce the keying
    // material the K7 dispatcher passes into the HMAC keyed-hash
    // construction. The dispatcher then hex-decodes that string back
    // to bytes, so we mirror it.
    let key_hex = {
        let mut h = Sha256::new();
        h.update(plaintext_secret.as_bytes());
        format!("{:x}", h.finalize())
    };
    let key_bytes = hex_decode(&key_hex);

    let mut key = if key_bytes.len() > BLOCK {
        let mut h = Sha256::new();
        h.update(&key_bytes);
        h.finalize().to_vec()
    } else {
        key_bytes
    };
    key.resize(BLOCK, 0);
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let inner = {
        let mut h = Sha256::new();
        h.update(ipad);
        h.update(canonical.as_bytes());
        h.finalize()
    };
    let outer = {
        let mut h = Sha256::new();
        h.update(opad);
        h.update(inner);
        h.finalize()
    };
    format!("{outer:x}")
}

fn hex_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return s.as_bytes().to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    // `bytes.len()` is guaranteed even above, so the remainder is empty.
    let (pairs, _rest) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => return s.as_bytes().to_vec(),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => return s.as_bytes().to_vec(),
        };
        out.push((hi << 4) | lo);
    }
    out
}
