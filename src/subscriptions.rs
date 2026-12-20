// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.6.0.0 — webhook subscriptions.
//!
//! Subscribers register a URL + shared secret + event/namespace/agent
//! filters. When a matching event fires (e.g. `memory_store`), a
//! fire-and-forget thread POSTs an HMAC-SHA256-signed JSON payload.
//!
//! SSRF hardening:
//! - `https://` only: plaintext `http://` is refused for every host,
//!   loopback included (#3705, `validate_url_with`)
//! - RFC1918 / RFC4193 / link-local targets are refused
//!   unconditionally, both as literal IPs at registration and as
//!   resolved addresses at dispatch; there is no private-network
//!   override
//! - loopback targets are refused unless the operator opts in with
//!   `[subscriptions] allow_loopback_webhooks = true` (or
//!   `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS`)
//!
//! Signature:
//! - Header `X-Ai-Memory-Signature: sha256=<hex>` where
//!   `<hex>` = `HMAC-SHA256(key, "<timestamp>.<body>")`, `<timestamp>`
//!   is the value sent in `X-Ai-Memory-Timestamp`, and `<body>` is the
//!   raw JSON body
//! - `key` is `SHA256(plaintext shared secret)`: the DB stores that
//!   hash, and the plaintext is returned **once** at subscription time
//!   and never leaves the DB after. With no per-subscription secret the
//!   key is `SHA256` of the server-wide `[hooks.subscription]
//!   hmac_secret`

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::{Result, anyhow};
use tokio::sync::{Notify, Semaphore};

// #3659 — delivery-audit bookkeeping evidence (counters, /metrics, /health).
pub mod audit_status;
pub mod scan_failure; // #7366 failed-lookup retry + DLQ record
// #3979 — admitted-but-not-started deliveries, DLQ-recorded at the drain deadline.
mod crud;
mod delivery;
mod dispatch;
mod dlq;
mod types;
mod unstarted;
mod url_guard;

pub(crate) use crud::matches_filters;
pub use crud::{delete, get_owner, insert, list, list_by_event, owner_of};
pub use delivery::validate_hmac_secret_hex;
pub(crate) use delivery::{hmac_sha256_hex, sha256_hex};
pub use dispatch::{
    dispatch_approval_requested, dispatch_event, dispatch_event_to_subs,
    dispatch_event_with_details,
};
pub use dlq::{
    DISPATCH_SCAN_TRUNCATED_SUB_ID, MAX_SUBSCRIPTION_DLQ_ROWS, list_dlq,
    memory_subscription_replay, record_dispatch_scan_truncation, record_dlq, record_dlq_with_conn,
    record_subscription_event, record_subscription_event_with_conn, replay_subscription_events,
};
pub(crate) use types::SHUTDOWN_DRAIN_TIMEOUT;
pub use types::{
    ACK_TIMEOUT, AgentNotifiedEventDetails, ApprovalRequestedEventDetails,
    ConsolidatedEventDetails, DeleteEventDetails, DlqEntry, LinkCreatedEventDetails,
    LinkInvalidatedEventDetails, NewSubscription, PromoteEventDetails, RETRY_BACKOFFS,
    Subscription, SubscriptionEvent, WEBHOOK_ACK_MAX_BYTES, dlq_reason,
};
pub use unstarted::{DispatchDrainReport, UnstartedSweep, drain_dispatches_with_report};
#[allow(unused_imports)]
pub(crate) use url_guard::{
    host_port_with_default_http_port, is_cgnat, is_link_local_or_special, is_loopback_normalized,
    is_metadata_literal, is_rfc1918_or_ula, normalize_ip,
};

use dispatch::dispatch_inner;
use url_guard::{WebhookAuthority, hostname_shape_invalid, is_private, ssrf_dns_fail_open};

const SUBSCRIPTIONS_TRACE_TARGET: &str = "ai_memory::subscriptions";

static DISPATCH_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Woken when the last admitted webhook worker drops. Subscribe-first
/// (see [`wait_dispatch_idle`]) so a drop between the in-flight load and
/// the wait cannot lose the wake. `notify_waiters` with no subscribers
/// is a no-op — production fire-and-forget is unchanged.
static DISPATCH_IDLE: Notify = Notify::const_new();

pub(super) struct DispatchInFlightGuard;

impl DispatchInFlightGuard {
    fn new() -> Self {
        DISPATCH_IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for DispatchInFlightGuard {
    fn drop(&mut self) {
        // `fetch_sub` returns the previous count. prev == 1 means we
        // were the last admitted worker (CONCURRENCY-08: SeqCst pairs
        // with the load in `wait_dispatch_idle`).
        let prev = DISPATCH_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            DISPATCH_IDLE.notify_waiters();
        }
    }
}

/// Number of webhook deliveries whose async/blocking worker has not yet
/// completed. The daemon waits for zero before final audit certification.
#[must_use]
pub(crate) fn dispatch_in_flight() -> usize {
    DISPATCH_IN_FLIGHT.load(Ordering::SeqCst)
}

/// Await every ADMITTED webhook delivery finishing.
///
/// Subscribe-first [`Notify`] so a worker that drops between the
/// in-flight load and the wait cannot lose the wake (CONCURRENCY-17).
/// A dispatch that never admitted a worker is already idle and
/// returns immediately — the caller then fail-closes on the sink
/// assertion, not on a wall-clock receipt window (#3589).
///
/// Production shutdown wraps this in [`drain_dispatches`]'s timeout;
/// tests await it directly so a loaded host is not a 30 s flake.
#[doc(hidden)]
pub async fn wait_dispatch_idle() {
    loop {
        let notified = DISPATCH_IDLE.notified();
        if dispatch_in_flight() == 0 {
            return;
        }
        notified.await;
    }
}

/// Wait for every ADMITTED webhook delivery to finish, up to `timeout`.
///
/// Returns `true` when the fan-out drained and `false` when the deadline
/// was hit with deliveries still in flight. On `false` every delivery whose
/// worker had not started (queued for a permit or a blocking-pool slot) has
/// already been recorded to `subscription_dlq`, or logged at ERROR if that
/// write failed (#3979); [`drain_dispatches_with_report`] has the counts.
/// Callers decide the severity: the long-lived HTTP daemon treats a miss as
/// a fatal shutdown (a late worker could write after the final audit
/// checkpoint), while a one-shot CLI treats it as a loud WARN — its write
/// is already durable.
/// A crash never reaches this drain: deliveries not yet started are lost
/// on a crash (#3979).
///
/// v1.0.0 #3403 — extracted so the daemon-shutdown drain and the
/// one-shot-CLI drain are the SAME wait, not two similar loops. Delivery
/// is fire-and-forget by design, so a surface that dispatches and then
/// exits without draining would emit events that reliably die with the
/// process.
///
/// #3589 — the wait itself is the dispatcher idle [`Notify`], not a
/// poll of the clock. `timeout` is only a hang detector.
pub async fn drain_dispatches(timeout: std::time::Duration) -> bool {
    drain_dispatches_with_report(timeout).await.drained
}

/// The graceful-shutdown budget [`drain_dispatches`] callers use. See
/// `SHUTDOWN_DRAIN_TIMEOUT`.
#[must_use]
pub fn shutdown_drain_timeout() -> std::time::Duration {
    SHUTDOWN_DRAIN_TIMEOUT
}

// remaining four entries — subscription-event types distinct from
// MCP method names — now also consume named consts in
// [`webhook_events`] below. Pre-sweep these were the last raw-literal
// holdouts in this array; centralising them closes the drift class.
pub const WEBHOOK_EVENT_TYPES: &[&str] = &[
    crate::mcp::registry::tool_names::MEMORY_STORE,
    crate::mcp::registry::tool_names::MEMORY_PROMOTE,
    crate::mcp::registry::tool_names::MEMORY_DELETE,
    webhook_events::MEMORY_LINK_CREATED,
    webhook_events::MEMORY_LINK_INVALIDATED,
    webhook_events::MEMORY_CONSOLIDATED,
    webhook_events::APPROVAL_REQUESTED,
    webhook_events::AGENT_NOTIFIED,
];

/// v0.7.0 multi-agent literal-sweep (scanner B finding F-B10.x) —
/// canonical webhook-event-type slugs that are NOT MCP tool names.
///
/// Distinct from `signed_events::event_types` (audit-chain slugs use
/// dot-separated names like `"memory_link.created"`); webhook events
/// use underscore-separated names matching the v0.6.x wire contract
/// (`"memory_link_created"`). A rename or schema-evolution that adds
/// new webhook events touches this mod + the [`WEBHOOK_EVENT_TYPES`]
/// array (which is statically-asserted to contain every const here
/// via the unit test `webhook_event_consts_appear_in_array`).
pub mod webhook_events {
    /// Fired by `memory_link.create` substrate path after every
    /// successful link write (signed or unsigned). Subscribers consume
    /// via the K10 / J4 webhook fan-out.
    pub const MEMORY_LINK_CREATED: &str = "memory_link_created";

    /// Fired by `memory_kg_invalidate` after `valid_until` is set,
    /// regardless of which KG backend handled the SET. Joined the
    /// webhook set at v0.7 J4 / G14 so subscribers can replay the
    /// audit-edge timeline.
    pub const MEMORY_LINK_INVALIDATED: &str = "memory_link_invalidated";

    /// Fired by `memory_consolidate` after a successful consolidation
    /// write (post-#867 W6 consolidation primitive).
    pub const MEMORY_CONSOLIDATED: &str = "memory_consolidated";

    /// Fired by the K10 Approval API after a governance `Pending`
    /// decision queues a pending action. Consumed directly by the
    /// K10 Approval HTTP+SSE handler.
    pub const APPROVAL_REQUESTED: &str = "approval_requested";

    /// v1.0.0 #3465 — fired after a `memory_notify` inbox row commits,
    /// on every notify funnel (MCP `handle_notify`, the CLI + HTTP
    /// surfaces that route through it, and both SAL adapters). Emitted
    /// by [`crate::write_events::agent_notified`], which fans the SAME
    /// write to two independent lanes: this webhook lane (operator
    /// egress) and the in-process wake bus
    /// ([`crate::inbox_wake`]) that backs `GET /api/v1/inbox/stream`.
    ///
    /// The details block carries the recipient, a correlation id and a
    /// `sha256:` digest of the body — NEVER the body itself. A webhook
    /// subscriber that needs the text reads the row back by id through
    /// the ordinary owner-gated read path.
    pub const AGENT_NOTIFIED: &str = "agent_notified";
}

/// Insert a subscription, hashing any secret before persisting.
///
/// Returns the new subscription's id.
///
/// P5 (G9): when `event_types` is `Some`, the structured opt-in list is
/// JSON-encoded into the new `event_types` column AND mirrored into

/// the blocking-HTTP + audit-write step runs inside
/// [`tokio::task::spawn_blocking`] so the dispatcher uses the
/// existing runtime's blocking-thread pool instead of unbounded
/// OS-thread spawn.
///
/// Operators tune the bound via `AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY`.
/// Values outside `1..=4096` fall back to the default with a warn-log.
pub const DEFAULT_WEBHOOK_DISPATCH_CONCURRENCY: usize = 32;

/// PERF-3 (FX-10) — module-level shared semaphore that bounds the
/// in-flight webhook delivery count across every concurrent
/// `dispatch_event_to_subs` call. Built lazily on first dispatch from
/// `AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY` (default
/// [`DEFAULT_WEBHOOK_DISPATCH_CONCURRENCY`]). Held in `Arc` so worker
/// tasks can clone-and-move it into their async body.
static DISPATCH_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Resolve the bound from env (test seam: tests call
/// [`override_dispatch_concurrency_for_tests`] before any dispatch
/// runs to pin the bound to a known value).
fn dispatch_concurrency_bound() -> usize {
    if let Some(forced) = TEST_DISPATCH_CONCURRENCY_OVERRIDE.get() {
        return *forced;
    }
    match std::env::var("AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY") {
        Ok(raw) => match raw.parse::<usize>() {
            Ok(n) if (1..=4096).contains(&n) => n,
            _ => {
                tracing::warn!(
                    "AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY={raw:?} not in 1..=4096; \
                     falling back to default {DEFAULT_WEBHOOK_DISPATCH_CONCURRENCY}"
                );
                DEFAULT_WEBHOOK_DISPATCH_CONCURRENCY
            }
        },
        Err(_) => DEFAULT_WEBHOOK_DISPATCH_CONCURRENCY,
    }
}

/// Return a clone of the shared dispatch semaphore, building it on
/// first call from the resolved concurrency bound.
pub(super) fn dispatch_semaphore() -> Arc<Semaphore> {
    DISPATCH_SEMAPHORE
        .get_or_init(|| Arc::new(Semaphore::new(dispatch_concurrency_bound())))
        .clone()
}

/// Test-only override for the dispatch concurrency bound. Tests set
/// this BEFORE the first dispatch runs in the process so the
/// semaphore is sized to the assertion's expectations. Subsequent
/// changes after the semaphore is built are ignored (the bound is
/// per-process).
static TEST_DISPATCH_CONCURRENCY_OVERRIDE: OnceLock<usize> = OnceLock::new();

/// Test-only seam: pin the dispatch concurrency bound to `n`. Must be
/// called before any `dispatch_event*` runs in the current process.
/// Returns `Err(_)` if the bound has already been set (in which case
/// the prior value remains authoritative).
#[doc(hidden)]
pub fn override_dispatch_concurrency_for_tests(n: usize) -> Result<(), usize> {
    TEST_DISPATCH_CONCURRENCY_OVERRIDE.set(n)
}

/// PERF-3 (FX-10) — diagnostic accessor returning the number of
/// permits currently AVAILABLE on the shared dispatch semaphore. Used
/// by the regression test in
/// `tests/subscriptions_no_thread_spawn_per_subscriber.rs` to assert
/// the in-flight ceiling holds even when 50 subscribers fan out
/// concurrently.
#[doc(hidden)]
pub fn dispatch_semaphore_available_permits() -> usize {
    dispatch_semaphore().available_permits()
}

// v0.7.0 #1073 — `dispatch_http_client()` scaffolding REMOVED
//
// v0.7.x (issue #1174 follow-up #1196) — the dead-code shared-client
// accessor + its `OnceLock<Option<reqwest::blocking::Client>>` static
// were removed. Sub-agent code review (#1196 PR8) found zero
// production callers — only the `tests/sr3_perf_regressions.rs`
// scaffolding-pin test kept the symbol alive. The SR-2 #1082 SSRF

/// One-time process-global warm-up of the `reqwest::blocking` TLS
/// connector used by webhook delivery.
///
/// The first `reqwest::blocking::Client` constructed in a process
/// builds the TLS connector, which loads the system root-certificate
/// store. On some platforms (notably macOS, where the load goes
/// through Security.framework) that first load can take several
/// seconds and is process-cached thereafter. Because webhook delivery
/// rebuilds a fresh client per attempt (the #1082 per-call
/// `.resolve()` DNS pin precludes a fully process-shared client), a
/// cold first delivery would otherwise pay that init on attempt 1 — and
/// when it exceeds [`ACK_TIMEOUT`] the K6 retry budget is consumed by
/// the cold init rather than by real delivery failures, delaying (or,
/// under a short receiver poll window, failing) the first webhook of a
/// process by tens of seconds.
///
/// Calling this is idempotent via an internal [`std::sync::Once`].
/// [`dispatch_event_to_subs`] kicks it on a background thread the first
/// time it has work to deliver, so a long-lived daemon warms its
/// connector ahead of real load. Integration tests that assert delivery
/// latency call it synchronously during setup so the one-time cost
/// lands before the timed assertion window.
pub fn prewarm_dispatch_tls() {
    static WARM: std::sync::Once = std::sync::Once::new();
    WARM.call_once(|| {
        // Build on a dedicated OS thread, then join. `reqwest::blocking`'s
        // client constructor blocks waiting for its internal runtime
        // thread to spin up, which panics if invoked directly on a thread
        // that is currently driving a Tokio runtime (an async test, or a
        // daemon runtime worker). A freshly-spawned `std::thread` has no
        // ambient runtime, so blocking there is always allowed. Joining
        // makes the warm-up synchronous for the caller (tests rely on the
        // connector being warm once this returns).
        let _ = std::thread::spawn(|| {
            if let Err(e) = reqwest::blocking::Client::builder()
                .timeout(ACK_TIMEOUT)
                .no_proxy()
                .build()
            {
                tracing::warn!("webhook dispatch TLS warm-up failed: {e}");
            }
        })
        .join();
    });
}

pub(super) fn kick_dispatch_tls_warm() {
    static KICK: std::sync::Once = std::sync::Once::new();
    KICK.call_once(|| {
        std::thread::spawn(prewarm_dispatch_tls);
    });
}

/// Perform one HTTP POST with SSRF-hardened URL check + signature
/// + timestamp headers.
///
/// v0.7.0 K6 — return Ok(()) only when the receiver returns 2xx AND
/// a JSON ACK body (`{"status":"ack","correlation_id":"..."}`) whose
/// `correlation_id` matches the dispatched id within
/// [`ACK_TIMEOUT`]. Anything else (network error, non-2xx, ACK
/// timeout, mismatched correlation id) returns Err with a short
/// reason string the retry driver records.
pub(super) fn send(
    url: &str,
    body: &str,
    timestamp: &str,
    signature: Option<&str>,
    correlation_id: &str,
) -> Result<(), String> {
    // #3684 — a webhook URL is tenant-supplied and commonly carries its
    // credential in the PATH (Slack / Discord) or the query string; every
    // log line renders it as `scheme://host[:port]` only.
    let target = crate::url_display::url_origin(url);
    if let Err(e) = validate_url(url) {
        tracing::warn!("SSRF guard rejected webhook URL {target}: {e}");
        return Err(dlq_reason::SSRF_REJECTED.to_string());
    }
    // v0.7.0 #1082 (SR-1 #2, HIGH) — DNS-rebind TOCTOU fix. Resolve
    // the host once via the SSRF guard AND capture the validated
    // addresses, then bind reqwest's resolver to exactly those
    // addresses via `Client::builder().resolve(host, addr)`. Pre-
    // #1082 reqwest did its own independent DNS query at send time,
    // letting an attacker-controlled DNS server (TTL=0 / split-
    // horizon) return a public IP on the daemon's first lookup
    // (passing the guard) and a private IP on reqwest's second
    // lookup (the webhook payload posted internally). The new
    // resolver override pins reqwest's connect to the daemon's
    // already-validated IP set; reqwest's own DNS query never
    // happens for this client.
    let (resolved_host, validated_addrs) =
        match validate_url_dns_resolved(url, crate::config::allow_loopback_webhooks()) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("DNS SSRF guard rejected webhook URL {target}: {e}");
                return Err(dlq_reason::DNS_SSRF_REJECTED.to_string());
            }
        };
    #[cfg(test)]
    let validated_addrs =
        webhook_tls_8203_tests::receiver::map_receiver(&resolved_host, validated_addrs)?;
    // v0.7.0 SR-W3 (HIGH) — redirect SSRF-pin bypass. The
    // `builder.resolve(host, addr)` pins below shadow reqwest's DNS
    // for the *validated* host only. reqwest's default redirect
    // policy follows up to 10 hops and re-resolves DNS for the new
    // Location host — a host whose addresses were never SSRF-validated
    // — so a webhook endpoint that returns `302 Location:
    // http://169.254.169.254/...` would let reqwest connect to an
    // internal address the guard never cleared. Disabling redirects
    // closes that window: a 3xx is surfaced as a non-success status
    // (`http-{status}` below) and fails the dispatch safely, exactly
    // like any other non-2xx.
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(ACK_TIMEOUT)
        // #6372: a proxy would resolve the host again, bypassing the DNS pin.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    // v1.0.0 #3705 — a receiver behind a private PKI: the operator-installed
    // root (`[subscriptions] ca_cert`) is trusted in addition to the public
    // roots. Never a peer's certificate by inference; always an explicit act.
    if let Some(ca) = dispatch_root_certificate() {
        builder = builder.add_root_certificate(ca);
    }
    for addr in &validated_addrs {
        // Pin reqwest's per-host override. The override SHADOWS
        // reqwest's own DNS query for this host on this client,
        // closing the rebind window.
        builder = builder.resolve(&resolved_host, *addr);
    }
    // v0.7.0 #1073 + #1082 (SR-3 perf + SR-2 SSRF) — the SSRF
    // hardening at #1082 requires per-call per-host DNS pinning via
    // `builder.resolve(host, addr)`; that pin lives on the client
    // itself, so a fully process-wide shared client can't hold pins
    // that vary per dispatched URL. We still amortize the bulk of
    // the work (TLS provider init, default connector) by sharing
    // the resolver+TLS state through this thread-local builder.
    // A future custom-resolver refactor will move the per-call pin
    // onto a trait-object `dns::Resolve` so the client itself can be
    // process-shared (matching the federation `peer.rs` pattern, and
    // re-introduced through `RuntimeContext` at that point). For now
    // correctness (SSRF closure) wins over the per-attempt client
    // rebuild cost. The prior `dispatch_http_client()` scaffolding
    // was removed in #1196 — it had zero production callers, only a
    // test pin kept it alive.
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            // #3724 — the reqwest builder error is operator-log only.
            tracing::warn!(target: SUBSCRIPTIONS_TRACE_TARGET, "webhook client build failed for {target}: {}", crate::url_display::TransportFailure::classify(&e));
            return Err(dlq_reason::CLIENT_BUILD.to_string());
        }
    };
    let mut req = client
        .post(url)
        .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
        .header(
            "user-agent",
            format!("ai-memory/{}", env!("CARGO_PKG_VERSION")),
        )
        .header(crate::HEADER_AI_MEMORY_TIMESTAMP, timestamp)
        .header("x-ai-memory-correlation-id", correlation_id);
    if let Some(sig) = signature {
        req = req.header(crate::HEADER_AI_MEMORY_SIGNATURE, format!("sha256={sig}"));
    }
    let resp = match req.body(body.to_string()).send() {
        Ok(r) => r,
        Err(e) => {
            // #3684 / #3710 — origin-only target, class-only error: the
            // reqwest Display would name the full URL twice per failure,
            // once in the log and once in the stored DLQ row.
            let reason = crate::url_display::network_failure(&e);
            tracing::warn!("webhook POST to {target} failed: {reason}");
            return Err(reason);
        }
    };
    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        return Err(format!("{}{status}", dlq_reason::HTTP_PREFIX));
    }
    // K6 ACK contract: receivers MUST return
    // {"status":"ack","correlation_id":"..."}. A 2xx with a missing /
    // mismatched body is treated as failure so retries kick in.
    // #2032 LM2 — bound the buffered ACK body at
    // `WEBHOOK_ACK_MAX_BYTES`. A `Content-Length` over the cap is
    // rejected up front; a chunked/streamed body is read through a
    // `Take` limiter so an over-cap stream cannot exhaust memory.
    if let Some(len) = resp.content_length() {
        if len > WEBHOOK_ACK_MAX_BYTES as u64 {
            tracing::warn!(
                target: SUBSCRIPTIONS_TRACE_TARGET,
                "webhook ack from {target}: content-length {len} exceeds {WEBHOOK_ACK_MAX_BYTES}"
            );
            return Err(dlq_reason::ACK_TOO_LARGE.to_string());
        }
    }
    let ack_body = {
        use std::io::Read as _;
        let mut body = String::new();
        // Read one byte past the cap so an exactly-at-cap body still
        // reads fully while an over-cap body is detected and rejected.
        match resp
            .take(WEBHOOK_ACK_MAX_BYTES as u64 + 1)
            .read_to_string(&mut body)
        {
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(target: SUBSCRIPTIONS_TRACE_TARGET, "webhook ack from {target}: read failed: {e}");
                return Err(dlq_reason::ACK_READ.to_string());
            }
        }
        if body.len() > WEBHOOK_ACK_MAX_BYTES {
            tracing::warn!(
                target: SUBSCRIPTIONS_TRACE_TARGET,
                "webhook ack from {target}: streamed body exceeds {WEBHOOK_ACK_MAX_BYTES}"
            );
            return Err(dlq_reason::ACK_TOO_LARGE.to_string());
        }
        body
    };
    // #3724 — from here on every failure names the receiver's CHOSEN text
    // (its JSON, its `status`, its `correlation_id`) in the operator log
    // ONLY; the stored, caller-readable reason is the closed vocabulary.
    let ack: serde_json::Value = match serde_json::from_str(&ack_body) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(target: SUBSCRIPTIONS_TRACE_TARGET, "webhook ack from {target}: not JSON: {e}");
            return Err(dlq_reason::ACK_DECODE.to_string());
        }
    };
    let status_field = ack.get("status").and_then(|v| v.as_str()).unwrap_or("");
    if status_field != "ack" {
        tracing::warn!(
            target: SUBSCRIPTIONS_TRACE_TARGET,
            "webhook ack from {target}: status {status_field:?} is not \"ack\""
        );
        return Err(dlq_reason::ACK_STATUS_NOT_ACK.to_string());
    }
    let ack_corr = ack
        .get("correlation_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if ack_corr != correlation_id {
        tracing::warn!(
            target: SUBSCRIPTIONS_TRACE_TARGET,
            "webhook ack from {target}: correlation_id {ack_corr:?} != {correlation_id:?}"
        );
        return Err(dlq_reason::ACK_CORR_MISMATCH.to_string());
    }
    Ok(())
}

#[cfg(not(test))]
fn resolve_socket_addrs(target: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    target.to_socket_addrs().map(Iterator::collect)
}

/// SSRF guard with DNS resolution (#301 item 2). Resolves the host
/// via the stdlib resolver and rejects if ANY returned
/// `SocketAddr`'s IP is private / loopback / link-local. Guards
/// against DNS-rebind attacks where an attacker-controlled hostname
/// resolves to an internal IP at connect time.
///
/// Runs in the dispatch thread (blocking). Best-effort: if DNS fails
/// we let reqwest surface the error rather than fail closed, because
/// transient DNS outages should not silently drop webhook delivery.
pub fn validate_url_dns(url: &str) -> Result<()> {
    validate_url_dns_with(url, crate::config::allow_loopback_webhooks()).map(|_| ())
}

pub(crate) fn validate_url_dns_resolved(
    url: &str,
    allow_loopback: bool,
) -> Result<(String, Vec<std::net::SocketAddr>)> {
    validate_url_dns_with(url, allow_loopback)
}

/// H11 inner helper: takes `allow_loopback` explicitly so tests can
/// assert both branches without poking the process-wide atomic
/// (which would race with parallel tests). Production callers go
/// through `validate_url_dns`.
///
/// v0.7.0 #1082 — returns the resolved `(host, addresses)` so the
/// `send` path can install a reqwest `Client::builder().resolve()`
/// override pinning the connect to exactly the IPs the guard
/// cleared. Closes the DNS-rebind TOCTOU window.
fn validate_url_dns_with(
    url: &str,
    allow_loopback: bool,
) -> Result<(String, Vec<std::net::SocketAddr>)> {
    // #3684 — every message below renders the target as its origin only;
    // a chat-webhook URL carries its credential in the path.
    let shown = crate::url_display::url_origin(url);
    let url_display = shown.as_str();
    let authority = WebhookAuthority::parse(url)?;
    // Preserve host_str exactly: the reqwest override key must match its URL host.
    // IPv6 brackets also make this a valid socket authority for ToSocketAddrs.
    let resolved_host = authority.host;
    let resolv_target = format!("{resolved_host}:{}", authority.port.get());
    // v0.7.0 #1053 (Agent-2 #3) — fail-CLOSED on DNS resolution
    // failure. Pre-#1053 a SERVFAIL / timeout / hang at the daemon's
    // resolver returned Ok(()) here, but the subsequent
    // `reqwest::send` performs its OWN DNS resolution under
    // potentially-attacker-controlled DNS (TTL-zero / DNS rebind).
    // The attacker's first resolution at the daemon could SERVFAIL
    // (bypassing the SSRF guard), then their second resolution under
    // reqwest could return a private-range or link-local IP
    // (169.254.169.254 cloud metadata, 127.0.0.1:5432 Postgres,
    // 10.0.0.0/8 internal services). Closing the gap by treating
    // DNS failure as Err means an attacker can't smuggle internal
    // IPs through a DNS-rebind path even if the daemon's resolver
    // hiccups.
    //
    // Operators with environments where transient DNS pressure is
    // expected (containers with flaky CoreDNS, etc.) can opt back
    // into the legacy permissive posture via
    // `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL=1`. The unsafe override is
    // logged at WARN on every fire so an audit can detect the
    // legacy-permissive mode.
    // FX-Fwin (#1053 follow-up) — enforce RFC 1035 hostname shape
    // IN-GUARD before resolution. Windows' `getaddrinfo` does not
    // reject an oversized (>63-octet) DNS label at the API boundary,
    // so relying on the resolver to reject it (as the pre-FX-Fwin code
    // did) made the guard platform-dependent. A shape violation is
    // treated identically to a DNS resolution failure: fail-CLOSED
    // unless the operator opted into the legacy permissive posture.
    if hostname_shape_invalid(&resolved_host) {
        if ssrf_dns_fail_open() {
            tracing::warn!(
                target: SUBSCRIPTIONS_TRACE_TARGET,
                "SSRF guard: hostname {resolved_host} violates RFC 1035 label/length \
                 limits for {url_display}; AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL=1 — degrading to \
                 ALLOW (UNSAFE, legacy posture)"
            );
            return Ok((resolved_host, Vec::new()));
        }
        return Err(anyhow!(
            "SSRF guard: DNS resolution failed for {url_display}: hostname violates RFC 1035 \
             label/length limits; failing CLOSED (post-#1053 secure default — set \
             AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL=1 to revert)"
        ));
    }
    let resolution = resolve_socket_addrs(&resolv_target);
    let addrs: Vec<std::net::SocketAddr> = match resolution {
        Ok(addrs) => addrs,
        Err(e) => {
            let fail_open = ssrf_dns_fail_open();
            if fail_open {
                tracing::warn!(
                    target: SUBSCRIPTIONS_TRACE_TARGET,
                    "SSRF guard: DNS resolution failed for {url_display}: {e}; \
                     AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL=1 — degrading to ALLOW \
                     (UNSAFE, legacy posture) — reqwest's resolver may bind to \
                     private/loopback IPs the daemon could not pre-check"
                );
                // Empty address list — caller's resolver-override
                // loop is a no-op and reqwest falls back to its
                // own DNS query (the explicit UNSAFE legacy posture).
                return Ok((resolved_host, Vec::new()));
            }
            return Err(anyhow!(
                "SSRF guard: DNS resolution failed for {url_display}: {e}; failing CLOSED \
                 (post-#1053 secure default — set AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL=1 to revert)"
            ));
        }
    };
    for addr in &addrs {
        let ip = addr.ip();
        if is_private(ip) && !is_loopback_normalized(ip) {
            return Err(anyhow!(
                "host resolves to private/link-local IP {ip}: {url_display}"
            ));
        }
        // H11 (#628 blocker) — DNS-rebind protection for loopback.
        // Default-OFF; operators with `[subscriptions]
        // allow_loopback_webhooks = true` accept loopback-resolving
        // hostnames.
        if is_loopback_normalized(ip) && !allow_loopback {
            return Err(anyhow!(
                "host resolves to loopback IP {ip}: {url_display} — rejected by default \
                 (SSRF guard); set `[subscriptions] allow_loopback_webhooks = true` \
                 to opt in"
            ));
        }
    }
    // v0.7.0 #1082 — return the resolved host + addr list so the
    // caller can pin reqwest's connect to exactly these addresses.
    Ok((resolved_host, addrs))
}

/// SSRF guard. Rejects URLs that would cause the daemon to connect
/// to private-range addresses, link-local, loopback (except
/// explicitly), or non-HTTPS remote hosts.
/// v1.0.0 #3705 — the operator-installed root certificate the webhook
/// dispatcher trusts in addition to the public roots (`[subscriptions]
/// ca_cert`). Installed once per process at boot; first writer wins.
static DISPATCH_ROOT_CA: std::sync::OnceLock<reqwest::Certificate> = std::sync::OnceLock::new();

/// Install the dispatcher's extra root certificate from PEM bytes. Explicit
/// trust only: this is how a receiver behind a private PKI is reached over
/// https:// (plaintext webhook targets are refused everywhere, #3705).
///
/// # Errors
/// The bytes are not a parseable PEM certificate.
pub fn install_dispatch_root_certificate(pem: &[u8]) -> Result<()> {
    let cert = crate::tls::parse_validated_ca_certificate(pem)
        .map_err(|e| anyhow!("[subscriptions] ca_cert is not a PEM certificate: {e} (#3705)"))?;
    let _ = DISPATCH_ROOT_CA.set(cert);
    Ok(())
}

/// The installed extra root, if any (cloned per client build).
#[must_use]
pub fn dispatch_root_certificate() -> Option<reqwest::Certificate> {
    DISPATCH_ROOT_CA.get().cloned()
}

pub fn validate_url(url: &str) -> Result<()> {
    validate_url_with(url, crate::config::allow_loopback_webhooks())
}

/// H11 inner helper: takes `allow_loopback` explicitly so tests can
/// assert both branches without poking the process-wide atomic
/// (which would race with parallel tests). Production callers go
/// through `validate_url`.
fn validate_url_with(url: &str, allow_loopback: bool) -> Result<()> {
    // #3684 — refusals name the target as its origin only (see
    // `validate_url_dns_with`); the subscriber who supplied the URL knows
    // the rest, and the operator log must not.
    let shown = crate::url_display::url_origin(url);
    let url_display = shown.as_str();
    let authority = WebhookAuthority::parse(url)?;
    // v1.0.0 #3705 — "only encrypted data in transit": plaintext http:// is
    // refused to EVERY host, loopback included (the pre-#3705 loopback
    // exemption is gone — loopback is shared by every local process).
    if authority.plaintext {
        return Err(anyhow!(
            "{}",
            crate::transit_encryption::plaintext_url_refusal("webhook target", url)
        ));
    }
    // Host brackets are URL syntax, not part of an IPv6 address passed to IpAddr.
    let host = authority.host.trim_start_matches('[').trim_end_matches(']');
    // H11 (#628 blocker): loopback hostnames + IPs are rejected by
    // default. Operators who need to point a webhook at a local
    // listener (CI, dev) opt in via `[subscriptions]
    // allow_loopback_webhooks = true`. Default-OFF closes an
    // authenticated SSRF gadget against local services (Postgres on
    // 5432, the hooks daemon, etc.).
    let is_loopback_hostname = matches!(host, "localhost" | "localhost.localdomain" | "");
    let parsed_ip = IpAddr::from_str(host).ok();
    let is_loopback_ip = parsed_ip.is_some_and(is_loopback_normalized);
    let is_loopback = is_loopback_hostname || is_loopback_ip;
    if is_loopback && !allow_loopback {
        return Err(anyhow!(
            "webhook URL targets loopback address {url_display} — rejected by default \
             (SSRF guard); set `[subscriptions] allow_loopback_webhooks = true` \
             to opt in (testing / dev only)"
        ));
    }
    // Reject private-range IPs regardless of scheme (RFC1918 / RFC4193 /
    // link-local). Hostnames that resolve to private ranges are not
    // caught here — the dispatch thread will still be able to reach
    // them; operators who want to reach internal services should set
    // up reverse proxies or allow explicitly in config.
    if let Some(ip) = parsed_ip
        && is_private(ip)
        && !is_loopback_normalized(ip)
    {
        return Err(anyhow!(
            "webhook URL targets private / link-local address: {url_display}"
        ));
    }
    Ok(())
}

// SSRF fix (#628 H3 follow-up): canonicalize IPv6 addresses that wrap an

// ---------------------------------------------------------------------------
// Tests & test-only seams.
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(unused_imports)]
use delivery::hex_decode;
#[cfg(test)]
#[allow(unused_imports)]
use rusqlite::{Connection, params};
#[cfg(test)]
#[allow(unused_imports)]
use sha2::{Digest, Sha256};
#[cfg(test)]
#[allow(unused_imports)]
use std::net::Ipv4Addr;
#[cfg(test)]
#[allow(unused_imports)]
use url_guard::normalize_webhook_host_port;

#[cfg(test)]
fn resolve_socket_addrs(target: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
    webhook_ssrf_8203_tests::resolve(target)
}

#[cfg(test)]
const WEBHOOK_HMAC_VECTOR_JSON: &str = include_str!("../sdk/fixtures/webhook_hmac_vector.json");

#[cfg(test)]
fn open_test_conn(path: &std::path::Path) -> rusqlite::Connection {
    crate::storage::open_armed(path).expect("open test sqlite db")
}

#[cfg(test)]
mod ssrf_env_tests {
    use super::*;

    /// Serializes the two #1053 tests that mutate the process-global
    /// `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL` env var.
    static SSRF_ENV_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_validate_url_dns_fails_closed_on_dns_failure_1053() {
        // v0.7.0 #1053 (Agent-2 #3) — DNS resolution failure now
        // returns Err so an attacker cannot smuggle a private-range
        // IP through a DNS-rebind path where the daemon's resolver
        // hiccups and reqwest's later resolution lands on an
        // internal target.
        //
        // FX-F1 (2026-05-27) — hermetic hostname construction.
        // The pre-FX-F1 test used `"https://nonexistent-host.invalid./"`
        // and relied on RFC 6761 guaranteeing NXDOMAIN for the `.invalid`
        // TLD. In practice three platforms violate that guarantee:
        //   - Windows' built-in resolver consults NetBIOS / WINS /
        //     DNS search-suffix lists and synthesizes a "hit" for
        //     bare `.invalid` labels.
        //   - macOS' mDNSResponder + captive-portal DNS in some
        //     CI runner network configs (observed on
        //     `release/v0.7.0` SHA 5bfbb109c → job 78098087774)
        //     also synthesizes a "hit" so the test panicked with
        //     `got Ok(())` instead of the expected `Err`.
        //   - Some corporate DNS resolvers wildcard-redirect any
        //     unresolvable name to a "did-you-mean" landing page.
        //
        // To make the test hermetic across every platform we
        // construct a hostname that the SSRF guard's RFC 1035 shape
        // check rejects at the SHAPE level rather than at the
        // DNS-lookup level: each DNS label has a hard 63-octet ceiling
        // per RFC 1035 §2.3.4, so a single 70-character label is
        // rejected in-guard (FX-Fwin #1053 follow-up) regardless of
        // which resolver is configured — including Windows, whose
        // `getaddrinfo` does not enforce the ceiling at the API
        // boundary. No DNS query is even attempted.
        let _env_guard = SSRF_ENV_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let oversized_label = "a".repeat(70);
        let url = format!("https://{oversized_label}.fxf1-test./");
        let res = validate_url_dns(&url);
        assert!(
            res.is_err(),
            "#1053: SSRF guard MUST fail-closed on DNS resolution failure \
             (oversized label rejected at getaddrinfo shape check); got {res:?}"
        );
        let err_msg = format!("{}", res.unwrap_err());
        assert!(
            err_msg.contains("failing CLOSED")
                && err_msg.contains("AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL"),
            "#1053: failure message MUST reference fail-closed posture + env-var escape hatch; got {err_msg:?}"
        );
    }

    #[test]
    fn test_validate_url_dns_fail_open_env_overrides_1053() {
        // v0.7.0 #1053 — operators with flaky DNS environments can
        // opt back into the legacy permissive posture via
        // `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL=1`. Pin the env-var
        // contract so a future tweak to the var name fails this
        // test loudly.
        //
        // SAFETY: env mutation in tests is racy across parallel
        // threads; we serialise via the var name being highly
        // specific so other tests can't trip it. The set + remove
        // pair brackets the test region.
        // SAFETY: env mutation guarded inside a unit test.
        // The current cargo-test process is the only consumer of
        // `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL`. Hold SSRF_ENV_GUARD
        // across the whole set→validate→remove window so the
        // fail-CLOSED test cannot observe the var mid-flight.
        let _env_guard = SSRF_ENV_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL", "1");
        }
        // FX-F1: use the same shape-rejected hostname construction
        // as `test_validate_url_dns_fails_closed_on_dns_failure_1053`
        // for hermetic platform-independence (see that test's
        // docstring for rationale).
        let oversized_label = "a".repeat(70);
        let url = format!("https://{oversized_label}.fxf1-test./");
        let res = validate_url_dns(&url);
        unsafe {
            std::env::remove_var("AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL");
        }
        assert!(
            res.is_ok(),
            "#1053: AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL=1 MUST restore the legacy permissive posture; got {res:?}"
        );
    }
}

#[cfg(test)]
mod subscriptions_tests;
#[cfg(test)]
mod webhook_authority_8655_tests;
#[cfg(test)]
mod webhook_ssrf_8203_tests;
#[cfg(test)]
mod webhook_tls_8203_tests;
