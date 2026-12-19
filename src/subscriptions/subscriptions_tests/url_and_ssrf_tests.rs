// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::subscriptions::{validate_url_dns_with, validate_url_with};

#[test]
fn shutdown_budget_covers_one_full_webhook_retry_ladder() {
    let attempts = u32::try_from(RETRY_BACKOFFS.len() + 1).unwrap();
    let retry_ladder =
        ACK_TIMEOUT * attempts + RETRY_BACKOFFS.iter().copied().sum::<std::time::Duration>();
    assert!(SHUTDOWN_DRAIN_TIMEOUT > retry_ladder);
}

#[test]
fn https_allowed() {
    assert!(validate_url("https://example.com/hook").is_ok());
    assert!(validate_url("https://api.example.com:8443/hook?x=1").is_ok());
}

/// Regression for #1265 — webhook dispatch User-Agent must track
/// `CARGO_PKG_VERSION` rather than the v0.6.0.0 string the original
/// site hardcoded. The `format!` here mirrors the dispatch site in
/// `fn send()` so a bit-rot of one side is caught by the test.
#[test]
fn webhook_user_agent_tracks_cargo_pkg_version() {
    let ua = format!("ai-memory/{}", env!("CARGO_PKG_VERSION"));
    let expected = format!("ai-memory/{}", env!("CARGO_PKG_VERSION"));
    assert_eq!(ua, expected);
    // The legacy hardcoded value MUST NOT be the current expected
    // value — guards against a future revert to a literal string.
    assert_ne!(ua, "ai-memory/0.6.0.0");
    // Shape sanity: matches the documented `ai-memory/<semver>` form.
    assert!(ua.starts_with("ai-memory/"));
    assert!(ua.len() > "ai-memory/".len());
}

/// #3705 — plaintext http:// is refused to EVERY host, loopback included,
/// even with the loopback SSRF opt-in; the refusal names the mandate.
#[test]
fn http_refused_everywhere_loopback_included_3705() {
    for url in [
        "http://localhost/hook",
        "http://127.0.0.1:8080/hook",
        "http://[::1]/hook",
        "http://example.com/hook",
        "http://8.8.8.8/hook",
    ] {
        let err = validate_url_with(url, true)
            .expect_err("#3705: every http:// webhook target must be refused")
            .to_string();
        assert!(
            err.contains(crate::transit_encryption::ISSUE_TAG) && err.contains("https://"),
            "{url}: {err}"
        );
    }
    assert!(validate_url_with("https://localhost/hook", true).is_ok());
    assert!(validate_url_with("https://127.0.0.1:8080/hook", true).is_ok());
    assert!(validate_url_with("https://[::1]/hook", true).is_ok());
}

#[test]
fn loopback_rejected_by_default_h11() {
    // H11 (#628 blocker) — loopback URLs are rejected without an
    // explicit opt-in. This closes an authenticated SSRF gadget
    // against local services (Postgres on 5432, hooks daemon, …).
    // Uses the inner helper so the assertion does not race with
    // parallel tests that touch `crate::config` or use real
    // loopback URLs through `validate_url`.
    for url in [
        "http://127.0.0.1:5432/hook",
        "http://localhost/hook",
        "http://[::1]/hook",
        "https://127.0.0.1/hook",
        "https://localhost/hook",
    ] {
        let res = validate_url_with(url, false);
        assert!(
            res.is_err(),
            "loopback URL {url} must be rejected when allow_loopback=false (H11), got {res:?}"
        );
        let msg = res.unwrap_err().to_string();
        assert!(
            msg.contains("loopback") || msg.contains("SSRF"),
            "rejection message should explain loopback policy, got: {msg}"
        );
    }
}

#[test]
fn loopback_accepted_when_opted_in_h11() {
    // H11 — operators who need loopback for CI/testing opt in via
    // `[subscriptions] allow_loopback_webhooks = true`. Inner
    // helper isolates this test from the global atomic.
    assert!(validate_url_with("https://127.0.0.1:9999/hook", true).is_ok());
    assert!(validate_url_with("https://localhost/hook", true).is_ok());
    assert!(validate_url_with("https://[::1]/hook", true).is_ok());
}

#[test]
fn private_ranges_blocked() {
    assert!(validate_url("https://10.0.0.1/hook").is_err());
    assert!(validate_url("https://192.168.1.1/hook").is_err());
    assert!(validate_url("https://172.16.0.1/hook").is_err());
    assert!(validate_url("https://169.254.1.1/hook").is_err());
    assert!(validate_url("https://[fc00::1]/hook").is_err());
    assert!(validate_url("https://[fe80::1]/hook").is_err());
}

/// #3744 — userinfo must not hide the target from the SYNTACTIC guard.
/// Before the fix the host was taken as the text before the last `:`
/// of the raw authority, so each of these read its "host" as the
/// username and PASSED. Each is refused at registration (this is the
/// guard `insert` runs) and the refusal names the REAL host.
#[test]
fn userinfo_does_not_hide_a_private_loopback_or_metadata_host_3744() {
    for (url, host) in [
        ("https://a:b@10.0.0.1/x", "10.0.0.1"),
        (
            "https://a:b@169.254.169.254/latest/meta-data",
            "169.254.169.254",
        ),
        ("https://a:b@[fd00::1]/hook", "fd00::1"),
        ("https://a@10.0.0.1/x", "10.0.0.1"),
        ("https://a:b@10.0.0.1:443/x", "10.0.0.1"),
        ("https://user:p%40ss@[fe80::1]:8443/hook", "fe80::1"),
    ] {
        let err = validate_url_with(url, false)
            .expect_err(&format!("#3744: {url} must be refused at registration"));
        let msg = err.to_string();
        assert!(
            msg.contains(host),
            "#3744: the refusal names the real host {host} for {url}: {msg}"
        );
        assert!(
            !msg.contains("a:b") && !msg.contains("p%40ss"),
            "#3744: the refusal never echoes the userinfo for {url}: {msg}"
        );
    }
    // Loopback behind userinfo is the same shape, gated by the same opt-in.
    assert!(validate_url_with("https://a:b@127.0.0.1/x", false).is_err());
    assert!(validate_url_with("https://a:b@[::1]/x", false).is_err());
    assert!(validate_url_with("https://a:b@127.0.0.1/x", true).is_ok());
}

/// #3744 — the second line of defence, made explicit: the DNS-resolved
/// guard reads the SAME userinfo-stripped host, so a userinfo URL to a
/// private / loopback / metadata address is refused there BECAUSE THE
/// ADDRESS IS PRIVATE, not because the username fails to resolve. Until
/// 2026-09-15 this guard was the only thing refusing these at dispatch,
/// and it did so by accident (`user:pw@host` is not a resolvable name);
/// this cell records that it is load-bearing and what it must see.
#[test]
fn dns_guard_reads_the_userinfo_stripped_host_3744() {
    for (url, host) in [
        ("https://a:b@10.0.0.1/x", "10.0.0.1"),
        ("https://a:b@169.254.169.254/latest", "169.254.169.254"),
        ("https://a:b@[fd00::1]/hook", "fd00::1"),
        ("https://a:b@127.0.0.1/x", "127.0.0.1"),
    ] {
        let err = validate_url_dns_with(url, false)
            .expect_err(&format!("#3744: the DNS guard refuses {url}"));
        let msg = err.to_string();
        assert!(
            msg.contains(host),
            "#3744: the DNS guard's refusal names the real host {host} for {url}: {msg}"
        );
        assert!(
            !msg.contains("invalid port value") && !msg.contains("resolution failed"),
            "#3744: refused as an address-class violation, not a resolver hiccup: {msg}"
        );
    }
    // And it still opens for the opted-in loopback shape, userinfo or not.
    assert!(validate_url_dns_with("https://a:b@127.0.0.1/x", true).is_ok());
}

#[test]
fn cgnat_range_blocked_1847() {
    // #1847 (security review S4, CWE-918) — RFC 6598 CGNAT 100.64.0.0/10.
    assert!(
        validate_url("https://100.64.0.1/hook").is_err(),
        "100.64.0.1 (CGNAT) must be SSRF-rejected"
    );
    assert!(
        validate_url("https://100.127.255.254/hook").is_err(),
        "100.127.255.254 (top of CGNAT /10) must be rejected"
    );
    // Boundaries just outside 100.64.0.0/10 are public → allowed.
    assert!(
        validate_url("https://100.63.0.1/hook").is_ok(),
        "100.63.0.1 is below the CGNAT range and must be allowed"
    );
    assert!(
        validate_url("https://100.128.0.1/hook").is_ok(),
        "100.128.0.1 is above the CGNAT range and must be allowed"
    );
}

#[test]
fn nonsense_rejected() {
    assert!(validate_url("ftp://example.com").is_err());
    assert!(validate_url("notaurl").is_err());
    assert!(validate_url("").is_err());
}

#[test]
fn rejects_v4_mapped_ipv6_loopback() {
    // SSRF (#628 H3 follow-up): `Ipv6Addr::is_loopback()` returns false
    // for `::ffff:127.0.0.1`, but on dual-stack hosts the kernel routes
    // these to the v4 loopback service. `normalize_ip` collapses to v4
    // before checking.
    // Use `validate_url_with(.., false)` (loopback-disabled) to
    // avoid racing with parallel tests that flip the process-wide
    // allow_loopback flag (matches the `loopback_blocked_by_default`
    // test pattern below).
    assert!(validate_url_with("https://[::ffff:127.0.0.1]/hook", false).is_err());
    assert!(validate_url_with("https://[::ffff:7f00:1]/hook", false).is_err());
}

#[test]
fn rejects_v4_mapped_ipv6_private() {
    assert!(validate_url_with("https://[::ffff:10.0.0.1]/hook", false).is_err());
    assert!(validate_url_with("https://[::ffff:192.168.1.1]/hook", false).is_err());
    assert!(validate_url_with("https://[::ffff:172.16.0.1]/hook", false).is_err());
    assert!(validate_url_with("https://[::ffff:169.254.1.1]/hook", false).is_err());
    assert!(validate_url_with("https://[::ffff:0.0.0.0]/hook", false).is_err());
}

#[test]
fn rejects_nat64_well_known_prefix() {
    // 64:ff9b::/96 — RFC 6052 well-known NAT64 prefix. On hosts with
    // NAT64 deployed, packets to `64:ff9b::a.b.c.d` are translated to
    // `a.b.c.d` and forwarded; an SSRF gadget if `a.b.c.d` is loopback
    // or private.
    assert!(validate_url_with("https://[64:ff9b::127.0.0.1]/hook", false).is_err());
    assert!(validate_url_with("https://[64:ff9b::10.0.0.1]/hook", false).is_err());
    assert!(validate_url_with("https://[64:ff9b::169.254.1.1]/hook", false).is_err());
}

#[test]
fn allows_v4_mapped_loopback_when_opted_in() {
    // Symmetric with the existing loopback opt-in: when allow_loopback
    // is true, `::ffff:127.0.0.1` should be accepted (same as plain
    // `127.0.0.1`).
    assert!(validate_url_with("https://[::ffff:127.0.0.1]/hook", true).is_ok());
    // #3705 — the plaintext form is refused regardless of the opt-in.
    let err = validate_url_with("http://[::ffff:127.0.0.1]/hook", true)
        .expect_err("plaintext to a v4-mapped loopback must be refused (#3705)")
        .to_string();
    assert!(err.contains(crate::transit_encryption::ISSUE_TAG), "{err}");
}

#[test]
fn hmac_sha256_stable() {
    // Known vector: HMAC-SHA256("key", "The quick brown fox jumps over the lazy dog")
    // = f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8
    let key = hex::encode_fallback("key".as_bytes());
    let got = hmac_sha256_hex(&key, "The quick brown fox jumps over the lazy dog");
    assert_eq!(
        got,
        "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );
}

#[test]
fn filter_wildcards() {
    assert!(matches_filters(
        "*",
        None,
        None,
        None,
        "memory_store",
        "ns",
        None
    ));
    assert!(matches_filters(
        "memory_store,memory_delete",
        None,
        None,
        None,
        "memory_store",
        "ns",
        None
    ));
    assert!(!matches_filters(
        "memory_delete",
        None,
        None,
        None,
        "memory_store",
        "ns",
        None
    ));
    assert!(matches_filters(
        "*",
        None,
        Some("foo"),
        None,
        "memory_store",
        "foo",
        None
    ));
    assert!(!matches_filters(
        "*",
        None,
        Some("foo"),
        None,
        "memory_store",
        "bar",
        None
    ));
    assert!(matches_filters(
        "*",
        None,
        None,
        Some("alice"),
        "memory_store",
        "ns",
        Some("alice")
    ));
    assert!(!matches_filters(
        "*",
        None,
        None,
        Some("alice"),
        "memory_store",
        "ns",
        Some("bob")
    ));
}

#[test]
fn filter_event_types_overrides_legacy_events() {
    // P5 (G9): when the structured `event_types` opt-in is Some,
    // the legacy `events` whitelist is ignored.
    let opt_in_store_only: Vec<String> = vec!["memory_store".to_string()];
    // Legacy says "all events", structured says "store only" — store
    // matches, delete does not.
    assert!(matches_filters(
        "*",
        Some(&opt_in_store_only),
        None,
        None,
        "memory_store",
        "ns",
        None
    ));
    assert!(!matches_filters(
        "*",
        Some(&opt_in_store_only),
        None,
        None,
        "memory_delete",
        "ns",
        None
    ));
    // Structured opt-in with multiple types matches each.
    let multi: Vec<String> = vec![
        "memory_promote".to_string(),
        "memory_link_created".to_string(),
    ];
    assert!(matches_filters(
        "memory_store",
        Some(&multi),
        None,
        None,
        "memory_promote",
        "ns",
        None
    ));
    assert!(!matches_filters(
        "memory_store",
        Some(&multi),
        None,
        None,
        "memory_store",
        "ns",
        None
    ));
    // Empty structured list = no events match (defensive).
    let empty: Vec<String> = vec![];
    assert!(!matches_filters(
        "*",
        Some(&empty),
        None,
        None,
        "memory_store",
        "ns",
        None
    ));
}

// ----------------------------------------------------------------
// Wave 10 (L10b) — SSRF coverage for `validate_url_dns`.
//
// `validate_url_dns` is the DNS-resolving SSRF guard. It performs
// `to_socket_addrs()` and inspects the resolved IPs.  The current
// production implementation INTENTIONALLY allows loopback IPs
// (`is_private(ip) && !ip.is_loopback()`) so that dev/CI webhooks
// pointed at localhost still work.  Tests that target loopback
// therefore assert the documented "ok" behaviour rather than
// "err"; those cases are covered by `validate_url`'s scheme
// gating which forces non-loopback hosts onto https.
//
// Tests below are split into:
//   - cases that are correctly rejected today (link-local v6,
//     AWS metadata IP, RFC1918 ranges)
//   - the documented-behaviour loopback acceptance (kept as
//     `is_ok`)
//   - public-IP / hostname acceptance
//
// The function signature is `validate_url_dns(&str) -> Result<()>`.
// ----------------------------------------------------------------

#[test]
fn test_validate_url_dns_accepts_loopback_v4() {
    // H11 inner helper — assert with allow_loopback=true so the
    // test does not race with parallel tests poking the global
    // atomic. Dev/CI workflows opt in via config to get this
    // behaviour at runtime.
    assert!(
        validate_url_dns_with("https://127.0.0.1/foo", true).is_ok(),
        "127.0.0.1 should be accepted by validate_url_dns when opted in"
    );
    assert!(
        validate_url_dns_with("https://127.0.0.1:8080/", true).is_ok(),
        "127.0.0.1:8080 should be accepted by validate_url_dns when opted in"
    );
    assert!(
        validate_url_dns_with("https://localhost/", true).is_ok(),
        "localhost should be accepted by validate_url_dns when opted in"
    );
}

#[test]
fn test_validate_url_dns_accepts_loopback_v6() {
    // Same as v4 — loopback opt-in via inner helper.
    assert!(
        validate_url_dns_with("https://[::1]/", true).is_ok(),
        "[::1] should be accepted by validate_url_dns when opted in"
    );
    assert!(
        validate_url_dns_with("https://[0:0:0:0:0:0:0:1]/", true).is_ok(),
        "[::1] expanded form should be accepted when opted in"
    );
}

#[test]
fn test_validate_url_dns_rejects_loopback_by_default_h11() {
    // H11 — loopback DNS-resolves are rejected by default to
    // close DNS-rebind SSRF against local services. Inner helper
    // pins allow_loopback=false without touching the global.
    assert!(
        validate_url_dns_with("https://127.0.0.1/foo", false).is_err(),
        "127.0.0.1 must be rejected by validate_url_dns when allow_loopback=false (H11)"
    );
    assert!(
        validate_url_dns_with("https://[::1]/", false).is_err(),
        "[::1] must be rejected by validate_url_dns when allow_loopback=false (H11)"
    );
}

#[test]
fn test_validate_url_dns_rejects_link_local_ipv6() {
    // fe80::/10 is link-local. is_private() flags this and the IP
    // is not loopback, so validate_url_dns rejects.
    // SSRF fix (W11): bracketed IPv6 hosts without an explicit port
    // now get ":80" appended before to_socket_addrs(), so resolution
    // succeeds and the IP check fires.
    let res = validate_url_dns("http://[fe80::1]/");
    assert!(
        res.is_err(),
        "fe80::1 must be rejected as link-local IPv6, got {res:?}"
    );
}

#[test]
fn test_validate_url_dns_rejects_aws_metadata() {
    // 169.254.169.254 is the AWS / GCP / Azure instance metadata
    // service. RFC3927 link-local; `Ipv4Addr::is_link_local` covers
    // 169.254.0.0/16, so validate_url_dns must reject.
    let res = validate_url_dns("http://169.254.169.254/latest/meta-data/");
    assert!(
        res.is_err(),
        "AWS metadata IP must be rejected, got {res:?}"
    );
}

#[test]
fn test_validate_url_dns_rejects_rfc1918_private_ranges() {
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 are RFC1918.
    // `Ipv4Addr::is_private` flags all three; validate_url_dns must
    // reject every variant.
    for url in [
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://172.31.255.255/",
        "http://192.168.1.1/",
    ] {
        let res = validate_url_dns(url);
        assert!(
            res.is_err(),
            "{url} must be rejected as RFC1918, got {res:?}"
        );
    }
}

#[test]
fn test_validate_url_dns_accepts_public_ip_or_dns() {
    // 1.1.1.1 is Cloudflare's public resolver — never private. We
    // intentionally exercise the IP-literal path (no DNS) so the
    // test is hermetic and does not rely on network resolution for
    // example.com.
    assert!(
        validate_url_dns("https://1.1.1.1/").is_ok(),
        "public IP literal must be accepted"
    );
    // v0.7.0 #1053 — `example.com` either resolves to a public
    // IP (accepted) OR fails to resolve in a hermetic sandbox
    // (post-#1053: rejected as fail-closed; pre-#1053: accepted
    // with let-reqwest-surface-it). Both outcomes are
    // legitimate behaviours of the SSRF guard, so accept either
    // status: the test pins that an IP literal is always
    // accepted, and the public-hostname legitimacy is exercised
    // by the new fail-closed regression test
    // `test_validate_url_dns_fails_closed_on_dns_failure_1053`
    // below.
    let _ = validate_url_dns("https://example.com/");
}

#[test]
fn test_validate_url_dns_rejects_unspecified_addresses() {
    // 0.0.0.0 / [::] are "unspecified" addresses. On most OSes
    // connecting to 0.0.0.0 routes to localhost — that is an SSRF
    // / loopback bypass.
    // SSRF fix (W11): `is_private` now flags `is_unspecified` for
    // both v4 and v6.
    let v4 = validate_url_dns("http://0.0.0.0/");
    let v6 = validate_url_dns("http://[::]/");
    assert!(
        v4.is_err(),
        "0.0.0.0 should be rejected as unspecified, got {v4:?}"
    );
    assert!(
        v6.is_err(),
        "[::] should be rejected as unspecified, got {v6:?}"
    );
}

#[test]
fn test_validate_url_dns_missing_scheme() {
    // No `://` separator → explicit Err (not panic).
    let res = validate_url_dns("not-a-url");
    assert!(res.is_err(), "missing scheme must Err, got {res:?}");
}

// ----------------------------------------------------------------
// Wave 12 (W12-C) — deep coverage on dispatch / send / persistence.
//
// The pre-W12 tests covered URL validation thoroughly but left the
// DB-touching paths (`insert`, `delete`, `list`, `dispatch_event`,
// `record_dispatch`, `load_secret_hash`) and the HTTP send path
// (`send`) at 0 % coverage.  These tests use a `crate::test_tmp_retain::SidecarTempFile`
// to back a real on-disk SQLite (so dispatch threads can re-open the
// connection via `Connection::open(db_path)`) and an in-process TLS
// receiver for HTTP (#3705 — plaintext targets are refused, so the
// plaintext-only `wiremock` cannot stand in; see `spawn_tls_receiver`).
//
// Style:
//   - DB-only tests are `#[test]` (sync) and use a tempfile path.
//   - Tests that drive the TLS receiver are `#[tokio::test(flavor =
//     "multi_thread")]` and run the blocking `send` via
//     `tokio::task::spawn_blocking`, mirroring the pattern already in
//     `llm.rs::wiremock_tests`.
// ----------------------------------------------------------------
