// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`crate::transit_encryption`] (split from `src/transit_encryption.rs`).

use super::*;

/// #4434: a pin is provable only with `sal-postgres` (fail closed otherwise).
const PIN_PROVABLE: bool = cfg!(feature = "sal-postgres");

/// #4434 - without `sal-postgres` nothing can be proven pinned.
#[cfg(not(feature = "sal-postgres"))]
#[test]
fn without_sal_postgres_no_dsn_is_ever_pinned_4434() {
    for dsn in [
        "postgres://u@h/db?sslmode=verify-full",
        "postgres://u@h/db?sslmode=verify-full&ssl-mode=disable",
        "postgres://u@h/db?sslmode=disable&SSLMODE=verify-full",
        "postgres://u@h/db?sslmode=verify-full&%73slmode=disable",
        "postgres://u@h/db?sslmode=disable#x&sslmode=verify-full",
    ] {
        assert!(
            matches!(dsn_floor_verdict(dsn), SslmodeFloor::Unverifiable { .. }),
            "{dsn}: must be Unverifiable, never Pinned"
        );
        assert!(!dsn_pins_sslmode_verify_full(dsn), "{dsn}");
        let refusal = pg_floor_refusal(&dsn_floor_verdict(dsn)).expect("a refusal");
        assert!(!refusal.contains("u@h"), "the refusal never echoes the DSN");
    }
}

#[test]
fn dsn_floor_takes_the_last_sslmode_3705() {
    assert_eq!(
        dsn_pins_sslmode_verify_full("postgres://u@h/db?sslmode=verify-full"),
        PIN_PROVABLE
    );
    assert_eq!(
        dsn_pins_sslmode_verify_full(
            "postgres://u@h/db?application_name=x&sslmode=Verify-Full&sslrootcert=/ca.crt"
        ),
        PIN_PROVABLE
    );
    assert!(!dsn_pins_sslmode_verify_full("postgres://u@h/db"));
    assert!(!dsn_pins_sslmode_verify_full(
        "postgres://u@h/db?sslmode=require"
    ));
    assert!(!dsn_pins_sslmode_verify_full(
        "postgres://u@h/db?sslmode=verify-full&sslmode=require"
    ));
    assert!(!dsn_pins_sslmode_verify_full(
        "postgres://u@h/db?sslmode=verify-ca"
    ));
}

/// #3866 — the transport classifier reads the DSN the way libpq and sqlx
/// do: `host`/`hostaddr` override the authority (last wins), a leading
/// `/` is a socket directory, an empty authority with no host parameter
/// is libpq's default socket, and only `postgres`/`postgresql` parse.
#[test]
fn dsn_transport_classifier_3866() {
    use DsnTransport::{Tcp, UnixSocket, Unparseable};
    let tcp = |h: &str| Tcp {
        host: h.to_string(),
    };
    let sock = |d: &str| UnixSocket { dir: d.to_string() };
    assert_eq!(
        dsn_transport("postgres://u:p@db.example:5432/mem"),
        tcp("db.example")
    );
    assert_eq!(dsn_transport("postgresql://u@[::1]/mem"), tcp("[::1]"));
    assert_eq!(
        dsn_transport("postgres:///mem?host=db.example"),
        tcp("db.example")
    );
    assert_eq!(
        dsn_transport("postgres:///mem?hostaddr=10.0.0.5"),
        tcp("10.0.0.5")
    );
    assert_eq!(
        dsn_transport("postgres://u@ignored/mem?host=/var/run/postgresql"),
        sock("/var/run/postgresql")
    );
    assert_eq!(
        dsn_transport("postgres:///mem?host=%2Fvar%2Frun%2Fpostgresql"),
        sock("/var/run/postgresql")
    );
    // last host wins, both directions
    assert_eq!(
        dsn_transport("postgres:///mem?host=/tmp&host=db.example"),
        tcp("db.example")
    );
    assert_eq!(
        dsn_transport("postgres:///mem?host=db.example&host=/tmp"),
        sock("/tmp")
    );
    // libpq default socket: nothing names a host
    assert_eq!(
        dsn_transport("postgres:///mem"),
        sock(LIBPQ_DEFAULT_SOCKET_DIR)
    );
    assert_eq!(
        dsn_transport("postgres:///mem?sslmode=verify-full"),
        sock(LIBPQ_DEFAULT_SOCKET_DIR)
    );
    // not a DSN the drivers parse
    assert_eq!(
        dsn_transport("postgres://u:p@/mem"),
        Unparseable,
        "userinfo with an empty host"
    );
    assert_eq!(dsn_transport("mysql://h/db"), Unparseable);
    assert_eq!(dsn_transport("not a url"), Unparseable);
    assert_eq!(dsn_transport(""), Unparseable);
}

/// #3866 — the floor is transport-aware: verify-full pins only on TCP;
/// a socket is `UnixSocket` whatever the query says; the bool consumer
/// is `Pinned` and nothing else.
#[test]
fn dsn_sslmode_floor_is_transport_aware_3866() {
    assert_eq!(
        dsn_sslmode_floor("postgres://u@h/db?sslmode=verify-full"),
        SslmodeFloor::Pinned {
            host: "h".to_string()
        }
    );
    assert_eq!(
        dsn_sslmode_floor("postgres://u@h/db?sslmode=require"),
        SslmodeFloor::NotPinned {
            host: "h".to_string()
        }
    );
    assert_eq!(
        dsn_sslmode_floor("postgres:///mem?host=/var/run/postgresql&sslmode=verify-full"),
        SslmodeFloor::UnixSocket {
            dir: "/var/run/postgresql".to_string()
        }
    );
    assert_eq!(
        dsn_sslmode_floor("postgres://u:p@/mem?sslmode=verify-full"),
        SslmodeFloor::Unparseable
    );
    assert!(!dsn_pins_sslmode_verify_full(
        "postgres:///mem?host=/var/run/postgresql&sslmode=verify-full"
    ));
    assert!(!dsn_pins_sslmode_verify_full("garbage?sslmode=verify-full"));
    // the three refusals name their cause and the fix, never a DSN
    let sock = pg_unix_socket_refusal("/var/run/postgresql");
    assert!(sock.contains("Unix-domain socket") && sock.contains("host=/var/run/postgresql"));
    assert!(sock.contains(REMEDY_PG_SSLMODE) && sock.contains("#3827"));
    assert!(pg_dsn_unparseable_refusal().contains(REMEDY_PG_SSLMODE));
}

#[test]
fn plaintext_scheme_predicate_3705() {
    assert!(url_is_plaintext_http("http://127.0.0.1:9077"));
    assert!(url_is_plaintext_http("  HTTP://localhost/x"));
    assert!(!url_is_plaintext_http("https://127.0.0.1:9077"));
    assert!(!url_is_plaintext_http("httpx://h"));
    assert!(!url_is_plaintext_http("peer.example:9077"));
}

/// #3863 — the three `http:` spellings the 7-byte prefix test waved
/// through. Every one of them PARSES (WHATWG, the grammar reqwest uses at
/// request time) to a cleartext `http://host` request, so each must be
/// refused by the gate and classified as plaintext by the predicate.
#[test]
fn forward_url_http_variants_are_refused_3863() {
    for raw in ["http:/peer:9077", "http:peer:9077", r"http:\\evil/x"] {
        // The premise, pinned: the parser normalises the spelling to http.
        let parsed = reqwest::Url::parse(raw).expect(raw);
        assert_eq!(parsed.scheme(), "http", "{raw:?}");
        assert!(parsed.host_str().is_some(), "{raw:?} resolves to a host");
        assert!(
            url_is_plaintext_http(raw),
            "{raw:?} parses to http:// and must classify as plaintext"
        );
        let cfg = crate::config::AppConfig {
            mcp_federation_forward_url: Some(raw.to_string()),
            ..Default::default()
        };
        let err = enforce_config_urls(&cfg)
            .expect_err("a forward URL that parses to http:// must refuse boot");
        let msg = err.to_string();
        assert!(msg.contains(ISSUE_TAG), "{raw:?}: {msg}");
        assert!(msg.contains(REMEDY_USE_HTTPS), "{raw:?}: {msg}");
        assert!(
            !msg.contains("evil/x"),
            "origin only, never the path: {msg}"
        );
    }
}

/// #3863 — the non-`http` schemes were never the hole (reqwest refuses
/// them at request time, fail-closed); pin that they STAY refused — now at
/// boot, by name — so a future relaxation cannot open them. `https` is the
/// one accepted class; unset stays accepted.
#[test]
fn forward_url_non_http_schemes_stay_refused_3863() {
    for raw in [
        "httpx://h",
        "ws://h:9077",
        "peer.example:9077",
        "",
        "   ",
        "/just/a/path",
    ] {
        let cfg = crate::config::AppConfig {
            mcp_federation_forward_url: Some(raw.to_string()),
            ..Default::default()
        };
        assert!(
            enforce_config_urls(&cfg).is_err(),
            "{raw:?} is not https and must refuse boot"
        );
    }
    for ok in ["https://peer:9077", "  HTTPS://Peer:9077/api?x=1  "] {
        let cfg = crate::config::AppConfig {
            mcp_federation_forward_url: Some(ok.to_string()),
            ..Default::default()
        };
        assert!(enforce_config_urls(&cfg).is_ok(), "{ok:?} is https");
    }
    assert!(enforce_config_urls(&crate::config::AppConfig::default()).is_ok());
}

/// #3863 — the classifier the gate and doctor share: the `http:`
/// spellings are PlaintextHttp, `https` is the one accepted class, the
/// non-http schemes name themselves, and nothing else parses.
#[test]
fn outbound_url_classifier_3863() {
    use OutboundUrlClass::{Https, OtherScheme, PlaintextHttp, Unparseable};
    for raw in [
        "http://peer:9077",
        "  HTTP://localhost/x",
        "http:/peer:9077",
        "http:peer:9077",
        r"http:\\evil/x",
        r"http:\evil/x",
    ] {
        assert_eq!(classify_outbound_url(raw), PlaintextHttp, "{raw:?}");
    }
    assert_eq!(classify_outbound_url("https://peer:9077"), Https);
    assert_eq!(classify_outbound_url(" HTTPS://Peer/x "), Https);
    assert_eq!(
        classify_outbound_url("httpx://h"),
        OtherScheme("httpx".to_string())
    );
    assert_eq!(
        classify_outbound_url("ws://h"),
        OtherScheme("ws".to_string())
    );
    assert_eq!(
        classify_outbound_url("peer.example:9077"),
        OtherScheme("peer.example".to_string())
    );
    for raw in ["", "   ", "/just/a/path", "peer:9077"] {
        // `peer:9077` parses as scheme `peer` — OtherScheme — so it is
        // not in this list; the bare forms do not parse at all.
        assert!(
            matches!(classify_outbound_url(raw), Unparseable | OtherScheme(_)),
            "{raw:?} must never be Https or PlaintextHttp: {:?}",
            classify_outbound_url(raw)
        );
    }
    // The validator's three refusal arms each name the tag and the fix.
    for raw in ["http:/peer:9077", "ws://h", ""] {
        let msg = validate_outbound_url_scheme("MCP forward URL", raw)
            .expect_err(raw)
            .to_string();
        assert!(
            msg.contains(ISSUE_TAG) && msg.contains(REMEDY_USE_HTTPS),
            "{msg}"
        );
    }
    assert!(validate_outbound_url_scheme("MCP forward URL", "https://h").is_ok());
}

/// #3709 item 5 — every refusal prints the command that resolves it.
#[test]
fn every_refusal_names_its_fix_3709() {
    assert!(plaintext_listener_refusal("127.0.0.1", 9077).contains(REMEDY_SUPPLY_TLS));
    assert!(plaintext_url_refusal("webhook target", "http://x").contains(REMEDY_USE_HTTPS));
    assert!(pg_sslmode_refusal().contains(REMEDY_PG_SSLMODE));
    // #3705 review / #3709 item 2: every remedy names what EXISTS in this
    // commit. The `ai-memory tls` verbs ship with item 2, so the three
    // certificate remedies MUST name them (presence); `db check-tls`
    // (item 4) does not ship, so no remedy may promise it (absence).
    for remedy in [REMEDY_SUPPLY_TLS, REMEDY_TLS_RENEW, REMEDY_ENTERPRISE_PKI] {
        assert!(remedy.contains("ai-memory tls"), "{remedy}");
    }
    assert!(
        REMEDY_SUPPLY_TLS.contains("`ai-memory tls import --cert <fullchain.pem> --key <key.pem>`")
    );
    assert!(REMEDY_SUPPLY_TLS.contains("`ai-memory tls init`"));
    assert!(REMEDY_TLS_RENEW.contains("`ai-memory tls status`"));
    for remedy in [
        REMEDY_SUPPLY_TLS,
        REMEDY_TLS_RENEW,
        REMEDY_PG_SSLMODE,
        REMEDY_USE_HTTPS,
        REMEDY_ENTERPRISE_PKI,
    ] {
        assert!(!remedy.contains("check-tls"), "{remedy}");
    }
    assert!(REMEDY_SUPPLY_TLS.contains("--tls-cert <fullchain.pem> --tls-key <key.pem>"));
    assert!(REMEDY_PG_SSLMODE.contains("sslmode=verify-full&sslrootcert=<ca.crt>"));
}

/// #3705 review — a refusal never echoes path, query or userinfo: the
/// URL it refuses to transmit routinely carries the credential.
#[test]
fn url_refusals_render_origin_only_never_credentials_3705() {
    let url = "http://svc-user:hunter2@hooks.example.net:8443/deliver/abc?token=SECRET-TOKEN#frag";
    let origin = url_origin_for_refusal(url);
    assert_eq!(origin, "http://hooks.example.net:8443");
    let msg = plaintext_url_refusal("webhook target", url);
    for leaked in [
        "hunter2",
        "svc-user",
        "SECRET-TOKEN",
        "/deliver",
        "abc",
        "frag",
    ] {
        assert!(!msg.contains(leaked), "leaked {leaked:?}: {msg}");
    }
    assert!(msg.contains("http://hooks.example.net:8443"), "{msg}");
    assert_eq!(
        url_origin_for_refusal("http://[::1]:9077/x?k=v"),
        "http://[::1]:9077"
    );
    assert_eq!(url_origin_for_refusal("https://h/p?token=t"), "https://h");
    // A scheme with no host parses host-less or fails: either way the
    // query never leaks.
    let hostless = url_origin_for_refusal("nonsense://///?token=t");
    assert!(
        hostless.starts_with("nonsense://") && !hostless.contains("token"),
        "{hostless}"
    );
    // #3711 — one renderer: a scheme-less string renders url_display's
    // `<no scheme>://<unparseable>` markers, never its bytes.
    assert_eq!(
        url_origin_for_refusal("not a url at all"),
        "<no scheme>://<unparseable>"
    );
    assert!(!url_origin_for_refusal("user:pw@host?token=t").contains("pw"));
}

#[test]
fn refusals_name_the_surface_and_the_mandate_3705() {
    let r = plaintext_listener_refusal("127.0.0.1", 9077);
    assert!(r.contains(ISSUE_TAG) && r.contains("http://127.0.0.1:9077"));
    assert!(r.contains("loopback included") && r.contains(MANDATE));
    let r = plaintext_url_refusal("federation peer", "http://127.0.0.1:1");
    assert!(r.contains("federation peer") && r.contains("http://127.0.0.1:1"));
    assert!(r.contains("loopback included"));
    let r = pg_sslmode_refusal();
    assert!(r.contains(PG_SSLMODE_FLOOR) && !r.contains("postgres://"));
}
