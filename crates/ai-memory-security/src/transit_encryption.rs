// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3705 — **only encrypted data in transit.**
//!
//! Operator mandate (2026-09-13, ranks with the North Star): *"there is to
//! never be any unencrypted data in transit anywhere in the ai-memory
//! architecture."* "Anywhere" is literal — no exemption for loopback,
//! localhost, a dev profile, a single-node install or a lab. Loopback is
//! shared by every local process on a multi-agent host; *peer is loopback*
//! is not *peer is trusted* (the #2502 ruling).
//!
//! This module is the ONE place the mandate is spelled out: the floor every
//! transit surface consults, the one truthy grammar, and the refusal text.
//! Transit encryption is a **floor, not a knob** — a deployment cannot fall
//! below it by omission, and it cannot be lowered by configuration either:
//! the former downgrade paths refuse boot when set, because an attacker
//! chooses when a downgrade path is taken.
//!
//! | surface | funnel | before #3705 |
//! |---|---|---|
//! | the daemon listener (every API route, MCP-over-HTTP, `/metrics`) | [`crate::daemon_runtime`] `tls_bind_guard` | plaintext by default; loopback exempt; `AI_MEMORY_REQUIRE_TLS` opt-in with a narrower grammar than its siblings |
//! | outbound federation peers (quorum, sync-daemon) | [`crate::tls::validate_peer_url_scheme`] | `http://` to loopback accepted; `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS` hatch |
//! | webhook targets | [`crate::subscriptions::validate_url`] | `http://` to loopback accepted |
//! | PostgreSQL store DSN | [`crate::store::postgres::PostgresStore`] connect funnel | `sslmode=verify-full` consulted only by the enterprise posture |
//! | MCP → daemon forward URL | [`crate::config::AppConfig`] `mcp_federation_forward_url` | any scheme |
//!
//! Fail CLOSED throughout: absent, malformed or unrecognised configuration
//! REFUSES, never proceeds in cleartext. (Deliberately the opposite of #3701,
//! where entitlement fails OPEN: an entitlement failure must never cost a
//! customer their data; a transit-encryption failure must never expose it.)
//!
//! `ai-memory doctor` reports every surface's transit posture in its DEFAULT
//! report ("Transit encryption (#3705)") so a deployment that boots today
//! learns exactly what will refuse after the upgrade BEFORE it upgrades.

use anyhow::{Result, bail};

#[cfg(feature = "sal-postgres")]
pub mod pg_dsn;

/// The issue tag every #3705 refusal and doctor line carries.
pub const ISSUE_TAG: &str = "#3705";
/// Tracing target of every transit-encryption event (listener material,
/// renewal, refusals) — one name, greppable.
pub const TRACING_TARGET: &str = "security.transit";

/// The ONE spelling of the mandate, for refusals and docs.
pub const MANDATE: &str = "only encrypted data in transit";

/// The daemon-listener requirement selector. Since #3705 it is a FLOOR:
/// unset and every canonical truthy token mean "required" (the only
/// posture); any other token — including a falsy one — refuses boot,
/// because plaintext must be impossible to select by configuration.
pub const ENV_REQUIRE_TLS: &str = "AI_MEMORY_REQUIRE_TLS";

/// Former downgrade paths. Each is now REFUSED when set to a truthy token:
/// a reachable downgrade path is the defect, not its default.
pub const REMOVED_DOWNGRADE_ENVS: &[&str] = &[
    "AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK",
    "AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS",
];

/// The only accepted `sslmode` for a PostgreSQL store DSN.
pub const PG_SSLMODE_FLOOR: &str = "verify-full";

/// #3709 item 5 — every fail-closed refusal names what resolves it, worded
/// as what EXISTS in this commit (the `--tls-cert/--tls-key` flags, the
/// literal DSN parameters, the files under `<key_dir>/tls`, and since #3709
/// item 2 the `ai-memory tls init` / `tls import` / `tls status` verbs). A
/// refusal whose remedy is a fiction is worse than one with no remedy: the
/// operator does what we told them, gets "unrecognized subcommand", and
/// distrusts the message. `db check-tls` (#3709 item 4) is NOT shipped and
/// no remedy names it; `every_refusal_names_its_fix_3709` pins both halves.
pub const REMEDY_SUPPLY_TLS: &str = "supply --tls-cert <fullchain.pem> --tls-key <key.pem>, or install a pair \
     with `ai-memory tls import --cert <fullchain.pem> --key <key.pem>` (on the singleton \
     shape leave both unset and first boot mints the local certificate under <key_dir>/tls/, \
     as does `ai-memory tls init`)";
pub const REMEDY_TLS_RENEW: &str = "install fresh material with `ai-memory tls import --cert <fullchain.pem> \
     --key <key.pem>` (or replace <key_dir>/tls/server.pem and server.key by hand); a locally \
     minted leaf is re-issued at the next boot; `ai-memory tls status` shows the expiry";
pub const REMEDY_PG_SSLMODE: &str = "add `sslmode=verify-full&sslrootcert=<ca.crt>` to the store URL's \
     query (`?…` or `&…` after an existing query; AI_MEMORY_STORE_URL / --store-url)";
pub const REMEDY_USE_HTTPS: &str = "change the URL to https://";
/// #3709 (3x7 audit ruling): a deployment whose DECLARED shape is not
/// `singleton` takes ENTERPRISE PKI — bring your own certificate; the
/// product never mints an unmanaged CA into an estate.
pub const REMEDY_ENTERPRISE_PKI: &str = "supply a certificate issued by your PKI: --tls-cert <fullchain.pem> --tls-key <key.pem>, \
     or install it once with `ai-memory tls import --cert <fullchain.pem> --key <key.pem> \
     [--ca <ca.pem>]`; see docs/SECURITY.md \"Bring your own certificate\"";

/// Canonical falsy tokens (the substrate-wide grammar's negative half).
fn is_falsy(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

/// How the daemon-listener selector resolves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequireTls {
    /// Unset: the floor applies.
    Floor,
    /// A canonical truthy token: the floor, stated.
    Affirmed,
    /// A canonical falsy token: a downgrade request — refused.
    DowngradeRequested(String),
    /// Anything else: refused, never silently widened (FBL-14).
    Unrecognised(String),
}

/// Resolve [`ENV_REQUIRE_TLS`] through the ONE truthy grammar
/// ([`crate::security_profile::is_truthy`]). Read-only.
#[must_use]
pub fn require_tls_token() -> RequireTls {
    match std::env::var(ENV_REQUIRE_TLS) {
        Err(_) => RequireTls::Floor,
        Ok(v) if v.trim().is_empty() => RequireTls::Floor,
        Ok(v) if crate::security_profile::is_truthy(&v) => RequireTls::Affirmed,
        Ok(v) if is_falsy(&v) => RequireTls::DowngradeRequested(v),
        Ok(v) => RequireTls::Unrecognised(v),
    }
}

/// The listener-TLS floor: `Ok(())` when TLS is required (always, since
/// #3705), the refusal otherwise.
///
/// # Errors
/// A falsy or unrecognised [`ENV_REQUIRE_TLS`] token: the floor cannot be
/// lowered and an unrecognised token never widens a control.
pub fn enforce_require_tls_token() -> Result<()> {
    match require_tls_token() {
        RequireTls::Floor | RequireTls::Affirmed => Ok(()),
        RequireTls::DowngradeRequested(v) => bail!(
            "{ISSUE_TAG}: {ENV_REQUIRE_TLS}={v:?} requests a plaintext listener, which the \
             mandate ({MANDATE}) makes impossible to select by configuration. Transit \
             encryption is a floor, not a knob — fix: `unset {ENV_REQUIRE_TLS}` (or set a \
             canonical truthy token); the listener then serves TLS ({REMEDY_SUPPLY_TLS})."
        ),
        RequireTls::Unrecognised(v) => bail!(
            "{ISSUE_TAG}: {ENV_REQUIRE_TLS}={v:?} is not a recognised token (canonical truthy: \
             1/true/yes/on). An unrecognised token never widens a control, so boot is refused \
             rather than proceeding in cleartext — fix: `unset {ENV_REQUIRE_TLS}` or \
             `export {ENV_REQUIRE_TLS}=1`."
        ),
    }
}

/// The removed downgrade paths: each set to a truthy token refuses boot.
/// Returns the names that are armed (read-only).
#[must_use]
pub fn armed_downgrade_paths() -> Vec<&'static str> {
    REMOVED_DOWNGRADE_ENVS
        .iter()
        .copied()
        .filter(|env| {
            std::env::var(env)
                .ok()
                .is_some_and(|v| crate::security_profile::is_truthy(&v))
        })
        .collect()
}

/// Refuse boot when any removed downgrade path is armed.
///
/// # Errors
/// One or more of [`REMOVED_DOWNGRADE_ENVS`] is set to a truthy token.
pub fn enforce_no_downgrade_paths() -> Result<()> {
    let armed = armed_downgrade_paths();
    if armed.is_empty() {
        return Ok(());
    }
    bail!(
        "{ISSUE_TAG}: {} would select plaintext transit, a downgrade path the mandate \
         ({MANDATE}) removed: a reachable downgrade path is a defect even when never taken, \
         because an attacker chooses when it is taken — fix: `unset {}`; every listener and \
         peer carries TLS ({REMEDY_SUPPLY_TLS}).",
        armed.join(", "),
        armed.join(" "),
    );
}

/// The refusal for a plaintext listener bind (the daemon's primary client
/// surface, `/metrics` included).
#[must_use]
pub fn plaintext_listener_refusal(host: &str, port: u16) -> String {
    format!(
        "{ISSUE_TAG}: refusing to bind http://{host}:{port}: TLS required and no certificate \
         configured — every client request, every MCP call, every response body and /metrics \
         would cross the wire unencrypted, loopback included ({MANDATE}). Fix: \
         {REMEDY_SUPPLY_TLS}. There is no plaintext posture to select."
    )
}

/// Render a URL for a refusal as `scheme://host[:port]` and NOTHING else —
/// never the path, the query or the userinfo. A webhook target or peer URL
/// routinely carries a token in its query or a password in its userinfo,
/// and a refusal that echoes the credential it refuses to transmit is the
/// credential-to-sink class (#3697/#3698, gate 7) — self-defeating. An
/// unparseable value renders as its scheme (if any) plus a marker, never
/// the raw bytes.
#[must_use]
pub fn url_origin_for_refusal(url: &str) -> String {
    // #3711 — ONE allowlist renderer for every URL that reaches a sink:
    // `crate::url_display::url_origin` (scheme://host[:port]; an unparseable
    // URL renders its scheme token and `<unparseable>`, never its bytes). This
    // fn is kept as the transit-refusal name so #3705's call sites read as
    // what they are, but it must not be a second implementation the gate-2
    // provenance recogniser (keyed on `url_display::`) cannot see.
    crate::url_display::url_origin(url)
}

/// The refusal for a plaintext URL on an outbound surface (`what` names the
/// surface: "federation peer", "webhook target", "MCP forward URL", …).
/// The URL is rendered by [`url_origin_for_refusal`] — origin only.
#[must_use]
pub fn plaintext_url_refusal(what: &str, url: &str) -> String {
    format!(
        "{ISSUE_TAG}: refusing {what} {}: plaintext http:// would carry data in the clear \
         (loopback included — loopback is shared by every local process, and \"peer is \
         loopback\" is not \"peer is trusted\"; {MANDATE}). Fix: {REMEDY_USE_HTTPS}. (URL \
         shown as scheme://host:port only.)",
        url_origin_for_refusal(url)
    )
}

/// How a config-carried outbound URL classifies under the mandate.
///
/// Decided by PARSING the value with the WHATWG grammar reqwest applies at
/// request time (the `url` crate), never by a byte-prefix test. #3863: the
/// former 7-byte `http://` prefix test read `http:/peer:9077`,
/// `http:peer:9077` and `http:\\evil/x` as "not plaintext", while the parser
/// normalises every one of them to `http://…` — a cleartext request the gate
/// waved through. The non-`http` schemes (`httpx://`, `ws://`, a scheme-less
/// `peer.example:9077`) were never that hole: reqwest refuses them at request
/// time, so they were fail-closed all along; they are refused at BOOT here so
/// the refusal names its cause instead of surfacing as an opaque transport
/// error on the first write (the [`crate::tls::validate_peer_url_scheme`]
/// disposition, copied).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundUrlClass {
    /// Parses to `https` — the only accepted class.
    Https,
    /// Parses to the plaintext `http` scheme, whatever bytes were typed.
    PlaintextHttp,
    /// Parses, but to a scheme that is neither (`ws`, `httpx`, a scheme-less
    /// host the parser reads as its own scheme, …).
    OtherScheme(String),
    /// Does not parse as an absolute URL at all (empty, a bare path, …).
    Unparseable,
}

/// Classify `raw` (trimmed) — see [`OutboundUrlClass`].
#[must_use]
pub fn classify_outbound_url(raw: &str) -> OutboundUrlClass {
    match reqwest::Url::parse(raw.trim()) {
        Ok(parsed) => match parsed.scheme() {
            "https" => OutboundUrlClass::Https,
            "http" => OutboundUrlClass::PlaintextHttp,
            other => OutboundUrlClass::OtherScheme(other.to_string()),
        },
        Err(_) => OutboundUrlClass::Unparseable,
    }
}

/// Refuse a config-carried outbound URL unless it parses to `https`
/// (`what` names the surface, as in [`plaintext_url_refusal`]). Parse, then
/// allowlist — the [`crate::tls::validate_peer_url_scheme`] shape.
///
/// # Errors
/// The operator-facing refusal (origin only, never path/query/userinfo)
/// when `raw` parses to plaintext `http`, to any other scheme, or not at all.
/// (anyhow, not the legacy unit-over-String shape the QUAL-7 ratchet
/// counts — `tests/qual_6_7_legacy_error_type_ceiling.rs`.)
pub fn validate_outbound_url_scheme(what: &str, raw: &str) -> Result<()> {
    match classify_outbound_url(raw) {
        OutboundUrlClass::Https => Ok(()),
        OutboundUrlClass::PlaintextHttp => bail!(plaintext_url_refusal(what, raw)),
        OutboundUrlClass::OtherScheme(scheme) => bail!(
            "{ISSUE_TAG}: refusing {what} {}: unsupported scheme {scheme:?} ({MANDATE}). \
             Fix: {REMEDY_USE_HTTPS}.",
            url_origin_for_refusal(raw)
        ),
        OutboundUrlClass::Unparseable => bail!(
            "{ISSUE_TAG}: refusing {what} {}: not a valid absolute URL ({MANDATE}). \
             Fix: {REMEDY_USE_HTTPS}.",
            url_origin_for_refusal(raw)
        ),
    }
}

/// Whether a URL PARSES to the plaintext `http` scheme (trimmed;
/// case-insensitive by the grammar). A URL with no scheme is not "plaintext"
/// by this predicate — callers refuse it on their own terms. #3863: this is
/// the parse-based reading, so the `http:/…`, `http:…` and `http:\\…`
/// spellings that normalise to `http://` count as plaintext too.
#[must_use]
pub fn url_is_plaintext_http(url: &str) -> bool {
    classify_outbound_url(url) == OutboundUrlClass::PlaintextHttp
}

/// The transport a PostgreSQL DSN would open, read the way libpq and sqlx
/// read it (#3866). A `host` (or `hostaddr`) query parameter overrides
/// the authority host, the LAST occurrence wins, and a host that starts
/// with `/` is a Unix-domain socket DIRECTORY; an empty authority with no
/// `host`/`hostaddr` parameter is libpq's DEFAULT socket directory. TLS
/// does not run on a socket, so `sslmode` is meaningless there — libpq
/// silently ignores it (measured: connects, `ssl=f`) and sqlx refuses
/// with "server does not support TLS" (measured). Either way the query
/// string cannot establish the transport, which is why the floor must
/// read this first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsnTransport {
    /// A TCP host (name or address) — the effective host after the
    /// `host`/`hostaddr` override.
    Tcp {
        /// The host the driver would dial.
        host: String,
    },
    /// A Unix-domain socket directory (`host=/…`, or libpq's default when
    /// nothing names a host).
    UnixSocket {
        /// The socket directory, or [`LIBPQ_DEFAULT_SOCKET_DIR`].
        dir: String,
    },
    /// Not a `postgres://` / `postgresql://` URL the drivers would parse
    /// (a userinfo with an empty authority, another scheme, garbage).
    Unparseable,
}

/// The label for libpq's compiled-in default socket directory, which this
/// process cannot know (it depends on how the client library was built).
pub const LIBPQ_DEFAULT_SOCKET_DIR: &str = "<libpq default socket directory>";

/// Classify a PostgreSQL DSN's transport — see [`DsnTransport`].
#[must_use]
pub fn dsn_transport(dsn: &str) -> DsnTransport {
    let Ok(parsed) = reqwest::Url::parse(dsn.trim()) else {
        return DsnTransport::Unparseable;
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "postgres" && scheme != "postgresql" {
        return DsnTransport::Unparseable;
    }
    // #6096 - an ambiguous authority (an unencoded `/`, `?`, `#` or `\` in
    // the userinfo) parses to a "host" that is credential bytes. Refuse it
    // before any socket or DNS lookup, the same fail-closed `Unparseable`
    // the floor already returns for a shape the drivers would read
    // differently from the text (#3866, #4434).
    if crate::url_display::store_url_is_ambiguous(dsn) {
        return DsnTransport::Unparseable;
    }
    // The last `host` / `hostaddr` parameter wins (libpq precedence);
    // `query_pairs` percent-decodes, so `host=%2Fvar%2Frun` is a socket
    // directory too.
    let mut param_host: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("hostaddr") {
            param_host = Some(v.trim().to_string());
        }
    }
    let effective = match param_host {
        Some(h) if !h.is_empty() => h,
        _ => parsed.host_str().unwrap_or("").trim().to_string(),
    };
    if effective.is_empty() {
        return DsnTransport::UnixSocket {
            dir: LIBPQ_DEFAULT_SOCKET_DIR.to_string(),
        };
    }
    if effective.starts_with('/') {
        return DsnTransport::UnixSocket { dir: effective };
    }
    DsnTransport::Tcp { host: effective }
}

/// The transit floor's verdict on a PostgreSQL DSN (#3866): the transport
/// first, then — on TCP only — whether the LAST `sslmode` in the query
/// string is `verify-full` (libpq honours the last occurrence, so a
/// trailing `&sslmode=require` cannot be masked by an earlier
/// `verify-full`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SslmodeFloor {
    /// TCP transport and `sslmode=verify-full` pinned.
    Pinned {
        /// The host the driver would dial.
        host: String,
    },
    /// TCP transport, floor not pinned (absent, weaker, or overridden by a
    /// later `sslmode`).
    NotPinned {
        /// The host the driver would dial.
        host: String,
    },
    /// Unix-domain socket transport: TLS does not apply, so no query
    /// parameter can satisfy the floor.
    UnixSocket {
        /// The socket directory, or [`LIBPQ_DEFAULT_SOCKET_DIR`].
        dir: String,
    },
    /// Not a DSN the drivers parse.
    Unparseable,
    /// #4434 - the DSN TEXT looks pinned but the DRIVER resolves a weaker
    /// `sslmode` from it (key aliases, key letter case, percent-encoded or
    /// tab/newline-split keys, a fragment, the `PGSSLMODE` fallback). Only
    /// produced by the parsed-options verdict ([`dsn_floor_verdict`]).
    DriverResolved {
        /// The host the driver would dial.
        host: String,
        /// The sslmode the driver resolved (a fixed driver label, never DSN text).
        resolved: String,
    },
    /// #4434 - the host the DSN text names is not the host the driver will
    /// dial (a case-variant or percent-encoded `host` key the driver does not
    /// recognise, so it falls back to `PGHOST` or its default). TLS may still
    /// be verify-full, but the report would name a host that is not dialled,
    /// so the DSN is refused (fail closed). Hosts are not credentials.
    DriverHost {
        /// The host the DSN text names.
        named: String,
        /// The host the driver will dial.
        dialed: String,
    },
    /// #4434 - this BUILD cannot resolve what the driver would use: the
    /// binary was built without `sal-postgres`, so there is no postgres
    /// driver to parse the DSN and no postgres connect path (`serve` refuses
    /// the store, #2679). A report must never say "pinned" on the strength of
    /// the DSN text alone, so this is a NOT-pinned verdict (fail closed).
    Unverifiable {
        /// The host the DSN text names.
        host: String,
    },
}

/// The TEXT reading of the floor for `dsn` - see [`SslmodeFloor`]. It is only
/// the cheap first screen of [`dsn_floor_verdict`]: the DSN text is NOT what
/// the driver uses (#4434), so nothing outside this module may decide from
/// it alone.
#[must_use]
pub(crate) fn dsn_sslmode_floor(dsn: &str) -> SslmodeFloor {
    let host = match dsn_transport(dsn) {
        DsnTransport::Tcp { host } => host,
        DsnTransport::UnixSocket { dir } => return SslmodeFloor::UnixSocket { dir },
        DsnTransport::Unparseable => return SslmodeFloor::Unparseable,
    };
    let Some((_, query)) = dsn.split_once('?') else {
        return SslmodeFloor::NotPinned { host };
    };
    let mut last_sslmode: Option<&str> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.trim().eq_ignore_ascii_case("sslmode")
        {
            last_sslmode = Some(v.trim());
        }
    }
    if last_sslmode.is_some_and(|v| v.eq_ignore_ascii_case(PG_SSLMODE_FLOOR)) {
        SslmodeFloor::Pinned { host }
    } else {
        SslmodeFloor::NotPinned { host }
    }
}

/// Whether the DRIVER will connect to a PostgreSQL DSN with
/// `sslmode=verify-full` ON A TCP TRANSPORT: `true` iff
/// [`dsn_floor_verdict`] is [`SslmodeFloor::Pinned`]. The enterprise posture
/// (check #15) and every other consumer read the same verdict the connect
/// funnel enforces (#4434); a Unix-socket DSN is `false` whatever its query
/// string says (#3866).
#[must_use]
pub fn dsn_pins_sslmode_verify_full(dsn: &str) -> bool {
    matches!(dsn_floor_verdict(dsn), SslmodeFloor::Pinned { .. })
}

/// THE floor decision for a PostgreSQL DSN (#3705 / #3866 / #4434), shared by
/// the connect funnel (`store::postgres::dsn::floored_connect_options`),
/// doctor's Transit-encryption section and enterprise posture check #15, so a
/// report can never say "pinned" for a DSN the connect refuses.
///
/// With `sal-postgres` it is the text screen followed by a check of the
/// options the sqlx driver PARSES from the DSN (sslmode must resolve to
/// `verify-full`, transport must be TCP). Without `sal-postgres` (the
/// shipped release configuration) there is no driver to parse with, so the
/// text screen can only REFUSE: a DSN it would pin comes back as
/// [`SslmodeFloor::Unverifiable`], never [`SslmodeFloor::Pinned`] - the
/// report must not claim a pin it cannot prove.
#[must_use]
pub fn dsn_floor_verdict(dsn: &str) -> SslmodeFloor {
    #[cfg(feature = "sal-postgres")]
    {
        pg_dsn::floor_verdict(dsn)
    }
    #[cfg(not(feature = "sal-postgres"))]
    {
        match dsn_sslmode_floor(dsn) {
            SslmodeFloor::Pinned { host } => SslmodeFloor::Unverifiable { host },
            other => other,
        }
    }
}

/// The refusal for a PostgreSQL DSN whose transport is a Unix-domain socket
/// (#3866). Names the transport and the socket directory (a path, never a
/// credential); never echoes the DSN. In v1.0.0 the floor has no in-kernel
/// exemption — whether a socket counts as encrypted-by-locality is the
/// question deferred to v1.0.x together with #3827, and one ruling must
/// cover both; until then a socket DSN is refused by name instead of
/// failing later with the driver's "server does not support TLS".
#[must_use]
pub fn pg_unix_socket_refusal(dir: &str) -> String {
    format!(
        "{ISSUE_TAG}: refusing the PostgreSQL store DSN: its transport is a Unix-domain socket \
         (host={dir}), where sslmode does not apply — TLS cannot run on a socket, so \
         `sslmode={PG_SSLMODE_FLOOR}` in the query string does not encrypt anything, and the \
         transit-encryption floor has no in-kernel exemption in v1.0.0 ({MANDATE}; #3866 — the \
         socket-as-IPC question is deferred to v1.0.x with #3827). Fix: connect over TCP and \
         {REMEDY_PG_SSLMODE}."
    )
}

/// The refusal for a PostgreSQL DSN the drivers would not parse (#3866).
/// Never echoes the DSN.
#[must_use]
pub fn pg_dsn_unparseable_refusal() -> String {
    format!(
        "{ISSUE_TAG}: refusing the PostgreSQL store DSN: it is not a `postgres://` URL the \
         driver parses (a userinfo with no host, another scheme, malformed, or an `@` outside the \
         userinfo: percent-encode a literal `@` in a password or query value as `%40`, and an \
         unencoded `/`, `?` or `#` in a password likewise), so its transport cannot be \
         established ({MANDATE}). Fix: `postgres://user:pass@host:port/db?` and \
         {REMEDY_PG_SSLMODE}."
    )
}

/// The refusal for a PostgreSQL DSN below the `sslmode` floor. Never echoes
/// the DSN (it may carry credentials).
#[must_use]
pub fn pg_sslmode_refusal() -> String {
    format!(
        "{ISSUE_TAG}: refusing the PostgreSQL store DSN: it does not pin \
         sslmode={PG_SSLMODE_FLOOR} (the last sslmode in the query string decides). Every row \
         of memory would cross the socket unencrypted or to an unauthenticated server \
         ({MANDATE}). Fix: {REMEDY_PG_SSLMODE}."
    )
}

/// The operator-facing refusal for a floor verdict, `None` for
/// [`SslmodeFloor::Pinned`]. Never echoes the DSN. Takes the typed verdict so
/// the text and the decision cannot drift (#4434).
#[must_use]
pub fn pg_floor_refusal(verdict: &SslmodeFloor) -> Option<String> {
    match verdict {
        SslmodeFloor::Pinned { .. } => None,
        SslmodeFloor::UnixSocket { dir } => Some(pg_unix_socket_refusal(dir)),
        SslmodeFloor::Unparseable => Some(pg_dsn_unparseable_refusal()),
        SslmodeFloor::NotPinned { .. } => Some(pg_sslmode_refusal()),
        SslmodeFloor::DriverHost { named, dialed } => Some(format!(
            "{ISSUE_TAG}: refusing the PostgreSQL store DSN: it names host {named} but the \
             driver will dial {dialed} (a `host` key spelled with different letter case or \
             percent-encoding is not recognised by the driver, which falls back to PGHOST or \
             its default; #4434). A report or a pin on one host while the connection goes to \
             another is refused ({MANDATE}). Fix: spell the key exactly `host` (or put the host \
             in the authority)."
        )),
        SslmodeFloor::Unverifiable { .. } => Some(format!(
            "{ISSUE_TAG}: refusing the PostgreSQL store DSN: this build has no postgres driver \
             (built without the `sal-postgres` feature), so the sslmode the driver would use \
             cannot be verified and the daemon refuses a postgres store at boot (#2679; #4434; \
             {MANDATE}). Fix: run a binary built with `--features sal-postgres`."
        )),
        SslmodeFloor::DriverResolved { resolved, .. } => Some(format!(
            "{ISSUE_TAG}: refusing the PostgreSQL store DSN: the driver resolves \
             sslmode={resolved} from it, not {PG_SSLMODE_FLOOR} (the driver, not the text of the \
             query string, decides: key aliases, key letter case, percent-encoded keys, a \
             fragment and the PGSSLMODE environment variable all change what it uses; #4434). \
             Every row of memory would cross the socket unencrypted or to an unauthenticated \
             server ({MANDATE}). Fix: {REMEDY_PG_SSLMODE}, spelled exactly `sslmode`."
        )),
    }
}

/// The refusal for a deployment whose DECLARED shape is not `singleton` and
/// that has no operator-supplied certificate: the zero-config local CA is
/// for the singleton shape only (a product that mints an unmanaged CA into
/// an enterprise estate on first boot is an audit finding, not a feature —
/// #3709, 3x7 ruling). The shape named here is the operator's declaration
/// (`[deployment] shape`), never a runtime observation (#3700 ruling:
/// promotion is an operator act).
#[must_use]
pub fn fleet_needs_enterprise_pki_refusal(
    bind_host: &str,
    port: u16,
    declared: crate::config::shape::DeploymentShape,
) -> String {
    format!(
        "{ISSUE_TAG}: refusing to bind {bind_host}:{port}: this deployment declares \
         `{line}` (a FLEET-shaped estate) and no --tls-cert/--tls-key was given. The \
         zero-config local CA is minted for a SINGLETON install only; a team, production, \
         federated or hive estate takes enterprise PKI as the first-class path — a locally \
         minted CA would be an audit finding. Fix: {REMEDY_ENTERPRISE_PKI}. There is no \
         plaintext posture to select.",
        line = declared.config_line()
    )
}

/// Boot-time enforcement of the process-wide pieces of the mandate that do
/// not depend on a socket: the selector token and the removed downgrade
/// paths. Read-only; safe in the pre-runtime phase and on the live runtime.
///
/// # Errors
/// See [`enforce_require_tls_token`] and [`enforce_no_downgrade_paths`].
pub fn enforce_process_floor() -> Result<()> {
    enforce_require_tls_token()?;
    enforce_no_downgrade_paths()
}

/// Config-carried outbound URLs that must be `https`. Today: the MCP →
/// daemon forward URL (every MCP write fans out through it). Read-only.
/// Parse-then-allowlist ([`validate_outbound_url_scheme`], #3863) — a
/// prefix test is not a gate.
///
/// # Errors
/// `mcp_federation_forward_url` does not parse to the `https` scheme.
pub fn enforce_config_urls(app_config: &crate::config::AppConfig) -> Result<()> {
    if let Some(url) = app_config.mcp_federation_forward_url.as_deref() {
        validate_outbound_url_scheme("MCP forward URL (mcp_federation_forward_url)", url)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_tls_honours_the_house_truthy_grammar_3200() {
        // #3200 — the flagship symptom: `AI_MEMORY_REQUIRE_TLS=yes`/`on` must be
        // HONOURED (Affirmed), not silently inert (a pre-#3200 narrow reader
        // dropped `yes`/`on`). With TLS a floor (#3705), an affirmed/allowed token
        // still refuses any plaintext listener; a downgrade or unrecognised token
        // refuses boot rather than widening the control.
        // Serialise env mutation through the suite lock, then the RAII EnvGuard
        // snapshots + restores ENV_REQUIRE_TLS; `.set` is the safe setter (edition
        // 2024 makes bare `std::env::set_var` unsafe). ONE lock, ONE guard — no
        // EnvVarGuard stacking.
        let _lock = crate::test_support::env_lock();
        let g = crate::test_support::EnvGuard::capture(ENV_REQUIRE_TLS);
        for tok in ["yes", "on", "YES", " on ", "1", "true"] {
            g.set(tok);
            assert!(
                matches!(require_tls_token(), RequireTls::Affirmed),
                "{tok:?} must AFFIRM (honoured), not be Unrecognised"
            );
            assert!(
                enforce_require_tls_token().is_ok(),
                "{tok:?} is an allowed path (the TLS floor still refuses plaintext)"
            );
        }
        for tok in ["no", "off", "0", "false"] {
            g.set(tok);
            assert!(matches!(
                require_tls_token(),
                RequireTls::DowngradeRequested(_)
            ));
            assert!(
                enforce_require_tls_token().is_err(),
                "{tok:?} downgrade must be refused"
            );
        }
        g.set("banana");
        assert!(matches!(require_tls_token(), RequireTls::Unrecognised(_)));
        assert!(
            enforce_require_tls_token().is_err(),
            "an unrecognised token never widens the control"
        );
    }
}

#[cfg(test)]
mod transit_encryption_tests;
