// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3674 — L1 (`ai-memory-security`) PostgreSQL DSN screening and
//! `#3705` transit-encryption floor funnel (`sal-postgres`).
//!
//! Lifted from `src/store/postgres/dsn.rs` so `transit_encryption` (L1) calls
//! downward/same-layer instead of upward into `store` (L3).
//! `src/store/postgres/dsn.rs` re-exports all items via `pub use` so every
//! existing caller path stays identical.

use std::borrow::Cow;
use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgSslMode};

use super::SslmodeFloor;

/// Tracing target for this funnel's own events.
const TRACE_TARGET: &str = "store::postgres::dsn";

/// The query keys `sqlx-postgres` 0.8.6 `PgConnectOptions::parse_from_url`
/// honours, byte-for-byte and case-sensitively (its explicit match arms).
///
/// A key missing from this list is REMOVED before sqlx sees the DSN (a
/// connection-feature loss, never a leak). A key on this list that the linked
/// sqlx does NOT honour would reach sqlx's catch-all `warn!` with its value,
/// so `tests/pg_dsn_screen_3674.rs` asserts every entry is recognised by the
/// linked sqlx; a sqlx upgrade that drops a key fails that test.
pub const SQLX_RECOGNISED_QUERY_KEYS: &[&str] = &[
    "sslmode",
    "ssl-mode",
    "sslrootcert",
    "ssl-root-cert",
    "ssl-ca",
    "sslcert",
    "ssl-cert",
    "sslkey",
    "ssl-key",
    "statement-cache-capacity",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "user",
    "password",
    "application_name",
    "options",
];

/// sqlx's `options[<name>]=<value>` map form (`k.starts_with("options[")`
/// arm): honoured, never logged.
pub const SQLX_OPTIONS_MAP_KEY_PREFIX: &str = "options[";

/// True when sqlx 0.8.6 would honour `key` rather than log it.
#[must_use]
pub fn is_recognised_query_key(key: &str) -> bool {
    SQLX_RECOGNISED_QUERY_KEYS.contains(&key) || key.starts_with(SQLX_OPTIONS_MAP_KEY_PREFIX)
}

/// The result of [`screen_dsn`]: the DSN to hand to sqlx and what was removed.
#[derive(Debug)]
pub struct ScreenedDsn<'a> {
    /// The DSN sqlx may parse. Borrowed (byte-identical) when nothing was
    /// removed.
    pub dsn: Cow<'a, str>,
    /// 1-based positions, in query order, of the removed parameters.
    pub removed_positions: Vec<usize>,
}

/// Remove every query parameter sqlx would not honour. PURE: no logging, no
/// I/O.
///
/// Keys and values are compared after the same `application/x-www-form-urlencoded`
/// decoding sqlx applies (`Url::query_pairs`), so a percent-encoded key cannot
/// slip past. The rebuilt query re-encodes the kept pairs, which sqlx decodes
/// back to the same `(key, value)` pairs; scheme, userinfo, host, port, path
/// and fragment are untouched.
///
/// A DSN that does not parse as a URL is returned unchanged: sqlx parses it
/// with the same `url` crate, fails the same way, and never reaches its
/// query-parameter loop.
#[must_use]
pub fn screen_dsn(dsn: &str) -> ScreenedDsn<'_> {
    let unchanged = || ScreenedDsn {
        dsn: Cow::Borrowed(dsn),
        removed_positions: Vec::new(),
    };
    // `reqwest::Url` is the `url` crate's `Url`, the type sqlx parses with.
    let Ok(mut url) = reqwest::Url::parse(dsn) else {
        return unchanged();
    };
    let mut kept: Vec<(String, String)> = Vec::new();
    let mut removed_positions = Vec::new();
    for (index, (key, value)) in url.query_pairs().enumerate() {
        if is_recognised_query_key(&key) {
            kept.push((key.into_owned(), value.into_owned()));
        } else {
            removed_positions.push(index.saturating_add(1));
        }
    }
    if removed_positions.is_empty() {
        return unchanged();
    }
    if kept.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(kept);
    }
    ScreenedDsn {
        dsn: Cow::Owned(url.into()),
        removed_positions,
    }
}

/// Parse a store DSN into sqlx connect options, removing every query
/// parameter sqlx would log instead of honour (see the module docs).
///
/// This is the only place production code turns a DSN string into
/// [`PgConnectOptions`]; connect with `connect_with(&options)`, never
/// `connect(url)`.
///
/// # Errors
///
/// sqlx's own parse error for a malformed DSN. Its `Display` can interpolate
/// the connection target, so callers never render it; [`evaluate`] drops it
/// and renders only `url_display::store_url_display` (#4934).
pub fn connect_options(dsn: &str) -> Result<PgConnectOptions, sqlx::Error> {
    let screened = screen_dsn(dsn);
    if !screened.removed_positions.is_empty() {
        tracing::warn!(
            target: TRACE_TARGET,
            removed = screened.removed_positions.len(),
            positions = ?screened.removed_positions,
            "removed store-URL query parameters the postgres driver does not \
             honour; it ignores them, and logging them could expose a credential, \
             so names and values are not shown (#3674). recognised parameters: \
             sslmode, sslrootcert, sslcert, sslkey, statement-cache-capacity, \
             host, hostaddr, port, dbname, user, password, application_name, \
             options, options[<name>]"
        );
    }
    PgConnectOptions::from_str(&screened.dsn)
}

/// Why [`floored_connect_options`] produced no options.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlooredConnectError {
    /// The DSN is below the #3705 transit-encryption floor. Carries the typed
    /// verdict (never [`SslmodeFloor::Pinned`]); `Display` renders the
    /// operator-facing refusal, which never echoes the DSN. No socket was
    /// opened.
    Refused(SslmodeFloor),
    /// sqlx could not parse the DSN. Carries the allowlist rendering of the
    /// DSN ([`crate::url_display::store_url_display`]) and nothing of the
    /// driver's own text. ERRORS-15 exception: the `sqlx::Error` is neither
    /// chained as `source()` nor rendered, because its `Display` can
    /// interpolate the raw DSN (credential included) and masking that text
    /// is a denylist the query string walks straight past (#3711 / #4934).
    Parse(String),
}

impl std::fmt::Display for FlooredConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(verdict) => f.write_str(
                &super::pg_floor_refusal(verdict).unwrap_or_else(super::pg_sslmode_refusal),
            ),
            Self::Parse(detail) => write!(f, "parse url: {detail}"),
        }
    }
}

impl std::error::Error for FlooredConnectError {}

/// The one floor evaluation (#3705 / #4434): the text screen, then the
/// options sqlx PARSES from the DSN.
pub(crate) fn evaluate(dsn: &str) -> Result<PgConnectOptions, FlooredConnectError> {
    let text_host = match super::dsn_sslmode_floor(dsn) {
        SslmodeFloor::Pinned { host } => host,
        refused => return Err(FlooredConnectError::Refused(refused)),
    };
    // #4934 / #3711: the driver text can echo query values (`password=`,
    // `sslpassword=`) a userinfo-only masker leaves intact, so it is dropped
    // (CWE-532); only the allowlisted `scheme://host/db` rendering is kept.
    let options = connect_options(dsn).map_err(|_| {
        FlooredConnectError::Parse(format!(
            "invalid connection string for {}",
            crate::url_display::store_url_display(dsn)
        ))
    })?;
    // The driver's own transport predicate (`fetch_socket`): a socket is set,
    // or the host starts with `/`.
    if options.get_socket().is_some() || options.get_host().starts_with('/') {
        let dir = options.get_socket().map_or_else(
            || options.get_host().to_string(),
            |p| p.display().to_string(),
        );
        return Err(FlooredConnectError::Refused(SslmodeFloor::UnixSocket {
            dir,
        }));
    }
    let resolved = match options.get_ssl_mode() {
        PgSslMode::VerifyFull => {
            // The host the text names must be the host the driver dials.
            if !options.get_host().eq_ignore_ascii_case(text_host.trim()) {
                return Err(FlooredConnectError::Refused(SslmodeFloor::DriverHost {
                    named: text_host,
                    dialed: options.get_host().to_string(),
                }));
            }
            return Ok(options);
        }
        PgSslMode::Disable => "disable",
        PgSslMode::Allow => "allow",
        PgSslMode::Prefer => "prefer",
        PgSslMode::Require => "require",
        PgSslMode::VerifyCa => "verify-ca",
    };
    Err(FlooredConnectError::Refused(SslmodeFloor::DriverResolved {
        host: options.get_host().to_string(),
        resolved: resolved.to_string(),
    }))
}

/// The typed floor verdict for `dsn` - what [`super::dsn_floor_verdict`]
/// returns under `sal-postgres`. [`SslmodeFloor::Pinned`] only when
/// [`floored_connect_options`] would succeed.
#[must_use]
pub fn floor_verdict(dsn: &str) -> SslmodeFloor {
    match evaluate(dsn) {
        Ok(options) => SslmodeFloor::Pinned {
            host: options.get_host().to_string(),
        },
        Err(FlooredConnectError::Refused(verdict)) => verdict,
        Err(FlooredConnectError::Parse(_)) => SslmodeFloor::Unparseable,
    }
}

/// [`connect_options`] behind the #3705 transit-encryption floor (#4333):
/// the ONE function production code uses to turn a store DSN into connect
/// options.
///
/// # Errors
///
/// [`FlooredConnectError::Refused`] below the floor;
/// [`FlooredConnectError::Parse`] when sqlx cannot parse the DSN.
pub fn floored_connect_options(dsn: &str) -> Result<PgConnectOptions, FlooredConnectError> {
    evaluate(dsn)
}
