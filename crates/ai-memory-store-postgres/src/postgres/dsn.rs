// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3674 — the ONE funnel a store DSN crosses on its way into sqlx.
//!
//! # The defect this closes
//!
//! `sqlx-postgres` 0.8.6 `PgConnectOptions::parse_from_url` ends its
//! query-parameter match with
//!
//! ```text
//! _ => tracing::warn!(%key, %value, "ignoring unrecognized connect parameter"),
//! ```
//!
//! so every query parameter it does not recognise is written to our tracing
//! subscriber, VALUE INCLUDED, at `warn`. It matches keys case-sensitively
//! and treats only `password` as a credential, so a libpq-style
//! `?sslpassword=…`, a `?PASSWORD=…`, a pasted `?token=…`, or a bare `?<secret>`
//! lands in the log sink verbatim. The line is emitted INSIDE the dependency,
//! so redacting our own rendering of the URL cannot help: by the time we could
//! redact, the value has been written. It was latent while the default filter
//! was `ai_memory=info`; #3650 made the default a bare `info` over every
//! target, which turned it into a default-on credential leak on every
//! postgres node (the regression #3674 names).
//!
//! # The control
//!
//! [`connect_options`] removes every query parameter sqlx would NOT honour
//! BEFORE sqlx parses the DSN. A parameter sqlx never sees cannot be logged
//! by it, at any level, under any filter, now or after a future widening.
//! Nothing is lost by the removal: sqlx ignores exactly these parameters
//! anyway, so the connection sqlx builds is the one it would have built from
//! the raw DSN. When nothing needs removing the DSN is handed over unchanged.
//!
//! What we log about a removal is the count and the 1-based positions of the
//! removed parameters — never a key or a value. A key is not safe to render:
//! a bare `?<token>` parses as a KEY with an empty value.
//!
//! Every production sqlx connect goes through here; the inventory is pinned by
//! `tests/pg_dsn_screen_3674.rs`, so a new raw `.connect(url)` fails CI.

#[cfg(test)]
use ai_memory_security::transit_encryption::pg_dsn::evaluate;
pub use ai_memory_security::transit_encryption::pg_dsn::{
    FlooredConnectError, SQLX_OPTIONS_MAP_KEY_PREFIX, SQLX_RECOGNISED_QUERY_KEYS, ScreenedDsn,
    connect_options, floor_verdict, floored_connect_options, is_recognised_query_key, screen_dsn,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    const BASE: &str = "postgres://u:pw@db.internal:5432/mem";

    #[test]
    fn recognised_only_dsn_is_returned_unchanged() {
        let dsn = format!(
            "{BASE}?sslmode=verify-full&sslrootcert=%2Fetc%2Fca%20dir%2Fca.pem\
             &application_name=a&options=-c%20search_path%3Dx&options[lock_timeout]=5s"
        );
        let screened = screen_dsn(&dsn);
        assert!(screened.removed_positions.is_empty());
        assert!(matches!(screened.dsn, Cow::Borrowed(s) if s == dsn));
    }

    #[test]
    fn dsn_without_query_is_returned_unchanged() {
        let screened = screen_dsn(BASE);
        assert!(matches!(screened.dsn, Cow::Borrowed(s) if s == BASE));
    }

    #[test]
    fn unrecognised_keys_are_removed_and_kept_pairs_survive_exactly() {
        let dsn = format!(
            "{BASE}?sslmode=require&sslpassword=S1&PASSWORD=S2&S3\
             &sslrootcert=%2Fa%20b%2Fca.pem&tok%65n=S4#frag"
        );
        let screened = screen_dsn(&dsn);
        assert_eq!(screened.removed_positions, vec![2, 3, 4, 6]);
        let out = screened.dsn.as_ref();
        // #6098 / #6351 — failures name the fixture by index; neither the
        // fixture nor the rendering that would carry it is echoed.
        for (fixture_idx, fixture) in ["S1", "S2", "S3", "S4"].into_iter().enumerate() {
            assert!(
                !out.contains(fixture),
                "credential fixture #{fixture_idx} survived screening"
            );
        }
        let url = reqwest::Url::parse(out).expect("screened DSN parses");
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        assert_eq!(
            pairs,
            vec![
                ("sslmode".to_string(), "require".to_string()),
                ("sslrootcert".to_string(), "/a b/ca.pem".to_string()),
            ]
        );
        assert_eq!(url.username(), "u");
        assert_eq!(url.password(), Some("pw"));
        assert_eq!(url.host_str(), Some("db.internal"));
        assert_eq!(url.port(), Some(5432));
        assert_eq!(url.path(), "/mem");
        assert_eq!(url.fragment(), Some("frag"));
    }

    #[test]
    fn a_query_of_only_unrecognised_keys_is_dropped_entirely() {
        let dsn = format!("{BASE}?sslpassword=S1");
        let screened = screen_dsn(&dsn);
        assert_eq!(screened.removed_positions, vec![1]);
        assert_eq!(screened.dsn, BASE);
    }

    #[test]
    fn key_matching_is_case_sensitive_like_sqlx() {
        assert!(is_recognised_query_key("password"));
        assert!(!is_recognised_query_key("Password"));
        assert!(!is_recognised_query_key("SSLMODE"));
        assert!(is_recognised_query_key("options[search_path]"));
        assert!(!is_recognised_query_key("option[search_path]"));
    }

    #[test]
    fn an_unparseable_dsn_is_passed_through_for_sqlx_to_refuse() {
        let dsn = "not a url ?sslpassword=S1";
        let screened = screen_dsn(dsn);
        assert!(matches!(screened.dsn, Cow::Borrowed(s) if s == dsn));
        assert!(connect_options(dsn).is_err());
    }

    #[test]
    fn connect_options_keeps_the_honoured_parameters() {
        let opts = connect_options(&format!(
            "{BASE}?sslpassword=S1&application_name=ai-memory-3674&port=6543"
        ))
        .expect("parses");
        assert_eq!(opts.get_application_name(), Some("ai-memory-3674"));
        assert_eq!(opts.get_port(), 6543);
        assert_eq!(opts.get_host(), "db.internal");
        assert_eq!(opts.get_username(), "u");
        assert_eq!(opts.get_database(), Some("mem"));
    }

    /// #4934 / #3711 — a sqlx parse failure reaches the operator as the
    /// allowlist rendering of the DSN and NOTHING of the driver's own text.
    ///
    /// sqlx honours the `ssl-mode` ALIAS of the `sslmode` key the text floor
    /// pins on, and its parse error interpolates the VALUE it rejected, so a
    /// credential pasted there was echoed by the dependency. The userinfo-only
    /// masker this replaced never touched that text. Restoring it fails the
    /// secret-ABSENCE loop below.
    #[test]
    fn parse_error_never_renders_query_secrets_4934() {
        let dsn = "postgres://svc-alice:userinfo-s3cr3t@db.internal:5432/mem\
                   ?sslmode=verify-full&ssl-mode=pasted-s3cr3t-4934\
                   &sslpassword=ssl-p4ss&password=query-p4ssw0rd";
        let Err(err) = floored_connect_options(dsn) else {
            panic!("an unknown ssl-mode value is refused");
        };
        assert!(
            matches!(err, FlooredConnectError::Parse(_)),
            "the text floor pinned the host, so sqlx's parse is what failed: {err:?}"
        );
        for rendering in [format!("{err}"), format!("{err:?}")] {
            for (fixture_idx, fixture) in [
                "pasted-s3cr3t-4934",
                "userinfo-s3cr3t",
                "ssl-p4ss",
                "query-p4ssw0rd",
                "sslpassword",
                "password",
                "svc-alice",
                "?",
            ]
            .into_iter()
            .enumerate()
            {
                assert!(
                    !rendering.contains(fixture),
                    "#4934: credential fixture #{fixture_idx} reached the parse error"
                );
            }
            assert!(
                rendering.contains("db.internal"),
                "the host an operator needs is still named: {rendering}"
            );
        }
        // Non-numeric port: a second parse-failure shape stays clean.
        let dsn = "postgres://u:pw4934@db.internal/mem?sslmode=verify-full&sslpassword=SECRETQ4934&port=notaport";
        let err = evaluate(dsn).expect_err("a non-numeric port must not parse");
        let shown = format!("{err}");
        assert!(shown.contains("db.internal"), "{shown}");
        for (fixture_idx, fixture) in ["SECRETQ4934", "pw4934", "sslpassword", "notaport"]
            .into_iter()
            .enumerate()
        {
            assert!(
                !shown.contains(fixture),
                "credential fixture #{fixture_idx} leaked into the parse error"
            );
        }
    }
}
