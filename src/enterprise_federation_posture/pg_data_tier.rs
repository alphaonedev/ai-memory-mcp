// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9921 — check #25 of the certified enterprise-federation posture: the
//! storage data tier (SQLite vs PostgreSQL `sslmode=verify-full` + root cert +
//! live `vector` and `age` extension observation).
//!
//! Split out of `enterprise_federation_posture.rs` under the QUAL-10
//! submodule-over-bump rule.

use super::{PostureCheck, check};

/// Control name of check #25.
pub const CONTROL_DATA_TIER: &str = "data tier";

const REQUIRED: &str = "sqlite (local embedded) or postgres (DSN pins sslmode=verify-full with \
                        sslrootcert, and live server exposes vector + age extensions)";
const REMEDIATION: &str = "for postgres, set AI_MEMORY_STORE_URL / AI_MEMORY_STORE_URL_FILE with \
                           `sslmode=verify-full&sslrootcert=<ca.crt>` and ensure both `vector` \
                           and `age` extensions are installed on the target database (#9921)";

/// Live read-only PostgreSQL data-tier observation collected by `doctor
/// --posture enterprise-federation` (never contains DSN credentials).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LivePgDataTierObservation {
    /// PostgreSQL `SHOW server_version` value (e.g. `"19.0"`).
    pub server_version: Option<String>,
    /// Installed `vector` extension version from `pg_extension`, if present.
    pub vector_version: Option<String>,
    /// Installed `age` extension version from `pg_extension`, if present.
    pub age_version: Option<String>,
    /// Server `SHOW synchronous_commit` setting, if observed.
    pub synchronous_commit: Option<String>,
    /// Credential-free error string if connecting or querying failed.
    pub probe_error: Option<String>,
}

/// True when `dsn` specifies a non-empty `sslrootcert` query parameter (using
/// libpq's last-occurrence precedence), or when the transport is a local unix
/// domain socket where TLS certificates do not apply.
fn dsn_has_root_cert_or_unix_socket(dsn: &str) -> bool {
    if matches!(
        crate::transit_encryption::dsn_floor_verdict(dsn),
        crate::transit_encryption::SslmodeFloor::UnixSocket { .. }
    ) {
        return true;
    }
    let Ok(url) = reqwest::Url::parse(dsn) else {
        return false;
    };
    let mut last: Option<String> = None;
    for (k, v) in url.query_pairs() {
        if k.eq_ignore_ascii_case("sslrootcert") {
            last = Some(v.into_owned());
        }
    }
    last.is_some_and(|v| !v.trim().is_empty())
}

/// Credential-free transport summary for a Postgres DSN.
fn pg_transport_label(dsn: &str) -> String {
    match crate::transit_encryption::dsn_floor_verdict(dsn) {
        crate::transit_encryption::SslmodeFloor::Pinned { host }
        | crate::transit_encryption::SslmodeFloor::NotPinned { host }
        | crate::transit_encryption::SslmodeFloor::DriverResolved { host, .. }
        | crate::transit_encryption::SslmodeFloor::DriverHost { named: host, .. }
        | crate::transit_encryption::SslmodeFloor::Unverifiable { host } => {
            format!("tcp host={host}")
        }
        crate::transit_encryption::SslmodeFloor::UnixSocket { dir } => {
            format!("unix-socket host={dir}")
        }
        crate::transit_encryption::SslmodeFloor::Unparseable => "unparseable DSN".to_string(),
    }
}

/// Render check #25 (`data tier`) for the resolved store URL and optional live
/// PostgreSQL observation. Pure and credential-free.
#[must_use]
pub fn check_data_tier(
    resolved_store_url: Option<&str>,
    live_pg: Option<&LivePgDataTierObservation>,
) -> PostureCheck {
    let Some(dsn) = resolved_store_url.filter(|u| crate::store_url::is_postgres_url(u)) else {
        return check(
            CONTROL_DATA_TIER,
            REQUIRED,
            "backend=sqlite (local embedded; postgres data-tier check N/A)".to_string(),
            true,
            REMEDIATION,
        );
    };

    let transport = pg_transport_label(dsn);
    let tls_verify_full = crate::transit_encryption::dsn_pins_sslmode_verify_full(dsn);
    let root_cert_label = if dsn_has_root_cert_or_unix_socket(dsn) {
        "explicit-or-unix"
    } else {
        "system-ca"
    };

    let Some(obs) = live_pg else {
        // Pre-runtime boot gate (`evaluate` without a live connection) checks
        // the static DSN TLS floor (#3705) and honestly notes that the live
        // extension probe was not observed (matching `synchronous.rs`).
        return check(
            CONTROL_DATA_TIER,
            REQUIRED,
            format!(
                "backend=postgres; transport={transport}; sslmode=verify-full={tls_verify_full}; \
                 sslrootcert={root_cert_label}; live data-tier probe not observed (no database \
                 connection in this evaluation)"
            ),
            tls_verify_full,
            REMEDIATION,
        );
    };

    if let Some(err) = &obs.probe_error {
        let safe_err = redact_probe_error(err);
        return check(
            CONTROL_DATA_TIER,
            REQUIRED,
            format!(
                "backend=postgres; transport={transport}; sslmode=verify-full={tls_verify_full}; \
                 sslrootcert={root_cert_label}; probe failed: {safe_err}"
            ),
            false,
            REMEDIATION,
        );
    }

    let mut missing_ext: Vec<&str> = Vec::new();
    if obs.vector_version.is_none() {
        missing_ext.push("vector");
    }
    if obs.age_version.is_none() {
        missing_ext.push("age");
    }

    let server = obs.server_version.as_deref().unwrap_or("unknown");
    let sync_commit = obs.synchronous_commit.as_deref().unwrap_or("unknown");
    let vector_s = obs.vector_version.as_deref().unwrap_or("missing");
    let age_s = obs.age_version.as_deref().unwrap_or("missing");

    if !missing_ext.is_empty() {
        return check(
            CONTROL_DATA_TIER,
            REQUIRED,
            format!(
                "backend=postgres (server={server}); transport={transport}; \
                 sslmode=verify-full={tls_verify_full}; sslrootcert={root_cert_label}; \
                 missing extension(s): {}; synchronous_commit={sync_commit}",
                missing_ext.join(", ")
            ),
            false,
            REMEDIATION,
        );
    }

    check(
        CONTROL_DATA_TIER,
        REQUIRED,
        format!(
            "backend=postgres (server={server}); transport={transport}; \
             sslmode=verify-full={tls_verify_full}; sslrootcert={root_cert_label}; \
             vector={vector_s}; age={age_s}; synchronous_commit={sync_commit}"
        ),
        tls_verify_full,
        REMEDIATION,
    )
}

/// Redact any DSN URLs or libpq `password=`/`sslpassword=` options from a
/// probe diagnostic string before surfacing it in `LivePgDataTierObservation`
/// or `PostureCheck.actual`.
fn redact_probe_error(msg: &str) -> String {
    crate::logging::map_urls_in_message(msg, crate::url_display::store_url_display)
}

#[cfg(feature = "sal-postgres")]
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Connect read-only to PostgreSQL (bounded 5s total probe timeout, 1
/// connection) and observe `server_version`, `synchronous_commit`, and
/// installed `vector`/`age` extensions. Never echoes raw DSN credentials in
/// `probe_error`.
#[cfg(feature = "sal-postgres")]
#[must_use]
pub fn probe_live_pg_data_tier(dsn: &str) -> LivePgDataTierObservation {
    let dsn_owned = dsn.to_string();
    let handle = std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                return LivePgDataTierObservation {
                    probe_error: Some(redact_probe_error(&format!(
                        "failed to build probe runtime: {e}"
                    ))),
                    ..LivePgDataTierObservation::default()
                };
            }
        };
        rt.block_on(probe_live_pg_data_tier_async(&dsn_owned))
    });
    handle.join().unwrap_or_else(|_| LivePgDataTierObservation {
        probe_error: Some("live postgres probe thread panicked".to_string()),
        ..LivePgDataTierObservation::default()
    })
}

#[cfg(feature = "sal-postgres")]
async fn probe_live_pg_data_tier_async(dsn: &str) -> LivePgDataTierObservation {
    tokio::time::timeout(PROBE_TIMEOUT, probe_live_pg_data_tier_inner(dsn))
        .await
        .unwrap_or_else(|_| LivePgDataTierObservation {
            probe_error: Some(format!(
                "live postgres data-tier probe timed out after {}s",
                PROBE_TIMEOUT.as_secs()
            )),
            ..LivePgDataTierObservation::default()
        })
}

#[cfg(feature = "sal-postgres")]
async fn probe_live_pg_data_tier_inner(dsn: &str) -> LivePgDataTierObservation {
    use sqlx::Row as _;

    let options = match crate::store::postgres::dsn::floored_connect_options(dsn) {
        Ok(o) => o,
        Err(e) => {
            return LivePgDataTierObservation {
                probe_error: Some(redact_probe_error(&format!("connect error: {e}"))),
                ..LivePgDataTierObservation::default()
            };
        }
    };

    let pool = match sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(PROBE_TIMEOUT)
        .connect_with(options)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            return LivePgDataTierObservation {
                probe_error: Some(redact_probe_error(&format!("connect error: {e}"))),
                ..LivePgDataTierObservation::default()
            };
        }
    };

    let server_version: Option<String> = sqlx::query_scalar("SHOW server_version")
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();
    let synchronous_commit: Option<String> = sqlx::query_scalar("SHOW synchronous_commit")
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();

    let mut vector_version = None;
    let mut age_version = None;
    match sqlx::query(
        "SELECT extname, extversion FROM pg_extension WHERE extname IN ('vector', 'age')",
    )
    .fetch_all(&pool)
    .await
    {
        Ok(rows) => {
            for r in rows {
                let name: String = r.try_get("extname").unwrap_or_default();
                let ver: String = r.try_get("extversion").unwrap_or_default();
                if name == "vector" {
                    vector_version = Some(ver);
                } else if name == "age" {
                    age_version = Some(ver);
                }
            }
        }
        Err(e) => {
            pool.close().await;
            return LivePgDataTierObservation {
                server_version,
                synchronous_commit,
                probe_error: Some(redact_probe_error(&format!(
                    "pg_extension query error: {e}"
                ))),
                ..LivePgDataTierObservation::default()
            };
        }
    }

    pool.close().await;
    LivePgDataTierObservation {
        server_version,
        vector_version,
        age_version,
        synchronous_commit,
        probe_error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_obs() -> LivePgDataTierObservation {
        LivePgDataTierObservation {
            server_version: Some("19.0".to_string()),
            vector_version: Some("0.8.7".to_string()),
            age_version: Some("1.7.0".to_string()),
            synchronous_commit: Some("on".to_string()),
            probe_error: None,
        }
    }

    #[test]
    fn data_tier_row_table_9921() {
        const SECRET_PW: &str = "super-secret-pg-password-9921";
        let dsn_good = format!(
            "postgres://app:{SECRET_PW}@db.example:5432/aimem?sslmode=verify-full&sslrootcert=/etc/ssl/ca.crt"
        );
        let dsn_no_rootcert =
            format!("postgres://app:{SECRET_PW}@db.example:5432/aimem?sslmode=verify-full");
        let dsn_weak_tls = format!(
            "postgres://app:{SECRET_PW}@db.example:5432/aimem?sslmode=require&sslrootcert=/etc/ssl/ca.crt"
        );

        let obs_good = healthy_obs();
        let obs_no_age = LivePgDataTierObservation {
            age_version: None,
            ..healthy_obs()
        };
        let obs_no_ext = LivePgDataTierObservation {
            vector_version: None,
            age_version: None,
            ..healthy_obs()
        };
        let obs_err = LivePgDataTierObservation {
            probe_error: Some("connection refused".to_string()),
            ..LivePgDataTierObservation::default()
        };

        let pg_tls_provable = cfg!(feature = "sal-postgres");

        // 1. SQLite (unset or sqlite://) -> PASS N/A.
        let c_sqlite = check_data_tier(None, None);
        assert!(c_sqlite.pass);
        assert_eq!(
            c_sqlite.actual,
            "backend=sqlite (local embedded; postgres data-tier check N/A)"
        );

        // 2. Postgres healthy (verify-full + rootcert + vector + age) -> PASS when sal-postgres enabled.
        let c_good = check_data_tier(Some(&dsn_good), Some(&obs_good));
        assert_eq!(c_good.pass, pg_tls_provable, "actual={}", c_good.actual);
        assert!(
            !c_good.actual.contains(SECRET_PW),
            "actual must never echo DSN credentials: {}",
            c_good.actual
        );
        assert!(
            c_good.actual.contains("vector=0.8.7")
                && c_good.actual.contains("age=1.7.0")
                && c_good.actual.contains("synchronous_commit=on"),
            "actual={}",
            c_good.actual
        );

        // 3. Postgres without explicit sslrootcert reports system-ca.
        let c_no_ca = check_data_tier(Some(&dsn_no_rootcert), Some(&obs_good));
        assert_eq!(c_no_ca.pass, pg_tls_provable);
        assert!(
            c_no_ca.actual.contains("sslrootcert=system-ca"),
            "{}",
            c_no_ca.actual
        );

        // 4. Postgres without verify-full -> FAIL.
        let c_weak = check_data_tier(Some(&dsn_weak_tls), Some(&obs_good));
        assert!(!c_weak.pass);
        assert!(
            c_weak.actual.contains("sslmode=verify-full=false"),
            "{}",
            c_weak.actual
        );

        // 5. Postgres missing age extension -> FAIL naming age.
        let c_no_age = check_data_tier(Some(&dsn_good), Some(&obs_no_age));
        assert!(!c_no_age.pass);
        assert!(
            c_no_age.actual.contains("missing extension(s): age"),
            "{}",
            c_no_age.actual
        );

        // 6. Postgres missing both extensions -> FAIL naming vector, age.
        let c_no_ext = check_data_tier(Some(&dsn_good), Some(&obs_no_ext));
        assert!(!c_no_ext.pass);
        assert!(
            c_no_ext
                .actual
                .contains("missing extension(s): vector, age"),
            "{}",
            c_no_ext.actual
        );

        // 7. Postgres with live probe not observed (boot-gate evaluate) -> tracks static TLS floor & notes not observed.
        let c_unobserved = check_data_tier(Some(&dsn_good), None);
        assert_eq!(c_unobserved.pass, pg_tls_provable);
        assert!(
            c_unobserved
                .actual
                .contains("live data-tier probe not observed"),
            "{}",
            c_unobserved.actual
        );

        // 8. Postgres probe error -> FAIL closed, never echoes credentials (even if probe_error itself contained a URL/password).
        let obs_err_with_pw = LivePgDataTierObservation {
            probe_error: Some(format!(
                "connect error on postgres://app:{SECRET_PW}@db.example:5432/aimem password={SECRET_PW}"
            )),
            ..LivePgDataTierObservation::default()
        };
        let c_err = check_data_tier(Some(&dsn_good), Some(&obs_err));
        assert!(!c_err.pass);
        assert!(c_err.actual.contains("probe failed: connection refused"));
        assert!(!c_err.actual.contains(SECRET_PW));

        let c_err_scrubbed = check_data_tier(Some(&dsn_good), Some(&obs_err_with_pw));
        assert!(!c_err_scrubbed.pass);
        assert!(
            !c_err_scrubbed.actual.contains(SECRET_PW),
            "check_data_tier must scrub credentials from probe_error: {}",
            c_err_scrubbed.actual
        );
    }

    #[cfg(feature = "sal-postgres")]
    #[test]
    fn probe_live_pg_data_tier_redacts_credentials_9921() {
        const URL_PW: &str = "super-secret-url-pw-9921";
        const QUERY_PW: &str = "super-secret-query-pw-9921";
        const KV_PW: &str = "super-secret-kv-pw-9921";

        let malformed_url = format!(
            "postgres://app:{URL_PW}@db.invalid:notaport/aimem?password={QUERY_PW}&sslmode=verify-full"
        );
        let malformed_kv =
            format!("host=db.invalid port=notaport user=app password={KV_PW} dbname=aimem");

        for (dsn, check_url, secrets) in [
            (
                malformed_url.as_str(),
                malformed_url.as_str(),
                &[URL_PW, QUERY_PW][..],
            ),
            (
                malformed_kv.as_str(),
                "postgres://db.invalid/aimem?sslmode=verify-full",
                &[KV_PW][..],
            ),
        ] {
            let obs = probe_live_pg_data_tier(dsn);
            let err = obs
                .probe_error
                .as_deref()
                .expect("malformed DSN must fail closed with probe_error");
            let row = check_data_tier(Some(check_url), Some(&obs));
            assert!(!row.pass, "malformed DSN must fail check_data_tier");
            for secret in secrets {
                assert!(
                    !err.contains(secret),
                    "probe_error leaked secret `{secret}`: {err}"
                );
                assert!(
                    !row.actual.contains(secret),
                    "PostureCheck.actual leaked secret `{secret}`: {}",
                    row.actual
                );
            }
        }
    }
}
