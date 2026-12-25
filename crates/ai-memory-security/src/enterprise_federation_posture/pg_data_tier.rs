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
                        sslrootcert, synchronous_commit != off, and live server exposes vector + \
                        age extensions)";
const REMEDIATION: &str = "for postgres, set AI_MEMORY_STORE_URL / AI_MEMORY_STORE_URL_FILE with \
                           `sslmode=verify-full&sslrootcert=<ca.crt>`, ensure `synchronous_commit` \
                           is not `off`, and ensure both `vector` and `age` extensions are \
                           installed on the target database (#9921, #10830 SRE-P1-3)";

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
    /// Whether `row_attestations` carries at least one signed cutover
    /// watermark on this PostgreSQL store (`S3-P0-4` / `#10830`), so doctor
    /// Check #24 never reports a false-green on an unarmed PostgreSQL backend.
    pub row_attest_active: Option<bool>,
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
    let has_root_cert = dsn_has_root_cert_or_unix_socket(dsn);
    let root_cert_label = if has_root_cert {
        "explicit-or-unix"
    } else {
        "missing"
    };

    let Some(obs) = live_pg else {
        // Pre-runtime boot gate (`evaluate` without a live connection) checks
        // the static DSN TLS floor (#3705) + explicit `sslrootcert` (`SRE-P1-3`)
        // and honestly notes that the live extension probe was not observed.
        return check(
            CONTROL_DATA_TIER,
            REQUIRED,
            format!(
                "backend=postgres; transport={transport}; sslmode=verify-full={tls_verify_full}; \
                 sslrootcert={root_cert_label}; live data-tier probe not observed (no database \
                 connection in this evaluation)"
            ),
            tls_verify_full && has_root_cert,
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
    let sync_commit_ok = obs
        .synchronous_commit
        .as_deref()
        .is_some_and(|v| !crate::security_profile::is_falsy(v) && !v.trim().is_empty());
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
        tls_verify_full && has_root_cert && sync_commit_ok,
        REMEDIATION,
    )
}

/// Redact any DSN URLs or libpq `password=`/`sslpassword=` options from a
/// probe diagnostic string before surfacing it in `LivePgDataTierObservation`
/// or `PostureCheck.actual`.
/// Redact credentials from probe diagnostic strings before surfacing them.
pub fn redact_probe_error(msg: &str) -> String {
    crate::logging::map_urls_in_message(msg, crate::url_display::store_url_display)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_obs() -> LivePgDataTierObservation {
        LivePgDataTierObservation {
            server_version: Some("19.0".to_string()),
            vector_version: Some("1.0.0".to_string()),
            age_version: Some("1.7.0".to_string()),
            synchronous_commit: Some("on".to_string()),
            row_attest_active: Some(true),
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
            c_good.actual.contains("vector=1.0.0")
                && c_good.actual.contains("age=1.7.0")
                && c_good.actual.contains("synchronous_commit=on"),
            "actual={}",
            c_good.actual
        );

        // 3. Postgres without explicit sslrootcert FAILS closed (#10830 SRE-P1-3).
        let c_no_ca = check_data_tier(Some(&dsn_no_rootcert), Some(&obs_good));
        assert!(
            !c_no_ca.pass,
            "missing sslrootcert must fail: {}",
            c_no_ca.actual
        );
        assert!(
            c_no_ca.actual.contains("sslrootcert=missing"),
            "{}",
            c_no_ca.actual
        );

        // 3b. Postgres with synchronous_commit=off FAILS closed (#10830 SRE-P1-3).
        let obs_sync_off = LivePgDataTierObservation {
            synchronous_commit: Some("off".to_string()),
            ..healthy_obs()
        };
        let c_sync_off = check_data_tier(Some(&dsn_good), Some(&obs_sync_off));
        assert!(
            !c_sync_off.pass,
            "synchronous_commit=off must fail: {}",
            c_sync_off.actual
        );
        assert!(
            c_sync_off.actual.contains("synchronous_commit=off"),
            "{}",
            c_sync_off.actual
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
}
