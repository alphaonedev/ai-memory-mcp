// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9921 — live PostgreSQL 19.0 data-tier probe for check #25 (`data tier`),
//! lifted to L5b (`daemon_runtime::enterprise_posture`) under #10749 Phase 3A
//! so L1 `enterprise_federation_posture` has zero upward `store` references.

use crate::enterprise_federation_posture::pg_data_tier::{
    LivePgDataTierObservation, redact_probe_error,
};

const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Connect read-only to PostgreSQL (bounded 5s total probe timeout, 1
/// connection) and observe `server_version`, `synchronous_commit`, and
/// installed `vector`/`age` extensions. Never echoes raw DSN credentials in
/// `probe_error`.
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

    let row_attest_active: Option<bool> = sqlx::query_scalar(
        "SELECT CASE \
             WHEN to_regclass('row_attestations') IS NULL THEN false \
             ELSE EXISTS ( \
                 SELECT 1 FROM row_attestations \
                 WHERE op = 'cutover' AND signature IS NOT NULL \
             ) \
         END",
    )
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    pool.close().await;
    LivePgDataTierObservation {
        server_version,
        vector_version,
        age_version,
        synchronous_commit,
        row_attest_active,
        probe_error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enterprise_federation_posture::pg_data_tier::check_data_tier;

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
                assert!(!err.contains(secret), "probe_error leaked secret");
                assert!(
                    !row.actual.contains(secret),
                    "PostureCheck.actual leaked secret"
                );
            }
        }
    }
}
