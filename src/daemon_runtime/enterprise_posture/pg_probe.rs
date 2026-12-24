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

    let row_attest_active = probe_pg_row_attest_active(&pool).await;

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

/// Verify PostgreSQL `row_attestations` liveness for Check #24 (`S3-P0-4`):
/// 1. `row_attestations` table exists.
/// 2. Every present PostgreSQL attested table (`tables_for_postgres()`) has:
///    - a signed `op = 'cutover'` watermark whose signature verifies against the
///      out-of-DB `TrustAnchor` (when anchored), AND
///    - an active `ENABLE ORIGIN` (`tgenabled = 'O'`) write-guard trigger.
/// 3. `row_attestations` itself has BOTH self-table `ENABLE ORIGIN` guard
///    triggers (`ra10040_pg_row_attestations_self_truncate` and
///    `ra10040_pg_row_attestations_self_row`).
async fn probe_pg_row_attest_active(pool: &sqlx::PgPool) -> Option<bool> {
    use ai_memory_sal::row_attest::anchor::TrustAnchor;
    use ai_memory_sal::row_attest::{sig_defect, tables_for_postgres};
    use sqlx::Row as _;

    let has_table: bool = sqlx::query_scalar("SELECT to_regclass('row_attestations') IS NOT NULL")
        .fetch_one(pool)
        .await
        .ok()?;
    if !has_table {
        return Some(false);
    }

    // Check self-table ENABLE ORIGIN triggers on `row_attestations`.
    let self_triggers: Vec<String> = sqlx::query_scalar(
        "SELECT t.tgname FROM pg_trigger t \
         JOIN pg_class c ON c.oid = t.tgrelid \
         WHERE c.oid = to_regclass('row_attestations') \
           AND NOT t.tgisinternal \
           AND t.tgenabled = 'O'",
    )
    .fetch_all(pool)
    .await
    .ok()?;
    let has_self_trunc = self_triggers
        .iter()
        .any(|n| n == crate::store::postgres::row_attest_pg::PG_SELF_TRUNCATE_TRIGGER);
    let has_self_row = self_triggers
        .iter()
        .any(|n| n == crate::store::postgres::row_attest_pg::PG_SELF_ROW_TRIGGER);
    if !has_self_trunc || !has_self_row {
        return Some(false);
    }

    // Fetch all signed cutover rows once.
    let cutover_rows = sqlx::query(
        "SELECT id, table_name, row_key, seq, op, row_digest, prior_digest, agent_id, \
                key_id, attested_at, format_version, covered_columns, store_id, \
                table_seq, table_acc, signature, attestation_digest \
         FROM row_attestations \
         WHERE op = 'cutover' AND signature IS NOT NULL",
    )
    .fetch_all(pool)
    .await
    .ok()?;

    let anchor_load = TrustAnchor::from_key_dir();
    let mut signed_tables = std::collections::HashSet::new();
    for r in &cutover_rows {
        let att = ai_memory_sal::row_attest::Attestation {
            id: r.try_get(0).ok()?,
            table: r.try_get(1).ok()?,
            row_key: r.try_get(2).ok()?,
            seq: r.try_get(3).ok()?,
            op: r.try_get(4).ok()?,
            row_digest: r.try_get(5).ok()?,
            prior_digest: r.try_get(6).ok()?,
            agent_id: r.try_get(7).ok()?,
            key_id: r.try_get(8).ok()?,
            attested_at: r.try_get(9).ok()?,
            format_version: r.try_get(10).ok()?,
            covered_columns: r.try_get(11).ok()?,
            store_id: r.try_get(12).ok()?,
            table_seq: r.try_get(13).ok()?,
            table_acc: r.try_get(14).ok()?,
            signature: r.try_get(15).ok()?,
            attestation_digest: r.try_get(16).ok()?,
        };
        if matches!(
            anchor_load,
            ai_memory_sal::row_attest::anchor::AnchorLoad::Anchored(_)
        ) && sig_defect(&att, &anchor_load).is_some()
        {
            return Some(false);
        }
        signed_tables.insert(att.table);
    }

    // Fetch active ENABLE ORIGIN triggers visible in the current search_path.
    let active_triggers: std::collections::HashSet<(String, String)> = sqlx::query_as(
        "SELECT c.relname, t.tgname FROM pg_trigger t \
         JOIN pg_class c ON c.oid = t.tgrelid \
         WHERE NOT t.tgisinternal AND t.tgenabled = 'O' AND pg_table_is_visible(c.oid)",
    )
    .fetch_all(pool)
    .await
    .ok()?
    .into_iter()
    .collect();

    let mut checked_any = false;
    for spec in tables_for_postgres() {
        let exists: bool =
            sqlx::query_scalar(crate::store::postgres::row_attest_pg::SQL_PROBE_RELATION_EXISTS)
                .bind(spec.table)
                .fetch_one(pool)
                .await
                .ok()?;
        if !exists {
            continue;
        }
        checked_any = true;
        if !signed_tables.contains(spec.table) {
            return Some(false);
        }
        let expected_trig =
            crate::store::postgres::row_attest_pg::pg_table_guard_trigger_name(spec.table);
        if !active_triggers.contains(&(spec.table.to_string(), expected_trig)) {
            return Some(false);
        }
    }

    Some(checked_any)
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
