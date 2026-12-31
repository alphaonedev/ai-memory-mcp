// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL probe runner and extension/transition-identity verdict formatters.

use super::probe::{
    FACT_ACTION_TRANSITION_NONCES, FACT_AGE_VERSION_VERDICT, FACT_EMBEDDING_DIMENSION_MISMATCH,
    FACT_EMBEDDING_DIMENSION_STORED, FACT_EMBEDDINGS_AT_RISK, KG_BACKEND_NOTE_KEY,
    MSG_AGE_CATALOG_USAGE_MISSING, MSG_AGE_NOT_INSTALLED, MSG_PG_PROBE_PANIC, MSG_PG_PROBE_RUNTIME,
    PG_EXT_NOT_INSTALLED, ReportSection, SECTION_POSTGRES_EMBEDDING_DIM,
    SECTION_POSTGRES_EXTENSIONS, SECTION_TRANSITION_IDENTITIES, Severity,
};
use anyhow::{Context, Result};

/// v1.0.0 (#3264) — run one async probe closure on a dedicated OS thread
/// driving its own current-thread runtime.
///
/// `doctor` runs inside `tokio::task::spawn_blocking` (see
/// `daemon_runtime`), and the rest of this module reaches the network with
/// `reqwest::blocking`. sqlx has no blocking client, so the probe needs a
/// runtime; spawning a FRESH thread guarantees there is no ambient tokio
/// context to re-enter, which is the one shape that can never panic.
///
/// # Errors
///
/// Returns `Err` when the runtime cannot be built or the probe panicked.
#[cfg(feature = "sal-postgres")]
pub(crate) fn run_pg_probe<F, Fut, T>(make_fut: F) -> Result<T>
where
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = T>,
    T: Send,
{
    std::thread::scope(|scope| {
        scope
            .spawn(move || -> Result<T> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context(MSG_PG_PROBE_RUNTIME)?;
                Ok(rt.block_on(make_fut()))
            })
            .join()
            .map_err(|payload| {
                // ERRORS-15 — carry the panic's own message instead of
                // collapsing it. `std` panics carry `&str` (a literal
                // `panic!`) or `String` (a formatted one); anything else
                // is genuinely opaque and degrades to the bare label.
                let detail = payload
                    .downcast_ref::<&'static str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned());
                match detail {
                    Some(d) => anyhow::anyhow!("{MSG_PG_PROBE_PANIC}: {d}"),
                    None => anyhow::anyhow!(MSG_PG_PROBE_PANIC),
                }
            })?
    })
}

/// #4024 - render the postgres transition-identity count (pure, unit-tested):
/// `Info` with the count, or `Critical` when it could not be read - never 0.
#[cfg(feature = "sal-postgres")]
pub(super) fn transition_identities_section_4024(count: Result<i64>) -> ReportSection {
    let mut facts = vec![("backend".into(), "postgres".to_string())];
    let (severity, note) = match count {
        Ok(n) => {
            facts.push((FACT_ACTION_TRANSITION_NONCES.into(), n.to_string()));
            (Severity::Info, None)
        }
        Err(e) => {
            facts.push(("error".into(), format!("{e:#}")));
            (
                Severity::Critical,
                Some("the action_transition_nonces row count could not be read".to_string()),
            )
        }
    };
    ReportSection {
        name: SECTION_TRANSITION_IDENTITIES.into(),
        severity,
        facts,
        note,
    }
}

#[cfg(feature = "sal-postgres")]
pub(super) fn assemble_postgres_extensions_section_3264(
    redacted: String,
    probed: Result<(
        crate::store::postgres::PgvectorPreflightFacts,
        Option<String>,
        Option<String>,
        Option<bool>,
    )>,
) -> ReportSection {
    let (facts, vector_version, age_version, ag_graph_registered) = match probed {
        Ok(v) => v,
        Err(e) => {
            return ReportSection {
                name: SECTION_POSTGRES_EXTENSIONS.into(),
                severity: Severity::Critical,
                facts: vec![
                    ("store".into(), redacted),
                    ("error".into(), format!("{e:#}")),
                ],
                note: Some(
                    "could not probe the configured postgres store for pgvector / AGE — the \
                     daemon connects to the same DSN, so this is the fault it would hit at \
                     boot"
                        .into(),
                ),
            };
        }
    };

    let verdict = facts.verdict();
    let mut report_facts = vec![
        ("store".into(), redacted),
        // #3264 review fix (S1) — the database NAME is server-supplied and
        // lands in a report an operator pastes into a terminal or a
        // ticket; escape anything outside `[A-Za-z0-9_]` so it cannot
        // forge lines or emit ANSI.
        (
            "database".into(),
            crate::store::postgres::render_database_for_operator(&facts.database),
        ),
        ("pgvector_available".into(), facts.available.to_string()),
        ("pgvector_installed".into(), facts.installed.to_string()),
        (
            "pgvector_version".into(),
            vector_version.unwrap_or_else(|| PG_EXT_NOT_INSTALLED.to_string()),
        ),
        (
            "role_is_superuser".into(),
            facts.role_is_superuser.to_string(),
        ),
        ("age_installed".into(), age_version.is_some().to_string()),
        (
            "age_version".into(),
            age_version
                .clone()
                .unwrap_or_else(|| PG_EXT_NOT_INSTALLED.to_string()),
        ),
        (
            "ag_catalog_usage".into(),
            facts.age_catalog_usage.to_string(),
        ),
        // #3883 A5 — the ag_catalog.ag_graph registry-row presence. "n/a" when
        // AGE is not installed or the probe could not run; "false" is the
        // ORPHAN signal (schema present, registry row absent).
        (
            "ag_graph_registered".into(),
            ag_graph_registered.map_or_else(|| "n/a".to_string(), |b| b.to_string()),
        ),
        ("pgvector_verdict".into(), verdict.label().to_string()),
        // #3756 — the comparator's verdict on the installed version
        // (`canonical` / `tested_alternate` / `below_floor` / `unparseable`;
        // `not installed` when AGE is absent), so the operator sees the
        // judgement next to the number it judged.
        (
            FACT_AGE_VERSION_VERDICT.into(),
            age_version.as_deref().map_or_else(
                || PG_EXT_NOT_INSTALLED.to_string(),
                |v| {
                    crate::store::postgres::age_version::age_version_verdict(v)
                        .label()
                        .to_string()
                },
            ),
        ),
    ];

    // The CRITICAL arm carries the EXACT remedy text the bootstrap abort
    // prints — one SSOT for both surfaces.
    let (severity, note) = pg_extensions_verdict_3264(
        verdict,
        &facts.database,
        age_version.as_deref(),
        facts.age_catalog_usage,
    );

    if age_version.is_none() {
        // AGE is opt-in: absence is a legitimate, documented deployment
        // (the KG falls back to the CTE route). INFO, not WARN.
        report_facts.push((KG_BACKEND_NOTE_KEY.into(), MSG_AGE_NOT_INSTALLED.into()));
    }

    ReportSection {
        name: SECTION_POSTGRES_EXTENSIONS.into(),
        severity,
        facts: report_facts,
        note,
    }
}

/// v1.0.0 (#3264) — the PURE severity table behind
/// `section_postgres_extensions_3264`, split out so every arm is
/// unit-testable without a live PostgreSQL (in particular the AGE
/// `ag_catalog`-USAGE WARN, which needs a bespoke role to reproduce).
///
/// - **CRITICAL** exactly when the daemon's bootstrap would REFUSE before
///   it even attempts the DDL (`PgvectorPreflight::preemptive_refusal_detail`
///   — the `0A000` no-`vector.so` image), carrying that same remedy
///   verbatim.
/// - **WARNING** for `AvailableNeedsSuperuserCreate`. #3264 review fix
///   (B5): this is NOT critical. `pg_roles.rolsuper` is not the privilege
///   oracle on managed PostgreSQL — `rds_superuser`, `cloudsqlsuperuser`
///   and `azure_pg_admin` all create extensions without it — so the daemon
///   ATTEMPTS `CREATE EXTENSION vector` on this shape and usually
///   succeeds. Reporting CRITICAL (and exiting 2) for a backend that boots
///   fine would train operators to ignore the exit code.
/// - **WARNING** when AGE is installed but the role has no `USAGE` on
///   `ag_catalog` — the silent-degrade pairing.
/// - Everything else is `INFO`.
#[cfg(feature = "sal-postgres")]
pub(super) fn pg_extensions_verdict_3264(
    verdict: crate::store::postgres::PgvectorPreflight,
    database: &str,
    age_version: Option<&str>,
    age_catalog_usage: bool,
) -> (Severity, Option<String>) {
    use crate::store::postgres::age_version::{
        AgeVersionVerdict, age_version_remedy, age_version_verdict,
    };
    use crate::store::postgres::{MSG_PGVECTOR_MAY_NEED_ADMIN_CREATE, PgvectorPreflight};
    let age_installed = age_version.is_some();

    if let Some(detail) = verdict.preemptive_refusal_detail(database) {
        return (Severity::Critical, Some(detail));
    }
    // v1.0.0 #3756 — JUDGE the installed AGE version instead of displaying
    // it. Below the tested floor (or unparseable) is CRITICAL with the named
    // remedy: on such a substrate the graph projection drops edge validity
    // and kg_timeline omits edges kg_query returns — two answers from one
    // store behind a green doctor. It ranks below the pgvector CRITICAL
    // (the daemon cannot boot at all) and above every WARN.
    let age = age_version.map(|v| (v, age_version_verdict(v)));
    if let Some((v, verdict_age)) = age
        && verdict_age.is_red()
    {
        return (Severity::Critical, age_version_remedy(v, verdict_age));
    }
    if verdict == PgvectorPreflight::AvailableNeedsSuperuserCreate {
        return (
            Severity::Warning,
            Some(MSG_PGVECTOR_MAY_NEED_ADMIN_CREATE.to_string()),
        );
    }
    if age_installed && !age_catalog_usage {
        return (
            Severity::Warning,
            Some(MSG_AGE_CATALOG_USAGE_MISSING.to_string()),
        );
    }
    // #3756 — the tested alternate (or any above-floor non-canonical
    // version) is YELLOW: bootable and tested, not the certified pin.
    if let Some((v, AgeVersionVerdict::TestedAlternate)) = age {
        return (
            Severity::Warning,
            age_version_remedy(v, AgeVersionVerdict::TestedAlternate),
        );
    }
    (Severity::Info, None)
}

#[cfg(feature = "sal-postgres")]
pub(super) fn dsn_floor_refusal_section(
    name: &str,
    backend_or_store: (&str, String),
    refused: &impl std::fmt::Display,
) -> ReportSection {
    ReportSection {
        name: name.into(),
        severity: Severity::Critical,
        facts: vec![
            (backend_or_store.0.into(), backend_or_store.1),
            ("error".into(), refused.to_string()),
        ],
        note: Some(
            "the configured postgres store is below the transit-encryption floor \
             (#3705): doctor REFUSED to connect — the daemon refuses the same DSN"
                .into(),
        ),
    }
}

#[cfg(feature = "sal-postgres")]
pub(super) async fn query_unstamped_owners_pool(
    pool: sqlx::PgPool,
) -> Result<crate::identity::owner_stamp::UnstampedCensus, sqlx::Error> {
    let (unstamped, malformed, archived): (i64, i64, i64) =
        sqlx::query_as(crate::identity::owner_stamp::PG_CENSUS_SQL)
            .fetch_one(&pool)
            .await?;
    pool.close().await;
    Ok(crate::identity::owner_stamp::UnstampedCensus {
        unstamped: u64::try_from(unstamped).unwrap_or(0),
        malformed: u64::try_from(malformed).unwrap_or(0),
        archived_unstamped: u64::try_from(archived).unwrap_or(0),
    })
}

#[cfg(feature = "sal-postgres")]
pub(super) async fn query_corrupt_governance_pool(
    pool: sqlx::PgPool,
) -> Result<Vec<crate::storage::CorruptStandard>> {
    let out = crate::store::postgres::list_corrupt_governance_standards_pg(&pool).await;
    pool.close().await;
    out.map_err(anyhow::Error::from)
}

#[cfg(feature = "sal-postgres")]
pub(super) async fn query_transition_identities_pool(
    pool: sqlx::PgPool,
) -> Result<i64, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM action_transition_nonces")
        .fetch_one(&pool)
        .await?;
    pool.close().await;
    Ok(n)
}

#[cfg(feature = "sal-postgres")]
pub(super) type PgExtensionsProbe = (
    crate::store::postgres::PgvectorPreflightFacts,
    Option<String>,
    Option<String>,
    Option<bool>,
);

#[cfg(feature = "sal-postgres")]
pub(super) async fn query_extensions_pool(
    pool: sqlx::PgPool,
) -> Result<PgExtensionsProbe, sqlx::Error> {
    use crate::store::postgres::{
        AGE_EXTENSION_NAME, PGVECTOR_EXTENSION_NAME, probe_extension_version,
        probe_pgvector_preflight,
    };
    let facts = probe_pgvector_preflight(&pool).await?;
    let vector_version = probe_extension_version(&pool, PGVECTOR_EXTENSION_NAME).await?;
    let age_version = probe_extension_version(&pool, AGE_EXTENSION_NAME).await?;
    let ag_graph_registered = if age_version.is_some() {
        crate::store::postgres::age_graph_registry_present_pool(&pool)
            .await
            .ok()
    } else {
        None
    };
    pool.close().await;
    Ok((facts, vector_version, age_version, ag_graph_registered))
}

#[cfg(feature = "sal-postgres")]
pub(super) async fn query_embedding_dim_pool(pool: sqlx::PgPool) -> Result<(Option<i32>, i64)> {
    let out = crate::store::postgres::probe_embedding_dim_corpus(&pool).await;
    pool.close().await;
    out.map_err(anyhow::Error::from)
}

/// #8259 — render the PostgreSQL embedding-dimension corpus section (pure,
/// exhaustively unit-tested without a database):
///
/// - Probe error -> `Critical` (fail-closed: never report matching when the
///   catalog could not be inspected).
/// - Stored `vector(N)` disagrees with configured `M` AND `at_risk > 0` ->
///   `Critical` with `embedding_dimension_mismatch = true`, naming both
///   dimensions, the affected stored vector count, and the explicit operator
///   opt-in (`ai-memory schema-init --embedding-dim <M> --force-reembed`).
/// - Stored `vector(N)` disagrees with configured `M` AND `at_risk == 0` ->
///   `Warning` with `embedding_dimension_mismatch = true` (empty corpus).
/// - Matching dimensions, configured unset (keyword tier), or unbootstrapped
///   database (`stored = None`) -> `Info` with `embedding_dimension_mismatch =
///   false`.
#[cfg(feature = "sal-postgres")]
#[must_use]
pub fn assemble_postgres_embedding_dim_section_8259(
    configured_dim: Option<u32>,
    probed: Result<(Option<i32>, i64)>,
) -> ReportSection {
    let mut facts = vec![("backend".into(), "postgres".to_string())];
    let configured_label = configured_dim.map_or_else(|| "unset".to_string(), |d| d.to_string());
    facts.push(("embedding_dimension_configured".into(), configured_label));

    let (stored_dim, at_risk) = match probed {
        Ok(pair) => pair,
        Err(e) => {
            facts.push((
                FACT_EMBEDDING_DIMENSION_STORED.into(),
                "unknown".to_string(),
            ));
            facts.push((
                FACT_EMBEDDING_DIMENSION_MISMATCH.into(),
                "unknown".to_string(),
            ));
            facts.push(("error".into(), format!("{e:#}")));
            return ReportSection {
                name: SECTION_POSTGRES_EMBEDDING_DIM.into(),
                severity: Severity::Critical,
                facts,
                note: Some(
                    "could not probe PostgreSQL memories.embedding dimension — daemon startup \
                     cannot verify corpus embedding-dimension parity"
                        .to_string(),
                ),
            };
        }
    };

    let stored_label = stored_dim.map_or_else(|| "none".to_string(), |d| d.to_string());
    facts.push((FACT_EMBEDDING_DIMENSION_STORED.into(), stored_label));
    facts.push((FACT_EMBEDDINGS_AT_RISK.into(), at_risk.to_string()));

    let mismatch = match (stored_dim, configured_dim) {
        (Some(live), Some(cfg)) => i64::from(live) != i64::from(cfg),
        _ => false,
    };
    facts.push((
        FACT_EMBEDDING_DIMENSION_MISMATCH.into(),
        mismatch.to_string(),
    ));

    let (severity, note) = match (stored_dim, configured_dim, mismatch) {
        (Some(live), Some(cfg), true) if at_risk > 0 => (
            Severity::Critical,
            Some(format!(
                "embedding_dimension_mismatch: PostgreSQL corpus is vector({live}) with \
                 {at_risk} stored embedding(s), but configured embedder dimension is \
                 vector({cfg}). Startup refuses fail-closed to protect stored vectors. \
                 Configure an embedder with dimension {live} to keep them, or explicitly \
                 authorize re-typing and re-embedding via \
                 `ai-memory schema-init --embedding-dim {cfg} --force-reembed`."
            )),
        ),
        (Some(live), Some(cfg), true) => (
            Severity::Warning,
            Some(format!(
                "embedding_dimension_mismatch: PostgreSQL column is vector({live}) while \
                 configured embedder dimension is vector({cfg}), with 0 stored embeddings; \
                 the empty column will convert in place on next boot or `ai-memory schema-init`."
            )),
        ),
        _ => (Severity::Info, None),
    };

    ReportSection {
        name: SECTION_POSTGRES_EMBEDDING_DIM.into(),
        severity,
        facts,
        note,
    }
}

#[cfg(feature = "sal-postgres")]
pub(super) fn resolve_pg_store_url(cli_store_url: Option<&str>) -> Option<String> {
    match crate::store_url::resolve_store_url(cli_store_url) {
        Ok(Some(url)) if crate::store_url::is_postgres_url(&url) => Some(url),
        _ => None,
    }
}

#[cfg(all(test, feature = "sal-postgres"))]
mod tests_embedding_dim_8259 {
    use super::*;

    fn fact<'a>(sec: &'a ReportSection, key: &str) -> Option<&'a str> {
        sec.facts
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn matching_dims_report_info_and_no_mismatch_8259() {
        let sec = assemble_postgres_embedding_dim_section_8259(Some(768), Ok((Some(768), 42)));
        assert_eq!(sec.name, SECTION_POSTGRES_EMBEDDING_DIM);
        assert_eq!(sec.severity, Severity::Info);
        assert_eq!(fact(&sec, "embedding_dimension_stored"), Some("768"));
        assert_eq!(fact(&sec, "embedding_dimension_configured"), Some("768"));
        assert_eq!(fact(&sec, "embeddings_at_risk"), Some("42"));
        assert_eq!(fact(&sec, "embedding_dimension_mismatch"), Some("false"));
        assert!(sec.note.is_none());
    }

    #[test]
    fn populated_mismatch_reports_critical_with_both_dims_and_opt_in_8259() {
        let sec = assemble_postgres_embedding_dim_section_8259(Some(384), Ok((Some(768), 5)));
        assert_eq!(sec.severity, Severity::Critical);
        assert_eq!(fact(&sec, "embedding_dimension_stored"), Some("768"));
        assert_eq!(fact(&sec, "embedding_dimension_configured"), Some("384"));
        assert_eq!(fact(&sec, "embeddings_at_risk"), Some("5"));
        assert_eq!(fact(&sec, "embedding_dimension_mismatch"), Some("true"));
        let note = sec.note.as_deref().expect("critical note present");
        assert!(note.contains("embedding_dimension_mismatch"));
        assert!(note.contains("vector(768)"));
        assert!(note.contains("vector(384)"));
        assert!(note.contains("5 stored embedding(s)"));
        assert!(note.contains("ai-memory schema-init --embedding-dim 384 --force-reembed"));
    }

    #[test]
    fn empty_mismatch_reports_warning_8259() {
        let sec = assemble_postgres_embedding_dim_section_8259(Some(768), Ok((Some(384), 0)));
        assert_eq!(sec.severity, Severity::Warning);
        assert_eq!(fact(&sec, "embedding_dimension_mismatch"), Some("true"));
        assert_eq!(fact(&sec, "embeddings_at_risk"), Some("0"));
        assert!(
            sec.note
                .as_deref()
                .is_some_and(|n| n.contains("0 stored embeddings"))
        );
    }

    #[test]
    fn unset_configured_or_unbootstrapped_reports_info_8259() {
        let unset = assemble_postgres_embedding_dim_section_8259(None, Ok((Some(768), 10)));
        assert_eq!(unset.severity, Severity::Info);
        assert_eq!(
            fact(&unset, "embedding_dimension_configured"),
            Some("unset")
        );
        assert_eq!(fact(&unset, "embedding_dimension_mismatch"), Some("false"));

        let fresh = assemble_postgres_embedding_dim_section_8259(Some(768), Ok((None, 0)));
        assert_eq!(fresh.severity, Severity::Info);
        assert_eq!(fact(&fresh, "embedding_dimension_stored"), Some("none"));
        assert_eq!(fact(&fresh, "embedding_dimension_mismatch"), Some("false"));
    }

    #[test]
    fn probe_error_fails_closed_critical_8259() {
        let sec = assemble_postgres_embedding_dim_section_8259(
            Some(768),
            Err(anyhow::anyhow!("connection refused")),
        );
        assert_eq!(sec.severity, Severity::Critical);
        assert_eq!(fact(&sec, "embedding_dimension_stored"), Some("unknown"));
        assert_eq!(fact(&sec, "embedding_dimension_mismatch"), Some("unknown"));
        assert!(fact(&sec, "error").is_some_and(|e| e.contains("connection refused")));
    }
}
