// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3323 (G-12) — `ai-memory cost` CLI subcommand.
//!
//! Live cost observability surface over `#3323` per-namespace and per-lineage
//! token/cost accounting plus optional caller-reported LLM spend attribution.
//! Supports both local SQLite (`--db` or `sqlite:///path`) and PostgreSQL 19.0
//! (`--store-url postgres://...`, `AI_MEMORY_STORE_URL`, or
//! `AI_MEMORY_STORE_URL_FILE`) when compiled with `--features sal-postgres`,
//! failing closed with a credential-redacted diagnostic otherwise.

use std::path::Path;

use anyhow::Result;
use clap::Args;

use crate::cli::CliOutput;
use crate::cost::{CostQuery, CostReport, CostRollupView};
use crate::storage as db;

/// CLI arguments for `ai-memory cost`.
#[derive(Args, Debug, Clone, Default)]
pub struct CostArgs {
    /// Restrict cost report to one namespace.
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,

    /// Roll up cost across a memory's derivation lineage (root + descendants).
    #[arg(long = "lineage", value_name = "ROOT_ID")]
    pub lineage: Option<String>,

    /// Max provenance-DAG depth for `--lineage` (1..=5, default 5).
    #[arg(long = "max-depth", value_name = "N")]
    pub max_depth: Option<usize>,

    /// Report cost rollups across all metered namespaces (most expensive first).
    #[arg(long = "all-namespaces")]
    pub all_namespaces: bool,

    /// Emit machine-readable JSON envelope instead of human summary.
    #[arg(long)]
    pub json: bool,

    /// Storage URL override (`postgres://...` under `--features sal-postgres`,
    /// or `sqlite:///path`). Also honours `AI_MEMORY_STORE_URL` and
    /// `AI_MEMORY_STORE_URL_FILE`.
    #[arg(long = "store-url", value_name = "URL")]
    pub store_url: Option<String>,
}

/// Parse a `sqlite://` store URL into a filesystem path (mirrors
/// `daemon_runtime::sqlite_store_url_to_path`).
fn sqlite_url_to_path(url: &str) -> Option<&str> {
    let path = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("SQLITE://"))?;
    Some(
        path.strip_prefix('/')
            .map_or(path, |p| if p.starts_with('/') { p } else { path }),
    )
}

/// Execute `ai-memory cost` (async so PostgreSQL `--store-url` dispatch runs
/// natively on the Tokio runtime).
///
/// # Errors
///
/// Returns an error on invalid/conflicting arguments, unrecognized/unsupported
/// store URLs, database open/query failure, or serialization failure.
pub async fn cmd_cost(
    db_path: &Path,
    args: &CostArgs,
    global_json: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let query = CostQuery::parse(
        args.namespace.as_deref(),
        args.lineage.as_deref(),
        args.max_depth,
        args.all_namespaces,
    )
    .map_err(|e| anyhow::anyhow!("cost: {e}"))?;

    let resolved_url = crate::store_url::resolve_store_url(args.store_url.as_deref())?;
    let report = match resolved_url.as_deref() {
        Some(url) if crate::store_url::is_postgres_url(url) => {
            execute_postgres(url, &query).await?
        }
        Some(url) => {
            let path = sqlite_url_to_path(url).ok_or_else(|| {
                anyhow::anyhow!(
                    "cost: unrecognised --store-url: {} (expected postgres://... or sqlite:///path)",
                    crate::url_display::store_url_display(url)
                )
            })?;
            execute_sqlite(Path::new(path), &query)?
        }
        None => execute_sqlite(db_path, &query)?,
    };

    render_report(&report, args.json || global_json, out)
}

fn execute_sqlite(db_path: &Path, query: &CostQuery) -> Result<CostReport> {
    let conn = db::open(db_path)?;
    crate::cost::execute_query_sqlite(&conn, query)
}

#[cfg(feature = "sal-postgres")]
async fn execute_postgres(url: &str, query: &CostQuery) -> Result<CostReport> {
    let redacted = crate::url_display::store_url_display(url);
    let store = crate::store::postgres::PostgresStore::connect(url)
        .await
        .map_err(|e| anyhow::anyhow!("cost: failed to connect to postgres ({redacted}): {e}"))?;
    crate::cost::postgres::execute_query_pg(store.pool(), query)
        .await
        .map_err(|e| anyhow::anyhow!("cost: postgres query failed ({redacted}): {e}"))
}

#[cfg(not(feature = "sal-postgres"))]
#[allow(clippy::unused_async)]
async fn execute_postgres(url: &str, _query: &CostQuery) -> Result<CostReport> {
    let redacted = crate::url_display::store_url_display(url);
    anyhow::bail!(
        "cost: postgres store URL ({redacted}) requires a binary compiled with \
         `--features sal-postgres` (rebuild with `cargo build --features sal-postgres`)"
    )
}

fn render_report(report: &CostReport, json_mode: bool, out: &mut CliOutput<'_>) -> Result<()> {
    if json_mode {
        writeln!(out.stdout, "{}", serde_json::to_string(report)?)?;
        return Ok(());
    }

    match report.mode.as_str() {
        crate::cost::MODE_NAMESPACE => {
            let ns = report.namespace.as_deref().unwrap_or("?");
            match &report.rollup {
                Some(r) => render_single_rollup("namespace", r, out)?,
                None => writeln!(out.stdout, "cost (namespace={ns}): no metered usage")?,
            }
        }
        crate::cost::MODE_LINEAGE => {
            let depth = report
                .max_depth
                .unwrap_or(crate::cost::DEFAULT_ROLLUP_DEPTH);
            if let Some(r) = &report.rollup {
                render_single_rollup(&format!("lineage depth<={depth}"), r, out)?;
            }
        }
        _ => {
            let count = report.count.unwrap_or(0);
            let total_tokens = report.total_tokens.unwrap_or(0);
            let total_usd = report.total_usd.as_deref().unwrap_or("$0.00");
            if let Some(est_usd) = report.total_estimated_usd.as_deref() {
                writeln!(
                    out.stdout,
                    "cost (all-namespaces): {count} namespace(s), {total_tokens} tokens, advisory {total_usd}, caller-reported {est_usd}"
                )?;
            } else {
                writeln!(
                    out.stdout,
                    "cost (all-namespaces): {count} namespace(s), {total_tokens} tokens, advisory {total_usd}"
                )?;
            }
            if let Some(rows) = &report.rollups {
                for r in rows {
                    render_rollup_row(r, out)?;
                }
            }
        }
    }
    Ok(())
}

fn render_single_rollup(label: &str, r: &CostRollupView, out: &mut CliOutput<'_>) -> Result<()> {
    writeln!(
        out.stdout,
        "cost ({label} {}): written={} ({} events), recalled={} ({} events), total={} tokens, advisory {}",
        r.scope_key,
        r.tokens_written,
        r.write_events,
        r.tokens_recalled,
        r.recall_events,
        r.tokens_total,
        r.usd
    )?;
    if r.model.is_some() || r.estimated_usd.is_some() {
        writeln!(
            out.stdout,
            "  caller-reported attribution: model={}, estimated_usd={} ({} micro-USD)",
            r.model.as_deref().unwrap_or("-"),
            r.estimated_usd.as_deref().unwrap_or("-"),
            r.estimated_usd_micros.unwrap_or(0)
        )?;
    }
    Ok(())
}

fn render_rollup_row(r: &CostRollupView, out: &mut CliOutput<'_>) -> Result<()> {
    if let Some(est) = r.estimated_usd.as_deref() {
        writeln!(
            out.stdout,
            "  {}: {} tokens (w={} r={}) advisory {} | caller-reported {} (model={})",
            r.scope_key,
            r.tokens_total,
            r.tokens_written,
            r.tokens_recalled,
            r.usd,
            est,
            r.model.as_deref().unwrap_or("-")
        )?;
    } else {
        writeln!(
            out.stdout,
            "  {}: {} tokens (w={} r={}) advisory {}",
            r.scope_key, r.tokens_total, r.tokens_written, r.tokens_recalled, r.usd
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::test_utils::TestEnv;
    use crate::cost::{LlmSpendAttribution, attach_llm_spend_attribution};
    use crate::models::{Memory, MemoryLinkRelation, Tier};
    use serde_json::{Value, json};

    fn seed(db_path: &Path, id: &str, ns: &str, content: &str, attr: Option<LlmSpendAttribution>) {
        let conn = db::open(db_path).expect("open db");
        let mut metadata = json!({});
        if let Some(a) = attr {
            assert!(attach_llm_spend_attribution(&mut metadata, &a));
        }
        let m = Memory {
            id: id.to_string(),
            namespace: ns.to_string(),
            title: id.to_string(),
            content: content.to_string(),
            tier: Tier::Long,
            metadata,
            created_at: "2026-02-01T00:00:00+00:00".to_string(),
            updated_at: "2026-02-01T00:00:00+00:00".to_string(),
            ..Memory::default()
        };
        db::insert(&conn, &m).expect("insert");
    }

    #[tokio::test]
    async fn cost_cli_all_namespaces_and_namespace_json_and_text() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed(
            &db,
            "c-1",
            "team/a",
            "alpha memory content body with tokens",
            Some(LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(15_000),
            }),
        );
        seed(&db, "c-2", "team/b", "beta short", None);

        // JSON all-namespaces
        let args = CostArgs {
            all_namespaces: true,
            json: true,
            ..CostArgs::default()
        };
        {
            let mut out = env.output();
            cmd_cost(&db, &args, false, &mut out)
                .await
                .expect("all json");
        }
        let v: Value = serde_json::from_str(env.stdout_str().trim()).expect("parse json");
        assert_eq!(v["mode"].as_str(), Some("all_namespaces"));
        assert_eq!(v["count"].as_u64(), Some(2));
        assert_eq!(v["total_estimated_usd_micros"].as_u64(), Some(15_000));

        // Text single-namespace
        let mut env2 = TestEnv::fresh();
        seed(
            &env2.db_path,
            "c-3",
            "team/a",
            "alpha memory content body",
            Some(LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(50_000),
            }),
        );
        let db2 = env2.db_path.clone();
        let args2 = CostArgs {
            namespace: Some("team/a".to_string()),
            ..CostArgs::default()
        };
        {
            let mut out = env2.output();
            cmd_cost(&db2, &args2, false, &mut out)
                .await
                .expect("ns text");
        }
        let text = env2.stdout_str();
        assert!(text.contains("cost (namespace team/a):"), "got: {text}");
        assert!(text.contains("claude-sonnet-4-6"), "got: {text}");
        assert!(text.contains("$0.05"), "got: {text}");
    }

    #[tokio::test]
    async fn cost_cli_lineage_and_unmetered_namespace() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed(&db, "root-1", "team/x", "root content text here", None);
        seed(&db, "child-1", "team/x", "child derived content text", None);
        {
            let conn = db::open(&db).expect("open");
            db::create_link(
                &conn,
                "child-1",
                "root-1",
                MemoryLinkRelation::DerivesFrom.as_str(),
            )
            .expect("link");
        }

        let args = CostArgs {
            lineage: Some("root-1".to_string()),
            max_depth: Some(3),
            json: true,
            ..CostArgs::default()
        };
        {
            let mut out = env.output();
            cmd_cost(&db, &args, false, &mut out)
                .await
                .expect("lineage json");
        }
        let v: Value = serde_json::from_str(env.stdout_str().trim()).expect("parse");
        assert_eq!(v["mode"].as_str(), Some("lineage"));
        assert_eq!(v["rollup"]["write_events"].as_i64(), Some(2));

        // Unmetered namespace prints clear message.
        let mut env2 = TestEnv::fresh();
        let db2 = env2.db_path.clone();
        let args2 = CostArgs {
            namespace: Some("never/written".to_string()),
            ..CostArgs::default()
        };
        {
            let mut out = env2.output();
            cmd_cost(&db2, &args2, false, &mut out).await.expect("ok");
        }
        assert!(env2.stdout_str().contains("no metered usage"));
    }

    #[tokio::test]
    async fn cost_cli_rejects_bad_scheme_without_leaking_credentials() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let canary = "s3cr3t-canary-token-999";
        let args = CostArgs {
            store_url: Some(format!("mysql://user:{canary}@db.example.com/mem")),
            ..CostArgs::default()
        };
        let err = {
            let mut out = env.output();
            cmd_cost(&db, &args, false, &mut out)
                .await
                .expect_err("mysql scheme must fail closed")
        };
        let msg = err.to_string();
        assert!(
            msg.contains("unrecognised --store-url"),
            "unexpected error: {msg}"
        );
        assert!(
            !msg.contains(canary),
            "credential leaked into CLI error: {msg}"
        );
    }

    #[cfg(not(feature = "sal-postgres"))]
    #[tokio::test]
    async fn cost_cli_postgres_url_fails_closed_without_feature_and_redacts_secret() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let canary = "pg-secret-canary-4242";
        let args = CostArgs {
            store_url: Some(format!("postgres://admin:{canary}@127.0.0.1:5445/mem")),
            ..CostArgs::default()
        };
        let err = {
            let mut out = env.output();
            cmd_cost(&db, &args, false, &mut out)
                .await
                .expect_err("postgres URL without sal-postgres must fail closed")
        };
        let msg = err.to_string();
        assert!(
            msg.contains("--features sal-postgres"),
            "error should guide rebuild: {msg}"
        );
        assert!(
            !msg.contains(canary),
            "postgres credential leaked into error: {msg}"
        );
    }
}
