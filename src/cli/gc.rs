// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_gc`, `cmd_stats`, and `cmd_namespaces` migrations. See
//! `cli::store` for the design pattern.

use crate::cli::CliOutput;
use crate::{config, db};
use anyhow::Result;
use std::path::Path;

/// `gc` handler.
pub fn run_gc(
    db_path: &Path,
    json_out: bool,
    app_config: &config::AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // v1.0.0 #2572 — REFUSE this eviction write on a Postgres store (see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "gc", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    // #10830 (STD1-P1-6) — fold-before-gc fails closed: refuse to run eviction
    // if folding pending recall-access TTL extensions fails.
    let resolved_ttl = app_config.effective_ttl();
    db::fold_recall_accesses(
        &conn,
        resolved_ttl.short_extend_secs,
        resolved_ttl.mid_extend_secs,
    )
    .map_err(|e| {
        let _ = writeln!(
            out.stderr,
            "ai-memory: recall-access fold failed (pre-gc); skipping eviction: {e}"
        );
        e
    })?;
    let count = db::gc(&conn, app_config.effective_archive_on_gc())?;
    // #2064 — erasure cold-tier sweep (no-op when disabled). This is the
    // bundling trigger for CLI-only (no-daemon) topologies, mirroring the
    // fold-before-gc precedent above. Informational output goes to stderr
    // so `--json` stdout stays a single JSON document.
    match crate::erasure::archive_sync::gc_tick(&conn) {
        Ok(r) if r.bundled > 0 || r.failed > 0 => {
            writeln!(
                out.stderr,
                "ai-memory: erasure cold tier bundled {} archived rows ({} failed)",
                r.bundled, r.failed
            )?;
        }
        Ok(_) => {}
        Err(e) => writeln!(
            out.stderr,
            "ai-memory: erasure cold-tier sweep failed: {e:#}"
        )?,
    }
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({(crate::models::field_names::EXPIRED_DELETED): count})
        )?;
    } else {
        writeln!(out.stdout, "expired memories deleted: {count}")?;
    }
    Ok(())
}

/// `stats` handler.
pub fn run_stats(db_path: &Path, json_out: bool, out: &mut CliOutput<'_>) -> Result<()> {
    // v1.0.0 #2572 — REFUSE on a Postgres store (phantom SQLite stats are empty; see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "stats", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    let stats = db::stats(&conn, db_path)?;
    if json_out {
        writeln!(out.stdout, "{}", serde_json::to_string(&stats)?)?;
        return Ok(());
    }
    // v1.0.0 #3345 — lead with the number the operator actually owns. `total`
    // keeps its documented #2334 meaning (the RAW physical count) and is still
    // printed; the substrate share is broken out beside it, because on the
    // measured f1 tier "25,671 memories" was 24,930 curator self-reports and
    // 741 real rows, and nothing on this surface said so.
    let owned = stats.total.saturating_sub(stats.substrate);
    writeln!(out.stdout, "memories: {owned}")?;
    writeln!(
        out.stdout,
        "total rows: {} (substrate bookkeeping: {})",
        stats.total, stats.substrate
    )?;
    writeln!(out.stdout, "expiring within 1h: {}", stats.expiring_soon)?;
    writeln!(out.stdout, "links: {}", stats.links_count)?;
    writeln!(out.stdout, "database size: {} bytes", stats.db_size_bytes)?;
    writeln!(out.stdout, "\nby tier:")?;
    for t in &stats.by_tier {
        writeln!(out.stdout, "  {}: {}", t.tier, t.count)?;
    }
    writeln!(out.stdout, "\nby namespace:")?;
    for ns in &stats.by_namespace {
        writeln!(out.stdout, "  {}: {}", ns.namespace, ns.count)?;
    }
    Ok(())
}

/// `namespaces` handler.
pub fn run_namespaces(db_path: &Path, json_out: bool, out: &mut CliOutput<'_>) -> Result<()> {
    // v1.0.0 #2572 — REFUSE on a Postgres store (phantom SQLite listing is empty; see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "namespaces", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    let all = db::list_namespaces(&conn)?;
    // v1.0.0 #3345 — substrate namespaces are bookkeeping, not inventory: the
    // HTTP listing withholds them from an unscoped request and this listing
    // has no prefix to opt in with. They are COUNTED rather than silently
    // dropped, so the operator can still see that they exist (and reach them
    // with `ai-memory list --namespace _curator/reports`).
    let substrate_namespaces = all
        .iter()
        .filter(|n| crate::visibility::is_substrate_namespace(&n.namespace))
        .count();
    let ns: Vec<_> = all
        .into_iter()
        .filter(|n| !crate::visibility::is_substrate_namespace(&n.namespace))
        .collect();
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            // #3345 — additive: the withheld substrate count travels with the
            // machine-readable listing too, so a script cannot mistake the
            // filtered list for the whole inventory.
            serde_json::to_string(&serde_json::json!({
                (crate::models::field_names::NAMESPACES): ns,
                "substrate_namespaces_withheld": substrate_namespaces,
            }))?
        )?;
        return Ok(());
    }
    if ns.is_empty() {
        writeln!(out.stderr, "no namespaces")?;
    } else {
        for n in &ns {
            writeln!(out.stdout, "  {}: {} memories", n.namespace, n.count)?;
        }
    }
    if substrate_namespaces > 0 {
        writeln!(
            out.stdout,
            "  ({substrate_namespaces} substrate namespace(s) withheld — name one to read it, \
             e.g. `ai-memory list --namespace _curator/reports`)"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::test_utils::{TestEnv, seed_memory};

    #[test]
    fn test_gc_empty_db() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = config::AppConfig::default();
        {
            let mut out = env.output();
            run_gc(&db, false, &cfg, &mut out).unwrap();
        }
        assert!(env.stdout_str().contains("expired memories deleted: 0"));
    }

    #[test]
    fn test_gc_json_output() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = config::AppConfig::default();
        {
            let mut out = env.output();
            run_gc(&db, true, &cfg, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert_eq!(v["expired_deleted"].as_u64().unwrap(), 0);
    }

    #[test]
    fn test_gc_with_data_present() {
        // Seed a memory with normal future expiry. gc should be a no-op.
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "test-ns", "live", "still kicking");
        let cfg = config::AppConfig::default();
        {
            let mut out = env.output();
            run_gc(&db, false, &cfg, &mut out).unwrap();
        }
        assert!(env.stdout_str().contains("expired memories deleted:"));
    }

    #[test]
    fn test_stats_on_empty_db() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let mut out = env.output();
            run_stats(&db, false, &mut out).unwrap();
        }
        let s = env.stdout_str();
        // #3345 — the headline is the corpus the operator owns; the physical
        // row count and its substrate share are printed beside it.
        assert!(s.contains("memories: 0"));
        assert!(s.contains("total rows: 0 (substrate bookkeeping: 0)"));
        assert!(s.contains("links: 0"));
    }

    #[test]
    fn test_stats_with_data() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "ns-a", "t1", "c1");
        seed_memory(&db, "ns-b", "t2", "c2");
        {
            let mut out = env.output();
            run_stats(&db, false, &mut out).unwrap();
        }
        let s = env.stdout_str();
        assert!(s.contains("memories: 2"));
        assert!(s.contains("total rows: 2 (substrate bookkeeping: 0)"));
        assert!(s.contains("by tier:"));
        assert!(s.contains("by namespace:"));
    }

    #[test]
    fn test_stats_json_output() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "ns", "t", "c");
        {
            let mut out = env.output();
            run_stats(&db, true, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert_eq!(v["total"].as_u64().unwrap(), 1);
    }

    #[test]
    fn test_stats_by_tier_breakdown() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "ns", "t", "c");
        {
            let mut out = env.output();
            run_stats(&db, true, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert!(v["by_tier"].is_array());
        assert!(v["by_namespace"].is_array());
    }

    #[test]
    fn test_namespaces_empty_writes_stderr() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let mut out = env.output();
            run_namespaces(&db, false, &mut out).unwrap();
        }
        assert!(env.stderr_str().contains("no namespaces"));
        assert_eq!(env.stdout_str(), "");
    }

    #[test]
    fn test_namespaces_with_data() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "alpha", "t", "c");
        seed_memory(&db, "beta", "t2", "c2");
        {
            let mut out = env.output();
            run_namespaces(&db, false, &mut out).unwrap();
        }
        let s = env.stdout_str();
        assert!(s.contains("alpha"));
        assert!(s.contains("beta"));
    }

    #[test]
    fn test_namespaces_json_output() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "alpha", "t", "c");
        {
            let mut out = env.output();
            run_namespaces(&db, true, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        let arr = v["namespaces"].as_array().unwrap();
        assert!(!arr.is_empty());
    }

    #[test]
    fn test_namespaces_json_empty_array() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let mut out = env.output();
            run_namespaces(&db, true, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert_eq!(v["namespaces"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_gc_fails_closed_when_fold_recall_accesses_errors() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let conn = db::open(&db).unwrap();
        crate::storage::record_stop::actuate_sqlite(
            &conn,
            true,
            "test-gc-fold-fail",
            crate::storage::record_stop::SCOPE_RECORD_PLANE,
        )
        .unwrap();
        drop(conn);
        let cfg = config::AppConfig::default();
        let err = {
            let mut out = env.output();
            run_gc(&db, false, &cfg, &mut out).unwrap_err()
        };
        assert!(!err.to_string().is_empty());
        assert!(
            env.stderr_str()
                .contains("recall-access fold failed (pre-gc); skipping eviction"),
            "stderr={}",
            env.stderr_str()
        );
    }

    #[test]
    fn test_namespaces_with_substrate_prints_withheld_notice() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "alpha", "t1", "c1");
        seed_memory(&db, "_curator/reports", "t2", "c2");
        {
            let mut out = env.output();
            run_namespaces(&db, false, &mut out).unwrap();
        }
        let s = env.stdout_str();
        assert!(s.contains("alpha"), "stdout={s}");
        assert!(
            s.contains("1 substrate namespace(s) withheld"),
            "stdout={s}"
        );

        let mut env_json = TestEnv::fresh();
        let db_json = env_json.db_path.clone();
        seed_memory(&db_json, "_curator/reports", "t2", "c2");
        {
            let mut out = env_json.output();
            run_namespaces(&db_json, true, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env_json.stdout_str().trim()).unwrap();
        assert_eq!(v["substrate_namespaces_withheld"].as_u64(), Some(1));
        assert_eq!(v["namespaces"].as_array().unwrap().len(), 0);
    }
}
