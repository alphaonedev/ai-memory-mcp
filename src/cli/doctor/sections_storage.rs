// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite storage, index, embedding-space census, recall-index coverage,
//! and corpus-lifecycle diagnostic probes.

use super::probe::{
    DiagnosticProbe, FACT_ACTION_TRANSITION_NONCES, FACT_CORE_RELATIONS, FACT_DIM_VIOLATIONS,
    FACT_DURABILITY_CLASS, FACT_EMBEDDING_DIMENSION_MISMATCH, FACT_EMBEDDING_DIMENSION_STORED,
    FACT_EMBEDDINGS_AT_RISK, FACT_RPO_ON_POWER_LOSS, FACT_SYNCHRONOUS, FACT_SYNCHRONOUS_RESOLVED,
    FTS_INTEGRITY_READ_ONLY, ReportSection, Severity, append_note,
};
use crate::db;
use crate::models::field_names;
use std::path::Path;

/// v1.0.0 (#3113) — read the recorded schema stamp and report every core
/// relation that stamp implies but the database does not contain.
///
/// # Errors
///
/// Propagates a failed stamp read or `sqlite_master` probe. A read failure is
/// NOT flattened into "complete": reporting integrity as intact on the
/// strength of a failed read is the fail-open shape this whole check exists
/// to remove.
pub(super) fn core_relation_status(
    conn: &rusqlite::Connection,
) -> anyhow::Result<(i64, Vec<crate::storage::schema_integrity::CoreTable>)> {
    let stamped = crate::storage::connection::probe_schema_stamp(conn)?.version();
    let missing = crate::storage::schema_integrity::missing_core_tables(conn, stamped)?;
    Ok((stamped, missing))
}

/// v1.0.0 #3553 — the Storage section's durability escalation, as a PURE
/// decision so it is testable without touching the process environment
/// (the #3475 / #3523 env-mutation ratchets). `Some(note)` means CRITICAL:
/// either the live pragma disagrees with the level the open funnel was
/// meant to apply (a funnel defect regardless of posture), or a hardened /
/// certified posture is engaged while the level sits below the certified
/// `FULL` floor. `None` under `standard` — `NORMAL` IS inside the envelope
/// as `local-only` with its RPO declared (standard §0.1).
pub(super) fn synchronous_escalation(
    live: crate::storage::SynchronousLevel,
    resolved: crate::storage::SynchronousLevel,
    certified_posture: bool,
) -> Option<String> {
    if live != resolved {
        return Some(format!(
            "live PRAGMA synchronous={live} DISAGREES with the resolved level {resolved} — the \
             open funnel did not apply it (defect; report it)"
        ));
    }
    if certified_posture && !live.meets_certified_floor() {
        return Some(format!(
            "hardened / certified posture engaged but synchronous={live} is below the \
             certified floor (FULL): acknowledged commits are durable only to the last WAL \
             checkpoint on power loss. Set {}=FULL (asi-hard pins it); see PERFORMANCE.md, \
             Power-loss durability",
            crate::storage::ENV_DB_SYNCHRONOUS
        ));
    }
    None
}

/// `#8259` — SQLite corpus embedding dimension parity probe.
/// Compares the stored `memories.embedding_dim` corpus property against the
/// configured embedder dimension and emits the exact `#8259` facts
/// (`embedding_dimension_configured`, `embedding_dimension_stored`,
/// `embeddings_at_risk`, `embedding_dimension_mismatch`), escalating to
/// `Critical` when embedded rows disagree with the configured dimension.
pub(super) fn append_sqlite_embedding_dim_facts_8259(
    conn: &rusqlite::Connection,
    configured_dim: Option<u32>,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    note: &mut Option<String>,
) {
    use rusqlite::OptionalExtension as _;

    facts.push((
        "embedding_dimension_configured".into(),
        configured_dim.map_or_else(|| "unset".into(), |d| d.to_string()),
    ));
    let stored_dim: Result<Option<i64>, _> = conn
        .query_row(
            "SELECT embedding_dim FROM memories \
             WHERE embedding IS NOT NULL AND embedding_dim IS NOT NULL \
             GROUP BY embedding_dim ORDER BY COUNT(*) DESC, embedding_dim ASC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional();
    match stored_dim {
        Err(e) => {
            facts.push((FACT_EMBEDDING_DIMENSION_STORED.into(), "unknown".into()));
            facts.push((FACT_EMBEDDINGS_AT_RISK.into(), "unknown".into()));
            facts.push((FACT_EMBEDDING_DIMENSION_MISMATCH.into(), "unknown".into()));
            let err_text = e.to_string();
            let missing_schema = err_text.contains(field_names::SQLITE_NO_SUCH_TABLE)
                || err_text.contains("no such column");
            if !missing_schema {
                *severity = Severity::Critical;
                let msg = format!("embedding_dimension_mismatch probe failed on SQLite: {e}");
                append_note(note, &msg);
            }
        }
        Ok(None) => {
            facts.push((FACT_EMBEDDING_DIMENSION_STORED.into(), "none".into()));
            facts.push((FACT_EMBEDDINGS_AT_RISK.into(), "0".into()));
            facts.push((FACT_EMBEDDING_DIMENSION_MISMATCH.into(), "false".into()));
        }
        Ok(Some(stored)) => {
            facts.push((FACT_EMBEDDING_DIMENSION_STORED.into(), stored.to_string()));
            let mismatch = configured_dim.is_some_and(|c| i64::from(c) != stored);
            let at_risk: i64 = match configured_dim {
                Some(cfg_u32) if mismatch => conn
                    .query_row(
                        "SELECT COUNT(*) FROM memories \
                         WHERE embedding IS NOT NULL AND embedding_dim IS NOT NULL \
                           AND embedding_dim != ?1",
                        [i64::from(cfg_u32)],
                        |r| r.get(0),
                    )
                    .unwrap_or(0),
                _ => 0,
            };
            facts.push((FACT_EMBEDDINGS_AT_RISK.into(), at_risk.to_string()));
            facts.push((
                FACT_EMBEDDING_DIMENSION_MISMATCH.into(),
                if mismatch { "true" } else { "false" }.into(),
            ));
            if mismatch {
                let cfg_d = configured_dim.unwrap_or(0);
                if at_risk > 0 {
                    *severity = Severity::Critical;
                    let msg = format!(
                        "embedding_dimension_mismatch (#8259): SQLite corpus stores \
                         {stored}-dim vectors ({at_risk} embedded rows at risk) while \
                         configured embedder expects {cfg_d}-dim; align `[embeddings].model`/dim \
                         or run `ai-memory reembed` to rebuild the corpus vectors"
                    );
                    append_note(note, &msg);
                } else {
                    if *severity != Severity::Critical {
                        *severity = Severity::Warning;
                    }
                    let msg = format!(
                        "embedding_dimension_mismatch (#8259): SQLite corpus stored dim \
                         {stored} disagrees with configured dim {cfg_d} (0 rows at risk)"
                    );
                    append_note(note, &msg);
                }
            }
        }
    }
}

pub(super) fn section_storage(conn: &rusqlite::Connection, db_path: &Path) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    match db::stats(conn, db_path) {
        Ok(stats) => {
            facts.push((field_names::TOTAL_MEMORIES.into(), stats.total.to_string()));
            facts.push(("expiring_within_1h".into(), stats.expiring_soon.to_string()));
            facts.push(("links".into(), stats.links_count.to_string()));
            facts.push(("db_size_bytes".into(), stats.db_size_bytes.to_string()));
            // #4024 — durable federated-transition identities; never pruned
            // below the replay window, so the count is the growth signal.
            facts.push((
                FACT_ACTION_TRANSITION_NONCES.into(),
                stats.action_transition_nonces.to_string(),
            ));
            for tc in &stats.by_tier {
                facts.push((format!("tier::{}", tc.tier), tc.count.to_string()));
            }
            for nc in stats.by_namespace.iter().take(10) {
                facts.push((format!("ns::{}", nc.namespace), nc.count.to_string()));
            }
        }
        Err(e) => {
            severity = Severity::Warning;
            facts.push(("stats_error".into(), e.to_string()));
        }
    }

    // dim_violations (P2 surface). Pre-P2: Ok(None) -> render N/A line, no severity bump.
    match db::doctor_dim_violations(conn) {
        Ok(Some(0)) => {
            facts.push((FACT_DIM_VIOLATIONS.into(), "0".into()));
        }
        Ok(Some(n)) => {
            facts.push((FACT_DIM_VIOLATIONS.into(), n.to_string()));
            severity = Severity::Critical;
            note = Some(format!(
                "{n} memories have an embedding dim that disagrees with their namespace's modal dim"
            ));
        }
        Ok(None) => {
            facts.push((
                FACT_DIM_VIOLATIONS.into(),
                "not_observed (pre-P2 schema)".into(),
            ));
        }
        Err(e) => {
            facts.push(("dim_violations_error".into(), e.to_string()));
        }
    }

    // #8259 — SQLite parity for corpus embedding dimension vs configured embedder
    // dimension (mirrors PG's `assemble_postgres_embedding_dim_section_8259`).
    {
        #[cfg(feature = "sal")]
        let configured_dim = {
            let app_config = crate::config::AppConfig::load();
            let tier_config = app_config.effective_tier(None).config();
            crate::daemon_runtime::resolve_configured_embedding_dim_value(&app_config, &tier_config)
        };
        #[cfg(not(feature = "sal"))]
        let configured_dim: Option<u32> = None;
        append_sqlite_embedding_dim_facts_8259(
            conn,
            configured_dim,
            &mut facts,
            &mut severity,
            &mut note,
        );
    }

    // v1.0.0 (#3113) — CORE-RELATION INTEGRITY. The migration ladder's
    // existence-probe arms SKIP a relation that is absent and the tail stamps
    // the tip regardless, so a database can claim a schema version whose
    // integrity controls were never applied. `migrate` warns at the moment it
    // happens; this is the standing operator-facing signal, readable at any
    // time and independent of who ran that migration or when.
    match core_relation_status(conn) {
        Ok((stamped, missing)) if missing.is_empty() => {
            facts.push((FACT_CORE_RELATIONS.into(), format!("complete (v{stamped})")));
        }
        Ok((stamped, missing)) => {
            facts.push((
                FACT_CORE_RELATIONS.into(),
                crate::storage::schema_integrity::describe(&missing),
            ));
            severity = Severity::Critical;
            let core_note = format!(
                "{} core relation(s) required at schema v{stamped} are ABSENT — the ladder \
                 arms that create them were skipped, so the integrity controls this stamp \
                 implies are NOT in force. On a populated database this indicates relation \
                 LOSS (corruption / partial restore), not a fresh install: restore from a \
                 backup containing them. Set {env}=1 to \
                 make the migration refuse to stamp rather than warn.",
                missing.len(),
                stamped = stamped,
                env = crate::config::ENV_MIGRATION_REQUIRE_CORE_TABLES,
            );
            // COMPOSE, never overwrite: the dim-violation branch above may
            // already have set a note, and dropping an operator diagnostic to
            // make room for this one would be its own small data loss.
            note = Some(note.take().map_or_else(
                || core_note.clone(),
                |existing| format!("{existing} | {core_note}"),
            ));
        }
        Err(e) => {
            // A failed probe means the integrity claim is UNVERIFIED, which is
            // not the same as verified-good. Surface it rather than letting a
            // read failure read as a clean bill of health — but never downgrade
            // a Critical already raised above.
            facts.push((format!("{FACT_CORE_RELATIONS}_error"), e.to_string()));
            if severity == Severity::Info {
                severity = Severity::Warning;
            }
        }
    }

    // v1.0.0 #3553 — DURABILITY POSTURE. The compiled default is
    // `synchronous=NORMAL` (#1579 B7): under WAL that fsyncs per CHECKPOINT,
    // so a power loss can drop acknowledged commits — a `local-only` node
    // whose RPO must be DECLARED, not assumed (standard §0.1 / §0.2). Nothing
    // in the report named the level before this block, so a buyer running
    // defaults could not tell whether they were inside the envelope. The
    // live value is read on THIS connection: every open funnel (including
    // the read-only one `doctor` uses) applies the resolved level, so it is
    // the funnel's output and a disagreement is a funnel defect — never a
    // statement about a running daemon's connection (`PRAGMA synchronous`
    // is per-connection and not persisted). Severity: Info under `standard`
    // (`NORMAL` IS inside the envelope as `local-only`); Critical when the
    // hardened / certified posture is engaged and the level is below FULL.
    let resolved = crate::storage::resolved_synchronous();
    facts.push((
        FACT_SYNCHRONOUS_RESOLVED.into(),
        format!("{} ({})", resolved.level, resolved.source.as_str()),
    ));
    let certified_posture = crate::security_profile::is_asi_hard()
        || crate::enterprise_federation_posture::enterprise_federation_posture_required();
    match crate::storage::live_synchronous(conn) {
        Ok(live) => {
            facts.push((FACT_SYNCHRONOUS.into(), live.as_str().into()));
            facts.push((
                FACT_DURABILITY_CLASS.into(),
                format!(
                    "{} (fsync {})",
                    crate::storage::DURABILITY_CLASS_LOCAL_ONLY,
                    live.fsync_cadence()
                ),
            ));
            facts.push((
                FACT_RPO_ON_POWER_LOSS.into(),
                live.rpo_on_power_loss().into(),
            ));
            if let Some(escalation) =
                synchronous_escalation(live, resolved.level, certified_posture)
            {
                severity = Severity::Critical;
                append_note(&mut note, &escalation);
            }
        }
        Err(e) => {
            // Unobserved is NOT verified-good: surface it, but never
            // downgrade a Critical already raised above.
            facts.push((format!("{FACT_SYNCHRONOUS}_error"), e.to_string()));
            if severity == Severity::Info {
                severity = Severity::Warning;
            }
        }
    }

    // Wave-1 S1 / Wave-2 B3 — standalone default is plaintext at rest.
    // WARN so a small-business operator cannot miss it. Fail-closed boot
    // (passphrase on a non-sqlcipher binary) is the `open()` path.
    // ENCRYPT_AT_REST / `[encryption].at_rest` engages app-level ChaCha
    // and must AGREE with serve boot (healthy, not a refuse).
    let sqlcipher = crate::build_features::has_feature("sqlcipher");
    let encrypt_at_rest = crate::encryption::encryption_enabled(None);
    if !sqlcipher && !encrypt_at_rest {
        facts.push((
            "at_rest".into(),
            "plaintext (no sqlcipher; content encryption off)".into(),
        ));
        if severity == Severity::Info {
            severity = Severity::Warning;
        }
        let at_rest_note = "standalone is running unencrypted at rest. Build --features sqlcipher \
             and provide a passphrase (whole-DB), or set AI_MEMORY_ENCRYPT_AT_REST=1 / \
             [encryption].at_rest = true (content encryption), if this node holds secrets.";
        note = Some(note.take().map_or_else(
            || at_rest_note.to_string(),
            |existing| format!("{existing} | {at_rest_note}"),
        ));
    } else if sqlcipher {
        facts.push(("at_rest".into(), "sqlcipher".into()));
    } else {
        facts.push(("at_rest".into(), "ENCRYPT_AT_REST".into()));
    }

    // #10840 — Unix DB file permission check: flag SQLite DB files (and
    // `-wal`/`-shm` sidecars) with group/world permission bits set
    // (`mode & 0o077 != 0`), recommending `chmod 0600`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let raw_path = db_path.to_string_lossy();
        if !raw_path.is_empty() && raw_path != ":memory:" && !raw_path.starts_with("file:") {
            if let Ok(meta) = std::fs::metadata(db_path) {
                let mode = meta.permissions().mode() & 0o777;
                facts.push(("db_file_mode".into(), format!("{mode:04o}")));
                if mode & 0o077 != 0 {
                    if severity == Severity::Info {
                        severity = Severity::Warning;
                    }
                    let perm_note = format!(
                        "SQLite database {} has lax permissions (mode {mode:04o}, group/world \
                         bits set); tighten with `chmod 0600 {}`",
                        crate::url_display::db_path_display(db_path),
                        crate::url_display::db_path_display(db_path),
                    );
                    append_note(&mut note, &perm_note);
                }
            }
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = db_path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = Path::new(&sidecar);
                if let Ok(meta) = std::fs::metadata(sidecar_path) {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        if severity == Severity::Info {
                            severity = Severity::Warning;
                        }
                        let side_note = format!(
                            "SQLite sidecar {} has lax permissions (mode {mode:04o}); tighten \
                             with `chmod 0600 {}`",
                            crate::url_display::db_path_display(sidecar_path),
                            crate::url_display::db_path_display(sidecar_path),
                        );
                        append_note(&mut note, &side_note);
                    }
                }
            }
        }
    }

    ReportSection {
        name: "Storage".into(),
        severity,
        facts,
        note,
    }
}

pub(super) fn pragma_is_query_only(conn: &rusqlite::Connection) -> bool {
    conn.pragma_query_value(None, "query_only", |row| row.get::<_, i64>(0))
        .map(|v| v != 0)
        .unwrap_or(false)
}

pub(super) fn section_index(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    // HNSW size proxy: count of memories with an embedding (the in-memory
    // index is rebuilt from this on startup).
    let hnsw_size: i64 = crate::storage::cli_queries::count_embedded_memories(conn).unwrap_or(0);
    facts.push(("hnsw_size_estimate".into(), hnsw_size.to_string()));

    // Cold-start cost: rough estimate of the time to rebuild HNSW on
    // daemon restart, derived from the canonical-workload measured rate
    // (~50k inserts/sec). Surfaced as a sanity-check signal, not a budget.
    let cold_start_secs = (hnsw_size as f64) / 50_000.0;
    facts.push((
        "cold_start_rebuild_secs_estimate".into(),
        format!("{cold_start_secs:.2}"),
    ));

    // Eviction counter (P3). Until P3 wires the in-memory counter into a
    // queryable surface, render NOT_AVAILABLE without a severity bump.
    facts.push((
        "index_evictions_total".into(),
        "not_observed (pre-P3 surface)".into(),
    ));

    // P3-aware path: when MAX_ENTRIES (100_000) is approached, advise the
    // operator. This is a forward-leaning hint that becomes accurate once
    // P3 lands the counter.
    if hnsw_size >= 95_000 {
        severity = Severity::Warning;
        note = Some(format!(
            "HNSW is at {hnsw_size} embeddings, within 5% of the 100k MAX_ENTRIES cap; \
             P3 will start emitting eviction events"
        ));
    }

    // v1.0.0 #2579 — the FULL FTS5 integrity check, on the explicit
    // operator-invoked surface. `/health` used to run this on every probe,
    // which is O(corpus) and holds the WAL write lock; `doctor` is the verb
    // an operator reaches for on demand, and this section is already
    // corpus-proportional (the census aggregations below), so the cost is
    // the point rather than a surprise. The daemon runs the same check on a
    // paced background cadence and surfaces its cached verdict at
    // `/api/v1/health.fts_integrity`.
    //
    // Before this landed, `doctor` did NOT check the FTS index at all — so
    // making `/health` cheap without adding it here would have deleted the
    // codebase's only integrity signal (#2444: a control that reports
    // success while doing nothing is worse than no control).
    // The Corrupt-vs-Unavailable split is the SAME discipline the background
    // checker applies, and for the same reason: "the index disagrees with its
    // content" and "the check could not be completed" are different findings,
    // and reporting the second as the first manufactures a corruption alarm out
    // of (say) lock contention or a connection this process could not use.
    // The three dispositions differ in VALUE, severity and note — not in which
    // fact they report — so the key is written ONCE and the match yields the
    // value. Pushing the same fact in three arms would scatter the key across
    // three sites (the pm-v3.1 duplication the hardcoded-literal ratchet
    // blocks) for no gain.
    let fts_verdict = if pragma_is_query_only(conn) {
        FTS_INTEGRITY_READ_ONLY.to_string()
    } else {
        match crate::db::fts_integrity_check(conn) {
            Ok(()) => "verified (index agrees with the memories table)".to_string(),
            Err(e) => match crate::background::fts_integrity::classify_error(&e) {
                crate::background::fts_integrity::Outcome::Corrupt => {
                    severity = Severity::Critical;
                    append_note(
                        &mut note,
                        "the FTS5 index disagrees with the memories table — keyword recall will \
                         silently return FEWER rows than it should. The durable memory TEXT is \
                         intact; the index is derived and regenerable. Rebuild it with: \
                         sqlite3 <db> \"INSERT INTO memories_fts(memories_fts) VALUES('rebuild');\"",
                    );
                    format!("FAILED: {e}")
                }
                _ => {
                    // NOT a corruption verdict — do not escalate past Warning, and
                    // never downgrade a Critical some earlier probe already set.
                    if severity != Severity::Critical {
                        severity = Severity::Warning;
                    }
                    append_note(
                        &mut note,
                        "the FTS5 integrity check could not COMPLETE — this is NOT a corruption \
                         verdict and says nothing about whether the index agrees with the \
                         memories table. Re-run `ai-memory doctor` when the database is not \
                         under a concurrent write.",
                    );
                    format!("not verified (check could not complete): {e}")
                }
            },
        }
    };
    facts.push(("fts_index_integrity".into(), fts_verdict));

    ReportSection {
        name: "Index".into(),
        severity,
        facts,
        note,
    }
}

/// v1.0.0 #2167 §6 — embedding-space census (#2169 fleet-manageability
/// primitive). Renders the per-space `GROUP BY embedding_space` breakdown of
/// the embedded corpus so an operator sees whether recall is scoring a single
/// homogeneous space (healthy) or a heterogeneous mix (a same-dim model swap /
/// partial reembed / federation import), which recall gates out until
/// `ai-memory reembed` regenerates the vectors from the durable text.
///
/// `reembed_pending` = embedded rows whose space is NULL (unverified) or does
/// NOT equal the process-wide active space; a non-zero value under >1 distinct
/// space is a loud WARN naming the heal commands. When no active space is
/// resolved in the `doctor` process (it builds no embedder), the pending count
/// falls back to "distinct spaces > 1 OR any NULL" and the active space renders
/// as "not resolved (run under serve/mcp for the live gate)".
pub(super) fn section_embedding_space_census_2167(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    let active = crate::embeddings::active_embedding_space();
    facts.push((
        "active_space".into(),
        active
            .clone()
            .unwrap_or_else(|| "not resolved (run under serve/mcp for the live gate)".into()),
    ));
    facts.push((
        "strict_model_match".into(),
        crate::hnsw::strict_embed_model_match_enabled().to_string(),
    ));

    match db::distinct_embedding_spaces(conn, None) {
        Ok(census) => {
            let mut distinct_non_null = 0u64;
            let mut unverified = 0u64;
            let mut reembed_pending = 0u64;
            for (space, count) in &census {
                let label = space.clone().unwrap_or_else(|| "NULL (unverified)".into());
                facts.push((format!("space[{label}]"), count.to_string()));
                match space {
                    None => {
                        unverified = unverified.saturating_add(*count);
                        reembed_pending = reembed_pending.saturating_add(*count);
                    }
                    Some(s) => {
                        distinct_non_null += 1;
                        if active.as_deref().is_some_and(|a| a != s.as_str()) {
                            reembed_pending = reembed_pending.saturating_add(*count);
                        }
                    }
                }
            }
            facts.push((
                "distinct_non_null_spaces".into(),
                distinct_non_null.to_string(),
            ));
            facts.push(("unverified_rows".into(), unverified.to_string()));
            facts.push(("reembed_pending".into(), reembed_pending.to_string()));

            let heterogeneous = distinct_non_null > 1 || unverified > 0;
            if heterogeneous {
                severity = Severity::Warning;
                note = Some(format!(
                    "embedding-space census is HETEROGENEOUS ({distinct_non_null} distinct \
                     space(s) + {unverified} unverified row(s)); recall scores ONLY the active \
                     space and excludes the rest (degraded-not-wrong). Heal with \
                     `ai-memory reembed` (re-derive from text) or `ai-memory reembed \
                     --stamp-only` (attest already-active vectors)."
                ));
            }
        }
        Err(e) => {
            facts.push(("census_error".into(), e.to_string()));
        }
    }

    ReportSection {
        name: "Embedding Space Census (#2167)".into(),
        severity,
        facts,
        note,
    }
}

/// #1964 [P1][D14] — recall-completeness index-coverage reconciliation.
///
/// Reconciles what the recall INDEXES (FTS5 keyword, ANN semantic) cover
/// against the `memories` table and surfaces the coverage fractions
/// HONESTLY so a partially-indexed corpus is visible rather than silently
/// serving incomplete recall. ANN coverage below 100 % is EXPECTED
/// (keyword-tier / oversize rows never embed) → INFO with an honest note;
/// an FTS shortfall is a genuine index desync / tamper signal → WARN.
pub(super) fn section_recall_index_coverage_1964(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    match crate::storage::index_coverage::recall_index_coverage(conn) {
        Ok(cov) => {
            facts.push((
                field_names::TOTAL_MEMORIES.into(),
                cov.total_rows.to_string(),
            ));
            facts.push(("ann_indexed_rows".into(), cov.ann_indexed_rows.to_string()));
            facts.push((
                "ann_coverage_fraction".into(),
                format!("{:.4}", cov.ann_coverage_fraction()),
            ));
            facts.push((
                "ann_unindexed_rows".into(),
                cov.ann_unindexed_rows().to_string(),
            ));
            match (cov.fts_indexed_rows, cov.fts_coverage_fraction()) {
                (Some(n), Some(frac)) => {
                    facts.push(("fts_indexed_rows".into(), n.to_string()));
                    facts.push(("fts_coverage_fraction".into(), format!("{frac:.4}")));
                }
                _ => {
                    facts.push(("fts_indexed_rows".into(), "not_observable".into()));
                }
            }

            // ANN < 100% is legitimate — semantic recall simply cannot reach
            // the un-embedded rows; surface it honestly without alarming.
            if cov.ann_unindexed_rows() > 0 {
                note = Some(format!(
                    "{} of {} rows are NOT vector-indexed — semantic recall cannot reach them \
                     (keyword recall still can)",
                    cov.ann_unindexed_rows(),
                    cov.total_rows
                ));
            }
            // FTS < 100% means rows are missing from keyword recall — a real
            // index desync / tamper signal.
            if !cov.fts_fully_covered() {
                severity = Severity::Warning;
                let missing = cov.fts_unindexed_rows().unwrap_or(0);
                note = Some(format!(
                    "{missing} of {} rows are MISSING from the FTS index — keyword recall silently \
                     skips them (index desync/tamper)",
                    cov.total_rows
                ));
            }
        }
        Err(e) => {
            severity = Severity::Warning;
            facts.push(("coverage_error".into(), e.to_string()));
        }
    }

    ReportSection {
        name: "Recall Index Coverage (#1964)".into(),
        severity,
        facts,
        note,
    }
}

/// #1965 [P1] — corpus-lifecycle EXPIRE / EVICT / DISTILL pressure.
///
/// Surfaces the bounded-growth pressure the three-transition contract
/// (`docs/corpus-lifecycle.md`) governs, so unbounded-corpus-by-default is
/// visible: the EXPIRE backlog (rows past TTL awaiting the next gc sweep),
/// the largest-namespace live corpus bytes (the EVICT / byte-cap pressure
/// indicator), and the DISTILL driver (curator consolidation). The
/// transition slugs come from [`crate::storage::lifecycle::LifecycleTransition`].
pub(super) fn section_corpus_lifecycle_1965(conn: &rusqlite::Connection) -> ReportSection {
    use crate::storage::lifecycle::LifecycleTransition;

    let mut facts = Vec::new();
    let mut note: Option<String> = None;
    let now = chrono::Utc::now().to_rfc3339();

    // EXPIRE pressure — rows whose TTL has elapsed but gc has not yet reaped
    // (mirrors the `gc` predicate `expires_at IS NOT NULL AND expires_at < now`).
    let expire_backlog: i64 =
        crate::storage::cli_queries::count_expired_memories(conn, &now).unwrap_or(0);
    facts.push((
        format!("{}_backlog", LifecycleTransition::Expire.as_str()),
        expire_backlog.to_string(),
    ));

    // EVICT pressure indicator — the largest namespace's live corpus bytes
    // (the `size_gc` byte metric). The byte cap is not operator-exposed by
    // default, so this is a growth signal, not an eviction-eligibility count.
    let largest: Option<(String, i64)> = crate::storage::cli_queries::largest_namespace_bytes(conn)
        .ok()
        .flatten();
    if let Some((ns, bytes)) = largest {
        facts.push((
            format!("{}_largest_namespace", LifecycleTransition::Evict.as_str()),
            ns,
        ));
        facts.push((
            format!(
                "{}_largest_namespace_bytes",
                LifecycleTransition::Evict.as_str()
            ),
            bytes.to_string(),
        ));
    }

    // DISTILL is curator-driven (consolidation) and needs embedding
    // comparison; it is not measured at the DB level here.
    facts.push((
        format!("{}_driver", LifecycleTransition::Distill.as_str()),
        "curator_consolidation".into(),
    ));

    if expire_backlog > 0 {
        note = Some(format!(
            "{expire_backlog} rows past TTL awaiting the next gc sweep (EXPIRE) — \
             see docs/corpus-lifecycle.md"
        ));
    }

    ReportSection {
        name: "Corpus Lifecycle (#1965)".into(),
        severity: Severity::Info,
        facts,
        note,
    }
}

/// Probe for [`section_storage`].
pub(super) struct StorageProbe<'a> {
    pub(super) conn: &'a rusqlite::Connection,
    pub(super) db_path: &'a Path,
}

impl DiagnosticProbe for StorageProbe<'_> {
    fn run(&self) -> ReportSection {
        section_storage(self.conn, self.db_path)
    }
}

/// Probe for [`section_index`].
pub(super) struct IndexProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for IndexProbe<'_> {
    fn run(&self) -> ReportSection {
        section_index(self.0)
    }
}

/// Probe for [`section_embedding_space_census_2167`].
pub(super) struct EmbeddingSpaceCensusProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for EmbeddingSpaceCensusProbe<'_> {
    fn run(&self) -> ReportSection {
        section_embedding_space_census_2167(self.0)
    }
}

/// Probe for [`section_recall_index_coverage_1964`].
pub(super) struct RecallIndexCoverageProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for RecallIndexCoverageProbe<'_> {
    fn run(&self) -> ReportSection {
        section_recall_index_coverage_1964(self.0)
    }
}

/// Probe for [`section_corpus_lifecycle_1965`].
pub(super) struct CorpusLifecycleProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for CorpusLifecycleProbe<'_> {
    fn run(&self) -> ReportSection {
        section_corpus_lifecycle_1965(self.0)
    }
}

/// `#10816` — doctor section surfacing live, undemoted targets of `supersedes` edges.
pub(super) const SECTION_SUPERSESSION_DRIFT: &str = "Supersession Drift (#10816)";

const SUPERSESSION_DRIFT_SAMPLE_LIMIT: usize = 5;
const FACT_UNDEMOTED_SUPERSEDES_TARGETS: &str = "undemoted_supersedes_targets";

pub(super) fn section_supersession_drift_10816(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    match crate::storage::count_supersession_drift(conn) {
        Ok(0) => {
            facts.push((FACT_UNDEMOTED_SUPERSEDES_TARGETS.into(), "0".into()));
        }
        Ok(count) => {
            severity = Severity::Warning;
            facts.push((FACT_UNDEMOTED_SUPERSEDES_TARGETS.into(), count.to_string()));
            if let Ok(samples) = crate::storage::list_supersession_drift_sample(
                conn,
                SUPERSESSION_DRIFT_SAMPLE_LIMIT,
            ) {
                for row in samples {
                    facts.push((
                        format!("drift[{}->{}]", row.winner_id, row.target_id),
                        format!(
                            "state={} priority={} confidence={:.2}",
                            row.lifecycle_state, row.priority, row.confidence
                        ),
                    ));
                }
            }
            append_note(
                &mut note,
                "live memories with priority > 1 or confidence > 0.2 are still targeted by a \
                 `supersedes` edge. Run `ai-memory resolve <winner_id> <target_id>` (or \
                 `--archive`) to demote or archive them atomically.",
            );
        }
        Err(e) => {
            severity = Severity::Warning;
            facts.push((
                FACT_UNDEMOTED_SUPERSEDES_TARGETS.into(),
                crate::errors::msg::error_line(&e),
            ));
        }
    }

    ReportSection {
        name: SECTION_SUPERSESSION_DRIFT.into(),
        severity,
        facts,
        note,
    }
}

/// Probe for [`section_supersession_drift_10816`].
pub(super) struct SupersessionDriftProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for SupersessionDriftProbe<'_> {
    fn run(&self) -> ReportSection {
        section_supersession_drift_10816(self.0)
    }
}

#[cfg(test)]
mod tests_8259 {
    use super::*;

    #[test]
    fn sqlite_embedding_dim_mismatch_escalates_to_critical_8259() {
        let conn = crate::db::open(Path::new(":memory:")).expect("open memory db");
        let now = chrono::Utc::now().to_rfc3339();
        let mem = crate::models::Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "ns-8259".into(),
            title: "title-8259".into(),
            content: "content-8259".into(),
            created_at: now.clone(),
            updated_at: now,
            ..Default::default()
        };
        let id = crate::db::insert(&conn, &mem).expect("insert");
        let sample_vec = vec![0.1_f32; 384];
        let blob: Vec<u8> = sample_vec.iter().flat_map(|f| f.to_le_bytes()).collect();
        conn.execute(
            "UPDATE memories SET embedding = ?1, embedding_dim = 384 WHERE id = ?2",
            rusqlite::params![blob, id],
        )
        .expect("stamp 384-dim embedding");

        // Matching dim -> Info, mismatch=false, at_risk=0.
        let mut facts = Vec::new();
        let mut sev = Severity::Info;
        let mut note = None;
        append_sqlite_embedding_dim_facts_8259(&conn, Some(384), &mut facts, &mut sev, &mut note);
        assert_eq!(sev, Severity::Info);
        assert!(facts.contains(&("embedding_dimension_configured".into(), "384".into())));
        assert!(facts.contains(&("embedding_dimension_stored".into(), "384".into())));
        assert!(facts.contains(&("embeddings_at_risk".into(), "0".into())));
        assert!(facts.contains(&("embedding_dimension_mismatch".into(), "false".into())));
        assert!(note.is_none());

        // Mismatched dim (768 configured vs 384 stored) -> Critical, at_risk=1, note set.
        let mut facts2 = Vec::new();
        let mut sev2 = Severity::Info;
        let mut note2 = None;
        append_sqlite_embedding_dim_facts_8259(
            &conn,
            Some(768),
            &mut facts2,
            &mut sev2,
            &mut note2,
        );
        assert_eq!(sev2, Severity::Critical);
        assert!(facts2.contains(&("embedding_dimension_configured".into(), "768".into())));
        assert!(facts2.contains(&("embedding_dimension_stored".into(), "384".into())));
        assert!(facts2.contains(&("embeddings_at_risk".into(), "1".into())));
        assert!(facts2.contains(&("embedding_dimension_mismatch".into(), "true".into())));
        assert!(
            note2.as_deref().is_some_and(
                |n| n.contains("embedding_dimension_mismatch") && n.contains("reembed")
            ),
            "expected remediation note, got {note2:?}"
        );
    }
}
