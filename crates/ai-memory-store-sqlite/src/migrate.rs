// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Cross-backend migration tool — stream memories from one SAL backend
//! to another (v0.7 track B, PR 2 of N).
//!
//! Gated behind `--features sal` (trait + `SqliteStore`), extended
//! transparently by `--features sal-postgres` (adds the Postgres
//! adapter).
//!
//! ## Supported URL shapes
//!
//! - `sqlite:///absolute/path/to/file.db` → `SqliteStore`
//! - `sqlite://./relative/path.db` (two slashes) → `SqliteStore`
//! - `postgres://user:pass@host:port/dbname` → `PostgresStore`
//!   (only when `--features sal-postgres`)
//!
//! Anything else is rejected with a clear error.
//!
//! ## CLI
//!
//! ```text
//! ai-memory migrate --from sqlite:///var/lib/ai-memory/ai-memory.db \
//!                   --to-url-file /etc/ai-memory/store-url \
//!                   [--batch 1000] [--dry-run] [--namespace foo]
//! ```
//!
//! Reads pages via the classifying `MemoryStore::export_memories_page` (a
//! row sealed at rest refuses the run before it is decrypted, #10060 /
//! #10064), writes via `MemoryStore::store`. Every page of the scope is read
//! and classified before the first write, so a refused run writes nothing.
//! Each write uses the source memory's id verbatim — the adapter's
//! upsert-on-id semantics means repeating the migration is idempotent.
//!
//! ## What this module does NOT do
//!
//! - **Daemon adapter selection** (`ai-memory serve --store-url
//!   postgres://…`) — that's a bigger refactor because `handlers.rs`
//!   still calls `crate::db::` free functions. Deferred to v0.7.1.
//! - **Live dual-write** — this is a one-way copy. Reverse migration
//!   (pg → sqlite) works identically but carries the same semantics.
//! - **Schema rewriting** — both backends use the same `Memory` shape.

#![cfg(feature = "sal")]

use std::collections::HashSet;

use crate::store::{CallerContext, MemoryStore};

mod allowlist;
mod types;
pub mod walk;

pub use allowlist::{MIGRATE_COPIED_TABLES, MIGRATE_OMITTED_TABLES_ALLOWLIST};
#[cfg(feature = "sal-postgres")]
#[allow(unused_imports)] // Preserve pre-move pub(crate) visibility on migrate root
pub use allowlist::{TABLE_ATTESTED_WRITE_LEDGER, TABLE_PENDING_ACTIONS};
pub use types::{
    MIGRATE_BATCH_DEFAULT, MigrationReport, POSTGRES_URL_SCHEMES, SQLITE_URL_SCHEME,
    is_postgres_url, render_report_json, render_report_text, resolve_endpoint,
};

use walk::{CENSUS_REFUSED_PREFIX, census_mismatch, copy_walk, scope_namespaces, source_census};

/// Run the migration. Reads the source scope in classified pages of
/// `batch_size`, then writes every row to the destination; a sealed row
/// met by any page refuses the run before the first write (#10064).
/// Idempotent on re-run — both adapters' `store` implementations upsert on
/// memory id.
///
/// Under `dry_run` the destination is NEVER consulted (v1.0.0 #3435): the
/// call is equivalent to [`plan`], and `to` may be any store. Callers that
/// have no destination to hand — the CLI's `--dry-run`, which must not
/// even CREATE one — call [`plan`] directly.
pub async fn migrate(
    from: &dyn MemoryStore,
    to: &dyn MemoryStore,
    batch_size: usize,
    namespace_filter: Option<String>,
    dry_run: bool,
) -> MigrationReport {
    let to = if dry_run { None } else { Some(to) };
    run(from, to, batch_size, namespace_filter).await
}

/// v1.0.0 #3435 — the dry-run half of [`migrate`], with NO destination.
///
/// Sizes the migration (memories / embeddings / links read, and the
/// order-independent lineage-DAG verdict over the SOURCE graph) without a
/// destination store in scope at all, so a `--dry-run` cannot create, open
/// or migrate its `--to` path. The report carries `dry_run: true`.
pub async fn plan(
    from: &dyn MemoryStore,
    batch_size: usize,
    namespace_filter: Option<String>,
) -> MigrationReport {
    run(from, None, batch_size, namespace_filter).await
}

/// Shared body of [`migrate`] / [`plan`]. `to == None` IS the dry run —
/// the type makes "dry run touches the destination" unrepresentable.
#[allow(clippy::too_many_lines)]
async fn run(
    from: &dyn MemoryStore,
    to: Option<&dyn MemoryStore>,
    batch_size: usize,
    namespace_filter: Option<String>,
) -> MigrationReport {
    fn format_probe_error(id: &str, err: &dyn std::fmt::Display) -> String {
        format!("probe {id} failed: {err}")
    }
    let dry_run = to.is_none();
    // #910 — migrate is an admin/operator surface that must round-
    // trip every row regardless of metadata.scope; use the admin
    // builder so the SAL-level visibility filter is bypassed.
    let ctx = CallerContext::for_admin(crate::identity::sentinels::AI_MIGRATE);
    let mut report = MigrationReport {
        memories_read: 0,
        memories_written: 0,
        batches: 0,
        errors: Vec::new(),
        dry_run,
        ..MigrationReport::default()
    };

    // Migration strategy (#10064) — the copy walk reads the scope through the
    // classifying export page, keyed `(created_at ASC, id ASC)`, the same
    // keyset walk `export` uses on both backends, so a static source is read
    // skip- and dup-free. History (#298, #1876): an earlier `list` walk was
    // truncated at `LIST_MAX_LIMIT` and later paged by OFFSET; `list` also
    // decrypts a sealed row, which is why the copy no longer uses it.
    // `batch_size` is the page-size hint, clamped into `1..=LIST_MAX_LIMIT`.
    // A TOTAL cap of `MAX_ROWS` refuses loudly rather than migrating an
    // unbounded corpus, and bounds the rows held before the write loop.
    const MAX_ROWS: usize = 1_000_000;
    let page_size = batch_size.clamp(1, crate::storage::LIST_MAX_LIMIT);

    // #10060 — the source census, taken BEFORE any destination read or write.
    // It walks the classifying export page (`export_memories_page`, both
    // backends), which looks at the at-rest envelope column BEFORE any
    // decrypt and refuses with `SEALED_EXPORT_REFUSED` when a row of the
    // scope is sealed: the early refusal. #10064 F2 — the census covers
    // exactly the migrate scope ([`scope_namespaces`]: the namespace and,
    // for a canonical inbox, its legacy alias; the whole store when
    // unscoped), so a sealed row elsewhere no longer refuses a scoped run and
    // the `MAX_ROWS` cap counts only the scope.
    let scope = scope_namespaces(namespace_filter.as_deref());
    let census = match source_census(from, page_size, MAX_ROWS, &scope).await {
        Ok(census) => census,
        Err(e) => {
            report.errors.push(format!("{CENSUS_REFUSED_PREFIX}{e}"));
            return report;
        }
    };
    // #3060 F4 — ids that actually landed on the destination (or, under
    // `dry_run`, every unique source id). Phase 3 copies their embeddings.
    let mut migrated_ids: Vec<String> = Vec::new();
    // #10411 F2 — source id to the existing destination row a title/namespace
    // merge landed it on; its atomisation columns cannot follow it.
    let mut merged_ids: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    // #10411 F3a — destination rows already present under their own id that
    // keep their own atomisation columns.
    let mut kept_own_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    // ─────────────────────────────────────────────────────────────────
    // Phase 0 — the ORDER-INDEPENDENT lineage-DAG verdict (v1.0.0 #3435).
    //
    // Read the source's complete edge set and the destination's existing
    // one BEFORE any row is written, and assert acyclicity ONCE over their
    // union — the graph that will exist after the import. The per-write
    // Pass-0 wall-clock guard (#1859) is scoped to single-node writes: it
    // refuses a genuinely-DAG `derived_from` edge whose source was minted
    // on another clock later than its target (12 of 289 edges on the real
    // store the CLI sweep measured). Phase 2 therefore writes edges through
    // the inbound funnel that bypasses ONLY that heuristic, and THIS pass is
    // the acyclicity guarantee it relies on. A genuine cycle refuses the
    // WHOLE migration here, with nothing written — never a silently dropped
    // edge. Under `dry_run` there is no destination to consult, so the
    // verdict covers the source graph alone.
    //
    // #1876 — unlike `list`, `list_links` is NOT subject to the
    // `LIST_MAX_LIMIT` clamp on EITHER adapter: both issue a single
    // unbounded `SELECT ... ORDER BY (source_id, target_id, relation)`
    // with no `LIMIT`, so one call returns the full edge set.
    let link_filter = namespace_filter.as_deref();
    let links = match from.list_links(link_filter).await {
        Ok(rows) => rows,
        Err(e) => {
            report.errors.push(format!("source list_links failed: {e}"));
            return report;
        }
    };
    // The destination snapshot is UNFILTERED on purpose: a cycle can close
    // through an edge whose source lives outside the migrated namespace,
    // and the same snapshot doubles as the written-vs-skipped attribution
    // set for Phase 2 (a triple already present anywhere on the destination
    // is a skip, whatever namespace it files under).
    let dst_links: Vec<crate::models::MemoryLink> = match to {
        Some(to) => match to.list_links(None).await {
            Ok(rows) => rows,
            Err(e) => {
                report
                    .errors
                    .push(format!("destination list_links pre-snapshot failed: {e}"));
                return report;
            }
        },
        None => Vec::new(),
    };
    if let Err(cycle) = crate::storage::lineage_import::validate_complete_lineage_dag(
        dst_links.iter().chain(links.iter()),
    ) {
        report
            .errors
            .push(format!("final lineage graph invalid: {cycle}"));
        return report;
    }

    // #10064 (security review r1 F1) — the copy walk classifies every row at
    // the point of copy, from the at-rest bytes the page read, before any
    // decrypt and BEFORE the first write. A row sealed (or a sealed row
    // inserted) after the census refuses the run here with the destination
    // untouched; the write loop below takes only `Copyable` rows, which only
    // the classifier constructs.
    let walk = match copy_walk(from, page_size, MAX_ROWS, &scope).await {
        Ok(walk) => walk,
        Err(e) => {
            report.errors.push(e);
            return report;
        }
    };
    report.batches = walk.pages;
    report.memories_read = walk.rows.len();

    // Completeness safety — never let an INCOMPLETE migrate report success.
    // #10060 — the independent source count is the census taken above: the
    // export page applies the SAME expiry + lifecycle filter on every walk,
    // so the census holds exactly the migratable rows of the scope, and a
    // raw COUNT(*) is not used (it would over-count legitimately-excluded
    // expired/tombstoned rows). Both checks fail closed and run BEFORE any
    // write (#10064): (a) every row the copy walk returned is in the census,
    // and (b) every census row was returned by the copy walk.
    let seen: HashSet<String> = walk.rows.iter().map(|r| r.memory().id.clone()).collect();
    if let Some(e) = census_mismatch(&census, &seen) {
        report.errors.push(e);
        return report;
    }

    for row in &walk.rows {
        let mem = row.memory();
        let Some(to) = to else {
            // Dry run — tally the id so Phase 3 can size the embedding copy.
            migrated_ids.push(mem.id.clone());
            continue;
        };
        // #10411 F3a — a destination row already present under this id
        // takes its atomisation entry only under the shared
        // `written_row_takes_entry` rule (the admin import decides from
        // the same `get` reads, before and after the upsert); otherwise
        // it keeps its own columns.
        let before = match to.get(&ctx, &mem.id).await {
            Ok(existing) => match to
                .read_atom_columns(&ctx, std::slice::from_ref(&mem.id))
                .await
            {
                Ok(cols) => Some((
                    !crate::storage::imported_row_diverges(&existing, mem),
                    cols.is_empty(),
                )),
                Err(e) => {
                    report.errors.push(format_probe_error(&mem.id, &e));
                    continue;
                }
            },
            Err(crate::store::StoreError::NotFound { .. }) => None,
            Err(e) => {
                report.errors.push(format_probe_error(&mem.id, &e));
                continue;
            }
        };
        // #8932 / #8968 — cross-owner (title, namespace) owner_guard during
        // cross-backend migrate: when `mem.id` is not already present at the
        // destination, verify no different-owner row owns `(title, namespace)`.
        if before.is_none()
            && let Some(incoming_owner) = mem
                .metadata
                .get(crate::META_KEY_AGENT_ID)
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let mut title_filter = crate::store::Filter::default();
            title_filter.namespace = Some(mem.namespace.clone());
            title_filter.limit = 1000;
            if let Ok(existing_rows) = to.list(&ctx, &title_filter).await
                && let Some(clash) = existing_rows
                    .iter()
                    .find(|r| r.id != mem.id && r.title == mem.title)
                && let Some(existing_owner) = clash
                    .metadata
                    .get(crate::META_KEY_AGENT_ID)
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && existing_owner != incoming_owner
            {
                report.errors.push(format!(
                    "owner_guard: refusing cross-owner (title, namespace) overwrite of {} by {} (#8932/#8968)",
                    clash.id, mem.id
                ));
                continue;
            }
        }
        match to.store(&ctx, mem).await {
            Ok(stored_id) => {
                report.memories_written += 1;
                if stored_id != mem.id {
                    merged_ids.insert(mem.id.clone(), stored_id);
                } else if let Some((before_same, before_all_null)) = before {
                    // A probe failure after the write keeps the row's own
                    // columns and is reported, so the migrate refuses
                    // success (`written < read` never hides it).
                    let after_same = match to.get(&ctx, &mem.id).await {
                        Ok(after) => !crate::storage::imported_row_diverges(&after, mem),
                        Err(e) => {
                            report.errors.push(format_probe_error(&mem.id, &e));
                            false
                        }
                    };
                    if !crate::store::sal_portability_dto::written_row_takes_entry(
                        before_same,
                        before_all_null,
                        after_same,
                    ) {
                        kept_own_ids.insert(stored_id);
                    }
                }
                // Only a row that actually landed can receive its
                // embedding in Phase 3 (a failed write leaves no
                // destination row to stamp).
                migrated_ids.push(mem.id.clone());
            }
            Err(e) => report.errors.push(format!("write {} failed: {e}", mem.id)),
        }
    }

    // Every read either writes-ok or records an error, so `written < read`
    // with an empty error set is structurally impossible today — assert it so
    // any future regression that silently drops a write FAILS LOUDLY instead
    // of minting a false success.
    if !dry_run && report.errors.is_empty() && report.memories_written != report.memories_read {
        report.errors.push(format!(
            "incomplete migrate: read {} memories but wrote {} with no \
             recorded error — refusing to report success",
            report.memories_read, report.memories_written
        ));
    }

    // Phase 2b — the restore-only atomisation columns (#10031 / #10034).
    // `Memory` does not carry `atomised_into` / `atom_of` /
    // `mentioned_entity_id` / `kind_provenance`, so `store()` above landed
    // every row with them NULL. Read them for the rows that landed and apply
    // them on the destination in ONE destination transaction, after every
    // row (an `atom_of` parent is a row). A refusal is a recorded error, so
    // the migrate never reports success with the columns dropped.
    //
    // decision: a second trait read (`read_atom_columns`) over carrying the
    // columns on the `list()` page, because `list()` returns `Memory`, and
    // widening `Memory` is the option the 3-agent vote (71472661) rejected.
    if let Some(to) = to
        && !migrated_ids.is_empty()
    {
        match from.read_atom_columns(&ctx, &migrated_ids).await {
            Ok(mut entries) => {
                entries.retain(|e| !kept_own_ids.contains(&e.id));
                // #10411 F2 — a merged row refuses the whole apply with the
                // exact reason, and nothing is applied.
                if entries.is_empty() {
                    // Nothing to apply: no landed row carries a column, or
                    // each one that does keeps its own (F3a).
                } else if let Err(refused) =
                    crate::store::sal_portability_dto::check_merged(&entries, &merged_ids)
                {
                    report.errors.push(format!(
                        "atomisation columns not applied: {}",
                        refused.reason
                    ));
                } else {
                    match to.apply_atom_columns(&ctx, &entries).await {
                        // #10411 F1 — an absent parent is a counted, named
                        // loss, not a refusal.
                        Ok(applied) => {
                            report.atom_parents_absent = applied.parents_absent.total();
                            report.atom_parents_absent_warnings = applied.parents_absent.warnings();
                        }
                        Err(e) => report
                            .errors
                            .push(format!("atomisation columns not applied: {e}")),
                    }
                }
            }
            Err(e) => report
                .errors
                .push(format!("atomisation columns not read: {e}")),
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // Phase 3 — embedding VECTORS (#3060 F4).
    //
    // `store()` copies the DURABLE memory TEXT, but a memory's embedding
    // is a SEPARATE column (sqlite side-table / postgres pgvector) NOT
    // carried on the `Memory` struct, so Phases 1-2 land a corpus with
    // ZERO embeddings. That is not merely a perf regression: under a
    // certified `AI_MEMORY_INFERENCE_EGRESS=loopback-only`/`deny` posture
    // the destination's external embedder cannot re-derive them, and
    // re-embedding under a DIFFERENT model would change the #2167
    // `embedding_space` fingerprint (recall would then refuse to score the
    // re-derived vectors against the originals). So the ORIGINAL vectors —
    // and their space stamp — MUST be copied VERBATIM. We NEVER re-embed
    // and NEVER synthesize a space.
    //
    // Read each migrated id's stored `(vector, space)` via
    // `get_embedding_with_space` (a source row with no stored embedding —
    // keyword-tier / never-embedded — returns `None` and is skipped:
    // nothing to copy). Bucket by the VERBATIM space fingerprint because
    // `set_embeddings_batch` stamps ONE space per call (#2167
    // M-PARAMETER-CONSISTENCY: every vector in a batch shares one space),
    // then write each bucket to the destination in pages of `page_size`.
    // v1.0.0 #3085 — a legacy row whose space is SQL NULL (unverified
    // provenance) is NOT copied. The trait's `&str` space param cannot
    // express NULL, and the pre-#3085 `unwrap_or_default()` mapped it to the
    // EMPTY STRING, which persists NON-NULL: excluded from the #2167 recall
    // gate (`AND embedding_space = <active_fp>` never matches `''`) AND from
    // `PostgresStore::list_unembedded`'s NULL-space heal arm — permanently
    // non-recallable and unhealable, with `errors: []`. Skipping is the
    // provenance-honest choice: a NULL-space vector has NO provenance to
    // preserve, so leaving the destination row unembedded lets the
    // destination's backfill re-derive it from the DURABLE TEXT under the
    // live embedder and stamp the ACTIVE space (self-healing, exactly the
    // pre-#3060 behaviour). Nothing durable is lost — the text is the source
    // of truth and the vector is a disposable derived artifact — and the
    // count is REPORTED (`embeddings_unattributed`) rather than silently
    // absorbed.
    let mut source_embedded: usize = 0;
    let mut by_space: std::collections::BTreeMap<String, Vec<(String, Vec<f32>)>> =
        std::collections::BTreeMap::new();
    // A source store that does not expose stored embeddings at all (an
    // in-memory / test adapter whose `get_embedding_with_space` returns the
    // trait-default `UnsupportedCapability`) has nothing to copy — skip the
    // whole phase gracefully rather than failing an otherwise-clean migrate.
    let mut embeddings_unsupported = false;
    for id in &migrated_ids {
        match from.get_embedding_with_space(&ctx, id).await {
            Ok(Some((vector, space))) => {
                source_embedded += 1;
                // #3085 — an empty stamp is the corrupt twin of NULL (a
                // fingerprint is never empty); treat BOTH as unattributed so
                // a source corpus already poisoned by a pre-#3085 migrate is
                // not re-poisoned on the destination.
                match space.filter(|s| !s.trim().is_empty()) {
                    Some(fp) => by_space.entry(fp).or_default().push((id.clone(), vector)),
                    None => report.embeddings_unattributed += 1,
                }
            }
            Ok(None) => {} // no stored source embedding — nothing to copy
            Err(crate::store::StoreError::UnsupportedCapability { .. }) => {
                embeddings_unsupported = true;
                break;
            }
            Err(e) => {
                report
                    .errors
                    .push(format!("read source embedding for {id} failed: {e}"));
                return report;
            }
        }
    }
    // When embeddings are unsupported we fall through to the links phase
    // with nothing copied (byte-identical to pre-#3060 on such a store).
    if embeddings_unsupported {
        // The scan aborted mid-way, so any partial unattributed tally is not
        // a fact about the corpus — do not report a half-count.
        report.embeddings_unattributed = 0;
    } else {
        // #3085 — REPORT the vectors we could not attribute. Silence here is
        // exactly what made the pre-fix loss invisible: `errors: []` on a
        // corpus whose semantic recall had been permanently disabled.
        if report.embeddings_unattributed > 0 {
            tracing::warn!(
                unattributed = report.embeddings_unattributed,
                "migrate: {} source embedding vector(s) carry NO embedding_space \
                 provenance (SQL NULL / empty) and were NOT copied (#3085). Their memory \
                 TEXT migrated intact; the destination re-derives each vector from that \
                 text on its next embedding-backfill sweep and stamps the ACTIVE space, \
                 so those rows become recallable once the destination has an embedder. \
                 Copying them would have stamped a non-NULL empty space, which is \
                 excluded from BOTH recall and every heal scan.",
                report.embeddings_unattributed
            );
        }
        if let Some(to) = to {
            for (space, entries) in &by_space {
                for chunk in entries.chunks(page_size) {
                    match to.set_embeddings_batch(&ctx, chunk, space).await {
                        Ok(written) => report.embeddings_copied += written,
                        Err(e) => report
                            .errors
                            .push(format!("write embedding batch (space={space}) failed: {e}")),
                    }
                }
            }
            // Completeness safety — an embedded source row that was not
            // copied is silent semantic-recall data loss on the destination,
            // so refuse to report success on a short copy (the memories-phase
            // posture).
            // #3085 — the unattributed rows are a DELIBERATE, reported skip,
            // not a short copy, so they are accounted for explicitly here
            // rather than tripping the refusal.
            if report.errors.is_empty()
                && report.embeddings_copied + report.embeddings_unattributed != source_embedded
            {
                report.errors.push(format!(
                    "incomplete embedding copy: source has {source_embedded} embedded \
                     memories but only {} vectors were copied ({} were unattributed and \
                     deliberately skipped) — refusing to report success",
                    report.embeddings_copied, report.embeddings_unattributed
                ));
            }
        } else {
            // Size the copy without writing (mirrors the memories/links
            // dry-run tally). #3085 — an unattributed source vector is NOT
            // copied, so the dry-run plan must report the same split the live
            // run produces (`embeddings_unattributed` is already tallied by
            // the scan above).
            report.embeddings_copied =
                source_embedded.saturating_sub(report.embeddings_unattributed);
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // Phase 2 — `memory_links` (v0.7.0 F6 Gap 2), AFTER every node landed.
    phase_links(to, &ctx, &links, &mut report).await;

    // ─────────────────────────────────────────────────────────────────
    // Phase 4 — `archived_memories` (#9946, GA standard 1).
    //
    // Pages the source archive in deterministic `(archived_at ASC, id ASC)`
    // order via `export_archived_page` and imports each batch idempotently
    // into the destination's `archived_memories` table via `import_archived`
    // (`ON CONFLICT (id) DO NOTHING`). Dry runs (`to == None`) count
    // `archived_read` without writing anything (enforced by type).
    phase_archived(
        from,
        to,
        page_size,
        namespace_filter.as_deref(),
        &mut report,
    )
    .await;

    // ─────────────────────────────────────────────────────────────────
    // Phase 4b — `archived_memory_links` (#10392 / #10639).
    //
    // Copies archived link snapshots in deterministic `(archived_at,
    // source_id, target_id, relation)` order via `export_archived_links_page`
    // and `import_archived_links` (`ON CONFLICT DO NOTHING`).
    phase_archived_links(
        from,
        to,
        page_size,
        namespace_filter.as_deref(),
        &mut report,
    )
    .await;

    // ─────────────────────────────────────────────────────────────────
    // Phase 5 — `governance_rules` (#2807).
    //
    // Copies all governance rule rows (preserving raw `enabled`, `signature`,
    // `attest_level`, and `pinned` columns) idempotently into the destination
    // via `import_governance_rules` (`ON CONFLICT (id) DO NOTHING`).
    phase_governance_rules(from, to, namespace_filter.as_deref(), &mut report).await;

    report
}

/// Phase 5 of [`run`] — migrate `governance_rules` across backends (`#2807`).
async fn phase_governance_rules(
    from: &dyn MemoryStore,
    to: Option<&dyn MemoryStore>,
    namespace_filter: Option<&str>,
    report: &mut MigrationReport,
) {
    let rules = match from.list_governance_rules(None, false).await {
        Ok(r) => r,
        Err(crate::store::StoreError::UnsupportedCapability { .. }) => return,
        Err(e) => {
            report
                .errors
                .push(format!("source list_governance_rules failed: {e}"));
            return;
        }
    };
    let filtered: Vec<_> = match namespace_filter {
        Some(ns) => rules.into_iter().filter(|r| r.namespace == ns).collect(),
        None => rules,
    };
    report.governance_rules_read = filtered.len();
    if filtered.is_empty() {
        return;
    }
    if let Some(dst) = to {
        match dst.import_governance_rules(&filtered).await {
            Ok((written, skipped)) => {
                report.governance_rules_written = written;
                report.governance_rules_skipped = skipped;
            }
            Err(crate::store::StoreError::UnsupportedCapability { .. }) => {}
            Err(e) => {
                report.errors.push(format!(
                    "write governance_rules batch ({} rows) failed: {e}",
                    filtered.len()
                ));
            }
        }
    }
}

/// Phase 4b of [`run`] — copy `archived_memory_links` in deterministic pages
/// of `page_size`, preserving signatures, temporal windows, and CID pins.
async fn phase_archived_links(
    from: &dyn MemoryStore,
    to: Option<&dyn MemoryStore>,
    page_size: usize,
    namespace_filter: Option<&str>,
    report: &mut MigrationReport,
) {
    const MAX_ARCHIVED_LINK_ROWS: usize = 1_000_000;
    let dry_run = to.is_none();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut offset: usize = 0;

    loop {
        let page = match from
            .export_archived_links_page(namespace_filter, page_size, offset)
            .await
        {
            Ok(rows) => rows,
            Err(crate::store::StoreError::UnsupportedCapability { .. }) => return,
            Err(e) => {
                report.errors.push(format!(
                    "source export_archived_links_page failed at offset {offset}: {e}"
                ));
                return;
            }
        };
        let page_len = page.len();
        if page_len == 0 {
            break;
        }
        let mut batch = Vec::with_capacity(page_len);
        for row in page {
            let key = (
                row.source_id.clone(),
                row.target_id.clone(),
                row.relation.clone(),
            );
            if !seen.insert(key) {
                continue;
            }
            if report.archived_links_read >= MAX_ARCHIVED_LINK_ROWS {
                report.errors.push(format!(
                    "source exceeds the {MAX_ARCHIVED_LINK_ROWS}-archived-link migrate cap; \
                     refusing to continue rather than risk silent truncation"
                ));
                return;
            }
            report.archived_links_read += 1;
            batch.push(row);
        }
        if !batch.is_empty() {
            report.batches += 1;
            if let Some(dst) = to {
                match dst.import_archived_links(&batch).await {
                    Ok(outcome) => {
                        report.archived_links_written += outcome.written;
                        report.archived_links_skipped += outcome.skipped;
                        if outcome.written + outcome.skipped != batch.len() {
                            report.errors.push(format!(
                                "incomplete archived_links batch write at offset {offset}: sent {} rows, \
                                 destination reported written={} skipped={}",
                                batch.len(),
                                outcome.written,
                                outcome.skipped
                            ));
                        }
                    }
                    Err(e) => {
                        report.errors.push(format!(
                            "write archived_links batch at offset {offset} ({} rows) failed: {e}",
                            batch.len()
                        ));
                    }
                }
            }
        }
        if page_len < page_size {
            break;
        }
        offset += page_len;
    }

    if !dry_run
        && report.errors.is_empty()
        && report.archived_links_written + report.archived_links_skipped
            != report.archived_links_read
    {
        report.errors.push(format!(
            "incomplete archived_links migrate: read {} rows but wrote {} and skipped {} \
             with no recorded error — refusing to report success",
            report.archived_links_read,
            report.archived_links_written,
            report.archived_links_skipped
        ));
    }
}

/// Phase 4 of [`run`] — copy `archived_memories` in deterministic pages of
/// `page_size`, preserving every durable field without ever writing into live
/// `memories`.
///
/// `to == None` is the dry run (by type, a dry run cannot write).
async fn phase_archived(
    from: &dyn MemoryStore,
    to: Option<&dyn MemoryStore>,
    page_size: usize,
    namespace_filter: Option<&str>,
    report: &mut MigrationReport,
) {
    const MAX_ARCHIVED_ROWS: usize = 1_000_000;
    let dry_run = to.is_none();
    let mut seen: HashSet<String> = HashSet::new();
    let mut offset: usize = 0;

    loop {
        let page = match from
            .export_archived_page(namespace_filter, page_size, offset)
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                report.errors.push(format!(
                    "source export_archived_page failed at offset {offset}: {e}"
                ));
                return;
            }
        };
        let page_len = page.len();
        if page_len == 0 {
            break;
        }
        let mut batch = Vec::with_capacity(page_len);
        for row in page {
            if !seen.insert(row.memory.id.clone()) {
                continue;
            }
            if report.archived_read >= MAX_ARCHIVED_ROWS {
                report.errors.push(format!(
                    "source exceeds the {MAX_ARCHIVED_ROWS}-archived-memory migrate cap; \
                     refusing to continue rather than risk silent truncation"
                ));
                return;
            }
            report.archived_read += 1;
            batch.push(row);
        }
        if !batch.is_empty() {
            report.batches += 1;
            if let Some(dst) = to {
                match dst.import_archived(&batch).await {
                    Ok(outcome) => {
                        report.archived_written += outcome.written;
                        report.archived_skipped += outcome.skipped;
                        if outcome.written + outcome.skipped != batch.len() {
                            report.errors.push(format!(
                                "incomplete archive batch write at offset {offset}: sent {} rows, \
                                 destination reported written={} skipped={}",
                                batch.len(),
                                outcome.written,
                                outcome.skipped
                            ));
                        }
                    }
                    Err(e) => {
                        report.errors.push(format!(
                            "write archived batch at offset {offset} ({} rows) failed: {e}",
                            batch.len()
                        ));
                    }
                }
            }
        }
        if page_len < page_size {
            break;
        }
        offset += page_len;
    }

    if !dry_run
        && report.errors.is_empty()
        && report.archived_written + report.archived_skipped != report.archived_read
    {
        report.errors.push(format!(
            "incomplete archive migrate: read {} archived memories but wrote {} and skipped {} \
             with no recorded error — refusing to report success",
            report.archived_read, report.archived_written, report.archived_skipped
        ));
    }
}

/// Phase 2 of [`run`] — replay the source's `memory_links` onto the
/// destination once every node exists there.
///
/// #10414 F3 — every link goes through
/// [`MemoryStore::restore_link`], the ONE rule and the ONE write every lane
/// that brings a link in from outside data uses: the stored level is what
/// the DESTINATION proves (looked up by the link's `observed_by` in the
/// destination's key directory), never the source row's claim; a forged
/// signature writes nothing; a natural key the destination already holds is
/// compared column by column and never updated (an equal row is a skip, a
/// differing one a kept conflict). Before #10414 this wrote through
/// [`MemoryStore::apply_remote_link`] with the source's raw level, so a
/// hand-raised or forged level crossed backends unchecked.
///
/// v1.0.0 #3435 still holds: the write runs
/// [`LinkRestoreGates::Migration`], the federation-inbound gate set, which
/// BYPASSES the per-write Pass-0 wall-clock lineage guard (#1859);
/// acyclicity was asserted structurally over the COMPLETE final graph in
/// Phase 0, so the copy is order-independent for any valid DAG and every
/// edge either lands or is a REPORTED error. The row's `(signature,
/// observed_by, valid_from, valid_until)` and cids land VERBATIM, never
/// re-signed.
///
/// Under `to == None` (dry run) every link is tallied in `links_read` and
/// nothing is written.
async fn phase_links(
    to: Option<&dyn MemoryStore>,
    ctx: &CallerContext,
    links: &[crate::models::MemoryLink],
    report: &mut MigrationReport,
) {
    use crate::store::sal_portability_dto::{LINK_SUPPRESSED, cap_link_warnings};
    use crate::store::{LinkAdmission, LinkRestoreGates, LinkRestoreOutcome};
    let mut tally = LinkAdmission::default();
    let mut warnings = Vec::new();
    for link in links {
        report.links_read += 1;
        let Some(to) = to else {
            continue;
        };
        let name = format!("{}->{}/{}", link.source_id, link.target_id, link.relation);
        match to
            .restore_link(
                ctx,
                link,
                LinkRestoreGates::Migration,
                &mut tally,
                &mut warnings,
            )
            .await
        {
            Ok(LinkRestoreOutcome::Written) => report.links_written += 1,
            Ok(LinkRestoreOutcome::AlreadyPresent) => report.links_skipped += 1,
            Ok(LinkRestoreOutcome::ConflictKept) => report.links_conflict_kept += 1,
            Ok(LinkRestoreOutcome::ForgedSkipped) => report.links_attest_forged_skipped += 1,
            Ok(LinkRestoreOutcome::Suppressed) => report
                .errors
                .push(format!("write link {name} not applied: {LINK_SUPPRESSED}")),
            Ok(LinkRestoreOutcome::Refused(reason)) => report
                .errors
                .push(format!("write link {name} refused: {reason}")),
            Err(e) => report.errors.push(format!("write link {name} failed: {e}")),
        }
    }
    report.links_attest_lowered = tally.lowered;
    report.links_attest_relabeled = tally.relabeled;
    report.link_warnings = cap_link_warnings(&warnings);
}
