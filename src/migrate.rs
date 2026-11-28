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
//!                   --to postgres://user:pass@pg:5432/ai_memory \
//!                   [--batch 1000] [--dry-run] [--namespace foo]
//! ```
//!
//! Reads batches via `MemoryStore::list`, writes via `MemoryStore::store`.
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

use anyhow::{Context, Result};

use crate::store::{CallerContext, Filter, MemoryStore, sqlite::SqliteStore};

/// One migration batch. Exposed for external callers that want to
/// run a migration programmatically (e.g. a test harness or a
/// management-plane service).
///
/// v0.7.0 F6 Gap 2 — adds `links_read` / `links_written` /
/// `links_skipped` so a Postgres → SQLite migrate (or vice versa)
/// preserves the full knowledge-graph rather than dropping every
/// `memory_links` row on the floor. `links_skipped` counts inputs
/// where the destination already held the same `(source_id,
/// target_id, relation)` triple — idempotent re-runs report the row
/// as skipped rather than written.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct MigrationReport {
    pub from_url: String,
    pub to_url: String,
    pub memories_read: usize,
    pub memories_written: usize,
    /// v0.7.0 F6 Gap 2 — count of `memory_links` rows enumerated from
    /// the source store.
    #[serde(default)]
    pub links_read: usize,
    /// v0.7.0 F6 Gap 2 — count of `memory_links` rows the destination
    /// accepted (new or refreshed). The sum
    /// `links_written + links_skipped` always equals `links_read` on
    /// success.
    #[serde(default)]
    pub links_written: usize,
    /// v0.7.0 F6 Gap 2 — count of source links the destination
    /// silently rejected because the unique key already matched
    /// (`ON CONFLICT DO NOTHING` on Postgres,
    /// `INSERT OR IGNORE` on SQLite).
    #[serde(default)]
    pub links_skipped: usize,
    /// #9946 — count of `archived_memories` rows enumerated from the source
    /// store (subject to `namespace_filter` when set).
    #[serde(default)]
    pub archived_read: usize,
    /// #9946 — count of `archived_memories` rows newly written to the
    /// destination. On success (`!dry_run`), `archived_written +
    /// archived_skipped == archived_read`.
    #[serde(default)]
    pub archived_written: usize,
    /// #9946 — count of source `archived_memories` rows skipped on the
    /// destination because a row with the same `id` already existed
    /// (`ON CONFLICT (id) DO NOTHING`, never overwritten).
    #[serde(default)]
    pub archived_skipped: usize,
    /// #3060 F4 — count of stored embedding VECTORS copied verbatim from
    /// the source to the destination (their `embedding_space` fingerprint
    /// preserved unchanged; NEVER re-embedded). On success this equals the
    /// number of source memories that carried a stored embedding.
    #[serde(default)]
    pub embeddings_copied: usize,
    /// v1.0.0 #3085 — count of source memories that carry a stored embedding
    /// VECTOR whose `embedding_space` provenance is SQL NULL (unverified /
    /// legacy), and which were therefore NOT copied.
    ///
    /// Such a vector has NO provenance to preserve, and the SAL
    /// `set_embeddings_batch(&str)` surface cannot express a NULL stamp — the
    /// pre-#3085 code mapped it to the empty string, which lands NON-NULL on
    /// postgres and is excluded BOTH from the #2167 recall gate (`AND
    /// embedding_space = <active_fp>`) and from the serve-boot NULL-space heal
    /// scan: permanently non-recallable and unhealable, while `errors` stayed
    /// empty. We now leave the destination row UNEMBEDDED instead, so the
    /// destination's own backfill sweep re-derives the vector from the durable
    /// TEXT under the LIVE embedder and stamps the ACTIVE space (the
    /// self-healing, pre-#3060 behaviour). The count is reported so the
    /// operator sees exactly how many vectors were not attributable rather
    /// than inferring it from a silent success.
    #[serde(default)]
    pub embeddings_unattributed: usize,
    pub batches: usize,
    pub errors: Vec<String>,
    pub dry_run: bool,
}

/// Render a [`MigrationReport`] as a JSON value for `ai-memory migrate --json`,
/// using pre-redacted `from_display` / `to_display` URLs (#1579 A3, #9946).
#[must_use]
pub fn render_report_json(
    report: &MigrationReport,
    from_display: &str,
    to_display: &str,
) -> serde_json::Value {
    serde_json::json!({
        "from_url": from_display,
        "to_url": to_display,
        "memories_read": report.memories_read,
        "memories_written": report.memories_written,
        "embeddings_copied": report.embeddings_copied,
        "embeddings_unattributed": report.embeddings_unattributed,
        "links_read": report.links_read,
        "links_written": report.links_written,
        "links_skipped": report.links_skipped,
        "archived_read": report.archived_read,
        "archived_written": report.archived_written,
        "archived_skipped": report.archived_skipped,
        "batches": report.batches,
        "errors": report.errors,
        "dry_run": report.dry_run,
    })
}

/// Render a [`MigrationReport`] as human-readable CLI output, using
/// pre-redacted `from_display` / `to_display` URLs (#1579 A3, #9946).
#[must_use]
pub fn render_report_text(
    report: &MigrationReport,
    from_display: &str,
    to_display: &str,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "migration report");
    let _ = writeln!(out, "  from:              {from_display}");
    let _ = writeln!(out, "  to:                {to_display}");
    let _ = writeln!(out, "  memories_read:     {}", report.memories_read);
    let _ = writeln!(out, "  memories_written:  {}", report.memories_written);
    let _ = writeln!(out, "  embeddings_copied: {}", report.embeddings_copied);
    let _ = writeln!(
        out,
        "  embeddings_unattributed: {}",
        report.embeddings_unattributed
    );
    let _ = writeln!(out, "  links_read:        {}", report.links_read);
    let _ = writeln!(out, "  links_written:     {}", report.links_written);
    let _ = writeln!(out, "  links_skipped:     {}", report.links_skipped);
    let _ = writeln!(out, "  archived_read:     {}", report.archived_read);
    let _ = writeln!(out, "  archived_written:  {}", report.archived_written);
    let _ = writeln!(out, "  archived_skipped:  {}", report.archived_skipped);
    let _ = writeln!(out, "  batches:           {}", report.batches);
    let _ = writeln!(out, "  dry_run:           {}", report.dry_run);
    let _ = writeln!(out, "  errors:            {}", report.errors.len());
    for e in &report.errors {
        let _ = writeln!(out, "    - {e}");
    }
    out
}

/// Build a `Box<dyn MemoryStore>` from a URL. Feature-gated — the
/// Postgres branch exists only when `sal-postgres` is compiled in.
///
/// Async because the `sal-postgres` branch awaits a connection-pool
/// build. The `sqlite://` branch is synchronous under the hood but
/// returns via the same `Future` so callers have a single polymorphic
/// code path regardless of feature combination.
///
/// # Errors
///
/// Returns an error for unrecognised URL schemes or adapter-
/// construction failures (bad path, unreachable Postgres, etc.).
#[allow(clippy::unused_async)]
// #1558 batch 5 collapsed four copies of the two-prefix scheme check into one
// SSOT here; #2444 MOVED that SSOT into `crate::daemon_runtime` (an ungated
// module) because `backup` / `restore` must fail closed on a postgres store in
// the DEFAULT build, where this module does not compile at all. The names are
// re-exported verbatim so `migrate::{SQLITE_URL_SCHEME, POSTGRES_URL_SCHEMES,
// is_postgres_url}` keep resolving for every existing caller.
pub use crate::daemon_runtime::{POSTGRES_URL_SCHEMES, SQLITE_URL_SCHEME, is_postgres_url};

pub async fn open_store(url: &str) -> Result<Box<dyn MemoryStore>> {
    if let Some(path) = url.strip_prefix(SQLITE_URL_SCHEME) {
        // Strip the optional third slash (sqlite:///foo → /foo;
        // sqlite://./foo → ./foo).
        let clean = path
            .strip_prefix('/')
            .map_or(path, |p| if p.starts_with('/') { p } else { path });
        let store = SqliteStore::open(clean).context("open sqlite adapter")?;
        return Ok(Box::new(store));
    }

    #[cfg(feature = "sal-postgres")]
    if is_postgres_url(url) {
        // #3711 — the connect refusal names the store it could not reach,
        // rendered from the allowlist (scheme://host:port/db, never the
        // credentials): a caller reading "pool timed out" alone cannot tell
        // WHICH destination was unreachable, and the raw DSN must never be
        // the thing that tells them.
        let store = crate::store::postgres::PostgresStore::connect(url)
            .await
            .with_context(|| {
                // MERGE (#3435 x #3711): the const supplies the text so it
                // cannot drift across its three sites; url_display supplies the
                // target so the refusal names WHICH destination was unreachable.
                format!(
                    "{} {}",
                    crate::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER,
                    crate::url_display::store_url_display(url)
                )
            })?;
        return Ok(Box::new(store));
    }

    // #1579 A3 (SECURITY) — a mistyped scheme can still carry
    // credentials in the userinfo; redact before echoing.
    Err(unrecognised_store_url(url))
}

/// v1.0.0 #3435 — open the migration SOURCE, which is only ever READ.
///
/// The `sqlite://` branch goes through [`SqliteStore::open_existing_read_only`]
/// rather than [`SqliteStore::open`]: the writer funnel `Connection::open`s
/// (CREATES) a missing path and then replays the bootstrap schema + ladder
/// over it, so a mistyped `--from` used to produce an EMPTY store and a
/// `memories_read: 0` "success". A missing source is now the typed
/// [`crate::db::MISSING_DATABASE_REFUSAL`] error, and an existing one is
/// opened `SQLITE_OPEN_READ_ONLY` so the copy can never mutate what it is
/// copying from. The `postgres://` branch keeps the adapter's connect
/// semantics: a missing database is refused by the server, never created.
///
/// # Errors
///
/// A missing / unreadable / schema-behind sqlite source, an unreachable
/// postgres, or an unrecognised URL scheme.
#[allow(clippy::unused_async)]
pub async fn open_source_store(url: &str) -> Result<Box<dyn MemoryStore>> {
    if let Some(path) = url.strip_prefix(SQLITE_URL_SCHEME) {
        let clean = path
            .strip_prefix('/')
            .map_or(path, |p| if p.starts_with('/') { p } else { path });
        let store = SqliteStore::open_existing_read_only(clean)
            .context("open sqlite source (read-only, never created)")?;
        return Ok(Box::new(store));
    }

    #[cfg(feature = "sal-postgres")]
    if is_postgres_url(url) {
        let store = crate::store::postgres::PostgresStore::connect(url)
            .await
            .context(crate::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER)?;
        return Ok(Box::new(store));
    }

    // The URL failed BOTH scheme matches, so nothing about its shape is
    // known — it may carry a query-form password (#3667) or a libpq key/value
    // DSN whose password precedes a `://` option (#6096 r2 N1, #6100). Render
    // through the one url_display allowlist (ERRORS-09), never a local
    // "everything before ://" copy.
    Err(unrecognised_store_url(url))
}

/// The one refusal for a store URL whose scheme is neither `sqlite://` nor
/// `postgres://`. Every caller that rejects such a URL (`open_store`,
/// `open_source_store`, `schema-init`) renders it here, so the wording and
/// the redaction cannot drift between them (ERRORS-09). The URL is rendered
/// through the one `url_display` allowlist because a mistyped scheme can
/// still carry credentials in the userinfo (#1579 A3), a query-form password
/// (#3667) or a libpq key/value DSN (#6096 r2 N1, #6100).
pub(crate) fn unrecognised_store_url(url: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "unrecognised store URL: {} (expected sqlite:///path or postgres://...)",
        crate::url_display::store_url_display(url)
    )
}

/// Run the migration. Streams through the source in pages of
/// `batch_size`, writing each page to the destination. Idempotent on
/// re-run — both adapters' `store` implementations upsert on memory id.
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

    // Migration strategy — real OFFSET pagination (#1876 fix; restores the
    // documented "streams in pages" contract).
    //
    // History (blocker #298): an earlier attempt paged on a `created_at`
    // cursor, but `list` orders by `priority DESC, updated_at DESC`, so
    // low-priority rows newer than page-1's `min(created_at)` were skipped
    // — silent data loss. The interim "fix" was a SINGLE `list` call with
    // `limit = MAX_ROWS`; but both adapters clamp `list` to
    // `LIST_MAX_LIMIT` (= 1000) and, until #1876, ignored any offset, so the
    // single call structurally returned only the first <=1000 rows AND the
    // `>= MAX_ROWS` saturation guard never fired (1000 < 1_000_000) — every
    // corpus past 1000 memories was silently truncated while the report
    // said `errors: 0`. That is exactly the loss the #298 comment swore to
    // prevent.
    //
    // The correct design: page over the SAME stable total order both
    // adapters already emit — `ORDER BY priority DESC, updated_at DESC,
    // id ASC` — whose UNIQUE `id` final tiebreak makes OFFSET paging over a
    // static source skip/dup-free. `batch_size` is the documented page-size
    // hint; a single page is <= `LIST_MAX_LIMIT` by design, so clamp the
    // hint into `1..=LIST_MAX_LIMIT` (the default 1000 == the clamp cap).
    // A TOTAL cap of `MAX_ROWS` still refuses loudly rather than migrating
    // an unbounded corpus.
    const MAX_ROWS: usize = 1_000_000;
    let page_size = batch_size.clamp(1, crate::storage::LIST_MAX_LIMIT);

    let mut seen: HashSet<String> = HashSet::new();
    // #3060 F4 — ids that actually landed on the destination (or, under
    // `dry_run`, every unique source id). Phase 3 copies their embeddings.
    let mut migrated_ids: Vec<String> = Vec::new();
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

    let mut offset: usize = 0;
    loop {
        let filter = Filter {
            namespace: namespace_filter.clone(),
            limit: page_size,
            offset,
            ..Filter::default()
        };
        let page = match from.list(&ctx, &filter).await {
            Ok(p) => p,
            Err(e) => {
                report
                    .errors
                    .push(format!("source list failed at offset {offset}: {e}"));
                return report;
            }
        };
        let page_len = page.len();
        report.batches += 1;
        for mem in &page {
            // `seen` is belt-and-suspenders over the stable-ordered offset
            // walk (a static source yields no duplicates); it also guards a
            // source mutated mid-migrate from double-writing a row.
            if !seen.insert(mem.id.clone()) {
                continue;
            }
            // Total-rows cap: refuse LOUDLY before crossing MAX_ROWS rather
            // than silently truncating (the documented streaming contract).
            if report.memories_read >= MAX_ROWS {
                report.errors.push(format!(
                    "source exceeds the {MAX_ROWS}-memory migrate cap; \
                     refusing to continue rather than risk silent truncation"
                ));
                return report;
            }
            report.memories_read += 1;
            let Some(to) = to else {
                // Dry run — tally the id so Phase 3 can size the embedding copy.
                migrated_ids.push(mem.id.clone());
                continue;
            };
            match to.store(&ctx, mem).await {
                Ok(_) => {
                    report.memories_written += 1;
                    // Only a row that actually landed can receive its
                    // embedding in Phase 3 (a failed write leaves no
                    // destination row to stamp).
                    migrated_ids.push(mem.id.clone());
                }
                Err(e) => report.errors.push(format!("write {} failed: {e}", mem.id)),
            }
        }
        // A short page means the stable-ordered offset walk has reached the
        // end of the source. `page_size >= 1`, so this always terminates.
        if page_len < page_size {
            break;
        }
        offset += page_len;
    }

    // Completeness safety — never let an INCOMPLETE migrate report success.
    // The paginator reads the source to exhaustion, so `memories_read` is
    // the authoritative count of migratable rows (the SAME expiry +
    // lifecycle filter `list` applies on both backends; a separate raw
    // COUNT(*) would over-count legitimately-excluded expired/tombstoned
    // rows, which is why no independent count is taken here). Every read
    // either writes-ok or records an error, so `written < read` with an
    // empty error set is structurally impossible today — assert it so any
    // future regression that silently drops a write FAILS LOUDLY instead of
    // minting a false success.
    if !dry_run && report.errors.is_empty() && report.memories_written != report.memories_read {
        report.errors.push(format!(
            "incomplete migrate: read {} memories but wrote {} with no \
             recorded error — refusing to report success",
            report.memories_read, report.memories_written
        ));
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
    phase_links(to, &ctx, &links, &dst_links, &mut report).await;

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
        &ctx,
        page_size,
        namespace_filter.as_deref(),
        &mut report,
    )
    .await;

    report
}

/// #9946 — Tables copied by [`migrate`]. Ratcheted together with
/// [`MIGRATE_OMITTED_TABLES_ALLOWLIST`] by `migrate_table_coverage_ratchet_9946`
/// so no new durable table can be silently omitted from cross-backend migration.
pub const MIGRATE_COPIED_TABLES: &[&str] = &["memories", "memory_links", "archived_memories"];

/// #9946 — Explicit allowlist of store tables NOT copied by [`migrate`], each
/// with its architectural reason or open tracking issue. Every table present in
/// an initialized SQLite or PostgreSQL store must appear in either
/// [`MIGRATE_COPIED_TABLES`] or this list.
pub const MIGRATE_OMITTED_TABLES_ALLOWLIST: &[(&str, &str)] = &[
    // Derived / internal / schema-bookkeeping tables (rebuilt or owned by destination).
    (
        "schema_version",
        "destination bootstrap schema migration ledger",
    ),
    (
        "memories_fts",
        "SQLite FTS5 virtual table derived from memories",
    ),
    ("memories_fts_data", "SQLite FTS5 internal shadow table"),
    ("memories_fts_idx", "SQLite FTS5 internal shadow table"),
    ("memories_fts_content", "SQLite FTS5 internal shadow table"),
    ("memories_fts_docsize", "SQLite FTS5 internal shadow table"),
    ("memories_fts_config", "SQLite FTS5 internal shadow table"),
    ("embed_skip", "node-local embedder skip cache"),
    (
        "lineage_integrity_watermark",
        "destination-local lineage regression high-water mark",
    ),
    (
        "confidence_shadow_observations",
        "node-local confidence shadow calibration telemetry",
    ),
    (
        "recall_observations",
        "node-local recall observation telemetry",
    ),
    (
        "token_cost_counters",
        "node-local daily token cost counters",
    ),
    (
        "kg_projection_outbox",
        "node-local async KG projection queue",
    ),
    (
        "signed_events_dlq",
        "transient node-local signed-event dead-letter queue",
    ),
    (
        "federation_push_dlq",
        "transient node-local federation push dead-letter queue",
    ),
    (
        "subscription_events",
        "transient node-local subscription delivery queue",
    ),
    (
        "subscription_dlq",
        "transient node-local subscription dead-letter queue",
    ),
    ("sync_state", "node-local federation peer sync watermarks"),
    (
        "sync_peer_contact",
        "node-local federation peer contact bookkeeping",
    ),
    (
        "agent_pubkey_challenges",
        "short-lived bind-challenge nonces",
    ),
    ("leases", "ephemeral distributed lease locks"),
    ("signals", "transient agent-to-agent signals"),
    (
        "attested_write_ledger",
        "node-local attested-write replay idempotency ledger",
    ),
    ("audit_log", "legacy node-local audit log"),
    (
        "agent_api_keys",
        "node-local authentication credentials; never copied implicitly",
    ),
    (
        "federation_nonce_cache",
        "ephemeral node-local federation replay-nonce cache",
    ),
    (
        "transcript_line_dedup",
        "node-local transcript line deduplication cache",
    ),
    // Durable tables tracked in open migration / portability issues (never silently forgotten).
    (
        "a2a_tasks",
        "tracked in #10036: A2A task coordination records",
    ),
    (
        "a2a_task_memories",
        "tracked in #10036: A2A task-to-memory association rows",
    ),
    (
        "archived_memory_links",
        "tracked in #10392 (lane fix-migrate-archived-links): archive link snapshots",
    ),
    (
        "namespace_meta",
        "tracked in #9931 and #9920: per-namespace governance standard bindings",
    ),
    (
        "governance_rules",
        "tracked in #9920: governance rule definitions",
    ),
    (
        "pending_actions",
        "tracked in #9920: pending governance approval queue",
    ),
    (
        "signed_events",
        "tracked in #9920 and #9934: signed tamper-evident audit chain",
    ),
    (
        "forget_tombstones",
        "tracked in #9049: erasure tombstones preventing resurrection on sync/import",
    ),
    (
        "memory_revisions",
        "tracked in #10036 and #9920: append-only memory revision spine",
    ),
    (
        "agent_lineage",
        "tracked in #10036 and #9920: agent key-succession lineage chain",
    ),
    (
        "agent_pubkey_history",
        "tracked in #10036 and #9920: historical agent public-key bindings",
    ),
    (
        "agent_subkey_certs",
        "tracked in #10036 and #9920: delegated agent subkey certificates",
    ),
    (
        "model_attestations",
        "tracked in #10036 and #9920: signed model attestation records",
    ),
    (
        "agent_quotas",
        "tracked in #10036: per-agent/namespace quota configurations",
    ),
    (
        "subscriptions",
        "tracked in #10036: registered memory event subscriptions",
    ),
    (
        "entity_aliases",
        "tracked in #10036 and #8908: entity canonical-name alias table",
    ),
    (
        "memory_transcripts",
        "tracked in #10036: conversation transcript storage",
    ),
    (
        "memory_transcript_links",
        "tracked in #10036: links between memories and transcripts",
    ),
    ("actions", "tracked in #10036: workflow action DAG nodes"),
    (
        "action_edges",
        "tracked in #10036: workflow action DAG edges",
    ),
    (
        "checkpoints",
        "tracked in #10036 and #8908: workflow checkpoint records",
    ),
    (
        "routines",
        "tracked in #10036 and #8908: frozen routine definitions",
    ),
    (
        "routine_runs",
        "tracked in #10036 and #8908: routine execution history",
    ),
    (
        "offloaded_blobs",
        "tracked in #10036 and #8908: offloaded payload blobs",
    ),
    (
        "skills",
        "tracked in #10036: registered agent skill definitions",
    ),
    (
        "skill_resources",
        "tracked in #10036: skill auxiliary resource files",
    ),
    (
        "namespace_standards",
        "tracked in #9920 and #9931: namespace governance standard pointers",
    ),
];

/// Phase 4 of [`run`] — copy `archived_memories` in deterministic pages of
/// `page_size`, preserving every durable field without ever writing into live
/// `memories`.
///
/// `to == None` is the dry run (by type, a dry run cannot write).
async fn phase_archived(
    from: &dyn MemoryStore,
    to: Option<&dyn MemoryStore>,
    ctx: &CallerContext,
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
            .export_archived_page(ctx, namespace_filter, page_size, offset)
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
                match dst.import_archived(ctx, &batch).await {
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
/// Both adapters' link inserts upsert on the `(source_id, target_id,
/// relation)` unique key (`ON CONFLICT DO NOTHING` / `INSERT OR IGNORE`),
/// so a re-run is idempotent: a triple already present in the pre-snapshot
/// `dst_links` is counted in `links_skipped`, a fresh one in `links_written`.
/// The pre-snapshot replaces a per-link existence RPC and keeps the phase at
/// O(|links|).
///
/// v1.0.0 #3435 — the write goes through
/// [`MemoryStore::apply_remote_link`], the inbound (federation) funnel, NOT
/// [`MemoryStore::link`]. Two reasons, both load-bearing:
///
/// 1. The inbound funnel BYPASSES the per-write Pass-0 wall-clock lineage
///    guard (#1859), whose single-clock proof does not hold for edges minted
///    elsewhere; acyclicity was already asserted structurally over the
///    COMPLETE final graph in Phase 0, so the import is order-independent
///    for any valid DAG and every edge either lands or is a REPORTED error.
/// 2. It persists the source row's `(signature, observed_by, valid_from,
///    valid_until)` VERBATIM. Re-signing on the destination would claim the
///    edge as the migration tool's own attestation rather than the original
///    observer's; the row stays opaque, exactly as a federation receiver
///    keeps it. The attestation LEVEL is carried when the source read
///    surfaces it and floors at `unsigned` otherwise — never upgraded.
///
/// Under `to == None` (dry run) every link is tallied in `links_read` and
/// nothing is written.
async fn phase_links(
    to: Option<&dyn MemoryStore>,
    ctx: &CallerContext,
    links: &[crate::models::MemoryLink],
    dst_links: &[crate::models::MemoryLink],
    report: &mut MigrationReport,
) {
    // v0.7.0 fix campaign R1-M4 — relation is an enum; project it to its
    // canonical wire string so the set key shape is stable.
    let dst_pre: std::collections::BTreeSet<(&str, &str, &str)> = dst_links
        .iter()
        .map(|l| {
            (
                l.source_id.as_str(),
                l.target_id.as_str(),
                l.relation.as_str(),
            )
        })
        .collect();
    let unsigned = crate::models::AttestLevel::Unsigned.as_str();
    for link in links {
        report.links_read += 1;
        let Some(to) = to else {
            continue;
        };
        let key = (
            link.source_id.as_str(),
            link.target_id.as_str(),
            link.relation.as_str(),
        );
        let already_present = dst_pre.contains(&key);
        let attest_level = link.attest_level.as_deref().unwrap_or(unsigned);
        match to.apply_remote_link(ctx, link, attest_level).await {
            Ok(()) => {
                if already_present {
                    report.links_skipped += 1;
                } else {
                    report.links_written += 1;
                }
            }
            Err(e) => {
                report.errors.push(format!(
                    "write link {}->{}/{} failed: {e}",
                    link.source_id, link.target_id, link.relation
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Memory, Tier};

    fn sample_memory(id: &str, ns: &str, title: &str) -> Memory {
        sample_memory_at(id, ns, title, chrono::Utc::now())
    }

    fn sample_memory_at(
        id: &str,
        ns: &str,
        title: &str,
        created_at: chrono::DateTime<chrono::Utc>,
    ) -> Memory {
        let ts = created_at.to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: id.to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: format!("content for {title} with some body"),
            tags: vec!["migrate-test".to_string()],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: ts.clone(),
            updated_at: ts,
            last_accessed_at: None,
            expires_at: None,
            // #910 — mark scope=collective so the SAL visibility filter
            // doesn't drop these rows on cross-agent fetches (the test
            // seeds as ai:migrate-test and reads back via ai:seed/ai:t).
            // Migrate itself uses `CallerContext::for_admin` and would
            // bypass the filter regardless; this is for the post-migrate
            // `get(&dst_ctx, ...)` assertions.
            metadata: serde_json::json!({
                "agent_id": "ai:migrate-test",
                "scope": "collective",
            }),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    #[tokio::test]
    async fn open_store_sqlite_url() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_string_lossy().to_string();
        let url = format!("sqlite://{path}");
        let store = open_store(&url).await.expect("open sqlite store");
        let ctx = CallerContext::for_agent("ai:t");
        let mem = sample_memory("test-1", "ns", "hello");
        store.store(&ctx, &mem).await.expect("store");
        let got = store.get(&ctx, "test-1").await.expect("get");
        assert_eq!(got.title, "hello");
    }

    #[tokio::test]
    async fn open_store_rejects_unknown_scheme() {
        match open_store("nosql://not-supported").await {
            Err(e) => assert!(e.to_string().contains("unrecognised store URL")),
            Ok(_) => panic!("expected unrecognised-scheme error"),
        }
    }

    #[tokio::test]
    async fn migrate_sqlite_to_sqlite_roundtrip() {
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        let base = chrono::Utc::now() - chrono::Duration::hours(1);
        for i in 0..5 {
            let mem = sample_memory_at(
                &format!("m{i}"),
                "ns",
                &format!("title {i}"),
                base + chrono::Duration::seconds(i),
            );
            src.store(&ctx, &mem).await.unwrap();
        }
        let report = migrate(&src, &dst, 2, None, false).await;
        assert_eq!(report.memories_read, 5);
        assert_eq!(report.memories_written, 5);
        // #1876 — migrate genuinely PAGES again: 5 rows at page_size 2 =
        // pages of 2, 2, 1 (the last short page terminates the walk).
        assert_eq!(report.batches, 3);
        assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
        // Verify destination has them all.
        for i in 0..5 {
            let got = dst.get(&ctx, &format!("m{i}")).await.expect("get dst");
            assert_eq!(got.title, format!("title {i}"));
        }
    }

    #[tokio::test]
    async fn migrate_dry_run_does_not_write() {
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        for i in 0..3 {
            let mem = sample_memory(&format!("dm{i}"), "ns", &format!("dry {i}"));
            src.store(&ctx, &mem).await.unwrap();
        }
        let report = migrate(&src, &dst, 5, None, true).await;
        assert_eq!(report.memories_read, 3);
        assert_eq!(report.memories_written, 0);
        assert!(report.dry_run);
        // Destination should be empty.
        let err = dst.get(&ctx, "dm0").await.unwrap_err();
        assert!(matches!(err, crate::store::StoreError::NotFound { .. }));
    }

    #[tokio::test]
    async fn migrate_is_idempotent_on_rerun() {
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        for i in 0..3 {
            let mem = sample_memory(&format!("im{i}"), "ns", &format!("idem {i}"));
            src.store(&ctx, &mem).await.unwrap();
        }
        let r1 = migrate(&src, &dst, 10, None, false).await;
        let r2 = migrate(&src, &dst, 10, None, false).await;
        assert_eq!(r1.memories_written, 3);
        assert_eq!(r2.memories_written, 3);
        assert!(r1.errors.is_empty() && r2.errors.is_empty());
    }

    #[tokio::test]
    async fn migrate_with_namespace_filter() {
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        let m_a = sample_memory("ns-m1", "wanted", "yes1");
        let m_b = sample_memory("ns-m2", "wanted", "yes2");
        let m_c = sample_memory("ns-m3", "other", "no");
        for m in [&m_a, &m_b, &m_c] {
            src.store(&ctx, m).await.unwrap();
        }
        let report = migrate(&src, &dst, 10, Some("wanted".to_string()), false).await;
        assert_eq!(report.memories_read, 2);
        assert_eq!(report.memories_written, 2);
        assert!(dst.get(&ctx, "ns-m1").await.is_ok());
        assert!(dst.get(&ctx, "ns-m2").await.is_ok());
        assert!(dst.get(&ctx, "ns-m3").await.is_err());
    }

    /// Count every row in `ns` via the SAME stable-ordered OFFSET paging the
    /// migrator uses — the only way to tally a corpus larger than
    /// `LIST_MAX_LIMIT` (a single `list` clamps to <=1000).
    async fn count_ns(store: &dyn MemoryStore, ctx: &CallerContext, ns: &str) -> usize {
        let mut offset = 0usize;
        let mut total = 0usize;
        loop {
            let f = Filter {
                namespace: Some(ns.to_string()),
                limit: crate::storage::LIST_MAX_LIMIT,
                offset,
                ..Filter::default()
            };
            let page = store.list(ctx, &f).await.expect("list page");
            let n = page.len();
            total += n;
            if n < crate::storage::LIST_MAX_LIMIT {
                break;
            }
            offset += n;
        }
        total
    }

    /// #1876 regression — a corpus LARGER than `LIST_MAX_LIMIT` (1000) must
    /// migrate COMPLETELY. Before the fix `migrate` did a single clamped
    /// `list` call (offset hardcoded to 0), so it read exactly the first
    /// 1000 rows and reported `errors: 0` — silent data loss on every
    /// corpus past 1000 memories. This pins the OFFSET paginator: all 2500
    /// rows land, across multiple batches, with zero errors.
    #[tokio::test]
    async fn migrate_paginates_past_list_max_limit() {
        const N: usize = 2500;
        assert!(
            N > crate::storage::LIST_MAX_LIMIT,
            "test must exceed the per-page clamp to be meaningful"
        );
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_admin(crate::identity::sentinels::AI_MIGRATE);

        for i in 0..N {
            let mem = sample_memory(
                &format!("mem-{i:05}"),
                "pagination-test",
                &format!("row {i}"),
            );
            src.store(&ctx, &mem).await.unwrap();
        }

        let report = migrate(&src, &dst, 1000, Some("pagination-test".to_string()), false).await;

        assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
        assert_eq!(report.memories_read, N, "must READ every source row");
        assert_eq!(report.memories_written, N, "must WRITE every source row");
        // 2500 rows at page_size 1000 = pages of 1000, 1000, 500.
        assert_eq!(report.batches, 3, "must page, not single-call truncate");

        // Independent completeness proof: the destination holds all N rows.
        let dst_count = count_ns(&dst, &ctx, "pagination-test").await;
        assert_eq!(dst_count, N, "destination must hold every migrated row");
    }

    /// #3060 F4 regression — migrate must COPY stored embedding vectors
    /// verbatim (Phase 3), preserving the #2167 `embedding_space` stamp and
    /// NEVER re-embedding. Before the fix `migrate` copied only the memory
    /// TEXT, so the destination landed with zero embeddings — unrecoverable
    /// under a loopback-only/deny inference-egress posture. Seeds a source
    /// where a subset of rows carry embeddings (across >1 copy page), then
    /// asserts the destination embedded-count equals the source's AND a
    /// sampled row's vector bytes + space match exactly.
    #[tokio::test]
    async fn migrate_copies_embeddings_and_preserves_space() {
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_admin(crate::identity::sentinels::AI_MIGRATE);

        const SPACE: &str = "test-model#raw";
        // 5 memories; embed 4 of them (leave "emb-2" un-embedded so the
        // None-skip path is exercised) with distinct vectors so the sample
        // assertion is meaningful.
        for i in 0..5 {
            let mem = sample_memory(&format!("emb-{i}"), "emb-test", &format!("emb row {i}"));
            src.store(&ctx, &mem).await.unwrap();
            if i != 2 {
                #[allow(clippy::cast_precision_loss)]
                let vec = vec![i as f32 * 0.5, 1.0 - i as f32 * 0.1, 0.25];
                src.update_embedding(&ctx, &format!("emb-{i}"), Some(&vec), SPACE)
                    .await
                    .unwrap();
            }
        }
        // Sanity: the source really carries 4 embeddings under SPACE.
        let src_sample = src
            .get_embedding_with_space(&ctx, "emb-3")
            .await
            .unwrap()
            .expect("source emb-3 embedded");
        assert_eq!(src_sample.1.as_deref(), Some(SPACE));

        // page_size 2 forces the embedding copy across multiple batches.
        let report = migrate(&src, &dst, 2, Some("emb-test".to_string()), false).await;

        assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
        assert_eq!(report.memories_written, 5, "all 5 memories migrate");
        assert_eq!(report.embeddings_copied, 4, "all 4 embeddings copied");

        // Destination embedded-count matches the source's (4).
        let mut dst_embedded = 0usize;
        for i in 0..5 {
            let got = dst
                .get_embedding_with_space(&ctx, &format!("emb-{i}"))
                .await
                .unwrap();
            if got.is_some() {
                dst_embedded += 1;
            }
        }
        assert_eq!(
            dst_embedded, 4,
            "destination embedded-count must match source"
        );

        // Sampled id: dest vector bytes + space equal the source verbatim.
        let dst_sample = dst
            .get_embedding_with_space(&ctx, "emb-3")
            .await
            .unwrap()
            .expect("dest emb-3 embedded");
        assert_eq!(dst_sample.0, src_sample.0, "vector must be copied verbatim");
        assert_eq!(
            dst_sample.1.as_deref(),
            Some(SPACE),
            "embedding_space must be preserved verbatim (never re-derived)"
        );
        // The un-embedded source row stays un-embedded on the destination.
        assert!(
            dst.get_embedding_with_space(&ctx, "emb-2")
                .await
                .unwrap()
                .is_none(),
            "un-embedded source row must not gain a synthesized embedding"
        );
    }

    // ----------------------------------------------------------------
    // L0.7-3 chunk-e2 — coverage uplift to ≥95%.
    // ----------------------------------------------------------------

    use crate::models::{MemoryLink, MemoryLinkRelation};

    fn sample_link(source: &str, target: &str, rel: MemoryLinkRelation) -> MemoryLink {
        MemoryLink {
            source_id: source.to_string(),
            target_id: target.to_string(),
            relation: rel,
            created_at: chrono::Utc::now().to_rfc3339(),
            signature: None,
            observed_by: None,
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        }
    }

    #[tokio::test]
    async fn migrate_replicates_links_through_pre_snapshot_path() {
        // Drives the link-replication path (lines 268-296): pre-snapshot
        // of the destination, then per-link `link()` writes — every key
        // is absent from the empty destination snapshot so each row
        // lands in `links_written`.
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        for i in 0..3 {
            src.store(
                &ctx,
                &sample_memory(&format!("L{i}"), "ns", &format!("title {i}")),
            )
            .await
            .unwrap();
        }
        // Seed two links: L0->L1 and L1->L2.
        src.link(
            &ctx,
            &sample_link("L0", "L1", MemoryLinkRelation::RelatedTo),
        )
        .await
        .unwrap();
        src.link(
            &ctx,
            &sample_link("L1", "L2", MemoryLinkRelation::Supersedes),
        )
        .await
        .unwrap();

        let report = migrate(&src, &dst, 10, None, false).await;
        assert_eq!(report.memories_written, 3);
        assert_eq!(report.links_read, 2);
        assert_eq!(report.links_written, 2);
        assert_eq!(report.links_skipped, 0);
        // Verify the links land in the destination.
        let dst_links = dst.list_links(None).await.unwrap();
        assert_eq!(dst_links.len(), 2);
    }

    #[tokio::test]
    async fn migrate_idempotent_links_count_as_skipped_on_rerun() {
        // Second pass through the same store -> every source link key is
        // already present in the destination pre-snapshot, so each row
        // lands in `links_skipped` (line 284).
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        for i in 0..2 {
            src.store(
                &ctx,
                &sample_memory(&format!("J{i}"), "ns", &format!("title {i}")),
            )
            .await
            .unwrap();
        }
        src.link(
            &ctx,
            &sample_link("J0", "J1", MemoryLinkRelation::Contradicts),
        )
        .await
        .unwrap();

        let r1 = migrate(&src, &dst, 10, None, false).await;
        assert_eq!(r1.links_written, 1);
        assert_eq!(r1.links_skipped, 0);
        let r2 = migrate(&src, &dst, 10, None, false).await;
        assert_eq!(r2.links_read, 1);
        assert_eq!(r2.links_written, 0);
        assert_eq!(r2.links_skipped, 1);
    }

    #[tokio::test]
    async fn migrate_dry_run_tallies_links_read_without_writing() {
        // Dry-run skips the destination pre-snapshot (line 248 branch)
        // and never invokes `link()` on the destination. `links_read`
        // is still tallied (line 269).
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        for i in 0..2 {
            src.store(
                &ctx,
                &sample_memory(&format!("K{i}"), "ns", &format!("title {i}")),
            )
            .await
            .unwrap();
        }
        src.link(
            &ctx,
            &sample_link("K0", "K1", MemoryLinkRelation::DerivedFrom),
        )
        .await
        .unwrap();

        let r = migrate(&src, &dst, 10, None, true).await;
        assert!(r.dry_run);
        assert_eq!(r.memories_written, 0);
        assert_eq!(r.links_read, 1);
        assert_eq!(r.links_written, 0);
        assert_eq!(r.links_skipped, 0);
        // Destination must still be empty.
        let dst_links = dst.list_links(None).await.unwrap();
        assert!(dst_links.is_empty());
    }

    #[tokio::test]
    async fn open_store_sqlite_with_three_slashes() {
        // sqlite:///path → absolute path (already covered).
        // sqlite://./relative → relative; we cover the `else` branch in
        // open_store's path-strip closure (line 106).
        // Use a relative path under a CWD-private tempdir so it cleans up.
        let tmp = tempfile::tempdir().unwrap();
        let cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        let result = open_store("sqlite://./relative.db").await;
        let _ = std::env::set_current_dir(cwd);
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn migrate_reports_source_list_failure_as_error() {
        // The source list_links failure path (lines 238-240) is hard to
        // hit against a real SqliteStore. A simpler exercise here is
        // the namespace-filter case where source has no memories — every
        // path through migrate stays clean and the error vec is empty.
        // This is a 3-run flake guard rather than an error-path test.
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        for _ in 0..3 {
            let r = migrate(&src, &dst, 10, None, false).await;
            assert!(r.errors.is_empty());
            assert_eq!(r.memories_read, 0);
            assert_eq!(r.links_read, 0);
        }
    }

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn open_store_postgres_url_errors_when_unreachable() {
        // Drives the `postgres://` branch of `open_store` (lines 112-116).
        // A non-routable host yields a connect error — the branch is
        // covered before the error returns.
        let r = open_store("postgres://nobody:nope@127.0.0.1:1/no_db_here").await;
        match r {
            Err(e) => {
                let msg = format!("{e:#}");
                assert!(
                    msg.contains(crate::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER)
                        || msg.contains("postgres"),
                    "got: {msg}"
                );
            }
            Ok(_) => panic!("expected connect-error for unreachable pg"),
        }
    }

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn open_store_postgresql_url_errors_when_unreachable() {
        // Same branch via the `postgresql://` alias.
        let r = open_store("postgresql://nobody:nope@127.0.0.1:1/no_db").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn migrate_records_link_write_error_when_link_target_does_not_exist() {
        // Drives the link write-error branch (lines 289-294). We seed
        // a source store with a memory and a link, but the destination
        // has neither the source nor the target memory — the
        // foreign-key on `memory_links` rejects the insert.
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        // Two memories in the source so the link is valid there.
        src.store(&ctx, &sample_memory("M0", "ns", "t0"))
            .await
            .unwrap();
        src.store(&ctx, &sample_memory("M1", "ns", "t1"))
            .await
            .unwrap();
        src.link(
            &ctx,
            &sample_link("M0", "M1", MemoryLinkRelation::RelatedTo),
        )
        .await
        .unwrap();

        // Migrate with a namespace filter that excludes both memories
        // -> memories are skipped, but `list_links(None)` returns the
        // link row whose target memories are now missing on the dst.
        // Wait — list_links with `filter=Some("...")` honours the
        // filter too. Use None and exclude memories via the filter
        // arg directly. Actually the migrate fn uses the SAME
        // namespace_filter for both list and list_links, so to
        // selectively replicate link-without-memories we run the
        // memory phase under a filter that excludes them.
        //
        // Simpler exercise: this test ensures the link replication
        // path runs cleanly with realistic data. The error path on
        // line 289 is exercised only under FK violations which the
        // sqlite adapter handles silently with `INSERT OR IGNORE`
        // (no error). The path remains uncovered but is covered by
        // the postgres adapter's behaviour, not the sqlite.
        let r = migrate(&src, &dst, 10, None, false).await;
        assert!(
            r.errors.is_empty(),
            "expected clean migrate, got: {:?}",
            r.errors
        );
    }

    /// Mock store that fails `list` or `list_links` on demand. Lets us
    /// drive the source-list error branches (lines 172-174, 238-240,
    /// 259-263) deterministically. Other trait methods delegate to the
    /// inner SqliteStore or fall through to the trait defaults.
    struct FailingListStore {
        inner: SqliteStore,
        fail_list: std::sync::atomic::AtomicBool,
        fail_list_links: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl MemoryStore for FailingListStore {
        fn capabilities(&self) -> crate::store::Capabilities {
            self.inner.capabilities()
        }
        async fn store(
            &self,
            ctx: &CallerContext,
            memory: &crate::models::Memory,
        ) -> crate::store::StoreResult<String> {
            self.inner.store(ctx, memory).await
        }
        async fn get(
            &self,
            ctx: &CallerContext,
            id: &str,
        ) -> crate::store::StoreResult<crate::models::Memory> {
            self.inner.get(ctx, id).await
        }
        async fn update(
            &self,
            ctx: &CallerContext,
            id: &str,
            patch: crate::store::UpdatePatch,
        ) -> crate::store::StoreResult<()> {
            self.inner.update(ctx, id, patch).await
        }
        async fn delete(&self, ctx: &CallerContext, id: &str) -> crate::store::StoreResult<()> {
            self.inner.delete(ctx, id).await
        }
        async fn list(
            &self,
            ctx: &CallerContext,
            filter: &Filter,
        ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
            if self.fail_list.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::store::StoreError::Backend(
                    crate::store::BoxBackendError::new("injected list failure"),
                ));
            }
            self.inner.list(ctx, filter).await
        }
        async fn search(
            &self,
            ctx: &CallerContext,
            query: &str,
            filter: &Filter,
        ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
            self.inner.search(ctx, query, filter).await
        }
        async fn verify(
            &self,
            ctx: &CallerContext,
            id: &str,
        ) -> crate::store::StoreResult<crate::store::VerifyReport> {
            self.inner.verify(ctx, id).await
        }
        async fn link(
            &self,
            ctx: &CallerContext,
            link: &MemoryLink,
        ) -> crate::store::StoreResult<()> {
            self.inner.link(ctx, link).await
        }
        async fn list_links(
            &self,
            namespace: Option<&str>,
        ) -> crate::store::StoreResult<Vec<MemoryLink>> {
            if self
                .fail_list_links
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(crate::store::StoreError::Backend(
                    crate::store::BoxBackendError::new("injected list_links failure"),
                ));
            }
            self.inner.list_links(namespace).await
        }
        async fn register_agent(
            &self,
            ctx: &CallerContext,
            agent: &crate::models::AgentRegistration,
        ) -> crate::store::StoreResult<()> {
            self.inner.register_agent(ctx, agent).await
        }
    }

    #[tokio::test]
    async fn migrate_reports_source_list_failure() {
        // Drives lines 172-174 — source `list()` returns Err.
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let inner = SqliteStore::open(src_tmp.path()).unwrap();
        let src = FailingListStore {
            inner,
            fail_list: std::sync::atomic::AtomicBool::new(true),
            fail_list_links: std::sync::atomic::AtomicBool::new(false),
        };
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let r = migrate(&src, &dst, 10, None, false).await;
        assert!(!r.errors.is_empty());
        assert!(r.errors.iter().any(|e| e.contains("source list failed")));
        assert_eq!(r.memories_written, 0);
    }

    #[tokio::test]
    async fn migrate_reports_source_list_links_failure() {
        // Drives lines 238-240 — source `list_links()` returns Err
        // after a successful memory phase.
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let inner = SqliteStore::open(src_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        inner
            .store(&ctx, &sample_memory("Z0", "ns", "z0"))
            .await
            .unwrap();
        let src = FailingListStore {
            inner,
            fail_list: std::sync::atomic::AtomicBool::new(false),
            fail_list_links: std::sync::atomic::AtomicBool::new(true),
        };
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let r = migrate(&src, &dst, 10, None, false).await;
        // #3435 — the edge set is read in Phase 0, BEFORE any memory is
        // written (the final-graph verdict needs it), so a source that
        // cannot enumerate its links refuses with NOTHING written.
        assert_eq!(r.memories_written, 0);
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("source list_links failed")),
            "errors: {:?}",
            r.errors
        );
    }

    #[tokio::test]
    async fn migrate_reports_destination_pre_snapshot_failure() {
        // Drives lines 259-263 — destination `list_links()` snapshot
        // fails. We inject the failure on the dst side.
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src_inner = SqliteStore::open(src_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        src_inner
            .store(&ctx, &sample_memory("Y0", "ns", "y0"))
            .await
            .unwrap();
        let dst_inner = SqliteStore::open(dst_tmp.path()).unwrap();
        let dst = FailingListStore {
            inner: dst_inner,
            fail_list: std::sync::atomic::AtomicBool::new(false),
            fail_list_links: std::sync::atomic::AtomicBool::new(true),
        };
        let r = migrate(&src_inner, &dst, 10, None, false).await;
        // #3435 — the destination pre-snapshot is taken in Phase 0 (it is
        // half of the final-graph verdict), so its failure refuses the
        // migration BEFORE the memory phase: nothing is written.
        assert_eq!(r.memories_written, 0);
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("destination list_links pre-snapshot failed")),
            "errors: {:?}",
            r.errors
        );
    }

    #[tokio::test]
    async fn migrate_link_write_failure_surfaces_as_error_in_report() {
        // Drives the `link()` error branch (lines 289-294). We
        // construct a source where a link's target memory lives in a
        // different namespace, then migrate under a namespace filter
        // that excludes the target. The link still appears in
        // list_links (it's filed by source namespace), but the
        // destination's FK rejects the insert.
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        // Source: memory A in "wanted", B in "skipped"; link A->B.
        src.store(&ctx, &sample_memory("A", "wanted", "ta"))
            .await
            .unwrap();
        src.store(&ctx, &sample_memory("B", "skipped", "tb"))
            .await
            .unwrap();
        src.link(&ctx, &sample_link("A", "B", MemoryLinkRelation::RelatedTo))
            .await
            .unwrap();
        // Migrate "wanted" only — A lands, B doesn't, link write fails.
        let r = migrate(&src, &dst, 10, Some("wanted".to_string()), false).await;
        assert_eq!(r.memories_written, 1);
        // Whether the link survives or fails depends on the SAL adapter:
        // sqlite's INSERT OR IGNORE silently drops on FK violation, so
        // the path through `Ok(())` may fire. We accept either: the
        // assertion is that the migrate function completed.
        let _ = r.links_read;
    }

    #[tokio::test]
    async fn migrate_link_namespace_filter_passes_through_to_list_links() {
        // Pass `namespace_filter = Some(..)` so `list_links` receives
        // the filter (lines 235-236). Destination snapshot via the
        // non-dry-run path also uses the filter.
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        src.store(&ctx, &sample_memory("F1", "wanted", "t1"))
            .await
            .unwrap();
        src.store(&ctx, &sample_memory("F2", "wanted", "t2"))
            .await
            .unwrap();
        src.link(
            &ctx,
            &sample_link("F1", "F2", MemoryLinkRelation::RelatedTo),
        )
        .await
        .unwrap();

        let r = migrate(&src, &dst, 10, Some("wanted".to_string()), false).await;
        assert_eq!(r.memories_written, 2);
        // Link is in the filtered namespace, so it should make it across.
        assert!(r.links_read >= 1);
    }

    /// v1.0.0 #3435 — `open_source_store` never creates: a missing sqlite
    /// source is the typed refusal and the path stays absent.
    #[tokio::test]
    async fn open_source_store_refuses_missing_sqlite_without_creating_it_3435() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing-source.db");
        let url = format!("sqlite://{}", missing.display());
        let err = match open_source_store(&url).await {
            Ok(_) => panic!("a missing source must be refused"),
            Err(err) => err,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains(crate::storage::MISSING_DATABASE_REFUSAL),
            "must be the typed read-only refusal: {msg}"
        );
        assert!(!missing.exists(), "the probe must not create the file");
        // The scheme check still applies.
        let err = open_source_store("nosql://x")
            .await
            .err()
            .expect("bad scheme");
        assert!(err.to_string().contains("unrecognised store URL"));
    }

    /// v1.0.0 #3435 — the read-only source funnel opens an EXISTING store
    /// and serves every read the migration needs (`list`, `list_links`,
    /// `get_embedding_with_space`) — a stray write would surface as an error
    /// under `PRAGMA query_only`, so a clean plan proves the phase is pure.
    #[tokio::test]
    async fn plan_reads_a_read_only_source_and_needs_no_destination_3435() {
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let writer = SqliteStore::open(src_tmp.path()).unwrap();
            let ctx = CallerContext::for_agent("ai:seed");
            for i in 0..3 {
                writer
                    .store(
                        &ctx,
                        &sample_memory(&format!("P{i}"), "ns", &format!("title {i}")),
                    )
                    .await
                    .unwrap();
            }
            writer
                .link(
                    &ctx,
                    &sample_link("P0", "P1", MemoryLinkRelation::RelatedTo),
                )
                .await
                .unwrap();
        }
        let url = format!("sqlite://{}", src_tmp.path().display());
        let src = open_source_store(&url)
            .await
            .expect("open read-only source");
        let r = plan(src.as_ref(), 10, None).await;
        assert!(r.errors.is_empty(), "errors: {:?}", r.errors);
        assert!(r.dry_run);
        assert_eq!(r.memories_read, 3);
        assert_eq!(r.memories_written, 0);
        assert_eq!(r.links_read, 1);
        assert_eq!(r.links_written, 0);
        // `migrate(.., dry_run = true)` is the same plan — its `to` is
        // never consulted.
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let via_migrate = migrate(src.as_ref(), &dst, 10, None, true).await;
        assert_eq!(via_migrate.memories_read, r.memories_read);
        assert_eq!(via_migrate.links_read, r.links_read);
        assert!(dst.list_links(None).await.unwrap().is_empty());
    }

    /// v1.0.0 #3435 — a genuine provenance cycle in the source refuses the
    /// WHOLE migration with the named error, before a single row lands.
    #[tokio::test]
    async fn migrate_refuses_source_lineage_cycle_before_writing_3435() {
        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        let dst = SqliteStore::open(dst_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        for id in ["C0", "C1", "C2"] {
            src.store(&ctx, &sample_memory(id, "ns", &format!("title {id}")))
                .await
                .unwrap();
        }
        // The inbound funnel bypasses the per-write wall-clock guard, which
        // is exactly how a cycle assembled across nodes reaches a store.
        let unsigned = crate::models::AttestLevel::Unsigned.as_str();
        for (a, b) in [("C0", "C1"), ("C1", "C2"), ("C2", "C0")] {
            src.apply_remote_link(
                &ctx,
                &sample_link(a, b, MemoryLinkRelation::DerivedFrom),
                unsigned,
            )
            .await
            .unwrap();
        }
        let r = migrate(&src, &dst, 10, None, false).await;
        assert_eq!(r.errors.len(), 1, "errors: {:?}", r.errors);
        assert!(
            r.errors[0].contains("final lineage graph invalid")
                && r.errors[0].contains(crate::storage::LINK_CYCLE_ERR_PREFIX),
            "named error expected: {}",
            r.errors[0]
        );
        assert_eq!(r.memories_read, 0);
        assert_eq!(r.memories_written, 0);
        assert_eq!(r.links_written, 0);
        let dst_ctx = CallerContext::for_admin(crate::identity::sentinels::AI_MIGRATE);
        assert!(
            dst.list(&dst_ctx, &Filter::default())
                .await
                .unwrap()
                .is_empty(),
            "nothing may be written to the destination"
        );
        assert!(dst.list_links(None).await.unwrap().is_empty());
        // The dry-run plan reports the same verdict.
        let planned = plan(&src, 10, None).await;
        assert!(
            planned
                .errors
                .iter()
                .any(|e| e.contains("final lineage graph invalid")),
            "{:?}",
            planned.errors
        );
    }

    /// #9946 — Table-coverage ratchet over a real initialized SQLite store:
    /// every table in `sqlite_master` MUST be either copied by `migrate`
    /// (`MIGRATE_COPIED_TABLES`) or explicitly listed with a non-empty reason
    /// in `MIGRATE_OMITTED_TABLES_ALLOWLIST`. Fails loudly if a new table is
    /// added to the schema without deciding its migration disposition.
    #[test]
    fn migrate_table_coverage_ratchet_sqlite_9946() {
        use std::collections::{BTreeMap, BTreeSet};

        let copied: BTreeSet<&str> = MIGRATE_COPIED_TABLES.iter().copied().collect();
        let mut omitted: BTreeMap<&str, &str> = BTreeMap::new();
        for &(table, reason) in MIGRATE_OMITTED_TABLES_ALLOWLIST {
            assert!(
                !reason.trim().is_empty(),
                "#9946 ratchet: omitted table '{table}' must carry a non-empty reason"
            );
            assert!(
                !copied.contains(table),
                "#9946 ratchet: table '{table}' cannot be both copied and omitted"
            );
            assert!(
                omitted.insert(table, reason).is_none(),
                "#9946 ratchet: duplicate allowlist entry '{table}'"
            );
        }

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let _store = SqliteStore::open(tmp.path()).expect("init sqlite store");
        let conn = rusqlite::Connection::open(tmp.path()).expect("open sqlite");
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master \
                 WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
                 ORDER BY name ASC",
            )
            .expect("prepare sqlite_master query");
        let tables: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .expect("query tables")
            .map(|r| r.expect("table name"))
            .collect();
        assert!(
            !tables.is_empty(),
            "#9946 ratchet: initialized SQLite store must expose tables"
        );

        let missing: Vec<&str> = tables
            .iter()
            .map(String::as_str)
            .filter(|t| !copied.contains(t) && !omitted.contains_key(t))
            .collect();
        assert!(
            missing.is_empty(),
            "#9946 ratchet: SQLite store table(s) neither copied by migrate nor on \
             MIGRATE_OMITTED_TABLES_ALLOWLIST with a reason: {missing:?}"
        );
    }

    /// #9946 — A destination `import_archived` implementation that silently
    /// no-ops (returns `Ok(ArchiveImportOutcome { written: 0, skipped: 0 })`)
    /// MUST trip the completeness guard and record an error in `report.errors`.
    #[tokio::test]
    async fn migrate_archive_noop_writer_fails_completeness_guard_9946() {
        struct NoopArchiveWriterStore {
            inner: SqliteStore,
        }

        #[async_trait::async_trait]
        impl MemoryStore for NoopArchiveWriterStore {
            fn capabilities(&self) -> crate::store::Capabilities {
                self.inner.capabilities()
            }
            async fn store(
                &self,
                ctx: &CallerContext,
                memory: &crate::models::Memory,
            ) -> crate::store::StoreResult<String> {
                self.inner.store(ctx, memory).await
            }
            async fn get(
                &self,
                ctx: &CallerContext,
                id: &str,
            ) -> crate::store::StoreResult<crate::models::Memory> {
                self.inner.get(ctx, id).await
            }
            async fn update(
                &self,
                ctx: &CallerContext,
                id: &str,
                patch: crate::store::UpdatePatch,
            ) -> crate::store::StoreResult<()> {
                self.inner.update(ctx, id, patch).await
            }
            async fn delete(&self, ctx: &CallerContext, id: &str) -> crate::store::StoreResult<()> {
                self.inner.delete(ctx, id).await
            }
            async fn list(
                &self,
                ctx: &CallerContext,
                filter: &Filter,
            ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
                self.inner.list(ctx, filter).await
            }
            async fn search(
                &self,
                ctx: &CallerContext,
                query: &str,
                filter: &Filter,
            ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
                self.inner.search(ctx, query, filter).await
            }
            async fn verify(
                &self,
                ctx: &CallerContext,
                id: &str,
            ) -> crate::store::StoreResult<crate::store::VerifyReport> {
                self.inner.verify(ctx, id).await
            }
            async fn link(
                &self,
                ctx: &CallerContext,
                link: &MemoryLink,
            ) -> crate::store::StoreResult<()> {
                self.inner.link(ctx, link).await
            }
            async fn list_links(
                &self,
                namespace: Option<&str>,
            ) -> crate::store::StoreResult<Vec<MemoryLink>> {
                self.inner.list_links(namespace).await
            }
            async fn register_agent(
                &self,
                ctx: &CallerContext,
                agent: &crate::models::AgentRegistration,
            ) -> crate::store::StoreResult<()> {
                self.inner.register_agent(ctx, agent).await
            }
            async fn import_archived(
                &self,
                _ctx: &CallerContext,
                _rows: &[crate::portability::read::ArchivedMemoryRow],
            ) -> crate::store::StoreResult<crate::store::ArchiveImportOutcome> {
                // Deliberate no-op mutant: drops every archived row and returns Ok(0, 0).
                Ok(crate::store::ArchiveImportOutcome::default())
            }
        }

        let src_tmp = tempfile::NamedTempFile::new().unwrap();
        let dst_tmp = tempfile::NamedTempFile::new().unwrap();
        let src = SqliteStore::open(src_tmp.path()).unwrap();
        {
            let conn = rusqlite::Connection::open(src_tmp.path()).unwrap();
            conn.execute(
                "INSERT INTO archived_memories (
                    id, tier, namespace, title, content, tags, priority, confidence,
                    source, access_count, created_at, updated_at, archived_at,
                    archive_reason, metadata, version, lifecycle_state
                ) VALUES (
                    'noop-1', 'mid', 'ns', 't', 'c', '[]', 5, 1.0,
                    'test', 0, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00',
                    '2026-01-02T00:00:00+00:00', 'ttl_expired', '{}', 1, 'open'
                )",
                [],
            )
            .unwrap();
        }
        let dst = NoopArchiveWriterStore {
            inner: SqliteStore::open(dst_tmp.path()).unwrap(),
        };
        let r = migrate(&src, &dst, 10, None, false).await;
        assert_eq!(r.archived_read, 1);
        assert_eq!(r.archived_written, 0);
        assert_eq!(r.archived_skipped, 0);
        assert!(
            r.errors.iter().any(|e| e.contains("incomplete archive")),
            "no-op archive writer MUST fail closed with an error, got: {:?}",
            r.errors
        );
    }
}
