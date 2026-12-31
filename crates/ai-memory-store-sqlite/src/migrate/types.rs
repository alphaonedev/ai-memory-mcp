// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};

/// Default `--batch` page-size hint for `ai-memory migrate`. Currently
/// an API-compatibility hint only — see the `MAX_ROWS` note in
/// [`migrate`].
pub const MIGRATE_BATCH_DEFAULT: usize = 1000;

/// #4600 (CWE-214) — resolve one endpoint of `ai-memory migrate` from its
/// plain URL flag or its `*-url-file` twin (5-agent vote (4d3ea1c5), memory
/// 6ceaee9a).
///
/// `inline_flag` / `file_flag` are the flag names (`--from` / `--from-url-file`),
/// used only in messages. Exactly one of `url` / `file` must be set (clap
/// enforces that at parse time; this re-checks so a programmatic caller
/// cannot reach the connect path with an ambiguous or empty endpoint, failing
/// closed per ERRORS-01).
///
/// * `file` is read through [`crate::store_url::store_url_from_file`] (one
///   open, `fstat` on that handle, group/world-readable modes refused).
/// * `url` is accepted verbatim; when it carries a credential a warning names
///   the file flag, because argv is world-readable through `/proc/<pid>/cmdline`.
/// * `AI_MEMORY_STORE_URL` / `AI_MEMORY_STORE_URL_FILE` are never consulted:
///   a stale exported destination would send a bulk upsert to the wrong store.
///
/// # Errors
///
/// Returns an error when both or neither source is given, or when the file
/// cannot be read, has lax permissions, or is empty.
pub fn resolve_endpoint(
    inline_flag: &str,
    file_flag: &str,
    url: Option<&str>,
    file: Option<&std::path::Path>,
) -> Result<String> {
    match (url, file) {
        (Some(_), Some(_)) => {
            anyhow::bail!("{inline_flag} and {file_flag} are mutually exclusive (#4600)")
        }
        (None, None) => anyhow::bail!("one of {inline_flag} or {file_flag} is required (#4600)"),
        (None, Some(path)) => crate::store_url::store_url_from_file(path)
            .with_context(|| format!("resolving {file_flag}")),
        (Some(url), None) => {
            if crate::store_url::url_carries_credentials(url) {
                // `migrate` is a one-shot CLI verb that installs no tracing
                // subscriber (`command_installs_console_subscriber`), so a
                // `tracing::warn!` here would be dropped. Write the warning
                // to stderr directly; it names the flag, never the URL.
                eprintln!(
                    "warning: {inline_flag} carries a password in argv, which is exposed via \
                     world-readable /proc/<pid>/cmdline and `ps auxww` to any local UID \
                     (#4600). Prefer {file_flag} (a 0600 file holding the URL) instead."
                );
            }
            Ok(url.to_string())
        }
    }
}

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
    /// inserted. #10414 F3: on a non-dry run every read link lands in
    /// exactly one of `links_written`, `links_skipped`,
    /// `links_conflict_kept`, `links_attest_forged_skipped` or one
    /// `errors` entry, so those five sum to `links_read`.
    #[serde(default)]
    pub links_written: usize,
    /// v0.7.0 F6 Gap 2 — count of source links whose natural key the
    /// destination already held. #10414 F3: only a stored row equal to the
    /// migrated row in every column counts here (an idempotent re-run).
    #[serde(default)]
    pub links_skipped: usize,
    /// #10414 F3 — source links whose natural key the destination held in
    /// a DIFFERENT row: the stored row is kept unchanged (never updated)
    /// and each one is named in `link_warnings`.
    #[serde(default)]
    pub links_conflict_kept: usize,
    /// #10414 F3 — written or skipped links stored `unsigned` because the
    /// destination could not prove the source's claimed level (counted in
    /// `links_written` or `links_skipped` as well).
    #[serde(default)]
    pub links_attest_lowered: usize,
    /// #10414 F3 — written or skipped links whose claimed proven level
    /// disagreed with whose destination-held key verified the signature,
    /// stored at the derived level (counted in `links_written` or
    /// `links_skipped` as well).
    #[serde(default)]
    pub links_attest_relabeled: usize,
    /// #10414 F3 — source links whose signature failed against the
    /// destination-held key for their `observed_by`: nothing is written.
    #[serde(default)]
    pub links_attest_forged_skipped: usize,
    /// #10414 F3 — one entry per lowered, relabeled, forged or kept link,
    /// cut to [`crate::portability::link_restore::LINK_WARNINGS_CAP`] with a
    /// final count of the rest; the numeric fields stay exact.
    #[serde(default)]
    pub link_warnings: Vec<String>,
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
    /// `#10392` / `#10639` — count of `archived_memory_links` rows read from source.
    #[serde(default)]
    pub archived_links_read: usize,
    /// `#10392` / `#10639` — count of `archived_memory_links` rows newly written.
    #[serde(default)]
    pub archived_links_written: usize,
    /// `#10392` / `#10639` — count of `archived_memory_links` rows skipped (already present).
    #[serde(default)]
    pub archived_links_skipped: usize,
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
    /// #10411 F1 (3-agent vote (71472661)) — the exact number of atoms
    /// written with `atom_of` NULL because their parent is not recall-visible
    /// at the destination (absent, quarantined or tombstoned there).
    #[serde(default)]
    pub atom_parents_absent: usize,
    /// #10411 F1 — those atoms named with their absent parent, capped at
    /// [`crate::portability::atom_columns::ATOM_PARENTS_ABSENT_WARNINGS_MAX`]
    /// plus one final "more" entry.
    #[serde(default)]
    pub atom_parents_absent_warnings: Vec<String>,
    /// `#2807` — `governance_rules` rows read from source during Phase 5.
    #[serde(default)]
    pub governance_rules_read: usize,
    /// `#2807` — `governance_rules` rows written to destination during Phase 5.
    #[serde(default)]
    pub governance_rules_written: usize,
    /// `#2807` — `governance_rules` rows skipped (`ON CONFLICT (id) DO NOTHING`).
    #[serde(default)]
    pub governance_rules_skipped: usize,
    pub batches: usize,
    pub errors: Vec<String>,
    pub dry_run: bool,
}

impl MigrationReport {
    /// #10411 F1 — the text-report rows for the atoms written with
    /// `atom_of` NULL: the exact count, then one indented row per warning.
    #[must_use]
    pub fn atom_parents_absent_text(&self) -> String {
        let mut text = format!("  atom_parents_absent: {}", self.atom_parents_absent);
        for w in &self.atom_parents_absent_warnings {
            text.push_str("\n    - ");
            text.push_str(w);
        }
        text
    }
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
        "archived_links_read": report.archived_links_read,
        "archived_links_written": report.archived_links_written,
        "archived_links_skipped": report.archived_links_skipped,
        "governance_rules_read": report.governance_rules_read,
        "governance_rules_written": report.governance_rules_written,
        "governance_rules_skipped": report.governance_rules_skipped,
        "atom_parents_absent": report.atom_parents_absent,
        "atom_parents_absent_warnings": report.atom_parents_absent_warnings,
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
    let _ = writeln!(
        out,
        "  archived_links_read:    {}",
        report.archived_links_read
    );
    let _ = writeln!(
        out,
        "  archived_links_written: {}",
        report.archived_links_written
    );
    let _ = writeln!(
        out,
        "  archived_links_skipped: {}",
        report.archived_links_skipped
    );
    let _ = writeln!(
        out,
        "  governance_rules_read:    {}",
        report.governance_rules_read
    );
    let _ = writeln!(
        out,
        "  governance_rules_written: {}",
        report.governance_rules_written
    );
    let _ = writeln!(
        out,
        "  governance_rules_skipped: {}",
        report.governance_rules_skipped
    );
    let _ = writeln!(out, "{}", report.atom_parents_absent_text());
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
// #1558 batch 5 collapsed four copies of the two-prefix scheme check into one
// SSOT here; #2444 moved that SSOT out of this gated module so `backup` /
// `restore` can fail closed on a postgres store in the DEFAULT build, and it
// now lives in the ungated L1 `crate::store_url` leaf. The names are
// re-exported verbatim so `migrate::{SQLITE_URL_SCHEME, POSTGRES_URL_SCHEMES,
// is_postgres_url}` keep resolving for every existing caller.
pub use crate::store_url::{POSTGRES_URL_SCHEMES, SQLITE_URL_SCHEME, is_postgres_url};
