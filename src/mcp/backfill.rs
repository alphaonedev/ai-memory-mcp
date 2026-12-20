// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Bounded, failure-isolated boot embedding backfill for the MCP stdio server.

use std::path::Path;
use std::sync::OnceLock;

use crate::db;
use crate::embeddings::Embed;

/// v0.7.0 Wave-2 A5 (issue #853) — default batch size for the boot
/// embedding-backfill loop. Tuned to balance two effects:
///
/// * Embedder forward-pass amortisation — bigger batches let the
///   embedder's native batch path (when it lands) push more tokens
///   through one model call.
/// * SQLite transaction grouping — one commit per chunk, so the
///   per-row UPDATE round-trips collapse.
///
/// 64 is the empirical sweet spot for the pre-vectorised loop body:
/// large enough to amortise commit cost across the typical
/// 500-1000 unembedded-row boot scenario, small enough that an
/// embedder fault aborts at most one chunk of work. Override with
/// `AI_MEMORY_EMBED_BACKFILL_BATCH` for ops experimentation.
pub use crate::models::vocab::DEFAULT_EMBED_BACKFILL_BATCH_SIZE;

/// #3329 — startup budget for `backfill_on_boot = "blocking"`.
///
/// Even in the opt-in blocking mode the boot backfill must never block the MCP
/// `initialize` handshake unboundedly. The sweep is cut at the next batch
/// boundary once this elapses (worst case: budget + one in-flight batch), the
/// remainder is handed to the background drain, and a WARN is logged. Chosen
/// below the Codex CLI 30 s client timeout so the rest of boot still fits.
pub(crate) const BOOT_BACKFILL_BLOCKING_BUDGET: std::time::Duration =
    std::time::Duration::from_secs(20);

/// #3344 — rusqlite MCP backfill skip-walk timer.
///
/// The stdio MCP daemon is a single-DB process (one `embed_skip` table).
/// SAL adapters own amortisation on the store instance; this lane has no
/// store, so a module-private [`OnceLock`] is the ownership — documented
/// as process-keyed to that one rusqlite DB, never shared across stores.
/// CONCURRENCY-16: `OnceLock`, never `static mut` (IDIOMS-01).
static MCP_EMBED_SKIP_AMORT: OnceLock<crate::storage::embed_skip::EmbedSkipAmortisation> =
    OnceLock::new();

fn mcp_embed_skip_amort() -> &'static crate::storage::embed_skip::EmbedSkipAmortisation {
    MCP_EMBED_SKIP_AMORT.get_or_init(crate::storage::embed_skip::EmbedSkipAmortisation::new)
}

/// #3329 — spawn the detached background embedding-backfill drain used by the
/// `background` boot posture (and by `blocking` for the post-budget remainder).
///
/// The thread opens its OWN [`rusqlite::Connection`] — the stdio loop owns the
/// primary one — and runs the UNBOUNDED sweep, so the MCP tool surface is
/// available on the stdio loop immediately while the backlog drains. Data
/// integrity is unaffected: the durable memory TEXT is never touched, only the
/// derived vector is written (idempotently, per-row-isolated — #1595).
///
/// Generic over the embedder (rather than the concrete [`Embedder`]) so the
/// background drain is unit-testable with a mock `Embed` implementation; the
/// production call passes a cloned `Embedder` (cheap — every variant is
/// `Arc`-backed).
pub(super) fn spawn_boot_backfill<E: Embed + Send + 'static>(
    db_path: &Path,
    emb: E,
    batch_size: usize,
) {
    let db_path = db_path.to_path_buf();
    std::thread::spawn(move || {
        let mut conn = match db::open(&db_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "ai-memory: #3329 background embedding backfill could not open its own \
                     DB connection ({e}); unembedded rows stay keyword-recallable — run \
                     `ai-memory reembed` to heal"
                );
                return;
            }
        };
        let started = std::time::Instant::now();
        match run_embedding_backfill_with_batch_size(&mut conn, &emb, batch_size) {
            Ok(n) if n > 0 => eprintln!(
                "ai-memory: #3329 background embedding backfill complete \
                 ({n} vector(s) filled in {:.1}s)",
                started.elapsed().as_secs_f64()
            ),
            Ok(_) => {}
            Err(e) => eprintln!(
                "ai-memory: #3329 background embedding backfill failed: {e} — unembedded \
                 rows stay keyword-recallable; run `ai-memory reembed`"
            ),
        }
    });
}

/// v0.7.0 Wave-2 A5 (issue #853) — chunked boot embedding backfill.
///
/// Replaces the original per-row `emb.embed()` + `db::set_embedding()`
/// loop that issued one autocommit `UPDATE` per memory. The new path:
///
/// 1. Fetches unembedded rows in bounded keyset passes of
///    `batch_size` (#1579 B6 / F5.6 + #1595 —
///    [`db::get_unembedded_ids_batch_after`]; the pre-fix path
///    materialised the WHOLE backlog in one Vec via
///    [`db::get_unembedded_ids`]) and re-fetches past the cursor
///    until drained.
/// 2. Each pass embeds one `batch_size` chunk. Callers
///    typically resolve this via
///    [`crate::config::AppConfig::resolve_embeddings`] which
///    applies the #1146 universal precedence ladder
///    (CLI > env > config > legacy > compiled default). The
///    [`run_embedding_backfill`] entry-point preserves the legacy
///    env-only resolution for back-compat callers; the
///    [`run_embedding_backfill_with_batch_size`] sibling takes an
///    explicit value so production daemons can honour
///    `[embeddings].backfill_batch` from `config.toml` even when
///    the env var is unset (issue #1260).
/// 3. Per chunk: calls [`Embed::embed_batch`] (the default impl
///    loops internally; a vectorised backend implementation is the
///    follow-up sub-issue), then a single
///    [`db::set_embeddings_batch`] call that wraps every UPDATE in
///    one transaction.
///
/// **Idempotence:** if the first bounded fetch returns an empty vec
/// (the "fully embedded" steady state), the function returns
/// `Ok(0)` without further work — re-running the backfill on a
/// fully-embedded DB is a true no-op.
///
/// **Failure isolation (#1595):** a chunk-level `embed_batch` fault
/// falls back to per-row [`Embed::embed`]; rows that still fail (or
/// whose `title + content` exceeds the client-side
/// [`crate::embeddings::EMBED_MAX_BYTES`] cap) are SKIPPED with a
/// per-row WARN naming the id + reason, and the sweep CONTINUES past
/// them via a keyset cursor ([`db::get_unembedded_ids_batch_after`]).
/// The pre-#1595 loop stopped the whole sweep on the first failing
/// chunk — one over-context-length row meant 0 rows ever backfilled.
/// Skipped rows stay unembedded and are re-attempted on the next sweep
/// invocation. The final stderr summary reports both totals:
/// `backfilled {ok}/{scanned} (skipped {skipped})`.
///
/// # Errors
///
/// Only propagates errors from [`db::get_unembedded_ids_batch_after`]
/// (the bounded scans). Per-chunk embedder + writer faults are logged
/// and counted (NOT propagated), matching the original loop's
/// semantics so a transient embedder fault doesn't block MCP
/// readiness.
pub fn run_embedding_backfill(
    conn: &mut rusqlite::Connection,
    emb: &dyn Embed,
) -> anyhow::Result<usize> {
    // Back-compat entry-point — resolves the batch size from the
    // env-var-only path so existing callers (the embedding-backfill
    // integration test, ops scripts that drive this function
    // directly) keep working when no `AppConfig` is in scope.
    // Production daemons should call
    // `run_embedding_backfill_with_batch_size` with the value from
    // `AppConfig::resolve_embeddings().backfill_batch` so
    // `[embeddings].backfill_batch` in `config.toml` is honoured
    // even when the env var is unset (issue #1260).
    let batch_size = std::env::var(crate::config::ENV_EMBED_BACKFILL_BATCH)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_EMBED_BACKFILL_BATCH_SIZE);
    run_embedding_backfill_with_batch_size(conn, emb, batch_size)
}

/// v0.7.0 issue #1260 — explicit-batch-size variant of
/// [`run_embedding_backfill`]. Honors the canonical #1146 precedence
/// ladder by accepting a pre-resolved batch size from
/// [`crate::config::AppConfig::resolve_embeddings`].
///
/// `batch_size` is the post-resolver value — pass
/// `AppConfig::resolve_embeddings().backfill_batch as usize`. Zero or
/// out-of-band values are coerced up to
/// [`DEFAULT_EMBED_BACKFILL_BATCH_SIZE`] defensively (a zero batch
/// would make the bounded fetch a no-op-forever).
///
/// # Errors
///
/// Same contract as [`run_embedding_backfill`] — only the bounded
/// `get_unembedded_ids_batch` scans can propagate.
pub fn run_embedding_backfill_with_batch_size(
    conn: &mut rusqlite::Connection,
    emb: &dyn Embed,
    batch_size: usize,
) -> anyhow::Result<usize> {
    // Unbounded (no deadline) — the historical contract: drain the whole
    // backlog. The #3329 boot path calls the bounded sibling directly.
    run_embedding_backfill_bounded(conn, emb, batch_size, None).map(|p| p.ok)
}

/// #3329 — progress accounting returned by [`run_embedding_backfill_bounded`].
///
/// `deadline_hit` is `true` when a caller-supplied startup budget cut the sweep
/// short with a backlog still remaining, so the boot path can hand the
/// remainder to a background drain.
#[derive(Debug, Clone, Copy, Default)]
pub struct BackfillProgress {
    /// Rows whose vector was written this sweep.
    pub ok: usize,
    /// Rows skipped (oversize / decrypt-failed / per-row embed failure).
    pub skipped: usize,
    /// Rows scanned (embedded + skipped).
    pub scanned: usize,
    /// `true` when the `deadline` was reached before the backlog drained.
    pub deadline_hit: bool,
}

/// #3329 — deadline-aware core of the boot embedding backfill.
///
/// Identical to [`run_embedding_backfill_with_batch_size`] except that when
/// `deadline` is `Some` and reached, the sweep stops at the NEXT batch boundary
/// (never mid-batch — a started chunk always finishes so a partial write can
/// never corrupt the batch transaction) and returns with
/// [`BackfillProgress::deadline_hit`] set. `deadline = None` reproduces the
/// historical unbounded drain exactly.
///
/// # Errors
///
/// Same contract as [`run_embedding_backfill_with_batch_size`] — only the
/// bounded `get_unembedded_ids_batch_after` scans propagate; per-chunk embedder
/// / writer faults are logged, counted, and skipped past.
pub fn run_embedding_backfill_bounded(
    conn: &mut rusqlite::Connection,
    emb: &dyn Embed,
    batch_size: usize,
    deadline: Option<std::time::Instant>,
) -> anyhow::Result<BackfillProgress> {
    run_embedding_backfill_bounded_amortised(
        conn,
        emb,
        batch_size,
        deadline,
        mcp_embed_skip_amort(),
    )
}

/// #3344 — [`run_embedding_backfill_bounded`] with a caller-owned skip-walk
/// timer. Production uses the module-private MCP OnceLock; tests pass a
/// fresh instance so the walk-count pin cannot flake against a process-global.
pub(crate) fn run_embedding_backfill_bounded_amortised(
    conn: &mut rusqlite::Connection,
    emb: &dyn Embed,
    batch_size: usize,
    deadline: Option<std::time::Instant>,
    amort: &crate::storage::embed_skip::EmbedSkipAmortisation,
) -> anyhow::Result<BackfillProgress> {
    // Defensive: a zero batch would make the bounded fetch below a
    // no-op-forever. The resolver clamps to 1..=10000 by construction
    // (`AppConfig::resolve_embeddings`), but if a future caller passes
    // an unvalidated value we coerce up to the compiled default rather
    // than blowing up.
    let batch_size = if batch_size == 0 {
        DEFAULT_EMBED_BACKFILL_BATCH_SIZE
    } else {
        batch_size
    };

    // #1579 B6 (F5.6) + #1595 — bounded keyset drain loop. Each pass
    // fetches at most `batch_size` rows strictly after the cursor
    // (`db::get_unembedded_ids_batch_after`), so materialisation stays
    // bounded AND the cursor advances past skipped (persistently
    // failing / oversize) rows instead of re-fetching the same head
    // forever. The pre-#1595 head-scan + no-progress break meant one
    // poison row stopped the whole sweep with 0 rows backfilled.
    // Termination is structural: every non-empty fetch strictly
    // advances the cursor.
    let mut ok = 0usize;
    let mut skipped = 0usize;
    let mut scanned = 0usize;
    let mut announced = false;
    let mut deadline_hit = false;
    let mut cursor: Option<String> = None;
    loop {
        // #3329 — startup-budget check at the BATCH BOUNDARY (never mid-chunk,
        // so an in-flight `set_embeddings_batch` transaction always completes).
        // The remainder is handed to a background drain by the boot caller.
        if let Some(deadline) = deadline
            && std::time::Instant::now() >= deadline
        {
            deadline_hit = true;
            break;
        }
        let scan = db::get_unembedded_ids_batch_after_amortised(
            conn,
            cursor.as_deref(),
            batch_size,
            amort,
        )?;
        if scan.raw_last_id.is_none() {
            // Idempotence: the RAW fetch was empty ⇒ end of corpus. v1.0.0
            // #2336 (FBL-24): breaking on the RESOLVED chunk instead made a
            // whole batch of undecryptable envelopes read as end-of-corpus,
            // silently starving every row after the poison window. On the
            // first pass no log line is emitted so re-runs on a
            // steady-state DB stay silent.
            break;
        }
        if !announced {
            eprintln!("ai-memory: backfilling unembedded memories (batch_size={batch_size})...");
            announced = true;
        }
        scanned += scan.rows.len() + scan.decrypt_skipped;
        // #2336 — advance from the RAW cursor so decrypt-skipped rows are
        // stepped past (never re-fetched, never able to pin the head), and
        // count them as skips instead of silently omitting them.
        cursor = scan.raw_last_id.clone();
        if scan.decrypt_skipped > 0 {
            eprintln!(
                "ai-memory: backfill skipped {} encrypted row(s) whose envelope failed \
                 to decrypt (#1779/#2336)",
                scan.decrypt_skipped
            );
            skipped += scan.decrypt_skipped;
        }
        let chunk = scan.rows;
        if chunk.is_empty() {
            // Whole batch decrypt-skipped: keep scanning past the poison
            // window (the cursor advanced above, so termination holds).
            continue;
        }

        let embedded = embed_rows_with_fallback(emb, &chunk);
        for (id, reason) in &embedded.skipped {
            eprintln!("ai-memory: backfill skipped row {id}: {reason} (#1595)");
        }
        skipped += embedded.skipped.len();
        if embedded.entries.is_empty() {
            continue;
        }

        // #2167 — stamp the live embedder's space on every backfilled vector.
        let space = emb.space_fingerprint();
        match db::set_embeddings_batch(conn, &embedded.entries, &space) {
            Ok(n) => ok += n,
            Err(e) => {
                // #1595 — a chunk-level write fault (e.g. one row
                // tripping the G4 namespace-dim invariant) falls back
                // to per-row writes so the rest of the chunk still
                // lands; rows that still fail are skipped with a WARN.
                eprintln!(
                    "ai-memory: set_embeddings_batch failed for chunk of {} rows: {e} \
                     — falling back to per-row writes (#1595)",
                    embedded.entries.len()
                );
                for (id, v) in &embedded.entries {
                    match db::set_embedding(conn, id, v, &space) {
                        Ok(()) => ok += 1,
                        Err(e) => {
                            eprintln!("ai-memory: backfill skipped row {id}: {e} (#1595)");
                            skipped += 1;
                        }
                    }
                }
            }
        }
    }

    if scanned > 0 {
        eprintln!("ai-memory: backfilled {ok}/{scanned} (skipped {skipped})");
    }
    Ok(BackfillProgress {
        ok,
        skipped,
        scanned,
        deadline_hit,
    })
}

/// #1595 — vectors-plus-skips outcome of embedding one fetched chunk.
/// Shared by the boot backfill sweep and the `ai-memory reembed` CLI
/// so their resilience semantics cannot drift.
pub(crate) struct EmbeddedRows {
    /// `(id, vector)` pairs ready for a batched write.
    pub(crate) entries: Vec<(String, Vec<f32>)>,
    /// `(id, reason)` pairs for rows that could not be embedded this
    /// pass (oversize input or per-row embedder failure).
    pub(crate) skipped: Vec<(String, String)>,
}

/// #1595 — embed a chunk of `(id, title, content)` rows with per-row
/// failure isolation:
///
/// 1. Rows whose canonical document text
///    ([`crate::embeddings::embedding_document`]) exceeds
///    [`crate::embeddings::EMBED_MAX_BYTES`] are skipped CLIENT-SIDE
///    (same guard + reason text as `embed_with_status` on the store
///    path) — they are never sent to the backend at all.
/// 2. The remaining rows go through one [`Embed::embed_batch`] call.
/// 3. On a chunk-level fault (error OR a vector-count misalignment),
///    fall back to per-row [`Embed::embed`]; rows that still fail are
///    reported in `skipped` with the embedder's error as the reason.
///
/// Pure with respect to the DB — callers own the write (checked
/// `set_embeddings_batch` for backfill, replace-semantics
/// `set_embeddings_batch_reembed` for the #1598 migration sweep) and
/// the WARN emission, so the helper stays unit-testable without I/O.
pub(crate) fn embed_rows_with_fallback(
    emb: &dyn Embed,
    rows: &[(String, String, String)],
) -> EmbeddedRows {
    let mut skipped: Vec<(String, String)> = Vec::new();
    // (id, document text) pairs that pass the client-side size guard.
    let mut candidates: Vec<(&str, String)> = Vec::with_capacity(rows.len());
    for (id, title, content) in rows {
        let text = crate::embeddings::embedding_document(title, content);
        if let Some(reason) = crate::embeddings::oversize_embed_reason(text.len()) {
            skipped.push((id.clone(), reason));
        } else {
            candidates.push((id.as_str(), text));
        }
    }

    let text_refs: Vec<&str> = candidates.iter().map(|(_, t)| t.as_str()).collect();
    let mut entries: Vec<(String, Vec<f32>)> = Vec::with_capacity(candidates.len());
    let batch = if text_refs.is_empty() {
        Ok(Vec::new())
    } else {
        emb.embed_batch(&text_refs)
    };
    match batch {
        // The happy path requires the embedder contract (one vector
        // per input) to hold; a misaligned result would pair ids with
        // the wrong vectors and silently corrupt semantic recall.
        Ok(vectors) if vectors.len() == candidates.len() => {
            entries.extend(
                candidates
                    .iter()
                    .zip(vectors)
                    .map(|((id, _), v)| ((*id).to_string(), v)),
            );
        }
        batch_fault => {
            match &batch_fault {
                Ok(vectors) => eprintln!(
                    "ai-memory: embed_batch returned {} vectors for {} inputs — \
                     falling back to per-row embeds for this chunk (#1595)",
                    vectors.len(),
                    candidates.len()
                ),
                Err(e) => eprintln!(
                    "ai-memory: embed_batch failed for chunk of {} rows: {e} — \
                     falling back to per-row embeds (#1595)",
                    candidates.len()
                ),
            }
            for (id, text) in &candidates {
                match emb.embed(text) {
                    Ok(v) => entries.push(((*id).to_string(), v)),
                    Err(e) => skipped.push(((*id).to_string(), format!("{e:#}"))),
                }
            }
        }
    }

    EmbeddedRows { entries, skipped }
}

#[cfg(test)]
#[path = "backfill_tests.rs"]
mod backfill_resilience_1595_tests;
