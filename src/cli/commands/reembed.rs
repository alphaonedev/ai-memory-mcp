// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 #1598 — `ai-memory reembed` CLI subcommand.
//!
//! The operator-facing vector-space migration tool for the API-wired
//! embeddings train: re-embeds EVERY live memory (optionally
//! namespace-filtered) with the currently-resolved embedding backend +
//! model, REPLACING each stored vector. Unlike the boot backfill
//! (which only fills `embedding IS NULL` rows), `reembed` rewrites
//! rows that already carry vectors — it is the tool that moves a
//! corpus from one model/dim to another (e.g. local MiniLM 384-dim →
//! an OpenAI-compatible API model at 768/1536-dim).
//!
//! ## Resolution contract
//!
//! The embedder is resolved through the SAME path as daemon/MCP boot:
//! [`crate::config::AppConfig::resolve_embeddings`] + the inference-egress
//! admission funnel ([`crate::egress::admit_inference_target`], #4122) +
//! [`crate::embeddings::Embedder::from_resolved_pinned`], with the tier
//! model gated exactly like [`crate::daemon_runtime::build_embedder`] (API
//! backends bypass the local model picker; the tier preset only gates
//! whether embeddings are enabled at all). A keyword-only tier errors
//! out with a clear message ([`EXIT_NO_EMBEDDER`]); an embed endpoint the
//! `AI_MEMORY_INFERENCE_EGRESS` posture refuses exits with
//! [`EXIT_EMBEDDER_INIT_FAILED`] after an audited refusal and BEFORE any
//! client exists, so no memory content leaves the host.
//!
//! ## Failure isolation
//!
//! Per-chunk embedding routes through the shared #1595 primitive
//! ([`crate::mcp::embed_rows_with_fallback`]): a chunk-level
//! `embed_batch` fault falls back to per-row embeds; rows that still
//! fail (or exceed the client-side
//! [`crate::embeddings::EMBED_MAX_BYTES`] cap) are skipped with a WARN
//! naming the row id + reason and KEEP their previous vector. Writes
//! go through [`crate::db::set_embeddings_batch_reembed`], the
//! replace-semantics writer that legitimately bypasses the G4
//! namespace-dim invariant mid-migration (the H7 recall read-guards
//! skip dim-mismatched vectors during the transition).

use std::path::Path;

use anyhow::Result;
use clap::Args;
use serde_json::json;

use crate::cli::CliOutput;
use crate::config::AppConfig;
use crate::db;
use crate::embeddings::Embed;

/// Exit code when no embedding-capable tier/backend is configured
/// (503-equivalent — the embedding surface is unreachable by config).
pub const EXIT_NO_EMBEDDER: i32 = 2;

/// Exit code when an embedder is configured but its construction
/// failed (502-equivalent — dead endpoint, bad key, unknown dim), or was
/// REFUSED by the inference-egress posture before construction (#4122:
/// no client, no egress — the same "no embedder could be built" outcome).
pub const EXIT_EMBEDDER_INIT_FAILED: i32 = 3;

/// #2167 §7 — exit code when `reembed --stamp-only` REFUSES because the
/// embedded NULL-space dim census does not match the active dim (a mixed-dim
/// population cannot be safely attested to one space; fail-closed).
pub const EXIT_STAMP_REFUSED: i32 = 4;

/// v1.0.0 #2607 — exit code when the sweep RAN but did not achieve full
/// coverage of its scan target: rows were skipped, and/or the corpus still
/// holds unembedded rows when the sweep finished.
///
/// The effect is VALID but PARTIAL — the #2490 exit-3 precedent — which is a
/// different outcome from both success and a crash. Pre-#2607 both exited
/// `0`: a measured run left 1,155 of 7,855 rows (14.7%) unembedded at the
/// DEFAULT batch size and still reported success, so an operator who ran the
/// documented vector-space migration once ended up with an 85%-embedded
/// corpus and no signal anywhere that the rest was keyword-only. The boot
/// census cannot flag it either, because those rows carry NULL embeddings
/// rather than a foreign space.
///
/// A `--max-rows` run is NOT partial: its scan target IS the budget, and
/// consuming the budget is the documented success condition for a
/// fleet-orchestrated chunked sweep. Skips still report partial in that mode,
/// because a skipped row is a row the sweep looked at and could not embed.
pub const EXIT_PARTIAL_COVERAGE: i32 = 5;

/// CLI args for `ai-memory reembed`.
#[derive(Args, Debug, Clone)]
pub struct ReembedArgs {
    /// Restrict the sweep to one namespace (default: every namespace).
    #[arg(long)]
    pub namespace: Option<String>,

    /// Print the migration plan ({total_rows, rows_with_embeddings,
    /// rows_missing_embeddings, target_model, target_dim, backend})
    /// and exit 0 without writing anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Rows per embed/write batch. Overrides the resolved
    /// `[embeddings].backfill_batch` / AI_MEMORY_EMBED_BACKFILL_BATCH
    /// value; 0 falls through to the resolved value.
    #[arg(long)]
    pub batch: Option<usize>,

    /// Emit machine-readable JSON (the plan on --dry-run, the
    /// {total, reembedded, skipped, model, dim, duration_ms} summary
    /// on a live run) instead of the human-readable lines.
    #[arg(long)]
    pub json: bool,

    /// #2167 §7 — ATTEST that the embedded rows are already the active
    /// model, stamping `embedding_space = <active_fp>` WITHOUT re-embedding.
    /// REFUSES (writes nothing, exits 4) unless the full dim census of
    /// embedded NULL-space rows matches the active dim. The strict-mode /
    /// [G2]-blocked operator's explicit unattested→attested path.
    #[arg(long)]
    pub stamp_only: bool,

    /// #2167 §7 — only re-embed rows NOT already in the active space
    /// (`embedding_space IS DISTINCT FROM <target>`): the incremental heal /
    /// resume-after-interruption sweep. Default OFF (a full-corpus re-derive
    /// from text is the guaranteed-correct path).
    #[arg(long)]
    pub skip_current_space: bool,

    /// #2167 §7 — inter-batch sleep in milliseconds (rate-limit / pacing
    /// primitive for fleet-orchestrated chunked runs). Default 0.
    #[arg(long)]
    pub sleep_ms: Option<u64>,

    /// #2167 §7 — stop after re-embedding (or scanning) this many rows
    /// (fleet chunked-run primitive). Default: unlimited.
    #[arg(long)]
    pub max_rows: Option<usize>,

    /// v1.0.0 #2607 — RATCHET: tolerate up to this many rows that the sweep
    /// could not embed before reporting [`EXIT_PARTIAL_COVERAGE`]. An
    /// operator ATTESTATION that a known population of the corpus is
    /// genuinely un-embeddable (true poison rows), so a corpus with a stable
    /// poison set is not forever-red in CI while a GROWING one still trips
    /// the gate.
    ///
    /// Surfacing is unconditional: the summary prints the real `skipped` and
    /// `rows still unembedded` counts whether or not the ratchet absorbs
    /// them, so the ratchet suppresses the EXIT CODE, never the evidence.
    /// Default 0 — strict, and the ratchet must be asked for explicitly.
    #[arg(long, default_value_t = 0)]
    pub expect_skipped: u64,
}

/// Dry-run migration plan — what the sweep WOULD touch plus the
/// resolved target vector space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReembedPlan {
    pub(crate) total_rows: u64,
    pub(crate) rows_with_embeddings: u64,
    pub(crate) rows_missing_embeddings: u64,
    pub(crate) target_model: String,
    pub(crate) target_dim: usize,
    pub(crate) backend: String,
}

/// Live-run totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ReembedOutcome {
    /// Rows scanned (the namespace-filtered live corpus).
    pub(crate) total: usize,
    /// Rows whose vector was written this run.
    pub(crate) reembedded: usize,
    /// Rows skipped (oversize input or per-row embed failure); they
    /// keep their previous vector (or stay unembedded).
    pub(crate) skipped: usize,
}

/// Build the dry-run plan for the (optionally namespace-filtered)
/// corpus against the resolved target model/dim/backend.
///
/// # Errors
///
/// Bubbles the underlying SQLite error from the coverage counts.
pub(crate) fn build_plan(
    conn: &rusqlite::Connection,
    namespace: Option<&str>,
    target_model: &str,
    target_dim: usize,
    backend: &str,
) -> Result<ReembedPlan> {
    let (total_rows, rows_with_embeddings) = db::embedding_coverage(conn, namespace)?;
    Ok(ReembedPlan {
        total_rows,
        rows_with_embeddings,
        rows_missing_embeddings: total_rows.saturating_sub(rows_with_embeddings),
        target_model: target_model.to_string(),
        target_dim,
        backend: backend.to_string(),
    })
}

/// v1.0.0 #2607 — did the sweep achieve FULL coverage of its scan target?
///
/// `still_unembedded` is read back FROM STORAGE after the sweep, not taken
/// from the loop's own counters: the loop can only report what it saw, and
/// the whole defect was a sub-batch failure that left rows it never wrote
/// while its bookkeeping looked clean.
///
/// A `--max-rows` run that consumed its budget stopped ON PURPOSE — its scan
/// target IS the budget (the fleet chunked-run primitive), so a corpus
/// remainder is the expected state, not an incomplete migration. A SKIP is
/// partial in every mode: it is a row the sweep looked at and could not
/// embed.
///
/// `expect_skipped` is the operator's `--expect-skipped` RATCHET: an explicit
/// attestation that up to that many rows are genuinely un-embeddable, so a
/// corpus with a STABLE poison set is not forever-red while a GROWING one
/// still trips the gate. It absorbs an equal allowance on each of the two
/// independent shortfalls (skips, and rows left unembedded), because a poison
/// row is normally BOTH. It suppresses only the exit code — the caller prints
/// the real counts either way.
pub(crate) fn coverage_is_partial(
    outcome: &ReembedOutcome,
    still_unembedded: u64,
    max_rows: Option<usize>,
    expect_skipped: u64,
) -> bool {
    let budget_consumed = max_rows.is_some_and(|cap| outcome.total >= cap);
    // usize -> u64 is lossless on every supported target; saturate rather
    // than wrap on a hypothetical 128-bit usize (PERF-07).
    let skipped = u64::try_from(outcome.skipped).unwrap_or(u64::MAX);
    let unexplained_skips = skipped.saturating_sub(expect_skipped);
    let unexplained_remainder = if budget_consumed {
        0
    } else {
        still_unembedded.saturating_sub(expect_skipped)
    };
    unexplained_skips > 0 || unexplained_remainder > 0
}

/// `--batch` precedence: an explicit positive flag wins; 0 / absent
/// falls through to the resolved `backfill_batch`; a degenerate 0
/// from BOTH sources is coerced to the compiled default so the keyset
/// scan can never become a no-op-forever `LIMIT 0`.
pub(crate) fn resolve_batch_size(batch_flag: Option<usize>, resolved_default: usize) -> usize {
    batch_flag
        .filter(|&n| n > 0)
        .or(Some(resolved_default).filter(|&n| n > 0))
        .unwrap_or(crate::mcp::DEFAULT_EMBED_BACKFILL_BATCH_SIZE)
}

/// The full-corpus replace sweep. Scans live memories in `id`-keyset
/// batches ([`db::get_memory_texts_batch`]), embeds each chunk with
/// per-row failure isolation ([`crate::mcp::embed_rows_with_fallback`],
/// Document role — `Embed::embed` applies the document task prefix
/// where the model requires one), and REPLACES the stored vectors via
/// [`db::set_embeddings_batch_reembed`]. Skip WARNs go to `out.stderr`
/// (one line per row + the totals in the summary the caller prints).
///
/// # Errors
///
/// Bubbles SQLite scan/write errors and stderr I/O errors. Per-row
/// embed failures do NOT propagate — they are counted as skips.
pub(crate) fn run_reembed_live(
    conn: &mut rusqlite::Connection,
    emb: &dyn Embed,
    namespace: Option<&str>,
    batch_size: usize,
    pacing: ReembedPacing,
    out: &mut CliOutput<'_>,
) -> Result<ReembedOutcome> {
    let mut outcome = ReembedOutcome::default();
    let mut cursor: Option<String> = None;
    // #2167 S7 — --skip-current-space threads the TARGET space into the scan
    // so an already-migrated prefix is skipped (resume / incremental heal).
    let target_fp = emb.space_fingerprint();
    let exclude_space = pacing.skip_current_space.then_some(target_fp.as_str());
    loop {
        // #2167 S7 --max-rows: shrink the final batch so the scan stops on the
        // exact row budget (fleet chunked-run pacing primitive).
        let remaining = pacing.max_rows.map_or(batch_size, |cap| {
            cap.saturating_sub(outcome.total).min(batch_size)
        });
        if remaining == 0 {
            break;
        }
        let scan = db::get_memory_texts_batch(
            conn,
            namespace,
            cursor.as_deref(),
            remaining,
            exclude_space,
        )?;
        if scan.raw_last_id.is_none() {
            // v1.0.0 #2336 (FBL-24): break only when the RAW fetch was
            // empty — an all-decrypt-skipped batch must keep scanning past
            // the poison window instead of reporting early success.
            break;
        }
        outcome.total += scan.rows.len() + scan.decrypt_skipped;
        cursor = scan.raw_last_id.clone();
        if scan.decrypt_skipped > 0 {
            writeln!(
                out.stderr,
                "reembed: skipped {} encrypted row(s) whose envelope failed to decrypt \
                 (previous vectors kept, #1779/#2336)",
                scan.decrypt_skipped
            )?;
            outcome.skipped += scan.decrypt_skipped;
        }
        let chunk = scan.rows;
        if chunk.is_empty() {
            // Whole batch decrypt-skipped: pace + continue (cursor advanced).
            if pacing.sleep_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(pacing.sleep_ms));
            }
            continue;
        }

        let embedded = crate::mcp::embed_rows_with_fallback(emb, &chunk);
        for (id, reason) in &embedded.skipped {
            writeln!(
                out.stderr,
                "reembed: skipped row {id}: {reason} (previous vector kept, #1598)"
            )?;
        }
        outcome.skipped += embedded.skipped.len();
        if !embedded.entries.is_empty() {
            // #2167 — RE-STAMP every replaced vector with the reembed TARGET space.
            outcome.reembedded +=
                db::set_embeddings_batch_reembed(conn, &embedded.entries, &target_fp)?;
        }
        // #2167 S7 --sleep-ms: pace between batches (thundering-herd guard for
        // fleet-orchestrated sweeps). Sync CLI context → std sleep.
        if pacing.sleep_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(pacing.sleep_ms));
        }
    }
    Ok(outcome)
}

/// #2167 §7 — the rate-limit / pacing / resume knobs threaded into
/// [`run_reembed_live`] (fleet-orchestration primitives, #2169).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ReembedPacing {
    /// Inter-batch sleep (ms); 0 = no sleep.
    pub(crate) sleep_ms: u64,
    /// Stop after this many scanned rows; `None` = unlimited.
    pub(crate) max_rows: Option<usize>,
    /// Skip rows already in the target space (resume / incremental heal).
    pub(crate) skip_current_space: bool,
}

/// `ai-memory reembed` dispatch entry. Resolves the embedder through
/// the boot ladder, prints the loud pre-flight dim disclosure, then
/// either prints the plan (`--dry-run`) or runs the replace sweep.
///
/// Exit-code contract (mirrors `ai-memory expand`):
/// - `0` — success (plan printed, or sweep completed with FULL coverage of
///   its scan target).
/// - [`EXIT_NO_EMBEDDER`] (`2`) — keyword-only tier, no embedding
///   model configured.
/// - [`EXIT_EMBEDDER_INIT_FAILED`] (`3`) — embedder construction
///   failed (dead endpoint, bad key, unknown dim).
/// - [`EXIT_STAMP_REFUSED`] (`4`) — `--stamp-only` refused a mixed-dim
///   NULL-space population.
/// - [`EXIT_PARTIAL_COVERAGE`] (`5`) — v1.0.0 #2607: the sweep ran and
///   WROTE, but coverage is incomplete (rows skipped, and/or rows still
///   unembedded when it finished). The summary always names both numbers,
///   and `rows_still_unembedded` is read back FROM STORAGE after the sweep
///   rather than inferred from the loop's own bookkeeping.
///
/// # Errors
///
/// Propagates DB open/scan/write failures and stdout/stderr I/O
/// errors. Embedder-configuration outcomes map to exit codes.
pub async fn cmd_reembed(
    db_path: &Path,
    args: &ReembedArgs,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // v1.0.0 #2572 — REFUSE on a Postgres store BEFORE building the embedder, so
    // a pg deployment fails fast rather than paying HF-Hub/candle construction
    // for a re-embed write that cannot land in the served store. This is the
    // FIRST side-effecting step (the read-then-write `build_plan`/`set_embeddings`
    // sequence follows the open at line ~353). See `refuse_pg_store`.
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "reembed", out)?;
    let db_path = db_path.as_path();
    let feature_tier = app_config.effective_tier(None);
    let tier_config = feature_tier.config();
    let resolved = app_config.resolve_embeddings();

    // v1.0.0 #2972 — consume the SINGLE shared resolver
    // (`daemon_runtime::resolve_boot_embedder_model`) that
    // `daemon_runtime::build_embedder` uses, instead of a local COPY of its
    // two-branch rule. `reembed` REPLACES every vector in the corpus, so if
    // its copy ever drifted from the daemon's, the sweep would rewrite the
    // whole corpus into a space the daemon refuses to score (#2167 gate) —
    // the #322 drift class, applied to the one verb that rewrites everything.
    let boot_model = crate::daemon_runtime::resolve_boot_embedder_model(&tier_config, app_config);
    // #2972 — FAIL CLOSED on a silently-substituted model.
    //
    // The reporter's case: `[embeddings] backend = "ollama", model =
    // "unlisted-embedder:4b"`. `doctor` echoes the CONFIGURED model, but the
    // resolver cannot construct that id, so it falls back to the tier preset
    // (`all-MiniLM-L6-v2`, 384-dim) with only a `tracing::warn!` — which a
    // CLI one-shot renders nowhere. `reembed` then REPLACED every stored
    // vector with MiniLM vectors under a NEW space fingerprint. The memory
    // TEXT is never at risk (vectors are derived + regenerable), but a
    // corpus-wide rewrite under a model the operator did not ask for is not
    // something to do silently. Refuse and say exactly what happened; the
    // daemon keeps its warn-and-degrade boot posture (refusing to BOOT on an
    // unsupported model id would be a strictly worse failure mode).
    if let Some(raw) = boot_model.unhonoured_config_model.as_deref() {
        writeln!(
            out.stderr,
            "reembed: REFUSED — the configured embedding model {raw:?} (backend={}) is not \
             constructible by this binary, so the resolver would silently substitute the \
             tier preset and REPLACE every stored vector under that substitute's space \
             (#2972). Supported model ids for a local/ollama backend: \
             nomic-embed-text-v1.5, all-MiniLM-L6-v2. Either set a supported \
             `[embeddings].model`, or use an API backend (whose model id is wired \
             verbatim). No vector was written.",
            resolved.backend,
        )?;
        return Ok(EXIT_EMBEDDER_INIT_FAILED);
    }
    let Some(tier_model) = boot_model.model else {
        writeln!(
            out.stderr,
            "reembed: tier '{}' is keyword-only (no embedding model) — reembed \
             requires an embedding-capable tier (set `tier = \"semantic\"` or \
             above in config.toml, or configure [embeddings] / \
             AI_MEMORY_EMBED_* for an API backend)",
            feature_tier.as_str()
        )?;
        return Ok(EXIT_NO_EMBEDDER);
    };

    // #4122 — the SAME inference-egress admission funnel as the MCP stdio
    // init (`src/mcp/mod.rs`) and `daemon_runtime::build_embedder`
    // (#1963 / #3822 / #3933): an EGRESSING embed lane (every API backend,
    // plus the ollama+Nomic lane) is admitted under
    // AI_MEMORY_INFERENCE_EGRESS BEFORE any client exists. `reembed` is the
    // most content-heavy egress the product performs (every memory in
    // scope), so a refusal must send NOTHING: audit it (#1991, against the
    // operator-resolved db_path), name the posture, exit non-zero. On
    // admission the embedder is built PINNED (`internal-only`
    // resolve-then-pin). The local in-process candle embedder never
    // egresses and is not gated.
    let egress_pin = if crate::config::embed_lane_egresses(&resolved.backend, Some(tier_model)) {
        use crate::egress::{EgressClass, InferenceEgressMode, admit_inference_target};
        let mode = InferenceEgressMode::resolve();
        match admit_inference_target(mode, EgressClass::InferenceEmbedding, &resolved.url) {
            Ok(pin) => pin,
            // `admit_inference_target` only ever errs with a `Refuse`; an
            // `Allow` in the error arm is a contract break. `refusal_of`
            // normalises it to a refusal, so it fails CLOSED (no client, no
            // egress) AND is audited exactly like a posture refusal.
            Err(decision) => {
                let (class, target, reason) = crate::egress::refusal_of(
                    decision,
                    EgressClass::InferenceEmbedding,
                    &resolved.url,
                );
                crate::storage::egress_audit::refuse_inference_egress_audited(
                    db_path, class, &target, &reason,
                );
                writeln!(
                    out.stderr,
                    "reembed: REFUSED — inference-plane egress refused for the embed endpoint \
                     (backend={}, target={}, {}={}); {reason}. No memory content was sent \
                     and no vector was written (#4122). Point [embeddings] at an endpoint \
                     the posture admits, or set {} to a posture that admits this one.",
                    resolved.backend,
                    crate::url_display::url_origin(&target),
                    crate::egress::ENV_INFERENCE_EGRESS,
                    mode.as_str(),
                    crate::egress::ENV_INFERENCE_EGRESS,
                )?;
                return Ok(EXIT_EMBEDDER_INIT_FAILED);
            }
        }
    } else {
        None
    };

    // Same spawn_blocking discipline as `build_embedder`: HF-Hub +
    // candle construction spin their own runtime internally.
    let resolved_for_build = resolved.clone();
    let built = tokio::task::spawn_blocking(move || {
        crate::embeddings::Embedder::from_resolved_pinned(
            &resolved_for_build,
            Some(tier_model),
            egress_pin.as_ref(),
        )
    })
    .await?;
    let embedder = match built {
        Ok(Some(emb)) => emb,
        // Unreachable with `Some(tier_model)` threaded above; kept
        // explicit so the keyword-tier contract of `from_resolved`
        // stays loud (#1598).
        Ok(None) => {
            writeln!(
                out.stderr,
                "reembed: resolver returned no embedder for tier '{}'",
                feature_tier.as_str()
            )?;
            return Ok(EXIT_NO_EMBEDDER);
        }
        Err(e) => {
            writeln!(
                out.stderr,
                "reembed: embedder init failed (backend={}, model={}, url={}, \
                 source={}): {e:#}",
                resolved.backend,
                resolved.model,
                // #4122 — origin only: a base URL may carry userinfo.
                crate::url_display::url_origin(&resolved.url),
                resolved.source.as_str(),
            )?;
            return Ok(EXIT_EMBEDDER_INIT_FAILED);
        }
    };

    let mut conn = db::open(db_path)?;
    let ns = args.namespace.as_deref();
    let target_model = embedder.model_description();
    let target_dim = embedder.dim();
    let plan = build_plan(&conn, ns, &target_model, target_dim, &resolved.backend)?;

    // Loud pre-flight: this run changes the corpus's vector space.
    let stored_dims = db::distinct_embedding_dims(&conn, ns)?;
    writeln!(
        out.stderr,
        "reembed: PRE-FLIGHT — stored embedding dims: {stored_dims:?}; target: \
         {target_dim}-dim ({target_model}); every scanned row's vector will be \
         REPLACED (vector-space migration, #1598)"
    )?;
    if stored_dims.iter().any(|&d| d != target_dim) {
        writeln!(
            out.stderr,
            "reembed: NOTE — stored dims {stored_dims:?} differ from target \
             {target_dim}; recall dim-guards skip mismatched vectors until the \
             sweep completes"
        )?;
    }

    // #2167 §7 — --stamp-only: ATTEST (no re-embed). Fail-closed on a
    // mixed-dim NULL-space population. Takes precedence over the re-embed
    // sweep and its --dry-run.
    if args.stamp_only {
        let active_fp = embedder.space_fingerprint();
        let report = db::stamp_embedding_space_attested(&conn, ns, &active_fp, target_dim)?;
        if !report.refused_dims.is_empty() {
            writeln!(
                out.stderr,
                "reembed --stamp-only: REFUSED — embedded NULL-space rows carry dims \
                 {:?} that differ from the active dim {target_dim}; a mixed-dim NULL \
                 population cannot be attested to one space. Re-embed instead \
                 (`ai-memory reembed`).",
                report.refused_dims
            )?;
            return Ok(EXIT_STAMP_REFUSED);
        }
        tracing::warn!(
            active_space = %active_fp,
            stamped = report.stamped,
            "reembed --stamp-only: ATTESTED {} NULL-space row(s) as the active space \
             WITHOUT re-embedding (operator attestation)",
            report.stamped
        );
        if args.json {
            writeln!(
                out.stdout,
                "{}",
                serde_json::to_string(&json!({
                    "stamped": report.stamped,
                    "active_space": active_fp,
                    "target_dim": target_dim,
                }))?
            )?;
        } else {
            writeln!(
                out.stdout,
                "reembed --stamp-only: stamped {} NULL-space row(s) as '{active_fp}' \
                 (no re-embed)",
                report.stamped
            )?;
        }
        return Ok(0);
    }

    if args.dry_run {
        if args.json {
            writeln!(
                out.stdout,
                "{}",
                serde_json::to_string(&json!({
                    "total_rows": plan.total_rows,
                    "rows_with_embeddings": plan.rows_with_embeddings,
                    "rows_missing_embeddings": plan.rows_missing_embeddings,
                    "target_model": plan.target_model,
                    "target_dim": plan.target_dim,
                    "backend": plan.backend,
                }))?
            )?;
        } else {
            writeln!(
                out.stdout,
                "reembed plan: total_rows={} rows_with_embeddings={} \
                 rows_missing_embeddings={} target_model='{}' target_dim={} \
                 backend={} (dry-run: nothing written)",
                plan.total_rows,
                plan.rows_with_embeddings,
                plan.rows_missing_embeddings,
                plan.target_model,
                plan.target_dim,
                plan.backend,
            )?;
        }
        return Ok(0);
    }

    let batch_size = resolve_batch_size(args.batch, resolved.backfill_batch as usize);
    let pacing = ReembedPacing {
        sleep_ms: args.sleep_ms.unwrap_or(0),
        max_rows: args.max_rows,
        skip_current_space: args.skip_current_space,
    };
    let started = std::time::Instant::now();
    let outcome = run_reembed_live(&mut conn, &embedder, ns, batch_size, pacing, out)?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    // v1.0.0 #2607 — POST-SWEEP VERIFICATION. Coverage is asserted against
    // STORAGE, not inferred from the loop's own counters: the loop can only
    // report what it saw, and the whole defect was that a sub-batch failure
    // left rows it never wrote while its own bookkeeping looked clean.
    let (post_total, post_embedded) = db::embedding_coverage(&conn, ns)?;
    let still_unembedded = post_total.saturating_sub(post_embedded);
    let partial = coverage_is_partial(
        &outcome,
        still_unembedded,
        args.max_rows,
        args.expect_skipped,
    );

    if args.json {
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string(&json!({
                "total": outcome.total,
                "reembedded": outcome.reembedded,
                "skipped": outcome.skipped,
                "rows_still_unembedded": still_unembedded,
                "expect_skipped": args.expect_skipped,
                "complete": !partial,
                "model": target_model,
                "dim": target_dim,
                "duration_ms": duration_ms,
            }))?
        )?;
    } else {
        writeln!(
            out.stdout,
            "reembed: {}/{} re-embedded, {} skipped (model {target_model}, \
             {target_dim}-dim, {duration_ms} ms)",
            outcome.reembedded, outcome.total, outcome.skipped,
        )?;
        writeln!(
            out.stdout,
            "reembed: rows still unembedded: {still_unembedded} (read back from storage \
             after the sweep)"
        )?;
    }
    if partial {
        writeln!(
            out.stderr,
            "reembed: INCOMPLETE — {} row(s) skipped and {still_unembedded} row(s) still \
             unembedded after the sweep; the corpus is only PARTIALLY migrated and the \
             remainder is keyword-only. Re-run (a smaller --batch often clears rows a \
             provider refused in a large request) and check the per-row skip WARNs above. \
             If a known population is genuinely un-embeddable, attest it with \
             --expect-skipped <N> (currently {}). Exiting {EXIT_PARTIAL_COVERAGE} (#2607).",
            outcome.skipped, args.expect_skipped
        )?;
        return Ok(EXIT_PARTIAL_COVERAGE);
    }
    Ok(0)
}

#[cfg(test)]
mod reembed_tests;
