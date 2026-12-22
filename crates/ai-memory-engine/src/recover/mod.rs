// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory recover-previous-session` — fail-safe recovery of agent
//! context from host-written transcript files.
//!
//! Closes the substrate failure mode documented in issue
//! [#1388](https://github.com/alphaonedev/ai-memory-mcp/issues/1388):
//! when an AI agent session terminates ungracefully (SIGKILL, tmux
//! lockup, host crash) between conversation turns, any decisions /
//! plans / agreed scope from those turns are lost because the agent
//! is `memory_store`-volunteer mode. The transcript file Claude
//! Code / Codex CLI / Gemini CLI writes per-turn to disk SURVIVES
//! the kill, but ai-memory has no bridge to that durable artifact —
//! until this module.
//!
//! The recovery surface is a CLI subcommand
//! (`ai-memory recover-previous-session`) for SessionStart-hook
//! integration, which calls into [`recover_from_transcript`], the
//! canonical handler. There is no MCP-tool counterpart — no
//! `memory_recover_previous_session` tool was ever implemented or
//! registered (corrected per Grok W1A4-01); in-session recovery
//! goes through `memory_recall` / `memory_session_start` instead.
//!
//! See issue [#1389](https://github.com/alphaonedev/ai-memory-mcp/issues/1389)
//! for the full design + acceptance criteria; see CLAUDE.md
//! §"Auto-capture" for operator-facing documentation.

// v1.0.0 #1961 (R23/R7) — power-loss durability self-test + fault injection.
pub mod durability;
// v1.0.0 #3152 — test-only in-transaction fault point + crash-child helpers.
#[cfg(any(test, feature = "test-support"))]
pub mod in_tx_fault;
pub mod nag;
pub mod parsers;
mod report;
pub mod transcript_paths;
// v1.0.0 #1978 — L3 substrate watcher: std-only poll-based filesystem
// capture daemon feeding this module's `recover_from_transcript` pipeline.
pub mod watcher;
// v1.0.0 #3587 U2 — line-file watch source (`--host file:<path>`).
pub mod line_file;

use std::path::{Path, PathBuf};

use rusqlite::OptionalExtension;

pub use line_file::{FILE_HOST_KIND, SWARM_LINE_TAGS, WatchSource};
pub use report::{RecoverReport, RecoverTimer};
pub use transcript_paths::{HostKind, resolve_transcript};

/// Tag stamped on every memory L2-recovered from a host transcript
/// (see [`recover_from_transcript`]). The #1393 curator
/// transcript-classify pass scans for this tag to find recovered
/// `Observation` memories that are candidates for LLM reclassification.
/// SSOT for the literal so the recover write-site and the curator scan
/// filter can never drift.
pub const RECOVERED_FROM_TRANSCRIPT_TAG: &str = "recovered-from-transcript";

/// Default cap on transcript lines atomised per recovery run. Bounds
/// the gap-path work so a 1000-turn transcript can't blow the
/// SessionStart-hook latency budget; the remainder is counted under
/// `RecoverReport.lines_skipped_limit`. Used by
/// [`RecoverOpts::for_session_start_hook`]; the CLI / MCP surfaces
/// override via their `--limit` wire field.
pub const DEFAULT_RECOVER_LIMIT: usize = 100;

/// Cap on `RecoverReport.memories_created` IDs retained in `--quiet`
/// mode. Bounds the JSON payload so SessionStart-hook log capture
/// stays small regardless of how many memories a gap recovery wrote;
/// the full set is still persisted to the DB, only the echoed-ID list
/// is truncated.
pub const QUIET_MEMORY_ID_PREVIEW_CAP: usize = 10;

/// Per-call recovery options. Both surfaces (CLI + MCP) build one
/// of these from their respective Args / Request shapes and pass
/// it into [`recover_from_transcript`].
#[derive(Debug, Clone)]
pub struct RecoverOpts {
    /// Which host's transcript format + path-resolver arm to use.
    pub host: HostKind,
    /// Explicit transcript path; when `None`, the resolver walks
    /// the per-host candidate set and picks the most-recent.
    pub transcript_override: Option<PathBuf>,
    /// Filter to lines whose timestamp is at or after this RFC3339
    /// instant. When `None`, recovery starts from the
    /// most-recent-`memory_store` watermark for this agent_id.
    pub since_iso: Option<String>,
    /// Namespace to land recovered memories in. When `None`,
    /// defaults to the agent's resolved default namespace per
    /// `AppConfig`.
    pub namespace: Option<String>,
    /// Maximum number of transcript lines to atomise this run.
    /// Excess lines are skipped + counted under
    /// `lines_skipped_limit`. Defaults to [`DEFAULT_RECOVER_LIMIT`].
    pub limit: usize,
    /// When `true`, parse the transcript and emit the report but
    /// write nothing to the DB. Used by `--dry-run` for operator
    /// inspection.
    pub dry_run: bool,
    /// When `true`, drop every memory_id from `memories_created`
    /// except the first [`QUIET_MEMORY_ID_PREVIEW_CAP`]; bounds the
    /// JSON payload for SessionStart-hook log capture.
    pub quiet: bool,
    /// agent_id to attribute recovered memories to. Resolved from
    /// the calling surface (CLI flag / MCP CallerContext / config).
    pub agent_id: String,
    /// When `true`, skip the step-2 watermark fast-path
    /// short-circuit and always parse the transcript. The L2
    /// SessionStart-hook / MCP surfaces leave this `false` — the
    /// `mtime ≤ MAX(created_at)` short-circuit is their whole
    /// <100 ms latency optimisation. The L3 poll watcher
    /// ([`watcher::poll_once`]) sets it `true`: the watcher has
    /// ALREADY made its own `(mtime, len)` change decision before
    /// calling recovery, so the watermark short-circuit is
    /// redundant there — and, worse, actively harmful when a
    /// prior tick capped out on `--limit` (`pending_drain`) and a
    /// later same-agent wall-clock write advanced `MAX(created_at)`
    /// past the now-static file's mtime: the fast-path would then
    /// report `lines_skipped_limit = 0`, the caller would clear
    /// `pending_drain`, and the un-drained tail would be SILENTLY
    /// lost (issue #2126, re-opening the exact #2117 loss the
    /// `pending_drain` carry-forward was meant to close). Bypassing
    /// the watermark makes recovery actually parse — respecting
    /// `limit` and reporting the true `lines_skipped_limit` — so
    /// the tail drains across ticks and dedup keeps every re-parse
    /// idempotent. Defaults to `false`.
    pub bypass_fast_path: bool,
}

impl RecoverOpts {
    /// Sensible defaults for SessionStart-hook integration.
    /// Callers override `agent_id` (required) and any other field
    /// that diverges from the hook-friendly defaults.
    #[must_use]
    pub fn for_session_start_hook(host: HostKind, agent_id: String) -> Self {
        Self {
            host,
            transcript_override: None,
            since_iso: None,
            namespace: None,
            limit: DEFAULT_RECOVER_LIMIT,
            dry_run: false,
            quiet: true,
            agent_id,
            bypass_fast_path: false,
        }
    }
}

/// Canonical recovery handler. Both the CLI subcommand and the MCP
/// tool dispatch into this function with a `RecoverOpts` they
/// constructed from their respective wire shapes. The function
/// returns a populated [`RecoverReport`] which both surfaces then
/// serialize through their respective output paths.
///
/// **Performance contract** (see #1389 comment 4565477566):
///
/// - Common case (no gap): <100 ms p95 (fast-path short-circuit).
/// - Gap case, 100 turns: <1 s p95 (raw observation INSERTs, no LLM call).
/// - Gap case, 1000 turns: <5 s p95 with the default
///   [`DEFAULT_RECOVER_LIMIT`] bounding the work; remainder logged
///   under `lines_skipped_limit`.
///
/// **Failure semantics**: never panics on a parse error; surfaces
/// errors via `RecoverReport.errors` and continues. SessionStart-hook
/// integration depends on this — a transcript-parse exception MUST
/// NOT wedge the operator's session boot.
///
/// # Errors
///
/// Returns an error ONLY when the underlying DB connection cannot
/// be established (treating "no transcript found" as a benign empty
/// report, not an error). The callers' `--quiet` path catches even
/// the DB-open error and downgrades to a stderr WARN + exit 0.
///
/// # Panics
///
/// Does not panic.
pub fn recover_from_transcript(
    db_path: &Path,
    opts: &RecoverOpts,
) -> Result<RecoverReport, RecoverError> {
    use parsers::TranscriptParser;
    use parsers::claude_code_jsonl::ClaudeCodeJsonlParser;

    let mut timer = RecoverTimer::new();
    let schema_version = crate::storage::migrations::current_schema_version();
    let mut report = RecoverReport::new(opts.host, schema_version);

    // The DB-open path is the ONLY hard failure: every later error is
    // surfaced via `report.errors` so a SessionStart-hook chain can't
    // be wedged by a bad transcript line.
    let conn = crate::storage::open(db_path).map_err(|e| RecoverError::DbOpen(e.to_string()))?;

    // Step 1 — resolve the transcript. An explicit `--transcript`
    // override bypasses the resolver; otherwise walk the per-host
    // candidate set for the current working directory.
    let path = match opts.transcript_override.clone() {
        Some(p) => Some(p),
        None => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            match resolve_transcript(opts.host, &cwd) {
                Ok(p) => p,
                Err(e) => {
                    report.errors.push(format!("path resolve failed: {e}"));
                    None
                }
            }
        }
    };
    let Some(path) = path else {
        // No transcript located — a benign steady state (fresh box, or
        // no agent has written a transcript for this cwd).
        report.elapsed_ms_resolve_path = timer.phase_lap();
        report.elapsed_ms = timer.overall_ms();
        return Ok(report);
    };
    report.transcript_path = Some(path.clone());

    let mtime = std::fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok());
    report.elapsed_ms_resolve_path = timer.phase_lap();

    // Step 2 — fast-path short-circuit. The watermark is the most
    // recent `created_at` across ALL of this agent's memories (normal
    // L1 stores included). When the transcript has not been modified
    // since the agent last wrote a memory there is nothing to recover,
    // so we skip the parse + write phases entirely.
    // v0.7.0 R5.F5.3 (#1419) — route through the indexed VIRTUAL
    // `agent_id_idx` column added in the v14 migration
    // (`src/storage/migrations.rs:1174-1209`). The previous query
    // used `json_extract(metadata, '$.agent_id') = ?1` which SQLite
    // cannot index — degenerating to a full table scan on populated
    // DBs (100k+ rows → blows the L2 fast-path <100 ms budget pinned
    // by #1394). The VIRTUAL column has identical extraction
    // semantics (CASE WHEN json_valid(metadata) THEN
    // json_extract(metadata, '$.agent_id') ELSE NULL END) so this
    // is a pure plan rewrite — same rows return, only the access
    // path changes from SCAN to SEARCH via `idx_memories_agent_id`.
    let watermark: Option<String> = conn
        .query_row(
            "SELECT MAX(created_at) FROM memories WHERE agent_id_idx = ?1",
            rusqlite::params![&opts.agent_id],
            |row| row.get::<_, Option<String>>(0),
        )
        .unwrap_or(None);
    report.elapsed_ms_dedup_query = timer.phase_lap();

    // The L3 poll watcher opts out of the watermark short-circuit
    // (`bypass_fast_path`): it owns change-detection via its own
    // `(mtime, len)` diff, so the watermark is redundant there and
    // would silently strand a `pending_drain` tail once a same-agent
    // wall-clock write pushed `MAX(created_at)` past the static file's
    // mtime (issue #2126). See [`RecoverOpts::bypass_fast_path`].
    if !opts.bypass_fast_path {
        if let (Some(mtime), Some(watermark_iso)) = (mtime, watermark.as_deref()) {
            if let Ok(watermark_dt) = chrono::DateTime::parse_from_rfc3339(watermark_iso) {
                let mtime_dt: chrono::DateTime<chrono::Utc> = mtime.into();
                if mtime_dt <= watermark_dt.with_timezone(&chrono::Utc) {
                    report.fast_path_hit = true;
                    report.elapsed_ms = timer.overall_ms();
                    return Ok(report);
                }
            }
        }
    }

    // Step 3 — gap-path. The `transcript_line_dedup` table is the sole
    // idempotency mechanism (each already-recovered line is skipped by
    // its sha256 in step 4), so the parse is NOT pre-filtered by the
    // memory watermark. Deriving `since` from the watermark would be
    // unsound: recovered memories are stamped with their conversational
    // turn timestamp (not wall-clock), and any normal L1 `memory_store`
    // advances `MAX(created_at)` to wall-clock-now — either could push
    // the watermark past an un-recovered gap turn and silently drop it.
    // Only an explicit operator `--since` narrows the parse window.
    let since = opts.since_iso.clone();
    let turns = match ClaudeCodeJsonlParser.parse(&path, since.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            report.errors.push(format!("parse failed: {e}"));
            report.elapsed_ms = timer.overall_ms();
            return Ok(report);
        }
    };
    report.lines_total = u32::try_from(turns.len()).unwrap_or(u32::MAX);
    report.elapsed_ms_parse = timer.phase_lap();

    // Step 4 — per-turn dedup + write. Each new turn becomes one
    // observation memory + one `transcript_line_dedup` row, written
    // atomically under BEGIN IMMEDIATE (mirroring the L4 storage tx in
    // `src/mcp/tools/capture_turn.rs::handle_capture_turn`).
    let namespace = opts
        .namespace
        .clone()
        // v0.7.0 F-E4 fix (#1436): route through DEFAULT_NAMESPACE
        // SSOT at src/lib.rs:266 instead of the bare literal.
        .unwrap_or_else(|| crate::DEFAULT_NAMESPACE.to_string());
    let host_kind = opts.host.as_str().to_string();

    for turn in turns {
        if usize::try_from(report.lines_atomised).unwrap_or(usize::MAX) >= opts.limit {
            report.lines_skipped_limit += 1;
            continue;
        }

        let Ok(raw_sha_bytes) = hex::decode(&turn.line_sha256_hex) else {
            report.errors.push(format!(
                "skipping turn with malformed sha256: {}",
                turn.line_sha256_hex
            ));
            continue;
        };

        // #1573 — dedup key. The canonical key is
        // `(host_session_id, host_turn_index)` when the host format
        // provides both (parity with the L4 `memory_capture_turn`
        // idempotency contract); otherwise the NORMALIZED-content
        // hash, which is invariant under host re-serialization
        // (whitespace, JSON key order). Pre-#1573 the key was the
        // raw-line sha256 only, so the same turn re-serialized by a
        // host upgrade re-atomised into a duplicate memory. The
        // raw-line hash is still probed so rows written by pre-#1573
        // recoveries keep deduping across the upgrade.
        let sha_bytes =
            hex::decode(turn.normalized_sha256_hex()).unwrap_or_else(|_| raw_sha_bytes.clone());
        let already = find_existing_dedup(&conn, &turn, &raw_sha_bytes, &sha_bytes);
        if already.is_some() {
            report.lines_skipped_dedup += 1;
            continue;
        }

        if opts.dry_run {
            // Inspection mode: count the would-be write, persist nothing.
            report.lines_atomised += 1;
            continue;
        }

        match write_recovered_turn(
            &conn, &turn, &sha_bytes, &namespace, &host_kind, &path, opts,
        ) {
            Ok(memory_id) => {
                report.lines_atomised += 1;
                report.memories_created.push(memory_id);
            }
            Err(e) => report.errors.push(e),
        }
    }

    // Bound the JSON payload for SessionStart-hook log capture.
    if opts.quiet && report.memories_created.len() > QUIET_MEMORY_ID_PREVIEW_CAP {
        report
            .memories_created
            .truncate(QUIET_MEMORY_ID_PREVIEW_CAP);
    }

    report.elapsed_ms_writes = timer.phase_lap();
    report.elapsed_ms = timer.overall_ms();
    Ok(report)
}

/// #1693 — postgres-capable L2 transcript recovery. The SAL-routed sibling of
/// [`recover_from_transcript`]: resolves + parses the host transcript the same
/// way, but runs the watermark fast-path and the per-turn idempotent write
/// through the [`crate::store::MemoryStore`] trait
/// ([`agent_max_created_at`](crate::store::MemoryStoreBatchEmbed::agent_max_created_at)
/// + [`recover_turn_idempotent`](crate::store::MemoryStoreBatchEmbed::recover_turn_idempotent)),
/// so a postgres-backed daemon rehydrates from host transcripts identically to
/// the sqlite path — closing the L2 backend-parity gap (#1693). Same graceful
/// failure semantics: only store resolution would be a hard error; every later
/// failure folds into `report.errors`.
#[cfg(feature = "sal")]
pub async fn recover_from_transcript_store(
    store: &dyn crate::store::MemoryStore,
    opts: &RecoverOpts,
) -> Result<RecoverReport, RecoverError> {
    use parsers::TranscriptParser;
    use parsers::claude_code_jsonl::ClaudeCodeJsonlParser;

    let mut timer = RecoverTimer::new();
    let schema_version = crate::storage::migrations::current_schema_version();
    let mut report = RecoverReport::new(opts.host, schema_version);
    // #2121 — the L2 recovery walker is a SUBSTRATE re-store (it reads host
    // transcripts off the LOCAL disk under the operator's own uid; env #95:
    // never lose a recovered turn), so it runs under the authenticated
    // internal principal (`bypass_visibility`) — the same posture as the
    // direct-sqlite path, which passes `substrate_authored = true` — so the
    // SAL `recover_turn_idempotent` stamps the substrate why_trace and both
    // backends behave identically under AI_MEMORY_REQUIRE_WHY_TRACE=1. This
    // is a background/CLI-only entry (`recover-previous-session` + session
    // boot), never a tenant-facing handler. C8 allowlist:
    // `scripts/qc-codegraph-allowlists/for-admin-bypass.txt`.
    let ctx = crate::store::CallerContext::for_admin(&opts.agent_id);

    // Step 1 — resolve the transcript (identical to the sqlite path).
    let path = match opts.transcript_override.clone() {
        Some(p) => Some(p),
        None => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            match resolve_transcript(opts.host, &cwd) {
                Ok(p) => p,
                Err(e) => {
                    report.errors.push(format!("path resolve failed: {e}"));
                    None
                }
            }
        }
    };
    let Some(path) = path else {
        report.elapsed_ms_resolve_path = timer.phase_lap();
        report.elapsed_ms = timer.overall_ms();
        return Ok(report);
    };
    report.transcript_path = Some(path.clone());
    let mtime = std::fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok());
    report.elapsed_ms_resolve_path = timer.phase_lap();

    // Step 2 — watermark fast-path via the store (the SAL twin of the sqlite
    // `MAX(created_at) WHERE agent_id_idx` query).
    // #3182 — DELIBERATE best-effort discard, now that the adapters propagate
    // a substrate fault instead of answering `None`. The watermark is a pure
    // fast-path OPTIMISATION: losing it costs a re-parse of the transcript,
    // and every per-turn write below is idempotent (`recover_turn_idempotent`
    // dual-dedups), so degrading to "no watermark" can only do redundant work
    // — never lose or duplicate a turn. Failing the whole recovery because the
    // optimisation's read faulted would be strictly worse. The fault is
    // recorded on the report so it is not silent.
    let watermark = match store.agent_max_created_at(&opts.agent_id).await {
        Ok(w) => w,
        Err(e) => {
            report
                .errors
                .push(format!("watermark read failed (re-parsing in full): {e}"));
            None
        }
    };
    report.elapsed_ms_dedup_query = timer.phase_lap();
    // #2130 — mirror the sqlite twin's `bypass_fast_path` gate (recover_from_transcript,
    // the #2126 fix): the L3 poll watcher opts out of the watermark short-circuit because
    // it owns change-detection via its own `(mtime, len)` diff, so the watermark is
    // redundant there and would silently strand a `pending_drain` tail once a same-agent
    // wall-clock write pushed `MAX(created_at)` past the static file's mtime. Without this
    // guard the SAL/pg twin still fast-path-skips under `bypass_fast_path = true`, re-opening
    // the #2126 tail-loss on the postgres path (cross-backend parity). See
    // [`RecoverOpts::bypass_fast_path`].
    if !opts.bypass_fast_path {
        if let (Some(mtime), Some(w)) = (mtime, watermark.as_deref()) {
            if let Ok(wdt) = chrono::DateTime::parse_from_rfc3339(w) {
                let mtime_dt: chrono::DateTime<chrono::Utc> = mtime.into();
                if mtime_dt <= wdt.with_timezone(&chrono::Utc) {
                    report.fast_path_hit = true;
                    report.elapsed_ms = timer.overall_ms();
                    return Ok(report);
                }
            }
        }
    }

    // Step 3 — parse.
    let since = opts.since_iso.clone();
    let turns = match ClaudeCodeJsonlParser.parse(&path, since.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            report.errors.push(format!("parse failed: {e}"));
            report.elapsed_ms = timer.overall_ms();
            return Ok(report);
        }
    };
    report.lines_total = u32::try_from(turns.len()).unwrap_or(u32::MAX);
    report.elapsed_ms_parse = timer.phase_lap();

    // Step 4 — per-turn idempotent write through the trait. The trait method
    // performs the dual dedup internally, so `dedup_hit` drives the skip
    // accounting (no separate pre-probe needed).
    let namespace = opts
        .namespace
        .clone()
        .unwrap_or_else(|| crate::DEFAULT_NAMESPACE.to_string());
    let host_kind = opts.host.as_str().to_string();

    for turn in turns {
        if usize::try_from(report.lines_atomised).unwrap_or(usize::MAX) >= opts.limit {
            report.lines_skipped_limit += 1;
            continue;
        }
        let sha_bytes = hex::decode(turn.normalized_sha256_hex())
            .or_else(|_| hex::decode(&turn.line_sha256_hex))
            .unwrap_or_default();
        if sha_bytes.is_empty() {
            report.errors.push(format!(
                "skipping turn with malformed sha256: {}",
                turn.line_sha256_hex
            ));
            continue;
        }
        if opts.dry_run {
            report.lines_atomised += 1;
            continue;
        }
        let write =
            prepare_recover_turn_write(&turn, &sha_bytes, &namespace, &host_kind, &path, opts);
        match store.recover_turn_idempotent(&ctx, &write).await {
            Ok(res) if res.dedup_hit => report.lines_skipped_dedup += 1,
            Ok(res) => {
                report.lines_atomised += 1;
                report.memories_created.push(res.memory_id);
            }
            Err(e) => report
                .errors
                .push(format!("recover_turn_idempotent failed: {e}")),
        }
    }
    if opts.quiet && report.memories_created.len() > QUIET_MEMORY_ID_PREVIEW_CAP {
        report
            .memories_created
            .truncate(QUIET_MEMORY_ID_PREVIEW_CAP);
    }
    report.elapsed_ms_writes = timer.phase_lap();
    report.elapsed_ms = timer.overall_ms();
    Ok(report)
}

/// Stable wire string for a parsed turn's role. Delegates to the
/// [`parsers::TurnRole::as_str`] SSOT shared with the #1573
/// normalized dedup hash.
fn role_label(role: parsers::TurnRole) -> &'static str {
    role.as_str()
}

/// #1573 — probe `transcript_line_dedup` for an existing capture of
/// this turn. Checks, in order:
///
/// 1. `(host_session_id, host_turn_index)` — the canonical key when
///    the host format provides both; also bridges to rows the L4
///    `memory_capture_turn` path wrote for the same turn.
/// 2. `sha256 IN (normalized, raw-line)` — the normalized-content
///    hash this version writes, plus the raw-line hash pre-#1573
///    recoveries wrote, so an upgrade never re-atomises
///    already-recovered turns.
fn find_existing_dedup(
    conn: &rusqlite::Connection,
    turn: &parsers::ParsedTurn,
    raw_sha: &[u8],
    norm_sha: &[u8],
) -> Option<String> {
    if let (Some(sid), Some(tix)) = (turn.host_session_id.as_deref(), turn.host_turn_index) {
        let hit: Option<String> = conn
            .query_row(
                "SELECT memory_id FROM transcript_line_dedup \
                 WHERE host_session_id = ?1 AND host_turn_index = ?2",
                rusqlite::params![sid, tix],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or(None);
        if hit.is_some() {
            return hit;
        }
    }
    conn.query_row(
        "SELECT memory_id FROM transcript_line_dedup WHERE sha256 IN (?1, ?2)",
        rusqlite::params![norm_sha, raw_sha],
        |row| row.get(0),
    )
    .optional()
    .unwrap_or(None)
}

/// #1693 — build the backend-agnostic [`crate::models::RecoverTurnWrite`] for
/// one recovered transcript turn: the L2 `observation` memory + its dual dedup
/// shas + host/session identity. Pure (no DB); shared by the sqlite sync
/// [`write_recovered_turn`] and the postgres-capable async
/// [`recover_from_transcript_store`] so the per-turn memory shape lives in
/// exactly one place across both backends.
fn prepare_recover_turn_write(
    turn: &parsers::ParsedTurn,
    sha_bytes: &[u8],
    namespace: &str,
    host_kind: &str,
    transcript_path: &Path,
    opts: &RecoverOpts,
) -> crate::models::RecoverTurnWrite {
    use crate::models::{Memory, MemoryKind, Tier};

    let role = role_label(turn.role);
    let now_iso = chrono::Utc::now().to_rfc3339();

    // Prefer the turn's text; fall back to a tool-call summary so a
    // tool_use-only turn still produces a non-empty observation.
    let content = if turn.content_text.trim().is_empty() {
        let briefs: Vec<String> = turn
            .tool_calls
            .iter()
            .map(|tc| format!("{}: {}", tc.tool, tc.brief))
            .collect();
        format!("[tool calls] {}", briefs.join("; "))
    } else {
        turn.content_text.clone()
    };

    // The line sha256 makes the title unique per transcript line.
    // `storage::insert` upserts on `(title, namespace)` and the dedup
    // table guarantees one memory per line, so the only "same-title"
    // case is a true re-recovery of the same line.
    let title = format!(
        "L2 recovered {role} turn {} @ {}",
        turn.line_sha256_hex, turn.timestamp_iso
    );

    let mut tags = vec![
        "captured-via-l2".to_string(),
        RECOVERED_FROM_TRANSCRIPT_TAG.to_string(),
        format!("host:{host_kind}"),
        format!("role:{role}"),
    ];
    tags.push(match turn.role {
        parsers::TurnRole::User => "operator-directive".to_string(),
        parsers::TurnRole::Assistant => "agent-response".to_string(),
        _ => "transcript-line".to_string(),
    });

    // User-role turns (operator directives) are the highest-value
    // recovery target per the #1388 failure mode; bias their priority.
    let priority = if turn.role == parsers::TurnRole::User {
        6
    } else {
        5
    };

    let metadata = serde_json::json!({
        "agent_id": opts.agent_id,
        "host_kind": host_kind,
        "transcript_path": transcript_path.display().to_string(),
        "line_sha256": turn.line_sha256_hex,
        "role": role,
        "capture_layer": "L2",
        "tool_calls": turn.tool_calls,
    });

    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: namespace.to_string(),
        title,
        content,
        tags,
        priority,
        confidence: 1.0,
        source: "recover".to_string(),
        metadata,
        // Use the turn's own timestamp so the recovered memory's
        // timeline matches the original conversation.
        created_at: turn.timestamp_iso.clone(),
        updated_at: now_iso.clone(),
        last_accessed_at: Some(now_iso),
        memory_kind: MemoryKind::Observation,
        ..Memory::default()
    };

    crate::models::RecoverTurnWrite {
        memory: mem,
        // `normalized_sha256` is `sha_bytes` (the #1573 normalized-content
        // hash the caller computed); the raw-line hash is recovered from the
        // turn for the dual-key dedup probe.
        normalized_sha256: sha_bytes.to_vec(),
        raw_sha256: hex::decode(&turn.line_sha256_hex).unwrap_or_else(|_| sha_bytes.to_vec()),
        host_kind: host_kind.to_string(),
        transcript_path: transcript_path.display().to_string(),
        host_session_id: turn.host_session_id.clone(),
        host_turn_index: turn.host_turn_index,
        recovered_at_ms: chrono::Utc::now().timestamp_millis(),
    }
}

/// Write one recovered transcript turn as an `observation` memory plus its
/// `transcript_line_dedup` row. #1693 — routes through the
/// [`crate::storage::recover_turn_idempotent`] SSOT (the same logic
/// `SqliteStore`'s SAL trait method delegates to, and the postgres adapter
/// mirrors), so the dedup-probe + atomic memory+dedup transaction lives in
/// exactly one place. On any failure the transaction rolls back so an
/// orphaned memory can never exist without its dedup row.
fn write_recovered_turn(
    conn: &rusqlite::Connection,
    turn: &parsers::ParsedTurn,
    sha_bytes: &[u8],
    namespace: &str,
    host_kind: &str,
    transcript_path: &Path,
    opts: &RecoverOpts,
) -> Result<String, String> {
    let write =
        prepare_recover_turn_write(turn, sha_bytes, namespace, host_kind, transcript_path, opts);
    // #2121 — the in-process L2 recovery walker is a genuine SUBSTRATE
    // re-store (reads host transcripts off the LOCAL disk; env #95: never
    // lose a recovered turn), so it claims the substrate-authored why_trace
    // stamp. Tenant-context writes reach `recover_turn_idempotent` only via
    // the SAL trait, which keys on `ctx.bypass_visibility`.
    crate::storage::recover_turn_idempotent(conn, &write, true).map(|r| r.memory_id)
}

/// Errors that escape [`recover_from_transcript`]. Most failure
/// modes are surfaced under `RecoverReport.errors` rather than
/// returned — see the function's "Failure semantics" docstring.
/// This enum carries only failures that can't be made graceful
/// (e.g., the DB-open path failed before any report could be built).
#[derive(Debug)]
pub enum RecoverError {
    /// DB connection could not be established.
    DbOpen(String),
    /// Invalid `RecoverOpts` (e.g., conflicting `--since` + explicit
    /// timestamps in `--transcript`).
    InvalidOpts(String),
}

impl std::fmt::Display for RecoverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DbOpen(msg) => write!(f, "recover: db open failed: {msg}"),
            Self::InvalidOpts(msg) => write!(f, "recover: invalid opts: {msg}"),
        }
    }
}

impl std::error::Error for RecoverError {}

#[cfg(test)]
mod mod_tests;
