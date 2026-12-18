// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Tracing filter construction and log-sink classification.

use crate::config::LoggingConfig;

/// v1.0.0 #3685 / #3674 — sqlx event targets that can render a CREDENTIAL,
/// capped at `error` in every filter this module builds. Applied AFTER
/// `RUST_LOG`, so an operator's `RUST_LOG=debug` (or an explicit entry for the
/// same target) cannot re-open them: for a secret-bearing sink, fail-closed
/// beats verbosity (T3).
///
/// - `sqlx_postgres::options::pgpass` — `warn!(line = whole_line, "Malformed
///   line in pgpass file")` renders a whole `~/.pgpass` / `$PGPASSFILE` line,
///   password included, whenever the store URL carries no password. sqlx
///   reads that file itself, so the DSN screen cannot reach it; a filter is
///   the only control available for a log line and a file that are both
///   outside our code.
/// - `sqlx_postgres::options::parse` — the unrecognised-parameter `warn!` that
///   renders key AND value. `crate::store::postgres::dsn` removes those
///   parameters before sqlx parses a DSN; this floor is the defence in depth
///   for any future path that bypasses the screen.
pub const SQLX_SECRET_BEARING_TARGET_FLOOR: &[&str] = &[
    "sqlx_postgres::options::pgpass=error",
    "sqlx_postgres::options::parse=error",
];

/// A filter ready to install, plus every directive that could not be used.
///
/// The rejects are returned rather than logged: no subscriber exists yet
/// when the filter is built, so a `tracing::warn!` at that point would be
/// swallowed — the silent-degradation shape this codebase treats as a
/// defect. Callers emit them after installing their subscriber.
pub(crate) struct BuiltLogFilter {
    pub(crate) filter: tracing_subscriber::EnvFilter,
    pub(crate) rejected: Vec<String>,
}

/// Build the filter a production subscriber installs: `base_level` first,
/// then `extra_directives`, then each `RUST_LOG` directive LAST so the
/// operator wins for the target it names. PURE — no environment read, no
/// global install, no I/O — so the layering rules and the #3650 census
/// are asserted deterministically without the fragile process-global
/// install path (the #1711 lesson).
///
/// An unparseable piece is skipped with a recorded reject (never fatal:
/// a bad directive costs verbosity, not the boot). Empty pieces are
/// ignored silently so `RUST_LOG=""` and trailing commas stay warn-free.
pub(crate) fn build_log_filter(
    base_level: &str,
    extra_directives: &[&str],
    rust_log: Option<&str>,
) -> BuiltLogFilter {
    let mut filter = tracing_subscriber::EnvFilter::try_new(base_level).unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::try_new("info").expect("`info` is a valid filter")
    });
    let mut rejected: Vec<String> = Vec::new();
    let rust_log_pieces = rust_log
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|piece| !piece.is_empty());
    for directive in extra_directives
        .iter()
        .map(|directive| directive.trim())
        .filter(|directive| !directive.is_empty())
        .chain(rust_log_pieces)
    {
        match directive.parse() {
            Ok(directive) => filter = filter.add_directive(directive),
            Err(err) => rejected.push(format!("{directive:?} ({err})")),
        }
    }
    // #3685 — LAST, so no operator directive for the same target can
    // override it (a later same-target directive replaces an earlier one).
    for floor in SQLX_SECRET_BEARING_TARGET_FLOOR {
        filter = filter.add_directive(
            floor
                .parse()
                .expect("SQLX_SECRET_BEARING_TARGET_FLOOR entries are valid directives"),
        );
    }
    BuiltLogFilter { filter, rejected }
}

/// Report directives [`build_log_filter`] could not use. Call only after a
/// subscriber is installed, otherwise the warnings go nowhere. Never fatal.
pub(super) fn warn_rejected_directives(rejected: Vec<String>) {
    for reject in rejected {
        tracing::warn!(target: "logging", "ignoring unparseable log directive {reject}");
    }
}

/// Build the `EnvFilter` for `level`, falling back to `info` on a
/// malformed directive. PURE — no global subscriber install, no I/O —
/// so the level-parse fallback can be asserted deterministically
/// without going through the fragile process-global install path that
/// made the #1711 `init_file_logging_*` fallback tests flaky under
/// parallel `cargo test` (the install path was incidental to what
/// those tests actually verify: that a garbage directive degrades to
/// `info` instead of erroring).
pub(crate) fn level_filter_or_info_fallback(level: &str) -> tracing_subscriber::EnvFilter {
    build_log_filter(level, &[], None).filter
}

/// One-shot detection of a configured-but-unrecognized log sink value
/// (env `AI_MEMORY_LOG_SINK` or `[logging].sink`), so a typo like
/// `sink = "stout"` doesn't silently route to the file sink. Returns the
/// offending raw value (env wins over the section, matching
/// [`crate::config::resolve_log_sink`]). PURE — reads env but installs no
/// subscriber — so the WARN trigger can be asserted deterministically
/// without the fragile global-install path (the #1711 lesson).
pub(crate) fn unrecognized_sink_value(cfg: &LoggingConfig) -> Option<String> {
    let raw = std::env::var(crate::config::ENV_LOG_SINK)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| cfg.sink.clone().filter(|s| !s.trim().is_empty()));
    classify_unrecognized_sink(raw.as_deref())
}

/// Pure core of [`unrecognized_sink_value`]: given the already-resolved raw
/// sink string (env-or-section), return it iff it is non-empty AND not a
/// recognized [`crate::config::LogSink`]. Split out so the WARN trigger is
/// unit-testable without reading the process environment (no cross-module
/// `AI_MEMORY_LOG_SINK` env race).
pub(super) fn classify_unrecognized_sink(raw: Option<&str>) -> Option<String> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    if crate::config::LogSink::from_str_opt(raw).is_none() {
        Some(raw.to_string())
    } else {
        None
    }
}
