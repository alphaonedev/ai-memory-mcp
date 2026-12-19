// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Log filtering, enumeration, cat, zstd compression, and purge helpers for `ai-memory logs`.

use super::types::{Filters, PurgeArgs, parse_ts};
use crate::cli::CliOutput;
use crate::config::AppConfig;
use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, TimeZone, Utc};
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};

pub(super) fn line_matches(line: &str, filters: &Filters) -> bool {
    if let Some(level) = &filters.level
        && !line
            .to_ascii_uppercase()
            .contains(&level.to_ascii_uppercase())
    {
        return false;
    }
    if let Some(ns) = &filters.namespace
        && !line.to_ascii_lowercase().contains(&ns.to_ascii_lowercase())
    {
        return false;
    }
    if let Some(actor) = &filters.actor
        && !line
            .to_ascii_lowercase()
            .contains(&actor.to_ascii_lowercase())
    {
        return false;
    }
    if let Some(action) = &filters.action
        && !line
            .to_ascii_lowercase()
            .contains(&action.to_ascii_lowercase())
    {
        return false;
    }
    if filters.since.is_some() || filters.until.is_some() {
        // Best-effort: scan the line for an RFC3339 prefix or a
        // `"timestamp":"…"` JSON field.
        let ts = extract_timestamp(line);
        if let Some(ts) = ts {
            if let Some(since) = filters.since
                && ts < since
            {
                return false;
            }
            if let Some(until) = filters.until
                && ts > until
            {
                return false;
            }
        }
    }
    true
}

pub(super) fn extract_timestamp(line: &str) -> Option<DateTime<Utc>> {
    // Try a leading RFC3339 token.
    if let Some(stop) = line.find(' ') {
        let head = &line[..stop];
        if let Ok(dt) = DateTime::parse_from_rfc3339(head) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    // JSON form.
    if let Some(idx) = line.find("\"timestamp\":\"") {
        let rest = &line[idx + 13..];
        if let Some(end) = rest.find('"') {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&rest[..end]) {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }
    None
}

/// Enumerate every `ai-memory.log*` file in `dir`, sorted by name
/// (which sorts by date because the rolling appender's suffix is
/// `YYYY-MM-DD[-HH[-MM]]`).
pub(super) fn enumerate_log_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = list_log_candidates(dir)?;
    files.retain(|p| p.is_file());
    Ok(files)
}

/// Every `ai-memory.log*` NAME in `dir`, sorted, with no stat of the entries.
/// The follow loop uses this so the file type is decided once, by `fstat` on
/// the opened handle (`open_followed`), never by a path stat taken before the
/// open (#8221).
pub(super) fn list_log_candidates(dir: &Path) -> Result<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| crate::errors::msg::reading(dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        // decision: filter on the directory entry's own type (no stat and no
        // open of the entry) over listing every name, because a directory,
        // FIFO or socket sorting last would otherwise shadow the real newest
        // log and stop both the switch and the truncation check (#8222).
        // A symlink is kept: the opened handle's `fstat` decides it.
        let listable = entry
            .file_type()
            .is_ok_and(|t| t.is_file() || t.is_symlink());
        if listable
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains("ai-memory") && !n.ends_with(".zst"))
        {
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

pub(super) fn run_cat(dir: &Path, filters: &Filters, out: &mut CliOutput<'_>) -> Result<()> {
    for f in enumerate_log_files(dir)? {
        emit_file(&f, filters, out)?;
    }
    Ok(())
}

pub(super) fn emit_file(path: &Path, filters: &Filters, out: &mut CliOutput<'_>) -> Result<()> {
    let f = fs::File::open(path).with_context(|| crate::errors::msg::opening(path.display()))?;
    for line in BufReader::new(f).lines() {
        let line = line?;
        if !line_matches(&line, filters) {
            continue;
        }
        emit_line(&line, filters, out)?;
    }
    Ok(())
}

pub(super) fn emit_line(line: &str, filters: &Filters, out: &mut CliOutput<'_>) -> Result<()> {
    if filters.format_json {
        // If the line is already JSON pass through; otherwise wrap
        // it so downstream `jq` always sees an object.
        if line.trim_start().starts_with('{') {
            writeln!(out.stdout, "{line}")?;
        } else {
            let v = serde_json::json!({ "line": line });
            writeln!(out.stdout, "{}", serde_json::to_string(&v)?)?;
        }
    } else {
        writeln!(out.stdout, "{line}")?;
    }
    Ok(())
}

/// Convert a file's mtime into a `DateTime<Utc>`, degrading to `None`
/// for anything that can't round-trip cleanly instead of panicking.
///
/// #1916 — `run_archive` and `run_purge` both walk a directory of
/// operator/filesystem-influenced files and treat a bad/missing mtime
/// as "skip this one file", not "abort the whole command" — every
/// step up to (and including) this one is deliberately fallible-safe.
/// The previous inline chain called `.unwrap()` on `timestamp_opt`,
/// which returns `LocalResult::None` (panicking on `.unwrap()`) for a
/// timestamp outside chrono's representable range, and cast
/// `d.as_secs(): u64` to `i64` with `as`, which silently wraps to a
/// negative number for a `u64` beyond `i64::MAX`. A single log/archive
/// file with a corrupted, absurd, or maliciously-set mtime (e.g. via
/// `touch -d`) turned best-effort retention/pruning into a hard
/// process panic. `i64::try_from` + `LocalResult::single()` fold both
/// failure modes into the same graceful `None` every earlier step
/// already produces on its own failure.
pub(super) fn mtime_to_datetime(t: std::time::SystemTime) -> Option<DateTime<Utc>> {
    let secs = t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    seconds_since_epoch_to_datetime(secs)
}

/// Pure `u64` seconds-since-epoch → `DateTime<Utc>` conversion, split
/// out of [`mtime_to_datetime`] so its two defensive branches — a
/// seconds count that doesn't fit in `i64` (`i64::try_from`) and a
/// seconds count that fits `i64` but still falls outside chrono's
/// representable date range (`LocalResult::single()`) — are each
/// unit-testable with a plain `u64` literal, without needing an actual
/// `SystemTime` value (whose own overflow checks make a `u64::MAX`-ish
/// duration impossible to construct in the first place).
pub(super) fn seconds_since_epoch_to_datetime(secs: u64) -> Option<DateTime<Utc>> {
    let secs = i64::try_from(secs).ok()?;
    Utc.timestamp_opt(secs, 0).single()
}

pub(super) fn zstd_compress(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 4 + 64);
    {
        let mut encoder = zstd::stream::write::Encoder::new(&mut out, 3)?;
        encoder.write_all(input)?;
        encoder.finish()?;
    }
    Ok(out)
}

pub(super) fn run_purge(
    dir: &Path,
    args: &PurgeArgs,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let cutoff = parse_ts(&args.before)
        .ok_or_else(|| anyhow!("invalid --before date: {} (expected RFC3339)", args.before))?;
    if !args.no_warn {
        warn_about_audit_gap(args, app_config, out)?;
    }
    if !dir.exists() {
        return Ok(());
    }
    let mut deleted: u64 = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if !p.to_string_lossy().ends_with(".zst") {
            continue;
        }
        let mtime = fs::metadata(&p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(mtime_to_datetime);
        if let Some(mt) = mtime
            && mt < cutoff
        {
            if args.dry_run {
                writeln!(out.stdout, "would delete: {}", p.display())?;
            } else {
                fs::remove_file(&p).with_context(|| format!("removing {}", p.display()))?;
                writeln!(out.stdout, "deleted: {}", p.display())?;
            }
            deleted += 1;
        }
    }
    writeln!(out.stdout, "purged {deleted} archive(s)")?;
    Ok(())
}

pub(super) fn warn_about_audit_gap(
    args: &PurgeArgs,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let audit = app_config.effective_audit();
    if !audit.enabled.unwrap_or(false) {
        return Ok(());
    }
    let retention = audit.effective_retention_days();
    let cutoff = parse_ts(&args.before).unwrap_or_else(Utc::now);
    let oldest_required = Utc::now() - chrono::Duration::days(i64::from(retention));
    if cutoff > oldest_required {
        writeln!(
            out.stderr,
            "warning: --before {ts} would delete archives newer than the configured \
             audit retention horizon ({retention} days, oldest required = {oldest}). \
             Continuing creates an audit gap that `ai-memory audit verify` will surface. \
             Pass --no-warn to suppress this message in automated rotation pipelines.",
            ts = args.before,
            retention = retention,
            oldest = oldest_required.to_rfc3339()
        )?;
    }
    Ok(())
}
