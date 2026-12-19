// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Low-level no-follow forensic file I/O, date helpers, and failure diagnostics.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Datelike, Utc};

use super::constants::{AUDIT_TRACE_TARGET, FORENSIC_FILE_PREFIX, FORENSIC_FILE_SUFFIX};

/// #4205 — open `path` for appending WHOLE LINES. A crash mid-write can
/// leave a file ending in a torn fragment with no trailing newline; a row
/// appended straight after it would share its physical line, fail to parse,
/// and silently drop out of the chain. So when the file is non-empty and its
/// last byte is not `\n`, one `\n` is written first: the fragment stays its
/// own (skipped) line and the new row stays parseable. Every append-only log
/// here opens through this one helper, so no appender can skip the rule.
pub(super) fn open_for_append_line_aligned(path: &Path) -> std::io::Result<File> {
    let f = open_forensic_file(
        OpenOptions::new().create(true).read(true).append(true),
        path,
    )?;
    align_to_line_end(&f)?;
    Ok(f)
}

/// #4205 — the line-alignment rule itself, shared by every append-only log
/// (the forensic appenders above and the flat audit trail's torn-write
/// fallback, #4211): when `f` is non-empty and its last byte is not `\n`,
/// write one `\n` so the next record starts its own line. `f` must be open
/// for reading and appending.
pub(crate) fn align_to_line_end(mut f: &File) -> std::io::Result<()> {
    let len = f.metadata()?.len();
    if len > 0 {
        let mut last = [0u8; 1];
        f.seek(SeekFrom::Start(len - 1))?;
        f.read_exact(&mut last)?;
        if last[0] != b'\n' {
            f.write_all(b"\n")?;
        }
    }
    Ok(())
}

/// #4273 — open a forensic log file WITHOUT following a symbolic link and
/// without blocking on a FIFO, then refuse anything the opened handle does
/// not show to be a regular file. The type check is on the OPENED descriptor,
/// so there is no window between checking a path and opening it. A FIFO named
/// as a daily file used to hang every process start (the tail read blocks on
/// a FIFO with no writer), and a symlinked daily file sent reads and appends
/// outside the audit directory.
pub(super) fn open_forensic_file(options: &mut OpenOptions, path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} is a symbolic link; forensic log files are never opened through a link",
                    path.display()
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("forensic log file {} is not a regular file", path.display()),
        ));
    }
    // #4305 — a HARD link is a regular file, so the checks above accept it,
    // and every append then also lands under a second name that can sit
    // outside the audit directory. Nothing in ai-memory hard-links these
    // files, so a link count above one is refused like a symlink.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "forensic log file {} has {} hard links; it is never used through a second name",
                    path.display(),
                    meta.nlink()
                ),
            ));
        }
    }
    Ok(file)
}

/// #4273 — [`open_forensic_file`] for reading.
pub(super) fn open_forensic_file_for_read(path: &Path) -> std::io::Result<File> {
    open_forensic_file(OpenOptions::new().read(true), path)
}

/// #4310 — the stderr rate limit for [`writer_failure`]: its own
/// accounting, on the #3651 log-sink diagnostic interval the flat audit
/// trail's #3975 diagnostic also uses.
static WRITER_FAILURE_DIAGNOSTICS: std::sync::LazyLock<crate::logging::DeliveryStats> =
    std::sync::LazyLock::new(crate::logging::DeliveryStats::default);

/// [`writer_failure`] against given accounting and clock: counts the row and
/// returns the stderr line when one is due. The per-row event is DEBUG only:
/// `serve` and `mcp` route tracing to stderr, so a per-row ERROR was the very
/// flood the rate limit exists to stop (f2r on #4310). The ERROR goes out with
/// the rate-limited line.
pub(super) fn writer_failure_with(
    stats: &crate::logging::DeliveryStats,
    now_unix_ms: u64,
    what: &str,
    path: &Path,
    e: &std::io::Error,
) -> Option<String> {
    tracing::debug!(
        target: AUDIT_TRACE_TARGET,
        "forensic: {what} {} failed: {e}",
        path.display()
    );
    crate::metrics::inc_forensic_sink_unavailable();
    stats.record_failure(now_unix_ms).map(|suppressed| {
        let line = format!(
            "ai-memory: the forensic audit log dropped a row: {what} {} failed: {e} \
             ({suppressed} further rows dropped since the previous report; every one is \
             counted in ai_memory_forensic_sink_unavailable_total) (#4302)",
            path.display()
        );
        tracing::error!(target: AUDIT_TRACE_TARGET, "{line}");
        line
    })
}

/// #4304 — append one row and its newline in ONE write. `writeln!` issued
/// them as two syscalls, and a concurrent appender to the same daily file
/// could land between them and glue two rows onto one line.
pub(super) fn append_record<W: Write>(w: &mut W, line: &str) -> std::io::Result<()> {
    let mut record = String::with_capacity(line.len() + 1);
    record.push_str(line);
    record.push('\n');
    w.write_all(record.as_bytes())
}

/// #4302 — a row the background writer could not persist. It was a trace
/// line only, so a sink that stopped writing after start-up (a remount, a full
/// disk) looked healthy. Now EVERY dropped row is counted in
/// `ai_memory_forensic_sink_unavailable_total`, and stderr says so. #4310 —
/// stderr only at most once a minute, naming how many rows were dropped
/// since the previous line, so a log that turns read-only mid-run does not
/// flood stderr in proportion to governed traffic.
pub(super) fn writer_failure(what: &str, path: &Path, e: &std::io::Error) {
    if let Some(line) = writer_failure_with(
        &WRITER_FAILURE_DIAGNOSTICS,
        crate::logging::now_unix_ms(),
        what,
        path,
        e,
    ) {
        // Nothing is left to report a failing stderr to.
        let _ = writeln!(std::io::stderr(), "{line}");
    }
}

pub(super) fn daily_path(dir: &Path, when: &DateTime<Utc>) -> PathBuf {
    let date = when.format("%Y-%m-%d").to_string();
    dir.join(format!(
        "{FORENSIC_FILE_PREFIX}{date}{FORENSIC_FILE_SUFFIX}"
    ))
}

/// Today's UTC date as the `YYYYMMDD` code [`file_date`] returns.
pub(super) fn today_code() -> i64 {
    date_code(&Utc::now())
}

/// `when`'s UTC date as the `YYYYMMDD` code [`file_date`] returns.
pub(super) fn date_code(when: &DateTime<Utc>) -> i64 {
    let d = when.date_naive();
    i64::from(d.year()) * 10_000 + i64::from(d.month()) * 100 + i64::from(d.day())
}

/// #4203 — a file dated after the current UTC day.
pub(super) fn is_future_dated(path: &Path, today: i64) -> bool {
    file_date(path).is_ok_and(|d| d > today)
}

pub(super) fn list_forensic_files(dir: &Path) -> Result<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("reading forensic dir {}", dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(FORENSIC_FILE_PREFIX) && name_str.ends_with(FORENSIC_FILE_SUFFIX) {
            // #1913 — admit only files whose stem is a real YYYY-MM-DD
            // date. Pre-#1913 any `forensic-*.jsonl` matched (e.g. a stray
            // `forensic-README.jsonl` / `forensic-.jsonl` dropped by a
            // backup tool), and `verify_since`'s `file_date(path)?` then
            // propagated the parse error and aborted the ENTIRE chain walk
            // instead of verifying the legitimate daily files. Filtering at
            // the single listing point keeps every consumer robust
            // (verify_since seeding + verification loops, read_chain_tail).
            let stem_is_date = name_str
                .strip_prefix(FORENSIC_FILE_PREFIX)
                .and_then(|s| s.strip_suffix(FORENSIC_FILE_SUFFIX))
                .is_some_and(|stem| parse_iso_date(stem).is_ok());
            if stem_is_date {
                // #4273 — only a REGULAR file can be a daily forensic file.
                // `file_type` does not follow a symlink, so a link, FIFO,
                // socket, device or directory under a daily-file name is
                // refused here (the chain tail is then unavailable: degrade,
                // or refuse under require-mode) and never silently skipped.
                let file_type = entry
                    .file_type()
                    .with_context(|| format!("reading the type of {}", entry.path().display()))?;
                if !file_type.is_file() {
                    anyhow::bail!(
                        "{} is not a regular file (a symbolic link, FIFO, socket, device or \
                         directory under a daily forensic file name)",
                        entry.path().display()
                    );
                }
                out.push(entry.path());
            } else {
                tracing::warn!(
                    target: AUDIT_TRACE_TARGET,
                    "forensic: skipping file with non-date stem in {}: {name_str}",
                    dir.display()
                );
            }
        }
    }
    out.sort();
    Ok(out)
}

pub(super) fn parse_iso_date(s: &str) -> Result<i64> {
    let dt = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .with_context(|| format!("parsing --since {s} as YYYY-MM-DD"))?;
    Ok(i64::from(dt.year_ce().1 as i32) * 10000
        + i64::from(dt.month() as i32) * 100
        + i64::from(dt.day() as i32))
}

pub(super) fn file_date(path: &Path) -> Result<i64> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("forensic file has non-UTF8 name: {}", path.display()))?;
    let stem = name
        .strip_prefix(FORENSIC_FILE_PREFIX)
        .and_then(|s| s.strip_suffix(FORENSIC_FILE_SUFFIX))
        .ok_or_else(|| {
            anyhow!("forensic file name not in forensic-YYYY-MM-DD.jsonl shape: {name}")
        })?;
    parse_iso_date(stem)
}

/// Register `handler` to run once at process exit via `libc::atexit` (#4319).
///
/// # Safety
/// `handler` must be a valid `extern "C" fn()` taking no arguments that never
/// unwinds across the FFI boundary and touches only process-global state that
/// outlives `main` (e.g. `OnceLock`/atomic statics).
#[cfg(unix)]
pub(super) unsafe fn register_atexit(handler: extern "C" fn()) -> libc::c_int {
    // SAFETY: `libc::atexit` only records `handler` for execution at normal
    // process termination; the caller upholds the `# Safety` preconditions on
    // `handler`.
    unsafe { libc::atexit(handler) }
}

/// Read an environment variable by dynamic key (keeps dynamic `std::env::var`
/// calls consolidated in one census-tracked module).
pub(super) fn read_env_var(name: &str) -> std::result::Result<String, std::env::VarError> {
    std::env::var(name)
}

/// Truthy-env helper for the K2 require-mode knobs. Keeps the plain
/// opt-in shape (default `false`), distinct from the surface-scoped
/// [`crate::identity::attest::require_agent_attestation_for`] resolver
/// (#1985) — these audit knobs stay permissive/withhold by default.
///
/// `pub(crate)` since #2106 review item 6 so the #2059/#2060 covenant
/// gate resolvers (`crate::storage::{require_why_trace_enabled,
/// require_immutable_authorship_enabled}`) reuse the SAME truthy grammar
/// instead of re-implementing a third copy.
pub(crate) fn env_flag_enabled(name: &str) -> bool {
    if let Some(Some(v)) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        if name == super::constants::REQUIRE_WITNESS_ENV {
            Some(p.require_witness)
        } else if name == super::constants::REQUIRE_CAUSE_BINDING_ENV {
            Some(p.require_cause_binding)
        } else if name == super::constants::REQUIRE_ROLE_SEPARATION_ENV {
            Some(p.require_role_separation)
        } else if name == super::constants::REQUIRE_ROLLBACK_CHECK_ENV {
            Some(p.require_rollback_check)
        } else if name == crate::config::ENV_MIGRATION_REQUIRE_CORE_TABLES {
            Some(p.migration_require_core_tables)
        } else {
            match p.lookup_retained_env(name) {
                crate::effective_policy::RetainedEnv::Present(val) => {
                    Some(crate::security_profile::is_truthy(val))
                }
                crate::effective_policy::RetainedEnv::Unset => Some(false),
                crate::effective_policy::RetainedEnv::NotRetained => None,
            }
        }
    }) {
        return v;
    }
    read_env_var(name)
        .map(|v| {
            let v = v.trim();
            v == "1"
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes")
                || v.eq_ignore_ascii_case("on")
        })
        .unwrap_or(false)
}

/// Read `WITNESS_KEY_DIR_ENV` (keeps witness env reads inside the single census-tracked file).
pub(super) fn read_witness_key_dir_env() -> std::result::Result<String, std::env::VarError> {
    std::env::var(super::constants::WITNESS_KEY_DIR_ENV)
}

#[cfg(test)]
pub(super) mod test_os_helpers {
    use std::path::Path;

    #[cfg(unix)]
    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool mkfifo, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    pub(in crate::governance::audit) fn make_fifo_for_test(
        path: &Path,
    ) -> std::process::ExitStatus {
        std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("run mkfifo")
    }
}

#[cfg(test)]
pub(super) fn current_pid_for_test() -> u32 {
    std::process::id()
}
