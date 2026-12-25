// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Enterprise audit trail (PR-5 of issue #487).
//!
//! Every memory-mutation call site in the binary — HTTP handlers, MCP
//! tool dispatch, CLI write commands, and `ai-memory boot` — emits an
//! [`AuditEvent`] to a hash-chained, append-only JSON log when the
//! audit subsystem is enabled. The schema is **stable, versioned, and
//! framework-agnostic** (NOT bound to OCSF or CEF — see
//! `docs/security/audit-schema.md`). SIEMs ingest the lines as-is.
//!
//! # Design properties
//!
//! 1. **Default-OFF** for privacy. Operators opt in via
//!    `[audit] enabled = true` in `config.toml` (or
//!    `AI_MEMORY_AUDIT_DIR=<dir>` env var for one-off runs — see
//!    `src/log_paths.rs::AUDIT_DIR_ENV` for the canonical name; the
//!    audit log file is written as `<dir>/audit.log`).
//! 2. **Hash-chained, tamper-evident.** Each line carries a `prev_hash`
//!    that matches the prior line's `self_hash`. `ai-memory audit
//!    verify` recomputes the chain and exits non-zero on mismatch.
//! 3. **Append-only OS hint.** Best-effort `chflags(2)` (BSD/macOS) or
//!    `FS_IOC_SETFLAGS` ioctl (Linux). Documented as defense in depth;
//!    the chain is the load-bearing tamper-evidence.
//! 4. **Privacy by default.** Audit captures `(memory_id, namespace,
//!    title, action, outcome, actor)`. Memory **content is never
//!    emitted** — `redact_content = true` is the only supported mode in
//!    the v1 schema; the field is reserved in [`AuditTarget`] for
//!    future compliance contexts that mandate content capture.
//! 5. **Per-process monotonic sequence**, independent of the chain.
//!    Lets a SIEM detect dropped lines even before the chain check.
//! 6. **Best-effort failure posture.** Emission is synchronous and
//!    serialized within one process. The file is opened with `O_APPEND`, but
//!    separate processes are not chain-serialized and a crash or short write
//!    can leave a torn final line. Run one writer per audit file and use
//!    `audit verify` to detect malformed or broken chains. An enabled
//!    trail whose tail cannot be read or ends in a torn record refuses to
//!    start rather than restarting the chain at genesis (#4190). Failures inside
//!    emit are swallowed and logged via `tracing`; a broken audit pipeline
//!    never blocks a memory operation.

#![allow(unsafe_code)]
use anyhow::{Context, Result, anyhow};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::runtime_context::RuntimeContext;

mod fail_closed;
mod sink;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;
mod types;
mod verify;

pub use fail_closed::{
    AUDIT_TRAIL_LATCHED_GAUGE, AuditTrailUnavailable,
    PROBE_INTERVAL_MS as AUDIT_TRAIL_PROBE_INTERVAL_MS, REQUIRE_AUDIT_TRAIL_ENV, audit_trail_gate,
    audit_trail_latched, refusal_message as audit_trail_refusal_message,
    require_audit_trail_enabled,
};
pub use sink::{AUDIT_WRITE_FAILURES_TOTAL, AuditSink, audit_trail_status, emit, init, is_enabled};
pub use types::OP_CONSOLIDATE;
pub use types::{
    AuditAction, AuditActor, AuditAuth, AuditEvent, AuditOutcome, AuditTarget, AuditTrailState,
    AuditTrailStatus, CHAIN_HEAD_PREV_HASH, EventBuilder, SCHEMA_VERSION, actor, synthesis_sources,
    target_memory, target_sweep,
};
pub use verify::{
    SequenceGap, VerifyFailure, VerifyFailureKind, VerifyReport, lost_events_message, verify_chain,
    verify_chain_from_reader,
};

use sink::try_emit;
use types::now_unix_ms;
pub(super) const CRASH_BEFORE_APPEND: &str = "before-append";
pub(super) const CRASH_BEFORE_MARK: &str = "before-mark";
pub(super) const CRASH_AFTER_MARK: &str = "after-mark";
pub(super) const CRASH_AFTER_TRUNCATE: &str = "after-truncate";

#[cfg(not(any(test, feature = "test-support")))]
pub(super) const fn truncation_refused_for_test() -> bool {
    false
}

#[cfg(not(any(test, feature = "test-support")))]
const fn mark_write_refused_for_test() -> bool {
    false
}

#[cfg(not(any(test, feature = "test-support")))]
const fn write_ahead_refused_for_test() -> bool {
    false
}

#[cfg(not(test))]
#[inline]
pub(super) fn crash_snapshot(_: &str, _: Option<&Path>) {}

#[cfg(not(test))]
#[inline]
pub(super) fn verify_after_snapshot() {}

/// #4086 — largest sequence value a persisted high-water mark may hold.
///
/// Anything larger is treated as corruption (it would overflow the counter
/// long before a real trail could reach it), never as a value to resume from.
pub const MAX_AUDIT_SEQUENCE: u64 = i64::MAX.unsigned_abs();

/// #4086 — path of the sequence high-water mark for the trail at `trail`:
/// the trail's own file name plus `.seq`, in the same directory.
#[must_use]
pub fn seq_mark_path(trail: &Path) -> PathBuf {
    let mut name = trail
        .file_name()
        .map_or_else(|| std::ffi::OsString::from("audit.log"), ToOwned::to_owned);
    name.push(".seq");
    trail.with_file_name(name)
}

/// #4086 — the persisted sequence high-water mark.
///
/// An event is numbered BEFORE it is written. When a write fails, the number
/// is recorded here (durably, before the error is reported), so a restart
/// resumes numbering from `max(trail tail, high-water)` instead of reusing the
/// lost numbers. The loss then stays a gap `audit verify` reports (#4021),
/// even when it happened at the tail just before a restart and even before
/// the next event is written.
pub(super) struct SeqMark {
    file: File,
    path: PathBuf,
    /// The value last written to the file (possibly not yet synced).
    recorded: u64,
    /// The value known to be durable (fdatasync'd).
    synced: u64,
}

impl SeqMark {
    /// #4299 — WRITE-AHEAD: raise the mark to `sequence` BEFORE its event is
    /// appended, with an in-place, fixed-width overwrite and NO fsync (the
    /// trail lines are not fsynced either, so the mark is exactly as durable
    /// as the lines it guards: it survives any process crash, and a power
    /// loss can drop both). A process that dies after numbering an event and
    /// before writing it, even on the first byte, therefore still leaves the
    /// number on disk, and verify reports it as a gap. No-op when not higher.
    fn advance(&mut self, sequence: u64) -> Result<()> {
        if sequence <= self.recorded {
            return Ok(());
        }
        if write_ahead_refused_for_test() {
            return Err(anyhow!(
                "writing audit sequence {sequence} ahead in {}: refused by the test seam",
                self.path.display()
            ));
        }
        self.write_in_place(sequence).with_context(|| {
            format!(
                "writing audit sequence {sequence} ahead in {}",
                self.path.display()
            )
        })
    }

    /// Make `sequence` DURABLE in the mark (fdatasync), writing it first when
    /// it is not there yet. Used when a write failed: the loss must be on disk
    /// before any of its evidence is removed (#4298). A number the write-ahead
    /// already put there is synced, not skipped. No-op when already durable.
    pub(super) fn record(&mut self, sequence: u64) -> Result<()> {
        if sequence <= self.synced {
            return Ok(());
        }
        if mark_write_refused_for_test() {
            return Err(anyhow!(
                "recording lost audit sequence {sequence} in {}: refused by the test seam",
                self.path.display()
            ));
        }
        let path = self.path.display().to_string();
        let ctx = || format!("recording lost audit sequence {sequence} in {path}");
        if sequence > self.recorded {
            self.write_in_place(sequence).with_context(ctx)?;
        }
        self.file.sync_data().with_context(ctx)?;
        self.synced = self.recorded;
        Ok(())
    }

    /// Write `sequence` over the fixed-width record in place, then
    /// `fdatasync` (the start-up path: `open_seq_mark`).
    fn overwrite(&mut self, sequence: u64) -> Result<()> {
        self.write_in_place(sequence)
            .and_then(|()| self.file.sync_data())
            .with_context(|| {
                format!(
                    "recording audit sequence {sequence} in {}",
                    self.path.display()
                )
            })?;
        self.synced = self.recorded;
        Ok(())
    }

    /// The in-place, fixed-width write itself (no sync).
    fn write_in_place(&mut self, sequence: u64) -> std::io::Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(seq_mark_record(sequence).as_bytes())?;
        self.recorded = sequence;
        Ok(())
    }
}

/// The fixed-width (20 digits + newline) high-water record. Fixed so an update
/// is an in-place overwrite of bytes the file already owns: recording a lost
/// sequence number must still work on the full disk that lost the event.
fn seq_mark_record(sequence: u64) -> String {
    format!("{sequence:020}\n")
}

/// #4086 — read the high-water mark. `Ok(None)` when it does not exist (a
/// fresh trail, or one written before #4086). Anything present but not a
/// single in-range number is an ERROR: the trail can no longer tell whether
/// events were lost, and that is refused, never guessed around.
pub(super) fn read_seq_mark(mark: &Path) -> Result<Option<u64>> {
    let file = match File::open(mark) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("reading audit sequence high-water {}", mark.display()));
        }
    };
    // Bounded read: the record is 21 bytes; never slurp an arbitrary file.
    let mut raw = String::new();
    file.take(64)
        .read_to_string(&mut raw)
        .with_context(|| format!("reading audit sequence high-water {}", mark.display()))?;
    let value: u64 = raw.trim().parse().map_err(|_| {
        anyhow!(
            "audit sequence high-water {} is corrupt (expected one number); the trail \
             cannot tell whether events were lost before the last shutdown",
            mark.display()
        )
    })?;
    if value > MAX_AUDIT_SEQUENCE {
        return Err(anyhow!(
            "audit sequence high-water {} holds {value}, beyond the maximum sequence \
             {MAX_AUDIT_SEQUENCE}; refusing to resume from it",
            mark.display()
        ));
    }
    Ok(Some(value))
}

/// #4086 — open the high-water mark for in-place updates, holding `value`.
///
/// An existing fixed-width mark is opened IN PLACE and overwritten in place
/// only when its value changes (`existing` is what [`read_seq_mark`] read).
/// That write reuses bytes the file already owns, so boot still works on a
/// full disk, exactly as it did before the mark existed: the trail itself is
/// only opened for append. Only a missing mark, or one not in the fixed-width
/// form, is (re)created through a temp file and a rename.
pub(super) fn open_seq_mark(mark: &Path, existing: Option<u64>, value: u64) -> Result<SeqMark> {
    if let Some(on_disk) = existing {
        let ctx = || format!("updating audit sequence high-water {}", mark.display());
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(mark)
            .with_context(ctx)?;
        let fixed_width = u64::try_from(seq_mark_record(value).len())
            .is_ok_and(|want| file.metadata().is_ok_and(|m| m.len() == want));
        if fixed_width {
            let mut seq_mark = SeqMark {
                file,
                path: mark.to_path_buf(),
                recorded: on_disk,
                synced: on_disk,
            };
            if on_disk != value {
                seq_mark.overwrite(value)?;
            }
            return Ok(seq_mark);
        }
    }
    create_seq_mark(mark, value)
}

/// #4086 — (re)write the high-water mark atomically (temp file, fsync,
/// rename, directory fsync) and open it for in-place updates. #10214: the
/// directory fsync goes through the `snapshot_file` funnel and its failure is
/// an error.
fn create_seq_mark(mark: &Path, value: u64) -> Result<SeqMark> {
    let mut tmp_name = mark.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = mark.with_file_name(tmp_name);
    let ctx = || format!("writing audit sequence high-water {}", mark.display());
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .with_context(ctx)?;
        f.write_all(seq_mark_record(value).as_bytes())
            .and_then(|()| f.sync_all())
            .with_context(ctx)?;
    }
    std::fs::rename(&tmp, mark).with_context(ctx)?;
    // #10214: the rename is durable only once the directory is synced. A
    // failure is "written, not confirmed durable" (the complete new mark is in
    // place and stays), never swallowed: the audit sink does not open on a
    // mark a crash could roll back (fail closed).
    crate::models::fs_durability::require_durable(crate::models::fs_durability::sync_parent_dir(
        mark,
        "audit sequence high-water",
    ))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mark)
        .with_context(ctx)?;
    Ok(SeqMark {
        file,
        path: mark.to_path_buf(),
        recorded: value,
        synced: value,
    })
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    static HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Bootstrap — read AppConfig and bring the sink up.
// ---------------------------------------------------------------------------

/// #3651 — the message the binary prints when it refuses to start because an
/// ENABLED audit trail could not be initialised (see [`init_from_config`]).
/// Names the one escape hatch, turning the trail off, because an audit trail
/// that is enabled but silently absent is the outcome this refusal replaces.
#[must_use]
pub fn boot_refusal_message(err: &anyhow::Error) -> String {
    format!(
        "ai-memory: refusing to start: [audit] is enabled but the audit trail could not be \
         initialised: {err:#}\n  Fix the [audit] section in config.toml (or the audit \
         directory it names), or set [audit].enabled = false to run without the flat audit \
         trail. `ai-memory doctor` still runs."
    )
}

/// Initialise the audit sink from a parsed [`crate::config::AuditConfig`].
/// Returns `Ok(())` when audit is disabled (a no-op) or initialised.
///
/// The binary REFUSES to start on any `Err` here (#3651, exit 78; `doctor`
/// excepted), so every error below is a boot refusal, never a silent
/// "continue without an audit trail".
///
/// # Errors
/// - An explicit `schema_version` that is not the binary's emitted version.
/// - An explicit `hash_chain = false` (the chain is mandatory).
/// - The audit directory or file cannot be created or opened.
pub fn init_from_config(cfg: &crate::config::AuditConfig) -> Result<()> {
    if !cfg.enabled.unwrap_or(false) {
        if let Ok(mut guard) = RuntimeContext::global().audit.sink.write() {
            *guard = None;
        }
        return Ok(());
    }

    // FBL-31 leg 2 — the `schema_version` doc-comment claims the knob is
    // "validated at init", but init read only enabled/path/redact_content/
    // append_only, so `schema_version = 999` booted silently. Honour the
    // documented contract: an explicit value MUST equal the binary's emitted
    // [`SCHEMA_VERSION`]. Fail CLOSED (refuse boot) on a mismatch so an
    // operator can never believe they pinned a forward-compat schema the binary
    // does not actually emit. Unset (`None`) is a no-op (the default).
    if let Some(v) = cfg.schema_version
        && v != SCHEMA_VERSION
    {
        return Err(anyhow!(
            "[audit] schema_version = {v} does not match the binary's emitted \
             audit schema version {SCHEMA_VERSION}; the knob is validated at \
             init (only the emitted version is supported today) — unset it or \
             set schema_version = {SCHEMA_VERSION}"
        ));
    }

    // FBL-31 leg 3 — `hash_chain` was never read anywhere; `hash_chain = false`
    // was silently ignored (the cross-row chain is mandatory + load-bearing
    // tamper-evidence). Rather than let the knob lie, refuse an explicit
    // `false`: the chain cannot be disabled. `true`/unset proceed unchanged.
    if cfg.hash_chain == Some(false) {
        return Err(anyhow!(
            "[audit] hash_chain = false is not supported — the cross-row audit \
             hash chain is mandatory (the load-bearing tamper-evidence) and \
             cannot be disabled; remove the key or set hash_chain = true"
        ));
    }

    // FBL-31 leg 1 — the periodic `CHECKPOINT.sig` attestation marker is NOT
    // yet implemented: no emission code exists and
    // `effective_attestation_cadence_minutes` (which folds the compliance-preset
    // cadence overrides) has no production consumer. Rather than silently
    // advertise anti-truncation attestation an audit-enabled daemon does not
    // get, emit a one-shot operator WARN naming the reserved status. This makes
    // the dead knob non-silent (and gives the resolver a production caller so
    // the preset cadence math is exercised). The load-bearing tamper-evidence
    // is the separate signed_events witness/watermark chain, not this marker.
    let cadence = cfg.effective_attestation_cadence_minutes();
    if cadence > 0 {
        warn_attestation_reserved_once(cadence);
    }

    let resolved_path = resolve_audit_path(cfg);
    init(
        &resolved_path,
        cfg.redact_content.unwrap_or(true),
        cfg.append_only.unwrap_or(true),
    )
}

/// FBL-31 leg 1 — one-shot WARN that the periodic `CHECKPOINT.sig` attestation
/// marker (`[audit] attestation_cadence_minutes`, and the compliance-preset
/// cadence overrides it folds in) is configured but NOT yet emitted. Gated by a
/// process-once flag so a repeated `init_from_config` (tests, hot-reload) does
/// not spam the log.
fn warn_attestation_reserved_once(cadence_minutes: u32) {
    use std::sync::Once;
    static WARNED: Once = Once::new();
    WARNED.call_once(|| {
        tracing::warn!(
            target: "audit.attestation",
            cadence_minutes,
            "[audit] periodic CHECKPOINT.sig attestation marker is configured \
             (effective cadence {cadence_minutes}m) but is NOT yet emitted \
             (reserved); the load-bearing anti-truncation tamper-evidence is \
             the signed_events witness/watermark chain, not this marker"
        );
    });
}

/// Resolve the audit log file path from the config, honouring the
/// user-mandated precedence ladder: CLI > env (`AI_MEMORY_AUDIT_DIR`)
/// > `[audit] path` in config > platform default. Appends `audit.log`
/// > when the resolved path looks like a directory.
///
/// Backwards-compatible wrapper that doesn't take a CLI override —
/// subcommand wiring uses [`resolve_audit_path_with_override`].
#[must_use]
pub fn resolve_audit_path(cfg: &crate::config::AuditConfig) -> PathBuf {
    let resolved = crate::log_paths::resolve_audit_dir(None, cfg.path.as_deref())
        .map(|r| r.path)
        .unwrap_or_else(|_| {
            crate::log_paths::platform_default(crate::log_paths::DirKind::Audit).path
        });
    finalize_audit_file(resolved, cfg.path.as_deref())
}

/// Strict variant: takes an optional `--audit-dir` override, returns
/// the resolved file path (with `audit.log` appended when the input
/// resolves to a directory) plus the [`crate::log_paths::PathSource`]
/// used.
///
/// # Errors
/// - Resolved directory is world-writable.
pub fn resolve_audit_path_with_override(
    cli_override: Option<&Path>,
    cfg: &crate::config::AuditConfig,
) -> Result<(PathBuf, crate::log_paths::PathSource)> {
    let r = crate::log_paths::resolve_audit_dir(cli_override, cfg.path.as_deref())?;
    let final_path = finalize_audit_file(r.path, cfg.path.as_deref());
    Ok((final_path, r.source))
}

/// Append `audit.log` when the resolved path is a directory; respect
/// an explicit file-path the user wrote in config.
fn finalize_audit_file(p: PathBuf, raw_config: Option<&str>) -> PathBuf {
    // If the user configured an explicit file path (has a non-empty
    // extension that isn't a trailing slash), keep it as-is.
    if let Some(raw) = raw_config
        && !raw.ends_with('/')
        && std::path::Path::new(raw).extension().is_some()
    {
        return p;
    }
    if p.extension().is_none() || p.to_string_lossy().ends_with('/') {
        p.join("audit.log")
    } else {
        p
    }
}

pub fn expand_tilde(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return format!("{home}/{rest}");
    }
    raw.to_string()
}

// ---------------------------------------------------------------------------
// Append-only OS hint — best effort.
// ---------------------------------------------------------------------------

/// Apply the platform-appropriate "append-only" file flag. Silent on
/// non-unix platforms.
#[cfg(unix)]
pub(super) fn mark_append_only(path: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path =
        CString::new(path.as_os_str().as_bytes()).context("path contains an interior NUL byte")?;
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        // SAFETY: c_path is a NUL-terminated string we own; chflags is
        // a libc syscall whose only safety obligation is a valid C
        // string. UF_APPEND is the user-visible append-only flag.
        let rc = unsafe { libc::chflags(c_path.as_ptr(), libc::UF_APPEND.into()) };
        if rc != 0 {
            return Err(anyhow!(
                "chflags(UF_APPEND) failed: errno={}",
                std::io::Error::last_os_error()
            ));
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        // On Linux we'd issue FS_IOC_SETFLAGS with FS_APPEND_FL. The
        // syscall requires CAP_LINUX_IMMUTABLE on most filesystems and
        // is filesystem-specific (ext*, xfs, btrfs); refuse silently
        // on filesystems that don't support it. This is a best-effort
        // hint — the chain is the load-bearing tamper-evidence.
        const FS_APPEND_FL: libc::c_int = 0x0000_0020;
        // FS_IOC_SETFLAGS = _IOW('f', 2, long) = 0x4008_6602 on most
        // 64-bit Linux ABIs. Hard-coded to avoid pulling in an extra
        // crate just for the constant.
        const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(anyhow!(
                "open(audit log) for ioctl failed: errno={}",
                std::io::Error::last_os_error()
            ));
        }
        let mut flags: libc::c_int = 0;
        // SAFETY: fd is a valid file descriptor we just opened; the
        // ioctl call follows the documented FS_IOC_GETFLAGS / SETFLAGS
        // protocol.
        let rc = unsafe { libc::ioctl(fd, FS_IOC_SETFLAGS, &mut flags) };
        if rc == 0 {
            flags |= FS_APPEND_FL;
            let rc2 = unsafe { libc::ioctl(fd, FS_IOC_SETFLAGS, &mut flags) };
            unsafe { libc::close(fd) };
            if rc2 != 0 {
                return Err(anyhow!(
                    "ioctl(FS_IOC_SETFLAGS) failed: errno={}",
                    std::io::Error::last_os_error()
                ));
            }
            return Ok(());
        }
        unsafe { libc::close(fd) };
        Err(anyhow!(
            "ioctl(FS_IOC_GETFLAGS) failed: errno={}",
            std::io::Error::last_os_error()
        ))
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "linux"
    )))]
    {
        let _ = c_path;
        Err(anyhow!(
            "append-only flag not supported on this unix variant"
        ))
    }
}

#[cfg(not(unix))]
pub(super) fn mark_append_only(_path: &Path) -> Result<()> {
    Err(anyhow!("append-only flag is unix-only"))
}

// ---------------------------------------------------------------------------
// Tests & test-only seams.
// ---------------------------------------------------------------------------

#[cfg(test)]
use std::sync::Mutex;

#[cfg(any(test, feature = "test-support"))]
#[cfg(test)]
use sink::audit_failure_diagnostic;
#[cfg(any(test, feature = "test-support"))]
use types::compute_self_hash;
#[cfg(test)]
use types::sanitize_field;
#[cfg(test)]
#[allow(unused_imports)]
use verify::read_chain_tail;

#[cfg(any(test, feature = "test-support"))]
pub use fail_closed::latch_for_test as fail_closed_latch_for_test;

#[cfg(any(test, feature = "test-support"))]
pub use audit_tests::{init_for_test, shutdown_for_test};

#[cfg(any(test, feature = "test-support"))]
pub use audit_tests::{gapped_trail_for_test, init_for_test_with_writer};

/// #4211 — test seam: behave as if the trail refused truncation (the
/// append-only OS flag), which a non-root Linux test cannot set for real.
#[cfg(any(test, feature = "test-support"))]
static REFUSE_TRUNCATION_FOR_TEST: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(any(test, feature = "test-support"))]
pub(super) fn truncation_refused_for_test() -> bool {
    REFUSE_TRUNCATION_FOR_TEST.load(std::sync::atomic::Ordering::SeqCst)
}

/// #4298 — test seam: fail every high-water write, to prove a failed append
/// is never truncated when its loss could not be made durable.
#[cfg(any(test, feature = "test-support"))]
static REFUSE_MARK_WRITE_FOR_TEST: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(any(test, feature = "test-support"))]
fn mark_write_refused_for_test() -> bool {
    REFUSE_MARK_WRITE_FOR_TEST.load(std::sync::atomic::Ordering::SeqCst)
}

/// #4299 — test seam: refuse the WRITE-AHEAD mark only, to prove a failed
/// write-ahead never costs the event itself.
#[cfg(any(test, feature = "test-support"))]
static REFUSE_WRITE_AHEAD_FOR_TEST: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(any(test, feature = "test-support"))]
fn write_ahead_refused_for_test() -> bool {
    REFUSE_WRITE_AHEAD_FOR_TEST.load(std::sync::atomic::Ordering::SeqCst)
}

/// #4332 — test seam: run between `verify_chain`'s snapshot and its walk,
/// i.e. while a real verify is in progress, to prove the trail lock is free.
#[cfg(test)]
#[allow(clippy::type_complexity)]
static VERIFY_AFTER_SNAPSHOT_FOR_TEST: Mutex<Option<Box<dyn FnMut() + Send>>> = Mutex::new(None);

#[cfg(test)]
pub(super) fn verify_after_snapshot() {
    let hook = VERIFY_AFTER_SNAPSHOT_FOR_TEST
        .lock()
        .ok()
        .and_then(|mut g| g.take());
    if let Some(mut hook) = hook {
        hook();
    }
}

/// #4298 — test seam: when set, each crash point copies the trail and its
/// high-water mark into `<dir>/<point>/`, i.e. exactly what a process killed

#[cfg(test)]
static CRASH_SNAPSHOT_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

#[cfg(test)]
pub(super) fn crash_snapshot(point: &str, trail: Option<&Path>) {
    let dir = CRASH_SNAPSHOT_DIR.lock().ok().and_then(|g| g.clone());
    let (Some(dir), Some(trail)) = (dir, trail) else {
        return;
    };
    let out = dir.join(point);
    let _ = std::fs::create_dir_all(&out);
    let name = trail.file_name().unwrap_or_default();
    let _ = std::fs::copy(trail, out.join(name));
    let mark = seq_mark_path(trail);
    if mark.exists() {
        let _ = std::fs::copy(&mark, seq_mark_path(&out.join(name)));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use fail_closed::{force_on_for_test, reset_probe_clock_for_test};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn sink_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn init_for_test_with_writer_for_it(writer: Box<dyn std::io::Write + Send>) {
    let sink = sink::AuditSink {
        inner: std::sync::Mutex::new(sink::SinkInner {
            writer,
            last_hash: CHAIN_HEAD_PREV_HASH.to_string(),
            path: None,
            seq_mark: None,
            trail: None,
            torn: None,
        }),
        redact_content: true,
    };
    let audit = &crate::runtime_context::RuntimeContext::global().audit;
    audit.sequence.store(0, std::sync::atomic::Ordering::SeqCst);
    if let Ok(mut guard) = audit.sink.write() {
        *guard = Some(std::sync::Arc::new(sink));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn shutdown_for_test_for_it() {
    let audit = &crate::runtime_context::RuntimeContext::global().audit;
    if let Ok(mut guard) = audit.sink.write() {
        *guard = None;
    }
    audit.sequence.store(0, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(all(test, unix))]
mod seq_mark_dir_sync_10214_tests;
#[cfg(test)]
mod tail_loss_4086_tests;

#[cfg(test)]
mod verify_head_4191_tests;

#[cfg(test)]
mod torn_write_4211_tests;

#[cfg(test)]
mod crash_window_4298_tests;

#[cfg(test)]
mod write_ahead_4299_tests;

#[cfg(test)]
mod verify_snapshot_4332_tests;

#[cfg(test)]
mod latch_isolation_7321_tests;

#[cfg(test)]
mod append_only_scratch_5752_tests;

#[cfg(any(test, feature = "test-support"))]
mod audit_tests;
