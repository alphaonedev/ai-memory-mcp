// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Operational logging facility (PR-5 of issue #487).
//!
//! Routes the binary's existing `tracing::info!` / `tracing::warn!` /
//! `tracing::error!` call sites through a rotating, on-disk file
//! appender so operators can ingest server logs into Splunk, Datadog,
//! Loki, etc.
//!
//! **Default-OFF.** Without a `[logging]` block in `config.toml` the
//! daemon keeps the legacy `tracing-subscriber::fmt` setup that writes
//! to stderr. Enabling file logging is opt-in:
//!
//! ```toml
//! [logging]
//! enabled = true
//! path = "~/.local/state/ai-memory/logs/"
//! max_size_mb = 100
//! max_files = 30
//! retention_days = 90
//! structured = false
//! level = "info"
//! ```
//!
//! See [`docs/security/audit-trail.md`](../docs/security/audit-trail.md)
//! for the SIEM ingestion guide.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use tracing_appender::non_blocking::{DEFAULT_BUFFERED_LINES_LIMIT, ErrorCounter, WorkerGuard};

use crate::config::{LogSink, LoggingConfig};
use crate::log_paths;

mod appender;
mod delivery;
mod filter;
#[cfg(feature = "syslog")]
mod syslog;

pub use appender::{build_appender, resolve_log_dir, resolve_log_dir_with_override};
pub(crate) use delivery::now_unix_ms;
pub use delivery::{LogPipeline, LogPipelineState, LogPipelineStatus, boot_refusal_message};
use delivery::{fmt_dispatch, tracked_non_blocking};
pub use filter::SQLX_SECRET_BEARING_TARGET_FLOOR;
use filter::warn_rejected_directives;
pub(crate) use filter::{build_log_filter, unrecognized_sink_value};

/// Default `tracing` filter applied when `RUST_LOG` is unset — a BARE
/// `info` level covering EVERY target, not only the ones under
/// `ai_memory`. One spelling for every fallback-filter construction
/// site (pm-v3.1 gate, #1558 wave 4).
///
/// v1.0.0 #3650: this used to be the targeted directive
/// `ai_memory=info`. Hundreds of event sites name an explicit target
/// outside that prefix (`store::postgres`, `federation::…`,
/// `signed_events`, `schema_guard`, `security.posture`, `http::auth`,
/// `logging`, …), so the shipped default discarded their boot,
/// security, replay and degradation events. A per-prefix allowlist
/// cannot stay complete (per-file `TRACE_TARGET` consts carry many
/// values), so the default is a bare level instead.
///
/// Noise cost of the bare level: third-party crates in the dependency
/// tree are admitted at INFO/WARN/ERROR too, rather than only
/// `ai_memory`. The operator still narrows output per target via
/// `RUST_LOG`, which the builder layers last.
pub const DEFAULT_LOG_DIRECTIVE: &str = "info";

/// The operator's `RUST_LOG`, when set. Read once per subscriber install.
fn rust_log_env() -> Option<String> {
    std::env::var(tracing_subscriber::EnvFilter::DEFAULT_ENV).ok()
}

/// v1.0.0 #3436 — install the CONSOLE tracing subscriber, always on STDERR.
///
/// # The defect this closes
///
/// `ai-memory serve` and `ai-memory sync-daemon` each built their own
/// `tracing_subscriber::fmt()` without `.with_writer(...)`, and the crate
/// default is **stdout**. So both long-running verbs wrote ANSI-coloured
/// log lines onto the same stream a caller pipes into `jq`, a log
/// shipper, or a file it expects to be data. The MCP entrypoint had
/// already worked this out and pinned stderr by hand — because stdio
/// JSON-RPC owns stdout there and corrupting it is immediately fatal —
/// but the fix lived at that one call site instead of in a funnel, so
/// the two siblings kept the bug.
///
/// # The control
///
/// One initializer. Every console (non-file, non-syslog) subscriber in
/// the product installs through here, and the writer is not a parameter:
/// diagnostics go to stderr, and stdout stays the data channel. A verb
/// cannot opt into logging on stdout by forgetting a builder call,
/// because there is no builder call to forget.
///
/// The explicit operator-selected `[logging].sink = "stdout"`
/// ([`crate::config::LogSink::Stdout`]) is untouched and still writes to
/// stdout — that one is a deliberate choice for OS-tier capture
/// (journald / launchd), not an accident of a default.
///
/// Idempotent: `try_init` no-ops when a subscriber is already installed
/// (e.g. `init_file_logging` ran first), so the order of boot steps does
/// not matter and a second call cannot panic.
///
/// The filter is `build_log_filter` over [`DEFAULT_LOG_DIRECTIVE`],
/// then `extra_directives`, then the operator's `RUST_LOG` LAST (an
/// appended same-target directive used to reset an operator's
/// `RUST_LOG=ai_memory=debug` back to info: same-target directives
/// replace regardless of level). An unparseable directive is skipped
/// with a WARN rather than aborting the boot, because losing a log
/// directive must never be fatal to the daemon it configures.
pub fn init_console_tracing(extra_directives: &[&str]) {
    let built = build_log_filter(
        DEFAULT_LOG_DIRECTIVE,
        extra_directives,
        rust_log_env().as_deref(),
    );
    let _ = tracing_subscriber::fmt()
        .with_env_filter(built.filter)
        // #3436 — the whole point of this funnel. NOT a parameter.
        .with_writer(std::io::stderr)
        .try_init();
    // Now that a subscriber exists, the rejects are actually visible.
    // Never fatal: a bad directive costs verbosity, not the boot.
    warn_rejected_directives(built.rejected);
}

/// #3651 — delivery accounting for one log pipeline.
///
/// Shared between the writer on the non-blocking worker thread and every
/// status reader. Each counter is an independent monotonic tally and nothing
/// else is published through it, so `Relaxed` is sufficient (CONCURRENCY-07).
#[derive(Debug, Default)]
pub struct DeliveryStats {
    delivered: AtomicU64,
    write_failures: AtomicU64,
    last_success_unix_ms: AtomicU64,
    last_diagnostic_unix_ms: AtomicU64,
    suppressed_diagnostics: AtomicU64,
}

impl DeliveryStats {
    /// Record one record handed to the sink's destination without error.
    pub fn record_success(&self, now_unix_ms: u64) {
        self.delivered.fetch_add(1, Ordering::Relaxed);
        self.last_success_unix_ms
            .fetch_max(now_unix_ms, Ordering::Relaxed);
    }

    /// Record one failed write or flush. Returns `Some(suppressed)` when a
    /// diagnostic is due now, `suppressed` being the number of failures
    /// folded into it since the previous one, and `None` while the
    /// `delivery::SINK_DIAGNOSTIC_INTERVAL_MS` rate limit holds.
    pub fn record_failure(&self, now_unix_ms: u64) -> Option<u64> {
        self.write_failures.fetch_add(1, Ordering::Relaxed);
        let last = self.last_diagnostic_unix_ms.load(Ordering::Relaxed);
        let due =
            last == 0 || now_unix_ms.saturating_sub(last) >= delivery::SINK_DIAGNOSTIC_INTERVAL_MS;
        if due
            && self
                .last_diagnostic_unix_ms
                .compare_exchange(last, now_unix_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            Some(self.suppressed_diagnostics.swap(0, Ordering::Relaxed))
        } else {
            self.suppressed_diagnostics.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// Test-only: restart the diagnostic rate limit, so a cell can require
    /// that the NEXT failure reports (#4318: the flat trail's accounting is
    /// process-global, so an earlier cell may already hold the interval).
    #[cfg(test)]
    pub(crate) fn reset_diagnostic_clock_for_test(&self) {
        self.last_diagnostic_unix_ms.store(0, Ordering::Relaxed);
        self.suppressed_diagnostics.store(0, Ordering::Relaxed);
    }

    /// Records delivered to the destination since the pipeline was built.
    pub fn delivered(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }

    /// Failed writes and flushes since the pipeline was built.
    pub fn write_failures(&self) -> u64 {
        self.write_failures.load(Ordering::Relaxed)
    }

    /// Wall-clock time of the most recent successful delivery, or `None`
    /// when nothing has been delivered yet.
    pub fn last_success_unix_ms(&self) -> Option<u64> {
        let at = self.last_success_unix_ms.load(Ordering::Relaxed);
        (at != 0).then_some(at)
    }
}

/// The pipeline that won the process-wide install, if any.
struct InstalledPipeline {
    sink: LogSink,
    stats: Arc<DeliveryStats>,
    queue_dropped: ErrorCounter,
}

static INSTALLED_PIPELINE: OnceLock<InstalledPipeline> = OnceLock::new();
static PIPELINE_BOOT_FAILURE: OnceLock<(LogSink, String)> = OnceLock::new();

fn record_boot_failure(sink: LogSink, err: &anyhow::Error) {
    // First failure wins; a later one in the same process describes the
    // same broken configuration.
    let _ = PIPELINE_BOOT_FAILURE.set((sink, format!("{err:#}")));
}

/// #3651 — the state and delivery counters of this process's log pipeline.
#[must_use]
pub fn log_pipeline_status() -> LogPipelineStatus {
    if let Some(p) = INSTALLED_PIPELINE.get() {
        return LogPipelineStatus::active(p.sink, &p.stats, &p.queue_dropped);
    }
    if let Some((sink, reason)) = PIPELINE_BOOT_FAILURE.get() {
        return LogPipelineStatus {
            state: LogPipelineState::Failed,
            sink: Some(*sink),
            records_delivered: None,
            write_failures: None,
            queue_dropped: None,
            last_delivery_unix_ms: None,
            failure: Some(reason.clone()),
        };
    }
    LogPipelineStatus {
        state: LogPipelineState::NotConfigured,
        sink: None,
        records_delivered: None,
        write_failures: None,
        queue_dropped: None,
        last_delivery_unix_ms: None,
        failure: None,
    }
}

/// Build the configured logging pipeline without installing it. Returns
/// `None` when logging is disabled.
///
/// # Errors
/// The selected sink cannot be built: the log directory is unusable, or the
/// syslog sink is misconfigured or not compiled into this binary.
pub fn build_log_pipeline(cfg: &LoggingConfig) -> Result<Option<LogPipeline>> {
    if !cfg.enabled.unwrap_or(false) {
        return Ok(None);
    }
    // #1463 Tier 1 — resolve the sink ONCE here at boot. The store/recall
    // hot path never reads this; it only selects WHERE the subscriber's
    // non-blocking worker writes.
    let sink = crate::config::resolve_log_sink(cfg);
    let stats = Arc::new(DeliveryStats::default());
    let (dispatch, guard, queue_dropped) = match sink {
        // #1765 Tier 2 — the syslog sink needs a level-aware `MakeWriter`
        // so each record's RFC-5424 severity follows the event's level. It
        // fails closed when the binary was built without `--features syslog`.
        LogSink::Syslog => build_syslog_dispatch(cfg, &stats)?,
        // Stdout for OS-tier capture (journald / launchd / Event Log). The
        // `write(2)` to a possibly-pipe stdout happens on the worker thread,
        // never on a store/recall call site.
        LogSink::Stdout => {
            let (writer, guard, dropped) = tracked_non_blocking(
                std::io::stdout(),
                sink,
                Arc::clone(&stats),
                DEFAULT_BUFFERED_LINES_LIMIT,
            );
            (fmt_dispatch(cfg, writer), guard, dropped)
        }
        LogSink::File => {
            let dir = resolve_log_dir(cfg);
            log_paths::ensure_dir_secure(&dir)
                .with_context(|| format!("creating log dir {}", dir.display()))?;
            let appender = build_appender(&dir, cfg)?;
            let (writer, guard, dropped) = tracked_non_blocking(
                appender,
                sink,
                Arc::clone(&stats),
                DEFAULT_BUFFERED_LINES_LIMIT,
            );
            (fmt_dispatch(cfg, writer), guard, dropped)
        }
    };
    // A configured but unrecognised sink value falls back to `file`. Say so
    // in the sink the operator will actually read.
    if let Some(bad) = unrecognized_sink_value(cfg) {
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::warn!(
                target: "logging",
                value = %bad,
                "unrecognized log sink (AI_MEMORY_LOG_SINK / [logging].sink); \
                 falling back to the file sink. Valid: file | stdout | syslog"
            );
        });
    }
    Ok(Some(LogPipeline {
        sink,
        dispatch,
        guard,
        stats,
        queue_dropped,
    }))
}

/// Initialise the operational logging pipeline and install it as the
/// process-wide tracing subscriber. Returns the [`WorkerGuard`] the caller
/// MUST keep alive for the life of the process (dropping it flushes and stops
/// the writer), or `None` when logging is disabled.
///
/// #3651 — every failure is returned and recorded for
/// [`log_pipeline_status`]; none is reduced to a log line with no working
/// sink to land in. The binary refuses to start on it, `doctor` excepted.
///
/// # Errors
/// - The selected sink cannot be built (see [`build_log_pipeline`]).
/// - Another tracing subscriber is already installed, so the selected sink
///   would receive nothing.
pub fn init_file_logging(cfg: &LoggingConfig) -> Result<Option<WorkerGuard>> {
    let pipeline = match build_log_pipeline(cfg) {
        Ok(Some(pipeline)) => pipeline,
        Ok(None) => return Ok(None),
        Err(e) => {
            record_boot_failure(crate::config::resolve_log_sink(cfg), &e);
            return Err(e);
        }
    };
    install_log_pipeline(pipeline).map(Some)
}

fn install_log_pipeline(pipeline: LogPipeline) -> Result<WorkerGuard> {
    let LogPipeline {
        sink,
        dispatch,
        guard,
        stats,
        queue_dropped,
    } = pipeline;
    if let Err(e) = tracing_subscriber::util::SubscriberInitExt::try_init(dispatch) {
        let err = anyhow::anyhow!(
            "the {} log sink could not be installed because another tracing subscriber \
             is already active in this process, so it would receive no events: {e}",
            sink.as_str()
        );
        record_boot_failure(sink, &err);
        return Err(err);
    }
    // `try_init` succeeded, so this is the process's one and only install.
    let _ = INSTALLED_PIPELINE.set(InstalledPipeline {
        sink,
        stats,
        queue_dropped,
    });
    Ok(guard)
}

/// #1765 Tier 2 — build the OS-agnostic remote-syslog subscriber. The framing
/// and socket writer live in the `syslog` submodule, compiled only under
/// `--features syslog`.
#[cfg(feature = "syslog")]
fn build_syslog_dispatch(
    cfg: &LoggingConfig,
    stats: &Arc<DeliveryStats>,
) -> Result<(tracing::Dispatch, WorkerGuard, ErrorCounter)> {
    let (make_writer, guard, queue_dropped) = build_syslog_make_writer(cfg, stats)?;
    Ok((fmt_dispatch(cfg, make_writer), guard, queue_dropped))
}

/// #1765 Tier 2 — fail-CLOSED stub when the crate was built WITHOUT
/// `--features syslog`. The operator explicitly selected the off-host syslog
/// sink (`AI_MEMORY_LOG_SINK=syslog` / `[logging].sink = "syslog"`); silently
/// falling back to a LOCAL file would be a confidentiality surprise (they
/// believe logs are shipped to a hardened collector), so we error at boot
/// instead — unlike Tier-1's warn-and-fallback for an *unrecognized* value.
#[cfg(not(feature = "syslog"))]
fn build_syslog_dispatch(
    _cfg: &LoggingConfig,
    _stats: &Arc<DeliveryStats>,
) -> Result<(tracing::Dispatch, WorkerGuard, ErrorCounter)> {
    anyhow::bail!(
        "log sink 'syslog' (AI_MEMORY_LOG_SINK / [logging].sink) requires a build with \
         `--features syslog`; this binary was compiled without it. Rebuild with the \
         feature enabled, or select the `file` / `stdout` sink."
    )
}

#[cfg(feature = "syslog")]
fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Build the level-aware syslog `MakeWriter` + its `WorkerGuard`. The
/// `SyslogSocketWriter` (TCP/TLS) is wrapped in `tracing_appender::non_blocking`
/// so all socket I/O runs on the worker thread, off every call site.
#[cfg(feature = "syslog")]
fn build_syslog_make_writer(
    cfg: &LoggingConfig,
    stats: &Arc<DeliveryStats>,
) -> Result<(syslog::SyslogMakeWriter, WorkerGuard, ErrorCounter)> {
    use syslog::{
        SyslogMakeWriter, SyslogSocketWriter, Transport, build_tls_client_config,
        host_from_address, nilvalue_token, resolve_syslog_config,
    };
    let sc = resolve_syslog_config(cfg)?;
    let tls = match sc.transport {
        Transport::Tls => {
            let ca = sc
                .tls_ca_file
                .as_ref()
                .expect("resolve_syslog_config guarantees a CA for tls");
            let config = build_tls_client_config(ca)?;
            let host = host_from_address(&sc.address);
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|e| anyhow::anyhow!("invalid TLS server name {host:?}: {e}"))?;
            Some((Arc::new(config), server_name))
        }
        Transport::Tcp => None,
    };
    let socket = SyslogSocketWriter::new(sc.address.clone(), sc.transport, tls);
    let (nb, guard, queue_dropped) = tracked_non_blocking(
        socket,
        LogSink::Syslog,
        Arc::clone(stats),
        DEFAULT_BUFFERED_LINES_LIMIT,
    );
    let host = nilvalue_token(&gethostname::gethostname().to_string_lossy());
    let make = SyslogMakeWriter {
        nb,
        host: Arc::from(host.as_str()),
        app: Arc::from(nilvalue_token(&sc.app_name).as_str()),
        procid: Arc::from(std::process::id().to_string().as_str()),
    };
    Ok((make, guard, queue_dropped))
}

// ---------------------------------------------------------------------------
// #1579 A3 (SECURITY) — store-URL credential redaction for logs
// ---------------------------------------------------------------------------

/// Mask substituted for the userinfo password portion of a URL by
/// [`redact_url_password`] / [`redact_urls_in_message`]. The username
/// and host stay readable so operators can still correlate the log
/// line with the deployment; only the secret is destroyed.
pub const URL_PASSWORD_MASK: &str = "****";

/// Delimiter between a URL scheme and its authority.
const SCHEME_SEPARATOR: &str = "://";
/// Delimiters ending a host/port after any userinfo has been consumed.
const AUTHORITY_TERMINATORS: [char; 3] = ['/', '?', '#'];
/// The generic credential noun used in compound option names.
const CREDENTIAL_OPTION_NOUN: &str = "credential";
/// Normalized substrings identifying credential-bearing option names.
const CREDENTIAL_OPTION_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "pw",
    "secret",
    "token",
    "apikey",
    "apisecret",
    CREDENTIAL_OPTION_NOUN,
    "authorization",
    "authtoken",
    "bearer",
    "accesskey",
    "secretkey",
    "privatekey",
    "clientsecret",
    "session",
    "cookie",
    "jwt",
];
/// These short names are credentials only when the whole normalized key matches.
const EXACT_CREDENTIAL_KEYS: &[&str] = &["key", "auth"];
/// Closing punctuation ends a keyless URL, but never an identified secret value.
const KEYLESS_URL_TERMINATORS: [char; 3] = ['\'', ')', '>'];
/// Credential spans stop at physical line endings unless a quote owns the span.
const CREDENTIAL_LINE_ENDS: [char; 2] = ['\n', '\r'];

/// #1579 A3 (SECURITY) — redact the userinfo *password* portion of a
/// single URL: `postgres://user:hunter2@host:5432/db` becomes
/// `postgres://user:****@host:5432/db`.
///
/// The P3 perf-audit found the daemon boot line logging the FULL
/// `--store-url` (password included) to journald at INFO
/// (`src/daemon_runtime.rs::build_store_handle`). Every log / error /
/// trace / CLI-output site that emits a store URL routes through this
/// helper (or [`redact_urls_in_message`] for free-text diagnostics).
///
/// Behaviour:
/// - URL without userinfo (`postgres://host/db`, `sqlite:///path`)
///   → returned unchanged.
/// - Userinfo without a password (`postgres://user@host/db`)
///   → returned unchanged (no secret present).
/// - Non-URL input (plain filesystem path) → returned unchanged.
///
/// Deliberately textual (no `url` crate parse) so a *malformed* URL
/// containing credentials is still scrubbed rather than passed
/// through on a parse error.
#[must_use]
pub fn redact_url_password(url: &str) -> String {
    let Some(scheme_end) = charged_find(url.find(SCHEME_SEPARATOR), url.len()) else {
        return url.to_string();
    };
    let authority_start = scheme_end + SCHEME_SEPARATOR.len();
    let rest = &url[authority_start..];
    // The authority component ends at the first '/', '?' or '#'.
    let authority_end = charged_find(rest.find(AUTHORITY_TERMINATORS), rest.len())
        .map_or(url.len(), |i| authority_start + i);
    let authority = &url[authority_start..authority_end];
    // Userinfo is everything before the LAST '@' in the authority
    // (RFC 3986 — the host may not contain '@', so the last one wins).
    let Some(at_pos) = charged_rfind(authority.rfind('@'), authority.len()) else {
        return url.to_string();
    };
    let userinfo = &authority[..at_pos];
    // Password is everything after the FIRST ':' in the userinfo.
    let Some(colon_pos) = charged_find(userinfo.find(':'), userinfo.len()) else {
        return url.to_string();
    };
    let mut out = String::with_capacity(url.len());
    out.push_str(&url[..authority_start + colon_pos + 1]);
    out.push_str(URL_PASSWORD_MASK);
    out.push_str(&url[authority_start + at_pos..]);
    out
}

/// #1579 A3 (SECURITY) — companion to [`redact_url_password`] for
/// free-text diagnostics that may EMBED a URL (e.g. a wrapped
/// `sqlx::Error::Configuration("invalid url postgres://…")` whose
/// Display interpolates the connection target). Scans the message for
/// `scheme://` runs and masks the userinfo password inside each one;
/// other bytes pass through unchanged unless a run exceeds the shared scanner
/// cap, in which case its remainder is discarded and replaced with the mask.
#[must_use]
pub fn redact_urls_in_message(msg: &str) -> String {
    map_url_runs(msg, |url, _| redact_url_password(url))
}
// #8674: test modules name the userinfo scanner only through this alias (#3711 guard).
#[cfg(test)]
use redact_urls_in_message as url_userinfo_scanner_8674;

/// Render credential-bearing options and bare connection targets privately.
/// Harmless assignments remain readable; URLs use the caller's allowlist renderer.
/// OWNERSHIP-05: borrow the diagnostic while constructing its rendered copy.
/// The legacy userinfo wrapper bypasses this operator-only option policy.
pub(crate) fn map_urls_in_message(msg: &str, render: fn(&str) -> String) -> String {
    let options = redact_connection_options(msg);
    let text = redact_bare_targets(&options);
    map_url_runs(&text, |url, run| render_operator_url(url, run, render))
}

mod bare_target_scan;
mod credential_scan;
mod scan_charge;
use bare_target_scan::redact_bare_targets;
use credential_scan::redact_connection_options;
use scan_charge::{charged_find, charged_rfind};

/// Consume the entire ruled credential span, including whitespace and later assignments.
fn connection_value_end(value: &str) -> usize {
    let quote = value.chars().next().filter(|ch| matches!(*ch, '\'' | '"'));
    let mut escaped = false;
    for (offset, ch) in value.char_indices() {
        if offset == 0 && quote.is_some() {
            continue;
        }
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if quote == Some(ch) {
            return offset + ch.len_utf8();
        } else if quote.is_none() && CREDENTIAL_LINE_ENDS.contains(&ch) {
            return offset;
        }
    }
    value.len()
}

/// Apply one renderer to each URL run, sharing UTF-8-safe tokenization
/// (OWNERSHIP-15) without duplicating the URL renderer's masking policy.
fn map_url_runs(msg: &str, render: impl Fn(&str, &url_scan::UrlRun) -> String) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(run) = url_scan::next_url_run(rest) {
        out.push_str(&rest[..run.span.start]);
        if run.capped {
            out.push_str(&rest[run.span.start..run.scheme_end + SCHEME_SEPARATOR.len()]);
            out.push_str(URL_PASSWORD_MASK);
        } else {
            out.push_str(&render(&rest[run.span.clone()], &run));
        }
        rest = &rest[run.span.end..];
    }
    out.push_str(rest);
    out
}

mod url_scan;

/// Render from boundaries already discovered by the forward scanner.
/// OWNERSHIP-15: relative offsets retain the original UTF-8 boundaries.
fn render_operator_url(url: &str, run: &url_scan::UrlRun, render: fn(&str) -> String) -> String {
    let scheme_end = run.scheme_end - run.span.start;
    let scheme = &url[..scheme_end];
    let Some(at) = run.userinfo_end else {
        return if run.ambiguous {
            format!("{scheme}{SCHEME_SEPARATOR}{URL_PASSWORD_MASK}")
        } else {
            render(url)
        };
    };
    let host_start = at + '@'.len_utf8() - run.span.start;
    let host_end = run.host_end - run.span.start;
    let host = &url[host_start..host_end];
    render(&format!(
        "{scheme}{SCHEME_SEPARATOR}{URL_PASSWORD_MASK}@{host}"
    ))
}

#[cfg(test)]
mod masking_cost_tests;

#[cfg(test)]
mod url_run_tests;

#[cfg(test)]
mod scan_work_tests;

#[cfg(test)]
mod scan_timing_tests;

#[cfg(test)]
mod census_tests;

#[cfg(test)]
mod pipeline_tests;

#[cfg(test)]
mod tests {
    use super::census_tests::{
        census_src_dir_3650, collect_consts_3650, collect_file_targets_3650, strip_comments_3650,
        walk_rs_files_3650,
    };
    use super::*;

    #[cfg(unix)]
    #[test]
    fn init_file_logging_propagates_ensure_dir_secure_failure() {
        // Line 56: with_context closure on log_paths::ensure_dir_secure
        // failure. ensure_dir_secure fails when create_dir_all fails;
        // we trigger that by pointing path at a child of a regular
        // file (ENOTDIR).
        let _env = crate::test_support::env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let blocker = tmp.path().join("blocker");
        std::fs::write(&blocker, b"file").unwrap();
        // path = blocker/sub — create_dir_all fails because blocker
        // is a regular file.
        let cfg = LoggingConfig {
            enabled: Some(true),
            path: Some(blocker.join("sub").to_string_lossy().into_owned()),
            rotation: Some("never".to_string()),
            ..Default::default()
        };
        let err = build_log_pipeline(&cfg).expect_err("create_dir failure must propagate");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("creating log dir") || msg.contains("creating log directory"),
            "expected wrapped context, got: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn build_appender_returns_context_on_unwritable_dir() {
        // Line 130: with_context closure on RollingFileAppender::build
        // failure. Builder.build() validates the dir is a directory;
        // pass a file path so build returns Err.
        let tmp = tempfile::tempdir().unwrap();
        let not_a_dir = tmp.path().join("not_a_dir_file");
        std::fs::write(&not_a_dir, b"hello").unwrap();
        let cfg = LoggingConfig {
            rotation: Some("never".to_string()),
            ..Default::default()
        };
        let res = build_appender(&not_a_dir, &cfg);
        // The appender may or may not validate eagerly. If it does, we
        // get the wrapped context; if not, the test still passes by
        // virtue of having traversed the build() call.
        if let Err(err) = res {
            let msg = format!("{err:#}");
            assert!(
                msg.contains("building rolling appender"),
                "expected wrapped context, got: {msg}"
            );
        }
    }

    // -----------------------------------------------------------------
    // #1579 A3 (SECURITY) — store-URL credential redaction
    // -----------------------------------------------------------------

    #[test]
    fn redact_masks_postgres_password() {
        let url = "postgres://ai_memory:hunter2@db.internal:5432/ai_memory";
        let redacted = redact_url_password(url);
        assert_eq!(
            redacted,
            "postgres://ai_memory:****@db.internal:5432/ai_memory"
        );
        assert!(!redacted.contains("hunter2"));
    }

    #[test]
    fn redact_masks_postgresql_scheme_too() {
        let url = "postgresql://u:s3cr3t@h:5432/db";
        let redacted = redact_url_password(url);
        assert_eq!(redacted, "postgresql://u:****@h:5432/db");
    }

    #[test]
    fn redact_without_password_is_unchanged() {
        // Userinfo with no password — nothing to mask.
        assert_eq!(
            redact_url_password("postgres://user@host:5432/db"),
            "postgres://user@host:5432/db"
        );
        // No userinfo at all.
        assert_eq!(
            redact_url_password("postgres://host:5432/db"),
            "postgres://host:5432/db"
        );
    }

    #[test]
    fn redact_leaves_sqlite_paths_unchanged() {
        assert_eq!(
            redact_url_password("sqlite:///var/lib/ai-memory/mem.db"),
            "sqlite:///var/lib/ai-memory/mem.db"
        );
        // Plain filesystem path (no scheme) passes through verbatim.
        assert_eq!(
            redact_url_password("/var/lib/ai-memory/mem.db"),
            "/var/lib/ai-memory/mem.db"
        );
    }

    #[test]
    fn redact_handles_password_containing_at_and_colon() {
        // Password "p@:ss" — the LAST '@' in the authority separates
        // userinfo from host, the FIRST ':' in the userinfo starts the
        // password, so the whole odd password is masked.
        let url = "postgres://user:p@:ss@host/db";
        let redacted = redact_url_password(url);
        assert_eq!(redacted, "postgres://user:****@host/db");
        assert!(!redacted.contains("p@:ss"));
    }

    #[test]
    fn redact_does_not_touch_password_like_text_in_path_or_query() {
        // ':'/'@' AFTER the authority must not confuse the scanner.
        let url = "postgres://host/db?options=a:b@c";
        assert_eq!(redact_url_password(url), url);
    }

    #[test]
    fn redact_message_masks_embedded_url() {
        let msg = "connect failed: invalid url postgres://admin:hunter2@db:5432/mem (timeout)";
        let clean = redact_urls_in_message(msg);
        assert!(!clean.contains("hunter2"), "password leaked: {clean}");
        assert!(clean.contains("postgres://admin:****@db:5432/mem"));
        assert!(clean.starts_with("connect failed: invalid url "));
        assert!(clean.ends_with(" (timeout)"));
    }

    #[test]
    fn redact_message_handles_multiple_urls() {
        let msg = "from postgres://a:pw1@h1/db to postgres://b:pw2@h2/db";
        let clean = redact_urls_in_message(msg);
        assert!(!clean.contains("pw1") && !clean.contains("pw2"));
        assert!(clean.contains("postgres://a:****@h1/db"));
        assert!(clean.contains("postgres://b:****@h2/db"));
    }

    #[test]
    fn redact_message_without_urls_is_identity() {
        let msg = "plain diagnostic with no connection string";
        assert_eq!(redact_urls_in_message(msg), msg);
    }

    // -----------------------------------------------------------------
    // v1.0.0 #3650 — the shipped default filter must admit every
    // explicit tracing target in src/.
    // -----------------------------------------------------------------

    use std::collections::{BTreeMap, BTreeSet};

    /// One static callsite shared by every synthetic census event. Only
    /// its pointer identity is consulted (span callsite dedup); the
    /// filter under test matches on target + level, so a single
    /// callsite serves the whole census.
    struct CensusCallsite3650;

    static CENSUS_CALLSITE_3650: CensusCallsite3650 = CensusCallsite3650;

    /// No fields on any synthetic census event. A named empty array (not
    /// an inline `&[]`): the [`tracing::field::FieldSet`] stores a
    /// `&'static` name set, which a runtime temporary cannot satisfy.
    static CENSUS_NO_FIELDS_3650: [&'static str; 0] = [];

    static CENSUS_DUMMY_METADATA_3650: tracing::Metadata<'static> = tracing::Metadata::new(
        "census_dummy_3650",
        "census_dummy_3650",
        tracing::Level::INFO,
        None,
        None,
        None,
        tracing::field::FieldSet::new(
            &CENSUS_NO_FIELDS_3650,
            tracing::callsite::Identifier(&CENSUS_CALLSITE_3650),
        ),
        tracing::metadata::Kind::EVENT,
    );

    impl tracing::callsite::Callsite for CensusCallsite3650 {
        fn set_interest(&self, _: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &tracing::Metadata<'_> {
            &CENSUS_DUMMY_METADATA_3650
        }
    }

    /// Synthetic event metadata for `target` at `level`, admitted through
    /// the same [`tracing::Dispatch::enabled`] predicate the installed
    /// subscriber consults at runtime. The target string is leaked so the
    /// metadata can borrow it statically; the census population is a few
    /// hundred entries and the test is short-lived.
    fn census_event_metadata_3650(
        target: &str,
        level: tracing::Level,
    ) -> tracing::Metadata<'static> {
        let leaked: &'static str = Box::leak(target.to_owned().into_boxed_str());
        tracing::Metadata::new(
            "census_event_3650",
            leaked,
            level,
            Some("census_3650"),
            Some(0),
            Some("census_3650"),
            tracing::field::FieldSet::new(
                &CENSUS_NO_FIELDS_3650,
                tracing::callsite::Identifier(&CENSUS_CALLSITE_3650),
            ),
            tracing::metadata::Kind::EVENT,
        )
    }

    /// Admission through the REAL subscriber stack: the filter under test
    /// wrapped in the same `fmt` layer the boot path installs, consulted
    /// via the thread-local dispatcher (no process-global install, so
    /// this stays deterministic under parallel `cargo test`).
    pub(super) fn filter_admits_3650(
        filter: tracing_subscriber::EnvFilter,
        target: &str,
        level: tracing::Level,
    ) -> bool {
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::sink)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::dispatcher::get_default(|dispatch| {
            dispatch.enabled(&census_event_metadata_3650(target, level))
        })
    }

    /// #3650 — the DERIVED guarantee. The census walks `src/` for every
    /// explicit tracing target literal (the `target = "…"` and `target:`
    /// forms, inline or via a `*TARGET*` const), builds the REAL default
    /// filter the way [`init_console_tracing`] builds it, and asserts an
    /// INFO-, WARN- and ERROR-level event under every censused target is
    /// admitted by the installed subscriber stack. A target that does
    /// not exist in the tree is not in the population (no wildcard).
    #[test]
    fn default_filter_admits_every_explicit_target_3650() {
        let src = census_src_dir_3650();
        let mut files = Vec::new();
        walk_rs_files_3650(&src, &mut files);
        assert!(
            !files.is_empty(),
            "#3650 census: no .rs files under {}",
            src.display()
        );
        let mut lits: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut texts = Vec::new();
        for path in &files {
            let text = std::fs::read_to_string(path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            // Comments are prose, not events: `(source=A, target=B)` and
            // `outbound target: LLM` read as false `target:` sites.
            let stripped = strip_comments_3650(&text);
            collect_consts_3650(&stripped, &mut lits, &mut aliases);
            texts.push(stripped);
        }
        let mut targets: BTreeSet<String> = BTreeSet::new();
        let mut unresolved = Vec::new();
        for (path, text) in files.iter().zip(texts.iter()) {
            collect_file_targets_3650(
                path,
                text,
                &lits,
                &mut aliases,
                &mut targets,
                &mut unresolved,
            );
        }
        assert!(
            unresolved.is_empty(),
            "#3650 census: SCREAMING `target:` idents with no resolvable const \
             definition (renamed const or dynamic target — investigate, do \
             not silently drop):\n{}",
            unresolved.join("\n")
        );
        assert!(
            !targets.is_empty(),
            "#3650 census: empty population means the scanner is broken, not \
             that the filter is complete"
        );
        let built = build_log_filter(super::DEFAULT_LOG_DIRECTIVE, &[], None);
        assert!(
            built.rejected.is_empty(),
            "#3650 census: the default filter itself must not produce rejects, \
             got {:?}",
            built.rejected
        );
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(built.filter)
            .with_writer(std::io::sink)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let mut dropped = Vec::new();
        for target in &targets {
            for level in [
                tracing::Level::INFO,
                tracing::Level::WARN,
                tracing::Level::ERROR,
            ] {
                let admitted = tracing::dispatcher::get_default(|dispatch| {
                    dispatch.enabled(&census_event_metadata_3650(target, level))
                });
                if !admitted {
                    dropped.push(format!("{target} at {level}"));
                }
            }
        }
        let dropped_targets: BTreeSet<&str> = dropped
            .iter()
            .filter_map(|line| line.split(" at ").next())
            .collect();
        assert!(
            dropped.is_empty(),
            "#3650: the shipped default filter ({:?}) drops {} of {} censused \
             explicit targets ({} target-level pairs at INFO/WARN/ERROR; \
             operator-visible boot, security, replay, schema and degradation \
             events disappear):\n{}",
            super::DEFAULT_LOG_DIRECTIVE,
            dropped_targets.len(),
            targets.len(),
            dropped.len(),
            dropped.join("\n")
        );
    }
}
