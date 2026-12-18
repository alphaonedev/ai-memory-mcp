// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Delivery tracking wrapper, non-blocking worker helper, and pipeline types.

use std::io::{self, Write};
use std::sync::Arc;

use tracing_appender::non_blocking::{ErrorCounter, NonBlocking, NonBlockingBuilder, WorkerGuard};

use crate::config::{LogSink, LoggingConfig};

use super::DeliveryStats;
use super::filter::level_filter_or_info_fallback;

/// #3651 — minimum spacing between two stderr diagnostics about a failing
/// sink. The first failure is reported at once; later ones inside the window
/// are counted and folded into the next report, so a dead collector cannot
/// flood the one channel that still works.
pub(super) const SINK_DIAGNOSTIC_INTERVAL_MS: u64 = 60_000;

pub(crate) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// #3651 — the stderr line reported when a sink fails to deliver. Stderr is a
/// channel independent of every sink: the file and syslog sinks never write
/// to it, and the stdout sink writes to a different stream.
pub(super) fn sink_failure_diagnostic(sink: LogSink, err: &io::Error, suppressed: u64) -> String {
    format!(
        "ai-memory: the {} log sink failed to deliver a record: {err} \
         ({suppressed} further failures since the previous report); records are \
         being dropped, see {}",
        sink.as_str(),
        crate::metrics::LOG_WRITE_FAILURES_TOTAL
    )
}

/// #3651 — wraps the destination writer that runs on the non-blocking worker.
///
/// The `tracing_appender` worker discards write errors without a trace. This
/// wrapper is where they become visible: every record is counted as delivered
/// or failed, and failures are reported on stderr at most once per
/// [`SINK_DIAGNOSTIC_INTERVAL_MS`]. The error is then swallowed, because the
/// pipeline is lossy by design and must never stall or stop the worker.
pub(super) struct DeliveryTracker<W> {
    pub(super) inner: W,
    pub(super) sink: LogSink,
    pub(super) stats: Arc<DeliveryStats>,
}

impl<W: Write> DeliveryTracker<W> {
    fn note_failure(&self, err: &io::Error) {
        if let Some(suppressed) = self.stats.record_failure(now_unix_ms()) {
            // Nothing is left to report a failing stderr to.
            let _ = writeln!(
                io::stderr(),
                "{}",
                sink_failure_diagnostic(self.sink, err, suppressed)
            );
        }
    }
}

impl<W: Write> Write for DeliveryTracker<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self.inner.write_all(buf) {
            Ok(()) => self.stats.record_success(now_unix_ms()),
            Err(e) => self.note_failure(&e),
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Err(e) = self.inner.flush() {
            self.note_failure(&e);
        }
        Ok(())
    }
}

/// Wrap `inner` in a [`DeliveryTracker`] behind a lossy non-blocking worker
/// and keep the worker's queue-overflow counter, which `tracing_appender`
/// otherwise leaves unobserved.
pub(super) fn tracked_non_blocking<W: Write + Send + 'static>(
    inner: W,
    sink: LogSink,
    stats: Arc<DeliveryStats>,
    buffered_lines_limit: usize,
) -> (NonBlocking, WorkerGuard, ErrorCounter) {
    let (writer, guard) = NonBlockingBuilder::default()
        .lossy(true)
        .buffered_lines_limit(buffered_lines_limit)
        .finish(DeliveryTracker { inner, sink, stats });
    let queue_dropped = writer.error_counter();
    (writer, guard, queue_dropped)
}

/// Build the fmt subscriber for `cfg` over `writer` (level + structured).
pub(super) fn fmt_dispatch<W>(cfg: &LoggingConfig, writer: W) -> tracing::Dispatch
where
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    let level = cfg.level.as_deref().unwrap_or("info");
    let builder = tracing_subscriber::fmt()
        .with_env_filter(level_filter_or_info_fallback(level))
        .with_writer(writer);
    if cfg.structured.unwrap_or(false) {
        tracing::Dispatch::new(builder.json().finish())
    } else {
        tracing::Dispatch::new(builder.finish())
    }
}

/// #3651 — whether the operational log pipeline is running in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogPipelineState {
    /// `[logging].enabled` is off, or nothing initialised logging here.
    NotConfigured,
    /// The selected sink is this process's log destination.
    Active,
    /// The selected sink could not be initialised; see
    /// [`LogPipelineStatus::failure`].
    Failed,
}

/// #3651 — a snapshot of the log pipeline. Counters are `None` unless the
/// pipeline is [`LogPipelineState::Active`]: a number nothing measured is
/// never reported as zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogPipelineStatus {
    /// Whether the pipeline is running.
    pub state: LogPipelineState,
    /// The sink the configuration selected, when logging is enabled.
    pub sink: Option<LogSink>,
    /// Records written to the destination without error.
    pub records_delivered: Option<u64>,
    /// Failed writes and flushes; each one lost at least one record.
    pub write_failures: Option<u64>,
    /// Records dropped because the worker queue was full.
    pub queue_dropped: Option<u64>,
    /// Wall-clock time of the most recent successful delivery.
    pub last_delivery_unix_ms: Option<u64>,
    /// Why initialisation failed, when [`LogPipelineState::Failed`].
    pub failure: Option<String>,
}

impl LogPipelineStatus {
    pub(super) fn active(
        sink: LogSink,
        stats: &DeliveryStats,
        queue_dropped: &ErrorCounter,
    ) -> Self {
        Self {
            state: LogPipelineState::Active,
            sink: Some(sink),
            records_delivered: Some(stats.delivered()),
            write_failures: Some(stats.write_failures()),
            queue_dropped: Some(u64::try_from(queue_dropped.dropped_lines()).unwrap_or(u64::MAX)),
            last_delivery_unix_ms: stats.last_success_unix_ms(),
            failure: None,
        }
    }
}

/// #3651 — a fully built logging pipeline that is not yet the process-wide
/// subscriber. [`super::init_file_logging`] installs one; tests drive one through
/// [`tracing::dispatcher::with_default`] without touching global state.
#[derive(Debug)]
pub struct LogPipeline {
    pub(super) sink: LogSink,
    pub(super) dispatch: tracing::Dispatch,
    pub(super) guard: WorkerGuard,
    pub(super) stats: Arc<DeliveryStats>,
    pub(super) queue_dropped: ErrorCounter,
}

impl LogPipeline {
    /// The sink this pipeline writes to.
    #[must_use]
    pub fn sink(&self) -> LogSink {
        self.sink
    }

    /// The subscriber, for scoped use with [`tracing::dispatcher::with_default`].
    #[must_use]
    pub fn dispatch(&self) -> &tracing::Dispatch {
        &self.dispatch
    }

    /// Current delivery counters of this pipeline.
    #[must_use]
    pub fn status(&self) -> LogPipelineStatus {
        LogPipelineStatus::active(self.sink, &self.stats, &self.queue_dropped)
    }

    /// Stop the worker, flushing everything already queued.
    pub fn shutdown(self) {
        drop(self.guard);
    }
}

/// #3651 — the message the binary prints when it refuses to start because
/// the configured log sink failed.
#[must_use]
pub fn boot_refusal_message(err: &anyhow::Error) -> String {
    format!(
        "ai-memory: refusing to start: [logging] is enabled but its sink could not be \
         initialised: {err:#}\n  Fix the sink ([logging] in config.toml, AI_MEMORY_LOG_SINK), \
         select another sink, or set [logging].enabled = false. `ai-memory doctor` still \
         runs and reports this."
    )
}
