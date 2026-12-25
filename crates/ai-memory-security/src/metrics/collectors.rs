// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{IntCounter, IntGauge};

/// #3651 — failed writes and flushes of the operational log sink. Named by
/// the sink's stderr diagnostic so an operator can go from one to the other.
pub const LOG_WRITE_FAILURES_TOTAL: &str = "ai_memory_log_write_failures_total";

/// #3651 — the operational log pipeline's state and delivery counters. They
/// are owned by the worker-side writer in [`crate::logging`], so this
/// collector reads a snapshot at scrape time rather than mirroring them into
/// separately-updated metrics that could drift. The counters are emitted only
/// while a pipeline is active: a number nothing measured is never exposed as
/// zero.
pub(super) struct LogPipelineCollector {
    active: IntGauge,
    delivered: IntCounter,
    write_failures: IntCounter,
    queue_dropped: IntCounter,
    last_delivery: IntGauge,
    // Serialises scrapes: a counter is reset and re-set per collect.
    scrape: std::sync::Mutex<()>,
}

impl LogPipelineCollector {
    pub(super) fn new() -> prometheus::Result<Self> {
        Ok(Self {
            active: IntGauge::new(
                "ai_memory_log_pipeline_active",
                "1 when the configured operational log sink is installed and \
                 receiving events; 0 when logging is disabled. A sink that fails at \
                 boot refuses the boot, so a running daemon never reports a failed \
                 sink here; `ai-memory doctor` does (#3651).",
            )?,
            delivered: IntCounter::new(
                "ai_memory_log_records_delivered_total",
                "Log records written to the configured sink without error (#3651).",
            )?,
            write_failures: IntCounter::new(
                LOG_WRITE_FAILURES_TOTAL,
                "Failed writes and flushes of the configured log sink; each lost at \
                 least one record (#3651).",
            )?,
            queue_dropped: IntCounter::new(
                "ai_memory_log_queue_dropped_total",
                "Log records dropped because the sink's worker queue was full (#3651).",
            )?,
            last_delivery: IntGauge::new(
                "ai_memory_log_last_delivery_seconds",
                "UNIX time of the most recent successful log delivery. Absent until \
                 the first delivery: there is no time to report yet (#3651).",
            )?,
            scrape: std::sync::Mutex::new(()),
        })
    }
}

impl Collector for LogPipelineCollector {
    fn desc(&self) -> Vec<&Desc> {
        [
            self.active.desc(),
            self.delivered.desc(),
            self.write_failures.desc(),
            self.queue_dropped.desc(),
            self.last_delivery.desc(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.families_for(&crate::logging::log_pipeline_status())
    }
}

impl LogPipelineCollector {
    /// Render `status` as metric families. A value nothing measured is
    /// omitted, never rendered as `0`: absence is how a series says
    /// "unknown", and a consumer does arithmetic on any number it sees.
    pub(super) fn families_for(
        &self,
        status: &crate::logging::LogPipelineStatus,
    ) -> Vec<MetricFamily> {
        let _serialised = self
            .scrape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_active = status.state == crate::logging::LogPipelineState::Active;
        self.active.set(i64::from(is_active));
        let mut families = self.active.collect();
        if !is_active {
            return families;
        }
        for (counter, value) in [
            (&self.delivered, status.records_delivered),
            (&self.write_failures, status.write_failures),
            (&self.queue_dropped, status.queue_dropped),
        ] {
            let Some(value) = value else { continue };
            counter.reset();
            counter.inc_by(value);
            families.extend(counter.collect());
        }
        // No series until the first successful delivery. A `0` here would be
        // 1970-01-01, so `time() - ai_memory_log_last_delivery_seconds > 300`
        // would fire on every fresh node and then be muted.
        if let Some(ms) = status.last_delivery_unix_ms {
            self.last_delivery
                .set(i64::try_from(ms / 1000).unwrap_or(i64::MAX));
            families.extend(self.last_delivery.collect());
        }
        families
    }
}

/// #3975 — the flat audit trail's state and delivery counters. Like the #3651
/// log collector, it reads a snapshot at scrape time from the counters the
/// writer owns (`RuntimeContext::audit.delivery`), so nothing can drift, and a
/// value nothing measured is omitted rather than rendered as `0`.
pub(super) struct AuditTrailCollector {
    active: IntGauge,
    written: IntCounter,
    write_failures: IntCounter,
    last_write: IntGauge,
    latched: IntGauge,
    // Serialises scrapes: a counter is reset and re-set per collect.
    scrape: std::sync::Mutex<()>,
}

impl AuditTrailCollector {
    pub(super) fn new() -> prometheus::Result<Self> {
        Ok(Self {
            active: IntGauge::new(
                "ai_memory_audit_trail_active",
                "1 when the flat audit trail ([audit].enabled) is recording in this \
                 process; 0 when auditing is off. An enabled trail that cannot \
                 initialise refuses the boot (#3651), so a running daemon reports \
                 0 only when auditing is off (#3975).",
            )?,
            written: IntCounter::new(
                "ai_memory_audit_records_written_total",
                "Audit events written and flushed without error (#3975).",
            )?,
            write_failures: IntCounter::new(
                crate::audit::AUDIT_WRITE_FAILURES_TOTAL,
                "Audit writes or flushes that failed; each may be a lost event. A \
                 failed flush whose line reached the file leaves no gap, so run \
                 `ai-memory audit verify` for the actual gaps (#3975).",
            )?,
            last_write: IntGauge::new(
                "ai_memory_audit_last_write_seconds",
                "UNIX time of the most recent successful audit write. Absent until \
                 the first write: there is no time to report yet (#3975).",
            )?,
            latched: IntGauge::new(
                crate::audit::AUDIT_TRAIL_LATCHED_GAUGE,
                "1 while this process refuses mutating operations because its audit \
                 trail failed under AI_MEMORY_REQUIRE_AUDIT_TRAIL; 0 otherwise. \
                 Exported only when that mode is on (#4400).",
            )?,
            scrape: std::sync::Mutex::new(()),
        })
    }

    /// Render `status` as metric families; a value nothing measured is
    /// omitted, never rendered as `0`.
    pub(super) fn families_for(
        &self,
        status: &crate::audit::AuditTrailStatus,
    ) -> Vec<MetricFamily> {
        let _serialised = self
            .scrape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_active = status.state == crate::audit::AuditTrailState::Active;
        self.active.set(i64::from(is_active));
        let mut families = self.active.collect();
        // #4400 — the latch is meaningful only when the mode is on.
        if status.fail_closed {
            self.latched.set(i64::from(status.latched));
            families.extend(self.latched.collect());
        }
        if !is_active {
            return families;
        }
        for (counter, value) in [
            (&self.written, status.records_written),
            (&self.write_failures, status.write_failures),
        ] {
            let Some(value) = value else { continue };
            counter.reset();
            counter.inc_by(value);
            families.extend(counter.collect());
        }
        if let Some(ms) = status.last_write_unix_ms {
            self.last_write
                .set(i64::try_from(ms / 1000).unwrap_or(i64::MAX));
            families.extend(self.last_write.collect());
        }
        families
    }
}

impl Collector for AuditTrailCollector {
    fn desc(&self) -> Vec<&Desc> {
        [
            self.active.desc(),
            self.written.desc(),
            self.write_failures.desc(),
            self.last_write.desc(),
            self.latched.desc(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.families_for(&crate::audit::audit_trail_status())
    }
}

/// `#10830` (`SRE-P1-2`) — live PostgreSQL connection pool metrics read at
/// scrape time from [`crate::runtime_context::RuntimeContext::pg_pool_snapshot`].
/// Emits ZERO series when no `PostgresStore` is live (SQLite deployments or
/// after pool drop), matching `LogPipelineCollector`'s honesty contract.
pub(super) struct PgPoolCollector {
    total: IntGauge,
    idle: IntGauge,
    active: IntGauge,
    max_connections: IntGauge,
    scrape: std::sync::Mutex<()>,
}

impl PgPoolCollector {
    pub(super) fn new() -> prometheus::Result<Self> {
        Ok(Self {
            total: IntGauge::new(
                "ai_memory_pg_pool_connections_total",
                "Current total SQLx PostgreSQL pool connections (active + idle; #10830 SRE-P1-2).",
            )?,
            idle: IntGauge::new(
                "ai_memory_pg_pool_connections_idle",
                "Current idle SQLx PostgreSQL pool connections (#10830 SRE-P1-2).",
            )?,
            active: IntGauge::new(
                "ai_memory_pg_pool_connections_active",
                "Current active (checked-out) SQLx PostgreSQL pool connections (#10830 SRE-P1-2).",
            )?,
            max_connections: IntGauge::new(
                "ai_memory_pg_pool_max_connections",
                "Configured maximum SQLx PostgreSQL pool connections (#10830 SRE-P1-2).",
            )?,
            scrape: std::sync::Mutex::new(()),
        })
    }

    pub(super) fn families_for(
        &self,
        snapshot: Option<crate::runtime_context::PgPoolSnapshot>,
    ) -> Vec<MetricFamily> {
        let Some(snap) = snapshot else {
            return Vec::new();
        };
        let _serialised = self
            .scrape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let total = i64::from(snap.total);
        let idle = i64::try_from(snap.idle).unwrap_or(i64::MAX);
        let active = total.saturating_sub(idle).max(0);
        let max_conns = i64::from(snap.max_connections);
        self.total.set(total);
        self.idle.set(idle);
        self.active.set(active);
        self.max_connections.set(max_conns);
        let mut families = Vec::with_capacity(4);
        families.extend(self.total.collect());
        families.extend(self.idle.collect());
        families.extend(self.active.collect());
        families.extend(self.max_connections.collect());
        families
    }
}

impl Collector for PgPoolCollector {
    fn desc(&self) -> Vec<&Desc> {
        [
            self.total.desc(),
            self.idle.desc(),
            self.active.desc(),
            self.max_connections.desc(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.families_for(crate::runtime_context::RuntimeContext::global().pg_pool_snapshot())
    }
}
