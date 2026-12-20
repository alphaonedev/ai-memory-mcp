// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Periodic certificate renewal tick and listener hot-reload reporting
//! (`#3709`, `#10292`, `#10308`, `#10330`).

use std::path::Path;

use super::local::ensure_local_tls_reported;
use super::types::{NotDurableReport, Outcome, RENEWAL_WINDOW_DAYS};

/// #10292 — what one certificate-renewal tick of the daemon did. Every arm
/// is logged by [`renewal_tick`]; the value is returned so the decision is
/// testable.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RenewalTick {
    /// The leaf was re-issued and the listener now serves it.
    Reloaded,
    /// The leaf was re-issued, is complete on disk and the listener now
    /// serves it, but a file is not confirmed durable.
    ReloadedNotDurable,
    /// The leaf was re-issued and is durable, but the listener could not
    /// load it.
    ReloadFailed,
    /// #10308 — the leaf was re-issued and is complete on disk, but a file
    /// is not confirmed durable and the listener could not load it.
    ReloadFailedNotDurable,
    /// Nothing was re-issued and the leaf is inside its renewal window.
    InsideWindow,
    /// Nothing was re-issued and the leaf is current.
    Current,
    /// Generation or renewal failed; the listener keeps its certificate.
    Failed,
}

/// #10308 — the log text of each [`RenewalTick`] arm, computed from the
/// arm and the durability `report` of the files the tick wrote. A re-issued
/// leaf whose files are not confirmed durable says so whatever the reload
/// did. `None` for `Current`, which logs nothing.
#[must_use]
pub(crate) fn renewal_tick_message(tick: RenewalTick, report: &NotDurableReport) -> Option<String> {
    let remedy = crate::transit_encryption::REMEDY_TLS_RENEW;
    match tick {
        RenewalTick::Reloaded => {
            Some("#3709: renewed the local server certificate and reloaded the listener".to_owned())
        }
        RenewalTick::ReloadedNotDurable => Some(format!(
            "#3709: renewed, not confirmed durable: {report}; reloaded the listener (#10214)"
        )),
        RenewalTick::ReloadFailed => Some(format!(
            "#3709: renewed the certificate but the listener could not reload it; restart \
             the daemon or {remedy}"
        )),
        RenewalTick::ReloadFailedNotDurable => Some(format!(
            "#3709: renewed, not confirmed durable: {report}; the listener could not reload \
             it; restart the daemon or {remedy} (#10308)"
        )),
        RenewalTick::InsideWindow => Some(format!(
            "#3709: the local server certificate is inside its renewal window; {remedy}"
        )),
        RenewalTick::Current => None,
        RenewalTick::Failed => Some(format!(
            "#3709: certificate renewal FAILED; the listener keeps its current certificate \
             and will REFUSE at the next boot once it expires — fix now: {remedy}"
        )),
    }
}

/// #10308 — the tick of a re-issued leaf, from the listener `reload` result
/// and the durability `report` of the files written, logged with
/// [`renewal_tick_message`]. Durability is reported apart from the reload
/// outcome on both reload arms (the #10292 settled decision).
pub(super) fn reissued_tick(
    reload: std::io::Result<()>,
    report: &NotDurableReport,
    days_valid: i64,
) -> RenewalTick {
    let tick = match (&reload, report.is_empty()) {
        (Ok(()), true) => RenewalTick::Reloaded,
        (Ok(()), false) => RenewalTick::ReloadedNotDurable,
        (Err(_), true) => RenewalTick::ReloadFailed,
        (Err(_), false) => RenewalTick::ReloadFailedNotDurable,
    };
    let message = renewal_tick_message(tick, report).unwrap_or_default();
    match reload {
        Ok(()) => tracing::warn!(
            target: crate::transit_encryption::TRACING_TARGET,
            days_valid,
            "{message}"
        ),
        // #10330: every cause of the chain. `std::io::Error` ignores `{:#}`,
        // so the anyhow form renders its `source()` chain.
        Err(e) => tracing::error!(
            target: crate::transit_encryption::TRACING_TARGET,
            error = %format_args!("{:#}", anyhow::Error::from(e)),
            "{message}"
        ),
    }
    tick
}

/// #10292 — one renewal tick: ensure the local leaf under `key_dir` for
/// `host` and, when it was re-issued, reload `reload` from it. A leaf
/// written but not confirmed durable is the complete after-state, so the
/// listener is reloaded exactly as for a durable one and the tick logs
/// "renewed, not confirmed durable" with the report — never "FAILED"; a
/// reload that fails names the report too (#10308).
pub(crate) async fn renewal_tick(
    reload: &axum_server::tls_rustls::RustlsConfig,
    key_dir: &Path,
    host: &str,
) -> RenewalTick {
    let (local, report) = match ensure_local_tls_reported(key_dir, host) {
        Ok(pair) => pair,
        Err(e) => {
            let message = renewal_tick_message(RenewalTick::Failed, &NotDurableReport::new())
                .unwrap_or_default();
            // #10330 / #10335: `{e:#}` prints every cause, so the failed
            // write and its root cause follow the kept-files report.
            tracing::error!(
                target: crate::transit_encryption::TRACING_TARGET,
                error = %format_args!("{e:#}"),
                "{message}"
            );
            return RenewalTick::Failed;
        }
    };
    let reissued = match local.outcome {
        Outcome::Renewed { .. } | Outcome::Generated => true,
        Outcome::Reused | Outcome::OperatorSupplied => false,
    };
    if !reissued {
        // Nothing was written, so nothing can be not durable.
        if local.leaf_days_remaining <= RENEWAL_WINDOW_DAYS {
            let message =
                renewal_tick_message(RenewalTick::InsideWindow, &report).unwrap_or_default();
            tracing::warn!(
                target: crate::transit_encryption::TRACING_TARGET,
                days_remaining = local.leaf_days_remaining,
                "{message}"
            );
            return RenewalTick::InsideWindow;
        }
        return RenewalTick::Current;
    }
    let reloaded = reload
        .reload_from_pem_file(&local.cert_path, &local.key_path)
        .await;
    reissued_tick(reloaded, &report, local.leaf_days_remaining)
}
