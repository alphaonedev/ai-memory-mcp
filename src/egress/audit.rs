// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Best-effort signed audit emission for refused inference-plane egress.

use anyhow::Result;
use rusqlite::Connection;

use super::policy::EgressClass;

/// Append a signed refusal row for a refused inference-plane egress to the
/// append-only `signed_events` chain. Substrate-emitted: daemon-signed
/// when an audit key is enrolled, else `unsigned` — the same posture as
/// the `reflection.decorrelation_refused` precedent. The `payload_hash`
/// commits the class, the (non-secret) target, and the reason.
///
/// # Errors
///
/// Propagates the underlying `append_signed_event` error (typically a
/// sqlite failure). Callers treat the audit emission as best-effort and
/// WARN on error rather than failing the boot path.
pub fn emit_inference_egress_refusal(
    conn: &Connection,
    class: EgressClass,
    target: &str,
    agent_id: &str,
    reason: &str,
) -> Result<()> {
    use crate::signed_events::{
        SignedEvent, append_signed_event, event_types::EGRESS_INFERENCE_REFUSED, payload_hash,
    };
    // Canonical pre-image over the non-secret fields.
    let preimage = format!(
        "egress-refusal|class={}|target={}|reason={}",
        class.as_str(),
        target,
        reason
    );
    let event = SignedEvent::with_daemon_signature(
        payload_hash(preimage.as_bytes()),
        agent_id.to_string(),
        EGRESS_INFERENCE_REFUSED.to_string(),
        chrono::Utc::now().to_rfc3339(),
        None,
    );
    append_signed_event(conn, &event)
}

/// #9175 D-L2 — a NOT-recorded line must never be lost. `tracing::warn!`
/// reaches the daemon's subscriber; a one-shot verb that installed none
/// (atomise, reembed, mcp, reload) gets the same line on stderr, never on
/// stdout (the MCP stdio channel).
pub(crate) fn emit_unrecorded(line: &str) {
    tracing::warn!("{line}");
    if !tracing::dispatcher::has_been_set() {
        eprintln!("ai-memory: WARN: {line}");
    }
}

/// Append the signed refusal on an opened connection. Returns `None` when
/// the row was appended, or the exact NOT-recorded line (target reduced to
/// its origin, the error with its whole chain) when the open or the append
/// failed; never disturbs the enforcement the caller already applied.
pub(crate) fn audit_refusal_on(
    opened: Result<Connection>,
    class: EgressClass,
    target: &str,
    reason: &str,
) -> Option<String> {
    let agent_id = crate::identity::sentinels::DAEMON_PRINCIPAL;
    let (stage, e) = match opened {
        Ok(conn) => match emit_inference_egress_refusal(&conn, class, target, agent_id, reason) {
            Ok(()) => return None,
            Err(e) => ("append failed", e),
        },
        Err(e) => ("db open failed", e),
    };
    Some(format!(
        "inference-egress signed refusal NOT recorded ({stage}) for {} target={}: {e:#}",
        class.as_str(),
        crate::url_display::url_origin(target)
    ))
}
