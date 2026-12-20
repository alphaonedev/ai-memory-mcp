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

/// Best-effort audited refusal used by the boot chokepoints, which hold a
/// db PATH (not an open connection). Opens a short-lived connection —
/// mirroring [`crate::daemon_runtime::load_boot_index_entries`] — appends
/// the signed refusal, and WARNs on any failure without disturbing the
/// enforcement (the caller has already decided to return a `None` client).
/// The WARN reaches stderr even on a verb with no tracing subscriber
/// (#9175 D-L2, see [`emit_unrecorded`]).
pub fn refuse_inference_egress_audited(
    db_path: &std::path::Path,
    class: EgressClass,
    target: &str,
    reason: &str,
) {
    if let Some(line) = audit_refusal_on(crate::db::open(db_path), class, target, reason) {
        emit_unrecorded(&line);
    }
}

/// #4121 — the audited refusal for a caller that must not create or migrate
/// the database (`doctor`, which writes nothing but this one signed refusal
/// row). It opens the EXISTING file through
/// [`crate::storage::connection::open_existing_unmigrated`] (#9175 D-M1): no
/// `SQLITE_OPEN_CREATE`, keyed like every other open, refused when the
/// schema stamp is ahead of or behind the binary, and no migration, schema
/// init or watermark write. A refused open or a failed append appends zero
/// rows and returns the exact NOT-recorded line, which the caller prints on
/// its own output channel (#9175 D-L2); `None` means the row was appended.
#[must_use]
pub fn refuse_inference_egress_audited_existing(
    db_path: &std::path::Path,
    class: EgressClass,
    target: &str,
    reason: &str,
) -> Option<String> {
    let opened = crate::storage::connection::open_existing_unmigrated(db_path);
    let line = audit_refusal_on(opened, class, target, reason);
    if let Some(unrecorded) = &line {
        tracing::warn!("{unrecorded}");
    }
    line
}

/// #9175 D-L2 — a NOT-recorded line must never be lost. `tracing::warn!`
/// reaches the daemon's subscriber; a one-shot verb that installed none
/// (atomise, reembed, mcp, reload) gets the same line on stderr, never on
/// stdout (the MCP stdio channel).
fn emit_unrecorded(line: &str) {
    tracing::warn!("{line}");
    if !tracing::dispatcher::has_been_set() {
        eprintln!("ai-memory: WARN: {line}");
    }
}

/// Append the signed refusal on an opened connection. Returns `None` when
/// the row was appended, or the exact NOT-recorded line (target reduced to
/// its origin, the error with its whole chain) when the open or the append
/// failed; never disturbs the enforcement the caller already applied.
fn audit_refusal_on(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::policy::{EgressDecision, NO_DECISION_REASON, refusal_of};

    #[test]
    fn emit_inference_egress_refusal_appends_a_row() {
        // Fresh db under .local-runs (no-/tmp HARD RULE).
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
        std::fs::create_dir_all(&dir).expect("mkdir .local-runs");
        let path = dir.join(format!("egress-refusal-{}.db", uuid::Uuid::new_v4()));
        let conn = crate::db::open(&path).expect("open db");
        emit_inference_egress_refusal(
            &conn,
            EgressClass::InferenceLlm,
            "https://api.openai.com/v1",
            "daemon",
            "test refusal",
        )
        .expect("append signed refusal");
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
                [crate::signed_events::event_types::EGRESS_INFERENCE_REFUSED],
                |r| r.get(0),
            )
            .expect("count rows");
        assert_eq!(n, 1, "exactly one inference-egress refusal row");
        drop(conn);
        let _ = std::fs::remove_file(&path);
    }

    /// #4122 (r1 C-L5) — an admission that errs WITHOUT a refusal
    /// (`Err(Allow)`, the reembed fail-closed arm) is normalised to a refusal
    /// and audited: exactly one signed `egress.inference_refused` row, with
    /// the posture refusal (`Refuse`) passed through unchanged.
    #[test]
    fn refusal_of_audits_the_no_decision_arm_4122() {
        let url = "https://embed.example.invalid/v1";
        let (class, target, reason) =
            refusal_of(EgressDecision::Allow, EgressClass::InferenceEmbedding, url);
        assert_eq!(
            (class, target.as_str(), reason.as_str()),
            (EgressClass::InferenceEmbedding, url, NO_DECISION_REASON)
        );
        let refused = EgressDecision::Refuse {
            class: EgressClass::InferenceLlm,
            target: "https://llm.example.invalid".to_string(),
            reason: "posture".to_string(),
        };
        assert_eq!(
            refusal_of(refused, EgressClass::InferenceEmbedding, url),
            (
                EgressClass::InferenceLlm,
                "https://llm.example.invalid".to_string(),
                "posture".to_string()
            )
        );
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
        std::fs::create_dir_all(&dir).expect("mkdir .local-runs");
        let path = dir.join(format!("egress-no-decision-{}.db", uuid::Uuid::new_v4()));
        drop(crate::db::open(&path).expect("create db"));
        refuse_inference_egress_audited(&path, class, &target, &reason);
        let conn = crate::db::open(&path).expect("reopen db");
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
                [crate::signed_events::event_types::EGRESS_INFERENCE_REFUSED],
                |r| r.get(0),
            )
            .expect("count rows");
        assert_eq!(n, 1, "the no-decision arm is audited exactly once");
        drop(conn);
        let _ = std::fs::remove_file(&path);
    }
}
