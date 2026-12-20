// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Substrate-level agent-action rules engine (issue #691).
//!
//! The K9 governance pipeline in [`crate::governance`] gates only the
//! six substrate-INTERNAL ops ([`crate::governance::Op`]). It has no
//! insertion point for agent-EXTERNAL actions like Bash command
//! execution, filesystem writes outside the substrate, network
//! requests, or process spawns. Issue #691 RCA: every operator hard
//! rule that has ever been violated in the v0.7.0 campaign (5-6
//! occurrences of `/tmp` writes, low-disk `cargo` runs) lived OUTSIDE
//! the K9 surface.
//!
//! This module adds a second engine — [`check_agent_action`] — that
//! evaluates a declarative table of rules at every external-action
//! entry point. Rules are typed data in the `governance_rules` table
//! (migration `0024_v07_governance_rules.sql`); the engine here is
//! the read path that compiles a rule's `matcher` JSON into an
//! [`AgentAction`] match decision and returns a [`Decision`].
//!
//! # Enforcement language (honest)
//!
//! - **Substrate-INTERNAL ops** ([`memory_store`], [`memory_link`],
//!   etc.): the K9 pipeline is **substrate-authoritative** —
//!   mechanically applied at the write path. The agent cannot
//!   bypass.
//! - **Agent-EXTERNAL ops** (Bash / FilesystemWrite outside the
//!   substrate / NetworkRequest / ProcessSpawn): this engine is
//!   **substrate-rule-bound, harness-mediated**. The rule lives in
//!   the substrate's `governance_rules` table; the harness (Claude
//!   Code PreToolUse hook of type `mcp_tool`) consults the substrate
//!   via [`crate::mcp::tools::check_agent_action`] and honors the
//!   decision. That is mechanical at the **harness hook boundary**
//!   (operator-configured), not at the **agent attention** boundary
//!   (probabilistic).
//!
//! # Wired-state (v0.7.0 7th-form closeout — issue #760)
//!
//! This module is now **wired at the harness boundary** across four
//! daemon-side wire-points enumerated in issue #691:
//!
//! | Wire-point                          | AgentAction variant   | File:line                                   |
//! |-------------------------------------|-----------------------|---------------------------------------------|
//! | Skill manifest emission             | `FilesystemWrite`     | `src/mcp/tools/skill_export.rs:162,209`     |
//! | Federation peer POST                | `NetworkRequest`      | `src/federation/sync.rs:66`                 |
//! | Hooks subprocess spawn              | `ProcessSpawn`        | `src/hooks/executor.rs:399,783`             |
//! | LLM (Ollama / OpenAI) HTTP          | `NetworkRequest`      | `src/llm.rs:421`                            |
//!
//! Every wire-point calls [`crate::governance::wire_check::check`]
//! BEFORE the external action proceeds. The daemon `bootstrap_serve`
//! installs ONE [`crate::governance::wire_check::GOVERNANCE_PRE_ACTION`]
//! closure that consults [`check_agent_action_no_audit`] against the
//! operator-signed `governance_rules` table. CLI one-shot binaries
//! never install the hook so direct operator ops stay unimpeded.
//!
//! The substrate-INTERNAL `Custom("memory_write")` gate runs through
//! the parallel [`crate::storage::GOVERNANCE_PRE_WRITE`] hook.
//!
//! Seed rules R001-R004 land at `enabled = 0` per migration
//! `0024_v07_governance_rules.sql`. The operator activates them via
//! `ai-memory governance install-defaults` (or per-rule via
//! `ai-memory rules enable <id> --sign` after running `rules keygen`).
//! Until activation the wire is mechanically inert — the audit-honest
//! property is that the wire EXISTS and is consulted on every external
//! action, not that any specific rule fires by default.

mod audit_emit;
mod engine;
mod matcher;
mod types;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension};

use self::audit_emit::{emit_check_event, emit_forensic_decision};
pub use self::engine::RuleEngine;
pub use self::matcher::{
    matcher_applies, matcher_status, rule_matcher_is_inert, validate_command_substring,
    validate_matcher_for_kind,
};
pub use self::types::{
    AgentAction, AuditAdmissionError, Decision, GOVERNANCE_CHECK_EVENT_TYPE, MatcherStatus,
    Severity, action_kinds, decision_wire_parts,
};
pub(crate) use self::types::{MATCHER_COMMAND_REGEX, MATCHER_COMMAND_SUBSTRING};
use crate::governance::rule_cache::RuleCache;

// ---------------------------------------------------------------------------
// check_agent_action — the public entry point
// ---------------------------------------------------------------------------

/// Evaluate `action` against every enabled rule of matching kind in
/// the `governance_rules` table and return a [`Decision`].
///
/// Thin wrapper over [`RuleEngine::load_for_action`] +
/// [`RuleEngine::evaluate`]; the audit-emit side effect is the only
/// reason this entry point exists distinct from the `_no_audit`
/// variant.
///
/// The combinator is **first-refusal wins**: as soon as a `refuse`
/// rule matches, the engine returns `Refuse` and stops scanning
/// (subsequent matches are not evaluated). If no `refuse` rule
/// matches, the engine returns the first `warn` match (or `Allow`
/// if none).
///
/// Every call — refusal AND allow — emits one row to the
/// `signed_events` audit table with `event_type =
/// "governance.check"` and `payload_hash` over the canonical
/// representation of (action, decision). This is the load-bearing
/// audit chain for the v1.0 procurement review.
///
/// # Errors
///
/// Returns an error if the SQLite query fails or the audit emit
/// fails. A serde encoding error on `canonical_bytes` is propagated.
///
/// # Examples
///
/// ```ignore
/// # use ai_memory::governance::agent_action::{AgentAction, Decision, check_agent_action};
/// # use rusqlite::Connection;
/// let conn: Connection = todo!();
/// let action = AgentAction::FilesystemWrite {
///     path: "/tmp/foo".into(),
///     byte_estimate: None,
/// };
/// let decision = check_agent_action(&conn, "agent:test", &action)?;
/// match decision {
///     Decision::Refuse { rule_id, reason } => {
///         eprintln!("refused by {rule_id}: {reason}");
///     }
///     _ => { /* proceed */ }
/// }
/// # Ok::<_, anyhow::Error>(())
/// ```
pub fn check_agent_action(
    conn: &Connection,
    agent_id: &str,
    action: &AgentAction,
) -> Result<Decision> {
    check_agent_action_cached(conn, None, agent_id, action)
}

/// Cached variant of [`check_agent_action`] (#991).
///
/// `cache: Some(...)` consults the per-instance [`RuleCache`] (cache
/// hit returns the cached `Arc<Vec<Rule>>` without re-running the SQL
/// + Ed25519-verify path). `cache: None` behaves exactly like
/// [`check_agent_action`] (no cache consultation).
///
/// # Errors
///
/// Returns an error if the SQLite query fails or the audit emit fails.
pub fn check_agent_action_cached(
    conn: &Connection,
    cache: Option<&RuleCache>,
    agent_id: &str,
    action: &AgentAction,
) -> Result<Decision> {
    check_agent_action_attributed(conn, cache, agent_id, action).map(|(decision, _)| decision)
}

/// #4044 — [`check_agent_action_cached`] that also returns the governance
/// policy version that EVALUATED the verdict: the rules and the version are
/// read in ONE snapshot ([`RuleEngine::load_for_action_attributed`]) and that
/// same version is what the judge-signed verdict binds. A concurrent signed
/// rule change (another connection or process) can therefore never make a
/// verdict evaluated under policy P0 carry P1's sequence/digest.
///
/// Callers that sign a further artefact about this verdict (the CLI
/// stopper enforcement anchor) MUST bind the returned version, not re-read.
///
/// # Errors
///
/// Returns an error if the SQLite query fails or the audit emit fails.
pub fn check_agent_action_attributed(
    conn: &Connection,
    cache: Option<&RuleCache>,
    agent_id: &str,
    action: &AgentAction,
) -> Result<(Decision, crate::governance::policy_version::PolicyVersion)> {
    let engine =
        RuleEngine::load_for_action_attributed(conn, cache, action).with_context(|| {
            format!(
                "check_agent_action_attributed: load engine for {}",
                action.kind()
            )
        })?;
    let policy = engine
        .policy_version()
        .context("check_agent_action_attributed: attributed load carried no policy version")?;
    let decision = engine.evaluate(agent_id, action);
    emit_check_event(conn, agent_id, action, &decision, &policy)?;
    emit_forensic_decision(agent_id, action, &decision);
    Ok((decision, policy))
}

/// v0.8.0 PE-2 (§5.5 / #697 / #1730) — governance gate for a memory READ
/// surface (recall / search / list / get / session_start). The read-side
/// sibling of [`check_agent_action`], shaped by the 5-agent design vote
/// (ai-memory `4d3ea1c5`):
///
/// * **Zero-config fast-path.** When NO enabled `read_action` rules are
///   configured, returns `Ok(())` immediately — no rule eval, no audit
///   row. Default deployments pay nothing, so the recall hot path stays
///   free (a per-read `signed_events` INSERT would turn every read into a
///   serialized WAL write).
/// * **Best-effort audit (NON-FATAL).** When read rules exist, the
///   decision is appended to `signed_events`, but an append failure is
///   logged and the read PROCEEDS — read availability is never coupled to
///   audit-sink liveness (the SPLIT fail-posture). The append is NOT
///   admitted to the deferred-audit spool or any DLQ, so a failed append
///   loses that decision from `signed_events`; only the best-effort
///   forensic JSONL (when enabled) may still hold it (#3660). This is why
///   it does NOT reuse
///   `check_agent_action`'s fatal `emit_check_event(...)?`.
/// * **Fail-CLOSED on a blocking verdict** (`Refuse` / `Escalate`) and on a
///   rule-LOAD error — unless the operator opted into
///   `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` (same knob the write
///   pre-hook honors).
///
/// Returns `Err(GovernanceRefusal)` when the read is refused; the caller
/// maps it to the standard governance-refusal wire shape.
///
/// # Errors
///
/// Returns [`crate::storage::GovernanceRefusal`] when a `read_action`
/// rule blocks the read (or governance is unavailable and the deployment
/// is fail-closed).
pub fn gate_read(
    conn: &Connection,
    agent_id: &str,
    action: &AgentAction,
) -> std::result::Result<(), crate::errors::governance_refusal::GovernanceRefusal> {
    // Load the enabled `read_action` rules. A load error is a governance
    // outage: fail CLOSED unless the operator opted into the legacy
    // permissive posture (parity with the write pre-hook).
    let load_failed = |e: anyhow::Error| {
        if crate::effective_policy::governance_fail_open_on_error() {
            tracing::warn!(
                "read-gate: rule load failed, failing OPEN per \
                 AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR: {e:#}"
            );
            return Ok(());
        }
        Err(crate::errors::governance_refusal::GovernanceRefusal {
            reason: "read governance unavailable (failing closed)".to_string(),
        })
    };
    let engine = match RuleEngine::load_for_action(conn, action) {
        Ok(e) => e,
        Err(e) => return load_failed(e),
    };

    // Zero-config fast-path: no read rules → allow, no eval, no audit.
    if engine.rules().is_empty() {
        return Ok(());
    }

    // #4044 — rules exist, so this verdict is audited and may be judge-signed
    // with a policy version: re-load the rules TOGETHER with that version in
    // one read snapshot and evaluate THOSE rules. (The zero-config probe above
    // stays a single cheap read on the recall hot path.)
    let engine = match RuleEngine::load_for_action_attributed(conn, None, action) {
        Ok(e) => e,
        Err(e) => return load_failed(e),
    };
    let Some(policy) = engine.policy_version() else {
        return load_failed(anyhow::anyhow!(
            "read-gate: attributed load carried no policy version"
        ));
    };
    if engine.rules().is_empty() {
        return Ok(());
    }

    let decision = engine.evaluate(agent_id, action);

    // Best-effort audit — a read is NEVER blocked by an audit-append
    // failure (SPLIT fail-posture). No spool/DLQ backs this append: a
    // failure loses the decision from `signed_events` (#3660).
    if let Err(e) = emit_check_event(conn, agent_id, action, &decision, &policy) {
        tracing::warn!("read-gate: audit append failed (read proceeds; DLQ-backed): {e:#}");
    }
    emit_forensic_decision(agent_id, action, &decision);

    if decision.is_blocking() {
        let reason = match &decision {
            Decision::Refuse { reason, .. } | Decision::Escalate { reason, .. } => reason.clone(),
            // Unreachable (is_blocking ⇒ Refuse|Escalate) but keeps the
            // match total without an unwrap.
            _ => "read refused by governance".to_string(),
        };
        return Err(crate::errors::governance_refusal::GovernanceRefusal { reason });
    }
    Ok(())
}

/// PE-2 (#1730) — ergonomic wrapper over [`gate_read`] for the MCP read
/// handlers: builds the [`AgentAction::Read`] from the surface name + the
/// optional match dimensions and delegates. Keeps the 5 read call sites to
/// a single line each (one tested gate, no per-surface drift).
///
/// # Errors
///
/// Propagates [`gate_read`]'s [`crate::errors::governance_refusal::GovernanceRefusal`].
pub fn gate_read_surface(
    conn: &Connection,
    agent_id: &str,
    surface: &str,
    namespace: Option<&str>,
    query: Option<&str>,
) -> std::result::Result<(), crate::errors::governance_refusal::GovernanceRefusal> {
    let action = AgentAction::Read {
        surface: surface.to_string(),
        namespace: namespace.map(str::to_string),
        query: query.map(str::to_string),
    };
    gate_read(conn, agent_id, &action)
}

/// v0.7.0 L1-6 Deliverable E — read-only variant of [`check_agent_action`]
/// suitable for the substrate pre-write hook path.
///
/// Identical to [`check_agent_action`] except it does NOT emit a
/// `governance.check` row to `signed_events`. Two reasons the
/// pre-write hook can't use the full audit path:
///
///   1. Re-entrancy. The hook fires INSIDE `storage::insert` —
///      i.e. while the caller already holds the substrate's
///      `Connection`. Calling `append_signed_event` on a sibling
///      connection would race the write lock under WAL; calling it
///      on the same connection would corrupt the in-flight INSERT's
///      statement state.
///   2. Symmetry. The substrate-INTERNAL gate path is already
///      audited at every callsite (handlers/http.rs and mcp/tools/store.rs
///      both emit an `AuditAction::Store` row on success / a typed
///      MemoryError on failure). A second emit here would amplify.
///
/// First-refusal-wins combinator: same as the audited path. Returns
/// `Decision::Refuse { rule_id, reason }` for the first `refuse`
/// match, `Decision::Warn { rule_id, reason }` for the first `warn`
/// match when no refusal fires, otherwise `Decision::Allow`.
///
/// # Errors
///
/// Returns an error if the SQLite query for enabled rules fails.
pub fn check_agent_action_no_audit(conn: &Connection, action: &AgentAction) -> Result<Decision> {
    check_agent_action_no_audit_cached(conn, None, action)
}

/// Cached variant of [`check_agent_action_no_audit`] (#991).
///
/// `cache: Some(...)` consults the per-instance [`RuleCache`]; `cache:
/// None` behaves exactly like [`check_agent_action_no_audit`].
///
/// # Errors
///
/// Returns an error if the rules-table SELECT fails.
pub fn check_agent_action_no_audit_cached(
    conn: &Connection,
    cache: Option<&RuleCache>,
    action: &AgentAction,
) -> Result<Decision> {
    let engine = RuleEngine::load_for_action_cached(conn, cache, action).with_context(|| {
        format!(
            "check_agent_action_no_audit_cached: load engine for {}",
            action.kind()
        )
    })?;
    let decision = engine.evaluate("", action);
    emit_forensic_decision("", action, &decision);
    Ok(decision)
}

/// v0.7.0 Policy-Engine Item 3 — deferred-audit variant of
/// [`check_agent_action_no_audit`] used by the substrate
/// `GOVERNANCE_PRE_WRITE` hook (issue #691 follow-up).
///
/// Identical matching semantics to [`check_agent_action_no_audit`]:
/// reads from the connection passed in (single-use, hot-path
/// no-allocation on the Allow leg). On a refusal it ALSO submits a
/// [`crate::governance::deferred_audit::DeferredAuditEvent`] to the
/// supplied queue so the background drainer can chain-log the
/// refusal to `signed_events` AFTER the in-flight write
/// transaction has released its lock.
///
/// # Why this exists
///
/// The `GOVERNANCE_PRE_WRITE` storage hook fires INSIDE
/// `storage::insert`, while the substrate's writer connection is
/// held under `Arc<Mutex<Connection>>`. Calling
/// `append_signed_event` on that same connection would re-enter the
/// in-flight INSERT and deadlock. The `_no_audit` variant solved
/// the deadlock but at the cost of dropping the chain-log property
/// for storage refusals. This variant fixes that by deferring the
/// audit write to a background tokio task with its OWN
/// `Connection` (SQLite WAL allows parallel writers).
///
/// On Allow / Warn paths the queue is NOT touched — the load-bearing audit
/// emit happens only for blocking `Refuse` or `Escalate` verdicts.
///
/// # Errors
///
/// Returns an error if the rules-table SELECT fails or a blocking verdict
/// cannot be durably admitted to the deferred audit path. Audit-admission
/// errors are typed as [`AuditAdmissionError`] and must remain fail-closed;
/// they are not eligible for consultation-error fail-open overrides.
pub fn check_agent_action_deferred(
    conn: &Connection,
    agent_id: &str,
    action: &AgentAction,
    queue: &crate::governance::deferred_audit::DeferredAuditQueue,
) -> Result<Decision> {
    check_agent_action_deferred_cached(conn, None, agent_id, action, queue)
}

/// Cached variant of [`check_agent_action_deferred`] (#991).
///
/// `cache: Some(...)` consults the per-instance [`RuleCache`]; `cache:
/// None` behaves exactly like [`check_agent_action_deferred`]. This is
/// the hot-path entry point used by the substrate
/// `GOVERNANCE_PRE_WRITE` storage hook — passing a cache here is the
/// load-bearing win that recovers the original #983 0.5-3ms-per-write
/// gain without the cross-connection poisoning that triggered the
/// #990 revert.
///
/// # Errors
///
/// Returns an error if the rules-table SELECT fails or a blocking verdict
/// cannot be durably admitted to the deferred audit path. Audit-admission
/// errors are typed as [`AuditAdmissionError`] and remain fail-closed.
pub fn check_agent_action_deferred_cached(
    conn: &Connection,
    cache: Option<&RuleCache>,
    agent_id: &str,
    action: &AgentAction,
    queue: &crate::governance::deferred_audit::DeferredAuditQueue,
) -> Result<Decision> {
    let decision = check_agent_action_no_audit_cached(conn, cache, action)?;
    // Chain-log every BLOCKING verdict (Refuse OR Escalate, §22
    // PE-5) to the deferred audit queue. `submit_refusal` enqueues
    // any blocking verdict; Allow / Warn are not chain-logged here.
    if decision.is_blocking() {
        if !queue.submit_refusal(agent_id, action, &decision) {
            return Err(AuditAdmissionError.into());
        }
    }
    Ok(decision)
}

/// Convenience for tests + the future K10 wiring: count how many
/// rules match the given action without running side effects.
/// Skips the audit emit (read-only).
///
/// # Errors
///
/// Returns an error if the SQLite query fails.
pub fn count_matching_rules(conn: &Connection, action: &AgentAction) -> Result<usize> {
    let engine = RuleEngine::load_for_action(conn, action)
        .with_context(|| format!("count_matching_rules: load engine for {}", action.kind()))?;
    Ok(engine
        .rules()
        .iter()
        .filter(|r| matcher_applies(r, action))
        .count())
}

/// Read-side helper: return the most-recent `governance.check`
/// audit row for `agent_id` (or any agent when `agent_id` is None).
/// Used by the MCP `rule_list` tool to surface "last check" info
/// in the operator UI.
///
/// # Errors
///
/// Returns an error if the SQLite query fails.
pub fn most_recent_check(conn: &Connection, agent_id: Option<&str>) -> Result<Option<String>> {
    let row: Option<String> = if let Some(aid) = agent_id {
        conn.query_row(
            "SELECT timestamp FROM signed_events \
             WHERE event_type = ?1 AND agent_id = ?2 \
             ORDER BY timestamp DESC LIMIT 1",
            rusqlite::params![GOVERNANCE_CHECK_EVENT_TYPE, aid],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    } else {
        conn.query_row(
            "SELECT timestamp FROM signed_events \
             WHERE event_type = ?1 \
             ORDER BY timestamp DESC LIMIT 1",
            rusqlite::params![GOVERNANCE_CHECK_EVENT_TYPE],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    };
    Ok(row)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
use crate::governance::rules_store::Rule;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governance::rules_store;

    /// Build a fresh in-memory connection with the governance_rules
    /// table and the signed_events table — the engine's only two
    /// dependencies. Avoids pulling in the full migration ladder
    /// (which would also drag in fts5 / hnsw / etc.).
    pub(super) fn fresh_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE governance_rules (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 matcher TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 namespace TEXT NOT NULL DEFAULT '_global',
                 created_by TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 signature BLOB,
                 attest_level TEXT NOT NULL DEFAULT 'unsigned'
             );
             CREATE TABLE signed_events (
                 id TEXT PRIMARY KEY,
                 agent_id TEXT NOT NULL,
                 event_type TEXT NOT NULL,
                 payload_hash BLOB NOT NULL,
                 signature BLOB,
                 attest_level TEXT NOT NULL DEFAULT 'unsigned',
                 timestamp TEXT NOT NULL,
                 -- v34 (V-4 closeout, #698) — cross-row chain columns.
                 prev_hash BLOB,
                 sequence INTEGER, cause_hash BLOB
             );",
        )
        .unwrap();
        conn
    }

    /// Issue #819 — short alias for the test-only thread-local guard
    /// that forces [`rules_store::resolve_operator_pubkey`] to return
    /// `None`. Tests that insert unsigned rules and expect
    /// `check_agent_action` to honor them must hold this guard for
    /// their full body, otherwise on dev hosts with a real
    /// `operator.key.pub` staged at the platform config path the
    /// L1-6 signature gate will skip the unsigned fixtures and the
    /// assertions will fail (test failures don't reproduce on
    /// clean-HOME CI; the guard makes the local dev loop match CI).
    #[must_use = "the guard must be held for the scope of the test"]
    pub(super) fn no_operator_pubkey() -> rules_store::ForceNoOperatorPubkeyGuard {
        rules_store::force_no_operator_pubkey_for_test()
    }

    /// Issue #899 — guard against cross-test forensic-sink bleed.
    ///
    /// Every test that calls [`check_agent_action`] (or
    /// [`check_agent_action_no_audit`]) indirectly fires
    /// [`crate::governance::audit::record_decision`] via
    /// [`emit_forensic_decision`]. If a sibling test in
    /// `governance::audit::tests` has just initialised the
    /// process-wide forensic sink at its tempdir, this thread's
    /// `record_decision` would land a row in that sibling's
    /// tempdir — bleeding the sibling's row count.
    ///
    /// Tests that exercise `check_agent_action*` MUST hold this
    /// lock for the duration of the call. The lock is the same
    /// `OnceLock<Mutex<()>>` `audit::tests` uses, so the two
    /// modules now serialise their access to the shared sink.
    /// Acquire pattern mirrors `no_operator_pubkey`:
    ///
    /// ```ignore
    /// let _forensic = forensic_lock();
    /// let _no_pubkey = no_operator_pubkey();
    /// let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    /// ```
    #[must_use = "the guard must be held for the scope of the test"]
    pub(super) fn forensic_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::governance::audit::forensic_sink_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn add_rule(
        conn: &Connection,
        id: &str,
        kind: &str,
        matcher: &str,
        severity: &str,
        enabled: bool,
    ) {
        rules_store::insert(
            conn,
            &Rule {
                id: id.to_string(),
                kind: kind.to_string(),
                matcher: matcher.to_string(),
                severity: severity.to_string(),
                reason: format!("{id}: test"),
                namespace: "_global".to_string(),
                created_by: "test".to_string(),
                created_at: 0,
                enabled,
                signature: None,
                attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
            },
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn issue_3647_unserializable_action_never_falls_back_to_plaintext() {
        use std::os::unix::ffi::OsStringExt;

        let _forensic = forensic_lock();
        let _ = crate::identity::test_key_dir::install();
        let tmp = tempfile::tempdir().expect("scratch forensic directory");
        crate::governance::audit::init(tmp.path(), None).expect("init");
        let action = AgentAction::Bash {
            command: "ISSUE_3647_SERIALIZATION_SECRET".into(),
            cwd: Some(std::ffi::OsString::from_vec(vec![0xff]).into()),
        };
        emit_forensic_decision("agent:3647", &action, &Decision::Allow);
        crate::governance::audit::shutdown();
        assert_eq!(std::fs::read_dir(tmp.path()).expect("directory").count(), 0);
    }

    #[test]
    fn issue_3647_refused_command_is_redacted_through_public_checks() {
        let _forensic = forensic_lock();
        let _no_pubkey = no_operator_pubkey();
        let _ = crate::identity::test_key_dir::install();
        let tmp = tempfile::tempdir().expect("scratch forensic directory");
        let conn = fresh_conn();
        add_rule(
            &conn,
            "R3647",
            action_kinds::BASH,
            r#"{"command_substring":"ISSUE_3647"}"#,
            "refuse",
            true,
        );
        crate::governance::audit::init(tmp.path(), None).expect("init");
        let action = AgentAction::Bash {
            command: "ISSUE_3647_REFUSED_COMMAND_TOKEN".into(),
            cwd: None,
        };
        assert!(
            check_agent_action(&conn, "agent:3647", &action)
                .expect("check")
                .is_refusal()
        );
        assert!(
            check_agent_action_no_audit(&conn, &action)
                .expect("check")
                .is_refusal()
        );
        crate::governance::audit::shutdown();
        let mut count = 0;
        for entry in std::fs::read_dir(tmp.path()).expect("directory") {
            let body = std::fs::read_to_string(entry.expect("entry").path()).expect("JSONL");
            assert!(!body.contains("ISSUE_3647_REFUSED_COMMAND_TOKEN"));
            for line in body.lines() {
                let row: crate::governance::audit::ForensicDecision =
                    serde_json::from_str(line).expect("row");
                assert_eq!(row.decision, "refuse");
                assert_eq!(row.rule_id, "R3647");
                assert_eq!(row.payload["sensitive_fields"], "hash_only");
                count += 1;
            }
        }
        assert_eq!(count, 2);
    }

    #[test]
    fn issue_3647_forensic_actions_and_outcomes_never_persist_secrets() {
        let _forensic = forensic_lock();
        let _ = crate::identity::test_key_dir::install();
        let tmp = tempfile::tempdir().expect("scratch forensic directory");
        let key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
        let public_key = key.verifying_key();
        crate::governance::audit::init(tmp.path(), Some(key)).expect("init");
        let secret = ISSUE_3647_SENTINEL;
        let actions = every_agent_action_with(secret);
        let decisions = [
            Decision::Allow,
            Decision::Refuse {
                rule_id: "R3647".into(),
                reason: secret.into(),
            },
            Decision::Warn {
                rule_id: "R3647".into(),
                reason: secret.into(),
            },
            Decision::Escalate {
                rule_id: "R3647".into(),
                reason: secret.into(),
            },
        ];
        for action in &actions {
            for decision in &decisions {
                emit_forensic_decision("agent:3647", action, decision);
            }
        }
        crate::governance::audit::shutdown();
        let mut files: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read directory")
            .map(|entry| entry.expect("entry").path())
            .collect();
        files.sort();
        let mut rows = Vec::new();
        for file in files {
            let body = std::fs::read_to_string(file).expect("JSONL");
            assert!(
                !body.contains(secret),
                "sensitive action or reason persisted"
            );
            for line in body.lines() {
                // A closed envelope: any extra top-level key fails the parse.
                rows.push(serde_json::from_str::<ClosedForensicRow>(line).expect("row"));
            }
        }
        assert_eq!(rows.len(), actions.len() * decisions.len());
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
        for ((action, decision), row) in actions
            .iter()
            .flat_map(|a| decisions.iter().map(move |d| (a, d)))
            .zip(&rows)
        {
            assert_eq!(row.actor, "agent:3647");
            assert_eq!(row.kind, action.kind());
            assert_eq!(
                row.decision,
                serde_json::to_value(decision).expect("decision")["decision"]
            );
            // The commitment's preimage is exactly the governance.check
            // canonical payload, keyed by the sink's signing key.
            let preimage =
                serde_json::to_vec(&serde_json::json!({"action": action, "decision": decision}))
                    .expect("preimage");
            assert_eq!(
                row.payload,
                serde_json::json!({
                    "content_mac": crate::governance::audit::forensic_commitment(
                        &signing_key,
                        &preimage,
                    ),
                    "sensitive_fields": "hash_only",
                })
            );
        }
        let report =
            crate::governance::audit::verify_since(tmp.path(), "2000-01-01", Some(&public_key))
                .expect("verify");
        assert_eq!(
            report.total_lines,
            u64::try_from(rows.len()).expect("row count")
        );
        assert!(report.first_failure.is_none(), "redacted chain must verify");
    }

    const ISSUE_3647_SENTINEL: &str = "ISSUE_3647_SENTINEL_TOKEN";

    /// Mirror of `ForensicDecision` that refuses unknown keys, so a row that
    /// grew a field (a place content could hide) fails to parse.
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)] // fields are read through Debug + assertions
    struct ClosedForensicRow {
        ts: String,
        actor: String,
        decision: String,
        kind: String,
        rule_id: String,
        payload: serde_json::Value,
        prev_hash: String,
        sig: String,
    }

    /// Every [`AgentAction`] variant with every field populated from
    /// `secret`. [`agent_action_variant_index`] has no wildcard arm and names
    /// every field without `..`, so a new variant or field does not compile
    /// until it is handled there; the coverage assertion in
    /// `issue_3647_sentinel_builder_covers_every_variant_and_field` then fails
    /// until the new shape is also built here.
    fn every_agent_action_with(secret: &str) -> Vec<AgentAction> {
        vec![
            AgentAction::Bash {
                command: secret.into(),
                cwd: Some(secret.into()),
            },
            AgentAction::FilesystemWrite {
                path: secret.into(),
                byte_estimate: Some(3647),
            },
            AgentAction::NetworkRequest {
                host: secret.into(),
                scheme: secret.into(),
            },
            AgentAction::ProcessSpawn {
                binary: secret.into(),
                args: vec![secret.into()],
            },
            AgentAction::Custom {
                custom_kind: secret.into(),
                payload: serde_json::json!({ secret: [secret] }),
            },
            AgentAction::Read {
                surface: secret.into(),
                namespace: Some(secret.into()),
                query: Some(secret.into()),
            },
        ]
    }

    /// Number of [`AgentAction`] variants; bump it together with the arm
    /// below when a variant is added.
    const AGENT_ACTION_VARIANTS: usize = 6;

    fn agent_action_variant_index(action: &AgentAction) -> usize {
        match action {
            AgentAction::Bash { command: _, cwd: _ } => 0,
            AgentAction::FilesystemWrite {
                path: _,
                byte_estimate: _,
            } => 1,
            AgentAction::NetworkRequest { host: _, scheme: _ } => 2,
            AgentAction::ProcessSpawn { binary: _, args: _ } => 3,
            AgentAction::Custom {
                custom_kind: _,
                payload: _,
            } => 4,
            AgentAction::Read {
                surface: _,
                namespace: _,
                query: _,
            } => 5,
        }
    }

    #[test]
    fn issue_3647_sentinel_builder_covers_every_variant_and_field() {
        let actions = every_agent_action_with(ISSUE_3647_SENTINEL);
        let mut seen = [false; AGENT_ACTION_VARIANTS];
        for action in &actions {
            seen[agent_action_variant_index(action)] = true;
            // Every string leaf other than the serde tag carries the sentinel,
            // so no field is left empty and silently untested.
            let value = serde_json::to_value(action).expect("serialise");
            let object = value.as_object().expect("tagged object");
            for (key, field) in object {
                if key == "kind" {
                    continue;
                }
                assert_string_leaves_are_sentinel(field);
            }
        }
        assert!(
            seen.iter().all(|s| *s),
            "every AgentAction variant must be built: {seen:?}"
        );
    }

    fn assert_string_leaves_are_sentinel(value: &serde_json::Value) {
        match value {
            serde_json::Value::String(s) => assert_eq!(s, ISSUE_3647_SENTINEL),
            serde_json::Value::Array(items) => {
                items.iter().for_each(assert_string_leaves_are_sentinel);
            }
            serde_json::Value::Object(map) => {
                for (key, field) in map {
                    assert_eq!(key, ISSUE_3647_SENTINEL);
                    assert_string_leaves_are_sentinel(field);
                }
            }
            serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null => {
            }
        }
    }
}

#[cfg(test)]
mod gate_tests;
#[cfg(test)]
mod matchers_tests;
#[cfg(test)]
mod rules_tests;
