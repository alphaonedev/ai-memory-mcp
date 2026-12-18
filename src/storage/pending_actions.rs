// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Insert a `pending_actions` row and return its id.
pub fn queue_pending_action(
    conn: &Connection,
    action: GovernedAction,
    namespace: &str,
    memory_id: Option<&str>,
    requested_by: &str,
    payload: &serde_json::Value,
) -> Result<String> {
    let id = uuid::Uuid::new_v4().to_string();
    // #4416 — the server-only execution marker is never caller-writable.
    let mut payload = payload.clone();
    strip_reserved_payload_keys(&mut payload);
    escalation_deferral::insert_pending_action_row(
        conn,
        &id,
        action,
        namespace,
        memory_id,
        requested_by,
        &payload,
    )?;
    Ok(id)
}

/// v0.6.2 (S34): upsert a `pending_actions` row from a canonical `PendingAction`
/// struct — used by `sync_push` to apply a peer-originated pending row so
/// governance state is cluster-consistent. Uses `INSERT ... ON CONFLICT(id)
/// DO UPDATE` because the originator's id is stable across peers (unlike
/// `queue_pending_action` which mints a fresh UUID per queue call).
///
/// #2529 — **decision columns are never wire-writable on conflict.**
/// Pre-fix `ON CONFLICT DO UPDATE` rewrote `status` / `decided_by` /
/// `decided_at` / `approvals` from the peer, so an enrolled peer could
/// resurrect a locally-decided row back to `pending` and wipe quorum
/// history. On conflict we only refresh the request body fields, and only
/// while the local row is still `pending` (`WHERE` clause). Terminal
/// decisions converge via `pending_decisions[]`, not `pendings[]`.
///
/// #2710 CB-5 / CB-9 F-6 (CWE-284) — **decision columns are never wire-writable
/// on the FRESH INSERT either.** #2529 closed the CONFLICT branch but left the
/// INSERT branch binding the wire `approvals` / `decided_by` / `decided_at`
/// verbatim, so a peer could pre-stuff a FRESH pending row with a full
/// approval quorum (or a `decided_by` stamp) and then land a single
/// `pending_decisions[]` vote to cross a Consensus(N) threshold — a human
/// quorum satisfied by one relayed vote. The INSERT now hard-pins
/// `status='pending'`, `decided_by=NULL`, `decided_at=NULL`, `approvals='[]'`:
/// a wire-originated pending ALWAYS starts with zero local quorum, and
/// approvals are gathered locally via the signed-approval gate
/// (`src/approvals.rs`) as `pending_decisions[]` votes converge — never
/// trusted from the `pendings[]` wire row. This is the #2529 precedent
/// ("decisions converge only via `pending_decisions[]`") extended to the
/// insert branch.
///
/// #2720 F-7 (CWE-284) — **the conflict UPDATE is bound to the row's original
/// author.** The `ON CONFLICT DO UPDATE` refreshed `action_type` / `memory_id`
/// / `payload` on a still-`pending` local row regardless of WHO authored it, so
/// an in-scope peer that satisfies `pending_author_authorized` (which sets
/// `requested_by` to itself) could take over a pending row queued by a LOCAL
/// operator and swap its `action_type`/`payload` (e.g. `store` -> `delete`)
/// before a human approves what they believed they queued. The `WHERE` now also
/// requires `pending_actions.requested_by = excluded.requested_by`, mirroring
/// the [`crate::handlers::federation_receive::resolve_inbound_attribution`]
/// identity-binding discipline: a convergence update lands only on a row the
/// inbound author already owns. A peer authorized to author only as itself
/// therefore cannot rewrite a differently-authored row (its `requested_by`
/// never matches), while the legitimate re-push of an originator's own row
/// (identical `requested_by`) still converges.
pub fn upsert_pending_action(conn: &Connection, pa: &PendingAction) -> Result<()> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    if !pa.payload.is_object() {
        anyhow::bail!("pending_action payload must be a JSON object (#4445)");
    }
    // #4416 — the wire never carries the server-only execution marker.
    let mut payload = pa.payload.clone();
    strip_reserved_payload_keys(&mut payload);
    let payload_json = serde_json::to_string(&payload)?;
    const SQL_UPSERT_PENDING_ACTION: &str = concat!(
        "INSERT INTO pending_actions
         (id, action_type, memory_id, namespace, payload, requested_by,
          requested_at, status, decided_by, decided_at, approvals)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', NULL, NULL, '[]')
         ON CONFLICT(id) DO UPDATE SET
            action_type  = excluded.action_type,
            memory_id    = excluded.memory_id,
            namespace    = excluded.namespace,
            payload      = CASE WHEN ",
        marker_present_sqlite!("pending_actions.payload"),
        "
                THEN json_set(excluded.payload, '$.__effect_applied_at',
                              json_extract(pending_actions.payload, '$.__effect_applied_at'))
                ELSE excluded.payload END,
            requested_by = excluded.requested_by,
            requested_at = excluded.requested_at
         WHERE pending_actions.status = 'pending'
           AND pending_actions.requested_by = excluded.requested_by"
    );
    conn.execute(
        SQL_UPSERT_PENDING_ACTION,
        params![
            pa.id,
            pa.action_type,
            pa.memory_id,
            pa.namespace,
            payload_json,
            pa.requested_by,
            pa.requested_at,
        ],
    )?;
    Ok(())
}

pub fn list_pending_actions(
    conn: &Connection,
    status: Option<&str>,
    limit: usize,
) -> Result<Vec<PendingAction>> {
    let mut stmt = conn.prepare(
        "SELECT id, action_type, memory_id, namespace, payload, requested_by,
                requested_at, status, decided_by, decided_at, approvals,
                decision_sig, decision_sig_version
         FROM pending_actions
         WHERE (?1 IS NULL OR status = ?1)
         ORDER BY requested_at DESC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![status, limit], |row| {
        let payload_str: String = row.get(4)?;
        let payload: serde_json::Value =
            serde_json::from_str(&payload_str).unwrap_or(serde_json::Value::Null);
        let approvals_str: String = row.get(10)?;
        let approvals: Vec<Approval> = serde_json::from_str(&approvals_str).unwrap_or_default();
        let id: String = row.get(0)?;
        let status_v: String = row.get(7)?;
        let decided_by: Option<String> = row.get(8)?;
        let decided_at: Option<String> = row.get(9)?;
        let decision_sig: Option<Vec<u8>> = row.get(11)?;
        let decision_sig_version: Option<i32> = row.get(12)?;
        let decision_attestation = pending_decision_sig_8542::attest_decision_row(
            &id,
            &status_v,
            decided_by.as_deref(),
            decided_at.as_deref(),
            &approvals,
            decision_sig.as_deref(),
            decision_sig_version,
        );
        Ok(PendingAction {
            id,
            action_type: row.get(1)?,
            memory_id: row.get(2)?,
            namespace: row.get(3)?,
            payload,
            requested_by: row.get(5)?,
            requested_at: row.get(6)?,
            status: status_v,
            decided_by,
            decided_at,
            approvals,
            decision_attestation,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub fn get_pending_action(conn: &Connection, id: &str) -> Result<Option<PendingAction>> {
    let row = conn.query_row(
        "SELECT id, action_type, memory_id, namespace, payload, requested_by,
                requested_at, status, decided_by, decided_at, approvals,
                decision_sig, decision_sig_version
         FROM pending_actions WHERE id = ?1",
        params![id],
        |row| {
            let payload_str: String = row.get(4)?;
            let payload: serde_json::Value =
                serde_json::from_str(&payload_str).unwrap_or(serde_json::Value::Null);
            let approvals_str: String = row.get(10)?;
            let approvals: Vec<Approval> = serde_json::from_str(&approvals_str).unwrap_or_default();
            let id_v: String = row.get(0)?;
            let status_v: String = row.get(7)?;
            let decided_by: Option<String> = row.get(8)?;
            let decided_at: Option<String> = row.get(9)?;
            let decision_sig: Option<Vec<u8>> = row.get(11)?;
            let decision_sig_version: Option<i32> = row.get(12)?;
            let decision_attestation = pending_decision_sig_8542::attest_decision_row(
                &id_v,
                &status_v,
                decided_by.as_deref(),
                decided_at.as_deref(),
                &approvals,
                decision_sig.as_deref(),
                decision_sig_version,
            );
            Ok(PendingAction {
                id: id_v,
                action_type: row.get(1)?,
                memory_id: row.get(2)?,
                namespace: row.get(3)?,
                payload,
                requested_by: row.get(5)?,
                requested_at: row.get(6)?,
                status: status_v,
                decided_by,
                decided_at,
                approvals,
                decision_attestation,
            })
        },
    );
    match row {
        Ok(p) => Ok(Some(p)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Mark a pending action as approved or rejected. Returns true on status
/// transition. Does NOT execute the action itself — the caller replays
/// the payload on approval (the db layer doesn't know how to execute
/// cross-interface write semantics).
///
/// v0.7.0 S5-M2 — on a successful deny transition this function appends a
/// `pending_action.denied` row to `signed_events` so the audit chain
/// captures every governance refusal alongside the approval and timeout
/// events. The emit is best-effort: failure is logged but does NOT roll
/// back the decision write (operators inspecting the audit chain see a
/// gap rather than losing the underlying decision).
pub fn decide_pending_action(
    conn: &Connection,
    id: &str,
    approve: bool,
    decided_by: &str,
) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let new_status = if approve { "approved" } else { "rejected" };
    let now =
        pending_decision_sig_8542::format_utc_micros(pending_decision_sig_8542::utc_now_micros());
    let approvals: Vec<Approval> = conn
        .query_row(
            "SELECT approvals FROM pending_actions WHERE id = ?1",
            params![id],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let (sig, sig_ver) = pending_decision_sig_8542::sign_decision(
        id,
        new_status,
        Some(decided_by),
        Some(&now),
        &approvals,
    );
    // #4345 — a REFUSAL never lands over an applied effect: a `pending` row
    // carrying the execution marker only moves forward (to `approved`).
    let updated = conn.execute(
        &format!(
            "UPDATE pending_actions SET status = ?1, decided_by = ?2, decided_at = ?3,
                    decision_sig = ?4, decision_sig_version = ?5
             WHERE id = ?6 AND status = 'pending' AND ({guard})",
            guard = if approve {
                "1 = 1"
            } else {
                EFFECT_MARKER_ABSENT_SQL
            }
        ),
        params![new_status, decided_by, now, sig, sig_ver, id],
    )?;
    // S5-M2: emit a `pending_action.denied` audit row when the transition
    // landed and the decision is a deny. Approve emits later (after
    // execution) so the audit row captures the post-execute state — see
    // `execute_pending_action`.
    if updated > 0 && !approve {
        if let Ok(Some(pa)) = get_pending_action(conn, id) {
            emit_pending_action_event(conn, &pa, "pending_action.denied", Some(decided_by));
        }
    }
    Ok(updated > 0)
}

/// #4025 — the audit event type appended once an approved pending action's
/// effect has landed. One name for every emit site on both backends.
pub(crate) const PENDING_ACTION_APPROVED_EVENT: &str = "pending_action.approved";

/// v0.7.0 S5-M1/M2 — append a `pending_action.<state>` row to
/// `signed_events` so the audit chain captures every governance
/// decision transition (approve / deny / timeout).
///
/// `event_type` is one of:
/// - `"pending_action.approved"` (emitted from `execute_pending_action`
///   after a successful execute)
/// - `"pending_action.denied"` (emitted from `decide_pending_action`
///   on a deny transition)
/// - `"pending_action.timed_out"` (emitted from
///   `sweep_pending_action_timeouts` per expired row)
///
/// The CBOR payload encodes `(pending_id, action_type, namespace,
/// requested_by, decided_by, status, timestamp)` so a downstream
/// auditor can replay decision provenance without re-reading the
/// (mutable) `pending_actions` table.
///
/// Best-effort: any encode / append failure is logged at WARN; the
/// caller's primary mutation MUST NOT roll back on audit failure.
/// Mirrors the same posture as `memory_link.invalidated` emit (the
/// audit chain is allowed to gap, the underlying write is not).
pub(super) fn emit_pending_action_event(
    conn: &Connection,
    pa: &PendingAction,
    event_type: &str,
    decided_by_override: Option<&str>,
) {
    // Build the canonical CBOR payload. We sort keys via a BTreeMap so
    // the encoding is stable across releases — the SHA-256 over these
    // bytes is the audit chain's commitment to the decision shape.
    // Mirrors the encoding pattern used by `identity::sign::canonical_cbor`
    // (ciborium + BTreeMap-ordered keys) so the audit chain stays
    // canonicalized across emit sites.
    use std::collections::BTreeMap;
    let decided_by = decided_by_override
        .map(str::to_string)
        .or_else(|| pa.decided_by.clone())
        .unwrap_or_default();
    let timestamp = Utc::now().to_rfc3339();
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert(
        field_names::PENDING_ID,
        ciborium::Value::Text(pa.id.clone()),
    );
    map.insert(
        field_names::ACTION_TYPE,
        ciborium::Value::Text(pa.action_type.clone()),
    );
    map.insert("namespace", ciborium::Value::Text(pa.namespace.clone()));
    map.insert(
        field_names::REQUESTED_BY,
        ciborium::Value::Text(pa.requested_by.clone()),
    );
    map.insert(
        field_names::DECIDED_BY,
        ciborium::Value::Text(decided_by.clone()),
    );
    map.insert("status", ciborium::Value::Text(pa.status.clone()));
    map.insert("timestamp", ciborium::Value::Text(timestamp.clone()));
    let entries: Vec<(ciborium::Value, ciborium::Value)> = map
        .into_iter()
        .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
        .collect();
    let value = ciborium::Value::Map(entries);
    let mut cbor: Vec<u8> = Vec::with_capacity(128);
    if let Err(e) = ciborium::ser::into_writer(&value, &mut cbor) {
        tracing::warn!(
            target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
            pending_id = %pa.id,
            event_type,
            "failed to encode canonical CBOR for pending_action event: {e}"
        );
        return;
    }

    // Audit row's `agent_id` field: the decision actor (decider) for
    // approve / deny, the requester for the requester-less timeout
    // path (no human/agent decided — the sweeper transitioned the
    // row, so the "actor" is the originating requester).
    let agent_id = if event_type == "pending_action.timed_out" {
        pa.requested_by.clone()
    } else {
        decided_by
    };

    // v0.7.0 #1099 (SR-1 #4, HIGH) — sign pending_action audit rows
    // with the daemon's installed signing key when one is available.
    // Pre-#1099 every pending_action.{approved,rejected,timed_out}
    // row landed with `signature: None, attest_level: "unsigned"`
    // even when the daemon had loaded a signing key — breaking the
    // procurement-grade tamper-evidence claim on the approval audit
    // trail. Falls back to (None, "unsigned") cleanly when no key
    // is installed (legacy posture).
    let event = crate::signed_events::SignedEvent::with_daemon_signature(
        crate::signed_events::payload_hash(&cbor),
        agent_id,
        event_type.to_string(),
        timestamp,
        // v73 (#1822, G5a): no triggering cause bound on this path yet.
        None,
    );
    if let Err(e) = crate::signed_events::append_signed_event(conn, &event) {
        tracing::warn!(
            target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
            pending_id = %pa.id,
            event_type,
            "failed to append pending_action audit row: {e}"
        );
    }
}

/// v0.7.0 S5-H4 — extract `metadata.agent_id` from a pending-action
/// store/reflect payload and verify it matches `pa.requested_by`.
///
/// The S5 audit caught an approver-on-behalf laundering hole: a caller
/// could queue a `pending_action` with `requested_by = "alice"` but
/// embed a payload whose `metadata.agent_id = "bob"`, and on execute
/// the new memory would land attributed to bob — the approver, not the
/// requester, was attributing the write. This helper closes the gap by
/// requiring the payload's claimed agent to equal the pending row's
/// `requested_by`. If the payload omits an agent_id, we treat that as
/// a match (older callers may not have populated the field; the
/// substrate still records `pa.requested_by` as the canonical attributor
/// and the memory's `metadata.agent_id` gets stamped from there).
///
/// The check fires only on payload shapes that carry an agent_id —
/// today: `store` (full Memory JSON) and `reflect` (the L1-8 payload
/// that includes `agent_id`). `delete` / `promote` payloads do not
/// carry an agent_id (the action is attributed to `pa.requested_by`
/// directly), so this function returns `Ok(())` on those.
/// v1.0.0 #3175 — `pub(crate)` so the postgres adapter's
/// `execute_pending_action` runs the IDENTICAL check rather than a
/// hand-copied twin (the copy is what diverged in the first place).
pub(crate) fn verify_payload_agent_id(pa: &PendingAction) -> Result<()> {
    // Check BOTH top-level `payload.agent_id` AND `payload.metadata.agent_id`
    // independently (#10408 P3-SEC-2 / P4-CODE-M1) so a matching top-level
    // `agent_id` cannot shadow a mismatched/non-string `metadata.agent_id`,
    // and both channels surface through the S5-H4 signed-audit-chain refusal.
    if let Some(claimed) = pa
        .payload
        .get("agent_id")
        .and_then(serde_json::Value::as_str)
        && claimed != pa.requested_by
    {
        return Err(anyhow::Error::new(StorageError::ApproverLaundering {
            pending_id: pa.id.clone(),
            claimed: claimed.to_string(),
            requester: pa.requested_by.clone(),
        }));
    }
    if let Some(meta_agent) = pa
        .payload
        .get("metadata")
        .and_then(|m| m.get(crate::META_KEY_AGENT_ID))
        && !meta_agent.is_null()
        && meta_agent.as_str() != Some(pa.requested_by.as_str())
    {
        return Err(anyhow::Error::new(StorageError::ApproverLaundering {
            pending_id: pa.id.clone(),
            claimed: meta_agent
                .as_str()
                .map_or_else(|| meta_agent.to_string(), str::to_owned),
            requester: pa.requested_by.clone(),
        }));
    }
    Ok(())
}

/// Task 1.10 — outcome of an approver-aware approve call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproveOutcome {
    /// #1620 — no pending row with this id exists. Maps to 404 on
    /// every surface; pre-#1620 this collapsed into `Rejected` and
    /// surfaced as 403 on sqlite while postgres returned 404 for the
    /// same probe.
    NotFound,
    /// Approver check failed; policy identifies the reason.
    Rejected(String),
    /// Consensus quorum not yet met; vote recorded.
    Pending { votes: usize, quorum: u32 },
    /// Fully approved (Human single-step, matching Agent, or consensus
    /// threshold met). Caller may now replay the payload via
    /// `execute_pending_action`.
    Approved,
}

/// #1796 (5-agent vote 4d3ea1c5) — the calling surface for
/// [`approve_with_approver_type`], selecting the Human-arm self-approval
/// posture. Deliberately has NO `Default`: every caller MUST name its
/// surface so a future approve route cannot silently inherit the wrong
/// (hole-reopening) disposition — the original #1796 bug was exactly an
/// ambient/implicit gate (process env) that never fired on the
/// multi-tenant HTTP surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproveSurface {
    /// The multi-tenant HTTP daemon (`POST /api/v1/...` approve routes).
    /// The requester and approver are distinct per-request `X-Agent-Id`
    /// principals, so the Human-arm self-approval reject + registered-approver
    /// requirement is enforced **unconditionally** (matching the #1793
    /// postgres fix). There is a real adversary here (any tenant), so a
    /// requester must never be able to self-approve their own Human-gated
    /// action.
    Http,
    /// The single-operator local surfaces (MCP/stdio + CLI). The Human-arm
    /// gate is enforced only under the multi-agent **opt-in**
    /// (`resolve_read_visibility_caller()` Some = `AI_MEMORY_AGENT_ID` set).
    /// In the trust-all default the requester and approver both resolve to
    /// the same durable `host:<hostname>` id (#1720 B1), so an unconditional
    /// reject-self would self-lock the lone operator out of approving their
    /// own queued actions — and there is no adversary (one caller).
    LocalOperator,
}

/// #2538 — the shared approver-identity gate predicate for BOTH the
/// `ApproverType::Human` arm (#1787 / #1796) and the
/// `ApproverType::Agent(required)` named-approver arm.
///
/// One predicate, two arms: the disposition is a property of the calling
/// SURFACE, not of the approver TYPE, so the Agent arm must not invent a
/// third shape. `Http` (multi-tenant, per-request `X-Agent-Id`) enforces
/// unconditionally; `LocalOperator` (single-operator MCP/CLI) enforces
/// only under the multi-agent opt-in, because in the trust-all default the
/// requester and the approver both resolve to the SAME durable
/// `host:<hostname>` id (#1720 B1) and an unconditional reject-self would
/// self-lock the lone operator out of their own queued actions.
fn enforce_approver_identity_gate(surface: ApproveSurface) -> bool {
    match surface {
        ApproveSurface::Http => true,
        ApproveSurface::LocalOperator => {
            crate::identity::resolve_read_visibility_caller().is_some()
        }
    }
}

/// v1.0.0 #3388 — verdict of the shared approver-eligibility predicate
/// [`evaluate_approver_eligibility`].
///
/// `Refused` means the CALLER may not decide this pending action; the row is
/// left untouched and stays `pending`. It is deliberately distinct from
/// [`ApproveOutcome::Rejected`] / [`RejectOutcome::Rejected`], which describe
/// what happened to the ACTION.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproverEligibility {
    /// The caller is entitled to decide this pending action.
    Eligible,
    /// The caller is not entitled to decide it; carries the operator-facing
    /// reason (byte-identical to the pre-#3388 approve-side messages).
    Refused(String),
}

/// v1.0.0 #3388 — the ONE approver-eligibility predicate, shared by
/// [`approve_with_approver_type`] and [`reject_with_approver_type`].
///
/// **Why this exists.** Pre-#3388 the eligibility rules lived INSIDE the
/// approve function and reject had none at all: the MCP
/// `memory_pending_reject` tool called `decide_pending_action(.., false, ..)`
/// directly, so any tenant — including the REQUESTER, whom approve explicitly
/// refuses — could veto any tenant's queued action. A veto is a governance
/// decision with real consequences (the queued write never lands, and with
/// `remember` it writes a synthetic DENY rule), so both decisions must be
/// gated by the SAME eligibility, and the only way to guarantee that is one
/// implementation both call. Re-stating the rules on the reject side would
/// have reproduced exactly the drift #3388 is about.
///
/// v1.0.0 #3448 — the RULES themselves now live once, backend-agnostically, at
/// [`crate::approvals::approver_eligibility_step`], which the PostgreSQL
/// adapter calls too; this function is the SQLite binding of them (surface
/// posture + the lazy agent-registry lookup). See that function for the
/// arm-by-arm contract.
///
/// Quorum is NOT eligibility and stays where it belongs, in
/// [`approve_with_approver_type`]'s `Consensus` arm: a veto is the
/// CONSERVATIVE outcome (nothing executes, no durable text changes, the
/// request can be re-raised), so requiring n distinct voters in order to
/// refuse would be a liveness hole, not a safety gain.
///
/// # Errors
///
/// Propagates a storage failure from the registered-agent lookup, so an
/// unreadable agent registry fails CLOSED at both call sites rather than
/// silently granting eligibility.
pub(super) fn evaluate_approver_eligibility(
    conn: &Connection,
    approver: &ApproverType,
    requested_by: &str,
    approver_agent_id: &str,
    surface: ApproveSurface,
) -> Result<ApproverEligibility> {
    // v1.0.0 #3448 — the RULES moved to `crate::approvals::approver_eligibility_step`
    // so this substrate and the PostgreSQL adapter share ONE statement of them
    // (the #2538 trap: postgres never sees `SqliteStore`'s override, so rules
    // stated only here would ship half-closed). This function keeps the sqlite
    // I/O: the surface posture and the agent-registry lookup, which stays LAZY
    // — an arm that refuses on identity alone never queries the registry, byte
    // for byte as before.
    match crate::approvals::approver_eligibility_step(
        approver,
        requested_by,
        approver_agent_id,
        enforce_approver_identity_gate(surface),
    ) {
        crate::approvals::ApproverEligibilityStep::Eligible => Ok(ApproverEligibility::Eligible),
        crate::approvals::ApproverEligibilityStep::Refused(reason) => {
            Ok(ApproverEligibility::Refused(reason))
        }
        crate::approvals::ApproverEligibilityStep::RequiresRegisteredAgent { refusal } => {
            if is_registered_agent(conn, approver_agent_id)? {
                Ok(ApproverEligibility::Eligible)
            } else {
                Ok(ApproverEligibility::Refused(refusal))
            }
        }
    }
}

/// v1.0.0 #3388 — outcome of an approver-aware REJECT (veto) call.
///
/// Mirrors [`ApproveOutcome`]. `Refused` is about the CALLER (not eligible —
/// the row is untouched and still `pending`); `Rejected` is about the ACTION
/// (vetoed, now `rejected`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectOutcome {
    /// No `pending` row with this id exists (absent, or already decided).
    NotFound,
    /// The caller is not an eligible approver under this action's namespace
    /// policy; the pending action is UNCHANGED.
    Refused(String),
    /// The pending action was vetoed and is now `rejected`.
    Rejected,
}

/// v1.0.0 #3388 — approver-type aware REJECT: the veto twin of
/// [`approve_with_approver_type`].
///
/// Runs the SAME [`evaluate_approver_eligibility`] predicate approve runs,
/// then performs the deny transition. `surface` selects the same posture (see
/// [`ApproveSurface`]): the multi-tenant HTTP daemon enforces unconditionally,
/// the single-operator MCP/CLI surfaces enforce under the `AI_MEMORY_AGENT_ID`
/// multi-agent opt-in, so the lone operator in the trust-all default is never
/// self-locked out of vetoing their own queue.
///
/// Existence is resolved BEFORE eligibility, matching approve exactly, and an
/// already-decided row collapses into `NotFound` so the pre-#3388
/// caller-facing "not found or already decided" contract stays byte-identical.
///
/// # Errors
///
/// Propagates storage failures from the pending lookup, the eligibility
/// predicate, and the deny transition.
pub fn reject_with_approver_type(
    conn: &Connection,
    pending_id: &str,
    approver_agent_id: &str,
    surface: ApproveSurface,
) -> Result<RejectOutcome> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let Some(pa) = get_pending_action(conn, pending_id)? else {
        return Ok(RejectOutcome::NotFound);
    };
    if pa.status != "pending" {
        return Ok(RejectOutcome::NotFound);
    }
    // #4043 — unreadable policy refuses; never the `Human` default.
    let approver = resolve_governance_policy(conn, &pa.namespace)?
        .map_or(ApproverType::Human, |p| p.core.approver);
    if let ApproverEligibility::Refused(reason) = evaluate_approver_eligibility(
        conn,
        &approver,
        &pa.requested_by,
        approver_agent_id,
        surface,
    )? {
        return Ok(RejectOutcome::Refused(reason));
    }
    if decide_pending_action(conn, pending_id, false, approver_agent_id)? {
        Ok(RejectOutcome::Rejected)
    } else {
        // Lost a race with a concurrent decision — the row is no longer
        // `pending`. Same collapse as the status check above.
        Ok(RejectOutcome::NotFound)
    }
}

/// Task 1.10 — approver-type aware approve. Enforces the
/// `metadata.governance.approver` of the pending action's namespace.
///
/// `surface` (#1796) selects the Human-arm self-approval posture — see
/// [`ApproveSurface`]. The multi-tenant HTTP surface enforces
/// unconditionally; the single-operator MCP/CLI surfaces keep the
/// `AI_MEMORY_AGENT_ID` opt-in.
///
/// #2538 — the SAME posture now also gates the `Agent(required)`
/// named-approver arm (see [`enforce_approver_identity_gate`]).
pub fn approve_with_approver_type(
    conn: &Connection,
    pending_id: &str,
    approver_agent_id: &str,
    surface: ApproveSurface,
) -> Result<ApproveOutcome> {
    approve_with_approver_type_gated(conn, pending_id, approver_agent_id, surface, None)
}

/// #8577 — a precondition run on the pending row AFTER the eligibility
/// refusals and BEFORE the approval vote is written.
pub type ApprovePrecondition<'a> = &'a dyn Fn(&Connection, &PendingAction) -> Result<()>;

/// [`approve_with_approver_type`] with an optional [`ApprovePrecondition`]
/// (#8577): its refusal leaves the pending row `pending`.
///
/// # Errors
///
/// Everything [`approve_with_approver_type`] returns, plus the precondition's.
pub fn approve_with_approver_type_gated(
    conn: &Connection,
    pending_id: &str,
    approver_agent_id: &str,
    surface: ApproveSurface,
    precondition: Option<ApprovePrecondition<'_>>,
) -> Result<ApproveOutcome> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let Some(pa) = get_pending_action(conn, pending_id)? else {
        // #1620 — typed NotFound (was Rejected → 403; postgres 404'd).
        return Ok(ApproveOutcome::NotFound);
    };
    if pa.status != "pending" {
        return Ok(ApproveOutcome::Rejected(
            crate::errors::msg::pending_already_decided(&pa.status),
        ));
    }
    // Resolve the namespace's approver type. If no policy, default to Human —
    // which accepts any approval (back-compat with 1.9 callers).
    // #880 — `approver` lives on `policy.core` after the governance
    // decomposition.
    // #4043 — unreadable policy refuses; never the `Human` default.
    let approver = resolve_governance_policy(conn, &pa.namespace)?
        .map_or(ApproverType::Human, |p| p.core.approver);

    // v1.0.0 #3388 — the eligibility half of this gate is now ONE predicate
    // shared with `reject_with_approver_type`, so the veto path cannot drift
    // away from (or, as it had, simply lack) the rules enforced here. Same
    // arms, same order, same messages as the per-arm blocks this replaced.
    if let ApproverEligibility::Refused(reason) = evaluate_approver_eligibility(
        conn,
        &approver,
        &pa.requested_by,
        approver_agent_id,
        surface,
    )? {
        return Ok(ApproveOutcome::Rejected(reason));
    }
    if let Some(precondition) = precondition {
        precondition(conn, &pa)?;
    }

    match approver {
        ApproverType::Human => {
            // #1787 (5-agent vote 4d3ea1c5 → C) — the Human arm (the DEFAULT
            // when a namespace has no/loose standard) otherwise accepts ANY
            // claimed `approver_agent_id`, so an agent whose action was routed
            // to a Human-gated `pending` queue could self-approve it, defeating
            // the human-in-the-loop gate. Harden it ONLY under the multi-tenant
            // opt-in (`resolve_read_visibility_caller()` Some = AI_MEMORY_AGENT_ID
            // set), mirroring the #1786/#1772 owner-gate posture: in the
            // single-operator trust-all default the requester and the approver
            // both resolve to the same durable `host:<hostname>` id (#1720 B1),
            // so an unconditional reject-self would self-lock the operator out of
            // approving their own queued actions — and there is no adversary (one
            // caller). Under the opt-in: (1) the requester may not approve their
            // own action, and (2) the approver must be a REGISTERED agent —
            // raising the bar from "claim any string" to "operator pre-registered
            // this id", the same hardening #216 applied to the Consensus arm.
            // (Full operator-pubkey SIGNATURE attestation would require threading
            // a signature through the MCP request -> handler -> this storage fn,
            // a public-contract change tracked as a separate follow-up.)
            //
            // #1796 (5-agent vote 4d3ea1c5) — the opt-in predicate above was
            // correct ONLY for the single-operator MCP/CLI surface. The
            // multi-tenant HTTP daemon does NOT set `AI_MEMORY_AGENT_ID`
            // (it uses per-request `X-Agent-Id`), so the env-keyed gate never
            // fired there and a requester could self-approve their own
            // Human-gated action. The `surface` arg now selects the posture:
            // HTTP enforces UNCONDITIONALLY (matching the #1793 postgres fix);
            // the local single-operator surfaces keep the env opt-in.
            // #3388 — self-approval + registered-approver refusals moved to the
            // shared `evaluate_approver_eligibility` above (unchanged rules).
            let ok = decide_pending_action(conn, pending_id, true, approver_agent_id)?;
            if ok {
                Ok(ApproveOutcome::Approved)
            } else {
                Ok(ApproveOutcome::Rejected(
                    crate::errors::msg::DECISION_WRITE_FAILED.into(),
                ))
            }
        }
        ApproverType::Agent(_required) => {
            // #3388 — named-approver equality moved to the shared
            // `evaluate_approver_eligibility` above (unchanged rule).
            // #2538 (CWE-863) — pre-fix this arm was a BARE STRING COMPARE:
            // no self-approval refusal and no registered-agent check, while
            // the Human arm above has BOTH and the Consensus arm below has
            // the registered check. `approver_agent_id` on the HTTP surface
            // derives from `X-Agent-Id`, a CLAIMED (not attested) principal,
            // so a requester who is also the namespace's designated approver
            // could self-approve their own governance-gated action — and a
            // policy naming an agent the operator never registered was
            // satisfiable by anyone who could claim that string.
            //
            // The named-approver arm is precisely the one an operator selects
            // to impose SEPARATION OF DUTIES on a namespace, so it must be at
            // least as strict as the permissive Human default. Mirror the
            // Human arm EXACTLY (same predicate, same order, same messages'
            // shape) rather than invent a third disposition.
            //
            // Residual by design: under the opt-in, a policy whose designated
            // approver IS the requester makes that action unapprovable (the
            // arm names exactly one permitted approver). That is the intended
            // reading of a separation-of-duties control — the action stays
            // `pending` (rejectable / re-policyable), never wrongly approved.
            // #3388 — self-approval + registered-approver refusals moved to the
            // shared `evaluate_approver_eligibility` above (unchanged rules).
            let ok = decide_pending_action(conn, pending_id, true, approver_agent_id)?;
            if ok {
                Ok(ApproveOutcome::Approved)
            } else {
                Ok(ApproveOutcome::Rejected(
                    crate::errors::msg::DECISION_WRITE_FAILED.into(),
                ))
            }
        }
        ApproverType::Consensus(quorum) => {
            // Issue #216: a single caller could previously satisfy any
            // Consensus(n) quorum by varying the unauthenticated `agent_id`
            // (`alice`, `bob`, `Alice`/`alice` were three distinct votes).
            // Two changes harden the path:
            //   1. Require each voter to be a registered agent — raises the
            //      bar from "claim any string" to "operator pre-registered
            //      this id". Combined with auth on the approve endpoint
            //      (operator-deployed) this gives a real multi-party gate.
            //   2. Canonicalize the agent_id to lowercase for both the
            //      duplicate-vote check and storage so case-variants of the
            //      same id collapse to a single vote.
            // #3388 — the registered-voter refusal moved to the shared
            // `evaluate_approver_eligibility` above (unchanged rule).
            let canonical_id = approver_agent_id.to_ascii_lowercase();
            let mut approvals = pa.approvals.clone();
            if approvals
                .iter()
                .any(|a| a.agent_id.eq_ignore_ascii_case(&canonical_id))
            {
                return Ok(ApproveOutcome::Pending {
                    votes: approvals.len(),
                    quorum,
                });
            }
            approvals.push(Approval {
                agent_id: canonical_id.clone(),
                approved_at: Utc::now().to_rfc3339(),
            });
            let approvals_json = serde_json::to_string(&approvals)?;
            let (sig, sig_ver) = pending_decision_sig_8542::sign_decision(
                pending_id, "pending", None, None, &approvals,
            );
            conn.execute(
                "UPDATE pending_actions SET approvals = ?1, decision_sig = ?2, decision_sig_version = ?3 WHERE id = ?4 AND status = 'pending'",
                params![approvals_json, sig, sig_ver, pending_id],
            )?;
            let votes = approvals.len();
            if u32::try_from(votes).unwrap_or(u32::MAX) >= quorum {
                // Threshold met — transition status so the caller can replay.
                let ok = decide_pending_action(conn, pending_id, true, &canonical_id)?;
                if ok {
                    return Ok(ApproveOutcome::Approved);
                }
                return Ok(ApproveOutcome::Rejected(
                    "decision write failed at consensus threshold".into(),
                ));
            }
            Ok(ApproveOutcome::Pending { votes, quorum })
        }
    }
}
