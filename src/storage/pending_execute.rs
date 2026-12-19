// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Task 1.10 — Execute an approved pending action's payload. Callers invoke
/// this after `approve_with_approver_type` returns `Approved`. Returns the
/// affected memory id (new id for store, existing id for delete/promote).
///
/// v0.7.0 S5-H1 — adds a `"reflect"` arm so an approved deep-reflection
/// queued by the L1-8 MCP gate (see `mcp::tools::reflect`) actually lands
/// instead of erroring out as "unknown action_type". The arm reconstructs
/// the original [`ReflectInput`] from the queued payload and replays it
/// through [`reflect`], inheriting the same depth-cap / source-resolution
/// checks the direct write path runs.
///
/// v0.7.0 S5-H4 — every arm runs [`verify_payload_agent_id`] BEFORE the
/// side-effecting mutation so an approver cannot launder a payload whose
/// embedded `agent_id` disagrees with the original requester (the
/// `pending_actions.requested_by` column). The refusal is a hard
/// `MemoryError::Validation`-shaped anyhow bail; on refusal we emit a
/// `pending_action.refused_agent_id_mismatch` audit row so the laundering
/// attempt is captured by the signed_events chain.
///
/// v0.7.0 S5-M1 — on a successful execute the function appends a
/// `pending_action.approved` row to `signed_events` (the deny + timeout
/// emits live in `decide_pending_action` and
/// `sweep_pending_action_timeouts` respectively, so the three governance
/// transitions are audit-complete together).
/// #3202 Fable HIGH (2) — evaluate destination `write` at execute time
/// WITHOUT queueing. `enforce_governance` would insert a second pending
/// on `Approve`; this consults the same policy/level/ungoverned path and
/// treats Deny or still-Pending as a refuse.
fn refuse_unapproved_destination_store(
    conn: &Connection,
    pa: &PendingAction,
    to_ns: &str,
) -> Result<()> {
    use crate::config::{PermissionsMode, active_permissions_mode};
    let mode = active_permissions_mode();
    if mode == PermissionsMode::Off {
        return Ok(());
    }
    let decision = match resolve_governance_policy(conn, to_ns)? {
        Some(policy) => {
            let ns_owner = namespace_owner(conn, to_ns)?;
            evaluate_level(
                conn,
                GovernedAction::Store,
                to_ns,
                &policy.core.write,
                &pa.requested_by,
                None,
                ns_owner.as_deref(),
            )?
        }
        None => ungoverned_namespace_decision(mode, GovernedAction::Store, to_ns, &pa.requested_by),
    };
    if mode == PermissionsMode::Advisory {
        return Ok(());
    }
    match decision {
        GovernanceDecision::Allow => Ok(()),
        GovernanceDecision::Deny(refusal) => {
            emit_pending_action_event(conn, pa, "pending_action.refused_destination_deny", None);
            Err(anyhow::Error::new(StorageError::InvalidArgument {
                reason: format!("destination write into {to_ns} denied: {}", refusal.reason),
            }))
        }
        GovernanceDecision::Pending(_) => {
            emit_pending_action_event(conn, pa, "pending_action.refused_destination_pending", None);
            Err(anyhow::Error::new(StorageError::InvalidArgument {
                reason: format!(
                    "destination write into {to_ns} requires approval that was not granted"
                ),
            }))
        }
    }
}

pub fn execute_pending_action(conn: &Connection, pending_id: &str) -> Result<Option<String>> {
    execute_pending_action_gated(conn, pending_id, None)
}

/// #8564 — the execute arm an [`ExecuteOwnerGate`] is asked to admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecuteArm {
    /// The approved `delete` arm (removes the target row).
    Delete,
    /// The approved tier-bump `promote` arm (target row to `long`).
    TierBump,
}

/// #8564 — an owner gate run on the target row of the delete and the
/// tier-bump arms, inside the arm's write transaction and before the
/// mutation, so the refusal and the write see the same row. Arguments:
/// the connection, the approved row, the target memory id and the arm.
pub type ExecuteOwnerGate<'a> =
    &'a dyn Fn(&Connection, &PendingAction, &str, ExecuteArm) -> Result<()>;

/// [`execute_pending_action`] with an optional owner gate on the delete
/// and tier-bump arms (#8564). `None` is the ungated primitive.
///
/// # Errors
///
/// Everything [`execute_pending_action`] returns, plus the gate's own
/// refusal, which leaves the target row untouched.
pub fn execute_pending_action_gated(
    conn: &Connection,
    pending_id: &str,
    owner_gate: Option<ExecuteOwnerGate<'_>>,
) -> Result<Option<String>> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let Some(pa) = get_pending_action(conn, pending_id)? else {
        // #962 typed envelope — 404 NOT_FOUND.
        return Err(anyhow::Error::new(StorageError::PendingActionNotFound {
            pending_id: pending_id.to_string(),
        }));
    };
    if pa.status != "approved" {
        // #962 typed envelope — 409 CONFLICT (action is in the wrong state).
        return Err(anyhow::Error::new(
            StorageError::PendingActionStateInvalid {
                pending_id: pending_id.to_string(),
                status: pa.status.clone(),
            },
        ));
    }
    // #4416/F3 — a row whose execution marker is set (the marker is only ever
    // written server-side, after an effect) has its effect applied: the local
    // approve-then-execute path must not run it a second time.
    if payload_has_effect_marker(&pa.payload) {
        emit_pending_action_event(
            conn,
            &pa,
            PENDING_ACTION_APPROVED_EVENT,
            pa.decided_by.as_deref(),
        );
        return Ok(None);
    }
    let memory_id = execute_pending_effect(conn, &pa, owner_gate)?;
    // #4345 — stamp the execution marker so a later federated redelivery (and
    // `doctor`) can tell this approval's effect landed. The effect already
    // committed: a stamping failure is logged, never rolled into the result.
    if let Err(e) = mark_effect_applied(conn, &pa.id) {
        tracing::warn!(
            "execute_pending_action: execution marker not stamped for {}: {e}",
            pa.id
        );
    }
    // S5-M1: emit the approve audit row after the side-effecting write
    // succeeded so the audit chain reflects the post-execute state. The
    // emit is best-effort (warn-only) so an audit-side failure does not
    // roll back the governance decision.
    emit_pending_action_event(
        conn,
        &pa,
        PENDING_ACTION_APPROVED_EVENT,
        pa.decided_by.as_deref(),
    );
    Ok(memory_id)
}

/// #4025 — the side-effecting half of [`execute_pending_action`], split out so
/// the federated approve funnel can run the effect BEFORE it commits the
/// approval (see `pending_approve_execute_4025`). `pa` is the row to execute
/// as-if approved; the caller owns the status contract.
pub(super) fn execute_pending_effect(
    conn: &Connection,
    pa: &PendingAction,
    owner_gate: Option<ExecuteOwnerGate<'_>>,
) -> Result<Option<String>> {
    // S5-H4: refuse approver-on-behalf laundering BEFORE the side-effecting
    // write. Emit an audit row on refusal so the laundering attempt is
    // captured by the signed_events chain even when the substrate
    // bails the execute.
    if let Err(e) = verify_payload_agent_id(pa) {
        emit_pending_action_event(conn, pa, "pending_action.refused_agent_id_mismatch", None);
        return Err(e);
    }
    let memory_id = match pa.action_type.as_str() {
        "store" => {
            // #3202 Fable HIGH — destination-namespace Approve on vertical
            // promote evaluates the STORE-class write gate (correct: a clone
            // is a write into `to_ns`) so `queue_pending_action` records
            // action_type="store" with payload `{id, to_namespace, mode:
            // "vertical"}`. That is NOT a `Memory`. Pre-fix this arm
            // `from_value::<Memory>`'d it, the Approve path never cloned,
            // and the queued row was a dead letter. Dispatch vertical
            // payloads onto `promote_to_namespace`; leave a real store
            // payload on the Memory-insert path.
            let is_vertical_promote = pa.payload.get(field_names::MODE).and_then(|v| v.as_str())
                == Some(field_names::MODE_VERTICAL);
            if is_vertical_promote {
                let mid = pa.memory_id.clone().or_else(|| {
                    pa.payload
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                });
                let to_ns = pa
                    .payload
                    .get(field_names::TO_NAMESPACE)
                    .and_then(|v| v.as_str());
                match (mid, to_ns) {
                    (Some(mid), Some(to_ns)) => {
                        pending_replay_recheck_4419::recheck_pending_replay_admission(
                            conn,
                            pa,
                            GovernedAction::Store,
                            to_ns,
                            None,
                            None,
                        )?;
                        let clone_id = promote_to_namespace(
                            conn,
                            &mid,
                            to_ns,
                            Some(pa.requested_by.as_str()),
                        )?;
                        Some(clone_id)
                    }
                    _ => {
                        return Err(anyhow::Error::new(StorageError::InvalidArgument {
                            reason: MSG_VERTICAL_STORE_PAYLOAD_INCOMPLETE.into(),
                        }));
                    }
                }
            } else {
                let mut mem: Memory = serde_json::from_value(pa.payload.clone()).map_err(|e| {
                    // #962 typed envelope.
                    anyhow::Error::new(StorageError::InvalidArgument {
                        reason: format!("invalid store payload: {e}"),
                    })
                })?;
                // #4419 — re-check requester's CURRENT write admission for the
                // target namespace before any mutation (decide-only, never re-queues).
                let target_ns = if mem.namespace.is_empty() {
                    pa.namespace.as_str()
                } else {
                    mem.namespace.as_str()
                };
                pending_replay_recheck_4419::recheck_pending_replay_admission(
                    conn,
                    pa,
                    GovernedAction::Store,
                    target_ns,
                    None,
                    Some(&pa.payload),
                )?;
                // #4357 / #9953 F2 / #10408 — `prepare_pending_store_memory`
                // enforces object metadata (null -> `{}`), stamps
                // `metadata.agent_id = pa.requested_by`, scrubs stray
                // attestation keys on unsigned rows, and preserves a verified
                // signed payload's `created_at` and signature verbatim via
                // `insert_no_overwrite`. Only unsigned pending rows covered by
                // the session signer get sealed inside `#10408`'s single write
                // transaction.
                let has_signed_attestation =
                    prepare_pending_store_memory(&mut mem, &pa.requested_by)?;
                let session_agent = (!has_signed_attestation
                    && crate::identity::session_signer::covers(&pa.requested_by))
                .then_some(pa.requested_by.as_str());
                let actual_id = if has_signed_attestation {
                    insert_no_overwrite(conn, &mem)?
                } else if let Some(agent) = session_agent {
                    let now = crate::identity::attest::now_attestable_rfc3339();
                    mem.created_at.clone_from(&now);
                    mem.updated_at = now;
                    connection::in_write_txn(conn, || {
                        use crate::identity::session_signer::{
                            SEAL_REFUSAL_PREFIX, SealOutcome, reseal_row_sync, seal_sync,
                        };
                        // #10408 (P3-SEC-3): redact before title lookup so idempotent pending
                        // replay matches the already-redacted row under secret-screen redact mode.
                        crate::identity::attest::redact_before_sign(&mut mem);
                        // #10408 (P2-SEC-1 / P3-SEC-1): under the write lock, if a live
                        // `(title, namespace)` row already exists (e.g. idempotent pending replay
                        // or updating the requester's own title), verify ownership, enforce the
                        // why-trace gate, update in place, and re-seal over the surviving row's
                        // preserved `created_at` instead of letting `ON CONFLICT DO UPDATE`
                        // discard it.
                        if let Some(existing_id) =
                            find_by_title_namespace(conn, &mem.title, &mem.namespace, None)?
                            && let Some(dup) = get(conn, &existing_id)?
                        {
                            let existing_owner = dup
                                .metadata
                                .get(crate::META_KEY_AGENT_ID)
                                .and_then(serde_json::Value::as_str);
                            if existing_owner != Some(agent) {
                                return Err(crate::errors::refusal(SEAL_REFUSAL_PREFIX));
                            }
                            consult_why_trace_gate(&mem)?;
                            let preserved = crate::identity::preserve_provenance_keys_for_merge(
                                &dup.metadata,
                                &mem.metadata,
                            );
                            let _ = update(
                                conn,
                                &dup.id,
                                None,
                                Some(mem.content.as_str()),
                                Some(&mem.tier),
                                None,
                                Some(&mem.tags),
                                Some(mem.priority),
                                Some(mem.confidence),
                                None,
                                Some(&preserved),
                            )?;
                            let _ = reseal_row_sync(conn, &dup.id, agent)
                                .map_err(crate::errors::refusal)?;
                            return Ok(dup.id);
                        }
                        match seal_sync(conn, &mut mem, agent) {
                            SealOutcome::Signed => {}
                            SealOutcome::UnsignedOtherAgent => {
                                return Err(crate::errors::refusal(SEAL_REFUSAL_PREFIX));
                            }
                            SealOutcome::Refused(reason) => {
                                return Err(crate::errors::refusal(reason));
                            }
                        }
                        crate::validate::validate_metadata(&mem.metadata)
                            .context("pending store metadata exceeds size limit")?;
                        insert_with_conflict(conn, &mem, ConflictMode::Error)
                    })?
                } else {
                    crate::identity::attest::gate_unsigned_surface_attestation(&mut mem.metadata)?;
                    insert(conn, &mem)?
                };
                Some(actual_id)
            }
        }
        "delete" => {
            if let Some(mid) = pa.memory_id.clone() {
                // #4419 — re-check requester's current delete admission before mutation.
                let mem_owner = pending_replay_recheck_4419::memory_owner_for_replay(conn, &mid)?;
                pending_replay_recheck_4419::recheck_pending_replay_admission(
                    conn,
                    pa,
                    GovernedAction::Delete,
                    &pa.namespace,
                    mem_owner.as_deref(),
                    None,
                )?;
                // #8564: the gate and the delete share one transaction.
                connection::in_write_txn(conn, || {
                    if let Some(gate) = owner_gate {
                        gate(conn, pa, &mid, ExecuteArm::Delete)?;
                    }
                    delete(conn, &mid)
                })?;
                Some(mid)
            } else {
                None
            }
        }
        "promote" => {
            if let Some(mid) = pa.memory_id.clone() {
                // #4419 — re-check requester's current source promote admission.
                let mem_owner = pending_replay_recheck_4419::memory_owner_for_replay(conn, &mid)?;
                pending_replay_recheck_4419::recheck_pending_replay_admission(
                    conn,
                    pa,
                    GovernedAction::Promote,
                    &pa.namespace,
                    mem_owner.as_deref(),
                    None,
                )?;
                if let Some(to_ns) = pa
                    .payload
                    .get(field_names::TO_NAMESPACE)
                    .and_then(|v| v.as_str())
                {
                    // #3202 Fable HIGH (2) — SOURCE Promote:Approve queues
                    // this arm BEFORE the destination Store gate ran, so
                    // execute must re-evaluate dest write (no queue: an
                    // Approve here would insert a second pending). Deny or
                    // still-Pending ⇒ refuse; do not clone into a forbidden ns.
                    refuse_unapproved_destination_store(conn, pa, to_ns)?;
                    let clone_id =
                        promote_to_namespace(conn, &mid, to_ns, Some(pa.requested_by.as_str()))?;
                    Some(clone_id)
                } else {
                    // Tier bump to long + clear expiry; #8564: the gate
                    // and the update share one transaction.
                    connection::in_write_txn(conn, || {
                        if let Some(gate) = owner_gate {
                            gate(conn, pa, &mid, ExecuteArm::TierBump)?;
                        }
                        update(
                            conn,
                            &mid,
                            None,
                            None,
                            Some(&Tier::Long),
                            None,
                            None,
                            None,
                            None,
                            Some(""),
                            None,
                        )
                    })?;
                    Some(mid)
                }
            } else {
                None
            }
        }
        "reflect" => execute_reflect_from_payload(conn, pa)?,
        other => {
            // #962 typed envelope.
            return Err(anyhow::Error::new(StorageError::InvalidArgument {
                reason: format!("unknown action_type: {other}"),
            }));
        }
    };
    Ok(memory_id)
}

/// #9953 F2 / #10408 — prepare a deserialised `PendingAction` `"store"`
/// payload for execution on either SQLite or PostgreSQL.
///
/// Enforces object metadata (`null` coerces to `{}`), stamps
/// `metadata.agent_id = requested_by`, stamps a fresh `id`, resets
/// `access_count`, and updates `updated_at = now`. When the queued payload
/// carries `attest_level == "agent_attested"` (which holds for all genuinely
/// verified v1/v2 caller-signed and queue-time session-sealed writes),
/// `created_at` MUST be preserved verbatim so the signature (which commits to
/// `created_at`) stays verifiable; a signed payload missing a valid RFC3339
/// `created_at` fails closed rather than overwriting `created_at` and landing
/// an `agent_attested` row with a forged signature. On any unsigned/claimed
/// payload, removes any stray `attest_level` and `write_signature` keys in
/// place and returns `Ok(false)` so the caller runs session sealing or
/// `gate_unsigned_surface_attestation`.
pub(crate) fn prepare_pending_store_memory(mem: &mut Memory, requested_by: &str) -> Result<bool> {
    if mem.metadata.is_null() {
        mem.metadata = serde_json::json!({});
    }
    let Some(obj) = mem.metadata.as_object_mut() else {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: "invalid store payload: metadata must be a JSON object".into(),
        }));
    };
    obj.insert(
        crate::META_KEY_AGENT_ID.to_string(),
        serde_json::Value::String(requested_by.to_string()),
    );
    let now = Utc::now().to_rfc3339();
    let has_signed_attestation = obj.get(field_names::ATTEST_LEVEL).and_then(|v| v.as_str())
        == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str());
    if !has_signed_attestation {
        obj.remove(field_names::ATTEST_LEVEL);
        obj.remove(field_names::WRITE_SIGNATURE);
    }
    mem.id = uuid::Uuid::new_v4().to_string();
    if has_signed_attestation {
        if mem.created_at.trim().is_empty()
            || chrono::DateTime::parse_from_rfc3339(&mem.created_at).is_err()
        {
            return Err(anyhow::Error::new(StorageError::InvalidArgument {
                reason: "invalid store payload: signed memory missing valid created_at".into(),
            }));
        }
    } else {
        mem.created_at.clone_from(&now);
    }
    mem.updated_at = now;
    mem.access_count = 0;
    Ok(has_signed_attestation)
}

/// v0.7.0 S5-H1 — replay an approved reflect pending action through
/// [`reflect`]. Factored out of [`execute_pending_action`] so the arm
/// stays focused on payload deserialization + the substrate call, and
/// so the unit test (`test_execute_reflect_arm_succeeds_round_trip`)
/// can exercise the helper without duplicating the wrapper logic.
///
/// Payload shape (mirrors what `mcp::tools::reflect` queued in L1-8):
///
/// ```json
/// {
///   "source_ids": ["…", "…"],
///   "title": "…",
///   "content": "…",
///   "namespace": "…",
///   "tier": "mid",
///   "tags": ["…"],
///   "priority": 5,
///   "confidence": 1.0,
///   "agent_id": "…",
///   "proposed_depth": 3,
///   "metadata": { … }
/// }
/// ```
///
/// All fields are optional except `source_ids`, `title`, and `content`
/// (the substrate validator rejects empty values, so missing keys
/// surface as a `Validation` error rather than a panic).
pub(super) fn execute_reflect_from_payload(
    conn: &Connection,
    pa: &PendingAction,
) -> Result<Option<String>> {
    let input = reflect_input_from_pending(pa)?;
    // #4419 — re-check requester's CURRENT write admission for the target
    // namespace (decide-only, never queues a second pending), then replay with
    // the requester as the read-visibility caller so narrowed source scopes
    // refuse cleanly (matching PG's #4357 tenant-context replay).
    let target_ns = input.namespace.as_deref().unwrap_or(&pa.namespace);
    pending_replay_recheck_4419::recheck_pending_replay_admission(
        conn,
        pa,
        GovernedAction::Reflect,
        target_ns,
        None,
        Some(&pa.payload),
    )?;
    let outcome = crate::storage::reflect::reflect_with_hooks_for_caller(
        conn,
        &input,
        &crate::storage::reflect::ReflectHooks::empty(),
        Some(pa.requested_by.as_str()),
    )
    .map_err(|e| match e {
        crate::storage::reflect::ReflectError::SourceNotFound(id) => {
            anyhow::Error::new(StorageError::MemoryNotFound { id, role: None })
        }
        other => anyhow::anyhow!("reflect execute failed: {other}"),
    })?;
    Ok(Some(outcome.id))
}

/// Rebuild the [`crate::storage::reflect::ReflectInput`] a queued `reflect`
/// pending action (see [`execute_reflect_from_payload`] for the payload shape)
/// stands for. Shared by the SQLite executor above and the PostgreSQL
/// `execute_pending_action` `reflect` arm (#4357): ONE payload decoder, so an
/// approved reflection replays identically on both backends and a malformed
/// payload is refused (never defaulted into a write) on both.
///
/// # Errors
///
/// A typed [`StorageError::InvalidArgument`] when `source_ids`, `title` or
/// `content` is missing or the `tier` is present but unrecognised.
pub fn reflect_input_from_pending(
    pa: &PendingAction,
) -> Result<crate::storage::reflect::ReflectInput> {
    let payload = &pa.payload;
    let source_ids: Vec<String> = payload
        .get(field_names::SOURCE_IDS)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if source_ids.is_empty() {
        // #962 typed envelope.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: "invalid reflect payload: source_ids missing or empty".to_string(),
        }));
    }
    let title = payload
        .get("title")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            // #962 typed envelope.
            anyhow::Error::new(StorageError::InvalidArgument {
                reason: "invalid reflect payload: title missing".to_string(),
            })
        })?
        .to_string();
    let content = payload
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            // #962 typed envelope.
            anyhow::Error::new(StorageError::InvalidArgument {
                reason: "invalid reflect payload: content missing".to_string(),
            })
        })?
        .to_string();
    let namespace = payload
        .get("namespace")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| Some(pa.namespace.clone()));
    // #3130 — absent tier stays the unconstrained default (Mid for a new
    // reflect row); a PRESENT-but-unrecognised value is a refusal, never
    // a silent Mid. `from_str` + `unwrap_or(Mid)` was the same widening
    // the rest of this PR closed.
    let tier = match Tier::parse_optional(payload.get("tier").and_then(|v| v.as_str())) {
        Ok(Some(t)) => t,
        Ok(None) => Tier::Mid,
        Err(e) => {
            return Err(anyhow::Error::new(StorageError::InvalidArgument {
                reason: e,
            }));
        }
    };
    let tags: Vec<String> = payload
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let priority = i32::try_from(
        payload
            .get("priority")
            .and_then(|v| v.as_i64())
            .unwrap_or(5),
    )
    .unwrap_or(5);
    let confidence = payload
        .get(field_names::CONFIDENCE)
        .and_then(|v| v.as_f64())
        .unwrap_or(1.0);
    // Use the queued payload's agent_id when present (already verified
    // to match `pa.requested_by` by `verify_payload_agent_id`), else
    // fall back to `pa.requested_by` — the substrate stamps the value
    // onto `metadata.agent_id` so attribution stays consistent.
    let agent_id = payload
        .get("agent_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| pa.requested_by.clone());
    let mut metadata = payload
        .get("metadata")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    // #4357 — `attest_level` is a substrate-stamped system key, never
    // caller-authoritative: a value that rode the queued payload (a payload
    // queued before this scrub existed, or by any other funnel) must not
    // survive the replay onto the durable row.
    if let Some(obj) = metadata.as_object_mut() {
        obj.remove(field_names::ATTEST_LEVEL);
    }

    Ok(crate::storage::reflect::ReflectInput {
        source_ids,
        title,
        content,
        namespace,
        tier,
        tags,
        priority,
        confidence,
        // v0.7.x (issue #1175): vendor-neutral substrate default.
        // Mirrors the MCP-side default at `src/mcp/tools/reflect.rs`
        // — see the comment there for the heterogeneous-NHI rationale.
        // Vendor identity stays in `metadata.agent_id`.
        source: crate::validate::DEFAULT_NHI_SOURCE.to_string(),
        agent_id,
        metadata,
    })
}
