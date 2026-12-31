// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `memory_checkpoint_resolve`, `memory_checkpoint_query`, and
//! `memory_checkpoint_verify` MCP handlers (re-exported by `checkpoint.rs`).

use crate::identity::keypair::AgentKeypair;
use crate::param_names;
// #3007 — the local `epoch_advance` gate decodes the operator's detached
// signature from URL-safe base64, the MCP Ed25519-signature convention (see
// `crate::server_identity`).
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

/// JSON response field carrying the serialized checkpoint object (SSOT for the
/// repeated output key across the `memory_checkpoint_*` handlers).
pub const RESP_CHECKPOINT: &str = "checkpoint";

/// MCP handler for `memory_checkpoint_resolve`. Resolves a pending checkpoint
/// to `resolved` / `rejected`, attesting the resolution in place when `keypair`
/// is `Some` and `can_sign()`. Returns the resolved checkpoint plus the
/// resulting attestation level (`self_signed` vs `unsigned`).
///
/// # Errors
/// Returns an error string when `state` is not a valid resolution state, when
/// no row matches the id, or on the stringified `rusqlite` update error.
pub fn handle_checkpoint_resolve(
    conn: &rusqlite::Connection,
    params: &Value,
    keypair: Option<&AgentKeypair>,
) -> Result<Value, String> {
    // #3171 Fable MED (3) — schema-REQUIRED `id` and `resolved_by` must
    // refuse missing/blank rather than persist empty attribution.
    let id = crate::param_guard::require_str(params, param_names::ID)?;
    let state = params
        .get(param_names::STATE)
        .and_then(Value::as_str)
        .and_then(crate::models::CheckpointState::from_str)
        .filter(|s| {
            matches!(
                s,
                crate::models::CheckpointState::Resolved | crate::models::CheckpointState::Rejected
            )
        })
        .ok_or_else(|| "state must be one of: resolved, rejected".to_string())?;
    let resolved_by = crate::param_guard::require_str(params, param_names::RESOLVED_BY)?;
    // #3368 — shape-validate the resolver BEFORE any lookup, state change or
    // audit emit. Pre-#3368 a control-character value (`"ai:x\nINJECTED"`)
    // reached the persisted row, the signed audit row and the log line (the
    // #3009 vector, closed for `claimed_by`). SHAPE ONLY at this point: on the
    // `epoch_advance` lane `resolved_by` may be the OPERATOR, authenticated by
    // its detached signature against its enrolled key (the #3007 gate below),
    // so it legitimately differs from the node's own `AI_MEMORY_AGENT_ID`
    // (pinned by
    // `epoch_advance_resolve_with_enrolled_operator_sig_accepts_signed_3007_3368`).
    // #8759 — every resolution that is NOT so attested is bound to the
    // authenticated MCP principal after the gate (`operator_attested` below).
    // Fail closed: any refusal returns here.
    crate::validate::validate_agent_id(resolved_by)
        .map_err(|e| format!("invalid agent_id: {e}"))?;
    let mut resolution = params
        .get(param_names::RESOLUTION)
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut resolution_note = params
        .get(param_names::RESOLUTION_NOTE)
        .and_then(Value::as_str)
        .map(str::to_string);
    // STD2-P1-6 (#10830) — enforce bounded length + control-char cleanliness +
    // secret screening on `resolution` and `resolution_note` before signing or
    // persisting.
    crate::coordination_guard::validate_optional_text_and_screen(
        param_names::RESOLUTION,
        &mut resolution,
        crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
    )?;
    crate::coordination_guard::validate_optional_text_and_screen(
        param_names::RESOLUTION_NOTE,
        &mut resolution_note,
        crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
    )?;
    let resolution = resolution.as_deref();
    let resolution_note = resolution_note.as_deref();
    let now = chrono::Utc::now().timestamp();

    // #3007 (authz half, Wave-2 Cluster B) — the local MCP resolve lane must NOT
    // auto-sign an `epoch_advance` freeze anchor with the DAEMON key. The daemon
    // keypair is available to whatever local process drives this handler, so a
    // daemon-signed epoch anchor is caller-mintable AUTHORITY (the freeze anchor
    // the #1878 epoch-apply consumer trusts). Under the certified / asi-hard
    // posture we ENGAGE a gate that MIRRORS the shipped federation receive authz
    // (`authorize_remote_checkpoint_resolution`, #1936/#1947) and REUSES its
    // exact `resolution_signable` byte format: the resolution is signed
    // (verify:true) ONLY when `resolved_by` presents a detached Ed25519
    // signature that verifies against `resolved_by`'s LOCALLY-ENROLLED key over
    // the canonical resolution. Absent / not-enrolled / forged → the state still
    // resolves but stays Unsigned (verify:false) — DEGRADE, never daemon-sign a
    // caller-mintable freeze anchor. ADVISORY (no gate; the daemon signs as
    // before) under standard posture so single-node dev is unaffected.
    let stored = crate::checkpoints::get(conn, id)
        .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?;
    // Engage the operator-attestation lane exactly when the SHARED
    // `withhold_daemon_signature` predicate (epoch_advance under the certified /
    // asi-hard posture) would refuse to daemon-sign this resolution — SINGLE-
    // SOURCED so this MCP accept-path gate and the `checkpoints::resolve` /
    // postgres withhold gates can never drift. `is_epoch_anchor` therefore comes
    // from the STORED row's condition_type, not caller params.
    let epoch_gate = stored
        .as_ref()
        .is_some_and(crate::checkpoints::withhold_daemon_signature);

    // Choose the attestation lane BEFORE the resolve:
    //   - `resolve_keypair`       — the key `resolve()` signs with (None on the
    //                               epoch lane; the daemon key on the legacy lane).
    //   - `resolve_at`            — the `resolved_at` persisted (the operator-
    //                               signed instant on an epoch Accept; else `now`).
    //   - `external_attestation`  — Some((sig, enrolled_pubkey)) to store AFTER
    //                               the resolve on an epoch Accept; None otherwise.
    type ResolveParts<'a> = (Option<&'a AgentKeypair>, i64, Option<(Vec<u8>, Vec<u8>)>);
    let (resolve_keypair, resolve_at, external_attestation): ResolveParts<'_> = if epoch_gate {
        let stored = stored.as_ref().expect("epoch_gate implies a stored row");
        // The operator's detached Ed25519 signature over the canonical
        // resolution (URL-safe base64). Absent / malformed → empty bytes, which
        // `authorize_remote_checkpoint_resolution` treats as RejectUnsigned
        // under the engaged `require_sig = true`.
        let presented_sig = params
            .get(param_names::SIGNATURE)
            .and_then(Value::as_str)
            .and_then(|s| URL_SAFE_NO_PAD.decode(s.trim()).ok())
            .unwrap_or_default();
        // The operator signs over a SPECIFIC `resolved_at` (inside the signed
        // surface), so the caller supplies it and the resolved row persists THAT
        // value — otherwise the re-derived bytes could never verify. An absent
        // value can only yield an Unsigned outcome, so `now` is a safe default.
        let signed_at = params
            .get(param_names::RESOLVED_AT)
            .and_then(Value::as_i64)
            .unwrap_or(now);
        // Re-derive the would-be-resolved signable via the SHIPPED
        // `resolution_signable` (verbatim byte format) over a synthetic view of
        // the post-resolve row.
        let synthetic = crate::models::Checkpoint {
            state,
            resolved_by: Some(resolved_by.to_string()),
            resolution: resolution.map(str::to_string),
            resolution_note: resolution_note.map(str::to_string),
            resolved_at: Some(signed_at),
            ..stored.clone()
        };
        let cond_hash = crate::identity::sign::checkpoint_condition_sha256(&synthetic.condition);
        let signable_v2 = crate::checkpoints::resolution_signable_v2(&synthetic, &cond_hash);
        let enrolled =
            crate::db::lookup_verifying_keys_at_sqlite(conn, resolved_by, Some(signed_at))
                .map_err(|e| {
                    crate::error_text::mcp_foreign_err("lookup_verifying_keys_at_sqlite", e)
                })?;
        // Reuse the federation receive verdict fn VERBATIM. `require_sig = true`:
        // the gate is engaged, so an absent signature fails closed to Unsigned.
        match crate::federation::receive_auth::authorize_remote_checkpoint_resolution_v2_any(
            &signable_v2,
            &presented_sig,
            &enrolled,
            true,
        ) {
            // v1.0.0 #3164 (ERRORS-09) — the verdict CARRIES the verifying key
            // that authenticated the resolution, so the attestation is built
            // from the value the gate actually verified against. The prior
            // `enrolled.expect("Accept implies an enrolled verifying key")`
            // was sound only because `require_sig` is hardcoded `true` two
            // lines up; the sibling HTTP caller already passes the RUNTIME
            // flag, so wiring the same flag here would have turned a remote
            // peer's unsigned resolution into a panic on an MCP tool.
            crate::federation::receive_auth::CheckpointResolutionAuthz::Accept(verified_key) => (
                None,
                signed_at,
                Some((presented_sig, verified_key.to_bytes().to_vec())),
            ),
            // AcceptUnverified (unreachable while `require_sig = true`, but no
            // longer a panic if that ever changes) / RejectUnsigned /
            // RejectNotEnrolled / RejectForged: withhold the daemon key so the
            // anchor resolves Unsigned (verify:false).
            _ => (None, now, None),
        }
    } else {
        // Legacy lane — non-epoch kinds, or standard posture (advisory): the
        // daemon keypair signs as before (byte-identical to pre-#3007).
        (keypair, now, None)
    };
    let operator_attested = external_attestation.is_some();
    // #8759 — the acting identity of a resolution is the authenticated
    // principal, never the `resolved_by` field: unless the resolver is
    // attested by a verified detached signature against its own enrolled key
    // (the #3007 `Accept` verdict above), `resolved_by` naming anyone other
    // than the MCP principal is refused BEFORE the state change and the audit
    // emit. A malformed principal fails closed.
    if !operator_attested {
        crate::coordination_guard::with_mcp_principal(|principal| {
            crate::coordination_guard::bind_claimed_identity(
                param_names::RESOLVED_BY,
                resolved_by,
                principal,
                crate::coordination_guard::RESOLVE_CHECKPOINT_OP,
            )
            .map_err(String::from)
        })?;
    }

    let resolved = crate::checkpoints::resolve(
        conn,
        id,
        state,
        resolved_by,
        resolution,
        resolution_note,
        resolve_at,
        resolve_keypair,
    )
    .map_err(|e| crate::error_text::mcp_foreign_err("handle_checkpoint_resolve", e))?;
    match resolved {
        crate::checkpoints::ResolveOutcome::NotFound => Err(format!("checkpoint not found: {id}")),
        // #2995 — first-resolution-wins: an already-resolved checkpoint is a
        // conflict; the prior signed attestation is kept and this resolve
        // refused, rather than silently overwriting the authority record.
        crate::checkpoints::ResolveOutcome::Conflict(existing) => Err(format!(
            "checkpoint {id} already resolved by {} ({}); first resolution wins",
            existing.resolved_by.as_deref().unwrap_or(""),
            existing.state.as_str()
        )),
        crate::checkpoints::ResolveOutcome::Resolved(mut cp) => {
            // #3007 — on the epoch Accept path `resolve()` withheld the daemon
            // key, so the row is currently Unsigned. Persist the operator's
            // externally-verified attestation now (signature + enrolled pubkey)
            // so `verify()` attests the resolution to the OPERATOR, not the
            // daemon (separation of duties). No-op on every other lane.
            if let Some((sig, pubkey)) = external_attestation {
                crate::checkpoints::store_resolution_attestation(conn, id, &sig, &pubkey).map_err(
                    |e| crate::error_text::mcp_foreign_err("store_resolution_attestation", e),
                )?;
                cp.signature = sig;
                cp.resolver_pubkey = pubkey;
            }
            // #10830 (`S3-P1-2`): `CHECKPOINT_RESOLVE` audit row is emitted
            // atomically inside `checkpoints::resolve`'s transaction.
            let attest_level = if cp.signature.is_empty() {
                crate::models::AttestLevel::Unsigned.as_str()
            } else if operator_attested {
                // Signed against `resolved_by`'s ENROLLED key (not self-signed).
                crate::models::AttestLevel::PeerAttested.as_str()
            } else {
                crate::models::AttestLevel::SelfSigned.as_str()
            };
            Ok(json!({
                (RESP_CHECKPOINT): serde_json::to_value(&cp).map_err(|e| e.to_string())?,
                "attest_level": attest_level,
            }))
        }
    }
}

/// MCP handler for `memory_checkpoint_query`. Lists a namespace's checkpoints
/// narrowed by an optional `condition_type` AND an optional `state`,
/// newest-first, capped at `limit` (default 50).
///
/// # Errors
/// Returns `"namespace is required"` when the schema-required `namespace` is
/// missing/blank, `"invalid condition_type: .."` / `"invalid state: .."` when
/// a filter names no known variant (#3171), or the stringified `rusqlite`
/// error on query failure.
pub fn handle_checkpoint_query(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    // #3171 — `namespace` is schema-REQUIRED; an `unwrap_or_default()` read
    // answered an empty-namespace query with a plausible empty list.
    let namespace = crate::param_guard::require_str(params, param_names::NAMESPACE)?;
    // #3171 — an UNKNOWN `condition_type` / `state` used to drop the filter
    // and return strictly MORE checkpoints than the caller asked for (e.g. a
    // typo'd `state: "pendingg"` surfaced already-resolved gates as if they
    // were open). REJECT the unknown discriminant, mirroring the #3007
    // `handle_checkpoint_create` gate. An ABSENT filter still means "all".
    let condition_type = crate::param_guard::optional_enum(
        params,
        param_names::CONDITION_TYPE,
        crate::models::ConditionType::from_str,
    )?;
    let state = crate::param_guard::optional_enum(
        params,
        param_names::STATE,
        crate::models::CheckpointState::from_str,
    )?;
    let limit = params
        .get(param_names::LIMIT)
        .and_then(Value::as_i64)
        .unwrap_or(50);
    let limit = usize::try_from(limit).unwrap_or(50);

    let checkpoints = crate::checkpoints::query(conn, namespace, condition_type, state, limit)
        .map_err(|e| crate::error_text::mcp_foreign_err("query", e))?;
    Ok(json!({
        "checkpoints": serde_json::to_value(&checkpoints).map_err(|e| e.to_string())?,
    }))
}

/// MCP handler for `memory_checkpoint_verify`. Fetches a checkpoint by id and
/// reports its Ed25519 attested-resolution verification status. The
/// `checkpoint` field is `null` when no row matches, mirroring how
/// `memory_signal_read` reports an absent row.
///
/// # Errors
/// Returns `"id is required"` when the schema-required `id` is missing,
/// blank, or not a JSON string (#3365), or the stringified `rusqlite` error
/// on query failure.
pub fn handle_checkpoint_verify(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    handle_checkpoint_verify_for_caller(conn, params, None)
        .map_err(super::CheckpointToolError::into_wire_message)
}

/// Caller-aware MCP handler for `memory_checkpoint_verify` (`#10842`).
/// For ordinary checkpoints, returns `{checkpoint, verified}`. When the
/// checkpoint is a `#10842` compaction snapshot anchor, also computes and
/// attaches the formal 4-way `continuity` verdict.
///
/// # Errors
/// Returns `"id is required"` when `id` is missing/blank, or a closed storage error.
pub fn handle_checkpoint_verify_for_caller(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, super::CheckpointToolError> {
    // #3365 (#3171 residue) — `id` is schema-REQUIRED. This is the worst of
    // the family: the `""` fallback made `memory_checkpoint_verify {}` return
    // `{"checkpoint": null, "verified": false}`, which reads as "the
    // attestation FAILED VERIFICATION" rather than "you did not name a
    // checkpoint". Refuse instead — a verification verdict must never be
    // manufactured from a malformed request.
    let id = crate::param_guard::require_str(params, param_names::ID)?;
    let found = crate::checkpoints::get(conn, id).map_err(|e| {
        super::CheckpointToolError::from(crate::error_text::mcp_foreign_err("get", e))
    })?;
    match found {
        None => Ok(json!({ (RESP_CHECKPOINT): Value::Null, "verified": false })),
        Some(cp) => {
            let sig_ok = crate::checkpoints::verify(&cp);
            if crate::models::compaction_anchor::is_compaction_snapshot_metadata(&cp.metadata) {
                let continuity = crate::checkpoints::compaction::verify_compaction_anchor(
                    conn, id, caller, None, false,
                )
                .map_err(|e| {
                    super::CheckpointToolError::from(crate::error_text::mcp_foreign_err(
                        "compaction_anchor_verify",
                        e,
                    ))
                })?;
                let verified = sig_ok && !continuity.fail_closed;
                return Ok(json!({
                    (RESP_CHECKPOINT): serde_json::to_value(&cp)
                        .map_err(|e| super::CheckpointToolError::from(e.to_string()))?,
                    "verified": verified,
                    "continuity": serde_json::to_value(&continuity)
                        .map_err(|e| super::CheckpointToolError::from(e.to_string()))?,
                }));
            }
            Ok(json!({
                (RESP_CHECKPOINT): serde_json::to_value(&cp)
                    .map_err(|e| super::CheckpointToolError::from(e.to_string()))?,
                "verified": sig_ok,
            }))
        }
    }
}
