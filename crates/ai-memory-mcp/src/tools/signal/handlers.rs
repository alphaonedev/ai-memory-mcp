// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP handler functions for `memory_signal_*` tools.

use super::hooks::{SignalHookDecision, SignalHooks};
use crate::hooks::events::{SignalAck, SignalDelta};
use crate::identity::keypair::AgentKeypair;
use crate::param_names;
use serde_json::{Value, json};

/// MCP handler for `memory_signal_send`. Thin shim over
/// [`handle_signal_send_with_hooks`] with an empty hook bundle — preserves
/// the pre-#1729 signature so every existing caller (the `mcp::mod`
/// dispatch arm + tests) compiles unchanged.
///
/// # Errors
/// Returns the stringified signing / `rusqlite` error on failure.
pub fn handle_signal_send(
    conn: &rusqlite::Connection,
    params: &Value,
    keypair: Option<&AgentKeypair>,
) -> Result<Value, String> {
    handle_signal_send_with_hooks(conn, params, keypair, &SignalHooks::empty())
}

/// v0.8.0 Pillar-1 (#1709 / #1729) — variant of [`handle_signal_send`] that
/// fires the [`crate::hooks::HookEvent::PreSignalSend`] callback. Builds a
/// [`crate::models::Signal`] from the request params, fires `pre_signal_send`
/// (honoring `Allow`/`Modify`/`Deny`/`AskUser`) BEFORE signing, signs it in
/// place when `keypair` is `Some` and `can_sign()`, inserts it, and returns
/// the created signal as JSON plus the attestation level.
///
/// Firing before signing (not just before the insert) is deliberate: a
/// `Modify` rewrite must be reflected in the Ed25519-signed canonical bytes,
/// so the hook runs first and the *final* signal is what gets signed.
///
/// # Errors
/// Returns a stringified error on a `pre_signal_send` refusal
/// (`Deny`/`AskUser`) or on a signing / `rusqlite` failure.
pub fn handle_signal_send_with_hooks(
    conn: &rusqlite::Connection,
    params: &Value,
    keypair: Option<&AgentKeypair>,
    hooks: &SignalHooks<'_>,
) -> Result<Value, String> {
    let namespace = params
        .get(param_names::NAMESPACE)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    // #2996 — `from_agent` is BOUND to the resolved MCP caller identity, NOT
    // taken from the caller-asserted body: the wire value is discarded exactly
    // as the HTTP handler (`handlers::coordination::send_signal`) discards its
    // body `from_agent`. Without this, `sign_into` signs with the process
    // keypair regardless of `from_agent`, so a co-located agent could forge any
    // authorship (`self_signed`, same daemon key) and even store spaces /
    // empty. The bound id is the signing keypair's own agent_id when a keypair
    // is present (so authorship matches the signature), else the durable
    // process identity; a shape check rejects control chars.
    let from_agent = match keypair {
        Some(kp) => kp.agent_id.clone(),
        None => crate::identity::resolve_agent_id(None, None)
            .map_err(|e| format!("resolve caller agent_id: {e}"))?,
    };
    crate::validate::validate_agent_id_shape(&from_agent).map_err(|e| e.to_string())?;
    // #10800 — `subject` is schema-REQUIRED; refuse missing, null, non-string,
    // or blank values with a fixed error before any hook, signing, quota, or
    // insert. The raw non-blank string is preserved for `require_text`'s
    // control-char and size checks below.
    let mut subject = match params.get(param_names::SUBJECT) {
        Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
        _ => return Err("subject is required".to_string()),
    };
    // #4408 — a present-but-non-string `to_agent` used to read as ABSENT and
    // silently turned a direct signal into a namespace broadcast; refuse the
    // wrong TYPE with the fixed (non-echoing) recipient refusal. Absent / null
    // still means broadcast. `param_guard::optional_str` is deliberately NOT used
    // here: it trims, which would silently change the recipient (and accept a
    // value the HTTP funnel refuses).
    let to_agent = match params.get(param_names::TO_AGENT) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(crate::validate::SIGNAL_RECIPIENT_REFUSAL.to_string()),
    };
    // #4408 — a present `to_agent` must satisfy the agent-id contract; the
    // refusal text is fixed and never echoes the value. Runs before the hook,
    // sign, quota charge, insert and audit.
    crate::validate::validate_signal_recipient(to_agent.as_deref()).map_err(|e| e.to_string())?;
    let in_reply_to = params
        .get(param_names::IN_REPLY_TO)
        .and_then(Value::as_str)
        .map(str::to_string);
    let correlation_id = params
        .get(param_names::CORRELATION_ID)
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut body = params
        .get(param_names::BODY)
        .cloned()
        .unwrap_or(Value::Null);
    // Minor (A6-13) — reject an unknown `signal_type` value like the
    // `condition_type` fix (#3007), instead of silently coercing it to `notify`.
    // An ABSENT value still defaults.
    let signal_type = match params.get(param_names::SIGNAL_TYPE).and_then(Value::as_str) {
        Some(s) => crate::models::SignalType::from_str(s)
            .ok_or_else(|| format!("invalid signal_type: {s}"))?,
        None => crate::models::SignalType::default(),
    };
    let mut reference_ids = params
        .get(param_names::REFERENCE_IDS)
        .cloned()
        .unwrap_or_else(|| json!([]));

    // #2998 — validate namespace + bound the subject / body / reference_ids
    // sizes. #2994 / STD2-P1-6 (#10830) — screen caller-origin credential
    // vectors (`subject`, `body`, `reference_ids`) before direct insert +
    // federation EGRESS.
    crate::coordination_guard::require_namespace(&namespace)?;
    crate::coordination_guard::require_text(
        param_names::SUBJECT,
        &subject,
        crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
    )?;
    crate::coordination_guard::require_payload_size(param_names::BODY, &body)?;
    crate::coordination_guard::require_payload_size(param_names::REFERENCE_IDS, &reference_ids)?;
    crate::secret_screen::screen_text_field_for_caller(&mut subject).map_err(|r| r.to_string())?;
    crate::secret_screen::screen_json_field_for_caller(&mut body).map_err(|r| r.to_string())?;
    crate::secret_screen::screen_json_field_for_caller(&mut reference_ids)
        .map_err(|r| r.to_string())?;

    let now = chrono::Utc::now().timestamp();
    // #3011 — wire `signals.expires_at`: an optional `ttl_secs` marks the signal
    // caller-declared-ephemeral, so the gc pruner (`signals::prune_expired`) can
    // reap it. Validated + overflow-checked like the lease ttl.
    // #3374 — a present-but-non-integer `ttl_secs` (`"3600"`, `3600.5`) read
    // as ABSENT via `as_i64()`, so the signal was stored with NO `expires_at`
    // at all: the caller asked for an ephemeral signal and got a PERMANENT one
    // the gc pruner will never reap. A retention-integrity gap, and exactly the
    // #3171 class-3 shape. Refuse the wrong TYPE; `validate_ttl_secs` below
    // still owns the RANGE.
    let expires_at = match crate::param_guard::optional_i64(params, param_names::TTL_SECS)? {
        Some(ttl) => {
            crate::validate::validate_ttl_secs(Some(ttl)).map_err(|e| e.to_string())?;
            Some(
                now.checked_add(ttl)
                    .ok_or_else(|| crate::coordination_guard::TTL_SECS_OVERFLOW.to_string())?,
            )
        }
        None => None,
    };
    let mut signal = crate::models::Signal {
        id: uuid::Uuid::new_v4().to_string(),
        namespace,
        from_agent,
        to_agent,
        subject,
        body,
        signal_type,
        in_reply_to,
        correlation_id,
        reference_ids,
        created_at: now,
        expires_at,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        signature: vec![],
        sender_pubkey: vec![],
    };

    // v0.8.0 Pillar-1 (#1709 / #1729) — fire PreSignalSend BEFORE signing +
    // insert. A `Modify` rewrites the signal's mutable fields (so the final
    // bytes are what get signed); `Deny` / `AskUser` refuse the send (no
    // sign, no insert, no audit row). `from_agent` / `id` are provenance-
    // immutable and not exposed in the delta.
    if let Some(pre) = hooks.pre_signal_send.as_ref() {
        let delta = SignalDelta {
            namespace: signal.namespace.clone(),
            to_agent: signal.to_agent.clone(),
            subject: signal.subject.clone(),
            body: signal.body.clone(),
            signal_type: signal.signal_type,
            in_reply_to: signal.in_reply_to.clone(),
            correlation_id: signal.correlation_id.clone(),
            reference_ids: signal.reference_ids.clone(),
        };
        match pre(&delta) {
            SignalHookDecision::Allow => {}
            SignalHookDecision::Modify(d) => {
                signal.namespace = d.namespace;
                signal.to_agent = d.to_agent;
                signal.subject = d.subject;
                signal.body = d.body;
                signal.signal_type = d.signal_type;
                signal.in_reply_to = d.in_reply_to;
                signal.correlation_id = d.correlation_id;
                signal.reference_ids = d.reference_ids;
                crate::coordination_guard::require_namespace(&signal.namespace)?;
                crate::coordination_guard::require_text(
                    param_names::SUBJECT,
                    &signal.subject,
                    crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
                )?;
                crate::coordination_guard::require_payload_size(param_names::BODY, &signal.body)?;
                crate::coordination_guard::require_payload_size(
                    param_names::REFERENCE_IDS,
                    &signal.reference_ids,
                )?;
                crate::secret_screen::screen_text_field_for_caller(&mut signal.subject)
                    .map_err(|r| r.to_string())?;
                crate::secret_screen::screen_json_field_for_caller(&mut signal.body)
                    .map_err(|r| r.to_string())?;
                crate::secret_screen::screen_json_field_for_caller(&mut signal.reference_ids)
                    .map_err(|r| r.to_string())?;
            }
            SignalHookDecision::Deny { reason, code } => {
                return Err(format!(
                    "signal refused by pre_signal_send hook (code {code}): {reason}"
                ));
            }
            SignalHookDecision::AskUser { prompt, .. } => {
                // Fail-closed on the sync substrate path (no operator-prompt
                // loop here); the wire-level HookChain resolves AskUser.
                return Err(format!(
                    "signal pending operator decision (pre_signal_send AskUser): {prompt}"
                ));
            }
        }
    }

    // #4408 — a `pre_signal_send` `Modify` may rewrite `to_agent`; the final
    // recipient is what gets signed, charged and stored, so re-validate it.
    crate::validate::validate_signal_recipient(signal.to_agent.as_deref())
        .map_err(|e| e.to_string())?;

    let attest_level = match keypair {
        Some(kp) if kp.can_sign() => {
            crate::signals::sign_into(&mut signal, kp).map_err(|e| e.to_string())?;
            crate::models::AttestLevel::SelfSigned.as_str()
        }
        _ => crate::models::AttestLevel::Unsigned.as_str(),
    };

    // #1807 — charge the sender's per-namespace storage quota for the signal
    // payload (storage_only; a signal carries no metadata object — the byte
    // cap IS the payload-size limit). Charged AFTER the PreSignalSend hook
    // (which may `Modify` the body) so the final bytes are accounted, and
    // BEFORE insert so an over-cap signal is never persisted. Unowned sends
    // (empty `from_agent`) are not charged. T-exempt precedent-copy; 5-agent
    // review (memory `4d3ea1c5`) deemed #1807 legitimate.
    if !signal.from_agent.is_empty() {
        let bytes = crate::quotas::coordination_payload_bytes(
            &[
                &signal.subject,
                // #4408 — the recipient is persisted and federated, so it is
                // counted in the storage-only quota bytes.
                signal.to_agent.as_deref().unwrap_or(""),
            ],
            &[&signal.body, &signal.reference_ids],
        );
        crate::storage::quotas_sqlite::check_and_record_storage_only(
            conn,
            &signal.from_agent,
            &signal.namespace,
            bytes,
        )
        .map_err(|e| crate::error_text::mcp_foreign_err("handle_signal_send_with_hooks", e))?;
    }

    crate::signals::insert(conn, &signal)
        .map_err(|e| crate::error_text::mcp_foreign_err("handle_signal_send_with_hooks", e))?;

    // #1714 / #1722 — coordination observability: append a tamper-evident
    // `signed_events` row for the send so the Pillar-1 substrate has an
    // audit trail on the same chain the governance gate uses. Best-effort
    // via the shared `coordination_audit::emit` writer: the signal already
    // committed, so an append failure is logged loudly, never propagated.
    // The payload hash commits to the signal's identity (id / sender /
    // recipient / subject / type) so the chain row is bounded regardless of
    // body size and an auditor can correlate it to the stored signal.
    crate::coordination_audit::emit(
        conn,
        crate::coordination_audit::SIGNAL_SEND,
        &signal.from_agent,
        &[
            &signal.id,
            &signal.from_agent,
            signal.to_agent.as_deref().unwrap_or(""),
            &signal.subject,
            signal.signal_type.as_str(),
        ],
    );

    Ok(json!({
        (param_names::ID): signal.id,
        "attest_level": attest_level,
        "signal": serde_json::to_value(&signal).map_err(|e| e.to_string())?,
    }))
}

/// MCP handler for `memory_signal_read`. Fetches a signal by id, stamps
/// `read_at` (best-effort, idempotent), and returns the signal plus its
/// Ed25519 verification status. The `signal` field is `null` when no row
/// matches, mirroring how `memory_get` reports an absent row.
///
/// # Errors
/// Returns `"id is required"` when the schema-required `id` is missing,
/// blank, or not a JSON string (#3365), or the stringified `rusqlite` error
/// on query failure.
pub fn handle_signal_read(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    // #3365 (#3171 residue) — `id` is schema-REQUIRED; the `""` fallback
    // returned `{"signal": null}` for a malformed call, so a caller could not
    // tell a bad id from a deleted/expired signal. Refuse instead.
    let id = crate::param_guard::require_str(params, param_names::ID)?;
    let found =
        crate::signals::get(conn, id).map_err(|e| crate::error_text::mcp_foreign_err("get", e))?;
    match found {
        None => Ok(json!({ "signal": Value::Null })),
        Some(signal) => {
            let now = chrono::Utc::now().timestamp();
            // Best-effort read-stamp; a failure here must not mask the read.
            let _ = crate::signals::mark_read(conn, id, now);
            Ok(json!({
                "signal": serde_json::to_value(&signal).map_err(|e| e.to_string())?,
                "verified": crate::signals::verify(&signal),
            }))
        }
    }
}

/// MCP handler for `memory_signal_inbox`. Lists signals for a namespace,
/// optionally narrowed to a recipient (direct messages + namespace
/// broadcasts) and/or unread-only (`read_at IS NULL`, #10785), newest-first,
/// capped at `limit` (default 50).
///
/// # Errors
/// Returns `"namespace is required"` when the schema-required `namespace` is
/// missing/blank/non-string, `"invalid to_agent: .."` when the recipient
/// filter is present but is not a non-empty string (#3365),
/// `"unread_only must be a boolean"` when `unread_only` is present with a
/// non-boolean value (#10785), or the stringified `rusqlite` error on query
/// failure.
pub fn handle_signal_inbox(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    // #3365 (#3171 residue) — `namespace` is schema-REQUIRED; the `""`
    // fallback answered `memory_signal_inbox {}` with an empty `signals` list,
    // which an agent reads as "no messages for me" and never retries.
    let namespace = crate::param_guard::require_str(params, param_names::NAMESPACE)?;
    // #3365 — a PRESENT-but-non-string `to_agent` DROPPED the recipient
    // predicate, so the inbox returned every OTHER agent's DIRECT signals
    // instead of only this recipient's directs plus namespace broadcasts: a
    // confidentiality leak produced by a wrong TYPE, not by any authz decision.
    // Refuse it; an ABSENT `to_agent` still means the whole namespace.
    let to_agent = crate::param_guard::optional_str(params, param_names::TO_AGENT)?;
    // #3374 — `limit` was read `as_i64().unwrap_or(50)` and then squeezed
    // through `usize::try_from(..).unwrap_or(50)`, so a NEGATIVE (or a stringy
    // / fractional) limit failed BOTH conversions and silently became the
    // server default 50 — the caller asked for a bounded page and got more rows
    // than it asked for. Refuse a non-integer / negative limit instead; an
    // ABSENT limit still defaults to 50, and `limit: 0` still honestly means
    // "no rows".
    let unread_only =
        crate::param_guard::optional_bool(params, param_names::UNREAD_ONLY)?.unwrap_or(false);
    let limit = crate::param_guard::optional_non_negative_u64(params, param_names::LIMIT)?
        .map_or(50, |n| usize::try_from(n).unwrap_or(usize::MAX));

    let signals =
        crate::signals::list_inbox_filtered(conn, namespace, to_agent, unread_only, limit)
            .map_err(|e| crate::error_text::mcp_foreign_err("list_inbox", e))?;
    Ok(json!({
        "signals": serde_json::to_value(&signals).map_err(|e| e.to_string())?,
    }))
}

/// MCP handler for `memory_signal_thread`. Lists every signal sharing a
/// `correlation_id`, oldest-first (thread order).
///
/// # Errors
/// Returns `"correlation_id is required"` when the schema-required
/// `correlation_id` is missing/blank (#3171), or the stringified `rusqlite`
/// error on query failure.
pub fn handle_signal_thread(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    // #3171 — `correlation_id` is schema-REQUIRED. Pre-fix it was read with
    // `unwrap_or_default()`, so a malformed call threaded on `""` and got an
    // empty `signals` array back: a plausible "this thread has no messages"
    // answer to a question that was never actually asked. Refuse instead.
    let correlation_id = crate::param_guard::require_str(params, param_names::CORRELATION_ID)?;
    let signals = crate::signals::thread(conn, correlation_id)
        .map_err(|e| crate::error_text::mcp_foreign_err("thread", e))?;
    Ok(json!({
        "signals": serde_json::to_value(&signals).map_err(|e| e.to_string())?,
    }))
}

/// MCP handler for `memory_signal_ack`. Thin shim over
/// [`handle_signal_ack_with_hooks`] with an empty hook bundle.
///
/// `mcp_client` is the dispatch context's client label, used ONLY to resolve
/// the caller identity the ack is authorized against (#3364); see
/// [`handle_signal_ack_with_hooks`].
///
/// # Errors
/// Returns the refusal string when the caller is not the signal's addressee
/// (#3364), or the stringified `rusqlite` error on update failure.
pub fn handle_signal_ack(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    handle_signal_ack_with_hooks(conn, params, mcp_client, &SignalHooks::empty())
}

/// v0.8.0 Pillar-1 (#1709 / #1729) — variant of [`handle_signal_ack`] that
/// fires the [`crate::hooks::HookEvent::PostSignalAck`] callback AFTER the
/// `acknowledged_at` stamp commits. **Notify-class**: the hook return value
/// is ignored (the ack has already landed). Stamps `acknowledged_at` once
/// via [`crate::signals::mark_acked`]; returns `acknowledged: <bool>` —
/// `false` when the signal was already acked or no row matched.
///
/// # Authorization (#3364)
/// Only the signal's ADDRESSEE may acknowledge it. The caller identity is
/// RESOLVED from the MCP session ([`crate::identity::resolve_agent_id`] —
/// `AI_MEMORY_AGENT_ID`, else the `clientInfo`-derived id, else the durable
/// host id), never taken from a body field: the same reason #2996 bound
/// `signal_send.from_agent` to the resolved identity instead of the wire
/// value. A namespace broadcast has no addressee and is refused outright
/// (see [`crate::signals::AckDenied`]).
///
/// # Errors
/// - `"id is required"` when the schema-required `id` is missing/blank/
///   non-string — the row must be identified before it can be authorized.
/// - The [`crate::signals::AckDenied`] refusal when the resolved caller is
///   not the addressee, or the signal is a broadcast.
/// - The stringified caller-resolution / `rusqlite` error on failure.
pub fn handle_signal_ack_with_hooks(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
    hooks: &SignalHooks<'_>,
) -> Result<Value, String> {
    // #3364 — the row has to be IDENTIFIED before it can be authorized, so the
    // `unwrap_or_default()` read (which acked `""`, i.e. nothing, and reported
    // a plausible `acknowledged: false`) becomes a refusal.
    let id = crate::param_guard::require_str(params, param_names::ID)?;
    // #3364 — resolve the CALLER. `SignalAckRequest` carries no `agent_id`
    // and must not grow one: a caller-asserted actor is exactly what an
    // impersonating agent would set. This mirrors #2996's bind of
    // `signal_send.from_agent`; it resolves through `resolve_agent_id` rather
    // than the signing keypair because an ack is not signed — the principal is
    // the MCP session, not the daemon key (binding to the key would make the
    // tool unusable by every agent except the key's own label).
    let caller = crate::identity::resolve_agent_id(None, mcp_client)
        .map_err(|e| format!("resolve caller agent_id: {e}"))?;
    crate::validate::validate_agent_id_shape(&caller).map_err(|e| e.to_string())?;

    // #3364 — load BEFORE any write: the ack is authorized against the STORED
    // addressee, and a refused ack must leave the row byte-identical. Pre-fix
    // the stamp landed first and the row was re-read only to name an actor in
    // the audit trail.
    let Some(signal) =
        crate::signals::get(conn, id).map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
    else {
        // No row: nothing to authorize and nothing to change. Unchanged
        // pre-#3364 shape — an absent id is not an authorization verdict, and
        // reporting one would leak which ids exist.
        return Ok(json!({ "acknowledged": false }));
    };
    crate::signals::authorize_ack(&signal, &caller).map_err(|e| e.to_string())?;

    let now = chrono::Utc::now().timestamp();
    let acknowledged = crate::signals::mark_acked(conn, id, now)
        .map_err(|e| crate::error_text::mcp_foreign_err("authorize_ack", e))?;

    // #1722 — coordination observability: append a `coordination.signal_ack`
    // audit row ONLY when this call actually flipped the ack (a no-op re-ack
    // must not write a row). #3364 — the row now names the RESOLVED CALLER.
    // Pre-fix it named the signal's `to_agent`, so a wrongful ack by bob was
    // recorded on the tamper-evident chain as alice's: the audit trail blamed
    // the victim. The caller is authorized as the addressee above, so the two
    // agree on the legitimate path — the difference is that the value is now
    // the acknowledging principal by construction, not by assumption.
    // Best-effort: the ack already committed.
    if acknowledged {
        crate::coordination_audit::emit(
            conn,
            crate::coordination_audit::SIGNAL_ACK,
            &caller,
            &[id, &caller, "ack"],
        );

        // v0.8.0 Pillar-1 (#1709 / #1729) — fire PostSignalAck post-commit
        // (notify-only). The snapshot comes from the pre-stamp row loaded
        // above; `acknowledged == true` means THIS call wrote the stamp, so
        // `now` IS the committed `acknowledged_at`.
        if let Some(post) = hooks.post_signal_ack.as_ref() {
            let ack = SignalAck {
                id: signal.id.clone(),
                namespace: signal.namespace.clone(),
                from_agent: signal.from_agent.clone(),
                to_agent: signal.to_agent.clone(),
                subject: signal.subject.clone(),
                signal_type: signal.signal_type,
                acknowledged_at: now,
            };
            post(&ack);
        }
    }

    Ok(json!({ "acknowledged": acknowledged }))
}
