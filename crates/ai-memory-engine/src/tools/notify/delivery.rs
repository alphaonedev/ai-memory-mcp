// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Persistence and response-envelope helpers for MCP `memory_notify` and
//! `memory_inbox`.

use crate::db;
use crate::errors::MemoryError;
use crate::models::field_names;
use crate::models::{ConfidenceSource, Memory, Tier};
use crate::param_names;
use serde_json::{Value, json};

/// Validated notification fields; both entries validate before any write.
pub(super) struct NotifyInput<'a> {
    pub(super) target: &'a str,
    pub(super) title: &'a str,
    pub(super) payload: &'a str,
    pub(super) priority: i32,
    pub(super) tier: Tier,
    pub(super) why_trace: Option<&'a str>,
    /// #8444: system-stamped metadata applied at memory formation.
    pub(super) system_metadata: Option<&'a serde_json::Map<String, Value>>,
    /// #8487 — validated (trimmed) sender idempotency key; `None` = today's behaviour.
    pub(super) idempotency_key: Option<String>,
}

pub(super) fn persist_notify(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    input: NotifyInput<'_>,
    resolved_ttl: &crate::config::ResolvedTtl,
    sender: &str,
) -> Result<Value, MemoryError> {
    let NotifyInput {
        target,
        title,
        payload,
        priority,
        tier,
        why_trace,
        system_metadata,
        idempotency_key,
    } = input;
    let namespace = crate::inbox_namespace(target);

    let now = chrono::Utc::now();
    let expires_at = resolved_ttl
        .ttl_for_tier(&tier)
        .map(|s| (now + chrono::Duration::seconds(s)).to_rfc3339());

    // #3639 — every delivery is a NEW row: the stored title is minted from
    // the fresh row id (unique by construction) and the caller's subject is
    // kept verbatim in `metadata.subject`, so a repeated subject can never
    // land on the `(title, namespace)` upsert, overwrite an earlier body, or
    // inherit the earlier sender's attribution.
    let row_id = uuid::Uuid::new_v4().to_string();
    let stored_title = crate::inbox_stored_title(title, &row_id);
    let mut metadata = json!({
        "agent_id": sender,
        (field_names::TARGET_AGENT_ID): target,
        "notify": true,
        (crate::INBOX_SUBJECT_META_KEY): title,
    });
    // #2122 — covenant clause-1 why_trace path for `memory_notify`. The
    // notification `payload` is VERBATIM caller content, so the substrate
    // does NOT stamp its own rationale here (that would re-open the #2121
    // tenant-bypass class on this funnel); the CALLER supplies the
    // rationale via the optional `why_trace` param. Under
    // AI_MEMORY_REQUIRE_WHY_TRACE=1 a why_trace-less notify is refused by
    // the `db::insert` gate; default posture is unchanged (advisory).
    if let Some(wt) = why_trace {
        metadata[param_names::WHY_TRACE] = json!(wt);
    }
    // #8443 (arXiv 2610.38209) - the payload is the SENDER's content, not
    // the recipient's: record the principal so a quoted "user:" turn inside
    // it can never be read as the recipient owner's instruction. A note a
    // sender leaves for itself is owner content and is not stamped.
    if sender != target {
        crate::role_grounding::stamp_content_principal(
            &mut metadata,
            &crate::role_grounding::ContentPrincipal::from_agent_id_or_unknown(sender),
        );
    }
    // #8444/#8682: system stamps win over any same-named key, including the
    // #8443 sender stamp above.
    if let Some(stamp) = system_metadata {
        for (k, v) in stamp {
            metadata[k.as_str()] = v.clone();
        }
    }
    // #10830 (`S3-P1-1`) + `#10881` — enforce `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` /
    // `asi-hard` on unsigned `notify`/`a2a` (unless covered by the stdio session
    // signer OR already cryptographically verified via `X-A2A-Attestation` on the
    // server-owned `system_metadata` stamp) and ALWAYS stamp `metadata.attest_level`.
    let a2a_verified_attested = system_metadata.is_some_and(|stamp| {
        stamp
            .get(crate::models::field_names::A2A_ATTESTATION)
            .and_then(|v| v.as_str())
            == Some("attested")
            && stamp
                .get(crate::models::field_names::ATTEST_LEVEL)
                .and_then(|v| v.as_str())
                == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str())
    });
    if a2a_verified_attested {
        // Server-verified A2A cryptographic attestation already stamped `agent_attested`.
    } else if crate::identity::session_signer::covers(sender) {
        crate::identity::attest::stamp_claimed_if_absent(&mut metadata);
    } else {
        crate::identity::attest::gate_unsigned_surface_attestation(&mut metadata)
            .map_err(|e| MemoryError::Refused(e.to_string()))?;
    }

    let mem = Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from: None,
        valid_until: None,
        id: row_id,
        tier,
        namespace: namespace.clone(),
        title: stored_title,
        content: payload.to_string(),
        tags: vec!["notify".to_string()],
        priority,
        confidence: 1.0,
        source: "notify".to_string(),
        access_count: 0,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        last_accessed_at: None,
        expires_at,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    // #3358 — notify is a tenant-authored memory write and must consume the
    // sender's quota exactly like `memory_store`. Charge the destination
    // namespace to the authenticated sender (never the recipient), counting
    // one row plus the caller-controlled title/content/metadata bytes.
    let payload_bytes =
        crate::quotas::coordination_payload_bytes(&[&mem.title, &mem.content], &[&mem.metadata]);
    // #8487 — keyed delivery: probe, charge, inbox row and dedup row in ONE
    // transaction (storage::notify_dedup). A hit or conflict writes nothing.
    if let Some(key) = idempotency_key.as_deref() {
        return persist_keyed_notify(
            conn,
            db_path,
            &mem,
            &crate::storage::notify_dedup::KeyedDelivery {
                sender,
                target,
                key,
                digest: &crate::notify_dedup::content_digest(
                    target, title, payload, priority, &mem.tier,
                ),
            },
            payload_bytes,
            title,
        );
    }
    // #4359 — also charge the per-sender aggregate row so a flood to many
    // DISTINCT recipients is bound, not only a flood to one.
    crate::storage::quotas_sqlite::check_and_record_notify(
        conn,
        sender,
        &mem.namespace,
        payload_bytes,
    )
    .map_err(|e| crate::error_text::log_foreign("check_and_record", e))?;

    // #3639 — refuse-on-conflict: an inbox delivery must NEVER merge into an
    // existing row (the minted title makes a collision practically
    // impossible; if one ever happens it is a visible error, not a merge).
    let actual_id = match db::insert_no_overwrite(conn, &mem) {
        Ok(id) => id,
        Err(e) => {
            // The quota increment commits before the insert. Restore it on
            // every downstream refusal/failure so only durable notifications
            // remain charged.
            if let Err(refund_err) =
                crate::quotas::refund_notify(conn, sender, &mem.namespace, payload_bytes)
            {
                crate::quotas::log_refund_op_failed(sender, &refund_err);
            }
            return Err(crate::error_text::log_foreign("persist_notify", e));
        }
    };

    // #3465 — the row is durable; wake the recipient and fan the event
    // to opted-in webhook subscribers through the shared write-event
    // funnel, so this surface and the SAL twins cannot drift on the
    // event name or the envelope shape. Notify-class and infallible:
    // a subscriber outage must never turn a committed notify into a
    // reported failure.
    crate::write_events::agent_notified(
        conn,
        db_path,
        &crate::write_events::AgentNotified {
            recipient_agent_id: target,
            sender_agent_id: sender,
            inbox_row_id: &actual_id,
            namespace: &namespace,
            content: payload,
        },
    );

    Ok(notify_receipt(
        &actual_id,
        sender,
        target,
        &namespace,
        &mem.tier,
        &mem.created_at,
        title,
    ))
}

/// #8487 — the keyed arm of [`persist_notify`]. A hit answers the ORIGINAL
/// delivery (its id, tier and timestamp) with `dedup_hit: true` and wakes
/// nobody; a conflict is the typed [`MemoryError::NotifyIdempotencyConflict`].
fn persist_keyed_notify(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    mem: &Memory,
    delivery: &crate::storage::notify_dedup::KeyedDelivery<'_>,
    payload_bytes: i64,
    subject: &str,
) -> Result<Value, MemoryError> {
    use crate::storage::notify_dedup::{KeyedError, KeyedOutcome, persist_keyed};
    let (sender, target) = (delivery.sender, delivery.target);
    match persist_keyed(conn, mem, delivery, payload_bytes) {
        Ok(KeyedOutcome::Inserted(id)) => {
            crate::write_events::agent_notified(
                conn,
                db_path,
                &crate::write_events::AgentNotified {
                    recipient_agent_id: target,
                    sender_agent_id: sender,
                    inbox_row_id: &id,
                    namespace: &mem.namespace,
                    content: &mem.content,
                },
            );
            Ok(notify_receipt(
                &id,
                sender,
                target,
                &mem.namespace,
                &mem.tier,
                &mem.created_at,
                subject,
            ))
        }
        Ok(KeyedOutcome::Hit(id)) => {
            let original = db::get(conn, &id)
                .map_err(|e| crate::error_text::log_foreign("persist_notify hit read", e))?;
            let (tier, delivered_at) = original.as_ref().map_or_else(
                || (mem.tier.clone(), mem.created_at.clone()),
                |m| (m.tier.clone(), m.created_at.clone()),
            );
            let mut receipt = notify_receipt(
                &id,
                sender,
                target,
                &mem.namespace,
                &tier,
                &delivered_at,
                subject,
            );
            receipt[DEDUP_HIT_FIELD] = json!(true);
            Ok(receipt)
        }
        Err(KeyedError::Conflict { original_id }) => {
            Err(MemoryError::NotifyIdempotencyConflict { original_id })
        }
        Err(KeyedError::Quota(q)) => Err(crate::error_text::log_foreign("check_and_record", q)),
        Err(KeyedError::Db(e)) => Err(crate::error_text::log_foreign("persist_notify", e)),
    }
}

/// #8487 — response field: `true` when the delivery was answered from an
/// earlier one under the same idempotency key.
pub const DEDUP_HIT_FIELD: &str = "dedup_hit";

/// Canonical backend-blind notify response envelope (#3401).
pub fn notify_receipt(
    id: &str,
    sender: &str,
    target: &str,
    namespace: &str,
    tier: &Tier,
    delivered_at: &str,
    subject: &str,
) -> Value {
    // #3639 — `title` is the SUBJECT the sender wrote. The unique stored
    // title (`<subject> [<id8>]`, `crate::inbox_stored_title`) is an internal
    // uniqueness key that no caller was ever promised; it never leaks into a
    // response. `id` already names exactly which row the delivery became.
    json!({
        "id": id,
        "from": sender,
        "to": target,
        "namespace": namespace,
        "tier": tier,
        "delivered_at": delivered_at,
        "title": subject,
        (crate::INBOX_SUBJECT_META_KEY): subject,
        (DEDUP_HIT_FIELD): false,
    })
}

/// Canonical backend-blind projection of one inbox row (#3401).
pub fn inbox_message(m: &Memory) -> Value {
    let sender = m
        .metadata
        .get(param_names::AGENT_ID)
        .and_then(Value::as_str)
        .unwrap_or("");
    let from_agent_id = m
        .metadata
        .get(field_names::FROM_AGENT_ID)
        .and_then(Value::as_str)
        .unwrap_or(sender);
    let target_agent_id = m
        .metadata
        .get(field_names::TARGET_AGENT_ID)
        .or_else(|| m.metadata.get(crate::META_KEY_RECIPIENT_AGENT_ID))
        .and_then(Value::as_str)
        .unwrap_or("");
    let namespace = m
        .namespace
        .strip_prefix(crate::LEGACY_INBOX_NAMESPACE_PREFIX)
        .map_or_else(|| m.namespace.clone(), crate::inbox_namespace);
    // #3639 — `title` is the subject the sender wrote: `metadata.subject`
    // on a post-#3639 row, the verbatim stored title on a pre-#3639 row (which
    // carried no subject and was stored verbatim). One shape across the
    // migration boundary; the unique stored form (`<subject> [<id8>]`) is an
    // internal uniqueness key and never reaches a caller.
    let subject = m
        .metadata
        .get(crate::INBOX_SUBJECT_META_KEY)
        .and_then(Value::as_str)
        .unwrap_or(m.title.as_str());
    json!({
        "id": m.id,
        "from": sender,
        "title": subject,
        (crate::INBOX_SUBJECT_META_KEY): subject,
        "payload": m.content,
        "content": m.content,
        "priority": m.priority,
        "tier": m.tier,
        "namespace": namespace,
        "metadata": m.metadata,
        (field_names::CREATED_AT): m.created_at,
        (field_names::UPDATED_AT): m.updated_at,
        // #3730 — no `read` field. `access_count` counts TOUCHES (a recall
        // landed by the fold); it was reported as `read`, which no inbox
        // operation ever sets and which a consumer took for HANDLED. The
        // count stays on the wire under its own name; the claim does not.
        (field_names::ACCESS_COUNT): m.access_count,
        "agent_id": sender,
        (field_names::FROM_AGENT_ID): from_agent_id,
        (field_names::TARGET_AGENT_ID): target_agent_id,
    })
}

/// Canonical backend-blind inbox response envelope (#3401).
///
/// #3730 — every message still in the inbox is one the recipient has not
/// declared handled (handled = the recipient deleted it), so `unread_count`
/// equals `count` by contract. It is kept on the wire, with that contract,
/// rather than removed: a value is not a lie when its contract says what it
/// measures. `unread_only` is echoed back as sent.
pub fn inbox_envelope(
    owner: &str,
    namespace: &str,
    unread_only: bool,
    messages: Vec<Value>,
) -> Value {
    json!({
        "agent_id": owner,
        "namespace": namespace,
        "count": messages.len(),
        "unread_count": messages.len(),
        (field_names::UNREAD_ONLY): unread_only,
        "messages": messages,
    })
}
