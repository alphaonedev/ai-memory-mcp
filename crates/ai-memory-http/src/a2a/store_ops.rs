// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Storage dispatch and federation fan-out for the A2A HTTP handlers.
//!
//! Postgres-backed daemons route through the `MemoryStore` trait; SQLite (and
//! the default, SAL-less build) uses the storage-layer functions on `app.db`.
//! Both reach the same `a2a_tasks` contract.

use serde_json::{Value, json};

use super::super::AppState;
#[cfg(feature = "sal")]
use super::super::StorageBackend;
use crate::a2a::{self, A2aError};
use crate::models::field_names;
use crate::storage::a2a_tasks::{A2aTaskFilter, A2aTaskRow, A2aTaskUpdate};

type A2aResult<T> = Result<T, A2aError>;

#[cfg(feature = "sal")]
pub(super) fn is_postgres(app: &AppState) -> bool {
    matches!(app.storage_backend, StorageBackend::Postgres)
}

#[cfg(feature = "sal")]
pub(super) fn store_failure(e: &crate::store::StoreError) -> A2aError {
    tracing::warn!(target: "a2a", "a2a storage failure: {e}");
    match e {
        crate::store::StoreError::InvalidInput { .. } => {
            A2aError::invalid_params("message was rejected")
        }
        _ => A2aError::internal(),
    }
}

pub(super) fn sqlite_failure(e: &anyhow::Error) -> A2aError {
    tracing::warn!(target: "a2a", "a2a storage failure: {e}");
    A2aError::internal()
}

pub(super) async fn store_insert(app: &AppState, row: &A2aTaskRow) -> A2aResult<()> {
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        return app
            .store
            .a2a_task_insert(row)
            .await
            .map_err(|e| store_failure(&e));
    }
    let row_owned = row.clone();
    super::super::transport::flatten_db_op(
        super::super::transport::db_op(app.db.clone(), move |lock| {
            crate::storage::a2a_tasks::a2a_task_insert(&lock.0, &row_owned)
        })
        .await,
    )
    .map_err(|e| sqlite_failure(&e))
}

pub(super) async fn store_get(
    app: &AppState,
    agent: &str,
    id: &str,
) -> A2aResult<Option<A2aTaskRow>> {
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        return app
            .store
            .a2a_task_get(agent, id)
            .await
            .map_err(|e| store_failure(&e));
    }
    let agent_owned = agent.to_string();
    let id_owned = id.to_string();
    super::super::transport::flatten_db_op(
        super::super::read_pool::db_read_op(app.db.clone(), move |conn| {
            crate::storage::a2a_tasks::a2a_task_get(conn, &agent_owned, &id_owned)
        })
        .await,
    )
    .map_err(|e| sqlite_failure(&e))
}

pub(super) async fn store_list(
    app: &AppState,
    agent: &str,
    filter: &A2aTaskFilter,
) -> A2aResult<crate::storage::a2a_tasks::A2aTaskPage> {
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        return app
            .store
            .a2a_task_list(agent, filter)
            .await
            .map_err(|e| store_failure(&e));
    }
    let agent_owned = agent.to_string();
    let filter_owned = filter.clone();
    super::super::transport::flatten_db_op(
        super::super::read_pool::db_read_op(app.db.clone(), move |conn| {
            crate::storage::a2a_tasks::a2a_task_list(conn, &agent_owned, &filter_owned)
        })
        .await,
    )
    .map_err(|e| sqlite_failure(&e))
}

pub(super) async fn store_cas(
    app: &AppState,
    agent: &str,
    id: &str,
    from_states: &[&str],
    to_state: &str,
    update: &A2aTaskUpdate,
) -> A2aResult<bool> {
    // Pillar 1 (`#10882`): enforce Kani+Lean-proved CAS state-transition
    // authority on every live SQLite & Postgres state change — terminal states
    // may NEVER transition to a different state (idempotent `from == to_state`
    // receipt append on an already-terminal row stays terminal).
    for &from in from_states {
        if from != to_state {
            let allowed = a2a::wire_task_state_from_str(from)
                .is_some_and(|st| a2a::can_cas_transition_state(&st));
            if !allowed {
                return Err(A2aError::task_terminal(from));
            }
        }
    }
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        return app
            .store
            .a2a_task_transition(agent, id, from_states, to_state, update)
            .await
            .map_err(|e| store_failure(&e));
    }
    let agent_owned = agent.to_string();
    let id_owned = id.to_string();
    let from_owned: Vec<String> = from_states.iter().map(|s| (*s).to_string()).collect();
    let to_owned = to_state.to_string();
    let update_owned = update.clone();
    super::super::transport::flatten_db_op(
        super::super::transport::db_op(app.db.clone(), move |lock| {
            let from_refs: Vec<&str> = from_owned.iter().map(String::as_str).collect();
            crate::storage::a2a_tasks::a2a_task_transition(
                &lock.0,
                &agent_owned,
                &id_owned,
                &from_refs,
                &to_owned,
                &update_owned,
            )
        })
        .await,
    )
    .map_err(|e| sqlite_failure(&e))
}

pub(super) async fn store_delivery_append(
    app: &AppState,
    event: &crate::a2a::NewA2aDeliveryEvent,
) -> A2aResult<crate::a2a::A2aDeliveryEvent> {
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        return app
            .store
            .a2a_delivery_append(event)
            .await
            .map_err(|e| store_failure(&e));
    }
    let event_owned = event.clone();
    super::super::transport::flatten_db_op(
        super::super::transport::db_op(app.db.clone(), move |lock| {
            crate::storage::a2a_delivery_events::a2a_delivery_append(&lock.0, &event_owned)
        })
        .await,
    )
    .map_err(|e| sqlite_failure(&e))
}

pub(super) async fn store_delivery_query_since(
    app: &AppState,
    recipient_agent_id: &str,
    since_seq: i64,
    namespace: Option<&str>,
    limit: usize,
) -> A2aResult<crate::a2a::A2aDeliveryPage> {
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        return app
            .store
            .a2a_delivery_query_since(recipient_agent_id, since_seq, namespace, limit)
            .await
            .map_err(|e| store_failure(&e));
    }
    let recipient_owned = recipient_agent_id.to_string();
    let ns_owned = namespace.map(str::to_string);
    super::super::transport::flatten_db_op(
        super::super::read_pool::db_read_op(app.db.clone(), move |conn| {
            crate::storage::a2a_delivery_events::a2a_delivery_query_since(
                conn,
                &recipient_owned,
                since_seq,
                ns_owned.as_deref(),
                limit,
            )
        })
        .await,
    )
    .map_err(|e| sqlite_failure(&e))
}

pub(super) async fn store_delivery_min_retained_seq(app: &AppState) -> A2aResult<i64> {
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        return app
            .store
            .a2a_delivery_min_retained_seq()
            .await
            .map_err(|e| store_failure(&e));
    }
    super::super::transport::flatten_db_op(
        super::super::read_pool::db_read_op(app.db.clone(), |conn| {
            crate::storage::a2a_delivery_events::a2a_delivery_min_retained_seq(conn)
        })
        .await,
    )
    .map_err(|e| sqlite_failure(&e))
}

/// Append a content-free delivery event to `a2a_delivery_events` and publish it
/// to all live `/api/v1/a2a/stream` SSE subscribers. Best-effort: storage
/// failures are logged at WARN and never abort the already-committed inbox or
/// signal write.
///
/// Native `memory_notify` (`notify:<id>`) and directed `memory_signal_*`
/// (`signal:<id>`) deliveries first register a lightweight content-free
/// completed row in `a2a_tasks` owned by `recipient_agent_id` so the
/// `a2a_delivery_events(task_id) REFERENCES a2a_tasks(id)` foreign key is
/// satisfied and `ai-memory a2a ack` can acknowledge them.
pub(crate) async fn record_and_publish_delivery_event(
    app: &AppState,
    event: &crate::a2a::NewA2aDeliveryEvent,
) {
    if let Some(source) = event
        .task_id
        .starts_with("notify:")
        .then_some("memory_notify")
        .or_else(|| {
            event
                .task_id
                .starts_with("signal:")
                .then_some("memory_signal")
        })
    {
        let bridge_row = A2aTaskRow {
            id: event.task_id.clone(),
            context_id: event.namespace.clone(),
            agent_id: event.recipient_agent_id.clone(),
            state: a2a::state::COMPLETED.to_string(),
            status_timestamp: event.created_at.clone(),
            history: json!([]),
            artifacts: json!([]),
            metadata: json!({ "source": source }),
            created_at: event.created_at.clone(),
            updated_at: event.created_at.clone(),
        };
        if let Err(e) = store_insert(app, &bridge_row).await {
            tracing::warn!(
                target: "a2a",
                task_id = %event.task_id,
                recipient = %event.recipient_agent_id,
                "a2a bridge task insert failed (continuing to delivery append): {}",
                e.message
            );
        }
    }
    match store_delivery_append(app, event).await {
        Ok(evt) => super::publish_delivery_event(&evt),
        Err(e) => tracing::warn!(
            target: "a2a",
            task_id = %event.task_id,
            recipient = %event.recipient_agent_id,
            "a2a delivery event append failed (SSE push skipped): {}",
            e.message
        ),
    }
}

/// Resolve all enrolled verifying keys (Ed25519 + optional FIPS 204 ML-DSA-87)
/// strictly bound to `agent_id` and `kid` (`#10881`).
///
/// Resolution order (always strictly bound to `agent_id`, never cross-agent):
/// 1. Static in-process enrollments (`ATTEST_KEYS` / `ATTEST_PQ_KEYS`).
/// 2. Authoritative DB-bound Ed25519 public key (`app.store.agent_pubkey` on
///    PostgreSQL, `db::agent_pubkey` on SQLite), accepting `kid == agent_id` or
///    `kid == "sha256:<ed25519_pk_sha256_hex>"`. Storage failures propagate
///    fail-closed (never silently downgraded).
/// 3. `AI_MEMORY_KEY_DIR` (`keypair::default_key_dir()`):
///    - Ed25519 key via `keypair::load(agent_id, &dir)` when not yet resolved
///      from static/DB, matching the same `kid` rule.
///    - FIPS 204 ML-DSA-87 public key via `mldsa87::load_public(agent_id, &dir)`
///      when `<agent_id>.mldsa87.pub` is present, strictly bound to `agent_id`
///      (matching `kid == agent_id`, `kid == "<agent_id>#mldsa87"`,
///      `kid == "sha256:<mldsa87_pk_sha256_hex>"`, or the bound Ed25519 `sha256:`
///      fingerprint for hybrid envelopes).
pub(super) async fn resolve_a2a_attestation_keys(
    app: &AppState,
    agent_id: &str,
    kid: &str,
) -> A2aResult<Option<a2a::A2aAttestationVerifyingKeys>> {
    use sha2::Digest as _;

    fn sha256_kid(bytes: &[u8]) -> String {
        let digest = sha2::Sha256::digest(bytes);
        let mut hex = String::with_capacity(7 + 64);
        hex.push_str("sha256:");
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    let mut ed25519 = super::lookup_attestation_key(agent_id, kid);
    let mut mldsa87 = super::lookup_attestation_pq_key(agent_id, kid);

    // 2. Authoritative DB-bound Ed25519 public key (PG via SAL / SQLite via read pool).
    if ed25519.is_none() {
        let bound_b64: Option<String> = {
            #[cfg(feature = "sal")]
            if is_postgres(app) {
                app.store
                    .agent_pubkey(agent_id)
                    .await
                    .map_err(|e| store_failure(&e))?
            } else {
                let agent_owned = agent_id.to_string();
                super::super::transport::flatten_db_op(
                    super::super::read_pool::db_read_op(app.db.clone(), move |conn| {
                        crate::db::agent_pubkey(conn, &agent_owned)
                    })
                    .await,
                )
                .map_err(|e| sqlite_failure(&e))?
            }
            #[cfg(not(feature = "sal"))]
            {
                let agent_owned = agent_id.to_string();
                super::super::transport::flatten_db_op(
                    super::super::read_pool::db_read_op(app.db.clone(), move |conn| {
                        crate::db::agent_pubkey(conn, &agent_owned)
                    })
                    .await,
                )
                .map_err(|e| sqlite_failure(&e))?
            }
        };
        if let Some(b64) = bound_b64
            && let Ok(vk) = crate::identity::keypair::decode_public_base64(&b64)
            && (kid == agent_id || kid == sha256_kid(vk.as_bytes()))
        {
            ed25519 = Some(vk);
        }
    }

    // 3. AI_MEMORY_KEY_DIR fallback (Ed25519 + ML-DSA-87 public key).
    if let Ok(key_dir) = crate::identity::keypair::default_key_dir() {
        if ed25519.is_none()
            && let Ok(kp) = crate::identity::keypair::load(agent_id, &key_dir)
            && (kid == agent_id || kid == sha256_kid(kp.public.as_bytes()))
        {
            ed25519 = Some(kp.public);
        }
        if mldsa87.is_none()
            && crate::identity::mldsa87::agent_mldsa87_pub_path(&key_dir, agent_id).exists()
        {
            let pq_pk = crate::identity::mldsa87::load_public(agent_id, &key_dir).map_err(|e| {
                tracing::warn!(
                    target: "a2a",
                    agent_id,
                    "failed loading enrolled ML-DSA-87 public key (fail-closed): {e}"
                );
                A2aError::internal()
            })?;
            let pq_kid_match = kid == agent_id
                || kid == format!("{agent_id}#mldsa87")
                || kid == sha256_kid(&pq_pk)
                || ed25519.is_some();
            if pq_kid_match {
                mldsa87 = Some(pq_pk);
            }
        }
    }
    if mldsa87.is_none() && ed25519.is_some() {
        mldsa87 = super::lookup_attestation_pq_key(agent_id, agent_id);
    }

    if ed25519.is_none() && mldsa87.is_none() {
        return Ok(None);
    }
    Ok(Some(a2a::A2aAttestationVerifyingKeys { ed25519, mldsa87 }))
}

/// Store the message in `recipient`'s inbox (`_inbox/<recipient>`) through the
/// native notify path (quota, TTL, wake bus, webhooks, federation fan-out) as
/// authenticated `sender`, with the system stamp applied at memory formation.
/// Returns the stored memory id and whether its federation fan-out is still
/// pending (quorum not met).
pub(super) async fn store_message(
    app: &AppState,
    sender: &str,
    recipient: &str,
    text: &str,
    stamp: &serde_json::Map<String, Value>,
) -> A2aResult<(String, bool)> {
    // #10830 (`S3-P1-1`) + `#10881`: under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`
    // / `asi-hard`, refuse unattested A2A deliveries fail-closed, while allowing
    // messages whose `X-A2A-Attestation` signature was cryptographically verified
    // (`a2a_attestation == "attested"` and `attest_level == "agent_attested"`).
    let a2a_verified_attested = stamp.get(a2a::META_A2A_ATTESTATION).and_then(Value::as_str)
        == Some("attested")
        && stamp.get(field_names::ATTEST_LEVEL).and_then(Value::as_str)
            == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str());
    if !a2a_verified_attested && crate::identity::attest::global_strict_attestation_enabled() {
        return Err(A2aError {
            code: crate::a2a::wire::error_code::UNSUPPORTED_OPERATION,
            http_status: axum::http::StatusCode::FORBIDDEN.as_u16(),
            message: crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE.to_string(),
        });
    }
    // #10881 (Boid Poisoning parity): enforce `swarm_guard` write-velocity /
    // fan-in circuit breaker on `_inbox/<recipient>` across BOTH HTTP and gRPC
    // A2A `SendMessage` deliveries (SQLite + PostgreSQL).
    let inbox_ns = crate::inbox_namespace(recipient);
    let est_tokens = crate::swarm_guard::estimate_tokens(a2a::A2A_INBOX_SUBJECT.len() + text.len());
    let mut swarm_probe = match crate::swarm_guard::global_guard().acquire_write_probe(&inbox_ns) {
        Ok(guard) => guard,
        Err(snap) => {
            return Err(A2aError {
                code: crate::a2a::wire::error_code::UNSUPPORTED_OPERATION,
                http_status: axum::http::StatusCode::TOO_MANY_REQUESTS.as_u16(),
                message: format!(
                    "swarm circuit breaker tripped for namespace '{}' (reason={}, cooldown_until={})",
                    snap.namespace,
                    snap.reason.tag(),
                    snap.cooldown_until_secs
                ),
            });
        }
    };
    crate::write_events::ensure_store_notify_hooks_installed();
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        let ctx = crate::store::CallerContext::for_agent(sender);
        let id = app
            .store
            .notify_stamped(
                &ctx,
                recipient,
                a2a::A2A_INBOX_SUBJECT,
                text,
                None,
                None,
                None,
                Some(stamp),
            )
            .await
            .map_err(|e| store_failure(&e))?;
        swarm_probe.disarm();
        if let Some(snap) = crate::swarm_guard::global_guard().record_write(&inbox_ns, est_tokens) {
            super::super::create::sqlite_stages::emit_swarm_guard_trip_audit(app, snap).await;
        }
        crate::handlers::subscriptions::postgres::dispatch_agent_notified_postgres(
            app,
            &crate::write_events::AgentNotified {
                recipient_agent_id: recipient,
                sender_agent_id: sender,
                inbox_row_id: &id,
                namespace: &crate::inbox_namespace(recipient),
                content: text,
            },
        )
        .await;
        let pending = match app.store.get(&ctx, &id).await {
            Ok(mem) => fan_out(app, &mem).await,
            Err(e) => {
                tracing::warn!(
                    target: "a2a",
                    "a2a message {id} stored but not re-readable for federation fan-out: {e}"
                );
                fan_out_unreadable(app, &id)
            }
        };
        return Ok((id, pending));
    }
    let params = json!({
        (field_names::TARGET_AGENT_ID): recipient,
        "title": a2a::A2A_INBOX_SUBJECT,
        "payload": text,
    });
    let sender_owned = sender.to_string();
    let stamp_owned = stamp.clone();
    let (result, fanout_mem) = super::super::transport::db_op(app.db.clone(), move |lock| {
        let ttl = lock.2.clone();
        let path = lock.1.clone();
        let result = crate::mcp::handle_notify_as_sender_stamped(
            &lock.0,
            &path,
            &params,
            &ttl,
            &sender_owned,
            &stamp_owned,
        );
        let mem = result
            .as_ref()
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str))
            .map(|id| (id.to_string(), crate::db::get(&lock.0, id)));
        (result, mem)
    })
    .await
    .map_err(|e| {
        tracing::warn!(target: "a2a", "a2a notify dispatch failure: {e}");
        A2aError::internal()
    })?;
    let value = result.map_err(|e| match e {
        crate::errors::MemoryError::ValidationFailed(_) => {
            A2aError::invalid_params("message was rejected")
        }
        other => {
            tracing::warn!(target: "a2a", "a2a notify failure: {}", other.message());
            A2aError::internal()
        }
    })?;
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(A2aError::internal)?;
    swarm_probe.disarm();
    if let Some(snap) = crate::swarm_guard::global_guard().record_write(&inbox_ns, est_tokens) {
        super::super::create::sqlite_stages::emit_swarm_guard_trip_audit(app, snap).await;
    }
    let pending = match fanout_mem {
        Some((_, Ok(Some(mem)))) => fan_out(app, &mem).await,
        Some((read_id, Ok(None))) => {
            tracing::warn!(
                target: "a2a",
                "a2a message {read_id} stored but missing on re-read for federation fan-out"
            );
            fan_out_unreadable(app, &read_id)
        }
        Some((read_id, Err(e))) => {
            tracing::warn!(
                target: "a2a",
                "a2a message {read_id} stored but not re-readable for federation fan-out: {e}"
            );
            fan_out_unreadable(app, &read_id)
        }
        None => false,
    };
    Ok((id, pending))
}

/// Fan one stored A2A message out to the federation. Returns whether its
/// replication is still pending: a quorum miss is logged at warn, counted
/// ([`a2a::replication_pending_total`]) and surfaced in the task status by
/// the caller, never dropped. `false` when no federation is configured.
async fn fan_out(app: &AppState, mem: &crate::models::Memory) -> bool {
    if super::super::parity::fanout_or_pending(app, mem)
        .await
        .is_none()
    {
        return false;
    }
    a2a::note_replication_pending();
    tracing::warn!(
        target: "a2a",
        "a2a message {} stored locally; federation quorum not met, replication is pending",
        mem.id
    );
    true
}

/// A stored message that could not be re-read for fan-out: with a federation
/// configured it was not replicated, so it is pending (counted, surfaced).
fn fan_out_unreadable(app: &AppState, id: &str) -> bool {
    if app.federation.as_ref().is_none() {
        return false;
    }
    a2a::note_replication_pending();
    tracing::warn!(target: "a2a", "a2a message {id} stored locally; not fanned out, replication is pending");
    true
}
