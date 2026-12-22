// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum-broadcast fan-out for memory lifecycle mutations: store (with
//! optional shipped embedding), delete / delete-batch, archive, and restore.

use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Mutex;

use super::ack::{AckOutcome, TRACKER_ARC_STILL_REFERENCED};
use super::transport::{land_push_failures, post_and_classify};
use crate::config_fed::FederationConfig;
use crate::models::{Memory, field_names};
use crate::peer_tasks::PeerTasks;
use crate::replication::{AckTracker, QuorumError};

/// Fan out a just-committed memory to every configured peer. Returns
/// an `AckTracker` whose `finalise()` you then call against the
/// deadline to get the quorum outcome.
///
/// The local node's commit is recorded as soon as this function is
/// called — callers pass in a memory that has already been persisted
/// locally. Roll-back semantics on quorum failure are handled by the
/// caller (see `handlers::create_memory` for the HTTP path contract).
pub async fn broadcast_store_quorum(
    config: &FederationConfig,
    mem: &Memory,
) -> Result<AckTracker, QuorumError> {
    broadcast_store_quorum_with_embedding(config, mem, None).await
}

/// #1566 / #1579 B1 — [`broadcast_store_quorum`] variant that ships
/// the source-side embedding vector alongside the memory row
/// (embed-once-replicate-vector). When `shipped` is `Some`, the push
/// body carries an `embeddings: [ShippedEmbedding]` array INSIDE the
/// signed payload so dim-matching receivers store the vector directly
/// instead of re-embedding (~1s/row via ollama, paid up to 9× across
/// the fleet pre-#1566). `None` preserves the exact pre-#1566 wire
/// bytes (no `embeddings` key at all) — older peers and embedder-less
/// senders are unaffected.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc
/// cannot be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_store_quorum_with_embedding(
    config: &FederationConfig,
    mem: &Memory,
    shipped: Option<&crate::embedding::ShippedEmbedding>,
) -> Result<AckTracker, QuorumError> {
    broadcast_store_quorum_with_sovereign_context(config, mem, shipped, None).await
}

/// v1.1.0 `CV-B5` (`W2-S3/C6`) — [`broadcast_store_quorum_with_embedding`]
/// variant accepting caller-supplied [`crate::sovereign_gate_e1::E1ExportContext`]
/// carrying persisted `memories.sovereign_class`, real local `origin_domain`,
/// per-peer `target_domain`/`target_clearance`, and verified `D11` grants.
///
/// When `sovereign_ctx` is `Some`, E1 is enforced unconditionally on every peer
/// even if `mem.metadata` omits `sovereign_class`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc
/// cannot be unwrapped.
pub async fn broadcast_store_quorum_with_sovereign_context(
    config: &FederationConfig,
    mem: &Memory,
    shipped: Option<&crate::embedding::ShippedEmbedding>,
    sovereign_ctx: Option<&crate::sovereign_gate_e1::E1ExportContext<'_>>,
) -> Result<AckTracker, QuorumError> {
    // #931 (v0.7.0 Track D, 2026-05-20) — entry-line debug + info
    // logs so the silent-bypass case where this function is never
    // called (e.g. `app.federation` resolves to `None` on a path
    // where the handler thought it was `Some`) is immediately
    // distinguishable from "function called but every peer fails".
    // Pre-#931 NO log fired on the happy path at all (only at
    // tracing::warn on a per-peer failure), so the Track D Docker
    // probe couldn't tell whether the broadcast path was even
    // exercised. The wire wording `federation::broadcast: store
    // <mem-id> -> N peer(s)` is pinned by the regression test in
    // `tests/federation_x_api_key.rs::*`. Info-level (not debug) so
    // operators tailing `docker logs alice | grep federation` see
    // it without flipping `RUST_LOG=debug`.
    tracing::info!(target: crate::constants::SYNC_TRACE_TARGET, memory_id = %mem.id, namespace = %mem.namespace, peer_count = config.peers.len(), quorum_w = config.policy.w, "federation::broadcast: store {} -> {} peer(s) (quorum W={})", mem.id, config.peers.len(), config.policy.w);
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    // #9099 / #3928 — when `AI_MEMORY_FED_SKIP_PRIVATE_PUSH=1`, never push
    // `scope = 'private'` rows outbound to peers.
    if crate::peer_reputation::skip_private_push_enabled()
        && crate::peer_reputation::is_private_scope(mem)
    {
        const M_BCM_02: &str =
            "federation::broadcast: skipping outbound push of scope=private memory (#9099)";
        tracing::info!(target: crate::constants::SYNC_TRACE_TARGET, memory_id = %mem.id, namespace = %mem.namespace, "{M_BCM_02}");
        return Ok(Arc::try_unwrap(tracker)
            .expect("tracker has no spawned peer tasks when skipping private push")
            .into_inner());
    }

    // v1.1.0 CV-B5 (W2-S3/C6, #10765): enforce E1 per-peer using real
    // persisted sovereign_class, origin_domain, target_domain/clearance, and
    // verified D11 grant whenever `sovereign_ctx` is provided OR metadata
    // explicitly carries classification/jurisdiction.
    let e1_active = sovereign_ctx.is_some()
        || crate::sovereign_gate_e1::has_explicit_sovereign_classification(mem);
    let shadow_mode = if e1_active {
        crate::sovereign_gate_e1::e1_shadow_mode_enabled()
    } else {
        false
    };
    let e1_origin_owned = if e1_active {
        sovereign_ctx.map_or_else(
            || crate::sovereign_gate_e1::classification_of_memory(mem).jurisdiction,
            |ctx| ctx.origin_domain.to_string(),
        )
    } else {
        String::new()
    };
    let e1_now_secs = sovereign_ctx.map_or_else(
        || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        },
        |ctx| ctx.now_epoch_secs,
    );
    let mut e1_denied_peers: std::collections::HashSet<String> = std::collections::HashSet::new();
    if e1_active {
        let persisted_class = sovereign_ctx.map(|ctx| ctx.persisted_sovereign_class);
        for peer in &config.peers {
            let target = sovereign_ctx.map_or(
                crate::sovereign_gate_e1::PeerSovereignTarget {
                    peer_id: &peer.id,
                    target_domain: &peer.id,
                    target_clearance:
                        ai_memory_core::models::sovereign_class::ClassificationLevel::Public,
                    verified_d11_grant: None,
                },
                |ctx| ctx.target_for(&peer.id),
            );
            match crate::sovereign_gate_e1::evaluate_e1_memory_export_for_peer(
                mem,
                persisted_class,
                &e1_origin_owned,
                &target,
                e1_now_secs,
                shadow_mode,
            ) {
                Ok(permit) if permit.shadow_would_deny => {
                    tracing::warn!(
                        target: crate::constants::SYNC_TRACE_TARGET,
                        memory_id = %mem.id,
                        peer_id = %peer.id,
                        "federation::broadcast: E1 sovereign export shadow mode would deny push (CV-B5)"
                    );
                }
                Ok(_) => {}
                Err(refusal) => {
                    tracing::warn!(
                        target: crate::constants::SYNC_TRACE_TARGET,
                        memory_id = %mem.id,
                        peer_id = %peer.id,
                        reason = refusal.tag(),
                        "federation::broadcast: E1 sovereign export refused outbound push (CV-B5)"
                    );
                    e1_denied_peers.insert(peer.id.clone());
                }
            }
        }
        if !config.peers.is_empty() && e1_denied_peers.len() == config.peers.len() {
            return Ok(Arc::try_unwrap(tracker)
                .expect("tracker has no spawned peer tasks when E1 blocks all peers")
                .into_inner());
        }
    }

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [mem],
        "dry_run": false,
    });
    // #1566 / #1579 B1 — attach the shipped vector inside the signed
    // body. Conditional insertion keeps the wire bytes IDENTICAL to
    // the pre-#1566 shape when no vector is available.
    if let Some(se) = shipped {
        body[field_names::EMBEDDINGS] = serde_json::json!([se]);
    }

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    // v0.7.0 Track D #933 — collect the set of peer ids that were
    // dispatched so the DLQ landing pass at the bottom of this
    // function can compute "configured ∖ acked = silently-failed"
    // independent of whether each task reported a Fail outcome
    // (deadline-evicted tasks never report; pre-#933 they were
    // silently lost).
    // #2678 — always collect; the DLQ landing pass below is no longer sal-gated.
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "store");
    plan.record_quorum_scope(&mut *tracker.lock().await, "store");
    for (peer, scoped) in plan.admitted() {
        if e1_denied_peers.contains(&peer.id) {
            continue;
        }
        let client = config.client.clone();
        let endpoint = peer.clone();
        let id = peer.id.clone();
        let mem_id = mem.id.clone();
        let payload = scoped.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &mem_id,
                Some(&mem_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (id, outcome)
        });
    }

    // v0.7.0 Track D #933 — track per-peer outcomes observed inside
    // the deadline so the DLQ landing pass at the bottom can tell
    // (a) acked peers (skip), (b) explicit-fail peers (DLQ with the
    // failure reason), and (c) deadline-evicted peers (no outcome
    // observed; DLQ with "deadline" as the failure reason). Pre-#933
    // the (c) bucket was silently lost.
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    // Deadline is computed ONCE here and never re-derived inside the
    // loop. The tracker carries the same deadline internally — passing
    // a single `Instant` through avoids the few-millisecond disagreement
    // that previously caused `finalise()` to reject quorums met 1-2 ms
    // earlier. (#299 item 1.)
    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: peer {peer_id} failed for {}: {reason}", mem.id);
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: peer join error: {e}");
            }
            Ok(None) | Err(_) => break, // joinset drained or timed out
        }
        // Early-exit once the tracker says quorum is met — we don't
        // need to wait for stragglers.
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    // v0.6.0 correctness fix: once quorum is met, DETACH the remaining
    // fanouts into a background task so they complete naturally rather
    // than being aborted mid-flight. Ship-gate run 14 showed each peer
    // receiving only ~50% of burst writes under W=2/N=3 — cause: when
    // peer-B won the ack race, `joins.shutdown().await` aborted the
    // in-flight POST to peer-C, which often reached reqwest's connect
    // phase but never delivered the memory. Net effect: every write
    // landed on leader + exactly one peer, leaving the other peer
    // permanently behind until a sync-daemon (not running in the phase-2
    // harness) caught it up.
    //
    // The spawned fanout tasks do NOT hold the tracker Arc (they only
    // capture client/url/payload/id), so letting them outlive this
    // function does not block the `Arc::try_unwrap` below. Errors inside
    // the detached tasks are logged but otherwise ignored — the caller
    // has already met quorum by the time we detach.
    if !joins.is_empty() {
        // Ultrareview #343: emit a metric on detach-task failures so
        // mesh divergence is observable. The detach task itself is
        // still fire-and-forget — a full shutdown-drain would require
        // plumbing a shared JoinSet into AppState; tracked separately.
        let mem_id = mem.id.clone();
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                match res {
                    Ok((peer_id, AckOutcome::Ack)) => {
                        tracing::debug!("federation: post-quorum ack from {peer_id}");
                    }
                    Ok((peer_id, AckOutcome::IdDrift)) => {
                        const M_BCM_DRIFT: &str = "federation: post-quorum id-drift from";
                        tracing::warn!("{M_BCM_DRIFT} {peer_id} (peer rewrote id)");
                        crate::metrics::registry()
                            .federation_fanout_dropped_total
                            .with_label_values(&["id_drift"])
                            .inc();
                    }
                    Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) => {
                        const M_BCM_NOACK: &str = "federation: post-quorum peer";
                        const M_DNA: &str = "did not ack for";
                        tracing::warn!("{M_BCM_NOACK} {peer_id} {M_DNA} {mem_id}: {reason}");
                        crate::metrics::registry()
                            .federation_fanout_dropped_total
                            .with_label_values(&["peer_fail"])
                            .inc();
                    }
                    Err(e) => {
                        tracing::warn!("federation: post-quorum join error for {mem_id}: {e}");
                        crate::metrics::registry()
                            .federation_fanout_dropped_total
                            .with_label_values(&["join_error"])
                            .inc();
                    }
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    // H9 (v0.7.0 round-2) — partial-quorum WARN. When the leader returns
    // success (quorum met) but some configured peers never ack-ed inside
    // the deadline, operators need to see the gap in logs before a
    // follow-up sync cycle catches the lagging peer up. This is the
    // canonical observation point: the tracker is finalised, the peer
    // set is known, and the configured-vs-acked subtraction surfaces
    // exactly which urls fell behind.
    if tracker.finalise(Instant::now()).is_ok() {
        let acked = tracker.acked_peer_ids();
        let mut missing: Vec<String> = plan
            .admitted()
            .map(|(p, _)| p)
            .filter(|p| !acked.contains(&p.id))
            // #3667/#3711 — a log line is a sink: the peer renders as its
            // origin + path (#3675 identity), never its userinfo or query.
            .map(|p| crate::url_display::url_origin_and_path(&p.sync_push_url))
            .collect();
        if !missing.is_empty() {
            missing.sort();
            tracing::warn!(memory_id = %mem.id, n_missing = missing.len(), peer_urls = ?missing, "federation: quorum met but {} peer(s) did not ack: {:?}", missing.len(), missing);
            crate::metrics::registry()
                .federation_partial_quorum_total
                .inc();
        }
    }

    // v0.7.0 Track D #933 — federation push DLQ landing. For every
    // configured peer that did NOT ack inside the deadline (including
    // explicit Fail outcomes AND deadline-evicted tasks whose outcome
    // was never observed), insert a `federation_push_dlq` row so the
    // `replay_federation_push_dlq` worker can re-attempt the push on
    // peer recovery. Pre-#933 these failures were silently lost — see
    // the issue body for the full RCA + reproduction.
    //
    // Best-effort: a sink error never propagates because the local
    // commit already succeeded and the quorum verdict is already
    // computed. Operators observe sink-side errors via the
    // tracing::warn line below + the gauge.
    //
    // #2678 — ungated. Pre-#2678 this branch was sal-only, so the default
    // shipped binary preserved pre-#933 "silently lost" behaviour while
    // migrations created the table and metrics advertised depth=0 healthy.
    // #2667 — via the shared landing pass. Store keeps the BARE memory-id key
    // (documented store-then-delete last-wins collision with the delete lane).
    land_push_failures(config, &tracker, &plan, explicit_failures, &mem.id, "store").await;
    Ok(tracker)
}

/// Fan out a tombstone for `id` to every configured peer via the extended
/// `sync_push` body (`deletions: [id]`). Same quorum contract as
/// `broadcast_store_quorum`: local delete is recorded immediately, peer acks
/// counted against `policy.write_quorum`, deadline enforced, stragglers
/// detached.
///
/// #2498 — every dispatched peer that does not ack inside the deadline also
/// lands a `federation_push_dlq` row (the #933 landing pass, mirrored onto
/// this lane) so a failed erasure is durably recorded and retried instead of
/// vanishing after one `tracing::warn`. See the landing pass at the bottom of
/// this function for the (memory_id, peer_id) upsert-collision analysis.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_delete_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    delete_quorum(config, std::slice::from_ref(&id), namespaces, Some(id)).await
}

/// Detail of the `LocalWriteFailed` a batched delete returns when the
/// caller hands it more ids than one `sync_push` body may carry (the
/// receiver refuses a `deletions` list above its page size, default
/// [`crate::handlers::MAX_BULK_SIZE`]). The funnel chunks before calling,
/// so this is the fail-closed backstop, never a silent truncation.
pub const DELETE_BATCH_TOO_LARGE: &str = "DELETE_BATCH_TOO_LARGE";

/// One `sync_push` deletion body (the shipped `deletions` array form).
fn deletion_body(config: &FederationConfig, ids: &[&str]) -> serde_json::Value {
    serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "deletions": ids,
        "dry_run": false,
    })
}

/// #8741 (F4) — fan out up to [`crate::handlers::MAX_BULK_SIZE`] tombstones
/// in ONE `sync_push.deletions` body per peer, with the quorum contract of
/// [`broadcast_delete_quorum`]. A peer that does not ack the chunk gets one
/// DLQ row PER id, each carrying that id's own single-deletion body under the
/// bare memory-id key, so the #2716 restore-race guard and the
/// store-then-delete collision analysis above hold exactly as for the
/// single-id lane. No Idempotency-Key rides on a chunk (the
/// [`bulk_catchup_push`] batched precedent); a replayed deletion is
/// idempotent on the receiver.
/// `decision: chunked tombstone bodies over per-id pushes because N ids x
/// peers round trips is unbounded; per-id DLQ landing keeps the bare-id key`.
///
/// # Errors
///
/// `LocalWriteFailed` naming [`DELETE_BATCH_TOO_LARGE`] for an oversized
/// chunk, or as [`broadcast_delete_quorum`].
pub async fn broadcast_delete_batch_quorum(
    config: &FederationConfig,
    ids: &[String],
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    if ids.len() > crate::models::config_defaults::MAX_BULK_SIZE {
        return Err(QuorumError::LocalWriteFailed {
            detail: DELETE_BATCH_TOO_LARGE.to_string(),
        });
    }
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    delete_quorum(config, &ids, namespaces, None).await
}

/// Shared body of the single-id and chunked delete lanes.
async fn delete_quorum(
    config: &FederationConfig,
    ids: &[&str],
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
    idempotency_key: Option<&str>,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();
    let Some(first_id) = ids.first().copied() else {
        // Nothing to erase: the local record is the whole verdict.
        return Arc::try_unwrap(tracker)
            .map_err(|_| QuorumError::LocalWriteFailed {
                detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
            })
            .map(Mutex::into_inner);
    };
    let id = if ids.len() == 1 {
        first_id.to_string()
    } else {
        format!("{first_id} (+{} more)", ids.len() - 1)
    };
    let idempotency_key = idempotency_key.map(str::to_string);
    let mut body = deletion_body(config, ids);
    // #9996 (vote V2-9996 C-1) — the erased ids' namespaces ride the body
    // so each peer's outbound scope is admitted against them.
    namespaces.subset(ids.iter().copied()).annotate(&mut body);

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    // #2498 — mirror of the #933 store-lane bookkeeping. Snapshot the
    // dispatched peer ids BEFORE the fanout so the DLQ landing pass at
    // the bottom can compute "dispatched ∖ acked = did-not-converge"
    // independent of whether each task reported an outcome inside the
    // deadline (a deadline-evicted task never reports). Pre-#2498 EVERY
    // delete-lane failure — peer down, deadline elapsed, or a receiver
    // refusal surfaced as `skipped > 0` inside an HTTP 200 and converted
    // to a non-ack by #2341's `success_report_non_ack_reason` — was
    // `tracing::warn`-only and then vanished: nothing retried it, so the
    // replica kept a row the origin erased, permanently and silently,
    // and could later LWW-resurrect it.
    // #2717 — always collect; the delete-lane DLQ landing pass below is no
    // longer sal-gated (mirrors the #2678/#2681 store-lane un-gating).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "delete");
    plan.record_quorum_scope(&mut *tracker.lock().await, "delete");
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = first_id.to_string();
        let key = idempotency_key.clone();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                key.as_deref(),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    // #2498 — per-peer outcomes observed INSIDE the deadline, so the
    // landing pass below can distinguish (a) acked peers (skip), (b)
    // explicit-fail peers (DLQ with the peer's own failure reason), and
    // (c) deadline-evicted peers whose task never reported (DLQ with
    // `deadline_exceeded`). Byte-identical bookkeeping to the store lane.
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: delete peer {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: delete peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    const M_BCM_DEL: &str = "federation: post-quorum delete peer";
                    const M_NOACK: &str = "did not ack:";
                    tracing::debug!("{M_BCM_DEL} {peer_id} {M_NOACK} {reason}");
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();

    // #2498 — federation push DLQ landing for the DELETE lane, mirroring
    // the #933 store-lane pass. For every dispatched peer that did NOT
    // ack inside the deadline (explicit `Fail`/`Throttled` outcomes AND
    // deadline-evicted tasks whose outcome was never observed), insert a
    // `federation_push_dlq` row so `replay_federation_push_dlq` re-POSTs
    // the erasure when the peer recovers or its config is fixed.
    //
    // The enqueued `payload_json` is the delete body built above
    // (`{sender_agent_id, memories: [], deletions: [id], dry_run: false}`),
    // so the existing replay worker re-POSTs a correct deletion with NO
    // replay-side change: `replay_once` passes `row.memory_id` as both
    // `expected_id` and the idempotency key, and `expected_id` only ever
    // matters for the `ids` echo in `post_once`, which a delete response
    // does not carry.
    //
    // Best-effort: a sink error NEVER propagates — the local erasure
    // already committed and the quorum verdict is already computed.
    //
    // #2717 — UN-GATED on the default build. This pass was previously
    // `#[cfg(feature = "sal")]` on the stated rationale that the sink trait
    // was a sal-only surface, so the default `cargo install` / Homebrew-from
    // -source / iOS+Android static-lib binaries kept the pre-#2498 behaviour
    // where a federated DELETE miss was a `tracing::warn!`-only event and was
    // then silently dropped — the higher-integrity erasure lane leaking the
    // very GDPR-erased content a down peer could later LWW-resurrect. That
    // rationale was invalidated when #2681 made async-trait non-optional and
    // #2678/#2681 un-gated the STORE-lane equivalent, leaving the DELETE lane
    // the lone still-gated survivor of the same class. `dlq_sink`, the sink
    // trait, and the `push_dlq` types are all available on the default build,
    // so this pass now compiles and runs on every shipped artifact.
    //
    // ## Data-integrity note — the (memory_id, peer_id) upsert key
    //
    // `enqueue_push_failure` upserts on `(memory_id, peer_id)` with
    // `DO UPDATE SET payload_json = excluded.payload_json`, so store-lane
    // and delete-lane rows for the same memory+peer COLLIDE, last-failure
    // -wins. Two orderings matter:
    //
    // 1. **store-then-delete** — a pending STORE row is overwritten by the
    //    DELETE payload. This is CORRECT and deliberate: the delete is the
    //    newer intent for the same key, replaying the superseded store
    //    body would resurrect a row the origin erased, and the peer
    //    converges to "absent", which is exactly the origin's state.
    //
    // 2. **delete-then-restore (KNOWN BOUNDED RESIDUAL, #2498)** — a
    //    pending DELETE row that replays AFTER the same id was legitimately
    //    restored locally (`db::restore_archived` reuses the archived id
    //    verbatim) and re-replicated to that peer would DESTROY the
    //    restored replica row. It is reachable because nothing supersedes
    //    a pending row on a SUCCESSFUL push: the store/restore lanes
    //    enqueue only on FAILURE, and there is no "clear pending row for
    //    (memory_id, peer_id)" sink verb. The exposure is bounded — the
    //    replay tick drains a pending row on the first healthy peer tick
    //    (default 30s cadence), the origin's durable TEXT is untouched, and
    //    the replica re-converges on the next anti-entropy catchup — but it
    //    is NOT closed here: closing it needs a new `FederationDlqSink`
    //    verb (a public-trait change, so a 5-agent vote per CLAUDE.md T1),
    //    which is deliberately out of scope for this fix. Do NOT "fix" it
    //    by giving the delete lane a distinct upsert key: that leaves case
    //    2 exactly as reachable AND regresses case 1 into a transient
    //    resurrection. The counterfactual — no delete DLQ at all — is the
    //    graver integrity failure it replaces: a permanent, silent replica
    //    divergence where the peer keeps GDPR-erased content forever and
    //    can LWW-resurrect it into the mesh.
    //
    // The #1821/G30 `forget_tombstones` guard does NOT cover case 2: it is
    // consulted on inbound WRITES (`db::insert_if_newer`) and the
    // `restores[]` receive chokepoint against the RECEIVER's own
    // tombstones, and it never gates the inbound DELETE lane. In case 2
    // the peer never applied the delete, so it holds no tombstone for that
    // id, and an operator-initiated `restore_archived` deliberately
    // bypasses the tombstone gate as an authorized un-forget.
    // #2667 — via the shared landing pass. Delete keeps the BARE memory-id key
    // (the #2716 restore-race guard reads `row.memory_id` as a live-memory
    // lookup for delete-shaped payloads; the store-then-delete last-wins
    // collision analysis above is unchanged).
    // #8741 (F4) — a chunk lands one row PER id with that id's own
    // single-deletion body, so every row keeps the bare memory-id key.
    if ids.len() == 1 {
        land_push_failures(
            config,
            &tracker,
            &plan,
            explicit_failures,
            first_id,
            "delete",
        )
        .await;
    } else {
        for one in ids {
            land_push_failures(
                config,
                &tracker,
                &plan.rescoped(&{
                    let mut one_body = deletion_body(config, std::slice::from_ref(one));
                    namespaces.subset([*one]).annotate(&mut one_body);
                    one_body
                }),
                explicit_failures.clone(),
                one,
                "delete",
            )
            .await;
        }
    }
    Ok(tracker)
}

/// v0.6.2 (S29): fan out a just-archived memory id to every peer. Payload
/// rides on `sync_push` via `archives: [id]`, mirroring the shape used
/// by `broadcast_delete_quorum` for deletions. On the receiving peer,
/// `sync_push` calls `db::archive_memory` to move the row into
/// `archived_memories` — unlike the delete path this is a soft removal
/// (the row remains queryable via `/api/v1/archive`).
///
/// Same quorum contract as `broadcast_store_quorum` / `broadcast_delete_quorum`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_archive_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "archives": [id],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "archive");
    plan.record_quorum_scope(&mut *tracker.lock().await, "archive");
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = id.to_string();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: archive peer {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: archive peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    const M_BCM_ARC: &str = "federation: post-quorum archive peer";
                    const M_NOACK: &str = "did not ack:";
                    tracing::debug!("{M_BCM_ARC} {peer_id} {M_NOACK} {reason}");
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("archive:{id}"),
        "archive",
    )
    .await;
    Ok(tracker)
}

/// v0.6.2 (S29): fan out a just-restored memory id to every peer. Payload
/// rides on `sync_push` via `restores: [id]`, mirroring the shape used by
/// `broadcast_archive_quorum`. On the receiving peer, `sync_push` moves
/// the row from `archived_memories` back into `memories` via
/// `db::restore_archived`. If the peer never saw the archive or the row
/// isn't in its archive table, the sync call no-ops (same missing-on-peer
/// posture used for archives and deletions).
///
/// Same quorum contract as `broadcast_store_quorum` / `broadcast_archive_quorum`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped (only occurs under a pathological detach race).
pub async fn broadcast_restore_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(Mutex::new(AckTracker::new(config.policy.clone(), now)));
    tracker.lock().await.record_local();

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "restores": [id],
        "dry_run": false,
    });
    // #9996 (vote V2-9996 C-1) — the namespaces of the ids this push
    // names; an id with none goes only to an all-namespaces peer.
    namespaces.annotate(&mut body);

    // #2667 — DLQ landing bookkeeping (mirrors the store/delete lanes).
    // #9996 — only peers whose outbound scope admits this push get a
    // request, each with the body cut to its scope.
    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "restore");
    plan.record_quorum_scope(&mut *tracker.lock().await, "restore");
    let mut explicit_failures: Vec<(String, String)> = Vec::new();

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for (peer, scoped) in plan.admitted() {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped.clone();
        let target_id = id.to_string();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target_id,
                Some(&target_id),
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!("federation: restore peer {peer_id} failed for {id}: {reason}");
                explicit_failures.push((peer_id, reason));
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: restore peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    if !joins.is_empty() {
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    const M_BCM_RST: &str = "federation: post-quorum restore peer";
                    const M_NOACK: &str = "did not ack:";
                    tracing::debug!("{M_BCM_RST} {peer_id} {M_NOACK} {reason}");
                }
            }
        });
    }

    let tracker = Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: TRACKER_ARC_STILL_REFERENCED.to_string(),
        })?
        .into_inner();
    land_push_failures(
        config,
        &tracker,
        &plan,
        explicit_failures,
        &format!("restore:{id}"),
        "restore",
    )
    .await;
    Ok(tracker)
}
