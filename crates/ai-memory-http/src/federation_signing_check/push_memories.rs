// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres `/sync/push` `memories[]` receive stage.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::handlers::federation_receive::{
    ATTESTATION_TRACE_TARGET, apply_inbound_write_attestation, next_utc_midnight,
    resolve_inbound_attribution,
};
use crate::validate;

use super::push_types::{PushCounters, PushEnv, spawn_deferred_embedding_refresh_via_store};

/// Apply `memories[]` in causal order. Returns `Some(429)` on per-agent quota refusal.
#[allow(clippy::too_many_lines)]
pub(super) async fn apply_memories(
    env: &PushEnv<'_>,
    counters: &mut PushCounters,
) -> Option<Response> {
    // #1566 / #1579 B1 — embed-once-replicate-vector + ack-after-commit
    // (sqlite-twin parity; see `federation_receive::sync_push`). The
    // pre-#1566 shape re-embedded EVERY applied row synchronously
    // (~1s/row via ollama) before responding — the receive cost rode
    // inside the sender's quorum-ack window (deadline_exceeded → DLQ)
    // and every memory was embedded up to 9× across the fleet. Now a
    // dim-matching shipped vector is stored directly (one UPDATE) and
    // everything else defers to the detached background task spawned
    // before the response below. The periodic PG embed backfill sweep
    // is the restart safety net (fixed under #1579 A4 by WS-postgres).
    let receiver_dim = env
        .app
        .embedder
        .as_ref()
        .as_ref()
        .map(crate::embeddings::Embedder::dim);
    // #2168 (SEC, data-integrity) — the receiver's OWN configured
    // embedding-space fingerprint (`<canonical_model_id>#<prefix_scheme>`),
    // resolved from the SAME `env.app.embedder` the local embed path uses.
    // Cross-backend parity with the sqlite funnel: compared per-row
    // against each shipped vector's fingerprint so a same-dimension vector
    // from a FOREIGN embedding model is never stored verbatim.
    let receiver_fp = env
        .app
        .embedder
        .as_ref()
        .as_ref()
        .map(crate::embeddings::Embedder::space_fingerprint);
    let shipped_by_id: std::collections::HashMap<&str, &crate::federation::ShippedEmbedding> = env
        .body
        .embeddings
        .iter()
        .map(|se| (se.memory_id.as_str(), se))
        .collect();

    // ---- memories ----------------------------------------------------
    // #2447 (CWE-284) — loop-invariant inputs to the inbound-WRITE namespace
    // scope gate (sqlite-twin parity; the verdict function is shared verbatim
    // so both backends behave identically). `env.ns_scope_needs_existing` also
    // short-circuits the per-memory stored-namespace probe: when Layer 1 is not
    // armed for this peer the stored namespace cannot change the verdict, so a
    // zero-config deployment pays ZERO extra round-trips.
    // #3699 (5-agent vote 4d3ea1c5) — apply in CAUSAL order (updated_at, id)
    // so a consolidation tombstone in this body lands BEFORE a new memory
    // that reuses its freed title; see `federation::causal_apply_order`.
    for (wire_idx, mem) in crate::federation::causal_apply_order(&env.body.memories) {
        if let Err(e) = validate::RequestValidator::validate_memory(mem) {
            tracing::warn!("sync_push: skipping memory {} ({}): {e}", mem.id, mem.title);
            counters.skipped += 1;
            continue;
        }
        crate::models::write_clock::advance_clock_watermark(
            &mut counters.latest_seen,
            &mem.updated_at,
        );
        if env.body.dry_run {
            counters.noop += 1;
            continue;
        }
        // #2447 (CWE-284, security-high) — confine the inbound WRITE lane to
        // the peer's `allowed_namespaces` scope (sqlite-twin parity). Both the
        // CLAIMED namespace and — because `merge_memory` LWWs the `namespace`
        // field and `PostgresStore::merge_inbound` field-merges any inbound row
        // whose `id` matches an existing local row — the STORED namespace of a
        // colliding row must be in scope, or a `public/*`-scoped peer could
        // relocate + clobber a `secure/ops` row by pushing its id. A failed
        // probe fails CLOSED. Reject-before-apply: nothing reaches the store.
        let existing_ns = if env.ns_scope_needs_existing {
            match env.stored_namespace(&mem.id).await {
                Ok(ns) => ns,
                Err(e) => {
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, "sync_push: namespace-scope pre-resolve failed for {}: {e}; refusing the write (#2447 fail-closed)", mem.id);
                    counters.skipped += 1;
                    continue;
                }
            }
        } else {
            None
        };
        if !crate::federation::receive_auth::inbound_write_namespace_authorized(
            "memories",
            &mem.id,
            &mem.namespace,
            existing_ns.as_deref(),
            env.attest_cfg,
            env.peer_header,
            env.require_push_ns_scope,
        ) {
            counters.skipped += 1;
            continue;
        }
        // v0.7.0 S6-M2 — per-agent quota gate. `agent_quotas` lives on
        // the SQLite metadata DB even on postgres-backed daemons
        // (Wave-3 hasn't migrated the row to the SAL trait yet), so
        // the postgres path consults the same `env.app.db` connection the
        // sqlite path uses. F7 closure (#639) — federation receive
        // never bypasses the cap that the equivalent HTTP POST sees.
        // #1464 (v0.8.0, P0) — build the row first, then gate its quota +
        // ownership attribution (sqlite-twin parity). `resolve_governance_policy`
        // is async on the store, so resolve it before taking the quota lock.
        // #4043 — an unreadable policy refuses this row (sqlite twin); `.ok()`
        // stamped the compiled default cap on evidence nobody read.
        let local_cap = match env
            .app
            .store
            .resolve_governance_policy(&mem.namespace)
            .await
        {
            Ok(policy) => policy.unwrap_or_default().effective_max_reflection_depth(),
            Err(e) => {
                tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, "sync_push: governance policy unreadable for {}: {e}; refusing the write (#4043 fail-closed)", mem.namespace);
                counters.skipped += 1;
                continue;
            }
        };
        let mut to_insert = crate::federation::reflection_bookkeeping::stamp_reflection_origin(
            mem,
            &env.body.sender_agent_id,
            local_cap,
        );
        // #3464 — sanitize signed identity fields before claim honor and
        // attestation verification, matching the SQLite push path. Persisted
        // `agent_attested` bytes must be exactly the bytes verified here.
        crate::handlers::federation_receive::strip_federated_pubkey_binding_or_warn(&mut to_insert);
        // #1464 — capture the originally-claimed author BEFORE attribution
        // may rewrite it (sqlite-twin parity), so the content-attestation
        // step can skip rows re-attributed to the sender.
        let original_claim = to_insert
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        // #2340 (FBL-32) — redact to the TO-BE-PERSISTED form FIRST (postgres
        // twin of the sqlite receive path). Moved AHEAD of attribution for #2863
        // so BOTH the crypto-attest HONOR check and the attestation stamp verify
        // over exactly the bytes `PostgresStore::merge_inbound` persists. Redact
        // touches only content/title/write_signature; attribution reads/writes
        // only agent_id/attest_level, so the reorder is behavior-preserving.
        if let Err(refusal) =
            crate::federation::receive_auth::redact_inbound_before_attestation(&mut to_insert)
        {
            const M_PG_SCREEN: &str = "sync_push (postgres): inbound memory refused by secret screen residual check (#10830 SEC-P1-1)";
            tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %to_insert.id, refusal = %refusal, "{M_PG_SCREEN}");
            counters.skipped += 1;
            continue;
        }
        // #2863 — resolve the CLAIMED author's enrolled key up front so a
        // cryptographically-attested third-party claim (a valid propagated
        // write_signature) is HONORED rather than re-attributed to the daemon
        // relay sender. Reused as the attestation bound key when the claim is
        // honored (attribute == claimed). The enrolled-key lookup resolves
        // through the SAL `agent_pubkey` trait method so both backends match.
        let claim_bound_key =
            match crate::identity::attest::presented_attestation_author_needing_bound_key(
                &to_insert,
                original_claim.as_deref(),
            ) {
                // #2865 — DB registry FIRST, enrolled key-dir as a MISS-ONLY
                // fallback (postgres twin of the sqlite path), so a third-party
                // author whose FEDERATION identity key is cross-enrolled in the
                // key-dir (not DB-bound) is HONORED rather than re-attributed.
                Some(c) => crate::handlers::federation_receive::historical_author_key_or_warn(
                    env.app
                        .store
                        .agent_pubkey_for_attestation_at(c, &to_insert.created_at)
                        .await,
                    c,
                ),
                None => None,
            };
        let claim_write_attested = original_claim.as_deref().is_some_and(|c| {
            crate::handlers::federation_receive::inbound_claim_is_write_attested(
                &to_insert,
                c,
                claim_bound_key.as_ref(),
            )
        });
        let attribute_agent = resolve_inbound_attribution(
            &mut to_insert,
            &env.body.sender_agent_id,
            env.attest_cfg,
            env.peer_header,
            claim_write_attested,
        );
        // #1464 (v0.8.0) — per-write CONTENT attestation (postgres twin of
        // the sqlite receive path). Verify any presented
        // `metadata.write_signature` against the attributed author's enrolled
        // key → `agent_attested` vs `claimed`; reject forged, or (strict,
        // opt-in) an unsigned honored third-party claim. When the claim was
        // honored, `attribute_agent == original_claim`, so reuse the key already
        // looked up above (avoids a second lookup, #2863).
        let bound_pubkey = if Some(attribute_agent.as_str()) == original_claim.as_deref() {
            claim_bound_key.clone()
        } else if let Some(author) =
            crate::identity::attest::presented_attestation_author_needing_bound_key(
                &to_insert,
                original_claim.as_deref(),
            )
        {
            // #2865 — same DB-first, enrolled-key-dir MISS-ONLY fallback as the
            // claim key above (postgres twin), so a peer's cross-enrolled
            // FEDERATION identity key verifies a propagated write_signature and
            // reaches agent_attested out-of-box, backend-uniform with sqlite.
            crate::handlers::federation_receive::historical_author_key_or_warn(
                env.app
                    .store
                    .agent_pubkey_for_attestation_at(author, &to_insert.created_at)
                    .await,
                author,
            )
        } else {
            None
        };
        if let Err(e) = apply_inbound_write_attestation(
            &mut to_insert,
            &attribute_agent,
            &env.body.sender_agent_id,
            original_claim.as_deref(),
            bound_pubkey.as_ref(),
            crate::federation::receive_auth::require_write_sig_enabled(),
        ) {
            // #10830 (`STD2-NHI-P1-7`) — anti-eclipse: attribute reputation
            // violations ONLY to cryptographically authenticated peers.
            if let Some(pid) = env.authenticated_peer {
                crate::federation::peer_reputation::global_peer_reputation().record_violation(
                    pid,
                    crate::federation::peer_reputation::ViolationKind::ForgedSignature,
                );
            }
            // #3502 — the SSOT refusal funnel shared with the sqlite twin
            // (`federation_receive::report_inbound_attestation_rejection`), so
            // the cause taxonomy, the WARN fields and the response entry cannot
            // drift between backends.
            counters.attestation_rejections.push((
                wire_idx,
                crate::handlers::federation_receive::report_inbound_attestation_rejection(
                    &to_insert,
                    &attribute_agent,
                    &env.body.sender_agent_id,
                    bound_pubkey.as_ref(),
                    crate::handlers::StorageBackend::Postgres,
                    &e,
                ),
            ));
            counters.skipped += 1;
            continue;
        }
        // Boids item 3 R2.3 (#3266) — normalise a WIRE contaminated /
        // quarantined overlay to `open` (dropping any wire contamination
        // marker) FIRST, so the only `quarantined` the merge sees is this
        // node's own route-IN verdict (sqlite-funnel parity).
        crate::handlers::federation_receive::normalise_inbound_node_local_overlay_or_warn(
            &mut to_insert,
        );
        // v1.0.0 R19/A3 (#1948) — route-IN quarantine of a provenance-less
        // (non-`agent_attested`) relayed write (postgres twin). Shape-scoped
        // knob (#2967): off on singleton/team unless set; sets lifecycle_state=Quarantined so the
        // downstream merge persists it.
        crate::handlers::federation_receive::maybe_quarantine_unattributed(
            &mut to_insert,
            crate::federation::receive_auth::quarantine_unattributed_enabled(),
        );
        // #10830 (`STD2-NHI-P0-1`) — strip wire corroboration and enforce
        // `cap_non_operator_writes` for non-operator inbound authors (PG twin).
        let inbound_is_admin =
            crate::handlers::admin_role::is_admin_caller(env.app, &attribute_agent)
                || crate::identity::is_admin_agent(&attribute_agent);
        // v1.1.0 (#10838) — fail-closed federation check AFTER attribution and
        // cryptographic write attestation (PG twin of SQLite push_memories):
        // an inbound `OperatorDirective` must be BOTH admin-attributed AND
        // cryptographically write-attested (`row_is_agent_attested`).
        if to_insert.authority_origin == crate::models::AuthorityOrigin::OperatorDirective
            && (!inbound_is_admin
                || !crate::handlers::federation_receive::row_is_agent_attested(&to_insert))
        {
            const M_PG_OP_DIR: &str = "sync_push (postgres): refusing unattested or non-operator OperatorDirective claim (#10838)";
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                memory_id = %to_insert.id,
                author = %attribute_agent,
                attested = crate::handlers::federation_receive::row_is_agent_attested(&to_insert),
                "{M_PG_OP_DIR}"
            );
            counters.skipped += 1;
            continue;
        }
        crate::federation::inbound_attest::apply_inbound_corroboration_caps(
            &mut to_insert,
            &attribute_agent,
            inbound_is_admin,
            crate::config::ResolvedTtl::default().ttl_for_tier(&crate::models::Tier::Mid),
        );
        // #10830 (`STD2-NHI-P1-7`) — attribute violations ONLY to
        // cryptographically authenticated peers; check quarantine against
        // authenticated_peer or claimed peer_header (fail-closed read).
        if to_insert.lifecycle_state == crate::models::LifecycleState::Quarantined
            && let Some(pid) = env.authenticated_peer
        {
            crate::federation::peer_reputation::global_peer_reputation().record_violation(
                pid,
                crate::federation::peer_reputation::ViolationKind::UnattributedQuarantine,
            );
        }
        let reputation_check_peer = env.authenticated_peer.or(env.peer_header);
        crate::federation::peer_reputation::apply_peer_reputation_quarantine(
            &mut to_insert,
            reputation_check_peer,
        );
        // #10830 (`STD2-NHI-P1-7`) — feed federation ingress into SwarmGuard so
        // remote write bursts cannot bypass local swarm circuit breakers.
        let guard_tokens =
            crate::swarm_guard::estimate_tokens(to_insert.title.len() + to_insert.content.len());
        let mut guard_probe =
            match crate::swarm_guard::global_guard().acquire_write_probe(&to_insert.namespace) {
                Ok(probe) => probe,
                Err(snap) => {
                    return Some(
                        (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(crate::swarm_guard::tripped_http_error_body(&snap)),
                        )
                            .into_response(),
                    );
                }
            };
        // #10646 G-05 — pre-apply inbound ancestor taint guard (postgres twin).
        let batch_link_triples: Vec<(&str, &str, &str)> = env
            .body
            .links
            .iter()
            .map(|l| {
                (
                    l.source_id.as_str(),
                    l.target_id.as_str(),
                    l.relation.as_str(),
                )
            })
            .collect();
        let inline_parents = crate::federation::inbound_taint::collect_inline_parent_ids(
            &to_insert,
            &batch_link_triples,
        );
        let inbound_taint_root = match env
            .app
            .store
            .inbound_taint_op(
                crate::federation::inbound_taint::InboundTaintOp::FindContaminatedAncestor {
                    memory_id: &to_insert.id,
                    extra_parents: &inline_parents,
                },
            )
            .await
        {
            Ok(root) => root,
            Err(e) => {
                const M_SPM_03: &str = "sync_push (postgres): ancestor taint check failed";
                tracing::warn!(target: crate::federation::inbound_taint::TRACE_TARGET, memory_id = %to_insert.id, error = %e, "{M_SPM_03}");
                None
            }
        };
        if let Some(root) = inbound_taint_root.as_deref() {
            crate::federation::inbound_taint::mark_memory_contaminated(&mut to_insert, root);
        }
        let bytes_estimate = i64::try_from(
            to_insert.title.len() + to_insert.content.len() + to_insert.metadata.to_string().len(),
        )
        .unwrap_or(i64::MAX);
        {
            let conn = env.app.db.lock().await;
            // v0.7.0 #1156 — charge against the per-namespace
            // accounting row on the postgres-receive path too.
            // #1544 — storage-bytes-only charge on the postgres receive
            // path too (see federation_receive.rs for the full rationale:
            // replication != authorship; the daily write-count charge
            // caused a cross-tenant DoS + the 429 DLQ storm). 5-agent vote
            // (memory 4d3ea1c5).
            match crate::storage::quotas_sqlite::check_and_record_storage_only(
                &conn.0,
                &attribute_agent,
                &mem.namespace,
                bytes_estimate,
            ) {
                Ok(()) => {}
                Err(crate::quotas::QuotaCheckError::Quota(q)) => {
                    const M_SPM_04: &str = "sync_push (postgres): per-agent quota exceeded";
                    tracing::warn!(target: "federation::quota", peer = %env.body.sender_agent_id, attribute_agent = %attribute_agent, limit = q.limit.as_str(), current = q.current, max = q.max, "{M_SPM_04}");
                    // v0.7.0 #1099 (SR-1 #4, HIGH) — sign with daemon
                    // key on the postgres-path quota-refusal audit row.
                    let _ = crate::signed_events::append_signed_event(
                        &conn.0,
                        &crate::signed_events::with_daemon_signature(
                            crate::signed_events::payload_hash(
                                format!(
                                    "peer={} agent={} limit={} current={} max={}",
                                    env.body.sender_agent_id,
                                    attribute_agent,
                                    q.limit.as_str(),
                                    q.current,
                                    q.max,
                                )
                                .as_bytes(),
                            ),
                            attribute_agent.clone(),
                            "federation.quota_refused".to_string(),
                            chrono::Utc::now().to_rfc3339(),
                            // v73 (#1822, G5a): no cause bound here yet.
                            None,
                        ),
                    );
                    counters.quota_refused += 1;
                    if counters.first_quota_refusal.is_none() {
                        counters.first_quota_refusal = Some(q);
                    }
                    drop(conn);
                    break;
                }
                Err(crate::quotas::QuotaCheckError::Sql(e)) => {
                    const M_SPM_QUOTA: &str =
                        "sync_push (postgres): quota substrate read failed for";
                    tracing::warn!("{M_SPM_QUOTA} {attribute_agent}: {e}");
                    counters.skipped += 1;
                    continue;
                }
            }
        }
        // (`local_cap`, `to_insert` + the #1464 attribution gate were
        // resolved above the quota gate — honouring operator-set
        // per-namespace reflection caps via the SAL `resolve_governance_policy`
        // (both backends) and applying any per-memory re-attribution — so
        // the exact persisted row is stored here.)
        // #2314 — route the postgres receive funnel through the HARDENED
        // `merge_inbound` (previously dead code): it carries the G30
        // forget-tombstone resurrection guard, the G29 secret-screen
        // redact, the #1719 attestation sanitize + #1755 updated_at clamp,
        // and the same-id `merge_memory` field-merge — the exact guard set
        // the sqlite funnel gets from `db::merge_inbound`/`insert_if_newer`.
        // Pre-fix this called `apply_remote_memory`, which had NONE of the
        // receive-lane guards (a stale peer could resurrect a forgotten
        // row; a same-id/different-title push error-skipped forever).
        // #2863 — pass the receiver's VERIFIED verdict (postgres twin) so the
        // merge-over-existing path re-asserts `agent_attested` atomically when the
        // persisted row is byte-identical to the signed unit this node verified;
        // `row_is_agent_attested` reads the post-`apply` `to_insert`.
        // #3631 — postgres twin of the sqlite funnel's pre-apply inbox probe.
        let inbox_wake_pre = crate::federation::applied_wake::probe_store(
            env.app.store.as_ref(),
            env.inbox_wake_ctx,
            &to_insert,
        )
        .await;
        // #4023 — the #2447 stored-namespace verdict above was taken on a pool
        // read OUTSIDE the merge transaction; a broader writer can move the row
        // in between and `merge_memory` LWWs `namespace`. Re-authorize the row
        // `merge_inbound_authorized` locks `FOR UPDATE`, inside its transaction.
        let authorize_stored = |stored: &str| {
            crate::federation::receive_auth::inbound_write_namespace_authorized(
                crate::federation::receive_auth::LANE_MEMORIES,
                &mem.id,
                &mem.namespace,
                Some(stored),
                env.attest_cfg,
                env.peer_header,
                env.require_push_ns_scope,
            )
        };
        match env
            .app
            .store
            .merge_inbound_authorized(
                env.ctx,
                &to_insert,
                crate::handlers::federation_receive::row_is_agent_attested(&to_insert),
                &authorize_stored,
            )
            .await
        {
            // #9147 C5 — the receiver merge barrier dropped the row (nothing
            // written): counted apart from `applied`, and none of the
            // applied-row side effects (dequarantine, inbox wake, embedding)
            // run for a row that was not written.
            Ok(crate::storage::InboundMergeOutcome::Dropped { .. }) => {
                counters.merge_barrier_dropped += 1;
            }
            Ok(crate::storage::InboundMergeOutcome::Applied(applied_id)) => {
                guard_probe.disarm();
                if let Some(snap) = crate::swarm_guard::global_guard()
                    .record_write(&to_insert.namespace, guard_tokens)
                {
                    crate::swarm_guard::emit_trip_audit_pg(&snap);
                }
                counters.applied += 1;
                // #10646 G-05 — ensure an existing local `open` row merged
                // against a tainted inbound descendant is also stamped
                // contaminated (ON CONFLICT keeps old lifecycle for wire taint).
                if let Some(root) = inbound_taint_root.as_deref()
                    && let Err(e) = env
                        .app
                        .store
                        .inbound_taint_op(
                            crate::federation::inbound_taint::InboundTaintOp::StampContaminated {
                                memory_id: &applied_id,
                                contaminated_from: root,
                            },
                        )
                        .await
                {
                    const M_SPM_06: &str =
                        "sync_push (postgres): post-apply ancestor taint stamp failed";
                    tracing::warn!(target: crate::federation::inbound_taint::TRACE_TARGET, memory_id = %applied_id, contaminated_from = %root, error = %e, "{M_SPM_06}");
                }
                // v1.0.0 R19/A3 (#1948) — route-OUT dequarantine-on-attest
                // (postgres twin). `PostgresStore::merge_inbound` reads the
                // existing row via a RAW `SELECT ... WHERE id = $1` (no lifecycle
                // filter), so a quarantined / contaminated row IS field-merged via
                // `crate::models::merge_memory`, whose R2.1 predicate keeps the
                // LOCAL overlay and whose metadata merge keeps the local
                // contamination marker — the sqlite funnel now does the same
                // (R2.2 `get_any`, #3905 closed). The dequarantine below clears a
                // prior quarantine EXPLICITLY on attest (never a contaminated row).
                // #3901 — sqlite parity via the SAME shared gate: only when the
                // row written IS the inbound row. `merge_inbound`'s title-slot
                // path returns a DIFFERENT local row's id on an inbound id that
                // is absent locally; the attestation never covered that row.
                if let Some(target) =
                    crate::handlers::federation_receive::attest_dequarantine_target(
                        &to_insert,
                        &applied_id,
                    )
                    // #4208 — released only when the stored row IS the verified
                    // signed unit (a verified inbound that lost the merge leaves
                    // never-attested content behind); read + release under one
                    // row lock.
                    && let Err(e) = env.app.store.dequarantine_verified(target, &to_insert).await
                {
                    // The merge is committed; the row simply stays
                    // quarantined (fail closed) — surface it, never swallow.
                    const M_SPM_07: &str = "sync_push (postgres): route-OUT dequarantine-on-attest failed; row stays quarantined (#1948/#3901)";
                    tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %target, error = %e, "{M_SPM_07}");
                }
                // #3631 — wake the local recipient when this apply delivered
                // an inbox message it has not seen (postgres twin).
                crate::federation::applied_wake::fire_store(
                    env.app.store.as_ref(),
                    env.inbox_wake_ctx,
                    inbox_wake_pre,
                    &to_insert,
                    &applied_id,
                )
                .await;
                // v0.7.0 Wave-3 Continuation 5 (S18+S79 federation
                // semantic recall) — the postgres `embedding` column
                // must land populated or peer-side semantic recall
                // surfaces empty. #1566 / #1579 B1: prefer the
                // sender's shipped vector (dim-matching → one UPDATE,
                // no embed at all); otherwise defer the local embed
                // to the background task spawned before the response.
                // #1584 (SEC) — finite + L2-norm validation of the
                // shipped vector before it lands (dim gate alone lets a
                // NaN/non-normalized vector poison cosine ranking).
                // `None` (or dim mismatch) defers a local re-embed.
                let clean_shipped = shipped_by_id.get(mem.id.as_str()).and_then(|se| {
                    // #1566 / #1579 B1 — dim gate: store a shipped vector
                    // directly only when its dimensionality matches the local
                    // embedder AND the sender's claimed dim matches the payload.
                    if receiver_dim != Some(se.dim) || se.vector.len() != se.dim {
                        return None;
                    }
                    // #2168 (SEC, data-integrity) — vector-space fingerprint
                    // gate (cross-backend twin of the sqlite funnel). A
                    // same-dimension vector produced by a DIFFERENT embedding
                    // model (or the same model under a different prefix scheme)
                    // lives in a different coordinate space: stored verbatim it
                    // would silently poison this node's cosine recall. Compare
                    // the shipped fingerprint against the receiver's configured
                    // embedder fingerprint; a mismatch falls through to the
                    // EXISTING deferred local re-embed so the row still lands
                    // (CRDT-safe) and is re-embedded under the LOCAL model. CORE
                    // INVARIANT: a foreign-fingerprint vector NEVER enters the
                    // local space — worst case the row is re-embed-pending,
                    // never poisoned. Degrade, never corrupt.
                    let shipped_fp = crate::embeddings::embedding_space_fingerprint(&se.model);
                    if receiver_fp.as_deref() != Some(shipped_fp.as_str()) {
                        const M_SPM_08: &str = "sync_push (postgres): refusing foreign-embedding-model shipped vector (#2168) — deferring local re-embed under the local model";
                        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %applied_id, peer_id = %env.body.sender_agent_id, shipped_fingerprint = %shipped_fp, local_fingerprint = %receiver_fp.as_deref().unwrap_or("<none>"), "{M_SPM_08}");
                        return None;
                    }
                    // #1584 (SEC) — finite + L2-norm the accepted
                    // (matching-space) vector before it is stored.
                    crate::federation::sanitize_shipped_vector(&se.vector)
                        .map(|v| (v, se.model.clone()))
                });
                match clean_shipped {
                    Some((vector, model)) => {
                        // #2167 §2-EXC — SHIPPED vector stamps the sender's
                        // CLAIMED space (`mint(se.model)`); recall excludes it
                        // unless it equals the active space (degraded-not-wrong).
                        let claimed_space = crate::embeddings::embedding_space_fingerprint(&model);
                        if let Err(e) = env
                            .app
                            .store
                            .update_embedding(env.ctx, &applied_id, Some(&vector), &claimed_space)
                            .await
                        {
                            const M_SPM_EMB_A: &str =
                                "sync_push (postgres): storing shipped embedding failed for";
                            const M_SPM_EMB_B: &str = "— deferring local embed";
                            let (a, m, b) = (M_SPM_EMB_A, model, M_SPM_EMB_B);
                            let id = &applied_id;
                            tracing::warn!("{a} {id} (model {m}): {e} {b}");
                            counters.deferred_embed.push((
                                applied_id.clone(),
                                crate::embeddings::embedding_document(&mem.title, &mem.content),
                            ));
                        }
                    }
                    None => counters.deferred_embed.push((
                        applied_id.clone(),
                        crate::embeddings::embedding_document(&mem.title, &mem.content),
                    )),
                }
                // F2 audit-chain emit: every accepted federation push
                // chains through the same audit log as a local Store.
                // Phase-9 wiring — file-based audit module is backend-
                // blind so this works for postgres-backed daemons.
                if crate::audit::is_enabled() {
                    let owner = mem
                        .metadata
                        .get("agent_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or(&env.body.sender_agent_id);
                    crate::audit::emit(
                        crate::audit::EventBuilder::new(
                            crate::audit::AuditAction::Store,
                            crate::audit::actor(owner, "federation_push", None),
                            crate::audit::target_memory(
                                mem.id.clone(),
                                mem.namespace.clone(),
                                Some(mem.title.clone()),
                                Some(mem.tier.as_str().to_string()),
                                None,
                            ),
                        )
                        .outcome(crate::audit::AuditOutcome::Allow),
                    );
                }
            }
            Err(e) => {
                // Refund the quota we charged so a downstream write
                // failure doesn't leak counters (saturating; safe).
                {
                    let conn = env.app.db.lock().await;
                    // #1156 — refund on the same `(agent_id,
                    // namespace)` row check_and_record_storage_only
                    // incremented (#1544 — storage-bytes only; the daily
                    // write-count is never charged on receive).
                    if let Err(re) = crate::quotas::refund_storage_only(
                        &conn.0,
                        &attribute_agent,
                        &mem.namespace,
                        bytes_estimate,
                    ) {
                        tracing::warn!(
                            agent_id = %attribute_agent,
                            namespace = %mem.namespace,
                            delta = bytes_estimate,
                            error = %re,
                            "#9617: quota storage refund failed on sync_push apply_remote_memory error"
                        );
                    }
                }
                tracing::warn!("sync_push: apply_remote_memory failed for {}: {e}", mem.id);
                counters.skipped += 1;
            }
        }
    }

    // v0.7.0 S6-M2 — quota refusal short-circuit (postgres path).
    if let Some(q) = counters.first_quota_refusal.take() {
        // #1566 / #1579 B1 — rows applied before the refusal are
        // committed; their deferred embeds still run (sqlite-twin
        // parity) instead of waiting for the backfill sweep.
        spawn_deferred_embedding_refresh_via_store(
            env.app,
            env.ctx,
            std::mem::take(&mut counters.deferred_embed),
        );
        let reset_at = next_utc_midnight();
        return Some((
            StatusCode::TOO_MANY_REQUESTS,
            [
                ("x-quota-reset-at", reset_at.as_str()),
                ("x-quota-limit", q.limit.as_str()),
            ],
            Json(json!({
                "error": "QUOTA_EXCEEDED",
                "limit": q.limit.as_str(),
                "current": q.current,
                "max": q.max,
                "agent_id": q.agent_id,
                "applied_before_refusal": counters.applied,
                (crate::handlers::MERGE_BARRIER_DROPPED_FIELD): counters.merge_barrier_dropped,
                (crate::handlers::QUOTA_REFUSED_FIELD): counters.quota_refused,
                (crate::handlers::ATTESTATION_REJECTIONS_FIELD): crate::handlers::federation_receive::rejections_in_wire_order(&counters.attestation_rejections),
                "reset_at": reset_at,
            })),
        )
            .into_response());
    }
    None
}
