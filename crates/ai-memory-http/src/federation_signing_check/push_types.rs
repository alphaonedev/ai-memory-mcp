// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared context, counters, and deferred embedding helper for postgres `/sync/push`.

use crate::federation::peer_attestation::PeerAttestationConfig;
use crate::handlers::federation_receive::{InboundAttestationRejection, SyncPushBody};
use crate::quotas::QuotaError;
use crate::store::{CallerContext, StoreError};

use crate::handlers::AppState;

/// #4024 - funnel label the postgres receive path passes to the shared
/// transition helpers (one spelling for the log lines they emit).
pub(super) const PG_FUNNEL_LABEL: &str = "sync_push(store)";

/// Loop-invariant inputs threaded through the postgres `/sync/push` apply stages.
pub(super) struct PushEnv<'a> {
    pub(super) app: &'a AppState,
    pub(super) body: &'a SyncPushBody,
    pub(super) ctx: &'a CallerContext,
    pub(super) probe_ctx: &'a CallerContext,
    pub(super) apply_ctx: &'a CallerContext,
    pub(super) inbox_wake_ctx: &'a CallerContext,
    pub(super) peer_header: Option<&'a str>,
    /// `#10830` (`STD2-NHI-P1-7`) — `Some(peer_id)` ONLY when the inbound
    /// `/sync/push` was cryptographically authenticated via `X-Memory-Sig` or
    /// mTLS cert-peer binding (anti-eclipse: violations are attributed ONLY to
    /// authenticated peers).
    pub(super) authenticated_peer: Option<&'a str>,
    pub(super) attest_cfg: &'a PeerAttestationConfig,
    pub(super) require_push_ns_scope: bool,
    pub(super) ns_scope_needs_existing: bool,
    pub(super) ns_gate_enabled: bool,
    pub(super) by_id_needs_stored: bool,
}

impl PushEnv<'_> {
    /// Resolve a live row's stored namespace via the unscoped scalar projection.
    pub(super) async fn stored_namespace(&self, id: &str) -> Result<Option<String>, StoreError> {
        self.app.store.namespace_by_id(self.probe_ctx, id).await
    }

    /// Resolve a row's stored namespace, falling back to the archived copy (#9147).
    pub(super) async fn live_or_archived_namespace(
        &self,
        id: &str,
    ) -> Result<Option<String>, StoreError> {
        if let Some(namespace) = self.stored_namespace(id).await? {
            return Ok(Some(namespace));
        }
        self.app
            .store
            .archived_namespace_by_id(self.probe_ctx, id)
            .await
    }

    /// Re-evaluate the shared by-id namespace verdict on a row-locked stored namespace (#4447).
    pub(super) fn by_id_verdict(&self, lane: &str, id: &str, stored: &str) -> bool {
        crate::federation::receive_auth::inbound_by_id_namespace_authorized(
            lane,
            id,
            self.by_id_needs_stored.then_some(stored),
            self.attest_cfg,
            self.peer_header,
            self.require_push_ns_scope,
        )
    }
}

/// Mutable tallies accumulated across all `/sync/push` subcollection stages.
#[derive(Default)]
pub(super) struct PushCounters {
    pub(super) applied: usize,
    pub(super) merge_barrier_dropped: usize,
    pub(super) noop: usize,
    pub(super) skipped: usize,
    pub(super) attestation_rejections: Vec<(usize, InboundAttestationRejection)>,
    pub(super) deleted: usize,
    pub(super) links_applied: usize,
    pub(super) signals_applied: usize,
    pub(super) action_transitions_applied: usize,
    pub(super) pendings_applied: usize,
    pub(super) pending_decisions_applied: usize,
    pub(super) checkpoints_applied: usize,
    pub(super) checkpoints_conflicted: usize,
    pub(super) lineage_records_applied: usize,
    pub(super) lineage_records_noop: usize,
    pub(super) lineage_records_rejected: usize,
    pub(super) archived: usize,
    pub(super) restored: usize,
    pub(super) namespace_meta_applied: usize,
    pub(super) namespace_meta_cleared: usize,
    pub(super) namespace_meta_refused: usize,
    pub(super) latest_seen: Option<String>,
    pub(super) quota_refused: usize,
    pub(super) first_quota_refusal: Option<QuotaError>,
    pub(super) deferred_embed: Vec<(String, String)>,
}

/// `#10830` (`NHI-P1-6`) — apply sorted `lineage_records[]` via SAL on Postgres,
/// returning any `DeferredUnregistered` records so the caller can retry them
/// once `memories[]` has landed.
pub(super) async fn apply_lineage_records<'a>(
    env: &PushEnv<'_>,
    records: &[&'a crate::identity::lineage::WireLineageRecord],
    counters: &mut PushCounters,
    collect_deferred: bool,
) -> Vec<&'a crate::identity::lineage::WireLineageRecord> {
    let mut deferred = Vec::new();
    for rec in records {
        if env.body.dry_run {
            counters.lineage_records_noop += 1;
            continue;
        }
        match env
            .app
            .store
            .apply_inbound_lineage_record(env.apply_ctx, rec)
            .await
        {
            Ok(crate::identity::lineage::InboundLineageOutcome::Applied) => {
                counters.lineage_records_applied += 1;
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Noop) => {
                counters.lineage_records_noop += 1;
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::DeferredUnregistered) => {
                if collect_deferred {
                    deferred.push(*rec);
                } else {
                    counters.lineage_records_noop += 1;
                }
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Rejected(reason)) => {
                if let Some(peer) = env.authenticated_peer {
                    crate::federation::peer_reputation::global_peer_reputation().record_violation(
                        peer,
                        crate::federation::peer_reputation::ViolationKind::ForgedSignature,
                    );
                }
                tracing::warn!(agent_id = %rec.agent_id, epoch = rec.epoch, reason = %reason, "sync_push (postgres): rejected inbound lineage record");
                counters.lineage_records_rejected += 1;
                counters.skipped += 1;
            }
            Err(e) => {
                tracing::warn!(agent_id = %rec.agent_id, epoch = rec.epoch, error = %e, "sync_push (postgres): lineage apply error");
                counters.lineage_records_rejected += 1;
                counters.skipped += 1;
            }
        }
    }
    deferred
}

/// #1566 / #1579 B1 — deferred receive-side embedding refresh for the
/// SAL-routed (postgres) receive path. Trait twin of
/// `federation_receive::spawn_deferred_embedding_refresh`: the embed
/// runs on the blocking pool OFF the request path and the vector lands
/// via `MemoryStore::update_embedding`. Errors are logged and the row
/// is left for the periodic PG embed backfill sweep (#1579 A4) — same
/// best-effort posture as the pre-#1566 inline embed, minus the
/// quorum-window coupling. No-op when `rows` is empty or the receiver
/// runs keyword-only (no embedder).
pub(super) fn spawn_deferred_embedding_refresh_via_store(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    rows: Vec<(String, String)>,
) {
    if rows.is_empty() || app.embedder.as_ref().as_ref().is_none() {
        return;
    }
    let store = app.store.clone();
    let embedder = app.embedder.clone();
    let ctx = ctx.clone();
    let cancel = app.runtime.shutdown_token.clone();
    let _handle = app.runtime.background_tasks.spawn(async move {
        for (id, text) in rows {
            if cancel.is_cancelled() {
                break;
            }
            let emb = embedder.clone();
            let embed_res =
                tokio::task::spawn_blocking(move || emb.as_ref().as_ref().map(|e| e.embed(&text)))
                    .await;
            let vec = match embed_res {
                Ok(Some(Ok(v))) => v,
                Ok(Some(Err(e))) => {
                    tracing::warn!("sync_push (postgres): deferred embed failed for {id}: {e}");
                    continue;
                }
                // Embedder vanished (impossible — checked above and the
                // Arc is immutable) — nothing left to do for any row.
                Ok(None) => return,
                Err(e) => {
                    tracing::warn!("sync_push (postgres): deferred embed join error for {id}: {e}");
                    continue;
                }
            };
            // #2167 — LOCAL re-embed lands in the receiver's ACTIVE space.
            let space = match embedder.as_ref().as_ref() {
                Some(e) => e.space_fingerprint(),
                None => return,
            };
            if let Err(e) = store.update_embedding(&ctx, &id, Some(&vec), &space).await {
                tracing::warn!(
                    "sync_push (postgres): deferred update_embedding failed for {id}: {e}"
                );
            }
        }
    });
}
