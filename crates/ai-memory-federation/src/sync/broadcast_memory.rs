// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum-broadcast fan-out for memory lifecycle mutations: store (with
//! optional shipped embedding), delete / delete-batch, archive, and restore.

use std::collections::HashMap;
use std::time::Instant;

use super::transport::{execute_quorum_fanout, single_key_dlq_entries};
use crate::config_fed::FederationConfig;
use crate::models::{Memory, field_names};
use crate::replication::{AckTracker, QuorumError};

/// Fan out a just-committed memory to every configured peer.
pub async fn broadcast_store_quorum(
    config: &FederationConfig,
    mem: &Memory,
) -> Result<AckTracker, QuorumError> {
    broadcast_store_quorum_with_embedding(config, mem, None).await
}

/// #1566 / #1579 B1 — [`broadcast_store_quorum`] variant that ships the
/// source-side embedding vector alongside the memory row.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped.
pub async fn broadcast_store_quorum_with_embedding(
    config: &FederationConfig,
    mem: &Memory,
    shipped: Option<&crate::embedding::ShippedEmbedding>,
) -> Result<AckTracker, QuorumError> {
    tracing::info!(target: crate::constants::SYNC_TRACE_TARGET, memory_id = %mem.id, namespace = %mem.namespace, peer_count = config.peers.len(), quorum_w = config.policy.w, "federation::broadcast: store {} -> {} peer(s) (quorum W={})", mem.id, config.peers.len(), config.policy.w);
    if crate::peer_reputation::skip_private_push_enabled()
        && crate::peer_reputation::is_private_scope(mem)
    {
        const M_BCM_02: &str =
            "federation::broadcast: skipping outbound push of scope=private memory (#9099)";
        tracing::info!(target: crate::constants::SYNC_TRACE_TARGET, memory_id = %mem.id, namespace = %mem.namespace, "{M_BCM_02}");
        let mut tracker = AckTracker::new(config.policy.clone(), Instant::now());
        tracker.record_local();
        return Ok(tracker);
    }

    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [mem],
        "dry_run": false,
    });
    if let Some(se) = shipped {
        body[field_names::EMBEDDINGS] = serde_json::json!([se]);
    }

    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "store");
    let dlq_entries = single_key_dlq_entries(&plan, &mem.id);
    let tracker = execute_quorum_fanout(
        config,
        &plan,
        &mem.id,
        Some(&mem.id),
        dlq_entries,
        "store",
        true,
    )
    .await?;

    if tracker.finalise(Instant::now()).is_ok() {
        let acked = tracker.acked_peer_ids();
        let mut missing: Vec<String> = plan
            .admitted()
            .map(|(p, _)| p)
            .filter(|p| !acked.contains(&p.id))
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

    Ok(tracker)
}

/// Fan out a tombstone for `id` to every configured peer via `deletions: [id]`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped.
pub async fn broadcast_delete_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    delete_quorum(config, std::slice::from_ref(&id), namespaces, Some(id)).await
}

/// Detail of the `LocalWriteFailed` a batched delete returns when the caller
/// hands it more ids than one `sync_push` body may carry.
pub const DELETE_BATCH_TOO_LARGE: &str = "DELETE_BATCH_TOO_LARGE";

fn deletion_body(config: &FederationConfig, ids: &[&str]) -> serde_json::Value {
    serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "deletions": ids,
        "dry_run": false,
    })
}

/// #8741 (F4) — fan out up to [`crate::models::config_defaults::MAX_BULK_SIZE`]
/// tombstones in one `sync_push.deletions` body per peer.
///
/// # Errors
///
/// Returns `LocalWriteFailed` naming [`DELETE_BATCH_TOO_LARGE`] for an
/// oversized chunk.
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

async fn delete_quorum(
    config: &FederationConfig,
    ids: &[&str],
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
    idempotency_key: Option<&str>,
) -> Result<AckTracker, QuorumError> {
    let Some(first_id) = ids.first().copied() else {
        let mut tracker = AckTracker::new(config.policy.clone(), Instant::now());
        tracker.record_local();
        return Ok(tracker);
    };
    let mut body = deletion_body(config, ids);
    namespaces.subset(ids.iter().copied()).annotate(&mut body);

    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "delete");
    let dlq_entries = if ids.len() == 1 {
        single_key_dlq_entries(&plan, first_id)
    } else {
        let mut by_peer: HashMap<String, Vec<(String, serde_json::Value)>> = HashMap::new();
        for one in ids {
            let mut one_body = deletion_body(config, std::slice::from_ref(one));
            namespaces.subset([*one]).annotate(&mut one_body);
            let rescoped = plan.rescoped(&one_body);
            for (peer, scoped) in rescoped.admitted() {
                by_peer
                    .entry(peer.id.clone())
                    .or_default()
                    .push(((*one).to_string(), scoped.stored().clone()));
            }
        }
        by_peer
    };

    execute_quorum_fanout(
        config,
        &plan,
        first_id,
        idempotency_key,
        dlq_entries,
        "delete",
        false,
    )
    .await
}

/// Fan out a just-archived memory id to every peer via `archives: [id]`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped.
pub async fn broadcast_archive_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "archives": [id],
        "dry_run": false,
    });
    namespaces.annotate(&mut body);

    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "archive");
    let dlq_entries = single_key_dlq_entries(&plan, &format!("archive:{id}"));
    execute_quorum_fanout(config, &plan, id, Some(id), dlq_entries, "archive", false).await
}

/// Fan out a just-restored memory id to every peer via `restores: [id]`.
///
/// # Errors
///
/// Returns `QuorumError::LocalWriteFailed` if the internal tracker Arc cannot
/// be unwrapped.
pub async fn broadcast_restore_quorum(
    config: &FederationConfig,
    id: &str,
    namespaces: &crate::outbound_scope::policy::ItemNamespaces,
) -> Result<AckTracker, QuorumError> {
    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "restores": [id],
        "dry_run": false,
    });
    namespaces.annotate(&mut body);

    let plan = crate::outbound_scope::dispatch::DispatchPlan::new(config, &body, "restore");
    let dlq_entries = single_key_dlq_entries(&plan, &format!("restore:{id}"));
    execute_quorum_fanout(config, &plan, id, Some(id), dlq_entries, "restore", false).await
}
