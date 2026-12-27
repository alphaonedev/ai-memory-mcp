// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`PERF/DIST-P2-2`) — bounded concurrent peer catch-up fanout and
//! per-peer multi-page drain extracted from `receive/sal.rs` to stay cleanly
//! under `qual_10_module_size_ceiling`.

use std::sync::Arc;

use super::sal::catchup_peer_one_page;
use crate::config_fed::FederationConfig;

/// `#10830` (`PERF/DIST-P2-2`) — maximum peers pulled concurrently in one
/// catchup tick so a slow or unreachable peer never stalls healthy peers.
pub const MAX_CONCURRENT_CATCHUP_PEERS: usize = 4;

/// `#10830` (`PERF/DIST-P2-2`) — maximum consecutive `/sync/since` pages
/// drained per peer within one catchup tick when pages are full and advancing.
pub const MAX_CATCHUP_PAGES_PER_TICK: usize = 10;

pub async fn catchup_once_with_store(
    config: &FederationConfig,
    db: &crate::db_handle::Db,
    store: Option<&Arc<dyn crate::store::MemoryStore>>,
) -> Vec<(String, crate::pull_cursor::PullOutcome)> {
    if config.peers.is_empty() {
        return Vec::new();
    }
    if config.peers.len() == 1 {
        let mut out = Vec::with_capacity(1);
        if let Some(res) = catchup_peer_multipage(config, &config.peers[0], db, store).await {
            out.push(res);
        }
        return out;
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CATCHUP_PEERS));
    let mut join_set = tokio::task::JoinSet::new();
    for (idx, peer) in config.peers.iter().cloned().enumerate() {
        let cfg = config.clone();
        let db_c = Arc::clone(db);
        let store_c = store.cloned();
        let sem_c = Arc::clone(&sem);
        join_set.spawn(async move {
            let Ok(_permit) = sem_c.acquire_owned().await else {
                return (idx, None);
            };
            let res = catchup_peer_multipage(&cfg, &peer, &db_c, store_c.as_ref()).await;
            (idx, res)
        });
    }
    let mut indexed: Vec<(usize, (String, crate::pull_cursor::PullOutcome))> =
        Vec::with_capacity(config.peers.len());
    while let Some(joined) = join_set.join_next().await {
        if let Ok((idx, Some(item))) = joined {
            indexed.push((idx, item));
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, item)| item).collect()
}

async fn catchup_peer_multipage(
    config: &FederationConfig,
    peer: &crate::PeerEndpoint,
    db: &crate::db_handle::Db,
    store: Option<&Arc<dyn crate::store::MemoryStore>>,
) -> Option<(String, crate::pull_cursor::PullOutcome)> {
    let local_id = config.sender_agent_id.clone();
    let mut aggregate: Option<crate::pull_cursor::PullOutcome> = None;
    for _page in 0..MAX_CATCHUP_PAGES_PER_TICK {
        let (prev_since, prev_seq) = {
            let lock = db.lock().await;
            let since = crate::db::sync_state_load(&lock.0, &local_id)
                .ok()
                .and_then(|clock| clock.entries.get(&peer.id).cloned());
            let seq = crate::pull_seq::load_cursor(&lock.0, &local_id, &peer.id);
            (since, seq)
        };
        let Some((outcome, fetched_count, page_limit)) = catchup_peer_one_page(
            config,
            peer,
            db,
            store,
            &local_id,
            prev_since.clone(),
            prev_seq.clone(),
        )
        .await
        else {
            break;
        };
        aggregate = Some(match aggregate {
            None => outcome.clone(),
            Some(mut prev) => {
                prev.returned = prev.returned.saturating_add(outcome.returned);
                prev.applied = prev.applied.saturating_add(outcome.applied);
                prev.deferred = prev.deferred.saturating_add(outcome.deferred);
                prev.future_skew = prev.future_skew.saturating_add(outcome.future_skew);
                prev.future_skew_applied = prev
                    .future_skew_applied
                    .saturating_add(outcome.future_skew_applied);
                prev.refused.extend(outcome.refused.iter().cloned());
                prev.held = prev.held || outcome.held;
                if outcome.advanced_to.is_some() {
                    prev.advanced_to = outcome.advanced_to.clone();
                }
                if outcome.advanced_seq.is_some() {
                    prev.advanced_seq = outcome.advanced_seq;
                }
                prev
            }
        });
        let page_full = page_limit > 0 && fetched_count >= page_limit;
        let advanced = outcome.advanced_to.is_some() || outcome.advanced_seq.is_some();
        if !page_full || !advanced || outcome.held || outcome.deferred > 0 {
            break;
        }
        let (after_since, after_seq) = {
            let lock = db.lock().await;
            let since = crate::db::sync_state_load(&lock.0, &local_id)
                .ok()
                .and_then(|clock| clock.entries.get(&peer.id).cloned());
            let seq = crate::pull_seq::load_cursor(&lock.0, &local_id, &peer.id);
            (since, seq)
        };
        if after_since == prev_since && after_seq.after_seq() == prev_seq.after_seq() {
            break;
        }
    }
    aggregate.map(|o| (peer.id.clone(), o))
}
