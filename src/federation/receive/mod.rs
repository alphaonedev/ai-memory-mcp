// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Post-partition catchup poller: `spawn_catchup_loop`, `catchup_once`,
//! `urlencoding_encode`.

mod helpers;
#[cfg(not(feature = "sal"))]
mod legacy;
#[cfg(feature = "sal")]
mod sal;
// (receive/tests.rs relocated to tests/it_sqlite_federation/federation_receive_tests.rs.)

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod helpers_for_test;

#[cfg(feature = "sal")]
use std::sync::Arc;
use std::time::Duration;

use crate::federation::config::FederationConfig;
use helpers::{fetch_catchup_envelope, log_catchup_pull_ok, sign_catchup_get, sync_since_url};
#[cfg(not(feature = "sal"))]
use legacy::catchup_once_legacy;
#[cfg(all(not(test), feature = "sal"))]
use sal::catchup_once_with_store;
#[cfg(all(test, feature = "sal"))]
pub(crate) use sal::catchup_once_with_store;

pub use helpers::catchup_row_valid;
#[cfg(test)]
pub(crate) use helpers::urlencoding_encode;

/// v0.6.0.1 (#320) — post-partition catchup poller.
///
/// Previously a node rejoining the mesh after SIGSTOP / network blip / restart
/// would only receive NEW writes that arrived AFTER resume; anything the
/// other peers wrote during the outage stayed on those peers. r14 scenario-14
/// observed this as node-3 seeing 2/20 writes post-SIGCONT.
///
/// This loop periodically calls `GET /api/v1/sync/since?peer=<local>` against
/// each configured peer, applying returned memories via `insert_if_newer`.
/// The `since` value is the receiver-side vector clock entry for that peer,
/// so we never re-pull already-applied rows. First catchup after a restart
/// runs with `since=None`, pulling a capped snapshot (limit=500).
///
/// Interval is operator-tunable via `--catchup-interval-secs`. 0 disables.
/// The loop is a best-effort background task: errors are logged but never
/// propagated. In the happy path a partitioned node converges within one
/// interval after resume.
///
/// This is deliberately NOT a substitute for the synchronous quorum-write
/// path — it's a safety net for the tail. Normal writes still fan out via
/// `broadcast_store_quorum`; catchup only fires for rows that DIDN'T land
/// during the original write deadline.
pub fn spawn_catchup_loop(
    config: FederationConfig,
    db: crate::federation::db_handle::Db,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    // Pre-existing no-sal build break (caught by the #625 port subagent
    // 2026-05-11): the historical bootstrap path forwarded through
    // `spawn_catchup_loop_with_store`, which is `#[cfg(feature = "sal")]`
    // only. With `sal` off the call site is unresolved. Inline the
    // tokio::spawn loop here so the sqlite-only build compiles. Under
    // `sal` we still route through the store-aware variant so
    // postgres-backed daemons keep the M3 routing fix.
    #[cfg(feature = "sal")]
    {
        spawn_catchup_loop_with_store(config, db, None, interval)
    }
    #[cfg(not(feature = "sal"))]
    {
        // #3654 — publish the cadence so a stalled worker is alertable; the
        // guard lives in the task, so the series dies with the loop.
        let cadence = crate::federation::freshness::publish_catchup_interval(interval);
        tokio::spawn(async move {
            let _cadence = cadence;
            tokio::time::sleep(Duration::from_secs(5)).await;
            loop {
                let _ = catchup_once(&config, &db).await;
                tokio::time::sleep(interval).await;
            }
        })
    }
}

/// v0.7.0 M3 — same as [`spawn_catchup_loop`] but accepts an optional
/// SAL-trait store handle. When `store` is `Some`, applied memories are
/// written through `store.apply_remote_memory` (which routes through the
/// active backend — postgres on `--store-url postgres://` deployments,
/// sqlite otherwise). When `None`, the legacy `db::insert_if_newer` path
/// over the shared rusqlite connection is preserved verbatim.
///
/// The split exists so the bootstrap can keep the historical
/// `spawn_catchup_loop` signature (used by tests) intact while
/// postgres-backed daemons get the routing fix.
#[cfg(feature = "sal")]
pub fn spawn_catchup_loop_with_store(
    config: FederationConfig,
    db: crate::federation::db_handle::Db,
    store: Option<Arc<dyn crate::store::MemoryStore>>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    // #3654 — publish the cadence so a stalled worker is alertable; the
    // guard lives in the task, so the series dies with the loop.
    let cadence = crate::federation::freshness::publish_catchup_interval(interval);
    tokio::spawn(async move {
        let _cadence = cadence;
        // Small upfront delay so the first catchup doesn't fire before the
        // HTTP server has bound — avoids spurious "connection refused" on
        // node-1 during rolling start of a fresh cluster.
        tokio::time::sleep(Duration::from_secs(5)).await;
        loop {
            let _ = catchup_once_with_store(&config, &db, store.as_ref()).await;
            tokio::time::sleep(interval).await;
        }
    })
}

/// Legacy two-arg wrapper preserved so existing tests + non-SAL builds
/// keep dispatching through the sqlite path. Postgres-backed daemons
/// should invoke [`catchup_once_with_store`] directly via
/// [`spawn_catchup_loop_with_store`].
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn catchup_once(
    config: &FederationConfig,
    db: &crate::federation::db_handle::Db,
) -> Vec<(String, crate::federation::pull_cursor::PullOutcome)> {
    #[cfg(feature = "sal")]
    {
        catchup_once_with_store(config, db, None).await
    }
    #[cfg(not(feature = "sal"))]
    {
        catchup_once_legacy(config, db).await
    }
}

/// #8743 — integration-test driver: one catch-up pass over every configured
/// peer through the production loop (SAL `None` / legacy sqlite path),
/// returning each peer's [`crate::federation::pull_cursor::PullOutcome`].
#[doc(hidden)]
pub async fn catchup_pass_for_tests(
    config: &FederationConfig,
    db: &crate::federation::db_handle::Db,
) -> Vec<(String, crate::federation::pull_cursor::PullOutcome)> {
    catchup_once(config, db).await
}

/// #8743 — integration-test driver: one catch-up pass through the SAL store
/// branch (`apply_remote_memory`, sqlite or postgres).
#[cfg(feature = "sal")]
#[doc(hidden)]
pub async fn catchup_pass_with_store_for_tests(
    config: &FederationConfig,
    db: &crate::federation::db_handle::Db,
    store: &Arc<dyn crate::store::MemoryStore>,
) -> Vec<(String, crate::federation::pull_cursor::PullOutcome)> {
    catchup_once_with_store(config, db, Some(store)).await
}

/// v0.7.0 Track D #935 — minimal test-driver helper for the
/// catchup GET path. Used by `tests/federation_catchup_api_key.rs`
/// to assert the outbound request headers without bringing the
/// full sqlite `Db` / `MemoryStore` plumbing into the test scope.
///
/// The helper fires ONE GET against the configured peer's
/// `/api/v1/sync/since` endpoint using the exact same header set
/// `catchup_once_with_store` does (including the #935 `x-api-key`
/// forward when `config.api_key.is_some()`), then logs the
/// canonical `catchup: pull: <peer-id> ok` line on success so
/// regression coverage can pin the wire-level wording.
///
/// This is a no-side-effect probe: no memories are applied, no
/// sync-state is advanced. Production code MUST continue to call
/// `spawn_catchup_loop_with_store` (SAL) or `spawn_catchup_loop`
/// (sqlite-only) — this helper is `#[cfg(any(test, ...))]`-gated
/// for the integration test only.
#[doc(hidden)]
pub async fn catchup_once_for_tests(config: &FederationConfig) {
    let local_id = config.sender_agent_id.clone();
    for peer in &config.peers {
        let base = peer
            .sync_push_url
            .trim_end_matches(crate::federation::wire_consts::SYNC_PUSH)
            .to_string();
        let url = sync_since_url(&base, &local_id, None, None);

        let mut req = config
            .client
            .get(&url)
            .header(crate::HEADER_AGENT_ID, local_id.as_str())
            .header(
                crate::federation::peer_attestation::PEER_ID_HEADER,
                local_id.as_str(),
            );
        if let Some(ref key) = config.api_key {
            req = req.header(crate::HEADER_API_KEY, key);
        }
        // #2290 — sign the catch-up GET so enrolled peers accept it under
        // the default AI_MEMORY_FED_REQUIRE_SIG=1 posture (see fn docs).
        req = sign_catchup_get(req, config.signing_key.as_deref(), &url);
        // #3654 — one classifier for all three pullers; every malformed answer
        // records exactly one pull failure before this `continue`.
        let Some((_body, memories)) = fetch_catchup_envelope(&peer.id, req).await else {
            continue;
        };
        log_catchup_pull_ok(&peer.id, memories.len());
    }
}
