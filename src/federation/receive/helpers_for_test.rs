// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Test-support re-exports for `federation::receive::helpers` integration
//! tests (#10749 Phase 3C A13). Kept in its own file so
//! `federation/receive/mod.rs` stays under the QUAL-10 module size ceiling.

pub const MAX_SYNC_RESPONSE_BYTES: usize = crate::federation::capped_body::MAX_SYNC_RESPONSE_BYTES;
pub use super::helpers::catchup_row_valid;
pub use crate::federation::pull_cursor::PullCursorTracker;

pub fn catchup_memory_namespace_authorized(
    cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    required: bool,
    peer_id: &str,
    mem: &crate::models::Memory,
    existing_ns: Option<&str>,
) -> bool {
    super::helpers::catchup_memory_namespace_authorized(cfg, required, peer_id, mem, existing_ns)
}

pub fn catchup_probe_existing_ns_sqlite(
    conn: &rusqlite::Connection,
    memory_id: &str,
    needs: bool,
) -> anyhow::Result<Option<String>> {
    super::helpers::catchup_probe_existing_ns_sqlite(conn, memory_id, needs)
}

pub fn catchup_take_ns_probe<T, E: std::fmt::Display>(
    probe: Result<Option<T>, E>,
    peer_id: &str,
    memory_id: &str,
    tracker: &mut crate::federation::pull_cursor::PullCursorTracker,
    row_ts: &str,
) -> Option<Option<T>> {
    super::helpers::catchup_take_ns_probe(probe, peer_id, memory_id, tracker, row_ts)
}

pub fn log_catchup_sync_state_observe_failed(peer_id: &str, e: impl std::fmt::Display) {
    super::helpers::log_catchup_sync_state_observe_failed(peer_id, e);
}

pub async fn read_capped_sync_json_inner(
    resp: reqwest::Response,
    cap: usize,
) -> anyhow::Result<serde_json::Value> {
    super::helpers::read_capped_sync_json_inner(resp, cap).await
}

pub fn sync_since_url(
    base: &str,
    local_id: &str,
    since: Option<&str>,
    after_seq: Option<i64>,
) -> String {
    super::helpers::sync_since_url(base, local_id, since, after_seq)
}

pub fn catchup_admit_row(
    tracker: &mut crate::federation::pull_cursor::PullCursorTracker,
    raw: &serde_json::Value,
    peer_id: &str,
) -> Option<String> {
    super::helpers::catchup_admit_row(tracker, raw, peer_id)
}

pub fn catchup_page_limit(body: &serde_json::Value) -> usize {
    super::helpers::catchup_page_limit(body)
}

pub fn catchup_refuse(
    tracker: &mut crate::federation::pull_cursor::PullCursorTracker,
    raw: &serde_json::Value,
    peer_id: &str,
    row_ts: &str,
    reason: crate::federation::pull_cursor::RefusalReason,
) {
    super::helpers::catchup_refuse(tracker, raw, peer_id, row_ts, reason);
}

pub async fn fetch_catchup_envelope(
    peer_id: &str,
    req: reqwest::RequestBuilder,
) -> Option<(serde_json::Value, Vec<serde_json::Value>)> {
    super::helpers::fetch_catchup_envelope(peer_id, req).await
}

pub fn log_catchup_contact_stamp_failed(peer_id: &str, e: impl std::fmt::Display) {
    super::helpers::log_catchup_contact_stamp_failed(peer_id, e);
}

pub fn log_catchup_window(peer_id: &str, outcome: &crate::federation::pull_cursor::PullOutcome) {
    super::helpers::log_catchup_window(peer_id, outcome);
}

pub fn sign_catchup_get(
    req: reqwest::RequestBuilder,
    signing_key: Option<&ed25519_dalek::SigningKey>,
    url: &str,
) -> reqwest::RequestBuilder {
    super::helpers::sign_catchup_get(req, signing_key, url)
}
