//! #9996 — the sync-daemon push lane, split out of `daemon_runtime.rs`
//! (QUAL-10) when it gained the sender-side outbound scope.
//!
//! One push window per cycle: the local rows updated since the peer's push
//! cursor, cut to the peer's [`PeerOutboundScope`] before they reach the wire.
//!
//! ## Cursor rules (vote V2-9996 C-7)
//!
//! - A [`PeerOutboundScope::Deny`] peer keeps its cursor, so granting a scope
//!   later sends the history written while it was denied.
//! - A window with nothing in scope advances the cursor, so a narrowed peer
//!   never stalls on rows that are not its own.
//! - Every non-[`PeerOutboundScope::Deny`] peer (any `Namespaces(_)` scope,
//!   including explicit all-namespaces `["**"]`) is re-scanned from the start
//!   of history once per sync-daemon process (#10026 F2): the scope is read at
//!   start, so any widening on restart — including narrowed -> `["**"]` — sends
//!   the rows the old cut left out. The receiver applies `insert_if_newer`, so
//!   the rows it already holds are no-ops. The re-scan walks one window per
//!   cycle and ends at the stored cursor, where the normal lane takes over.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use anyhow::Result;

use super::outbound_scope::{self, OutboundRefusal, PeerOutboundScope};
use crate::db;
use crate::models::field_names;

/// The lane name the sync-daemon push reports outbound refusals under.
pub const SYNC_DAEMON_PUSH_LANE: &str = "sync_daemon_push";

/// Per-process re-scan state of one `(db, agent, peer)` push cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Rescan {
    /// Re-scanning; the next window starts after this timestamp (`None`:
    /// the start of history).
    From(Option<String>),
    /// The re-scan reached the stored cursor; the normal lane runs.
    Done,
}

/// The re-scan table. One entry per peer of a running sync daemon, so it is
/// bounded by the configured peer list.
static RESCAN: Mutex<BTreeMap<String, Rescan>> = Mutex::new(BTreeMap::new());

fn rescan_key(db_path: &Path, agent_id: &str, peer_key: &str) -> String {
    format!("{}\u{0}{agent_id}\u{0}{peer_key}", db_path.display())
}

/// The cursor this cycle reads from, and whether it is a re-scan window.
fn read_cursor(
    key: &str,
    scope: &PeerOutboundScope,
    stored: Option<String>,
) -> (Option<String>, bool) {
    // #10026 F2 — rescan once per process for every non-Deny scope (including
    // `["**"]`), so widening a previously narrowed scope to `["**"]` on restart
    // delivers the rows the earlier narrow cut skipped.
    let rescans = matches!(scope, PeerOutboundScope::Namespaces(_));
    let Some(stored_at) = stored.as_deref() else {
        return (stored, false);
    };
    if !rescans {
        return (stored, false);
    }
    let mut table = RESCAN.lock().unwrap_or_else(PoisonError::into_inner);
    let state = table
        .entry(key.to_string())
        .or_insert_with(|| Rescan::From(None))
        .clone();
    match state {
        Rescan::Done => (stored, false),
        Rescan::From(Some(at)) if at.as_str() >= stored_at => {
            table.insert(key.to_string(), Rescan::Done);
            (stored, false)
        }
        Rescan::From(from) => (from, true),
    }
}

/// Move the re-scan past a window that was read (and sent, or found to hold
/// nothing in scope). An empty window ends it.
fn advance_rescan(key: &str, latest: Option<&str>) {
    let mut table = RESCAN.lock().unwrap_or_else(PoisonError::into_inner);
    let next = latest.map_or(Rescan::Done, |at| Rescan::From(Some(at.to_string())));
    table.insert(key.to_string(), next);
}

/// #9600 — in-process composite `(updated_at, id)` tie-group continuation
/// cursor for a full push page cut mid-tie-group. Durable `sync_state.last_pushed_at`
/// only advances to timestamps proven completely drained (strictly below a
/// truncated boundary, or the final timestamp of a short page), so a restart
/// replays the boundary tie group idempotently while steady-state cycles drain
/// tie groups larger than `batch_size` without skipping rows.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TieCursor {
    updated_at: String,
    after_id: String,
}

/// Active boundary tie-group cursors keyed by `(rescan_key, lane)`. Bounded by
/// at most two entries per configured peer (normal + rescan).
static TIE_CURSORS: Mutex<BTreeMap<String, TieCursor>> = Mutex::new(BTreeMap::new());

fn tie_cursor_key(key: &str, rescanning: bool) -> String {
    if rescanning {
        format!("{key}\u{0}rescan")
    } else {
        key.to_string()
    }
}

fn read_tie_cursor(cursor_key: &str) -> Option<TieCursor> {
    let table = TIE_CURSORS.lock().unwrap_or_else(PoisonError::into_inner);
    table.get(cursor_key).cloned()
}

fn write_tie_cursor(cursor_key: &str, next: Option<TieCursor>) {
    let mut table = TIE_CURSORS.lock().unwrap_or_else(PoisonError::into_inner);
    match next {
        Some(cursor) => {
            table.insert(cursor_key.to_string(), cursor);
        }
        None => {
            table.remove(cursor_key);
        }
    }
}

/// #9600 — compute the tie-safe durable watermark advance and the next
/// in-memory `(updated_at, id)` tie cursor for a non-empty push page.
fn compute_page_advance(
    outgoing: &[crate::models::Memory],
    raw_count: usize,
    batch_size: usize,
    active_tie: Option<&TieCursor>,
) -> (Option<String>, Option<TieCursor>) {
    let Some(last) = outgoing.last() else {
        return (None, active_tie.cloned());
    };
    if raw_count < batch_size {
        // Short page: SQL LIMIT did not truncate a boundary tie group, so
        // every row up through `last.updated_at` is included.
        return (Some(last.updated_at.clone()), None);
    }
    // Full page: may have cut mid-tie-group at `last.updated_at`. Durable
    // watermark advances only to a timestamp strictly older than the boundary;
    // the composite cursor resumes within `last.updated_at` after `last.id`.
    let older_ts = outgoing
        .iter()
        .rev()
        .find(|m| m.updated_at != last.updated_at)
        .map(|m| m.updated_at.clone())
        .or_else(|| {
            active_tie
                .filter(|tc| tc.updated_at < last.updated_at)
                .map(|tc| tc.updated_at.clone())
        });
    let next_tie = Some(TieCursor {
        updated_at: last.updated_at.clone(),
        after_id: last.id.clone(),
    });
    (older_ts, next_tie)
}

fn commit_page_advance(
    db_path: &Path,
    local_agent_id: &str,
    peer_key: &str,
    rescan_key: &str,
    cursor_key: &str,
    rescanning: bool,
    stored: Option<&str>,
    safe_durable_ts: Option<&str>,
    next_tie: Option<TieCursor>,
) -> Result<()> {
    if let Some(at) = safe_durable_ts {
        if !rescanning || stored.is_none_or(|s| at >= s) {
            let conn = db::open(db_path)?;
            db::sync_state_record_push(&conn, local_agent_id, peer_key, at)?;
        }
        if rescanning {
            advance_rescan(rescan_key, Some(at));
        }
    }
    write_tie_cursor(cursor_key, next_tie);
    Ok(())
}

/// One push window to `peer_url`. Returns the number of memories sent; an
/// outbound refusal sends nothing and is `Ok(0)`.
///
/// # Errors
///
/// A database error, a transport failure or a non-2xx answer. The cursor
/// and the re-scan stay where they were, so the window is sent again.
#[allow(clippy::too_many_arguments)]
pub async fn push_window(
    client: &reqwest::Client,
    db_path: &Path,
    local_agent_id: &str,
    peer_url: &str,
    peer_key: &str,
    api_key: Option<&str>,
    batch_size: usize,
    scope: &PeerOutboundScope,
) -> Result<usize> {
    let key = rescan_key(db_path, local_agent_id, peer_key);
    let stored = {
        let conn = db::open(db_path)?;
        db::sync_state_last_pushed(&conn, local_agent_id, peer_key)
    };
    let (since, rescanning) = read_cursor(&key, scope, stored.clone());
    let cursor_key = tie_cursor_key(&key, rescanning);
    let active_tie = read_tie_cursor(&cursor_key);
    let (query_since, query_after_id) = match active_tie.as_ref() {
        Some(tc) => (Some(tc.updated_at.as_str()), Some(tc.after_id.as_str())),
        None => (since.as_deref(), None),
    };
    let (outgoing, raw_count, lineage_records) = {
        let conn = db::open(db_path)?;
        let (mems, raw) = db::memories_updated_since_cursor_counted(
            &conn,
            query_since,
            query_after_id,
            batch_size,
        )?;
        let lineage = db::read_lineage_since(&conn, query_since, batch_size).unwrap_or_default();
        (mems, raw, lineage)
    };
    if outgoing.is_empty() && lineage_records.is_empty() {
        if raw_count == 0 {
            if let Some(tc) = active_tie.as_ref() {
                // Active tie group is now proven completely drained (0 further
                // rows at/after `(tc.updated_at, tc.after_id)`).
                commit_page_advance(
                    db_path,
                    local_agent_id,
                    peer_key,
                    &key,
                    &cursor_key,
                    rescanning,
                    stored.as_deref(),
                    Some(tc.updated_at.as_str()),
                    None,
                )?;
            } else if rescanning {
                advance_rescan(&key, None);
            }
        }
        return Ok(0);
    }
    let (safe_durable_ts, next_tie) =
        compute_page_advance(&outgoing, raw_count, batch_size, active_tie.as_ref());

    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): local_agent_id,
        "sender_clock": { "entries": {} },
        "memories": outgoing,
        (crate::receive_auth::LANE_LINEAGE_RECORDS): lineage_records,
        "dry_run": false,
    });
    let peer_id = super::peer::stable_peer_id(peer_url);
    let scoped = match outbound_scope::admit_recorded(&peer_id, scope, &body) {
        Ok(scoped) => scoped,
        Err(refusal) => {
            outbound_scope::note_refusal_public(&peer_id, SYNC_DAEMON_PUSH_LANE, &refusal);
            if refusal == OutboundRefusal::NothingInScope {
                commit_page_advance(
                    db_path,
                    local_agent_id,
                    peer_key,
                    &key,
                    &cursor_key,
                    rescanning,
                    stored.as_deref(),
                    safe_durable_ts.as_deref(),
                    next_tie,
                )?;
            }
            tracing::info!(
                "sync-daemon: peer={peer_key} pushed=0 ({})",
                refusal.reason()
            );
            return Ok(0);
        }
    };
    // #2297 — serialise the body ONCE so the signature input matches the
    // wire bytes the receiver sees. Sending via `.body(bytes)` + explicit
    // content-type (rather than `.json(&body)`, which re-serialises)
    // guarantees the signed bytes are byte-identical to what the receiver's
    // `verify_signature_or_reject` reads — the same discipline the working
    // /sync/push client uses (`src/federation/sync.rs`).
    let body_bytes = serde_json::to_vec(scoped.body())?;
    // v0.7.0 #238 — attach `x-peer-id` so the receiver attests
    // body.sender_agent_id against our wire-level peer identity.
    let mut req = client
        // #10065 — the same trimmed URL + SYNC_PUSH_PATH the posture
        // binding key (`shared_source::BindingUrl`) is built from, so the
        // URL the boot line binds is the URL this request dials.
        .post(format!("{peer_url}{}", super::peer::SYNC_PUSH_PATH))
        .header(crate::HEADER_AGENT_ID, local_agent_id)
        .header(super::peer_attestation::PEER_ID_HEADER, local_agent_id)
        .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
        .body(body_bytes.clone());
    if let Some(key) = api_key {
        req = req.header(crate::HEADER_API_KEY, key);
    }
    // #2297 — sign the outbound /sync/push POST body with the daemon signing
    // key (loaded from local_agent_id's on-disk keypair) so an ENROLLED peer
    // accepts the push under the default AI_MEMORY_FED_REQUIRE_SIG=1 posture —
    // the receiver's verify_signature_or_reject gate otherwise refuses an
    // enrolled peer's unsigned POST with 401 x_memory_sig_missing. This is the
    // PUSH sibling of the #2290/#2296 pull-side signing: mirrors the working
    // /sync/push client (`src/federation/sync.rs`) — signs
    // `body_bytes || 0x00 || nonce` per the #922 nonce binding + attaches the
    // X-Memory-Sig / X-Memory-Nonce headers. Unsigned when no key is on disk
    // (preserves the permissive / unenrolled posture).
    let push_signing_key = crate::governance::audit::load_daemon_signing_key(local_agent_id)
        .ok()
        .flatten();
    if let Some(sk) = push_signing_key.as_ref() {
        let nonce = uuid::Uuid::new_v4().to_string();
        let sig_header = super::signing::sign_body_with_nonce_for_active_suite(
            sk,
            Some(local_agent_id),
            &body_bytes,
            &nonce,
        )?;
        req = req
            .header(super::signing::SIGNATURE_HEADER, sig_header)
            .header(super::signing::NONCE_HEADER, nonce);
    }
    let resp = req.send().await.map_err(|e| {
        anyhow::anyhow!(
            "sync-daemon: push {}",
            crate::url_display::network_failure(&e)
        )
    })?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("sync-daemon: push status {status}");
    }
    // #9600 — inspect the 2xx body with the shared non-ack classifier before
    // advancing the push watermark: a receiver that returned 200 with
    // `skipped > 0` or `unsupported_on_postgres > 0` did not apply the whole
    // page, and an unparseable or non-object 2xx body (V2-9996 C-2) is no
    // proof of application either — never advance `last_pushed_at` or
    // `TIE_CURSORS` on it.
    let resp_bytes =
        super::capped_body::read_body_capped(resp, super::capped_body::push_response_cap())
            .await
            .map_err(|e| anyhow::anyhow!("sync-daemon: push response body: {e}"))?;
    match serde_json::from_slice::<serde_json::Value>(&resp_bytes) {
        Ok(json_body) if json_body.is_object() => {
            if let Some(reason) = super::sync::ack::success_report_non_ack_reason(&json_body) {
                tracing::warn!(
                    peer = %peer_key,
                    %status,
                    %reason,
                    "sync-daemon: peer answered 2xx with non-ack report; holding push watermark (#9600)"
                );
                return Ok(0);
            }
        }
        Ok(_) | Err(_) => {
            tracing::warn!(
                peer = %peer_key,
                %status,
                body_len = resp_bytes.len(),
                "sync-daemon: peer answered 2xx with unparseable or non-object JSON body; holding push watermark (#9600)"
            );
            return Ok(0);
        }
    }
    let sent = scoped
        .body()
        .get("memories")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    commit_page_advance(
        db_path,
        local_agent_id,
        peer_key,
        &key,
        &cursor_key,
        rescanning,
        stored.as_deref(),
        safe_durable_ts.as_deref(),
        next_tie,
    )?;
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn narrowed() -> PeerOutboundScope {
        PeerOutboundScope::Namespaces(vec!["team/a/**".to_string()])
    }

    #[test]
    fn deny_keeps_stored_cursor_and_all_scope_rescans_once_9996() {
        let stored = Some("2026-01-02T00:00:00Z".to_string());
        assert_eq!(
            read_cursor("k-deny-9996", &PeerOutboundScope::Deny, stored.clone()),
            (stored.clone(), false)
        );
        // #10026 F2: a peer widened from a narrowed scope to `["**"]` rescans
        // from history once per sync-daemon process, then hands back to stored.
        let all_key = "k-all-widened-9996";
        assert_eq!(
            read_cursor(all_key, &PeerOutboundScope::all_explicit(), stored.clone()),
            (None, true)
        );
        advance_rescan(all_key, Some("2026-01-02T00:00:00Z"));
        assert_eq!(
            read_cursor(all_key, &PeerOutboundScope::all_explicit(), stored.clone()),
            (stored, false)
        );
    }

    #[test]
    fn narrowed_scope_rescans_from_history_then_hands_back_9996() {
        let key = "k-rescan-9996";
        let stored = Some("2026-01-03T00:00:00Z".to_string());
        assert_eq!(read_cursor(key, &narrowed(), stored.clone()), (None, true));
        advance_rescan(key, Some("2026-01-01T00:00:00Z"));
        assert_eq!(
            read_cursor(key, &narrowed(), stored.clone()),
            (Some("2026-01-01T00:00:00Z".to_string()), true)
        );
        advance_rescan(key, Some("2026-01-03T00:00:00Z"));
        assert_eq!(
            read_cursor(key, &narrowed(), stored.clone()),
            (stored.clone(), false)
        );
        assert_eq!(
            read_cursor(key, &narrowed(), stored.clone()),
            (stored, false)
        );
    }

    #[test]
    fn empty_rescan_window_ends_the_rescan_9996() {
        let key = "k-empty-9996";
        let stored = Some("2026-01-03T00:00:00Z".to_string());
        assert_eq!(read_cursor(key, &narrowed(), stored.clone()), (None, true));
        advance_rescan(key, None);
        assert_eq!(
            read_cursor(key, &narrowed(), stored.clone()),
            (stored, false)
        );
    }

    #[test]
    fn never_pushed_peer_reads_from_history_without_rescan_9996() {
        assert_eq!(
            read_cursor("k-fresh-9996", &narrowed(), None),
            (None, false)
        );
    }
}
