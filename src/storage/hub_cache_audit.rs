// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite wake-hub allowlist derivation and audit-spine publication,
//! lifted out of `crate::identity::hub_cache` so `identity` (L1) carries zero
//! upward dependency on `crate::storage` (L3).

use anyhow::Result;

use crate::identity::hub_authority;
use crate::identity::hub_cache::{entry, events, readable_prefixes_for};
use crate::models::wake_hub_allowlist::{ALLOWLIST_FILE_VERSION, AllowlistFile};

/// Export selected principals from SQLite. Revoked/unproven principals are
/// omitted, so a refresh removes their authority instead of keeping stale data.
///
/// # Errors
/// Propagates storage errors; an incomplete read never produces a cache.
pub fn derive_sqlite(conn: &rusqlite::Connection, agents: &[String]) -> Result<AllowlistFile> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let now = chrono::Utc::now().to_rfc3339();
    // #3505 — the proven read scope is derived from each agent's OWN ID, so
    // this export issues NO corpus-wide namespace scan: the refresher runs
    // every 30 s, and a `GROUP BY namespace` over `memories` on that cadence
    // is a cost that grows with the corpus for a result that does not.
    let mut entries = Vec::with_capacity(agents.len());
    for agent in agents {
        crate::validate::validate_agent_id_shape(agent)?;
        let history = crate::db::agent_pubkey_versions(conn, agent)?;
        crate::storage::select_agent_pubkey_version_at(&history, &now)?;
        if hub_authority::current_issuer(agent, &history, &now).is_err() {
            continue;
        }
        let revoked = crate::db::list_subkey_certs(conn, Some(agent))?
            .into_iter()
            .filter(|cert| cert.revoked)
            .map(|cert| URL_SAFE_NO_PAD.encode(cert.instance_key_id))
            .collect();
        let readable = readable_prefixes_for(agent);
        entries.push(entry(agent, &history, revoked, readable, &now)?);
    }
    Ok(AllowlistFile {
        version: ALLOWLIST_FILE_VERSION,
        refreshed_at: Some(now),
        agents: entries,
    })
}

/// Audit a snapshot before publishing it. Both allows and removed principals
/// bind the complete new public snapshot hash into the existing audit spine.
///
/// # Errors
/// A stopped record plane or failed audit append prevents publication.
pub fn audit_sqlite(
    conn: &rusqlite::Connection,
    previous: Option<&AllowlistFile>,
    next: &AllowlistFile,
) -> Result<()> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    let mut anchor = crate::governance::audit::PendingAuditAnchor::none();
    for event in events(previous, next)? {
        anchor = anchor.merge(crate::signed_events::append_signed_event_no_tx(
            conn, &event,
        )?);
    }
    tx.commit_and_emit(anchor)?;
    Ok(())
}
