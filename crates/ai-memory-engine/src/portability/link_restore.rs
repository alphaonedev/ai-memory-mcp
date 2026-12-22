// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9948 / #10030 / #10386 / #10387 / #10388 / #10393 — the ONE link write and
//! the ONE link admission every restore lane calls.
//!
//! Every `memory_links` and `archived_memory_links` row that comes back from
//! an export-then-import keeps `valid_from`, `valid_until`, `observed_by`,
//! `signature`, `source_cid` and `target_cid` byte for byte, and lands at the
//! `attest_level` the DESTINATION proves by verifying the signature again
//! ([`crate::identity::attest::reconcile_imported_link_claim_with`]). A bundle
//! claim never raises the level (3-agent vote (71472661) L-3): an unprovable
//! claim lands `unsigned` with its bytes kept (L-4, L-5) and is counted and
//! named; a signature that fails against the enrolled key is skipped and
//! counted, never stored lower (the #1464 invariant).
//!
//! The lanes: the Portability-v2 live and archived loops
//! (`portability::import`), the `cli::io` v2 path and its legacy loop, the
//! SQLite admin import and, through [`crate::store::MemoryStoreCore::restore_link`],
//! the Postgres admin import.

use anyhow::{Context, Result};
use rusqlite::Connection;

use crate::models::MemoryLink;
use crate::portability::dto::ArchivedMemoryLinkDto;

pub use crate::storage::portability_sqlite::export_links_with_attestation;
#[cfg(feature = "sal")]
use crate::store::sal_portability::link_restore_pure::IMPORT_LOG_TARGET;
pub use crate::store::sal_portability::link_restore_pure::{
    AdmittedKind, AdmittedLink, ConflictShape, LINK_CONFLICT_PHRASE, LINK_FORGED_PHRASE,
    LINK_LOWERED_PHRASE, LINK_NO_CREATED_AT, LINK_RECEIPT_KEYS, LINK_RELABELED_PHRASE,
    LINK_SOURCE_CID_MISMATCH, LINK_SUPPRESSED, LINK_TARGET_CID_MISMATCH, LINK_WARNINGS_CAP,
    LinkAdmission, LinkReceipt, LinkRestoreGates, LinkRestoreOutcome, LinkRowColumns, LinkTable,
    LinkWrite, MIGRATION_UNATTRIBUTED_ACTOR, RestoredLink, cap_link_warnings,
};

/// The row of an archived bundle link (free function for `#10749` Wave 3 orphan-impl cleanliness).
#[must_use]
pub fn restored_link_of_archived<'a>(link: &'a ArchivedMemoryLinkDto) -> RestoredLink<'a> {
    RestoredLink {
        claim: crate::portability::archived_link_claim::imported_link_claim_of_archived(link),
        source_cid: link.source_cid.as_deref(),
        target_cid: link.target_cid.as_deref(),
    }
}

pub use crate::storage::portability_link_restore_sqlite::{
    restore_link_row, restore_links_on_conn, restore_live_link, restore_live_link_gated,
    write_restored_link,
};

/// #10422 — the `ai-memory sync` link loop: each link through
/// [`restore_live_link_gated`] with the federation-inbound gate set
/// ([`LinkRestoreGates::Migration`]: no lineage wall-clock guard, the K9
/// check on `observed_by`), counted in a [`LinkReceipt`]. The sync verifies
/// each signature against the destination's keys like every other lane, so a
/// forged link writes nothing and a differing stored row is kept and counted.
///
/// decision: a gate refusal or a store error fails the sync naming the edge
/// over counting it as refused, because that is the sync's contract since
/// #3435 (a write failure is never swallowed); a refused write (no
/// `created_at`) and an invalid triple are counted with a warning.
///
/// `actor` is the caller the CLI resolved (the N-2 principal, passed as
/// `cli/io.rs` passes it). Under the Migration gates it is not used: the
/// governance check takes each link's `observed_by` (or the unattributed
/// migration actor when the bundle names none), as every federation-inbound
/// link does.
///
/// # Errors
///
/// The first gate refusal or SQLite error, with the edge named.
pub fn restore_sync_links(
    conn: &Connection,
    links: &[MemoryLink],
    actor: &str,
) -> Result<LinkReceipt> {
    let mut receipt = LinkReceipt::default();
    for link in links {
        if !receipt.admit_triple(link) {
            continue;
        }
        let outcome = restore_live_link_gated(
            conn,
            link,
            actor,
            LinkRestoreGates::Migration,
            &mut receipt.admission,
            &mut receipt.warnings,
        )
        .with_context(|| {
            format!(
                "sync: import link {}->{}/{}",
                link.source_id,
                link.target_id,
                link.relation.as_str()
            )
        })?;
        receipt.settle(link, Ok(outcome));
    }
    Ok(receipt)
}

/// The Postgres (or any SAL store) admin import's link loop: each link
/// through [`crate::store::MemoryStoreCore::restore_link`], counted in a
/// [`LinkReceipt`]. A store without `RESTORE_LINK` is ONE refusal naming how
/// many links were not restored, never an error part-way through the batch
/// (3-agent vote (71472661) T-6); the memories the request carried stay
/// imported and the receipt says so. Returns the receipt and the links now in
/// the destination.
#[cfg(feature = "sal")]
pub async fn restore_links_via_store(
    store: &dyn crate::store::MemoryStore,
    ctx: &crate::store::CallerContext,
    links: Vec<MemoryLink>,
    sanitize: fn(&str) -> &'static str,
) -> (LinkReceipt, Vec<MemoryLink>) {
    let mut receipt = LinkReceipt::default();
    let mut landed = Vec::with_capacity(links.len());
    let total = links.len();
    for (index, link) in links.into_iter().enumerate() {
        if !receipt.admit_triple(&link) {
            continue;
        }
        let result = store
            .restore_link(
                ctx,
                &link,
                crate::portability::link_restore::LinkRestoreGates::Import,
                &mut receipt.admission,
                &mut receipt.warnings,
            )
            .await;
        match result {
            Err(crate::store::StoreError::UnsupportedCapability { capability }) => {
                let left = total - index;
                receipt.refused = receipt.refused.saturating_add(left);
                tracing::warn!(
                    target: IMPORT_LOG_TARGET,
                    "link restore refused: store lacks {capability}; {left} links not restored"
                );
                receipt.warnings.push(format!(
                    "{left} of {total} links not restored: this store does not support \
                     {capability}; the memories in this request were imported without them"
                ));
                break;
            }
            other => {
                let result = other.map_err(|e| {
                    tracing::warn!(target: IMPORT_LOG_TARGET, "link restore refused: {e}");
                    sanitize(&e.to_string())
                });
                if receipt.settle(&link, result) {
                    landed.push(link);
                }
            }
        }
    }
    (receipt, landed)
}
