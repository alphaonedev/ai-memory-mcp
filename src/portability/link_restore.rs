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
//! SQLite admin import and, through [`crate::store::MemoryStore::restore_link`],
//! the Postgres admin import.

use std::collections::HashMap;

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use crate::identity::attest::ImportedLinkClaim;
use crate::models::{AttestLevel, MemoryLink};
use crate::portability::dto::ArchivedMemoryLinkDto;

use crate::storage::sqlite_link_restore::IMPORT_LOG_TARGET;
pub use crate::storage::sqlite_link_restore::{
    AdmittedKind, AdmittedLink, ConflictShape, LINK_CONFLICT_PHRASE, LINK_FORGED_PHRASE,
    LINK_LOWERED_PHRASE, LINK_NO_CREATED_AT, LINK_RELABELED_PHRASE, LINK_SOURCE_CID_MISMATCH,
    LINK_SUPPRESSED, LINK_TARGET_CID_MISMATCH, LINK_WARNINGS_CAP, LinkAdmission, LinkRestoreGates,
    LinkRestoreOutcome, LinkRowColumns, LinkTable, LinkWrite, MIGRATION_UNATTRIBUTED_ACTOR,
    RestoredLink, restore_link_row, restore_live_link, restore_live_link_gated,
    write_restored_link,
};

impl<'a> RestoredLink<'a> {
    /// The row of an archived bundle link.
    #[must_use]
    pub fn of_archived(link: &'a ArchivedMemoryLinkDto) -> Self {
        Self::from_parts(
            ImportedLinkClaim::of_archived(link),
            link.source_cid.as_deref(),
            link.target_cid.as_deref(),
        )
    }
}

/// #9948 — the links a FULL export carries: the federation-wire rows of
/// [`crate::storage::export_links`] plus each row's stored `attest_level`, so
/// the destination can prove the claim again. The federation wire itself
/// keeps `attest_level` absent (3-agent vote (71472661) L-8).
///
/// # Errors
///
/// Any SQLite error.
pub fn export_links_with_attestation(conn: &Connection) -> Result<Vec<MemoryLink>> {
    let mut links = crate::storage::export_links(conn)?;
    // decision: omit `unsigned` over carrying it because an absent claim lands
    // `unsigned` at the destination, so the bare-link wire stays byte-identical
    // to the pre-change shape (3-agent vote (71472661) L-1).
    let mut stmt = conn.prepare(
        "SELECT source_id, target_id, relation, attest_level FROM memory_links \
         WHERE attest_level IS NOT NULL AND attest_level <> ?1",
    )?;
    let mut levels: HashMap<(String, String, String), String> = HashMap::new();
    let rows = stmt.query_map(params![AttestLevel::Unsigned.as_str()], |r| {
        Ok((
            (
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ),
            r.get::<_, String>(3)?,
        ))
    })?;
    for row in rows {
        let (key, level) = row?;
        levels.insert(key, level);
    }
    for link in &mut links {
        let key = (
            link.source_id.clone(),
            link.target_id.clone(),
            link.relation.as_str().to_string(),
        );
        link.attest_level = levels.remove(&key);
    }
    Ok(links)
}

/// The link part of an admin import receipt (3-agent vote (71472661) T-5,
/// T-6, T-7): every link the request carried is counted exactly once, as
/// applied at the level it carried, lowered, forged-and-skipped or refused,
/// so [`Self::accounted`] equals the request's link count.
///
/// decision: two counters (`links_applied`, `links_refused`) beside the three
/// voted fields over a count derived from `link_warnings`, because T-5 asks
/// the receipt to account for every link and a warning list cannot tell an
/// applied link from one that never reached the store.
///
/// #10414 (3-agent vote (71472661) V-1, V-5, V-6): `links_applied` counts
/// only a link whose stored row now equals the exported row (written, or an
/// identical row already there); a different row already holding the key is
/// kept and counted in `links_conflict_kept`; a claim the proof replaced is
/// counted in `links_attest_relabeled`. The six counts sum to the request.
#[derive(Debug, Default)]
pub struct LinkReceipt {
    /// The admission tally (applied, lowered, relabeled, forged-and-skipped
    /// and conflict-kept counts).
    pub admission: LinkAdmission,
    /// One entry per lowered, relabeled, forged, conflicting or refused link,
    /// in request order, plus one entry for a store that cannot restore links
    /// at all. [`Self::insert_into`] caps the list at [`LINK_WARNINGS_CAP`].
    pub warnings: Vec<String>,
    /// Links that wrote nothing for a reason other than a forged signature
    /// or a kept conflict: an invalid triple, a refused gate, a missing
    /// `created_at`, a store error or a store without `RESTORE_LINK`.
    pub refused: usize,
}

/// The receipt keys [`LinkReceipt::insert_into`] writes, in order. The two
/// #10414 keys are additive (T-7): the five earlier keys keep their names,
/// types and meaning.
pub const LINK_RECEIPT_KEYS: [&str; 7] = [
    crate::models::field_names::LINKS_APPLIED,
    "links_attest_lowered",
    "links_attest_forged_skipped",
    "links_refused",
    "links_attest_relabeled",
    "links_conflict_kept",
    "link_warnings",
];

impl LinkReceipt {
    /// Links now in the destination exactly as exported.
    #[must_use]
    pub fn applied(&self) -> usize {
        self.admission.applied
    }

    /// Every link this receipt counted: applied + lowered + relabeled +
    /// forged + conflict-kept + refused (T-5, V-6).
    #[must_use]
    pub fn accounted(&self) -> usize {
        self.admission.accounted().saturating_add(self.refused)
    }

    /// The warnings as the receipt carries them: at most
    /// [`LINK_WARNINGS_CAP`] entries, then one entry naming how many more
    /// were not shown. The counts stay exact.
    #[must_use]
    pub fn capped_warnings(&self) -> Vec<String> {
        cap_link_warnings(&self.warnings)
    }

    /// Refuse `link` with `reason` (already safe to echo).
    fn refuse(&mut self, link: &MemoryLink, reason: &str) {
        self.refused = self.refused.saturating_add(1);
        self.warnings.push(format!(
            "link {} -> {} ({}) not restored: {reason}",
            link.source_id,
            link.target_id,
            link.relation.as_str()
        ));
    }

    /// Refuse `link` when its triple does not validate. Returns whether the
    /// link may go on to the store.
    pub(crate) fn admit_triple(&mut self, link: &MemoryLink) -> bool {
        let valid = crate::validate::RequestValidator::validate_link_triple(
            &link.source_id,
            &link.target_id,
            link.relation.as_str(),
        )
        .is_ok();
        if !valid {
            self.refuse(link, "invalid link");
        }
        valid
    }

    /// Settle one restore attempt. The admission tally counts a link only
    /// after its write reported (`LinkAdmission::record`), so a link the
    /// write refused or errored on is counted once, here, as refused. Returns
    /// whether the link is now in the destination exactly as exported.
    pub(crate) fn settle(
        &mut self,
        link: &MemoryLink,
        result: std::result::Result<LinkRestoreOutcome, &str>,
    ) -> bool {
        match result {
            Ok(LinkRestoreOutcome::Written | LinkRestoreOutcome::AlreadyPresent) => true,
            Ok(LinkRestoreOutcome::ConflictKept | LinkRestoreOutcome::ForgedSkipped) => false,
            Ok(LinkRestoreOutcome::Suppressed) => {
                self.refuse(link, LINK_SUPPRESSED);
                false
            }
            Ok(LinkRestoreOutcome::Refused(reason)) | Err(reason) => {
                self.refuse(link, reason);
                false
            }
        }
    }

    /// Write the seven link keys into a JSON receipt object, with stable
    /// types: six counts (zero when nothing happened) and a string list
    /// (empty when nothing happened, capped at [`LINK_WARNINGS_CAP`] plus
    /// one "more" entry). A receipt that is not an object is left unchanged.
    pub fn insert_into(&self, receipt: &mut serde_json::Value) {
        let Some(obj) = receipt.as_object_mut() else {
            return;
        };
        let [
            applied,
            lowered,
            forged,
            refused,
            relabeled,
            conflict_kept,
            warnings,
        ] = LINK_RECEIPT_KEYS;
        obj.insert(applied.to_string(), self.admission.applied.into());
        obj.insert(lowered.to_string(), self.admission.lowered.into());
        obj.insert(forged.to_string(), self.admission.forged_skipped.into());
        obj.insert(refused.to_string(), self.refused.into());
        obj.insert(relabeled.to_string(), self.admission.relabeled.into());
        obj.insert(
            conflict_kept.to_string(),
            self.admission.conflict_kept.into(),
        );
        obj.insert(warnings.to_string(), self.capped_warnings().into());
    }
}

/// `warnings` cut to [`LINK_WARNINGS_CAP`] entries, followed by one entry
/// naming how many more were not shown when the list is longer.
#[must_use]
pub fn cap_link_warnings(warnings: &[String]) -> Vec<String> {
    let Some((shown, rest)) = warnings.split_at_checked(LINK_WARNINGS_CAP) else {
        return warnings.to_vec();
    };
    if rest.is_empty() {
        return warnings.to_vec();
    }
    let mut capped = Vec::with_capacity(LINK_WARNINGS_CAP.saturating_add(1));
    capped.extend_from_slice(shown);
    capped.push(format!("{} more link warnings not shown", rest.len()));
    capped
}

/// The SQLite admin import's link loop: each link through
/// [`restore_live_link_gated`], counted in a [`LinkReceipt`]. Returns the
/// receipt and the links now in the destination. `sanitize` maps a raw
/// error to the text the receipt may echo.
pub fn restore_links_on_conn(
    conn: &Connection,
    links: Vec<MemoryLink>,
    actor: &str,
    sanitize: fn(&str) -> &'static str,
) -> (LinkReceipt, Vec<MemoryLink>) {
    let mut receipt = LinkReceipt::default();
    let mut landed = Vec::with_capacity(links.len());
    for link in links {
        if !receipt.admit_triple(&link) {
            continue;
        }
        let result = restore_live_link_gated(
            conn,
            &link,
            actor,
            LinkRestoreGates::Import,
            &mut receipt.admission,
            &mut receipt.warnings,
        );
        let result = result.map_err(|e| {
            tracing::warn!(target: IMPORT_LOG_TARGET, "link restore refused: {e}");
            sanitize(&format!("{e:#}"))
        });
        if receipt.settle(&link, result) {
            landed.push(link);
        }
    }
    (receipt, landed)
}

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
/// through [`crate::store::MemoryStore::restore_link`], counted in a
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
