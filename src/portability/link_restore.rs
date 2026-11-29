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

use crate::identity::attest::{
    ImportedLinkClaim, LinkAttestDisposition, reconcile_imported_link_claim_with,
};
use crate::models::{AttestLevel, MemoryLink};
use crate::portability::dto::ArchivedMemoryLinkDto;

/// The fixed phrase every forged-link warning carries.
pub const LINK_FORGED_PHRASE: &str = "signature does not verify";
/// The fixed phrase every lowered-link warning carries.
pub const LINK_LOWERED_PHRASE: &str = "lowered to unsigned";

/// Which link table a restored row lands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkTable<'a> {
    /// `memory_links`: the live edge set.
    Live,
    /// `archived_memory_links`: the #2571 archive snapshot, stamped with the
    /// bundle's `archived_at`.
    Archived {
        /// The bundle's `archived_at`, verbatim.
        archived_at: &'a str,
    },
}

impl LinkTable<'_> {
    /// The noun a warning names the row with.
    fn noun(self) -> &'static str {
        match self {
            Self::Live => "link",
            Self::Archived { .. } => "archived memory link",
        }
    }
}

/// One link row to restore: its attestation claim (which also carries every
/// byte-preserved column) plus the lineage-DAG cid mirror the bundle carried.
#[derive(Debug, Clone)]
pub struct RestoredLink<'a> {
    /// The claim, the signature and the signed pre-image.
    pub claim: ImportedLinkClaim<'a>,
    /// The `source_cid` the bundle carried.
    pub source_cid: Option<&'a str>,
    /// The `target_cid` the bundle carried.
    pub target_cid: Option<&'a str>,
}

impl<'a> RestoredLink<'a> {
    /// The row of a live [`MemoryLink`].
    #[must_use]
    pub fn of_link(link: &'a MemoryLink) -> Self {
        Self {
            claim: ImportedLinkClaim::of_link(link),
            source_cid: link.source_cid.as_deref(),
            target_cid: link.target_cid.as_deref(),
        }
    }

    /// The row of an archived bundle link.
    #[must_use]
    pub fn of_archived(link: &'a ArchivedMemoryLinkDto) -> Self {
        Self {
            claim: ImportedLinkClaim::of_archived(link),
            source_cid: link.source_cid.as_deref(),
            target_cid: link.target_cid.as_deref(),
        }
    }

    fn label(&self, table: LinkTable<'_>) -> String {
        format!(
            "{} {}->{} ({})",
            table.noun(),
            self.claim.signable.src_id,
            self.claim.signable.dst_id,
            self.claim.signable.relation
        )
    }
}

/// The running tally of one import's link admissions: the lowered and the
/// forged-and-skipped counts, plus a per-observer key cache so a bundle of
/// 100K links signed by one agent reads its key file once.
#[derive(Debug, Default)]
pub struct LinkAdmission {
    keys: HashMap<String, Option<ed25519_dalek::VerifyingKey>>,
    /// Links stored `unsigned` below the level their bundle claimed.
    pub lowered: usize,
    /// Links skipped because their signature failed against the enrolled key.
    pub forged_skipped: usize,
}

impl LinkAdmission {
    /// Decide the level one link lands at, against the destination key
    /// directory ([`crate::identity::verify::lookup_peer_public_key`]).
    /// Returns `None` when the link must be skipped (forged). Each lowered or
    /// forged link is counted here and named in `warnings`, in bundle order.
    pub fn admit(
        &mut self,
        row: &RestoredLink<'_>,
        table: LinkTable<'_>,
        warnings: &mut Vec<String>,
    ) -> Option<AttestLevel> {
        self.admit_with(
            row,
            table,
            warnings,
            crate::identity::verify::lookup_peer_public_key,
        )
    }

    /// [`Self::admit`] with the key lookup injected.
    pub fn admit_with(
        &mut self,
        row: &RestoredLink<'_>,
        table: LinkTable<'_>,
        warnings: &mut Vec<String>,
        lookup: impl Fn(&str) -> Option<ed25519_dalek::VerifyingKey>,
    ) -> Option<AttestLevel> {
        let keys = &mut self.keys;
        let disposition = reconcile_imported_link_claim_with(&row.claim, |observer| {
            *keys
                .entry(observer.to_string())
                .or_insert_with(|| lookup(observer))
        });
        match disposition {
            LinkAttestDisposition::Unsigned => Some(AttestLevel::Unsigned),
            LinkAttestDisposition::Proven(level) => Some(level),
            LinkAttestDisposition::Lowered(cause) => {
                self.lowered = self.lowered.saturating_add(1);
                let message = format!(
                    "{} claimed {} but {LINK_LOWERED_PHRASE}: {cause}; its signature and \
                     observed_by bytes are kept",
                    row.label(table),
                    row.claim.attest_level.unwrap_or_default()
                );
                tracing::warn!(target: "ai_memory::import", "{message}");
                warnings.push(message);
                Some(AttestLevel::Unsigned)
            }
            LinkAttestDisposition::Forged => {
                self.forged_skipped = self.forged_skipped.saturating_add(1);
                let message = format!(
                    "{} skipped: its {LINK_FORGED_PHRASE} against the destination-enrolled \
                     key for its observed_by",
                    row.label(table)
                );
                tracing::warn!(target: "ai_memory::import", "{message}");
                warnings.push(message);
                None
            }
        }
    }
}

/// The ONE SQLite link write every restore lane calls. `INSERT OR IGNORE` on
/// the natural key, so a re-import never overwrites the row already there
/// (3-agent vote (71472661) L-6). Binds every byte-preserved column verbatim
/// and `level`, the reconciled level, never the bundle's claim.
///
/// The cid mirror (#10386): a carried cid is always kept, whatever
/// `lineage_dag_enabled()` says. A live row with no carried cid backfills
/// from the staged endpoint's `memories.cid` when the DAG is on, and binds
/// NULL when it is off (the legacy shape). An archived row binds what it
/// carried.
///
/// Returns the number of rows written (0 or 1).
///
/// # Errors
///
/// Any SQLite error, with the link named.
pub fn write_restored_link(
    conn: &Connection,
    table: LinkTable<'_>,
    row: &RestoredLink<'_>,
    level: AttestLevel,
) -> Result<usize> {
    let s = &row.claim.signable;
    let created_at = s.created_at.unwrap_or_default();
    match table {
        LinkTable::Live => {
            let source_cid = resolve_cid(conn, row, table, LinkEnd::Source)?;
            let target_cid = resolve_cid(conn, row, table, LinkEnd::Target)?;
            conn.execute(
                "INSERT OR IGNORE INTO memory_links \
                    (source_id, target_id, relation, created_at, valid_from, valid_until, \
                     observed_by, signature, attest_level, source_cid, target_cid) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    s.src_id,
                    s.dst_id,
                    s.relation,
                    created_at,
                    s.valid_from,
                    s.valid_until,
                    s.observed_by,
                    row.claim.signature,
                    level.as_str(),
                    source_cid,
                    target_cid,
                ],
            )
            .with_context(|| format!("restore {}", row.label(table)))
        }
        LinkTable::Archived { archived_at } => conn
            .execute(
                "INSERT OR IGNORE INTO archived_memory_links \
                    (source_id, target_id, relation, created_at, valid_from, valid_until, \
                     observed_by, signature, attest_level, archived_at, source_cid, target_cid) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    s.src_id,
                    s.dst_id,
                    s.relation,
                    created_at,
                    s.valid_from,
                    s.valid_until,
                    s.observed_by,
                    row.claim.signature,
                    level.as_str(),
                    archived_at,
                    row.source_cid,
                    row.target_cid,
                ],
            )
            .with_context(|| format!("restore {}", row.label(table))),
    }
}

/// Which endpoint of a link a backfill cid read is for.
#[derive(Debug, Clone, Copy)]
enum LinkEnd {
    Source,
    Target,
}

/// A carried cid wins; else the staged endpoint's cid when the DAG is on;
/// else NULL. DEGRADE, do not INVENT (#2215). A failed backfill read names
/// the link and the endpoint (#9435 code r1).
fn resolve_cid(
    conn: &Connection,
    row: &RestoredLink<'_>,
    table: LinkTable<'_>,
    end: LinkEnd,
) -> Result<Option<String>> {
    let (carried, endpoint, end_name) = match end {
        LinkEnd::Source => (row.source_cid, row.claim.signable.src_id, "source"),
        LinkEnd::Target => (row.target_cid, row.claim.signable.dst_id, "target"),
    };
    if let Some(cid) = carried {
        return Ok(Some(cid.to_string()));
    }
    if !crate::config::lineage_dag_enabled() {
        return Ok(None);
    }
    crate::storage::read_memory_cid(conn, endpoint)
        .with_context(|| format!("import {}: read {end_name} cid", row.label(table)))
}

/// What one live-link restore did, so a lane counts a landed row, an
/// idempotent re-import and a forged skip apart (rust-1-98 CBC-02).
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRestoreOutcome {
    /// The row was written.
    Written,
    /// The natural key was already present; the stored row is untouched
    /// (3-agent vote (71472661) L-6).
    AlreadyPresent,
    /// The signature failed against the enrolled key; nothing was written and
    /// the skip is counted in the [`LinkAdmission`] tally.
    ForgedSkipped,
}

impl LinkRestoreOutcome {
    /// The number of rows this outcome wrote (0 or 1).
    #[must_use]
    pub fn rows(self) -> usize {
        match self {
            Self::Written => 1,
            Self::AlreadyPresent | Self::ForgedSkipped => 0,
        }
    }
}

/// Admit then write one live link on SQLite. The Portability-v2 live loop
/// calls this directly (it runs its own validation and endpoint probes in
/// its transaction); the lanes that used to go through `create_link` call
/// [`restore_live_link_gated`]. A forged link writes nothing and is counted
/// in `tally`.
///
/// # Errors
///
/// Any SQLite error from [`write_restored_link`].
pub fn restore_live_link(
    conn: &Connection,
    link: &MemoryLink,
    tally: &mut LinkAdmission,
    warnings: &mut Vec<String>,
) -> Result<LinkRestoreOutcome> {
    let row = RestoredLink::of_link(link);
    let Some(level) = tally.admit(&row, LinkTable::Live, warnings) else {
        return Ok(LinkRestoreOutcome::ForgedSkipped);
    };
    Ok(
        match write_restored_link(conn, LinkTable::Live, &row, level)? {
            0 => LinkRestoreOutcome::AlreadyPresent,
            _ => LinkRestoreOutcome::Written,
        },
    )
}

/// [`restore_live_link`] behind the same gates the historical `create_link`
/// funnel ran, for the `cli::io` legacy loop, the SQLite admin import and
/// [`crate::store::MemoryStore::restore_link`] on SQLite: the record-stop and
/// audit-trail fence, the link permission and lineage-acyclicity checks
/// (`validate_link_pre_create`) and the endpoint-presence check with its
/// typed `MemoryNotFound`.
///
/// decision: keep each lane's gate set over one shared gate set because this
/// change moves the write and the attestation rule, not admission policy.
///
/// # Errors
///
/// Every refusal of those gates, and any SQLite error.
pub fn restore_live_link_gated(
    conn: &Connection,
    link: &MemoryLink,
    tally: &mut LinkAdmission,
    warnings: &mut Vec<String>,
) -> Result<LinkRestoreOutcome> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    crate::storage::validate_link_pre_create(
        conn,
        &link.source_id,
        &link.target_id,
        link.relation.as_str(),
        "system",
        false,
        false,
    )?;
    for (id, role) in [
        (&link.source_id, crate::storage::LinkEnd::Source),
        (&link.target_id, crate::storage::LinkEnd::Target),
    ] {
        if !crate::storage::memory_exists(conn, id)? {
            return Err(anyhow::Error::new(
                crate::storage::StorageError::MemoryNotFound {
                    id: id.clone(),
                    role: Some(role),
                },
            ));
        }
    }
    restore_live_link(conn, link, tally, warnings)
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
#[derive(Debug, Default)]
pub struct LinkReceipt {
    /// The admission tally (lowered and forged-and-skipped counts).
    pub admission: LinkAdmission,
    /// One entry per lowered, forged or refused link, in request order, plus
    /// one entry for a store that cannot restore links at all.
    pub warnings: Vec<String>,
    /// Links now in the destination at the level they carried (an
    /// idempotent re-import of one counts here).
    pub applied: usize,
    /// Links that wrote nothing for a reason other than a forged signature:
    /// an invalid triple, a refused gate, a store error or a store without
    /// `RESTORE_LINK`.
    pub refused: usize,
}

/// The receipt keys [`LinkReceipt::insert_into`] writes, in order.
pub const LINK_RECEIPT_KEYS: [&str; 5] = [
    "links_applied",
    "links_attest_lowered",
    "links_attest_forged_skipped",
    "links_refused",
    "link_warnings",
];

impl LinkReceipt {
    /// Every link this receipt counted: applied + lowered + forged + refused.
    #[must_use]
    pub fn accounted(&self) -> usize {
        self.applied
            .saturating_add(self.admission.lowered)
            .saturating_add(self.admission.forged_skipped)
            .saturating_add(self.refused)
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
    fn admit_triple(&mut self, link: &MemoryLink) -> bool {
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

    /// Settle one restore attempt. `lowered_before` is the lowered count read
    /// before the attempt, so a link lowered and then refused by the write is
    /// counted once, as refused. Returns whether the link is now in the
    /// destination.
    fn settle(
        &mut self,
        link: &MemoryLink,
        lowered_before: usize,
        result: std::result::Result<LinkRestoreOutcome, &str>,
    ) -> bool {
        match result {
            Ok(LinkRestoreOutcome::Written | LinkRestoreOutcome::AlreadyPresent) => {
                if self.admission.lowered == lowered_before {
                    self.applied = self.applied.saturating_add(1);
                }
                true
            }
            Ok(LinkRestoreOutcome::ForgedSkipped) => false,
            Err(reason) => {
                self.admission.lowered = lowered_before;
                self.refuse(link, reason);
                false
            }
        }
    }

    /// Write the five link keys into a JSON receipt object, with stable
    /// types: four counts (zero when nothing happened) and a string list
    /// (empty when nothing happened). A receipt that is not an object is left
    /// unchanged.
    pub fn insert_into(&self, receipt: &mut serde_json::Value) {
        let Some(obj) = receipt.as_object_mut() else {
            return;
        };
        let [applied, lowered, forged, refused, warnings] = LINK_RECEIPT_KEYS;
        obj.insert(applied.to_string(), self.applied.into());
        obj.insert(lowered.to_string(), self.admission.lowered.into());
        obj.insert(forged.to_string(), self.admission.forged_skipped.into());
        obj.insert(refused.to_string(), self.refused.into());
        obj.insert(warnings.to_string(), self.warnings.clone().into());
    }
}

/// The SQLite admin import's link loop: each link through
/// [`restore_live_link_gated`], counted in a [`LinkReceipt`]. Returns the
/// receipt and the links now in the destination. `sanitize` maps a raw
/// error to the text the receipt may echo.
pub fn restore_links_on_conn(
    conn: &Connection,
    links: Vec<MemoryLink>,
    sanitize: fn(&str) -> &'static str,
) -> (LinkReceipt, Vec<MemoryLink>) {
    let mut receipt = LinkReceipt::default();
    let mut landed = Vec::with_capacity(links.len());
    for link in links {
        if !receipt.admit_triple(&link) {
            continue;
        }
        let before = receipt.admission.lowered;
        let result =
            restore_live_link_gated(conn, &link, &mut receipt.admission, &mut receipt.warnings);
        let result = result.map_err(|e| {
            tracing::warn!(target: "ai_memory::import", "link restore refused: {e}");
            sanitize(&format!("{e:#}"))
        });
        if receipt.settle(&link, before, result) {
            landed.push(link);
        }
    }
    (receipt, landed)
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
        let before = receipt.admission.lowered;
        let result = store
            .restore_link(ctx, &link, &mut receipt.admission, &mut receipt.warnings)
            .await;
        match result {
            Err(crate::store::StoreError::UnsupportedCapability { capability }) => {
                receipt.admission.lowered = before;
                let left = total - index;
                receipt.refused = receipt.refused.saturating_add(left);
                tracing::warn!(
                    target: "ai_memory::import",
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
                    tracing::warn!(target: "ai_memory::import", "link restore refused: {e}");
                    sanitize(&e.to_string())
                });
                if receipt.settle(&link, before, result) {
                    landed.push(link);
                }
            }
        }
    }
    (receipt, landed)
}
