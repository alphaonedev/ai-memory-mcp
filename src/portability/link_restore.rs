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

use std::collections::HashMap;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

use crate::identity::attest::{
    DestinationKey, ImportedLinkClaim, LinkAttestDisposition, destination_link_key,
    reconcile_imported_link_claim_with,
};
use crate::models::{AttestLevel, MemoryLink};
use crate::portability::dto::ArchivedMemoryLinkDto;

/// The fixed phrase every forged-link warning carries.
pub const LINK_FORGED_PHRASE: &str = "signature does not verify";
/// The fixed phrase every lowered-link warning carries.
pub const LINK_LOWERED_PHRASE: &str = "lowered to unsigned";
/// Structured tracing target for link-import warnings and refusals.
const IMPORT_LOG_TARGET: &str = "ai_memory::import";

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

/// The fixed phrase every relabeled-link warning carries (#10414 M-2).
pub const LINK_RELABELED_PHRASE: &str = "stored at the level the destination proves";
/// The fixed phrase every kept-conflict warning carries (#10414 M-1).
pub const LINK_CONFLICT_PHRASE: &str = "a DIFFERENT row already holds this (source_id, target_id, relation) at the destination, \
     which is KEPT unchanged";
/// The refusal of a link that carries no `created_at` (#10414 N-1): the
/// column is never stored as an empty string or as a fresh stamp.
pub const LINK_NO_CREATED_AT: &str = "the link carries no created_at";
/// #9487 — refusal reason when a bundle carries a `source_cid` that disagrees
/// with the present source memory's stored `memories.cid`.
pub const LINK_SOURCE_CID_MISMATCH: &str =
    "bundle source_cid does not match the present source memory's stored cid";
/// #9487 — refusal reason when a bundle carries a `target_cid` that disagrees
/// with the present target memory's stored `memories.cid`.
pub const LINK_TARGET_CID_MISMATCH: &str =
    "bundle target_cid does not match the present target memory's stored cid";
/// The refusal of an insert a table constraint suppressed while no row holds
/// the natural key (#3151).
pub const LINK_SUPPRESSED: &str = "the INSERT was suppressed by a table constraint and NO row \
     holds this (source_id, target_id, relation) at the destination";
/// The most entries `link_warnings` carries in one receipt; past it one final
/// entry names how many more there were. The counts stay exact (#10414 LOW).
pub const LINK_WARNINGS_CAP: usize = 1_000;

/// How an admitted link relates to its claim, counted only once the write
/// says whether the row landed (#10414 M-1, M-2; rust-1-98 CBC-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmittedKind {
    /// The stored level is the claim (or the claim was absent or `unsigned`).
    Clean,
    /// The claim could not be proven: stored `unsigned`.
    Lowered(crate::identity::attest::LinkLowerCause),
    /// The claim named the other proven level: stored at the proven one.
    Relabeled {
        /// The level the bundle claimed.
        claimed: AttestLevel,
    },
}

/// A link the attestation rule let through: the level to store and how it
/// relates to the claim.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmittedLink {
    /// The level the destination proves; the only level ever bound.
    pub level: AttestLevel,
    /// How that level relates to the claim.
    pub kind: AdmittedKind,
}

/// The running tally of one import's links: every link lands in exactly one
/// bucket, plus a per-observer key cache so a bundle of 100K links signed by
/// one agent reads its key file once.
#[derive(Debug, Default)]
pub struct LinkAdmission {
    keys: HashMap<String, Option<DestinationKey>>,
    /// Links now in the destination exactly as exported, at the claimed level.
    pub applied: usize,
    /// Links stored `unsigned` below the level their bundle claimed.
    pub lowered: usize,
    /// Links stored at the proven level, which is not the one claimed
    /// (3-agent vote (71472661) V-5).
    pub relabeled: usize,
    /// Links skipped because their signature failed against the enrolled key.
    pub forged_skipped: usize,
    /// Links not applied because a DIFFERENT row already holds the natural
    /// key; the destination row is kept unchanged (V-1).
    pub conflict_kept: usize,
}

impl LinkAdmission {
    /// Every link this tally counted: applied + lowered + relabeled + forged
    /// + conflict-kept. A refused link is counted by its caller.
    #[must_use]
    pub fn accounted(&self) -> usize {
        self.applied
            .saturating_add(self.lowered)
            .saturating_add(self.relabeled)
            .saturating_add(self.forged_skipped)
            .saturating_add(self.conflict_kept)
    }

    /// Decide the level one link lands at, against the destination key
    /// directory ([`destination_link_key`]). Returns `None` when the link
    /// must be skipped (forged); a forged link is counted and named here.
    /// Every other link is counted by [`Self::record`] once its write says
    /// whether it landed.
    pub fn admit(
        &mut self,
        row: &RestoredLink<'_>,
        table: LinkTable<'_>,
        warnings: &mut Vec<String>,
    ) -> Option<AdmittedLink> {
        self.admit_with(row, table, warnings, destination_link_key)
    }

    /// [`Self::admit`] with the key lookup injected.
    pub fn admit_with(
        &mut self,
        row: &RestoredLink<'_>,
        table: LinkTable<'_>,
        warnings: &mut Vec<String>,
        lookup: impl Fn(&str) -> Option<DestinationKey>,
    ) -> Option<AdmittedLink> {
        let keys = &mut self.keys;
        let disposition = reconcile_imported_link_claim_with(&row.claim, |observer| {
            *keys
                .entry(observer.to_string())
                .or_insert_with(|| lookup(observer))
        });
        match disposition {
            LinkAttestDisposition::Unsigned => Some(AdmittedLink {
                level: AttestLevel::Unsigned,
                kind: AdmittedKind::Clean,
            }),
            LinkAttestDisposition::Proven(level) => Some(AdmittedLink {
                level,
                kind: AdmittedKind::Clean,
            }),
            LinkAttestDisposition::Relabeled { claimed, proven } => Some(AdmittedLink {
                level: proven,
                kind: AdmittedKind::Relabeled { claimed },
            }),
            LinkAttestDisposition::Lowered(cause) => Some(AdmittedLink {
                level: AttestLevel::Unsigned,
                kind: AdmittedKind::Lowered(cause),
            }),
            LinkAttestDisposition::Forged => {
                self.forged_skipped = self.forged_skipped.saturating_add(1);
                let message = format!(
                    "{} skipped: its {LINK_FORGED_PHRASE} against the destination-enrolled \
                     key for its observed_by",
                    row.label(table)
                );
                tracing::warn!(target: IMPORT_LOG_TARGET, "{message}");
                warnings.push(message);
                None
            }
        }
    }

    /// Count one admitted link by what its write did, name it in `warnings`
    /// when it is not a plain apply, and return the lane outcome. A written
    /// or byte-identical row counts by how its level relates to the claim; a
    /// differing row counts as a kept conflict; a refusal counts nothing here
    /// (the receipt counts it, an import lane fails closed on it).
    pub fn record(
        &mut self,
        admitted: AdmittedLink,
        write: LinkWrite,
        row: &RestoredLink<'_>,
        table: LinkTable<'_>,
        warnings: &mut Vec<String>,
    ) -> LinkRestoreOutcome {
        let outcome = match write {
            LinkWrite::Written => LinkRestoreOutcome::Written,
            LinkWrite::Identical => LinkRestoreOutcome::AlreadyPresent,
            LinkWrite::Conflict(shape) => {
                self.conflict_kept = self.conflict_kept.saturating_add(1);
                let detail = match shape {
                    ConflictShape::LevelOnly { stored } => format!(
                        "; every restored column is byte-equal and only attest_level differs \
                         (stored {stored}, this destination proves {}); a stored level is \
                         raised only by the #10410 verb",
                        admitted.level.as_str()
                    ),
                    ConflictShape::Columns => String::new(),
                };
                let message = format!(
                    "{} NOT applied: {LINK_CONFLICT_PHRASE}{detail}",
                    row.label(table)
                );
                tracing::warn!(target: IMPORT_LOG_TARGET, "{message}");
                warnings.push(message);
                return LinkRestoreOutcome::ConflictKept;
            }
            LinkWrite::Suppressed => return LinkRestoreOutcome::Suppressed,
            LinkWrite::Refused(reason) => return LinkRestoreOutcome::Refused(reason),
        };
        match admitted.kind {
            AdmittedKind::Clean => self.applied = self.applied.saturating_add(1),
            AdmittedKind::Lowered(cause) => {
                self.lowered = self.lowered.saturating_add(1);
                let message = format!(
                    "{} claimed {} but {LINK_LOWERED_PHRASE}: {cause}; its signature and \
                     observed_by bytes are kept",
                    row.label(table),
                    row.claim.attest_level.unwrap_or_default()
                );
                tracing::warn!(target: IMPORT_LOG_TARGET, "{message}");
                warnings.push(message);
            }
            AdmittedKind::Relabeled { claimed } => {
                self.relabeled = self.relabeled.saturating_add(1);
                let message = format!(
                    "{} claimed {} but the key that verified it gives {}: {LINK_RELABELED_PHRASE}",
                    row.label(table),
                    claimed.as_str(),
                    admitted.level.as_str()
                );
                tracing::warn!(target: IMPORT_LOG_TARGET, "{message}");
                warnings.push(message);
            }
        }
        outcome
    }
}

/// How a restored row met the stored row holding its natural key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictShape {
    /// Every restored column is byte-equal; only `attest_level` differs
    /// (3-agent vote (71472661) V-2).
    LevelOnly {
        /// The level the destination row holds.
        stored: String,
    },
    /// At least one restored column other than `attest_level` differs.
    Columns,
}

/// What the ONE link write did. Never an UPDATE: a differing stored row is
/// kept and reported (3-agent vote (71472661) V-3).
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkWrite {
    /// The row was inserted.
    Written,
    /// The stored row equals the restored row in every column.
    Identical,
    /// A different row holds the natural key and is kept.
    Conflict(ConflictShape),
    /// A table constraint suppressed the insert and no row holds the
    /// natural key ([`LINK_SUPPRESSED`]).
    Suppressed,
    /// Nothing was written, for this exact reason.
    Refused(&'static str),
}

/// Every column of one stored or restored link row, as text, for the
/// stored-row comparison both backends share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRowColumns {
    /// `created_at`.
    pub created_at: Option<String>,
    /// `valid_from`.
    pub valid_from: Option<String>,
    /// `valid_until`.
    pub valid_until: Option<String>,
    /// `observed_by`.
    pub observed_by: Option<String>,
    /// `signature`.
    pub signature: Option<Vec<u8>>,
    /// `attest_level`.
    pub attest_level: Option<String>,
    /// `source_cid`.
    pub source_cid: Option<String>,
    /// `target_cid`.
    pub target_cid: Option<String>,
    /// `archived_at` (archived table only).
    pub archived_at: Option<String>,
}

impl LinkRowColumns {
    /// Compare the restored row (`self`) with the stored row holding its key.
    #[must_use]
    pub fn compare(&self, stored: &Self) -> LinkWrite {
        if self == stored {
            return LinkWrite::Identical;
        }
        let same_but_level = Self {
            attest_level: stored.attest_level.clone(),
            ..self.clone()
        };
        if &same_but_level == stored {
            LinkWrite::Conflict(ConflictShape::LevelOnly {
                stored: stored.attest_level.clone().unwrap_or_default(),
            })
        } else {
            LinkWrite::Conflict(ConflictShape::Columns)
        }
    }
}

/// The ONE SQLite link write every restore lane calls. `INSERT OR IGNORE` on
/// the natural key, so a re-import never overwrites the row already there
/// (3-agent vote (71472661) L-6). Binds every byte-preserved column verbatim
/// and `level`, the reconciled level, never the bundle's claim.
///
/// The cid mirror (#10386 / #9487): when an endpoint row is present in
/// `memories` or `archived_memories`, a bundle-carried cid MUST match that
/// row's stored `cid` (otherwise the link is refused with
/// [`LINK_SOURCE_CID_MISMATCH`] / [`LINK_TARGET_CID_MISMATCH`], never
/// accepting a forged unsigned mirror over local truth). A matching carried
/// cid is kept whatever `lineage_dag_enabled()` says; a carried cid for an
/// ABSENT endpoint row (in neither `memories` nor `archived_memories`) is
/// preserved for tombstone resilience. A live row with no carried cid
/// backfills from the staged endpoint's `memories.cid` when the DAG is on,
/// and binds NULL when it is off (the legacy shape). An archived row with no
/// carried cid binds NULL.
///
/// Never an UPDATE (3-agent vote (71472661) V-3): when the insert is
/// ignored the stored row is read back and compared with the bound row in
/// every column, so an identical row is an idempotent re-import and a
/// differing one is a kept conflict the caller reports (V-1, V-2).
///
/// #10414 N-1: a link with a missing or empty `created_at` is refused with
/// [`LINK_NO_CREATED_AT`]; the column is never stored as "".
///
/// # Errors
///
/// Any SQLite error, with the link named.
pub fn write_restored_link(
    conn: &Connection,
    table: LinkTable<'_>,
    row: &RestoredLink<'_>,
    level: AttestLevel,
) -> Result<LinkWrite> {
    let s = &row.claim.signable;
    let Some(created_at) = s.created_at.filter(|c| !c.is_empty()) else {
        return Ok(LinkWrite::Refused(LINK_NO_CREATED_AT));
    };
    let source_cid = match resolve_cid(conn, row, table, LinkEnd::Source)? {
        CidResolution::Value(cid) => cid,
        CidResolution::Mismatch(reason) => return Ok(LinkWrite::Refused(reason)),
    };
    let target_cid = match resolve_cid(conn, row, table, LinkEnd::Target)? {
        CidResolution::Value(cid) => cid,
        CidResolution::Mismatch(reason) => return Ok(LinkWrite::Refused(reason)),
    };
    let archived_at = match table {
        LinkTable::Live => None,
        LinkTable::Archived { archived_at } => Some(archived_at.to_string()),
    };
    let bound = LinkRowColumns {
        created_at: Some(created_at.to_string()),
        valid_from: s.valid_from.map(str::to_string),
        valid_until: s.valid_until.map(str::to_string),
        observed_by: s.observed_by.map(str::to_string),
        signature: row.claim.signature.map(<[u8]>::to_vec),
        attest_level: Some(level.as_str().to_string()),
        source_cid,
        target_cid,
        archived_at,
    };
    let written = match table {
        LinkTable::Live => conn.execute(
            "INSERT OR IGNORE INTO memory_links \
                (source_id, target_id, relation, created_at, valid_from, valid_until, \
                 observed_by, signature, attest_level, source_cid, target_cid) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                s.src_id,
                s.dst_id,
                s.relation,
                bound.created_at,
                bound.valid_from,
                bound.valid_until,
                bound.observed_by,
                bound.signature,
                bound.attest_level,
                bound.source_cid,
                bound.target_cid,
            ],
        ),
        LinkTable::Archived { .. } => conn.execute(
            "INSERT OR IGNORE INTO archived_memory_links \
                (source_id, target_id, relation, created_at, valid_from, valid_until, \
                 observed_by, signature, attest_level, archived_at, source_cid, target_cid) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                s.src_id,
                s.dst_id,
                s.relation,
                bound.created_at,
                bound.valid_from,
                bound.valid_until,
                bound.observed_by,
                bound.signature,
                bound.attest_level,
                bound.archived_at,
                bound.source_cid,
                bound.target_cid,
            ],
        ),
    }
    .with_context(|| format!("restore {}", row.label(table)))?;
    if written > 0 {
        return Ok(LinkWrite::Written);
    }
    Ok(match stored_link_row(conn, table, row)? {
        Some(stored) => bound.compare(&stored),
        None => LinkWrite::Suppressed,
    })
}

/// Read the stored row holding a restored link's natural key, every column
/// [`write_restored_link`] binds, or `None` when no row holds it.
fn stored_link_row(
    conn: &Connection,
    table: LinkTable<'_>,
    row: &RestoredLink<'_>,
) -> Result<Option<LinkRowColumns>> {
    let s = &row.claim.signable;
    let sql = match table {
        LinkTable::Live => {
            "SELECT created_at, valid_from, valid_until, observed_by, signature, attest_level, \
                    source_cid, target_cid, NULL \
             FROM memory_links WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
        }
        LinkTable::Archived { .. } => {
            "SELECT created_at, valid_from, valid_until, observed_by, signature, attest_level, \
                    source_cid, target_cid, archived_at \
             FROM archived_memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
        }
    };
    conn.query_row(sql, params![s.src_id, s.dst_id, s.relation], |r| {
        Ok(LinkRowColumns {
            created_at: r.get(0)?,
            valid_from: r.get(1)?,
            valid_until: r.get(2)?,
            observed_by: r.get(3)?,
            signature: r.get(4)?,
            attest_level: r.get(5)?,
            source_cid: r.get(6)?,
            target_cid: r.get(7)?,
            archived_at: r.get(8)?,
        })
    })
    .optional()
    .with_context(|| format!("restore {}: read the stored row", row.label(table)))
}

/// Which endpoint of a link a backfill cid read is for.
#[derive(Debug, Clone, Copy)]
enum LinkEnd {
    Source,
    Target,
}

/// Outcome of resolving one endpoint's lineage-mirror CID (#9487).
enum CidResolution {
    /// Verified or backfilled CID value (or `None`).
    Value(Option<String>),
    /// Bundle-carried CID disagreed with the present endpoint's stored `cid`.
    Mismatch(&'static str),
}

/// Resolve one endpoint's lineage-mirror CID (#2215 / #10386 / #9487):
/// - If the bundle carries a CID: probe `memories.cid` then `archived_memories.cid`
///   (for an `archived_memories` row with `cid IS NULL` per `#2385`,
///   `read_memory_cid_presence` recomputes its canonical genesis CID locally
///   via `restored_cid_stamp`).
///   - Endpoint row ABSENT from both tables -> preserve the carried CID (tombstone resilience).
///   - Endpoint row PRESENT and `stored == Some(carried)` -> accept `Some(stored)`
///     (even when `lineage_dag_enabled()` is false).
///   - Endpoint row PRESENT and `stored != Some(carried)` (differs, or live row
///     with `memories.cid IS NULL`) -> fail closed with `CidResolution::Mismatch`.
/// - If the bundle carries no CID:
///   - On `LinkTable::Archived` -> `None`.
///   - On `LinkTable::Live` -> backfill from `memories.cid` when the DAG is on;
///     else `None`.
///
/// A failed CID read names the link and the endpoint (#9435 code r1).
fn resolve_cid(
    conn: &Connection,
    row: &RestoredLink<'_>,
    table: LinkTable<'_>,
    end: LinkEnd,
) -> Result<CidResolution> {
    let (carried, endpoint, end_name, mismatch_reason) = match end {
        LinkEnd::Source => (
            row.source_cid,
            row.claim.signable.src_id,
            "source",
            LINK_SOURCE_CID_MISMATCH,
        ),
        LinkEnd::Target => (
            row.target_cid,
            row.claim.signable.dst_id,
            "target",
            LINK_TARGET_CID_MISMATCH,
        ),
    };
    if let Some(cid) = carried {
        let presence = crate::storage::read_memory_cid_presence(conn, endpoint)
            .with_context(|| format!("import {}: read {end_name} cid", row.label(table)))?;
        return Ok(match presence {
            crate::storage::StoredMemoryCid::Absent => CidResolution::Value(Some(cid.to_string())),
            crate::storage::StoredMemoryCid::Present(Some(stored)) if stored == cid => {
                CidResolution::Value(Some(stored))
            }
            crate::storage::StoredMemoryCid::Present(_) => CidResolution::Mismatch(mismatch_reason),
        });
    }
    if matches!(table, LinkTable::Archived { .. }) || !crate::config::lineage_dag_enabled() {
        return Ok(CidResolution::Value(None));
    }
    let cid = match crate::storage::read_memory_cid_presence(conn, endpoint)
        .with_context(|| format!("import {}: read {end_name} cid", row.label(table)))?
    {
        crate::storage::StoredMemoryCid::Present(cid) => cid,
        crate::storage::StoredMemoryCid::Absent => None,
    };
    Ok(CidResolution::Value(cid))
}

/// What one link restore did, so a lane counts a landed row, an idempotent
/// re-import, a kept conflict, a refusal and a forged skip apart (rust-1-98
/// CBC-02). Every outcome but [`Self::Refused`] and [`Self::Suppressed`] is
/// already counted in the [`LinkAdmission`] tally.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRestoreOutcome {
    /// The row was written.
    Written,
    /// The stored row equals the restored row in every column; nothing was
    /// written (3-agent vote (71472661) L-6, V-1).
    AlreadyPresent,
    /// A DIFFERENT row holds the natural key; it is kept unchanged and the
    /// link is counted in `conflict_kept` and named (V-1).
    ConflictKept,
    /// A table constraint suppressed the insert and no row holds the key.
    Suppressed,
    /// Nothing was written, for this exact reason (#10414 N-1).
    Refused(&'static str),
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
            Self::AlreadyPresent
            | Self::ConflictKept
            | Self::Suppressed
            | Self::Refused(_)
            | Self::ForgedSkipped => 0,
        }
    }
}

/// Which admission gate set a restored link passes before the ONE write
/// (#10414 F3). Both run the ONE rule and the ONE write; they differ only in
/// the gates each lane ran before this change (decision: keep each lane's
/// gate set over one shared set because this change moves the write and the
/// attestation rule, not admission policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRestoreGates {
    /// An import (the admin import, the CLI import): the gates
    /// [`crate::store::MemoryStoreCore::link`] runs, on the caller's principal.
    Import,
    /// The cross-backend migrate (`crate::migrate`): the gates the
    /// federation-inbound write runs (no lineage wall-clock guard, #3435).
    Migration,
}

/// The K9 actor a migrated link with no `observed_by` is checked as, the
/// same fallback `create_link_inbound` uses.
pub const MIGRATION_UNATTRIBUTED_ACTOR: &str = "system";

/// The ONE SQLite link restore every lane calls: the rule, then the write,
/// then the count. A forged link writes nothing.
///
/// # Errors
///
/// Any SQLite error from [`write_restored_link`].
pub fn restore_link_row(
    conn: &Connection,
    table: LinkTable<'_>,
    row: &RestoredLink<'_>,
    tally: &mut LinkAdmission,
    warnings: &mut Vec<String>,
) -> Result<LinkRestoreOutcome> {
    let Some(admitted) = tally.admit(row, table, warnings) else {
        return Ok(LinkRestoreOutcome::ForgedSkipped);
    };
    let write = write_restored_link(conn, table, row, admitted.level)?;
    Ok(tally.record(admitted, write, row, table, warnings))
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
    restore_link_row(
        conn,
        LinkTable::Live,
        &RestoredLink::of_link(link),
        tally,
        warnings,
    )
}

/// [`restore_live_link`] behind the same gates the historical `create_link`
/// funnel ran, for the `cli::io` legacy loop, the SQLite admin import and
/// [`crate::store::MemoryStoreCore::restore_link`] on SQLite: the record-stop and
/// audit-trail fence, the link permission and lineage-acyclicity checks
/// (`validate_link_pre_create`) and the endpoint-presence check with its
/// typed `MemoryNotFound`.
///
/// decision: keep each lane's gate set over one shared gate set because this
/// change moves the write and the attestation rule, not admission policy.
///
/// #10414 N-2: `actor` is the authenticated principal of the caller (the
/// admin import's `ctx.effective_principal()`, the CLI's resolved caller
/// id), never a fixed "system", so the link permission check runs on who
/// asked; the PostgreSQL write checks on the same principal.
///
/// #10414 F3: `gates` is [`LinkRestoreGates::Migration`] for the
/// cross-backend migrate, which runs the federation-inbound gate set it ran
/// before (`create_link_inbound`): no lineage wall-clock guard, and the K9
/// check on the link's `observed_by`, skipped when the destination proved
/// `peer_attested`. The level that skip reads is the PROVEN level, never the
/// claim, so the rule runs before the gates. `actor` is unused there.
///
/// # Errors
///
/// Every refusal of those gates, and any SQLite error.
pub fn restore_live_link_gated(
    conn: &Connection,
    link: &MemoryLink,
    actor: &str,
    gates: LinkRestoreGates,
    tally: &mut LinkAdmission,
    warnings: &mut Vec<String>,
) -> Result<LinkRestoreOutcome> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let row = RestoredLink::of_link(link);
    let table = LinkTable::Live;
    // decision: the rule runs before the gates on every lane and both
    // backends (PostgreSQL admits before its transaction) over gates-first,
    // because the migration gates read the proven level and one order keeps
    // the backends' counts equal; a forged link writes nothing either way.
    let Some(admitted) = tally.admit(&row, table, warnings) else {
        return Ok(LinkRestoreOutcome::ForgedSkipped);
    };
    let (gate_actor, skip_governance, is_federation_import) = match gates {
        LinkRestoreGates::Import => (actor, false, false),
        LinkRestoreGates::Migration => (
            link.observed_by
                .as_deref()
                .unwrap_or(MIGRATION_UNATTRIBUTED_ACTOR),
            admitted.level == AttestLevel::PeerAttested,
            true,
        ),
    };
    crate::storage::validate_link_pre_create(
        conn,
        &link.source_id,
        &link.target_id,
        link.relation.as_str(),
        gate_actor,
        skip_governance,
        is_federation_import,
    )?;
    check_link_endpoints(conn, link)?;
    let write = write_restored_link(conn, table, &row, admitted.level)?;
    Ok(tally.record(admitted, write, &row, table, warnings))
}

/// Refuse a link whose source or target memory is absent, with the typed
/// `MemoryNotFound` naming which end.
fn check_link_endpoints(conn: &Connection, link: &MemoryLink) -> Result<()> {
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
    Ok(())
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
