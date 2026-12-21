// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure backend-agnostic link restore admission, comparison, and receipt types
//! lifted from `src/portability/link_restore.rs` so `store` (L3) depends
//! downward instead of upward on `portability` (L4).

use std::collections::HashMap;

use crate::identity::attest::{
    DestinationKey, ImportedLinkClaim, LinkAttestDisposition, destination_link_key,
    reconcile_imported_link_claim_with,
};
use crate::models::{AttestLevel, MemoryLink};

/// The fixed phrase every forged-link warning carries.
pub const LINK_FORGED_PHRASE: &str = "signature does not verify";
/// The fixed phrase every lowered-link warning carries.
pub const LINK_LOWERED_PHRASE: &str = "lowered to unsigned";
/// Structured tracing target for link-import warnings and refusals.
pub(crate) const IMPORT_LOG_TARGET: &str = "ai_memory::import";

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

    pub(crate) fn label(&self, table: LinkTable<'_>) -> String {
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
