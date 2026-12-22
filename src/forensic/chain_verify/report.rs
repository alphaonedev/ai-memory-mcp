// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Report, fault, and content-id verdict types for `verify-reflection-chain`.

use std::collections::HashMap;

use rusqlite::Connection;
use serde::Serialize;

/// #9634 — most mismatch and unreadable detail rows one sweep keeps (the
/// counts stay exact; only the per-row detail is capped).
pub const MAX_SWEEP_DETAIL_ROWS: usize = 100;

/// #9634 — one swept row whose columns could not be decoded. The class is a
/// fixed label; no stored byte of the row is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnreadableRow {
    /// The row id, when the id column itself decodes.
    pub id: Option<String>,
    /// Why the row could not be read.
    pub error_class: GenesisReadErrorClass,
}

/// v0.9.0 G8 (#1825) — outcome of a fleet-wide cid sweep.
#[derive(Debug, Serialize)]
pub struct CidSweepReport {
    /// Rows carrying a non-NULL `cid` AND `cid_genesis` (i.e. checkable).
    pub checked: usize,
    /// Rows whose recomputed BLAKE3 address matched the stored `cid`.
    pub cid_verified: usize,
    /// Rows whose recomputed address did NOT match (partial corruption).
    pub cid_mismatched: usize,
    /// #9634 — rows whose `id`, `cid` or `cid_genesis` column does not
    /// decode (a TEXT or numeric genesis, for example). A failure, like a
    /// mismatch: the row's content-id cannot be confirmed.
    pub cid_unreadable: usize,
    /// Rows with a `cid` but a NULL `cid_genesis` (e.g. forgotten rows,
    /// T7) — unverifiable, reported but not a failure.
    pub cid_unverifiable: usize,
    /// Per-mismatch `id: description` detail (at most
    /// [`MAX_SWEEP_DETAIL_ROWS`]).
    pub mismatches: Vec<String>,
    /// #9634 — per-unreadable-row detail (at most [`MAX_SWEEP_DETAIL_ROWS`]).
    pub unreadable: Vec<UnreadableRow>,
}

impl CidSweepReport {
    /// `true` when no swept row mismatched and none was unreadable. An
    /// unverifiable row (NULL genesis) does not fail the sweep.
    #[must_use]
    pub const fn passes(&self) -> bool {
        self.cid_mismatched == 0 && self.cid_unreadable == 0
    }
}

// ─────────────────────────────────────────────────────────────────────
// Report types
// ─────────────────────────────────────────────────────────────────────

/// One `reflects_on` edge in the ancestry tree, with its verification
/// result.
#[derive(Debug, Serialize)]
pub struct EdgeResult {
    pub source_id: String,
    pub target_id: String,
    /// Signature bytes as hex, or `null` when the edge is unsigned.
    pub signature_hex: Option<String>,
    pub attest_level: String,
    pub verified: bool,
    /// Human-readable reason when `verified = false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Per-`signed_events` row summary for a memory in the chain.
#[derive(Debug, Serialize)]
pub struct SignedEventSummary {
    pub memory_id: String,
    pub event_id: String,
    pub event_type: String,
    pub attest_level: String,
    pub timestamp: String,
    pub signature_present: bool,
}

/// #9505 — why the root's `cid_genesis` could not be read. Fixed labels
/// only: the storage error's own text is never printed, so no stored bytes
/// and no path reach the operator's streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GenesisReadErrorClass {
    /// The stored value is not a BLOB (wrong SQLite type or a failed
    /// conversion).
    DecodeError,
    /// The provenance column or the schema stamp is not in the shape this
    /// binary expects (#9496).
    SchemaFault,
    /// Any other storage error.
    StorageError,
}

impl GenesisReadErrorClass {
    /// Classify a failed `read_cid_genesis` by the error's type, never its
    /// text.
    pub(crate) fn of(err: &anyhow::Error) -> Self {
        if err
            .downcast_ref::<crate::storage::schema_guard::ProvenanceReadFault>()
            .is_some()
        {
            return Self::SchemaFault;
        }
        match err.downcast_ref::<rusqlite::Error>() {
            Some(
                rusqlite::Error::InvalidColumnType(..)
                | rusqlite::Error::FromSqlConversionFailure(..),
            ) => Self::DecodeError,
            _ => Self::StorageError,
        }
    }

    /// The label printed in text mode and serialised in JSON mode.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DecodeError => "decode_error",
            Self::SchemaFault => "schema_fault",
            Self::StorageError => "storage_error",
        }
    }
}

/// #9505 (3-agent vote (71472661), ruling fe96bc17) — the verification input
/// that could not be read. Each stage is a fixed label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadStage {
    /// The database could not be opened.
    Open,
    /// The root memory row could not be read.
    Root,
    /// The reflection chain (memory rows, edges, governance or signed
    /// events) could not be read.
    Chain,
    /// The `--cid` sweep query could not be prepared.
    CidSweepPrepare,
    /// The `--cid` sweep query could not be stepped.
    CidSweepStep,
}

impl ReadStage {
    /// The label printed in text mode and serialised in JSON mode.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Root => "root",
            Self::Chain => "chain",
            Self::CidSweepPrepare => "cid_sweep_prepare",
            Self::CidSweepStep => "cid_sweep_step",
        }
    }
}

/// #9505 — a read that the verdict needs failed: the state UNREADABLE (ok
/// false, exit 2, one document). Only the stage and the error class are
/// kept, never the storage error's text, so no stored byte and no path
/// reaches the operator's streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReadFault {
    /// Which input could not be read.
    pub stage: ReadStage,
    /// Why, classified by the error's type.
    pub error_class: GenesisReadErrorClass,
}

impl ReadFault {
    pub(crate) fn of(stage: ReadStage, err: &anyhow::Error) -> Self {
        Self {
            stage,
            error_class: GenesisReadErrorClass::of(err),
        }
    }

    pub(crate) fn of_sqlite(stage: ReadStage, err: rusqlite::Error) -> Self {
        Self::of(stage, &anyhow::Error::new(err))
    }
}

impl std::fmt::Display for ReadFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} could not be read ({})",
            self.stage.label(),
            self.error_class.label()
        )
    }
}

impl std::error::Error for ReadFault {}

/// #9505 — the root memory's content-id verdict (3-agent vote (71472661),
/// B + J1). A root that was not checked (no genesis, or no cid) has NO
/// value: `ChainReport::root_cid` is `None` and the field is omitted from
/// the JSON. `Mismatch` and `Unreadable` fail the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RootCidCheck {
    /// The stored genesis is the pre-image of the root's cid.
    Verified { cid: String },
    /// The stored genesis was read and is NOT the pre-image of the cid.
    Mismatch { cid: String },
    /// The stored genesis could not be read.
    Unreadable { error_class: GenesisReadErrorClass },
}

impl RootCidCheck {
    /// `true` only for [`RootCidCheck::Verified`].
    #[must_use]
    pub const fn passes(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }
}

/// #9505 — read the root's genesis and decide its content-id state. Runs
/// BEFORE anything is printed. A read error is `Unreadable` whether or not
/// the row carries a cid (fail closed: a column that does not decode is
/// itself evidence); a NULL genesis or a NULL cid is "not checked".
pub(crate) fn check_root_cid(
    conn: &Connection,
    root: &crate::models::Memory,
) -> Option<RootCidCheck> {
    match crate::db::read_cid_genesis(conn, &root.id) {
        Err(err) => Some(RootCidCheck::Unreadable {
            error_class: GenesisReadErrorClass::of(&err),
        }),
        Ok(None) => None,
        Ok(Some(genesis)) => {
            let cid = root.cid.as_deref()?;
            Some(if crate::identity::cid::verify_cid(cid, &genesis).is_ok() {
                RootCidCheck::Verified {
                    cid: cid.to_string(),
                }
            } else {
                RootCidCheck::Mismatch {
                    cid: cid.to_string(),
                }
            })
        }
    }
}

/// Full chain-integrity report — the `AgenticMem Attest` tier evidence
/// packet.
#[derive(Debug, Serialize)]
pub struct ChainReport {
    /// v0.7.0 G-PHASE-E-4 (#709) — top-line PASS/FAIL flag for the
    /// chain. `true` when every edge verified AND no namespace
    /// exceeded its governance cap AND (#9505) the root content-id
    /// check, when it ran (`root_cid` set), is `verified`: a root
    /// genesis that mismatches or cannot be read makes it `false`; AND
    /// (#9634) the `--cid` sweep, when it ran (`cid_sweep` set), found no
    /// mismatched and no unreadable row.
    /// Surfaced as the first field on the JSON wire shape so external
    /// auditors / CI scripts can `jq '.ok'` instead of recomputing the
    /// predicate. The shell exit code mirrors this field: `0` when
    /// `ok = true`, `2` when `ok = false` (matching the
    /// `verify-forensic-bundle` exit convention, also raised to `2`
    /// in #709). The verb sets it ONCE, after the root check and the sweep
    /// and before anything is printed ([`ChainReport::with_root_cid`],
    /// [`ChainReport::with_cid_sweep`]).
    pub ok: bool,
    /// Root memory id supplied on the command line.
    pub root_id: String,
    /// Total number of distinct memories visited (root + ancestors).
    pub n_memories: usize,
    /// Longest path from root to a depth-0 memory.
    pub chain_depth: usize,
    /// Number of `reflects_on` edges that passed Ed25519 verification
    /// (or were unsigned but presence-confirmed).
    pub edges_verified: usize,
    /// Number of edges that failed verification, with reasons.
    pub edges_failed: usize,
    /// Per-edge detail.
    pub edges: Vec<EdgeResult>,
    /// Maximum `reflection_depth` column value per namespace.
    pub max_reflection_depth_per_namespace: HashMap<String, i32>,
    /// `"within_cap"` when no namespace exceeded its governance cap,
    /// `"exceeded_cap"` when at least one did, or
    /// `"no_cap_configured"` when no governance policy rows exist.
    pub bounded_status: String,
    /// #9505 — the root content-id verdict. Additive and optional: `None`
    /// (not checked) is omitted from the JSON, and the forensic-bundle
    /// builder never sets it, so `verification.json` is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_cid: Option<RootCidCheck>,
    /// #9634 — the `--cid` sweep, embedded in the one report. Additive and
    /// optional: `None` (no `--cid`) is omitted from the JSON, and the
    /// forensic-bundle builder never sets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid_sweep: Option<CidSweepReport>,
    /// Optional `signed_events` entries when `--include-signed-events`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signed_events: Vec<SignedEventSummary>,
    /// RFC3339 timestamp of report generation.
    pub generated_at: String,
}

impl ChainReport {
    /// #9505 — record the root content-id verdict and fold it into the ONE
    /// final `ok`: a `Mismatch` or `Unreadable` root makes `ok` false; a root
    /// that was not checked (`None`) leaves it as the chain walk set it.
    #[must_use]
    pub fn with_root_cid(mut self, check: Option<RootCidCheck>) -> Self {
        if let Some(verdict) = &check {
            self.ok = self.ok && verdict.passes();
        }
        self.root_cid = check;
        self
    }

    /// #9634 — record the `--cid` sweep and fold it into the ONE final `ok`:
    /// a mismatched or unreadable row makes `ok` false; no sweep (`None`)
    /// leaves it as it was.
    #[must_use]
    pub fn with_cid_sweep(mut self, sweep: Option<CidSweepReport>) -> Self {
        if let Some(report) = &sweep {
            self.ok = self.ok && report.passes();
        }
        self.cid_sweep = sweep;
        self
    }
}
