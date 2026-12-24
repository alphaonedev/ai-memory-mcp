// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-neutral seal mark types (`SealRecord`, `SealState`) shared by
//! SQLite and PostgreSQL row-attestation verifiers (#10087, #10088, #10830).

use std::collections::BTreeMap;
use std::path::PathBuf;

use super::Attestation;

/// First line of every seal file.
pub const SEAL_HEADER: &str = "ai-memory row-attest seal v1";
/// Unreadable-seal reason when the seal path is not a regular file.
pub const SEAL_NOT_REGULAR_FILE: &str = "not a regular file";

/// Format the canonical unreadable-seal diagnostic shared by SQLite and PG.
#[must_use]
pub fn format_unreadable_seal(path: &std::path::Path, why: &str) -> String {
    format!("the anchored seal {} cannot be read: {why}", path.display())
}
/// Key of the id high-water line.
const HIGH_WATER_KEY: &str = "high_water";
/// Key of a per-table head line.
const HEAD_KEY: &str = "head";

/// The marks one seal records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SealRecord {
    /// Highest `row_attestations` id seen.
    pub high_water: i64,
    /// Highest table sequence seen, per attested table.
    pub heads: BTreeMap<String, i64>,
}

impl SealRecord {
    /// The marks of `attestations`.
    #[must_use]
    pub fn of(attestations: &[Attestation]) -> Self {
        let mut rec = Self::default();
        for a in attestations {
            rec.add(a);
        }
        rec
    }

    /// Fold one attestation into the marks (#10116: the one fold [`Self::of`]
    /// and every streamed read share, so a streamed seal equals the slice form).
    pub fn add(&mut self, a: &Attestation) {
        self.high_water = self.high_water.max(a.id);
        match self.heads.get_mut(&a.table) {
            Some(head) => *head = (*head).max(a.table_seq),
            None => {
                self.heads.insert(a.table.clone(), a.table_seq);
            }
        }
    }

    /// The field-wise maximum of `self` and `other` (a seal never moves back).
    #[must_use]
    pub fn merged(mut self, other: &Self) -> Self {
        self.high_water = self.high_water.max(other.high_water);
        for (t, s) in &other.heads {
            let head = self.heads.entry(t.clone()).or_insert(*s);
            *head = (*head).max(*s);
        }
        self
    }

    /// Render the canonical seal file text.
    #[must_use]
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!("{SEAL_HEADER}\n{HIGH_WATER_KEY} {}\n", self.high_water);
        for (t, s) in &self.heads {
            let _ = writeln!(out, "{HEAD_KEY} {t} {s}");
        }
        out
    }

    /// Parse the canonical seal file text.
    ///
    /// # Errors
    ///
    /// Returns a human-readable parse reason on malformed seal text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(SEAL_HEADER) {
            return Err("the header line is not the seal header".to_string());
        }
        let mut high_water = None;
        let mut heads = BTreeMap::new();
        for line in lines {
            let parts: Vec<&str> = line.split(' ').collect();
            match parts.as_slice() {
                [HIGH_WATER_KEY, n] if high_water.is_none() => {
                    high_water = Some(n.parse::<i64>().map_err(|e| format!("{line:?}: {e}"))?);
                }
                [HEAD_KEY, t, n] if !t.is_empty() && !heads.contains_key(*t) => {
                    let n = n.parse::<i64>().map_err(|e| format!("{line:?}: {e}"))?;
                    heads.insert((*t).to_string(), n);
                }
                _ => return Err(format!("unexpected line {line:?}")),
            }
        }
        let high_water = high_water.ok_or_else(|| "no high_water line".to_string())?;
        Ok(Self { high_water, heads })
    }
}

/// What the anchor holds for one database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealState {
    /// No seal: no signing session or clean verify has seen this file, or
    /// the run is unanchored (and so never clean).
    NotSealed,
    /// The recorded marks.
    Sealed(SealRecord),
    /// A seal exists and cannot be read; a defect, never `NotSealed`.
    Unreadable {
        /// The seal file.
        path: PathBuf,
        /// Why it cannot be read.
        why: String,
    },
}
