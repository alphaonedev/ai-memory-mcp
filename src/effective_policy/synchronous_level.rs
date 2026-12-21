// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 `PRAGMA synchronous` durability level types and env-value parser
//! lifted from `crate::storage::connection::synchronous` (#1961 / #3553 / #10749)
//! so `effective_policy` (L1) and `storage::connection` (L3) share one SSOT
//! with zero upward `effective_policy -> storage` dependency.

/// v1.0.0 #1961 (R23/R7) — env knob selecting the `PRAGMA synchronous`
/// durability level applied by every `storage::open`.
///
/// The compiled default is `NORMAL` (the #1579 B7 performance posture):
/// under WAL, `NORMAL` fsyncs at each checkpoint but NOT at every commit,
/// so a **power loss** (not merely a process crash) can lose the tail of
/// acknowledged commits that were in the WAL but not yet checkpoint-fsync'd.
/// A power-loss-durable deployment sets `AI_MEMORY_DB_SYNCHRONOUS=FULL`
/// (or the harder `EXTRA`), which fsyncs the WAL at every commit so an
/// acknowledged write survives a power cut — at a throughput cost. The
/// `asi-hard` hardened profile ([`crate::security_profile`]) pins `FULL`.
pub const ENV_DB_SYNCHRONOUS: &str = "AI_MEMORY_DB_SYNCHRONOUS";

/// The compiled-default `PRAGMA synchronous` level. `NORMAL` keeps the
/// #1579 B7 performance posture byte-for-byte for deployments that do not
/// opt into power-loss durability.
pub const DEFAULT_DB_SYNCHRONOUS: &str = "NORMAL";

/// v1.0.0 #3553 — the four `PRAGMA synchronous` levels, numbered as SQLite
/// numbers them (`PRAGMA synchronous` answers `0`/`1`/`2`/`3`). ONE SSOT for
/// the token grammar, the certified floor, and the durability class each
/// level buys, shared by the open funnels, `security_profile::KNOBS`, the
/// `doctor` Storage section and the `doctor --posture` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SynchronousLevel {
    /// `0` — no fsync at all; the OS decides when bytes reach the platter.
    Off,
    /// `1` — under WAL, fsync at each CHECKPOINT, not each commit (the
    /// compiled #1579 B7 default).
    Normal,
    /// `2` — fsync the WAL at every commit; an acknowledged write survives a
    /// power cut on honest hardware.
    Full,
    /// `3` — `FULL` plus an fsync of the directory after every commit in
    /// DELETE mode; under WAL it behaves as `FULL`.
    Extra,
}

impl SynchronousLevel {
    /// The canonical upper-case token (`OFF` / `NORMAL` / `FULL` / `EXTRA`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Normal => "NORMAL",
            Self::Full => "FULL",
            Self::Extra => "EXTRA",
        }
    }

    /// Parse an operator token (case-insensitive, trimmed). `None` for
    /// anything outside the four-token grammar so a typo can never resolve
    /// to a level — callers fall through to the compiled default.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_uppercase().as_str() {
            "OFF" => Some(Self::Off),
            "NORMAL" => Some(Self::Normal),
            "FULL" => Some(Self::Full),
            "EXTRA" => Some(Self::Extra),
            _ => None,
        }
    }

    /// Map the integer `PRAGMA synchronous` answers back to a level. `None`
    /// for anything outside `0..=3` (never observed from SQLite; kept total
    /// rather than panicking on a hostile or future engine — ERRORS-08).
    #[must_use]
    pub const fn from_pragma(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Off),
            1 => Some(Self::Normal),
            2 => Some(Self::Full),
            3 => Some(Self::Extra),
            _ => None,
        }
    }

    /// The certified SQLite envelope (standard §0.1 / §5; the `asi-hard`
    /// pin): `FULL` or the stronger `EXTRA`.
    #[must_use]
    pub const fn meets_certified_floor(self) -> bool {
        matches!(self, Self::Full | Self::Extra)
    }

    /// When an acknowledged commit reaches stable storage under WAL.
    #[must_use]
    pub const fn fsync_cadence(self) -> &'static str {
        match self {
            Self::Off => crate::write_receipt::FSYNC_CADENCE_OFF,
            Self::Normal => "per-checkpoint",
            Self::Full | Self::Extra => crate::write_receipt::FSYNC_CADENCE_PER_COMMIT,
        }
    }

    /// The recovery-point objective on a POWER LOSS (not a process crash —
    /// WAL crash-consistency holds at every level; see PERFORMANCE.md
    /// §"Power-loss durability"), stated as what an acknowledged write may
    /// lose.
    #[must_use]
    pub const fn rpo_on_power_loss(self) -> &'static str {
        match self {
            Self::Off => "every acknowledged commit not yet written back by the OS",
            Self::Normal => "acknowledged commits since the last WAL checkpoint",
            Self::Full | Self::Extra => "none (each acknowledged commit is fsync'd)",
        }
    }
}

impl std::fmt::Display for SynchronousLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where the resolved [`SynchronousLevel`] came from (the ladder rung that
/// won), so an operator-facing report can say WHY a process runs at a level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynchronousSource {
    /// A recognised `AI_MEMORY_DB_SYNCHRONOUS` token.
    Env,
    /// The env was unset: the compiled [`DEFAULT_DB_SYNCHRONOUS`].
    CompiledDefault,
    /// The env was set to an UNRECOGNISED token and fell through to the
    /// compiled default (a typo never weakens durability below the floor).
    CompiledDefaultAfterUnrecognisedEnv,
}

impl SynchronousSource {
    /// Short operator-facing label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env AI_MEMORY_DB_SYNCHRONOUS",
            Self::CompiledDefault => "compiled default",
            Self::CompiledDefaultAfterUnrecognisedEnv => {
                "compiled default (AI_MEMORY_DB_SYNCHRONOUS set but unrecognised)"
            }
        }
    }
}

/// The resolved `PRAGMA synchronous` posture of THIS process: the level every
/// connection this binary opens applies, and the rung of the ladder that
/// produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedSynchronous {
    /// The level applied at every open.
    pub level: SynchronousLevel,
    /// Which ladder rung won.
    pub source: SynchronousSource,
}

/// Pure value-level helper shared by `storage::connection::resolved_synchronous`
/// and [`crate::effective_policy::EffectivePolicy::resolve`].
#[must_use]
pub(crate) fn resolve_synchronous_value(raw: Option<&str>) -> ResolvedSynchronous {
    let compiled =
        SynchronousLevel::parse(DEFAULT_DB_SYNCHRONOUS).unwrap_or(SynchronousLevel::Normal);
    match raw {
        Some(v) => match SynchronousLevel::parse(v) {
            Some(level) => ResolvedSynchronous {
                level,
                source: SynchronousSource::Env,
            },
            None => ResolvedSynchronous {
                level: compiled,
                source: SynchronousSource::CompiledDefaultAfterUnrecognisedEnv,
            },
        },
        None => ResolvedSynchronous {
            level: compiled,
            source: SynchronousSource::CompiledDefault,
        },
    }
}
