// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `PRAGMA synchronous` durability level resolution and live connection probe.

use anyhow::{Context, Result};
use rusqlite::Connection;

/// v1.0.0 #1961 (R23/R7) — env knob selecting the `PRAGMA synchronous`
/// durability level applied by every [`open`].
///
/// The compiled default is `NORMAL` (the #1579 B7 performance posture):
/// under WAL, `NORMAL` fsyncs at each checkpoint but NOT at every commit,
/// so a **power loss** (not merely a process crash) can lose the tail of
/// acknowledged commits that were in the WAL but not yet checkpoint-fsync'd.
/// A power-loss-durable deployment sets `AI_MEMORY_DB_SYNCHRONOUS=FULL`
/// (or the harder `EXTRA`), which fsyncs the WAL at every commit so an
/// acknowledged write survives a power cut — at a throughput cost. The
/// `asi-hard` hardened profile ([`crate::security_profile`]) pins `FULL`.
/// Env var controlling SQLite `PRAGMA synchronous` (`#3553`), lifted to L0
/// `models::security_floor_flags` (`#10749` Wave 4) and re-exported verbatim.
pub use crate::models::security_floor_flags::{
    DEFAULT_DB_SYNCHRONOUS, ENV_DB_SYNCHRONOUS, SynchronousLevel,
};

/// The SQLite pragma name the durability level is applied through (#3550:
/// shared with `restore`'s pre-checkpoint `synchronous = FULL`; #3553: read
/// back by [`live_synchronous`] so the writer, reader and diagnostic sites
/// cannot name different pragmas).
pub(crate) const PRAGMA_SYNCHRONOUS: &str = "synchronous";

/// Resolve the effective `PRAGMA synchronous` token for this process.
///
/// Ladder: [`ENV_DB_SYNCHRONOUS`] env (case-insensitive; one of
/// `OFF` / `NORMAL` / `FULL` / `EXTRA`) > compiled
/// [`DEFAULT_DB_SYNCHRONOUS`]. An unset or unrecognised value falls
/// through to the default so a typo never silently weakens durability
/// below the compiled floor.
#[must_use]
pub fn db_synchronous() -> &'static str {
    resolved_synchronous().level.as_str()
}

/// The single durability class a single-node SQLite store can ever be in
/// (standard §0.2 vocabulary: `local-only` · `quorum W-of-N` ·
/// `replicated+backup`). Quorum and replicated classes are federation
/// properties (#3555), never something `PRAGMA synchronous` can raise.
pub use crate::models::sentinels::DURABILITY_CLASS_LOCAL_ONLY;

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
/// connection this binary opens ([`open`], [`open_unmigrated`],
/// [`open_read_only`]) applies, and the rung of the ladder that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedSynchronous {
    /// The level applied at every open.
    pub level: SynchronousLevel,
    /// Which ladder rung won.
    pub source: SynchronousSource,
}

/// Pure value-level helper shared by [`resolved_synchronous`] and
/// [`crate::effective_policy::EffectivePolicy::resolve`].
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

/// v1.0.0 #3553 — resolve the effective `PRAGMA synchronous` level AND its
/// provenance. Same ladder as [`db_synchronous`] (which is now a thin view
/// of this): a recognised env token > the compiled default.
#[must_use]
pub fn resolved_synchronous() -> ResolvedSynchronous {
    if let Some(resolved) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.db_synchronous)
    {
        return resolved;
    }
    let raw = std::env::var(ENV_DB_SYNCHRONOUS).ok();
    resolve_synchronous_value(raw.as_deref())
}

/// v1.0.0 #3553 — read the LIVE `PRAGMA synchronous` of `conn`.
///
/// `PRAGMA synchronous` is a per-CONNECTION setting that is never persisted
/// in the database file, so this observes the connection it is handed — the
/// posture THIS process applied at open — and can never be a statement about
/// another process's connection. Every open funnel in this module applies
/// [`db_synchronous`], so on a connection from those funnels the answer is
/// the resolved level; a disagreement is a funnel defect worth surfacing,
/// which is why the diagnostics read it rather than trusting the resolver.
///
/// # Errors
/// The PRAGMA query failing, or an answer outside SQLite's `0..=3`.
pub fn live_synchronous(conn: &Connection) -> Result<SynchronousLevel> {
    let raw: i64 = conn
        .pragma_query_value(None, PRAGMA_SYNCHRONOUS, |row| row.get(0))
        .context("read PRAGMA synchronous")?;
    SynchronousLevel::from_pragma(raw)
        .ok_or_else(|| anyhow::anyhow!("PRAGMA synchronous answered {raw}, outside SQLite's 0..=3"))
}

impl crate::write_receipt::WriteDurability {
    /// Observe the live SQLite connection, never the configured default.
    ///
    /// # Errors
    /// Fails if the synchronous PRAGMA cannot be read or is unrecognised.
    pub fn sqlite(conn: &Connection) -> Result<Self> {
        let level = live_synchronous(conn)?;
        Ok(Self::local(level.fsync_cadence()))
    }
}
