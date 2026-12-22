// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 `PRAGMA synchronous` durability level types and env-value parser
//! lifted from `crate::storage::connection::synchronous` (#1961 / #3553 / #10749)
//! so `effective_policy` (L1) and `storage::connection` (L3) share one SSOT
//! with zero upward `effective_policy -> storage` dependency.

// Single SSOT lifted to L0 `models::security_floor_flags` (`#10749` Wave 4).
pub use ai_memory_core::models::security_floor_flags::{
    DEFAULT_DB_SYNCHRONOUS, ENV_DB_SYNCHRONOUS, SynchronousLevel,
};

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
