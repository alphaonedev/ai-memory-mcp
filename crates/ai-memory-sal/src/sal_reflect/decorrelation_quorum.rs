// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure write-time reflection decorrelation quorum helpers hosted under
//! `store::sal_reflect` (L3 leaf, #10749 Phase 3C) so neither
//! `storage::reflect` nor `store::postgres` depends upward on `curator` (L4)
//! or across backends on `storage`.
//!
//! `storage::reflect` and `curator::decorrelation_probe` retain `pub use`
//! compat shims.

use serde::{Deserialize, Serialize};

/// Minimum number of producer-bearing reflections in a namespace before a
/// dominance figure is meaningful — below this the probe stays silent (a
/// 2-reflection corpus is trivially "dominated"). Mirrors the reflection-pass
/// ≥3 cluster floor (#666).
pub const MIN_REFLECTIONS_FLOOR: usize = 3;

/// The mandated honesty caveat carried on every advisory. At v0.8.0 producer
/// "distinctness" is CLAIMED (a self-asserted `agent_id` / `model_family`
/// string), not ATTESTED, so a LOW dominance figure does NOT prove genuine
/// model-family diversity, and a HIGH one is the real auditable signal. Attested
/// distinctness is the v0.9 enforcement lane (#1719 / #1171).
pub const CLAIMED_NOT_ATTESTED_CAVEAT: &str = "family attestation unavailable — producer diversity is CLAIMED (self-asserted \
     agent_id/model_family), not ATTESTED; this is a visibility signal, not an \
     enforced decorrelation guarantee (v0.9 #1719/#1171)";

/// v0.9.0 §25.3 S2 (D3-021, #1767) — verdict of the write-time decorrelation
/// quorum check (`evaluate_write_quorum`).
///
/// Computed over ATTESTED families ONLY: caller-CLAIMED (unattested)
/// rows contribute NOTHING to the count, so an unattested monoculture can
/// never be laundered into a "diverse" verdict (the anti-theater
/// property the D3-021 acceptance mandates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum QuorumOutcome {
    /// The corpus + incoming write span `k >= quorum_n` DISTINCT ATTESTED
    /// model families — the quorum is met.
    MeetsQuorum {
        /// The distinct attested-family count (`>= quorum_n`).
        distinct_attested_families: usize,
    },
    /// At least [`MIN_REFLECTIONS_FLOOR`] ATTESTED rows exist but they span
    /// fewer than `quorum_n` distinct families — a real, evidence-backed
    /// monoculture. This is the ONLY outcome an `enforce` mode refuses on.
    AttestedMonoculture {
        /// Distinct attested families present (`< quorum_n`).
        distinct_attested_families: usize,
        /// Total attested rows considered.
        attested_rows: usize,
    },
    /// Fewer than [`MIN_REFLECTIONS_FLOOR`] ATTESTED rows — there is not
    /// enough attested evidence to assert EITHER diversity OR monoculture.
    /// A claimed-only corpus lands here (zero attested rows) and is NEVER
    /// refused (anti-theater; the evasion asymmetry is documented below).
    InsufficientAttested {
        /// Attested rows present (`< MIN_REFLECTIONS_FLOOR`).
        attested_rows: usize,
    },
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — PURE write-time quorum decision.
#[must_use]
pub fn evaluate_write_quorum(
    corpus_attested_families: &[String],
    incoming_attested_family: Option<&str>,
    quorum_n: usize,
) -> QuorumOutcome {
    use std::collections::HashSet;

    let quorum_n = quorum_n.max(2);

    // Count attested ROWS (corpus rows + the incoming row iff attested).
    let attested_rows =
        corpus_attested_families.len() + usize::from(incoming_attested_family.is_some());

    // Distinct attested families across corpus + incoming.
    let mut families: HashSet<&str> = corpus_attested_families
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(f) = incoming_attested_family {
        families.insert(f);
    }
    let distinct = families.len();

    if attested_rows < MIN_REFLECTIONS_FLOOR {
        return QuorumOutcome::InsufficientAttested { attested_rows };
    }
    if distinct >= quorum_n {
        QuorumOutcome::MeetsQuorum {
            distinct_attested_families: distinct,
        }
    } else {
        QuorumOutcome::AttestedMonoculture {
            distinct_attested_families: distinct,
            attested_rows,
        }
    }
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — the write-gate action for a
/// reflection write, given the [`QuorumOutcome`] and the resolved
/// [`crate::config::ReflectDecorrelationMode`]. Shared by BOTH backend
/// chokepoints so the semantics never drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteGateAction {
    /// Write proceeds silently (mode `off`, or the quorum is met).
    Proceed,
    /// Write proceeds, but an advisory WARN is emitted (carries the
    /// human-readable detail incl. the CLAIMED-not-ATTESTED caveat).
    Advise(String),
    /// `enforce` mode + evidence-backed attested monoculture — the write
    /// is REFUSED and a signed refusal row is emitted.
    Refuse {
        /// Distinct attested families present (`< quorum_n`).
        distinct_attested_families: usize,
        /// Total attested rows considered.
        attested_rows: usize,
    },
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — PURE mapping from
/// `(mode, outcome)` to the write-gate action.
#[must_use]
pub fn decorrelation_write_action(
    mode: crate::config::ReflectDecorrelationMode,
    outcome: &QuorumOutcome,
    quorum_n: usize,
    total_reflections: usize,
) -> WriteGateAction {
    use crate::config::ReflectDecorrelationMode as Mode;
    if matches!(mode, Mode::Off) {
        return WriteGateAction::Proceed;
    }
    match *outcome {
        QuorumOutcome::MeetsQuorum { .. } => WriteGateAction::Proceed,
        QuorumOutcome::InsufficientAttested { attested_rows } => match mode {
            // #10830 (`NHI-P1-8`) — under `Enforce`, fail closed on an
            // unattested monoculture once the namespace reaches
            // `MIN_REFLECTIONS_FLOOR` so omitting attestation cannot bypass
            // decorrelation enforcement.
            Mode::Enforce if total_reflections >= MIN_REFLECTIONS_FLOOR => {
                WriteGateAction::Refuse {
                    distinct_attested_families: 0,
                    attested_rows,
                }
            }
            _ if attested_rows == 0 => WriteGateAction::Proceed,
            _ => WriteGateAction::Advise(format!(
                "reflection decorrelation: only {attested_rows} ATTESTED of {total_reflections} \
                 corpus reflections (quorum_n={quorum_n}); insufficient attested evidence — \
                 {CLAIMED_NOT_ATTESTED_CAVEAT}"
            )),
        },
        QuorumOutcome::AttestedMonoculture {
            distinct_attested_families,
            attested_rows,
        } => match mode {
            Mode::Enforce => WriteGateAction::Refuse {
                distinct_attested_families,
                attested_rows,
            },
            // Advisory (and the unreachable Off arm): warn, proceed.
            _ => WriteGateAction::Advise(format!(
                "reflection decorrelation: attested monoculture — {distinct_attested_families} \
                 distinct attested families across {attested_rows} attested rows \
                 (of {total_reflections} corpus, quorum_n={quorum_n}); would REFUSE under \
                 enforce mode — {CLAIMED_NOT_ATTESTED_CAVEAT}"
            )),
        },
    }
}
