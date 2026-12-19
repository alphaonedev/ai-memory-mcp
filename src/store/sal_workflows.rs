// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic coordination, checkpoint, and routine workflow DTOs and
//! pure classifiers (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from `crate::actions`,
//! `crate::checkpoints`, and `crate::routines` so existing callers compile
//! unchanged during Phase 3A.

use crate::models::{Action, ActionState, Checkpoint, EdgeType};

// ---- Actions CAS / remote transition ---------------------------------------

/// Outcome of a compare-and-swap action transition (#1718 H1).
#[derive(Debug, Clone)]
pub enum CasOutcome {
    NotFound,
    StateMismatch { current: ActionState },
    Illegal { from: ActionState, to: ActionState },
    Applied(Action),
}

/// Exact length of a federated transition's operation nonce (#4024 / F3).
pub const OP_NONCE_LEN: usize = 16;

/// #4024 — the signed operation identity (`ActionTransitionOp.nonce`) of a
/// federated action transition, guaranteed EXACTLY [`OP_NONCE_LEN`] bytes by
/// construction (ERRORS-09). Anything else (empty, short, oversized) cannot be
/// built, so it can never be recorded.
///
/// **Verified-only contract (F2, 5-agent vote 4d3ea1c5 / decision f41cf98b):**
/// an `OpNonce` is constructed ONLY on the receive path's VERIFIED arm
/// (`TransitionAuthz::Accept`: the signature verified against the actor's
/// enrolled key). An op admitted without verification (an unsigned op, or one
/// from an unenrolled actor, under the rollout hatch
/// `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG=0`) takes the plain CAS and records NO
/// identity - so an unauthenticated, sender-chosen nonce can never pre-empt the
/// real actor's later signed op. Replay protection (#1805) therefore covers
/// VERIFIED ops only.
#[derive(Debug, Clone, Copy)]
pub struct OpNonce<'a>(&'a [u8]);

impl<'a> OpNonce<'a> {
    /// `None` unless `bytes` is exactly [`OP_NONCE_LEN`] bytes.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        (bytes.len() == OP_NONCE_LEN).then_some(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// Signer component of the transition identity key (#4024 v3d).
#[must_use]
pub fn identity_signer(claimed_by: Option<&str>) -> &str {
    claimed_by.unwrap_or("")
}

/// SHA-256 of the canonical signed transition bytes (#4024 / F1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpDigest([u8; 32]);

impl OpDigest {
    /// Digest of `t`'s canonical signed bytes.
    ///
    /// # Errors
    ///
    /// Returns any canonical CBOR encoding error.
    pub fn of(t: &crate::identity::sign::SignableTransition<'_>) -> anyhow::Result<Self> {
        use sha2::{Digest, Sha256};
        let bytes = crate::identity::sign::canonical_cbor_transition(t)?;
        Ok(Self(Sha256::digest(&bytes).into()))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// One inbound federated transition applied under its operation identity (#4024).
#[derive(Debug, Clone, Copy)]
pub struct RemoteTransition<'a> {
    pub action_id: &'a str,
    pub from: ActionState,
    pub to: ActionState,
    pub claimed_by: Option<&'a str>,
    pub now: i64,
    pub nonce: OpNonce<'a>,
    pub digest: OpDigest,
}

/// Outcome of `transition_cas_once` (#4024).
#[derive(Debug, Clone)]
pub enum RemoteCasOutcome {
    Fresh(CasOutcome),
    AlreadyApplied,
    IdentityConflict,
}

/// Shared SQL WHERE-tail identifying frontier actions for `ns_placeholder`.
#[must_use]
pub(crate) fn frontier_where_tail_with(ns_placeholder: &str) -> String {
    format!(
        "a.namespace = {ns_placeholder} AND a.state = '{pending}' \
           AND NOT EXISTS ( \
             SELECT 1 FROM action_edges e JOIN actions b ON b.id = e.to_action \
             WHERE e.from_action = a.id \
               AND e.edge_type IN ('{requires}', '{gated_by}') \
               AND b.state <> '{done}') \
           AND NOT EXISTS ( \
             SELECT 1 FROM action_edges e JOIN actions b ON b.id = e.from_action \
             WHERE e.to_action = a.id AND e.edge_type = '{blocks}' \
               AND b.state NOT IN ('{done}', '{failed}', '{abandoned}')) \
           AND NOT EXISTS ( \
             SELECT 1 FROM action_edges e JOIN actions b ON b.id = e.from_action \
             WHERE e.to_action = a.id AND e.edge_type = '{unlocks}' \
               AND b.state <> '{done}')",
        pending = ActionState::Pending.as_str(),
        requires = EdgeType::Requires.as_str(),
        gated_by = EdgeType::GatedBy.as_str(),
        blocks = EdgeType::Blocks.as_str(),
        unlocks = EdgeType::Unlocks.as_str(),
        done = ActionState::Done.as_str(),
        failed = ActionState::Failed.as_str(),
        abandoned = ActionState::Abandoned.as_str(),
    )
}

// ---- Checkpoints -----------------------------------------------------------

/// Outcome of a local checkpoint resolve attempt (#2995).
#[derive(Debug, Clone)]
pub enum ResolveOutcome {
    Resolved(Box<Checkpoint>),
    NotFound,
    Conflict(Box<Checkpoint>),
}

/// Disposition of an inbound checkpoint resolution under first-resolution-wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundResolutionOutcome {
    Applied,
    Noop,
    Conflict,
    RefusedReservedKind,
}

fn resolutions_match(local: &Checkpoint, incoming: &Checkpoint) -> bool {
    local.state == incoming.state
        && local.resolved_by == incoming.resolved_by
        && local.resolution == incoming.resolution
}

/// First-resolution-wins disposition comparing an incoming resolution against
/// the locally committed checkpoint (#3075).
#[must_use]
pub(crate) fn classify_against_local(
    local: &Checkpoint,
    incoming: &Checkpoint,
) -> InboundResolutionOutcome {
    if resolutions_match(local, incoming) {
        InboundResolutionOutcome::Noop
    } else {
        InboundResolutionOutcome::Conflict
    }
}
