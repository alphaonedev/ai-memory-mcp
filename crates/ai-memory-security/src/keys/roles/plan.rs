// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure planning for key-role initialization and repair (#3717).

use super::types::{Need, Partial, Posture, RoleId, RoleState};
use crate::encryption::escrow;
use std::path::PathBuf;

/// What the plan says to do about one role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Absent and mintable here: mint.
    Mint,
    /// Recoverable partial: repair from the surviving private half.
    Repair,
    /// Complete: nothing to do.
    Present,
    /// Not needed under this configuration: nothing to do.
    NotRequired,
    /// Needed but this installation cannot mint it (fleet TLS, no recovery
    /// key): nothing is written; the reason names the remedy.
    CannotMint,
    /// A lost-private or unreadable partial: the whole run refuses BEFORE
    /// any write.
    Refuse,
    /// Operator material: never touched.
    OperatorSupplied,
}

/// One planned step.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Step {
    pub role: RoleId,
    pub action: Action,
    pub reason: String,
}

/// The plan for a posture: one step per role, in role order.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Plan {
    pub steps: Vec<Step>,
}

impl Plan {
    /// The steps that refuse the run.
    #[must_use]
    pub fn refusals(&self) -> Vec<&Step> {
        self.steps
            .iter()
            .filter(|s| s.action == Action::Refuse)
            .collect()
    }

    /// Whether any step refuses (then [`execute`](crate::keys::roles::execute) writes nothing).
    #[must_use]
    pub fn is_refused(&self) -> bool {
        !self.refusals().is_empty()
    }

    /// The step for `role`.
    #[must_use]
    pub fn step(&self, role: RoleId) -> &Step {
        self.steps
            .iter()
            .find(|s| s.role == role)
            .expect("every role is planned")
    }
}

/// Inputs the plan needs beyond the posture.
#[derive(Clone, Debug, Default)]
pub struct PlanOptions {
    /// Mint a deployment recovery keypair, writing its PRIVATE half here.
    pub recovery_key_out: Option<PathBuf>,
    /// The bind host the local TLS leaf must cover.
    pub host: Option<String>,
}

/// Decide, purely, what `keys init` does about each role of `posture`.
/// Consumed unchanged by the dry run, the real run and `keys status`.
#[must_use]
pub fn plan(posture: &Posture, opts: &PlanOptions) -> Plan {
    let recovery_available = posture.recovery_enrolled || opts.recovery_key_out.is_some();
    let steps = posture
        .roles
        .iter()
        .map(|r| {
            let (action, reason) = match r.state {
                _ if r.need == Need::NotRequired => (Action::NotRequired, r.why.clone()),
                RoleState::Complete => (Action::Present, "present".to_string()),
                RoleState::OperatorSupplied => (Action::OperatorSupplied, r.detail.clone()),
                RoleState::Partial(Partial::LostPrivate | Partial::Unreadable) => {
                    (Action::Refuse, r.detail.clone())
                }
                RoleState::Partial(Partial::Recoverable) => match r.id {
                    RoleId::AtRestWrap if !recovery_available && !r.files[1].present => {
                        (Action::CannotMint, r.detail.clone())
                    }
                    _ => (Action::Repair, r.detail.clone()),
                },
                RoleState::Absent => match r.id {
                    RoleId::RecoveryAnchor if opts.recovery_key_out.is_none() => {
                        (Action::CannotMint, r.detail.clone())
                    }
                    RoleId::AtRestWrap if !recovery_available => (
                        Action::CannotMint,
                        format!(
                            "no recovery key is enrolled — the at-rest key is minted only with \
                             its escrow; enroll one first: {}",
                            escrow::REMEDY_ENROLL_RECOVERY_KEY
                        ),
                    ),
                    _ if r.mint_command.is_none() => (Action::CannotMint, r.why.clone()),
                    _ => (Action::Mint, format!("absent; {}", r.why)),
                },
            };
            Step {
                role: r.id,
                action,
                reason,
            }
        })
        .collect();
    Plan { steps }
}
