// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Plan execution and refusal formatting for key-role minting/repair (#3717).

use super::plan::{Action, Plan, PlanOptions, Step};
use super::types::{Posture, RoleId};
use crate::encryption::escrow;
use crate::storage::snapshot_file::NotDurableReport;
use anyhow::{Context as _, Result, bail};
use std::path::Path;

/// What [`execute`] did for one role. Never `Minted` unless a generator
/// reported a fresh mint; never `Repaired` unless the role is complete
/// afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MintOutcome {
    Present,
    Minted,
    Repaired,
    NotRequired,
    CannotMint,
    OperatorSupplied,
}

/// One role's outcome.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Outcome {
    pub role: RoleId,
    pub outcome: MintOutcome,
    pub reason: String,
}

/// The refusal text for a plan that refuses (one line per refusing role).
#[must_use]
pub fn refusal_text(plan: &Plan) -> String {
    let lines: Vec<String> = plan
        .refusals()
        .iter()
        .map(|s| format!("  {:<17} {}", s.role.label(), s.reason))
        .collect();
    format!(
        "keys init: refusing before any write — a key role is partly on disk and cannot be \
         completed without minting a different key (#3717):\n{}",
        lines.join("\n")
    )
}

/// The refusal text for a leaky directory or file.
#[must_use]
pub fn loose_text(posture: &Posture) -> Option<String> {
    let mut lines = Vec::new();
    if let Some(mode) = posture.key_dir_mode.filter(|_| posture.key_dir_is_loose()) {
        lines.push(format!(
            "  {} is mode {mode:04o}; fix: chmod 0700 {}",
            posture.key_dir.display(),
            posture.key_dir.display()
        ));
    }
    for f in posture.loose_files() {
        lines.push(format!(
            "  {} is mode {:04o}; fix: {}",
            f.path.display(),
            f.mode.unwrap_or_default(),
            f.chmod_fix()
        ));
    }
    if lines.is_empty() {
        return None;
    }
    Some(format!(
        "keys init: refusing to mint into a key directory that leaks — private material must be \
         0600 and the directory 0700 (#3717):\n{}",
        lines.join("\n")
    ))
}

/// Carry out `plan` for `posture`. Refuses BEFORE ANY WRITE when the plan
/// refuses or the directory leaks; otherwise each `Mint` / `Repair` step
/// runs through the role's own generator and reports a typed outcome.
///
/// # Errors
/// The plan refuses, the directory leaks, or a generator fails (every
/// generator refuses on its own partial states as well — belt and braces),
/// or a file is written but not confirmed durable (#10214).
pub fn execute(posture: &Posture, plan: &Plan, opts: &PlanOptions) -> Result<Vec<Outcome>> {
    let (out, report) = execute_reported(posture, plan, opts)?;
    report.finish()?;
    Ok(out)
}

/// #10309 — [`execute`] that hands back the files written but not confirmed
/// durable (#10214) instead of failing on them, so `keys init` can print
/// them as a warning and keep its success exit. A failed step after such a
/// file keeps the report as text context on its error (#10310).
///
/// # Errors
/// As [`execute`], except a written-but-not-durable file is in the report.
pub(crate) fn execute_reported(
    posture: &Posture,
    plan: &Plan,
    opts: &PlanOptions,
) -> Result<(Vec<Outcome>, NotDurableReport)> {
    if let Some(text) = loose_text(posture) {
        bail!(text);
    }
    if plan.is_refused() {
        bail!(refusal_text(plan));
    }
    let dir = posture.key_dir.as_path();
    let host = opts.host.as_deref().unwrap_or(DEFAULT_TLS_HOST);
    let mut out = Vec::with_capacity(plan.steps.len());
    let mut report = NotDurableReport::new();
    for step in &plan.steps {
        let outcome = match step.action {
            Action::Present => MintOutcome::Present,
            Action::NotRequired => MintOutcome::NotRequired,
            Action::CannotMint => MintOutcome::CannotMint,
            Action::OperatorSupplied => MintOutcome::OperatorSupplied,
            Action::Refuse => unreachable!("refusals bail above"),
            Action::Mint | Action::Repair => {
                match run_step(
                    posture,
                    step,
                    dir,
                    host,
                    opts.recovery_key_out.as_deref(),
                    &mut report,
                ) {
                    Ok(outcome) => outcome,
                    Err(e) => return Err(report.context_on(e)),
                }
            }
        };
        out.push(Outcome {
            role: step.role,
            outcome,
            reason: step.reason.clone(),
        });
    }
    Ok((out, report))
}

/// The bind host `keys init` covers for the local TLS leaf when none is
/// given (the loopback set plus the machine hostname are always covered).
pub const DEFAULT_TLS_HOST: &str = "127.0.0.1";

fn run_step(
    posture: &Posture,
    step: &Step,
    dir: &Path,
    host: &str,
    recovery_key_out: Option<&Path>,
    report: &mut NotDurableReport,
) -> Result<MintOutcome> {
    use crate::identity::keypair::{DAEMON_KEYPAIR_LABEL, EnsureOutcome, ensure_keypair_reported};
    let repairing = step.action == Action::Repair;
    let agent_id = posture.agent_id.as_str();
    match step.role {
        RoleId::RecoveryAnchor => {
            let out = recovery_key_out
                .context("the recovery-anchor step needs --recovery-key-out (planned as Mint)")?;
            escrow::mint_recovery_keypair(dir, out).context("minting the recovery keypair")?;
            Ok(MintOutcome::Minted)
        }
        RoleId::Identity | RoleId::DaemonSigner => {
            let label = if step.role == RoleId::Identity {
                agent_id
            } else {
                DAEMON_KEYPAIR_LABEL
            };
            let (ensured, not_durable) = ensure_keypair_reported(label, dir, false)
                .with_context(|| format!("ensuring the {} keypair", step.role.label()))?;
            report.absorb(not_durable);
            match ensured {
                EnsureOutcome::Generated { .. } => Ok(MintOutcome::Minted),
                EnsureOutcome::RepairedPublicFromPrivate { .. } => Ok(MintOutcome::Repaired),
                EnsureOutcome::AlreadyExists { .. } => Ok(if repairing {
                    MintOutcome::Repaired
                } else {
                    MintOutcome::Present
                }),
                EnsureOutcome::PublicOnlyDegraded { pub_path, .. } => bail!(
                    "{} refused: {} exists without its private half (planned as {:?})",
                    step.role.label(),
                    pub_path.display(),
                    step.action
                ),
                EnsureOutcome::SkippedDisabled => bail!("keypair auto-generation is disabled"),
            }
        }
        RoleId::AtRestWrap => {
            if repairing {
                escrow::repair_public_half(agent_id, dir)?;
                match escrow::ensure_escrow(agent_id, dir)? {
                    escrow::EscrowOutcome::Present | escrow::EscrowOutcome::Written => {
                        Ok(MintOutcome::Repaired)
                    }
                    escrow::EscrowOutcome::NoRecoveryKey => Ok(MintOutcome::CannotMint),
                }
            } else {
                crate::encryption::get_or_create_keypair_in(agent_id, dir)
                    .with_context(|| format!("minting the at-rest wrap keypair for {agent_id}"))?;
                if !escrow::escrow_present(agent_id, dir) {
                    bail!(
                        "the at-rest key for {agent_id} was minted but no escrow was written — \
                         no recovery key is enrolled at {}",
                        escrow::recovery_pub_path(dir).display()
                    );
                }
                Ok(MintOutcome::Minted)
            }
        }
        RoleId::Tls => {
            let (tls, not_durable) = crate::tls_bootstrap::ensure_local_tls_reported(dir, host)
                .context("minting the local TLS certificate")?;
            report.absorb(not_durable);
            Ok(match tls.outcome {
                crate::tls_bootstrap::Outcome::Generated => MintOutcome::Minted,
                crate::tls_bootstrap::Outcome::Renewed { .. }
                | crate::tls_bootstrap::Outcome::Reused => MintOutcome::Repaired,
                // #3709 — the operator supplied this TLS material; we neither
                // minted nor repaired it. #3717 added MintOutcome::OperatorSupplied
                // (roles.rs) exactly for this case, so map to it truthfully.
                crate::tls_bootstrap::Outcome::OperatorSupplied => MintOutcome::OperatorSupplied,
            })
        }
        RoleId::CapabilityOwner => {
            let mut outcome = crate::cli::capability::init_owner(dir)
                .context("minting the capability owner custody")?;
            report.absorb(std::mem::take(&mut outcome.not_durable));
            Ok(if outcome.already_initialized() {
                if repairing {
                    MintOutcome::Repaired
                } else {
                    MintOutcome::Present
                }
            } else if repairing {
                MintOutcome::Repaired
            } else {
                MintOutcome::Minted
            })
        }
    }
}
