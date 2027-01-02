// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 5 (`#10874` / `CV-B5`): Pure Sovereign Export (`E1..E4`) &
//! Classification Lattice Decision Kernel.
//!
//! Called directly by `ai-memory-security::sovereign_export::sovereign_export_allowed`
//! so the exact Kani-proved decision gate governs all 4 egress channels.

use crate::models::sovereign_class::ClassificationLevel;

/// Egress channel evaluated by [`evaluate_sovereign_export`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportChannelKind {
    /// `E1` — `/sync/push` & `/sync/since` federation replication (shadow-eligible).
    E1Sync,
    /// `E2` — latent A2A packet egress (NEVER relaxed by shadow mode).
    E2LatentA2a,
    /// `E3` — Arrow Flight egress (NEVER relaxed by shadow mode).
    E3ArrowFlight,
    /// `E4` — cold-tier S3/Lance egress (NEVER relaxed by shadow mode).
    E4ColdTier,
}

/// Fail-closed refusal reasons mirroring `sovereign_export::ExportRefusal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportRefusalKind {
    /// Row is `LOCAL-ONLY` and cannot leave via non-E1 channels or cross-org.
    LocalOnlyBlocked,
    /// Tagged row jurisdiction does not match `origin_domain`.
    JurisdictionOriginMismatch,
    /// Destination clearance does not dominate row `data_class`.
    InsufficientClearance,
    /// Cross-org export attempted without a `D11` agreement.
    CrossOrgAgreementRequired,
    /// `D11` agreement was not dual-operator verified.
    CrossOrgAgreementUnverified,
    /// `D11` agreement expired (`now >= expires_at`).
    CrossOrgAgreementExpired,
    /// `D11` agreement origin/recipient did not match transfer domains.
    CrossOrgAgreementDomainMismatch,
    /// `D11` agreement `max_data_class` does not dominate row `data_class`.
    CrossOrgAgreementClassExceeded,
}

/// Verified decision inputs extracted from strings/timestamps by the L1 adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportGateInput {
    /// Egress channel (`E1..E4`).
    pub channel: ExportChannelKind,
    /// Classification level of the row being exported.
    pub row_class: ClassificationLevel,
    /// Maximum classification level cleared at the destination.
    pub target_clearance: ClassificationLevel,
    /// `true` iff the row's jurisdiction is `LOCAL-ONLY`.
    pub is_local_only: bool,
    /// `true` iff origin and target resolve to the same `org:<trust_domain>`.
    pub intra_org: bool,
    /// `true` iff `row.jurisdiction` matches `target.origin_domain`.
    pub jurisdiction_matches_origin: bool,
    /// Rolling-upgrade shadow mode (ONLY permitted to soften `E1Sync`).
    pub shadow_mode: bool,
    /// `true` iff a `D11` cross-org agreement grant was supplied.
    pub has_grant: bool,
    /// `true` iff the `D11` grant passed dual distinct operator verification.
    pub grant_dual_operator_verified: bool,
    /// `true` iff `now_epoch_secs < grant.expires_at_epoch_secs`.
    pub grant_unexpired: bool,
    /// `true` iff the `D11` grant's `(origin, recipient)` match the transfer.
    pub grant_domains_match: bool,
    /// Maximum classification level authorized by the `D11` grant.
    pub grant_max_data_class: ClassificationLevel,
}

/// Permit returned when [`evaluate_sovereign_export`] allows export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportGatePermit {
    /// Channel evaluated.
    pub channel: ExportChannelKind,
    /// Whether origin and target are intra-org.
    pub intra_org: bool,
    /// `true` ONLY when `E1Sync` + `shadow_mode` softened a strict denial.
    pub shadow_would_deny: bool,
}

/// Strict (non-shadow) sovereign export gate.
pub const fn evaluate_sovereign_export_strict(
    input: ExportGateInput,
) -> Result<bool, ExportRefusalKind> {
    if !input.target_clearance.dominates(input.row_class) {
        return Err(ExportRefusalKind::InsufficientClearance);
    }
    if input.is_local_only {
        if input.intra_org && matches!(input.channel, ExportChannelKind::E1Sync) {
            return Ok(true);
        }
        return Err(ExportRefusalKind::LocalOnlyBlocked);
    }
    if !input.jurisdiction_matches_origin {
        return Err(ExportRefusalKind::JurisdictionOriginMismatch);
    }
    if input.intra_org {
        return Ok(true);
    }
    if !input.has_grant {
        return Err(ExportRefusalKind::CrossOrgAgreementRequired);
    }
    if !input.grant_dual_operator_verified {
        return Err(ExportRefusalKind::CrossOrgAgreementUnverified);
    }
    if !input.grant_unexpired {
        return Err(ExportRefusalKind::CrossOrgAgreementExpired);
    }
    if !input.grant_domains_match {
        return Err(ExportRefusalKind::CrossOrgAgreementDomainMismatch);
    }
    if !input.grant_max_data_class.dominates(input.row_class) {
        return Err(ExportRefusalKind::CrossOrgAgreementClassExceeded);
    }
    Ok(false)
}

/// Full sovereign export gate with `E1Sync`-only shadow-mode confinement.
pub const fn evaluate_sovereign_export(
    input: ExportGateInput,
) -> Result<ExportGatePermit, ExportRefusalKind> {
    match evaluate_sovereign_export_strict(input) {
        Ok(intra_org) => Ok(ExportGatePermit {
            channel: input.channel,
            intra_org,
            shadow_would_deny: false,
        }),
        Err(refusal) => {
            if input.shadow_mode && matches!(input.channel, ExportChannelKind::E1Sync) {
                Ok(ExportGatePermit {
                    channel: input.channel,
                    intra_org: input.intra_org,
                    shadow_would_deny: true,
                })
            } else {
                Err(refusal)
            }
        }
    }
}
