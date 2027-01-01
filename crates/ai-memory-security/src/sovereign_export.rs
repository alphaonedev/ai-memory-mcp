// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B5` (#10765) — single shared pure export-gate evaluator
//! (`sovereign_export_allowed`) covering egress channels `E1..E4`.
//!
//! - `E1`: `/sync/push` & `/sync/since` (supports explicit `shadow_mode` for
//!   zero-deadlock rolling upgrades).
//! - `E2`: Latent A2A transport (never relaxed by `shadow_mode`).
//! - `E3`: Arrow Flight `do_get` / `do_exchange` (never relaxed by `shadow_mode`).
//! - `E4`: Cold-tier S3/Lance export (never relaxed by `shadow_mode`).
//!
//! # Invariants
//!
//! - `LOCAL-ONLY` rows fail closed on every cross-domain export (`E1..E4`).
//! - Intra-org (`org:<trust_domain>`) migration clearance allows same-org
//!   movement only when `target_clearance.dominates(&row_class.data_class)`.
//! - Cross-org movement requires a verified, unexpired, domain-matching,
//!   class-dominating dual-operator `D11` agreement.
//! - `shadow_mode` only turns denials into `Ok(ExportPermit { shadow_would_deny: true, .. })`
//!   on [`ExportChannel::E1Sync`]; `E2`, `E3`, and `E4` always fail closed.

use std::fmt;

use ai_memory_core::models::sovereign_class::{ClassificationLevel, ClassificationTuple};

/// Egress channel evaluated by [`sovereign_export_allowed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportChannel {
    /// `E1` — `/sync/push` & `/sync/since` federation replication.
    E1Sync,
    /// `E2` — latent A2A packet egress.
    E2LatentA2a,
    /// `E3` — Arrow Flight egress.
    E3ArrowFlight,
    /// `E4` — cold-tier S3/Lance egress.
    E4ColdTier,
}

/// Destination context for a sovereign export decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportTarget<'a> {
    /// Egress channel (`E1..E4`).
    pub channel: ExportChannel,
    /// Source trust domain (e.g. `"org:acme"`).
    pub origin_domain: &'a str,
    /// Destination trust domain (e.g. `"org:acme"` or `"org:beta"`).
    pub target_domain: &'a str,
    /// Maximum classification level cleared at the destination.
    pub target_clearance: ClassificationLevel,
    /// Rolling-upgrade shadow mode (honored on [`ExportChannel::E1Sync`] ONLY).
    pub shadow_mode: bool,
}

/// Verified `D11` agreement grant metadata consulted by [`sovereign_export_allowed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOrgAgreementGrant<'a> {
    /// Origin trust domain committed in `D11`.
    pub origin_domain: &'a str,
    /// Recipient trust domain committed in `D11`.
    pub recipient_domain: &'a str,
    /// Maximum classification level authorized by `D11`.
    pub max_data_class: ClassificationLevel,
    /// Agreement expiration in Unix epoch seconds.
    pub expires_at_epoch_secs: u64,
    /// Must be `true` only after dual distinct enrolled operator verification.
    pub dual_operator_verified: bool,
}

/// Permit returned when [`sovereign_export_allowed`] allows export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportPermit {
    /// Channel that was evaluated.
    pub channel: ExportChannel,
    /// `true` when origin and destination resolve to the same `org:<trust_domain>`.
    pub intra_org: bool,
    /// `true` only when `E1` shadow mode allowed a request that strict mode
    /// would have denied (for telemetry/alerts during rolling upgrades).
    pub shadow_would_deny: bool,
}

/// Fail-closed refusal reasons returned by [`sovereign_export_allowed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportRefusal {
    /// Row is `LOCAL-ONLY` and may not cross domain boundaries (or non-E1 channels).
    LocalOnlyBlocked,
    /// Non-`LOCAL-ONLY` row jurisdiction does not match `target.origin_domain`.
    JurisdictionOriginMismatch,
    /// Destination clearance does not dominate the row's `data_class`.
    InsufficientClearance,
    /// Cross-org export attempted without a `D11` agreement.
    CrossOrgAgreementRequired,
    /// `D11` agreement was not dual-operator verified.
    CrossOrgAgreementUnverified,
    /// `D11` agreement expired.
    CrossOrgAgreementExpired,
    /// `D11` agreement origin/recipient did not match the transfer.
    CrossOrgAgreementDomainMismatch,
    /// `D11` agreement `max_data_class` does not dominate the row's `data_class`.
    CrossOrgAgreementClassExceeded,
}

impl ExportRefusal {
    /// Stable machine-readable tag for logs, metrics, and HTTP/MCP error envelopes.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::LocalOnlyBlocked => "sovereign_local_only_blocked",
            Self::JurisdictionOriginMismatch => "sovereign_jurisdiction_origin_mismatch",
            Self::InsufficientClearance => "sovereign_insufficient_clearance",
            Self::CrossOrgAgreementRequired => "sovereign_d11_required",
            Self::CrossOrgAgreementUnverified => "sovereign_d11_unverified",
            Self::CrossOrgAgreementExpired => "sovereign_d11_expired",
            Self::CrossOrgAgreementDomainMismatch => "sovereign_d11_domain_mismatch",
            Self::CrossOrgAgreementClassExceeded => "sovereign_d11_class_exceeded",
        }
    }
}

impl fmt::Display for ExportRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

impl std::error::Error for ExportRefusal {}

/// Returns `true` when `origin` and `target` are non-empty and identify the
/// exact same `org:<trust_domain>` (symmetric ASCII case-insensitive prefix).
#[must_use]
pub fn is_intra_org(origin: &str, target: &str) -> bool {
    let o = origin.trim();
    let t = target.trim();
    let has_org_prefix = o.len() > 4 && o.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("org:"));
    !o.is_empty() && !t.is_empty() && has_org_prefix && o.eq_ignore_ascii_case(t)
}

/// Evaluate whether exporting a row classified as `row_class` to `target` is
/// allowed (`CV-B5`, `E1..E4` single shared chokepoint).
///
/// # Errors
/// Returns [`ExportRefusal`] when export is denied (unless `target.channel` is
/// [`ExportChannel::E1Sync`] and `target.shadow_mode` is `true`, in which case
/// `Ok(ExportPermit { shadow_would_deny: true, .. })` is returned for
/// rolling-upgrade telemetry).
pub fn sovereign_export_allowed(
    row_class: &ClassificationTuple,
    target: &ExportTarget<'_>,
    agreement: Option<&CrossOrgAgreementGrant<'_>>,
    now_epoch_secs: u64,
) -> Result<ExportPermit, ExportRefusal> {
    use ai_memory_core::trust_kernel::sovereign_export::{
        ExportChannelKind, ExportGateInput, ExportRefusalKind, evaluate_sovereign_export,
    };
    let channel_kind = match target.channel {
        ExportChannel::E1Sync => ExportChannelKind::E1Sync,
        ExportChannel::E2LatentA2a => ExportChannelKind::E2LatentA2a,
        ExportChannel::E3ArrowFlight => ExportChannelKind::E3ArrowFlight,
        ExportChannel::E4ColdTier => ExportChannelKind::E4ColdTier,
    };
    let intra_org = is_intra_org(target.origin_domain, target.target_domain);
    let jurisdiction_matches_origin = row_class
        .jurisdiction
        .trim()
        .eq_ignore_ascii_case(target.origin_domain.trim());
    let (
        has_grant,
        grant_dual_operator_verified,
        grant_unexpired,
        grant_domains_match,
        grant_max_data_class,
    ) = match agreement {
        Some(g) => (
            true,
            g.dual_operator_verified,
            now_epoch_secs < g.expires_at_epoch_secs,
            g.origin_domain
                .trim()
                .eq_ignore_ascii_case(target.origin_domain.trim())
                && g.recipient_domain
                    .trim()
                    .eq_ignore_ascii_case(target.target_domain.trim()),
            g.max_data_class,
        ),
        None => (false, false, false, false, ClassificationLevel::Public),
    };
    let input = ExportGateInput {
        channel: channel_kind,
        row_class: row_class.data_class,
        target_clearance: target.target_clearance,
        is_local_only: row_class.is_local_only(),
        intra_org,
        jurisdiction_matches_origin,
        shadow_mode: target.shadow_mode,
        has_grant,
        grant_dual_operator_verified,
        grant_unexpired,
        grant_domains_match,
        grant_max_data_class,
    };
    match evaluate_sovereign_export(input) {
        Ok(permit) => Ok(ExportPermit {
            channel: target.channel,
            intra_org: permit.intra_org,
            shadow_would_deny: permit.shadow_would_deny,
        }),
        Err(refusal) => Err(match refusal {
            ExportRefusalKind::LocalOnlyBlocked => ExportRefusal::LocalOnlyBlocked,
            ExportRefusalKind::JurisdictionOriginMismatch => {
                ExportRefusal::JurisdictionOriginMismatch
            }
            ExportRefusalKind::InsufficientClearance => ExportRefusal::InsufficientClearance,
            ExportRefusalKind::CrossOrgAgreementRequired => {
                ExportRefusal::CrossOrgAgreementRequired
            }
            ExportRefusalKind::CrossOrgAgreementUnverified => {
                ExportRefusal::CrossOrgAgreementUnverified
            }
            ExportRefusalKind::CrossOrgAgreementExpired => ExportRefusal::CrossOrgAgreementExpired,
            ExportRefusalKind::CrossOrgAgreementDomainMismatch => {
                ExportRefusal::CrossOrgAgreementDomainMismatch
            }
            ExportRefusalKind::CrossOrgAgreementClassExceeded => {
                ExportRefusal::CrossOrgAgreementClassExceeded
            }
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_target<'a>(
        channel: ExportChannel,
        origin_domain: &'a str,
        target_domain: &'a str,
        target_clearance: ClassificationLevel,
        shadow_mode: bool,
    ) -> ExportTarget<'a> {
        ExportTarget {
            channel,
            origin_domain,
            target_domain,
            target_clearance,
            shadow_mode,
        }
    }

    fn valid_grant() -> CrossOrgAgreementGrant<'static> {
        CrossOrgAgreementGrant {
            origin_domain: "org:acme",
            recipient_domain: "org:beta",
            max_data_class: ClassificationLevel::Confidential,
            expires_at_epoch_secs: 2_000_000_000,
            dual_operator_verified: true,
        }
    }

    #[test]
    fn intra_org_migration_clearance_and_clearance_floor() {
        let row = ClassificationTuple::local_only_default();
        let same_org = make_target(
            ExportChannel::E1Sync,
            "org:acme",
            "ORG:ACME",
            ClassificationLevel::Restricted,
            false,
        );
        let permit = sovereign_export_allowed(&row, &same_org, None, 1_800_000_000).unwrap();
        assert!(permit.intra_org);
        assert!(!permit.shadow_would_deny);

        let low_clearance = make_target(
            ExportChannel::E1Sync,
            "org:acme",
            "org:acme",
            ClassificationLevel::Internal,
            false,
        );
        let err = sovereign_export_allowed(&row, &low_clearance, None, 1_800_000_000).unwrap_err();
        assert_eq!(err, ExportRefusal::InsufficientClearance);
        assert_eq!(err.tag(), "sovereign_insufficient_clearance");
        assert!(err.to_string().contains("sovereign_insufficient_clearance"));

        assert!(!is_intra_org("org:", "org:"));
        assert!(!is_intra_org("acme", "acme"));
    }

    #[test]
    fn local_only_blocks_all_cross_domain_channels() {
        let row = ClassificationTuple::local_only_default();
        let grant = valid_grant();
        for ch in [
            ExportChannel::E1Sync,
            ExportChannel::E2LatentA2a,
            ExportChannel::E3ArrowFlight,
            ExportChannel::E4ColdTier,
        ] {
            let t = make_target(
                ch,
                "org:acme",
                "org:beta",
                ClassificationLevel::Restricted,
                false,
            );
            assert_eq!(
                sovereign_export_allowed(&row, &t, Some(&grant), 1_800_000_000),
                Err(ExportRefusal::LocalOnlyBlocked)
            );
        }
    }

    #[test]
    fn cross_org_requires_valid_d11_and_shadow_mode_is_e1_only() {
        let row =
            ClassificationTuple::new("org:acme", ClassificationLevel::Confidential, "standard");
        let grant = valid_grant();

        for ch in [
            ExportChannel::E1Sync,
            ExportChannel::E2LatentA2a,
            ExportChannel::E3ArrowFlight,
            ExportChannel::E4ColdTier,
        ] {
            let t = make_target(
                ch,
                "org:acme",
                "org:beta",
                ClassificationLevel::Confidential,
                false,
            );
            assert_eq!(
                sovereign_export_allowed(&row, &t, None, 1_800_000_000),
                Err(ExportRefusal::CrossOrgAgreementRequired)
            );
            let permit = sovereign_export_allowed(&row, &t, Some(&grant), 1_800_000_000).unwrap();
            assert!(!permit.intra_org);
            assert!(!permit.shadow_would_deny);
        }

        // Unverified, expired, domain-mismatch, class-exceeded all fail closed.
        let t_e2 = make_target(
            ExportChannel::E2LatentA2a,
            "org:acme",
            "org:beta",
            ClassificationLevel::Restricted,
            true, // shadow mode MUST NOT relax E2!
        );
        let unverified = CrossOrgAgreementGrant {
            dual_operator_verified: false,
            ..grant.clone()
        };
        assert_eq!(
            sovereign_export_allowed(&row, &t_e2, Some(&unverified), 1_800_000_000),
            Err(ExportRefusal::CrossOrgAgreementUnverified)
        );
        assert_eq!(
            sovereign_export_allowed(&row, &t_e2, Some(&grant), 2_000_000_000),
            Err(ExportRefusal::CrossOrgAgreementExpired)
        );
        let wrong_domain = CrossOrgAgreementGrant {
            recipient_domain: "org:gamma",
            ..grant.clone()
        };
        assert_eq!(
            sovereign_export_allowed(&row, &t_e2, Some(&wrong_domain), 1_800_000_000),
            Err(ExportRefusal::CrossOrgAgreementDomainMismatch)
        );
        let low_grant = CrossOrgAgreementGrant {
            max_data_class: ClassificationLevel::Internal,
            ..grant
        };
        assert_eq!(
            sovereign_export_allowed(&row, &t_e2, Some(&low_grant), 1_800_000_000),
            Err(ExportRefusal::CrossOrgAgreementClassExceeded)
        );

        // E1 shadow mode permits with shadow_would_deny = true.
        let t_e1_shadow = make_target(
            ExportChannel::E1Sync,
            "org:acme",
            "org:beta",
            ClassificationLevel::Confidential,
            true,
        );
        let shadow_permit =
            sovereign_export_allowed(&row, &t_e1_shadow, None, 1_800_000_000).unwrap();
        assert!(shadow_permit.shadow_would_deny);
        assert!(!shadow_permit.intra_org);
    }

    #[test]
    fn w1_s2_blocks_cross_jurisdiction_and_local_only_non_e1_and_case_folds_org_prefix() {
        // Symmetric ASCII case-insensitive org prefix matching.
        assert!(is_intra_org("ORG:acme", "org:ACME"));
        assert!(is_intra_org("Org:acme", "ORG:acme"));
        assert!(!is_intra_org("ORG:", "org:"));
        assert!(!is_intra_org("éé:x", "éé:x"));

        // LOCAL-ONLY intra-org migration clearance is strictly E1Sync-only.
        let local = ClassificationTuple::local_only_default();
        for ch in [
            ExportChannel::E2LatentA2a,
            ExportChannel::E3ArrowFlight,
            ExportChannel::E4ColdTier,
        ] {
            let same_org = make_target(
                ch,
                "ORG:acme",
                "org:acme",
                ClassificationLevel::Restricted,
                false,
            );
            assert_eq!(
                sovereign_export_allowed(&local, &same_org, None, 1_800_000_000),
                Err(ExportRefusal::LocalOnlyBlocked)
            );
        }

        // Non-LOCAL-ONLY row with mismatched jurisdiction MUST fail closed on
        // BOTH intra-org and cross-org D11 paths.
        let gamma_row =
            ClassificationTuple::new("org:gamma", ClassificationLevel::Confidential, "standard");
        let intra_mismatch = make_target(
            ExportChannel::E1Sync,
            "org:acme",
            "org:acme",
            ClassificationLevel::Restricted,
            false,
        );
        assert_eq!(
            sovereign_export_allowed(&gamma_row, &intra_mismatch, None, 1_800_000_000),
            Err(ExportRefusal::JurisdictionOriginMismatch)
        );
        let cross_mismatch = make_target(
            ExportChannel::E2LatentA2a,
            "org:acme",
            "org:beta",
            ClassificationLevel::Restricted,
            false,
        );
        let grant = valid_grant();
        assert_eq!(
            sovereign_export_allowed(&gamma_row, &cross_mismatch, Some(&grant), 1_800_000_000),
            Err(ExportRefusal::JurisdictionOriginMismatch)
        );
    }
}
