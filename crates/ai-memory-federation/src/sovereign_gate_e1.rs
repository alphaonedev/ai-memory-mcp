// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B5` (#10765) — `E1` sovereign export gate for federation
//! `/sync/push` and outbound broadcast, delegating strictly to
//! [`ai_memory_security::sovereign_export::sovereign_export_allowed`].
//!
//! Includes the `AI_MEMORY_SOVEREIGN_E1_SHADOW_MODE` rolling-upgrade toggle:
//! when enabled (`"1"` / `"true"`), denials return
//! `Ok(ExportPermit { shadow_would_deny: true, .. })` for telemetry without
//! blocking rolling upgrades (never relaxes `E2`, `E3`, or `E4`).

use ai_memory_core::models::Memory;
use ai_memory_core::models::sovereign_class::{
    ClassificationLevel, ClassificationTuple, DEFAULT_RETENTION_CLASS, LOCAL_ONLY_JURISDICTION,
};
use ai_memory_security::sovereign_export::{
    CrossOrgAgreementGrant, ExportChannel, ExportPermit, ExportRefusal, ExportTarget,
    sovereign_export_allowed,
};

/// Env toggle for `E1` rolling-upgrade shadow mode (default: disabled / fail-closed).
pub const ENV_E1_SHADOW_MODE: &str = "AI_MEMORY_SOVEREIGN_E1_SHADOW_MODE";

/// Env var specifying the local node's sovereign trust domain (e.g. `org:acme`).
pub const ENV_SOVEREIGN_ORIGIN_DOMAIN: &str = "AI_MEMORY_SOVEREIGN_ORIGIN_DOMAIN";

/// Env var specifying per-peer sovereign trust targets as comma-separated
/// `peer_id=target_domain:clearance` entries (e.g. `peer-a=org:acme:restricted`).
/// Unlisted or malformed entries fail closed to `Public` clearance.
pub const ENV_SOVEREIGN_PEER_TARGETS: &str = "AI_MEMORY_SOVEREIGN_PEER_TARGETS";

/// Metadata key storing classification level on federated memory JSON.
const META_SOVEREIGN_CLASS: &str = "sovereign_class";
/// Metadata key storing jurisdiction / trust domain on federated memory JSON.
const META_JURISDICTION: &str = "jurisdiction";
/// Metadata key storing retention class on federated memory JSON.
const META_RETENTION_CLASS: &str = "retention_class";

/// Per-peer `E1` sovereign export target and optional verified `D11` grant (`W2-S3/C6`).
#[derive(Debug, Clone, Copy)]
pub struct PeerSovereignTarget<'a> {
    /// Stable federation peer identifier matching [`crate::config_fed::PeerEndpoint::id`].
    pub peer_id: &'a str,
    /// Verified peer trust domain (e.g. `org:acme` or `org:beta`).
    pub target_domain: &'a str,
    /// Maximum classification level cleared for this peer.
    pub target_clearance: ClassificationLevel,
    /// Optional verified `D11` cross-org agreement grant authorizing this peer transfer.
    pub verified_d11_grant: Option<&'a CrossOrgAgreementGrant<'a>>,
}

/// Caller-supplied `E1` sovereign export context carrying persisted DB
/// classification, real local `origin_domain`, and per-peer targets (`W2-S3/C6`).
#[derive(Debug, Clone, Copy)]
pub struct E1ExportContext<'a> {
    /// Real local node trust domain (e.g. `org:acme`), never hardcoded `"cross-node"`.
    pub origin_domain: &'a str,
    /// Persisted `memories.sovereign_class` column value used whenever JSON metadata omits it.
    pub persisted_sovereign_class: ClassificationLevel,
    /// Explicit evaluation timestamp in Unix epoch seconds.
    pub now_epoch_secs: u64,
    /// Per-peer sovereign targets and optional verified `D11` grants.
    pub peer_targets: &'a [PeerSovereignTarget<'a>],
}

impl<'a> E1ExportContext<'a> {
    /// Look up the explicit [`PeerSovereignTarget`] for `peer_id`, falling
    /// back fail-closed (`target_clearance = Public`, `verified_d11_grant = None`)
    /// when no entry is configured for that peer.
    #[must_use]
    pub fn target_for(&self, peer_id: &'a str) -> PeerSovereignTarget<'a> {
        self.peer_targets
            .iter()
            .copied()
            .find(|t| t.peer_id == peer_id)
            .unwrap_or(PeerSovereignTarget {
                peer_id,
                target_domain: peer_id,
                target_clearance: ClassificationLevel::Public,
                verified_d11_grant: None,
            })
    }
}

/// Parse the `AI_MEMORY_SOVEREIGN_E1_SHADOW_MODE` env flag value cleanly.
#[must_use]
pub fn parse_shadow_mode(raw: Option<&str>) -> bool {
    raw.is_some_and(ai_memory_security::security_profile::is_truthy)
}

/// Read the active `E1` shadow-mode setting from the process environment.
#[must_use]
pub fn e1_shadow_mode_enabled() -> bool {
    let val = std::env::var(ENV_E1_SHADOW_MODE).ok();
    parse_shadow_mode(val.as_deref())
}

/// Owned per-peer sovereign target parsed from operator environment configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedPeerSovereignTarget {
    /// Federation peer id.
    pub peer_id: String,
    /// Verified destination trust domain.
    pub target_domain: String,
    /// Cleared maximum classification level.
    pub target_clearance: ClassificationLevel,
}

/// Owned [`E1ExportContext`] container for async HTTP/federation call sites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedE1ExportContext {
    /// Real local node trust domain.
    pub origin_domain: String,
    /// Effective persisted `memories.sovereign_class` value.
    pub persisted_sovereign_class: ClassificationLevel,
    /// Evaluation timestamp in Unix epoch seconds.
    pub now_epoch_secs: u64,
    /// Parsed per-peer sovereign target list.
    pub peer_targets: Vec<OwnedPeerSovereignTarget>,
}

impl OwnedE1ExportContext {
    /// Borrow per-peer targets into `buf` and return a borrowed [`E1ExportContext`].
    pub fn borrow_into<'a>(
        &'a self,
        buf: &'a mut Vec<PeerSovereignTarget<'a>>,
    ) -> E1ExportContext<'a> {
        buf.clear();
        buf.extend(self.peer_targets.iter().map(|t| PeerSovereignTarget {
            peer_id: t.peer_id.as_str(),
            target_domain: t.target_domain.as_str(),
            target_clearance: t.target_clearance,
            verified_d11_grant: None,
        }));
        E1ExportContext {
            origin_domain: self.origin_domain.as_str(),
            persisted_sovereign_class: self.persisted_sovereign_class,
            now_epoch_secs: self.now_epoch_secs,
            peer_targets: buf.as_slice(),
        }
    }
}

/// Parse `AI_MEMORY_SOVEREIGN_PEER_TARGETS` (`peer_id=target_domain:clearance,...`).
/// Malformed entries are ignored (fail-closed to `Public` via `E1ExportContext::target_for`).
#[must_use]
pub fn parse_peer_sovereign_targets(raw: Option<&str>) -> Vec<OwnedPeerSovereignTarget> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((peer_id, rhs)) = entry.split_once('=') else {
            continue;
        };
        let Some((target_domain, clearance_raw)) = rhs.rsplit_once(':') else {
            continue;
        };
        let peer_id = peer_id.trim();
        let target_domain = target_domain.trim();
        if peer_id.is_empty() || target_domain.is_empty() {
            continue;
        }
        let Ok(target_clearance) = ClassificationLevel::from_str_canonical(clearance_raw.trim())
        else {
            continue;
        };
        out.push(OwnedPeerSovereignTarget {
            peer_id: peer_id.to_string(),
            target_domain: target_domain.to_string(),
            target_clearance,
        });
    }
    out
}

/// Returns `true` when operator sovereign E1 env vars are configured on this node.
#[must_use]
pub fn sovereign_e1_env_configured() -> bool {
    std::env::var(ENV_SOVEREIGN_ORIGIN_DOMAIN)
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
        || std::env::var(ENV_SOVEREIGN_PEER_TARGETS)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
}

/// Resolve the effective persisted `ClassificationLevel` for a memory row:
/// - If `persisted_explicit` is true (e.g., sidecar payload persisted via `CV-B2`
///   or non-default DB column), always honor `db_class` (so metadata cannot downgrade).
/// - Else if `mem.metadata` carries an explicit `sovereign_class`, parse it fail-closed.
/// - Else fall back to `db_class` (default `Restricted`).
#[must_use]
pub fn effective_persisted_sovereign_class(
    mem: &Memory,
    db_class: ClassificationLevel,
    persisted_explicit: bool,
) -> ClassificationLevel {
    if persisted_explicit {
        return db_class;
    }
    if let Some(meta_raw) = mem
        .metadata
        .get(META_SOVEREIGN_CLASS)
        .and_then(serde_json::Value::as_str)
    {
        return ClassificationLevel::from_str_fail_closed(meta_raw);
    }
    db_class
}

/// Build an [`OwnedE1ExportContext`] for outbound push or `/sync/since` pull
/// whenever sovereign mode is configured, the memory explicitly carries
/// sovereign metadata, or the persisted DB row was explicitly classified (`CV-B5`).
///
/// Returns `None` ONLY for legacy unclassified deployments/rows (zero sovereign
/// env vars, no `sovereign_class`/`jurisdiction` metadata, and untouched default
/// DB column) so pre-v1.1.0 federation flows remain backwards compatible.
#[must_use]
pub fn build_e1_export_context_if_applicable(
    mem: &Memory,
    fallback_origin_domain: &str,
    db_class: ClassificationLevel,
    persisted_explicit: bool,
) -> Option<OwnedE1ExportContext> {
    if !sovereign_e1_env_configured()
        && !has_explicit_sovereign_classification(mem)
        && !persisted_explicit
    {
        return None;
    }
    let env_origin = std::env::var(ENV_SOVEREIGN_ORIGIN_DOMAIN)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let meta_origin = mem
        .metadata
        .get(META_JURISDICTION)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(LOCAL_ONLY_JURISDICTION))
        .map(ToString::to_string);
    let origin_domain = env_origin
        .or(meta_origin)
        .unwrap_or_else(|| fallback_origin_domain.to_string());
    let peer_targets_raw = std::env::var(ENV_SOVEREIGN_PEER_TARGETS).ok();
    let peer_targets = parse_peer_sovereign_targets(peer_targets_raw.as_deref());
    let persisted_sovereign_class =
        effective_persisted_sovereign_class(mem, db_class, persisted_explicit);
    let now_epoch_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Some(OwnedE1ExportContext {
        origin_domain,
        persisted_sovereign_class,
        now_epoch_secs,
        peer_targets,
    })
}

/// Evaluate whether `mem` may be projected to `pulling_peer_id` on `/sync/since`
/// through the single shared `E1` sovereign export gate (`CV-B5`).
#[must_use]
pub fn sync_since_row_e1_allowed(
    mem: &Memory,
    pulling_peer_id: &str,
    fallback_origin_domain: &str,
    db_class: ClassificationLevel,
    persisted_explicit: bool,
) -> bool {
    let Some(owned) = build_e1_export_context_if_applicable(
        mem,
        fallback_origin_domain,
        db_class,
        persisted_explicit,
    ) else {
        return true;
    };
    let mut buf = Vec::with_capacity(owned.peer_targets.len());
    let ctx = owned.borrow_into(&mut buf);
    let target = ctx.target_for(pulling_peer_id);
    let shadow_mode = e1_shadow_mode_enabled();
    match evaluate_e1_memory_export_for_peer(
        mem,
        Some(ctx.persisted_sovereign_class),
        ctx.origin_domain,
        &target,
        ctx.now_epoch_secs,
        shadow_mode,
    ) {
        Ok(permit) => {
            if permit.shadow_would_deny {
                tracing::warn!(
                    target: crate::constants::SYNC_TRACE_TARGET,
                    memory_id = %mem.id,
                    peer_id = pulling_peer_id,
                    "sync_since: E1 sovereign export shadow mode would deny pull (CV-B5)"
                );
            }
            true
        }
        Err(refusal) => {
            tracing::warn!(
                target: crate::constants::SYNC_TRACE_TARGET,
                memory_id = %mem.id,
                peer_id = pulling_peer_id,
                reason = refusal.tag(),
                "sync_since: E1 sovereign export refused row projection (CV-B5)"
            );
            false
        }
    }
}

/// Extract the [`ClassificationTuple`] carried by `mem.metadata`, falling back
/// to `persisted_class` (or fail-closed [`ClassificationLevel::Restricted`])
/// when JSON metadata omits `sovereign_class`, and to `LOCAL-ONLY` when
/// `jurisdiction` is omitted (`W2-S3/C6`).
#[must_use]
pub fn classification_of_memory_with_persisted(
    mem: &Memory,
    persisted_class: Option<ClassificationLevel>,
) -> ClassificationTuple {
    let meta_class = mem
        .metadata
        .get(META_SOVEREIGN_CLASS)
        .and_then(serde_json::Value::as_str)
        .map(ClassificationLevel::from_str_fail_closed);
    let data_class = match (persisted_class, meta_class) {
        (Some(p), Some(m)) => p.join(m),
        (Some(p), None) => p,
        (None, Some(m)) => m,
        (None, None) => ClassificationLevel::Restricted,
    };
    let jurisdiction = mem
        .metadata
        .get(META_JURISDICTION)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(LOCAL_ONLY_JURISDICTION);
    let retention_class = mem
        .metadata
        .get(META_RETENTION_CLASS)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(DEFAULT_RETENTION_CLASS);
    ClassificationTuple::new(jurisdiction, data_class, retention_class)
}

/// Extract the [`ClassificationTuple`] carried by `mem.metadata`, failing
/// closed to `LOCAL-ONLY` / `restricted` on missing or unknown tokens.
#[must_use]
pub fn classification_of_memory(mem: &Memory) -> ClassificationTuple {
    classification_of_memory_with_persisted(mem, None)
}

/// Returns `true` when `mem` explicitly carries `sovereign_class` or
/// `jurisdiction` metadata.
#[must_use]
pub fn has_explicit_sovereign_classification(mem: &Memory) -> bool {
    mem.metadata.get(META_SOVEREIGN_CLASS).is_some()
        || mem.metadata.get(META_JURISDICTION).is_some()
}

/// Evaluate `E1` federation export for `mem` against a specific peer target
/// using real `persisted_class`, `origin_domain`, `target_domain`,
/// `target_clearance`, and optional verified `D11` grant (`W2-S3/C6`).
///
/// # Errors
/// Returns [`ExportRefusal`] when strict mode denies export (or
/// `Ok(ExportPermit { shadow_would_deny: true, .. })` when `shadow_mode` is
/// `true`).
pub fn evaluate_e1_memory_export_for_peer(
    mem: &Memory,
    persisted_class: Option<ClassificationLevel>,
    origin_domain: &str,
    peer: &PeerSovereignTarget<'_>,
    now_epoch_secs: u64,
    shadow_mode: bool,
) -> Result<ExportPermit, ExportRefusal> {
    let row_class = classification_of_memory_with_persisted(mem, persisted_class);
    let target = ExportTarget {
        channel: ExportChannel::E1Sync,
        origin_domain,
        target_domain: peer.target_domain,
        target_clearance: peer.target_clearance,
        shadow_mode,
    };
    sovereign_export_allowed(&row_class, &target, peer.verified_d11_grant, now_epoch_secs)
}

/// Evaluate `E1` federation export for `mem` through the single shared
/// [`sovereign_export_allowed`] chokepoint (`CV-B5`).
///
/// # Errors
/// Returns [`ExportRefusal`] when strict mode denies export (or
/// `Ok(ExportPermit { shadow_would_deny: true, .. })` when `shadow_mode` is
/// `true`).
pub fn evaluate_e1_memory_export(
    mem: &Memory,
    origin_domain: &str,
    target_domain: &str,
    target_clearance: ClassificationLevel,
    agreement: Option<&CrossOrgAgreementGrant<'_>>,
    now_epoch_secs: u64,
    shadow_mode: bool,
) -> Result<ExportPermit, ExportRefusal> {
    let peer = PeerSovereignTarget {
        peer_id: target_domain,
        target_domain,
        target_clearance,
        verified_d11_grant: agreement,
    };
    evaluate_e1_memory_export_for_peer(mem, None, origin_domain, &peer, now_epoch_secs, shadow_mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mem_with_meta(metadata: serde_json::Value) -> Memory {
        Memory {
            id: "m-e1".to_string(),
            namespace: "global".to_string(),
            metadata,
            ..Memory::default()
        }
    }

    #[test]
    fn shadow_mode_parser_handles_truthy_and_falsy() {
        assert!(!parse_shadow_mode(None));
        assert!(!parse_shadow_mode(Some("")));
        assert!(!parse_shadow_mode(Some("0")));
        assert!(!parse_shadow_mode(Some("false")));
        assert!(parse_shadow_mode(Some("1")));
        assert!(parse_shadow_mode(Some("TRUE")));
        assert!(parse_shadow_mode(Some(" yes ")));
    }

    #[test]
    fn e1_gate_blocks_local_only_and_supports_shadow_mode_toggle() {
        let local = mem_with_meta(json!({
            "sovereign_class": "restricted",
            "jurisdiction": "LOCAL-ONLY"
        }));
        assert!(has_explicit_sovereign_classification(&local));
        assert_eq!(
            evaluate_e1_memory_export(
                &local,
                "org:acme",
                "org:beta",
                ClassificationLevel::Restricted,
                None,
                1_800_000_000,
                false,
            ),
            Err(ExportRefusal::LocalOnlyBlocked)
        );

        let shadow = evaluate_e1_memory_export(
            &local,
            "org:acme",
            "org:beta",
            ClassificationLevel::Restricted,
            None,
            1_800_000_000,
            true,
        )
        .unwrap();
        assert!(shadow.shadow_would_deny);
        assert_eq!(shadow.channel, ExportChannel::E1Sync);

        let same_org = evaluate_e1_memory_export(
            &local,
            "org:acme",
            "org:acme",
            ClassificationLevel::Restricted,
            None,
            1_800_000_000,
            false,
        )
        .unwrap();
        assert!(same_org.intra_org);
        assert!(!same_org.shadow_would_deny);

        let downgraded_meta = mem_with_meta(json!({
            "sovereign_class": "public",
            "jurisdiction": "org:acme"
        }));
        let joined = classification_of_memory_with_persisted(
            &downgraded_meta,
            Some(ClassificationLevel::Restricted),
        );
        assert_eq!(joined.data_class, ClassificationLevel::Restricted);

        let upgraded_meta = mem_with_meta(json!({
            "sovereign_class": "confidential",
            "jurisdiction": "org:acme"
        }));
        let joined_up = classification_of_memory_with_persisted(
            &upgraded_meta,
            Some(ClassificationLevel::Internal),
        );
        assert_eq!(joined_up.data_class, ClassificationLevel::Confidential);

        let legacy = mem_with_meta(json!({}));
        assert!(!has_explicit_sovereign_classification(&legacy));
        assert_eq!(
            evaluate_e1_memory_export(
                &legacy,
                "org:acme",
                "org:beta",
                ClassificationLevel::Restricted,
                None,
                1_800_000_000,
                false,
            ),
            Err(ExportRefusal::LocalOnlyBlocked)
        );
    }

    #[test]
    fn e1_gate_uses_persisted_class_and_per_peer_d11_grant() {
        // W2-S3/C6: JSON metadata omits sovereign_class, persisted column is Confidential.
        let mem = mem_with_meta(json!({ "jurisdiction": "org:acme" }));
        let tuple =
            classification_of_memory_with_persisted(&mem, Some(ClassificationLevel::Confidential));
        assert_eq!(tuple.data_class, ClassificationLevel::Confidential);
        assert_eq!(tuple.jurisdiction, "org:acme");

        // Cross-org without D11 grant is refused even though metadata omitted sovereign_class.
        let peer_no_grant = PeerSovereignTarget {
            peer_id: "peer-beta",
            target_domain: "org:beta",
            target_clearance: ClassificationLevel::Confidential,
            verified_d11_grant: None,
        };
        assert_eq!(
            evaluate_e1_memory_export_for_peer(
                &mem,
                Some(ClassificationLevel::Confidential),
                "org:acme",
                &peer_no_grant,
                1_800_000_000,
                false,
            ),
            Err(ExportRefusal::CrossOrgAgreementRequired)
        );

        // Verified D11 grant allows the specific peer transfer.
        let grant = CrossOrgAgreementGrant {
            origin_domain: "org:acme",
            recipient_domain: "org:beta",
            max_data_class: ClassificationLevel::Confidential,
            expires_at_epoch_secs: 1_900_000_000,
            dual_operator_verified: true,
        };
        let peer_with_grant = PeerSovereignTarget {
            peer_id: "peer-beta",
            target_domain: "org:beta",
            target_clearance: ClassificationLevel::Confidential,
            verified_d11_grant: Some(&grant),
        };
        let ok = evaluate_e1_memory_export_for_peer(
            &mem,
            Some(ClassificationLevel::Confidential),
            "org:acme",
            &peer_with_grant,
            1_800_000_000,
            false,
        )
        .unwrap();
        assert!(!ok.shadow_would_deny);
        assert!(!ok.intra_org);

        // Unknown peer in E1ExportContext fails closed to Public clearance, no D11 grant.
        let ctx = E1ExportContext {
            origin_domain: "org:acme",
            persisted_sovereign_class: ClassificationLevel::Confidential,
            now_epoch_secs: 1_800_000_000,
            peer_targets: &[],
        };
        let fallback = ctx.target_for("peer-unknown");
        assert_eq!(fallback.target_clearance, ClassificationLevel::Public);
        assert!(fallback.verified_d11_grant.is_none());
    }
}
