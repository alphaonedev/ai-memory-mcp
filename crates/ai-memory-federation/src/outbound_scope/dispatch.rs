// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Outbound namespace-scope config application and per-peer `DispatchPlan`.

use std::collections::BTreeMap;

use serde_json::Value;

use super::policy::{
    OUTBOUND_SCOPE_TRACE_TARGET, OutboundScopeConfigError, PeerOutboundScope, ScopedOutbound,
    admit, admit_recorded, from_env, note_refusal, record_boot_scopes,
};

/// Apply a parsed scope map to the configured peers. Every key must name a
/// peer; a peer with no key stays [`PeerOutboundScope::Deny`].
///
/// # Errors
///
/// [`OutboundScopeConfigError::UnknownPeer`] for a key that names no peer.
pub fn apply(
    config: &mut crate::config_fed::FederationConfig,
    mut scopes: BTreeMap<String, PeerOutboundScope>,
) -> Result<(), OutboundScopeConfigError> {
    for peer in &mut config.peers {
        peer.outbound_scope = scopes.remove(&peer.id).unwrap_or_default();
    }
    if let Some((id, _)) = scopes.into_iter().next() {
        return Err(OutboundScopeConfigError::UnknownPeer(id));
    }
    Ok(())
}

/// Daemon boot wrapper: apply [`from_env`] to a built federation config.
///
/// # Errors
///
/// The config error, so boot refuses instead of sending unscoped.
pub fn apply_env(
    config: Option<crate::config_fed::FederationConfig>,
) -> Result<Option<crate::config_fed::FederationConfig>, OutboundScopeConfigError> {
    let Some(mut cfg) = config else {
        return Ok(None);
    };
    apply(&mut cfg, from_env()?)?;
    Ok(Some(cfg))
}

/// `serve` boot: apply [`from_env`] to the built federation config and
/// record one row (and one WARN when unscoped) per peer (C-5).
///
/// # Errors
///
/// A malformed value or a key naming no peer, so boot refuses rather than
/// sending unscoped.
pub fn install_for_serve(
    config: Option<crate::config_fed::FederationConfig>,
) -> anyhow::Result<Option<crate::config_fed::FederationConfig>> {
    let config = apply_env(config).map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(cfg) = config.as_ref() {
        record_boot_scopes(
            cfg.peers
                .iter()
                .map(|p| (p.id.as_str(), p.sync_push_url.as_str(), &p.outbound_scope)),
        );
    }
    Ok(config)
}

/// The per-peer cut of one lane's body: who receives what, who is refused.
pub(crate) struct DispatchPlan {
    admitted: Vec<(crate::config_fed::PeerEndpoint, ScopedOutbound)>,
}

impl DispatchPlan {
    /// Admit `body` for every configured peer. A refused peer gets no
    /// request and no queue row; the refusal is traced and counted.
    pub(crate) fn new(
        config: &crate::config_fed::FederationConfig,
        body: &Value,
        lane: &str,
    ) -> Self {
        let mut admitted = Vec::with_capacity(config.peers.len());
        for peer in &config.peers {
            match admit_recorded(&peer.id, &peer.outbound_scope, body) {
                Ok(scoped) => admitted.push((peer.clone(), scoped)),
                Err(refusal) => note_refusal(&peer.id, lane, &refusal),
            }
        }
        Self { admitted }
    }

    /// The same admitted peers, each with `body` cut to its scope. Used for
    /// the per-id queue rows of a multi-id push: a peer whose scope refuses
    /// the narrower body drops out (it was traced on the first admission).
    pub(crate) fn rescoped(&self, body: &Value) -> Self {
        let admitted = self
            .admitted
            .iter()
            .filter_map(|(peer, _)| {
                admit(&peer.outbound_scope, body)
                    .ok()
                    .map(|scoped| (peer.clone(), scoped))
            })
            .collect();
        Self { admitted }
    }

    /// Remove peers denied by an upstream gate (e.g. `E1` sovereign export,
    /// `W2R2-S1/C1`) BEFORE quorum-scope accounting, dispatch, partial-quorum
    /// metrics, or `land_push_failures` DLQ insertion.
    pub(crate) fn strip_denied(&mut self, denied: &std::collections::HashSet<String>) {
        if !denied.is_empty() {
            self.admitted.retain(|(p, _)| !denied.contains(&p.id));
        }
    }

    /// The admitted peers with their cut bodies.
    pub(crate) fn admitted(
        &self,
    ) -> impl Iterator<Item = (&crate::config_fed::PeerEndpoint, &ScopedOutbound)> {
        self.admitted.iter().map(|(p, s)| (p, s))
    }

    /// #9996 (vote V2-9996 C-4) — the write's quorum denominator is the
    /// local commit plus the admitted peers; the minimum stays `W`. A set
    /// below `W` makes the lane answer `QuorumFailureReason::OutboundScope`
    /// (never a narrowed `W`, never quorum-met).
    pub(crate) fn record_quorum_scope(
        &self,
        tracker: &mut crate::replication::AckTracker,
        lane: &str,
    ) {
        if let Some((w, replicas)) = tracker.record_scope_replicas(self.admitted.len()) {
            tracing::warn!(
                target: OUTBOUND_SCOPE_TRACE_TARGET,
                lane = %lane,
                quorum_minimum = w,
                replicas_in_scope = replicas,
                "federation: lane {lane} cannot reach quorum W={w}: only {replicas} \
                 replica(s) are in outbound scope for this push",
            );
        }
    }
}
