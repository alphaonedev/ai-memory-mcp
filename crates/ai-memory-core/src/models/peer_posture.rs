// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 pure peer-posture & outbound-scope DTOs lifted from
//! `src/federation/{peer_posture,outbound_scope/policy,push_dlq_cap}.rs`
//! (`#10749` Wave 4B) so `config` (L1) carries `Report` without importing
//! upward into `federation`. Original paths retain `pub use` shims.
//!
//! Zero I/O, zero SQL, zero `std::env`, zero L1+ imports.

use serde::{Deserialize, Serialize};

/// Posture label for a scope that admits every namespace (`**`).
const POSTURE_ALL_NAMESPACES: &str = "all_namespaces";

/// A configured peer's outbound scope class (vote V2-9996 C-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopePosture {
    /// No scope: the peer receives nothing. Doctor fails this row under
    /// every posture.
    Unscoped,
    /// The explicit all-namespaces scope. Doctor warns; the
    /// enterprise-federation posture fails it.
    AllNamespaces,
    /// Named namespaces only.
    Narrowed,
}

impl ScopePosture {
    /// The doctor / wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unscoped => "unscoped",
            Self::AllNamespaces => POSTURE_ALL_NAMESPACES,
            Self::Narrowed => "narrowed",
        }
    }
}

/// One configured peer's scope row, content-free (stable peer id only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerScopeRow {
    /// Stable (hashed) peer id.
    pub peer_id: String,
    /// The peer's scope class.
    pub posture: ScopePosture,
}

/// One peer's refusal count as stats and doctor show it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapRefusals {
    /// The DLQ peer id (stable, hashed); never a URL.
    pub peer_id: String,
    /// Enqueues refused by the per-peer cap since process start.
    pub count: u64,
}

/// A diagnostic cannot infer another process's command-line arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Absent,
    Present,
    Unobservable,
}

impl Observation {
    /// Plain-language value used by ordinary doctor.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Present => "present",
            Self::Unobservable => "unobservable from this process",
        }
    }
}

/// Valid empty maps declare no authorized peers; malformed maps are errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allowlist {
    Absent,
    ConfiguredEmpty,
    Invalid,
    Configured,
}

/// Missing observation is distinct from an observed absence (ERRORS-09).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    NoPeersObserved,
    Allowed,
    Warning,
    Refused,
    Unobservable,
}

/// Public, content-free boot facts. Contains no peer URLs, paths or key
/// material; a peer appears only as its stable hashed id (#9996), the same
/// id the operator names in `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    /// #9996 (vote V2-9996 C-5) — each configured peer's outbound scope
    /// class, recorded at boot. Empty when this process configured no peer.
    ///
    /// Per-namespace filtered counts (`outbound_scope::filtered_series`) are
    /// deliberately NOT carried on this public `Report` (#10026 M1 / #945 /
    /// #8875): `Report` serializes into unprivileged `/api/v1/capabilities` and
    /// `memory_capabilities`, so exposing raw tenant namespace names here would
    /// enable cross-tenant namespace enumeration. Local `doctor` reads
    /// `outbound_scope::filtered_series()` directly.
    #[serde(default)]
    pub outbound_scope: Vec<PeerScopeRow>,
    /// #9996 (review #10026 C-F3) — push-DLQ enqueues refused by the
    /// per-peer cap since boot, per stable peer id.
    #[serde(default)]
    pub push_dlq_cap_refused: Vec<CapRefusals>,
    pub security_posture: String,
    pub outbound_peers: Observation,
    pub inbound_bindings: Observation,
    pub inbound_enrollment: Observation,
    pub listener_mtls: Observation,
    pub peer_allowlist: Allowlist,
    pub verdict: Verdict,
    pub key_enrollment_required: bool,
    pub require_push_namespace_scope: bool,
    pub observation_errors: Vec<String>,
}

/// Wire label of the `asi-hard` security posture.
const ASI_HARD_POSTURE: &str = "asi-hard";

impl Report {
    /// Boot and diagnostics share the refusal for incomplete `asi-hard`
    /// observations, including when a usable allowlist itself is present.
    #[must_use]
    pub fn refuses_boot(&self) -> bool {
        self.verdict == Verdict::Refused
            || (self.security_posture == ASI_HARD_POSTURE && !self.observation_errors.is_empty())
    }
}
