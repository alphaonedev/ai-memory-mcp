// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 12 (`#10874` / `#10646` / `#10830` / `#922`): Pure Federation
//! Inbound Taint Non-Destructive Preservation, Push Signature 4-Cell Matrix,
//! and Remote Transition Authorization Kernel.
//!
//! Called directly by `ai-memory-federation::{inbound_taint, receive_auth::transition}`
//! and `ai-memory-http::federation_signing_check::verify`.

/// Simplified lifecycle state relevant to inbound taint stamping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintLifecycleKind {
    /// Normal active/open/other non-quarantined, non-tombstoned state.
    Normal,
    /// Already marked contaminated.
    Contaminated,
    /// Held in quarantine (MUST NOT be downgraded to Open or Contaminated!).
    Quarantined,
    /// Permanently tombstoned (MUST NEVER be modified!).
    Tombstoned,
}

/// Action to take when marking an inbound federated memory contaminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundTaintAction {
    /// Do nothing (already Tombstoned, or already Quarantined/Contaminated with marker).
    NoOp,
    /// Keep `LifecycleState::Quarantined`, stamp contamination marker with `prior_state = Open`.
    KeepQuarantinedStampMarker,
    /// Transition to `LifecycleState::Contaminated` and stamp contamination marker.
    TransitionToContaminated,
}

/// Pure `#10646` / `#10830 SEC-P1-7` inbound taint state transition:
/// - `Tombstoned` ALWAYS returns `NoOp`.
/// - `Quarantined` NEVER downgrades to `Contaminated` (returns `NoOp` if marker
///   already exists, else `KeepQuarantinedStampMarker`).
/// - `Contaminated` with existing marker returns `NoOp`; without marker refreshes marker.
/// - `Normal` ALWAYS transitions to `Contaminated`.
#[must_use]
pub const fn evaluate_inbound_taint_transition(
    cur: TaintLifecycleKind,
    already_has_marker: bool,
) -> InboundTaintAction {
    match cur {
        TaintLifecycleKind::Tombstoned => InboundTaintAction::NoOp,
        TaintLifecycleKind::Contaminated if already_has_marker => InboundTaintAction::NoOp,
        TaintLifecycleKind::Quarantined if already_has_marker => InboundTaintAction::NoOp,
        TaintLifecycleKind::Quarantined => InboundTaintAction::KeepQuarantinedStampMarker,
        TaintLifecycleKind::Normal | TaintLifecycleKind::Contaminated => {
            InboundTaintAction::TransitionToContaminated
        }
    }
}

/// Outcome of the 4-cell federation push signature gate (`#922` / `#10521`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushSigOutcome {
    /// Signature verified against enrolled key AND nonce is fresh.
    Verified,
    /// Signature present and key enrolled, but cryptographic verification failed.
    RefuseInvalidSig,
    /// Signature verified, but replay nonce check failed.
    RefuseReplay,
    /// Signature header present, but peer has no enrolled public key.
    RefuseNoEnrolledKey,
    /// Peer has an enrolled public key, but omitted `X-Memory-Sig`.
    RefuseMissingSig,
    /// Neither signature nor enrolled key present (degraded permissive warn).
    DegradedAllowUnenrolled,
}

/// Pure 4-cell federation push signature decision matrix.
#[must_use]
pub const fn evaluate_push_sig_matrix(
    sig_present: bool,
    key_enrolled: bool,
    sig_valid: bool,
    nonce_fresh: bool,
) -> PushSigOutcome {
    match (sig_present, key_enrolled) {
        (true, true) => {
            if !sig_valid {
                PushSigOutcome::RefuseInvalidSig
            } else if !nonce_fresh {
                PushSigOutcome::RefuseReplay
            } else {
                PushSigOutcome::Verified
            }
        }
        (true, false) => PushSigOutcome::RefuseNoEnrolledKey,
        (false, true) => PushSigOutcome::RefuseMissingSig,
        (false, false) => PushSigOutcome::DegradedAllowUnenrolled,
    }
}

/// Outcome of authorizing a remote federated action transition (`receive_auth/transition.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteTransitionOutcome {
    /// Validly signed by enrolled actor with no lease conflict.
    Accept,
    /// Accepted unverified (only permitted when `require_sig == false` and no forged signature).
    AcceptUnverified,
    /// Rejected: local lease is held by a different actor (ALWAYS checked first!).
    RejectLeaseConflict,
    /// Rejected: missing signature when `require_sig == true`.
    RejectUnsigned,
    /// Rejected: actor has no enrolled key when `require_sig == true`.
    RejectNotEnrolled,
    /// Rejected: signature present and enrolled key present, but verification failed
    /// (ALWAYS rejected even when `require_sig == false`!).
    RejectForged,
}

/// Pure remote transition authorization gate:
/// 1. `lease_conflict` ALWAYS returns `RejectLeaseConflict` first.
/// 2. Missing signature -> `RejectUnsigned` if `require_sig`, else `AcceptUnverified`.
/// 3. Missing enrolled key -> `RejectNotEnrolled` if `require_sig`, else `AcceptUnverified`.
/// 4. Present signature + enrolled key -> `Accept` iff `sig_valid`, else `RejectForged`
///    UNCONDITIONALLY (regardless of `require_sig`).
#[must_use]
pub const fn evaluate_remote_transition_authz(
    lease_conflict: bool,
    sig_present: bool,
    key_enrolled: bool,
    sig_valid: bool,
    require_sig: bool,
) -> RemoteTransitionOutcome {
    if lease_conflict {
        return RemoteTransitionOutcome::RejectLeaseConflict;
    }
    if !sig_present {
        return if require_sig {
            RemoteTransitionOutcome::RejectUnsigned
        } else {
            RemoteTransitionOutcome::AcceptUnverified
        };
    }
    if !key_enrolled {
        return if require_sig {
            RemoteTransitionOutcome::RejectNotEnrolled
        } else {
            RemoteTransitionOutcome::AcceptUnverified
        };
    }
    if sig_valid {
        RemoteTransitionOutcome::Accept
    } else {
        RemoteTransitionOutcome::RejectForged
    }
}
