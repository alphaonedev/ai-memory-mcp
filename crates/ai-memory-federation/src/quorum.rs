// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum finalisation and error payload serialisation.

use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::replication::{AckTracker, QuorumError, QuorumFailureReason};

/// Classify an `AckTracker` into either a committed quorum (`Ok(n)`) or
/// an error with a reason suitable for the `/503 quorum_not_met`
/// payload. Consumes the tracker — call after the broadcast loop.
///
/// # Errors
///
/// Returns `QuorumError::QuorumNotMet` if the tracker did not meet
/// its W threshold by the `now` tick.
pub fn finalise_quorum(tracker: &AckTracker) -> Result<usize, QuorumError> {
    tracker.finalise(Instant::now())
}

/// #1558 batch 5 wave 3 — `error` slug on the serialised 503 payload
/// for failed quorum writes. File-local: only the three
/// [`QuorumNotMetPayload::from_err`] arms emit it.
const QUORUM_NOT_MET: &str = "quorum_not_met";

/// #9996 (vote V2-9996 C-4) — the public `reason` of a quorum refusal whose
/// cause is the sender's outbound scope: fewer replicas are in scope than
/// the quorum minimum `W`.
pub const QUORUM_REASON_OUTBOUND_SCOPE: &str = "outbound_scope";

/// Serialised 503 payload for failed quorum writes.
#[derive(Debug, Serialize, Deserialize)]
pub struct QuorumNotMetPayload {
    pub error: &'static str,
    pub got: usize,
    pub needed: usize,
    pub reason: String,
}

impl QuorumNotMetPayload {
    #[must_use]
    pub fn from_err(err: &QuorumError) -> Self {
        match err {
            QuorumError::QuorumNotMet {
                got,
                needed,
                reason,
            } => Self {
                error: QUORUM_NOT_MET,
                got: *got,
                needed: *needed,
                // InFlight shouldn't surface in the HTTP payload — the
                // broadcast loop waits until the deadline before
                // calling finalise(). If a caller somehow gets it here,
                // we map to "timeout" for the operator-facing 503 so
                // we don't leak a transient internal state as a fourth
                // public string.
                reason: match reason {
                    QuorumFailureReason::Unreachable => "unreachable".to_string(),
                    QuorumFailureReason::Timeout | QuorumFailureReason::InFlight => {
                        "timeout".to_string()
                    }
                    QuorumFailureReason::IdDrift => "id_drift".to_string(),
                    QuorumFailureReason::OutboundScope => QUORUM_REASON_OUTBOUND_SCOPE.to_string(),
                },
            },
            QuorumError::InvalidPolicy { detail } => Self {
                error: QUORUM_NOT_MET,
                got: 0,
                needed: 0,
                reason: format!("invalid_policy:{detail}"),
            },
            QuorumError::LocalWriteFailed { detail } => Self {
                error: QUORUM_NOT_MET,
                got: 0,
                needed: 0,
                reason: format!("local_write_failed:{detail}"),
            },
            _ => Self {
                error: QUORUM_NOT_MET,
                got: 0,
                needed: 0,
                reason: "unknown_quorum_error".to_string(),
            },
        }
    }
}

#[cfg(test)]
mod quorum_tests;
