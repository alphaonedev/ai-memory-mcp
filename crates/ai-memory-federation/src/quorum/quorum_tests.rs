// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use super::{QUORUM_REASON_OUTBOUND_SCOPE, QuorumNotMetPayload, finalise_quorum};
use crate::replication::{AckTracker, QuorumError, QuorumFailureReason, QuorumPolicy};

#[test]
fn finalise_quorum_succeeds_when_w_acks_recorded() {
    let policy = QuorumPolicy::new(3, 2, Duration::from_secs(5), Duration::from_secs(30))
        .expect("valid policy");
    let mut tracker = AckTracker::new(policy, Instant::now());
    tracker.record_local();
    tracker.record_peer_ack("peer-a");
    assert_eq!(finalise_quorum(&tracker).expect("quorum met"), 2);
}

#[test]
fn finalise_quorum_returns_error_when_unmet() {
    let policy = QuorumPolicy::new(3, 2, Duration::from_secs(5), Duration::from_secs(30))
        .expect("valid policy");
    let mut tracker = AckTracker::new(policy, Instant::now());
    tracker.record_local();
    assert!(finalise_quorum(&tracker).is_err());
}

#[test]
fn quorum_not_met_payload_maps_every_error_variant() {
    let cases = [
        (
            QuorumError::QuorumNotMet {
                got: 1,
                needed: 2,
                reason: QuorumFailureReason::Unreachable,
            },
            1,
            2,
            "unreachable",
        ),
        (
            QuorumError::QuorumNotMet {
                got: 1,
                needed: 3,
                reason: QuorumFailureReason::Timeout,
            },
            1,
            3,
            "timeout",
        ),
        (
            QuorumError::QuorumNotMet {
                got: 1,
                needed: 2,
                reason: QuorumFailureReason::InFlight,
            },
            1,
            2,
            "timeout",
        ),
        (
            QuorumError::QuorumNotMet {
                got: 1,
                needed: 2,
                reason: QuorumFailureReason::IdDrift,
            },
            1,
            2,
            "id_drift",
        ),
        (
            QuorumError::QuorumNotMet {
                got: 1,
                needed: 2,
                reason: QuorumFailureReason::OutboundScope,
            },
            1,
            2,
            QUORUM_REASON_OUTBOUND_SCOPE,
        ),
        (
            QuorumError::InvalidPolicy {
                detail: "n must be >= 1".to_string(),
            },
            0,
            0,
            "invalid_policy:n must be >= 1",
        ),
        (
            QuorumError::LocalWriteFailed {
                detail: "disk full".to_string(),
            },
            0,
            0,
            "local_write_failed:disk full",
        ),
    ];

    for (err, expected_got, expected_needed, expected_reason) in cases {
        let payload = QuorumNotMetPayload::from_err(&err);
        assert_eq!(payload.error, "quorum_not_met");
        assert_eq!(payload.got, expected_got);
        assert_eq!(payload.needed, expected_needed);
        assert_eq!(payload.reason, expected_reason);
        let json = serde_json::to_value(&payload).expect("serialize payload");
        assert_eq!(json["error"], "quorum_not_met");
        assert_eq!(json["reason"], expected_reason);
    }
}
