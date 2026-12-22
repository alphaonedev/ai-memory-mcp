// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared test fixtures for [`crate::identity::sign`] unit tests.

use super::envelopes::{
    SignableCheckpointResolution, SignableEpochManifest, SignableRoutineFreeze, SignableSignal,
    SignableWrite,
};

pub(super) fn body_hash_fixture(seed: u8) -> [u8; 32] {
    let mut h = [seed; 32];
    h[0] ^= 0xA5;
    h
}

pub(super) fn persona_fixture() -> ([u8; 32], Vec<String>) {
    let body = body_hash_fixture(0x10);
    let sources = vec!["src-1".to_string(), "src-2".to_string()];
    (body, sources)
}

pub(super) fn write_fixture<'a>(body: &'a [u8; 32]) -> SignableWrite<'a> {
    SignableWrite {
        agent_id: "ai:curator",
        namespace: "team/alpha",
        title: "kubernetes deployment guide",
        kind: "fact",
        created_at: "2026-06-01T12:00:00+00:00",
        content_sha256: body,
    }
}

pub(super) fn signal_fixture<'a>(body: &'a [u8; 32]) -> SignableSignal<'a> {
    SignableSignal {
        id: "sig-001",
        namespace: "team/alpha",
        from_agent: "ai:curator",
        to_agent: Some("ai:planner"),
        subject: "deploy approval",
        body_sha256: body,
        signal_type: "request",
        in_reply_to: None,
        correlation_id: Some("corr-7"),
        created_at: 1_700_000_000,
    }
}

pub(super) fn resolution_fixture() -> SignableCheckpointResolution<'static> {
    SignableCheckpointResolution {
        checkpoint_id: "cp-001",
        namespace: "_cp",
        state: "resolved",
        resolved_by: "agent-approver",
        resolution: Some("approved"),
        resolved_at: 1_700_000_500,
    }
}

pub(super) fn epoch_fixture<'a>(content: &'a [u8; 32]) -> SignableEpochManifest<'a> {
    SignableEpochManifest {
        epoch_seq: 7,
        prior_epoch_id: "epoch-006",
        policy_seq: 3,
        policy_digest_hex: "deadbeef",
        content_sha256: content,
        created_at: "2026-07-04T00:00:00+00:00",
    }
}

pub(super) fn routine_freeze_fixture<'a>(
    template: &'a [u8; 32],
    parameters: &'a [u8; 32],
) -> SignableRoutineFreeze<'a> {
    SignableRoutineFreeze {
        routine_id: "rt-001",
        namespace: "_rt",
        name: "deploy",
        template_sha256: template,
        parameters_sha256: parameters,
        frozen_at: 1_700_000_500,
    }
}
