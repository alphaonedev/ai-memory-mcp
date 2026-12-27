// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1718 v0.8.0 Pillar-1 — HTTP write surface for federated coordination
//! action-state transitions (and, in a sibling, signals).
//!
//! The coordination primitives (actions / leases / signals) previously had a
//! local MCP write surface but no HTTP route, so they had no federation fanout
//! path (fanout lives in HTTP handlers — `app.federation` is only reachable
//! from `AppState`). This module is the SEND side of #1718: a local action
//! transition is applied, then — when the daemon is federation-configured —
//! fanned out to peers under W-of-N quorum, mirroring the memory-store write
//! path (`handlers::create_memory` → `broadcast_store_quorum` → `finalise_quorum`,
//! `202 Accepted` + `quorum_met:false` on a miss, NO rollback per ADR-0001).
//!
//! Like `create_memory`, the local write is dual-path: the default build writes
//! through `app.db` + the `crate::actions` free-functions (sqlite), and under
//! `--features sal` a Postgres-backed daemon dispatches through the SAL trait
//! (`app.store`). The federation fanout below is backend-agnostic.
//!
//! **Node-granular attestation (5-agent vote `c2fa96aa` / `4d3ea1c5`).** The
//! broadcast op is signed with the daemon's `active_keypair` and attests
//! `claimed_by = the node's resolved agent id`, so a receiving peer verifies it
//! against the sending node's *already-enrolled* public key (the same key the
//! peer holds for the `/sync/push` envelope check). The receiver's fail-closed
//! gate (`federation::receive_auth`) then accepts it. Federation thus operates
//! at node granularity; the local action's caller-supplied `claimed_by` (the
//! actor) stays a local concern.

mod actions;
mod checkpoints;
mod leases;
mod signals;

pub use actions::{ActionTransitionRequest, transition_action};
pub use checkpoints::{CheckpointResolveHttpRequest, resolve_checkpoint};
pub use leases::{
    ActionFrontierQuery, LeaseReleaseRequest, LeaseWriteRequest, action_frontier, lease_acquire,
    lease_get, lease_release, lease_renew,
};
pub use signals::{SendSignalRequest, send_signal};

#[cfg(test)]
mod tests {
    use super::actions::{build_signed_transition_op, fresh_nonce};
    use crate::models::ActionState;

    #[test]
    fn signed_op_verifies_against_node_key_and_attests_node() {
        let node = "ai:node-1";
        let kp = crate::identity::keypair::generate(node).expect("kp");
        let op = build_signed_transition_op(
            Some(&kp),
            "act-1",
            "_act",
            ActionState::Pending,
            ActionState::Claimed,
            node,
            1_700_000_000,
        );
        assert_eq!(op.claimed_by.as_deref(), Some(node));
        assert_eq!(op.signer_pubkey, kp.public.to_bytes().to_vec());
        assert_eq!(op.nonce.len(), 16);
        assert!(!op.signature.is_empty());
        let signable = crate::identity::sign::SignableTransition {
            action_id: "act-1",
            namespace: "_act",
            from_state: "pending",
            to_state: "claimed",
            claimed_by: Some(node),
            nonce: &op.nonce,
            created_at: 1_700_000_000,
        };
        assert!(crate::identity::verify::verify_transition(
            &signable,
            &op.signature,
            &op.signer_pubkey,
        ));
    }

    #[test]
    fn unsigned_op_when_no_keypair() {
        let op = build_signed_transition_op(
            None,
            "act-1",
            "_act",
            ActionState::Pending,
            ActionState::Claimed,
            "ai:node-1",
            1_700_000_000,
        );
        assert!(op.signature.is_empty());
        assert!(op.signer_pubkey.is_empty());
        assert_eq!(op.nonce.len(), 16);
    }

    #[test]
    fn fresh_nonce_is_16_bytes_and_varies() {
        let a = fresh_nonce();
        let b = fresh_nonce();
        assert_eq!(a.len(), 16);
        assert_eq!(b.len(), 16);
        assert_ne!(a, b, "two nonces must differ (CSPRNG)");
    }
}
