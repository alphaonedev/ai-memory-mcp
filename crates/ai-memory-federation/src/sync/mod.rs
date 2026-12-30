// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Quorum-broadcast fan-out logic: `post_once`, `post_and_classify`,
//! `broadcast_*_quorum`, and `bulk_catchup_push`.

pub(crate) mod ack;
mod broadcast_control;
mod broadcast_graph;
mod broadcast_memory;
pub mod fanout_control;
pub(crate) mod transport;

pub use ack::{ActionTransitionOp, UNPARSEABLE_SUCCESS_BODY_REASON};
pub use broadcast_control::{
    broadcast_action_transition_quorum, broadcast_checkpoint_resolution_quorum,
    broadcast_lease_requeues, broadcast_lineage_records_quorum,
    broadcast_namespace_meta_clear_quorum, broadcast_namespace_meta_quorum,
    broadcast_signal_create_quorum, build_signed_lease_requeue_op, bulk_catchup_push,
};
pub use broadcast_graph::{
    broadcast_consolidate_quorum, broadcast_link_quorum, broadcast_pending_decision_quorum,
    broadcast_pending_quorum,
};
pub use broadcast_memory::{
    DELETE_BATCH_TOO_LARGE, broadcast_archive_quorum, broadcast_delete_batch_quorum,
    broadcast_delete_quorum, broadcast_restore_quorum, broadcast_store_quorum,
    broadcast_store_quorum_with_embedding, broadcast_store_quorum_with_sovereign_context,
};
pub use fanout_control::{
    DEFAULT_MAX_IN_FLIGHT_PER_PEER, ENV_FED_MAX_IN_FLIGHT_PER_PEER, FanoutControl,
    PEER_FANOUT_SATURATED_REASON, SHUTDOWN_INTERRUPTED_REASON, max_in_flight_per_peer,
};
