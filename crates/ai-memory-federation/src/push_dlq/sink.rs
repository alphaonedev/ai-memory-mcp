// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Durable push-DLQ row model, backlog snapshot, and backend-agnostic
//! [`FederationDlqSink`] trait — re-exported from L3a [`ai_memory_sal::federation_dlq`]
//! (`#10830` `ARCH-05`).

pub use ai_memory_sal::federation_dlq::{
    FederationDlqSink, FederationPushDlqRow, PeerDlqBacklog, SentinelExpansion,
};
