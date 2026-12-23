// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Request body schemas for the pending-approval and subscription-DLQ MCP
//! tools (`memory_pending_*` and `memory_subscription_dlq_list`).

use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_pending_list`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct PendingListRequest {
    #[serde(default)]
    pub status: Option<String>,

    #[serde(default)]
    pub limit: Option<i64>,
}

/// R40 (#1957) — one human-key approver signature carried in an
/// `memory_pending_approve` call. The operator collects M of these offline
/// (airgapped) and submits them together; the gate counts distinct valid
/// enrolled signers.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ApproverSignatureArg {
    /// Base64 Ed25519 public key of an enrolled approver.
    #[serde(default)]
    pub pubkey: String,
    /// Base64 Ed25519 signature over this pending id's approval bytes.
    #[serde(default)]
    pub signature: String,
}

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_pending_approve`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct PendingApproveRequest {
    /// Pending action id.
    pub id: String,

    /// once|session (this process). forever refused (#3394).
    #[serde(default)]
    pub remember: Option<String>,

    /// R40 (#1957) — optional human-key approver signatures (m-of-n). A
    /// pending action routed from a typed escalation REQUIRES these; the
    /// signature quorum must be met before the underlying approve proceeds.
    #[serde(default)]
    pub approvals: Option<Vec<ApproverSignatureArg>>,

    /// #3171 — the APPROVER identity: the subject of the self-approval
    /// refusal, the named-approver equality, and the `Consensus(n)`
    /// distinct-vote key. Bound to the caller under the multi-tenant posture.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_pending_reject`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct PendingRejectRequest {
    /// Pending action id.
    pub id: String,

    /// once|session (this process). forever refused (#3394).
    #[serde(default)]
    pub remember: Option<String>,

    /// #3171 — the id written as `decided_by` on the governance-ledger row.
    /// Bound to the caller under the multi-tenant posture.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_subscription_dlq_list`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SubscriptionDlqListRequest {
    /// Restrict to one subscription.
    #[serde(default)]
    pub subscription_id: Option<String>,

    #[serde(default)]
    pub limit: Option<i64>,
}
