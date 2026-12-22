// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! The ONE place the `a2a-lf` crate is named. Reached as `::a2a` so the path
//! never collides with the root crate's `crate::a2a` re-export module.

pub use ::a2a::{
    A2AError, AgentCapabilities, AgentCard, AgentCardSignature, AgentInterface, AgentSkill,
    ApiKeySecurityScheme, Artifact, CancelTaskRequest, GetExtendedAgentCardRequest, GetTaskRequest,
    JsonRpcError, JsonRpcId, JsonRpcResponse, ListTasksRequest, ListTasksResponse, Message, Part,
    PartContent, Role, SecurityRequirement, SecurityScheme, SendMessageRequest,
    SendMessageResponse, TRANSPORT_PROTOCOL_JSONRPC, Task, TaskState, TaskStatus, VERSION,
    error_code, methods,
};
