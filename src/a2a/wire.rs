// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! The ONE place the `a2a-lf` crate is named. Inside this crate `crate::a2a`
//! is this module, so the extern crate is always reached as `::a2a`.

pub use ::a2a::{
    A2AError, AgentCapabilities, AgentCard, AgentInterface, AgentSkill, ApiKeySecurityScheme,
    Artifact, CancelTaskRequest, GetTaskRequest, JsonRpcError, JsonRpcId, JsonRpcResponse,
    ListTasksRequest, ListTasksResponse, Message, Part, PartContent, Role, SecurityRequirement,
    SecurityScheme, SendMessageRequest, SendMessageResponse, TRANSPORT_PROTOCOL_JSONRPC, Task,
    TaskState, TaskStatus, VERSION, error_code, methods,
};
