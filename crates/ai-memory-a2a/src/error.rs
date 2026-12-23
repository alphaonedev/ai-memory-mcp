// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core A2A protocol constants, error type, and first-party HTTP status mapping.

use super::wire::{A2AError, JsonRpcError, VERSION, error_code};

/// The protocol version this binding speaks (`Major.Minor`).
pub const A2A_PROTOCOL_VERSION: &str = VERSION;
/// Required `jsonrpc` member value.
pub const JSONRPC_VERSION: &str = "2.0";
/// Longest accepted `messageId` / `contextId` / `taskId` / role string.
pub const MAX_ID_LEN: usize = 128;
/// Message of the `-32603` internal error; never carries substrate text.
pub(super) const INTERNAL_ERROR_MESSAGE: &str = "internal error";

/// One A2A / JSON-RPC error: the spec code, the HTTP status this binding
/// answers with, and the message. The wire object is produced by the crate's
/// `A2AError::to_jsonrpc_error` (code, message, `google.rpc.ErrorInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A2aError {
    /// JSON-RPC error code.
    pub code: i32,
    /// HTTP status the binding answers with (first-party mapping).
    pub http_status: u16,
    /// Human-readable message (never echoes request content).
    pub message: String,
}

/// First-party error-code to HTTP-status table. The crate's own mapping
/// answers `501` for an unknown method; this binding answers `404`.
#[must_use]
pub fn http_status_for(code: i32) -> u16 {
    match code {
        // JSON-RPC over HTTP: a request that never became a valid call is
        // still a delivered HTTP exchange (conformance 272).
        error_code::PARSE_ERROR | error_code::INVALID_REQUEST => 200,
        error_code::TASK_NOT_FOUND | error_code::METHOD_NOT_FOUND => 404,
        error_code::INTERNAL_ERROR | error_code::INVALID_AGENT_RESPONSE => 500,
        _ => 400,
    }
}

impl A2aError {
    fn new(code: i32, message: &str) -> Self {
        Self {
            code,
            http_status: http_status_for(code),
            message: message.to_string(),
        }
    }

    /// `-32700` malformed JSON.
    #[must_use]
    pub fn parse_error() -> Self {
        Self::new(error_code::PARSE_ERROR, "invalid JSON payload")
    }
    /// `-32600` not a valid JSON-RPC request object.
    #[must_use]
    pub fn invalid_request(message: &str) -> Self {
        Self::new(error_code::INVALID_REQUEST, message)
    }
    /// `-32601` unknown method.
    #[must_use]
    pub fn method_not_found() -> Self {
        Self::new(error_code::METHOD_NOT_FOUND, "method not found")
    }
    /// `-32602` invalid params.
    #[must_use]
    pub fn invalid_params(message: &str) -> Self {
        Self::new(error_code::INVALID_PARAMS, message)
    }
    /// `-32603` internal error (HTTP 500).
    #[must_use]
    pub fn internal() -> Self {
        Self::new(error_code::INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE)
    }
    /// `-32001` `TaskNotFound`: unknown id AND another caller's id (HTTP 404).
    #[must_use]
    pub fn task_not_found() -> Self {
        Self::new(error_code::TASK_NOT_FOUND, "task not found")
    }
    /// `-32002` `TaskNotCancelable`: the task is already terminal.
    #[must_use]
    pub fn task_not_cancelable() -> Self {
        Self::new(
            error_code::TASK_NOT_CANCELABLE,
            "task is in a terminal state and cannot be canceled",
        )
    }
    /// `-32003` `PushNotificationNotSupported`.
    #[must_use]
    pub fn push_not_supported() -> Self {
        Self::new(
            error_code::PUSH_NOTIFICATION_NOT_SUPPORTED,
            "push notifications are not supported",
        )
    }
    /// `-32004` `UnsupportedOperation`.
    #[must_use]
    pub fn unsupported_operation() -> Self {
        Self::new(
            error_code::UNSUPPORTED_OPERATION,
            "this operation is not supported",
        )
    }
    /// `-32004` `UnsupportedOperation` with a caller-actionable message (for
    /// example a follow-up to a task already in a terminal state; spec 3.1.1:
    /// terminal tasks "cannot accept further messages"). `message` must never
    /// echo request content.
    #[must_use]
    pub fn unsupported_operation_because(message: &str) -> Self {
        Self::new(error_code::UNSUPPORTED_OPERATION, message)
    }
    /// `-32004` for a follow-up message to a task of the caller that is in the
    /// terminal state `state` (a stored `TASK_STATE_*` string).
    #[must_use]
    pub fn task_terminal(state: &str) -> Self {
        Self::unsupported_operation_because(&format!(
            "task is in terminal state {state} and cannot accept further messages"
        ))
    }
    /// `-32004` for a follow-up that lost the race to another change of the
    /// same task before anything was stored (a retry can succeed).
    #[must_use]
    pub fn task_changed_concurrently() -> Self {
        Self::unsupported_operation_because(
            "task was modified concurrently and cannot accept this message; retry",
        )
    }
    /// `-32004` for a completion that ran out of compare-and-set attempts.
    /// The inbox memory is already stored (unlinked), so the message says
    /// nothing about a retry, which would deliver it twice.
    #[must_use]
    pub fn task_completion_exhausted() -> Self {
        Self::unsupported_operation_because(
            "task was modified concurrently and cannot accept this message",
        )
    }
    /// `-32005` `ContentTypeNotSupported` (a file part).
    #[must_use]
    pub fn content_type_not_supported() -> Self {
        Self::new(
            error_code::CONTENT_TYPE_NOT_SUPPORTED,
            "file parts are not supported; send text or data parts",
        )
    }
    /// `-32009` `VersionNotSupported`.
    #[must_use]
    pub fn version_not_supported() -> Self {
        Self::new(
            error_code::VERSION_NOT_SUPPORTED,
            "unsupported A2A-Version; this server speaks 1.0",
        )
    }

    /// The `error` member of the JSON-RPC envelope, with the
    /// `google.rpc.ErrorInfo` detail the spec asks for.
    #[must_use]
    pub fn to_error_object(&self) -> JsonRpcError {
        A2AError::new(self.code, self.message.clone()).to_jsonrpc_error()
    }
}
