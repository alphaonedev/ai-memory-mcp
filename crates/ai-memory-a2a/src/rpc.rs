// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! JSON-RPC 2.0 request parsing, version checks, method classification and param validation.

use serde_json::{Map, Value};

use super::error::{A2aError, JSONRPC_VERSION, MAX_ID_LEN};
use super::wire::{JsonRpcId, Message, PartContent, Role, SendMessageRequest, methods};

/// A parsed JSON-RPC request.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcRequest {
    /// Echoed request id (string, integer or null).
    pub id: JsonRpcId,
    /// Method name.
    pub method: String,
    /// `params` (an empty object when absent).
    pub params: Value,
}

/// Parse a JSON-RPC 2.0 request body.
///
/// # Errors
///
/// `-32700` for malformed JSON and `-32600` for a body that is not a valid
/// request object. The echoed id is `null` whenever it cannot be trusted.
pub fn parse_rpc(body: &[u8]) -> Result<RpcRequest, (JsonRpcId, A2aError)> {
    const MAX_RPC_BODY_BYTES: usize = 1024 * 1024;
    if body.len() > MAX_RPC_BODY_BYTES {
        return Err((
            JsonRpcId::Null,
            A2aError::invalid_request("request body exceeds maximum size"),
        ));
    }
    let value: Value = {
        use serde::Deserialize as _;
        let mut de = serde_json::Deserializer::from_slice(body);
        let parsed =
            Value::deserialize(&mut de).map_err(|_| (JsonRpcId::Null, A2aError::parse_error()))?;
        de.end()
            .map_err(|_| (JsonRpcId::Null, A2aError::parse_error()))?;
        parsed
    };
    let Some(obj) = value.as_object() else {
        return Err((
            JsonRpcId::Null,
            A2aError::invalid_request("request must be a JSON object"),
        ));
    };
    let id = match obj.get("id") {
        None | Some(Value::Null) => JsonRpcId::Null,
        Some(Value::String(s)) => JsonRpcId::String(s.clone()),
        Some(Value::Number(n)) if n.as_i64().is_some() => {
            JsonRpcId::Number(n.as_i64().unwrap_or_default())
        }
        Some(_) => {
            return Err((
                JsonRpcId::Null,
                A2aError::invalid_request("id must be a string, an integer or null"),
            ));
        }
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Err((id, A2aError::invalid_request("jsonrpc must be \"2.0\"")));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Err((id, A2aError::invalid_request("method is required")));
    };
    let params = match obj.get("params") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(v @ Value::Object(_)) => v.clone(),
        Some(_) => {
            return Err((id, A2aError::invalid_params("params must be an object")));
        }
    };
    Ok(RpcRequest {
        id,
        method: method.to_string(),
        params,
    })
}

/// Check the `A2A-Version` request header: absent or `1.0` is accepted, any
/// other value is not served.
///
/// The spec (section on service parameters) says: "Agents MUST interpret empty
/// value as 0.3". This server does not speak 0.3, so an EMPTY value is read as
/// 0.3 and answered `-32009` `VersionNotSupported` (HTTP 400), exactly like any
/// other unsupported version. An ABSENT header is a different case: the
/// sentence covers an empty value, not a missing one, and every 1.0 client
/// that predates the header (or a plain HTTP tool) sends none, so absent is
/// served as `1.0`, the only version this endpoint can answer. Do not
/// "tighten" absent to an error or "relax" empty to `1.0`: either breaks one
/// of the two rules above (conformance 271 pins both).
///
/// # Errors
///
/// `-32009` for any version other than `1.0`.
/// Trim leading/trailing 4-byte ASCII whitespace (`SP | HTAB | CR | LF`,
/// excluding form-feed `0x0C` for exact parity with Lean 4 `String.trimAscii`
/// and RFC 9110 header trimming).
#[must_use]
const fn trim_ascii_ws4(raw: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = raw.len();
    while s < e && matches!(raw[s], b' ' | b'\t' | b'\r' | b'\n') {
        s += 1;
    }
    while e > s && matches!(raw[e - 1], b' ' | b'\t' | b'\r' | b'\n') {
        e -= 1;
    }
    raw.split_at(e).0.split_at(s).1
}

/// Zero-allocation exact version-token matcher (`"1.0"`, verified symbolically
/// by Kani `#10882`).
#[must_use]
pub(crate) const fn is_supported_version_bytes(raw: &[u8]) -> bool {
    raw.len() == 3 && raw[0] == b'1' && raw[1] == b'.' && raw[2] == b'0'
}

pub fn check_version(header: Option<&str>) -> Result<(), A2aError> {
    match header.map(|h| trim_ascii_ws4(h.as_bytes())) {
        None => Ok(()),
        Some(v) if is_supported_version_bytes(v) => Ok(()),
        Some(_) => Err(A2aError::version_not_supported()),
    }
}

/// The served methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `SendMessage`.
    SendMessage,
    /// `GetTask`.
    GetTask,
    /// `ListTasks`.
    ListTasks,
    /// `CancelTask`.
    CancelTask,
    /// `GetExtendedAgentCard` (authenticated extended Agent Card).
    GetExtendedAgentCard,
}

/// Map a method name to a served method, or the typed refusal.
///
/// # Errors
///
/// `-32004` for streaming / subscribe, `-32003` for the push notification
/// config methods, `-32601` for anything else.
pub fn classify_method(name: &str) -> Result<Method, A2aError> {
    match name {
        methods::SEND_MESSAGE => Ok(Method::SendMessage),
        methods::GET_TASK => Ok(Method::GetTask),
        methods::LIST_TASKS => Ok(Method::ListTasks),
        methods::CANCEL_TASK => Ok(Method::CancelTask),
        methods::GET_EXTENDED_AGENT_CARD => Ok(Method::GetExtendedAgentCard),
        methods::SEND_STREAMING_MESSAGE | methods::SUBSCRIBE_TO_TASK => {
            Err(A2aError::unsupported_operation())
        }
        methods::CREATE_PUSH_CONFIG
        | methods::GET_PUSH_CONFIG
        | methods::LIST_PUSH_CONFIGS
        | methods::DELETE_PUSH_CONFIG => Err(A2aError::push_not_supported()),
        _ => Err(A2aError::method_not_found()),
    }
}

fn valid_label(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| !c.is_control())
}

/// Deserialise typed request params; any shape error is `-32602`.
///
/// # Errors
///
/// `-32602` when `params` does not match `T`.
pub fn parse_params<T: serde::de::DeserializeOwned>(params: &Value) -> Result<T, A2aError> {
    serde_json::from_value(params.clone()).map_err(|_| A2aError::invalid_params("invalid params"))
}

/// Convert an optional `historyLength` to a count. The spec requires a
/// non-negative integer ("Must be non-negative integer"), so a negative value
/// is a validation error (conformance 195).
///
/// # Errors
///
/// `-32602` for a negative `historyLength`.
pub fn history_length(raw: Option<i32>) -> Result<Option<usize>, A2aError> {
    raw.map(|n| {
        usize::try_from(n)
            .map_err(|_| A2aError::invalid_params("historyLength must be a non-negative integer"))
    })
    .transpose()
}

/// A validated inbound message.
#[derive(Debug, Clone, PartialEq)]
pub struct SendInput {
    /// The message as received (its ids go into the content-free history
    /// entry; its content goes only to the inbox memory).
    pub message: Message,
    /// Remote-chosen role string (an UNTRUSTED label).
    pub role: String,
    /// Text parts concatenated in order, `data` parts as JSON text.
    pub text: String,
    /// Optional explicit cross-agent recipient (`message.metadata.recipient`
    /// or `message.metadata.recipient_hint`). When `None`, delivery defaults
    /// to the authenticated caller's own inbox.
    pub recipient: Option<String>,
}

/// Validate `SendMessage` params and flatten the message to text.
///
/// # Errors
///
/// `-32602` for a malformed message, `-32005` for a file part (`raw`, `url`
/// or the legacy `file` member), `-32003` when push notification config is
/// requested.
pub fn parse_send_message(params: &Value) -> Result<SendInput, A2aError> {
    // The crate's `Part` has no legacy `file` variant, so the refusal of file
    // content is decided on the raw JSON before typed parsing.
    if let Some(parts) = params
        .get("message")
        .and_then(|m| m.get("parts"))
        .and_then(Value::as_array)
    {
        let has_file = parts
            .iter()
            .filter_map(Value::as_object)
            .any(|p| p.contains_key("raw") || p.contains_key("url") || p.contains_key("file"));
        if has_file {
            return Err(A2aError::content_type_not_supported());
        }
    }
    let req: SendMessageRequest = parse_params(params)?;
    if let Some(cfg) = req.configuration.as_ref() {
        if cfg.task_push_notification_config.is_some() {
            return Err(A2aError::push_not_supported());
        }
        let _ = history_length(cfg.history_length)?;
    }
    let message = req.message;
    if !valid_label(&message.message_id, MAX_ID_LEN) {
        return Err(A2aError::invalid_params("message.messageId is required"));
    }
    for (key, value) in [
        ("contextId", message.context_id.as_deref()),
        ("taskId", message.task_id.as_deref()),
    ] {
        if value.is_some_and(|v| !valid_label(v, MAX_ID_LEN)) {
            return Err(A2aError::invalid_params(&format!("{key} is invalid")));
        }
    }
    if message.role == Role::Unspecified {
        return Err(A2aError::invalid_params("message.role is required"));
    }
    if message.parts.is_empty() {
        return Err(A2aError::invalid_params("message.parts must not be empty"));
    }
    let mut chunks: Vec<String> = Vec::with_capacity(message.parts.len());
    for part in &message.parts {
        match &part.content {
            PartContent::Text(t) => chunks.push(t.clone()),
            PartContent::Data(d) => chunks.push(d.to_string()),
            PartContent::Raw(_) | PartContent::Url(_) => {
                return Err(A2aError::content_type_not_supported());
            }
        }
    }
    let raw_recipient = params
        .get("message")
        .and_then(|m| m.get("metadata"))
        .and_then(Value::as_object)
        .and_then(|meta| {
            meta.get("recipient")
                .or_else(|| meta.get("recipient_hint"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let recipient = match raw_recipient {
        Some(target) => {
            if !valid_label(target, MAX_ID_LEN) {
                return Err(A2aError::invalid_params(
                    "message.metadata.recipient is invalid",
                ));
            }
            Some(target.to_string())
        }
        None => None,
    };
    let Ok(Value::String(role)) = serde_json::to_value(&message.role) else {
        return Err(A2aError::invalid_params("message.role is invalid"));
    };
    Ok(SendInput {
        message,
        role,
        text: chunks.concat(),
        recipient,
    })
}
