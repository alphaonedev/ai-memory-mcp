// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8444 - the Google `Agent2Agent` (A2A 1.0) standard binding, pure protocol
//! layer: JSON-RPC 2.0 envelope, the A2A error table, request parsing, the
//! Agent Card builder and the Task wire shape. No I/O, no auth, no storage -
//! those live in `handlers::a2a`.
//!
//! The wire types and error codes come from the official Linux Foundation
//! `a2a-lf` crate (operator-approved Option B), re-exported ONCE through
//! [`wire`]. Dispatch, authentication, the error-to-HTTP-status mapping and
//! storage stay first-party. No server or client trait of that project is
//! used.
//!
//! # What this binding serves (shape S1, posture P1)
//!
//! * `GET /.well-known/agent-card.json` - the Agent Card, behind the existing
//!   `api_key_auth` (an unauthenticated GET is `401`).
//! * `POST /api/v1/a2a` - ONE JSON-RPC 2.0 endpoint: `SendMessage` (answered
//!   synchronously: the call returns the COMPLETED task), `GetTask`,
//!   `ListTasks`, `CancelTask`.
//! * Declared unsupported, with the spec's typed errors: streaming and
//!   subscribe (`-32004`), extended card (`-32004`), the four push
//!   notification config methods (`-32003`).
//!
//! # Transport and versioning rules
//!
//! * S1 exposes the JSON-RPC binding ONLY. The `A2A-Version` rule
//!   ([`check_version`]) is enforced on that binding; if a REST binding is ever
//!   added it must call the same check so the gap cannot reappear.
//! * A request whose body is not JSON (`-32700`) or is not a JSON-RPC request
//!   object (`-32600`) is answered with HTTP `200` and a JSON-RPC error
//!   envelope, as JSON-RPC 2.0 over HTTP requires; every other error uses the
//!   status of [`http_status_for`].
//! * `ListTasks` `pageSize` is capped at [`MAX_PAGE_SIZE`] regardless of the
//!   caller's value; the response reports the effective size.

#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]
#![forbid(unsafe_code)]

use std::collections::HashMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;

pub mod agent_card_jws;
pub mod attestation;
pub mod delivery;
pub mod jcs;
#[cfg(kani)]
mod kani_proofs;
pub mod task_dto;
pub use agent_card_jws::{
    CardJwsError, ExtendedAgentCardResponse, JWS_ALG_EDDSA, JWS_ALG_MLDSA87,
    MAX_AGENT_CARD_SIGNATURES, MAX_JWS_KID_LEN, PUBLIC_CARD_ALLOWLIST, VerifiedCardSignature,
    attach_agent_card_signature, attach_agent_card_signature_mldsa87, extended_agent_card,
    public_agent_card, public_agent_card_jcs, sign_agent_card, sign_agent_card_mldsa87,
    verify_agent_card_signature, verify_agent_card_signature_pqc, verify_raw_agent_card_jws,
    verify_raw_agent_card_jws_pqc, verify_raw_agent_card_jws_pqc_selective,
    verify_signed_agent_card, verify_signed_agent_card_pqc,
};
pub use attestation::{
    A2A_ATTEST_DOMAIN, A2A_ATTEST_DOMAIN_V2, A2A_MLDSA87_PUBLIC_KEY_LEN, A2A_MLDSA87_SIGNATURE_LEN,
    A2aAttestationEnvelope, A2aAttestationError, A2aAttestationOutcome, A2aAttestationPolicy,
    A2aAttestationSuite, A2aAttestationVerifyingKeys, HEADER_A2A_ATTESTATION, META_A2A_ATTEST_KID,
    META_A2A_ATTEST_SUITE, META_A2A_ATTESTATION, META_A2A_M13_WEIGHT, SUITE_NAME_HYBRID_PQC,
    advance_sse_cursor, canonical_attestation_bytes, canonical_attestation_bytes_v2,
    parse_attestation_header, validate_startup_policy, verify_request_attestation,
    verify_request_attestation_pqc,
};

/// Parse a persisted wire state string into its [`wire::TaskState`] enum.
#[must_use]
pub fn wire_task_state_from_str(raw: &str) -> Option<wire::TaskState> {
    match raw {
        state::SUBMITTED => Some(wire::TaskState::Submitted),
        state::WORKING => Some(wire::TaskState::Working),
        state::COMPLETED => Some(wire::TaskState::Completed),
        state::FAILED => Some(wire::TaskState::Failed),
        state::CANCELED => Some(wire::TaskState::Canceled),
        state::INPUT_REQUIRED => Some(wire::TaskState::InputRequired),
        state::REJECTED => Some(wire::TaskState::Rejected),
        state::AUTH_REQUIRED => Some(wire::TaskState::AuthRequired),
        _ => None,
    }
}

/// Whether a [`wire::TaskState`] may participate as a CAS transition source
/// (non-terminal working states `Submitted` and `Working` only; terminal
/// states `Completed`, `Failed`, `Canceled`, `Rejected` and non-active states
/// are immutable under CAS, `#10882` Kani + Lean 4 Trust Kernel).
#[must_use]
pub const fn can_cas_transition_state(state: &wire::TaskState) -> bool {
    matches!(state, wire::TaskState::Submitted | wire::TaskState::Working)
}
pub use delivery::{
    A2A_DELIVERY_DEFAULT_LIMIT, A2A_DELIVERY_DEFAULT_RETENTION, A2A_DELIVERY_MAX_LIMIT,
    A2aDeliveryEvent, A2aDeliveryEventKind, A2aDeliveryPage, NewA2aDeliveryEvent,
};
pub use jcs::{JcsError, MAX_JCS_DEPTH, canonical_jcs_bytes, to_jcs_bytes};
pub use task_dto::{A2A_HISTORY_ENTRY_MAX_BYTES, A2aHistoryEntry, A2aTaskRow};

const MIME_JSON: &str = "application/json";
pub(crate) const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

mod error;
/// The ONE place the `a2a-lf` crate is named. Reached as `::a2a` so the path
/// never collides with the root crate's `crate::a2a` re-export module.
pub mod wire;

use error::INTERNAL_ERROR_MESSAGE;
pub use error::{A2A_PROTOCOL_VERSION, A2aError, JSONRPC_VERSION, MAX_ID_LEN, http_status_for};
use wire::{
    AgentCapabilities, AgentCard, AgentInterface, AgentSkill, ApiKeySecurityScheme, Artifact,
    JsonRpcId, JsonRpcResponse, Message, Part, Role, SecurityScheme, Task, TaskState, TaskStatus,
    error_code,
};

/// Request and response header carrying the protocol version.
pub const HEADER_A2A_VERSION: &str = "A2A-Version";
/// JSON-RPC endpoint path.
pub const A2A_RPC_PATH: &str = "/api/v1/a2a";

/// Build the full A2A JSON-RPC endpoint URL for a normalized `base` origin.
#[must_use]
pub fn rpc_url(base: &str) -> String {
    format!("{base}{A2A_RPC_PATH}")
}
/// Agent Card well-known path.
pub const AGENT_CARD_PATH: &str = "/.well-known/agent-card.json";
/// Inbox subject every inbound A2A message is stored under. The role and the
/// sender are NEVER part of the subject (both are remote-influenced).
pub const A2A_INBOX_SUBJECT: &str = "A2A SendMessage";

/// System metadata key: the remote-chosen role string, an UNTRUSTED label.
pub const META_A2A_ROLE: &str = "a2a_role";

/// Text of the task status message a `SendMessage` reply carries when the
/// message is stored locally but its federation fan-out missed quorum.
pub const REPLICATION_PENDING_TEXT: &str =
    "stored locally; federation quorum not met, replication is pending";

/// Process-wide count of A2A messages whose federation fan-out missed quorum.
static REPLICATION_PENDING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Count one A2A message whose federation fan-out missed quorum.
pub fn note_replication_pending() {
    REPLICATION_PENDING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// How many A2A messages missed federation quorum since the process started.
#[must_use]
pub fn replication_pending_total() -> u64 {
    REPLICATION_PENDING.load(std::sync::atomic::Ordering::Relaxed)
}

/// The agent status message of a task whose latest message is stored locally
/// but not yet replicated to federation quorum.
#[must_use]
pub fn replication_pending_message(task_id: &str, context_id: &str) -> Message {
    let mut m = Message::new(
        Role::Agent,
        vec![Part::text(REPLICATION_PENDING_TEXT.to_string())],
    );
    m.message_id = uuid::Uuid::new_v4().to_string();
    m.context_id = Some(context_id.to_string());
    m.task_id = Some(task_id.to_string());
    m
}

/// Bound on the compare-and-set attempts of one message completion. Each lost
/// attempt means another request moved the task in between; the bound turns
/// a pathological livelock into a `-32004` instead of an unbounded loop.
pub const A2A_COMPLETION_CAS_ATTEMPTS: usize = 8;
/// `ListTasks` default page size (spec: 1..=100, default 50).
pub const DEFAULT_PAGE_SIZE: usize = 50;
/// Handler-side cap on `pageSize`: a larger request is clamped to this value
/// (never rejected, never honoured), so one call cannot read an unbounded page.
pub const MAX_PAGE_SIZE: usize = 100;

/// Stored task states (the `TASK_STATE_*` wire strings; the storage layer
/// keeps them as text, a unit test ties each to the crate's `TaskState`).
pub mod state {
    /// Accepted, not yet processing.
    pub const SUBMITTED: &str = "TASK_STATE_SUBMITTED";
    /// Being processed.
    pub const WORKING: &str = "TASK_STATE_WORKING";
    /// Finished successfully (terminal).
    pub const COMPLETED: &str = "TASK_STATE_COMPLETED";
    /// Finished with an error (terminal).
    pub const FAILED: &str = "TASK_STATE_FAILED";
    /// Canceled by the caller (terminal).
    pub const CANCELED: &str = "TASK_STATE_CANCELED";
    /// Waiting for additional caller input.
    pub const INPUT_REQUIRED: &str = "TASK_STATE_INPUT_REQUIRED";
    /// Rejected by the server (terminal).
    pub const REJECTED: &str = "TASK_STATE_REJECTED";
    /// Waiting for authentication.
    pub const AUTH_REQUIRED: &str = "TASK_STATE_AUTH_REQUIRED";
    /// The states a task can still leave.
    pub const NON_TERMINAL: [&str; 2] = [SUBMITTED, WORKING];

    /// Whether `s` is terminal. An unreadable state counts as terminal
    /// (fail closed: it can no longer be changed).
    #[must_use]
    pub fn is_terminal(s: &str) -> bool {
        serde_json::from_value::<super::wire::TaskState>(serde_json::Value::String(s.to_string()))
            .map_or(true, |t| t.is_terminal())
    }
}

/// Serialise a wire value; a serialisation failure is an internal error.
///
/// # Errors
///
/// `-32603` when the value cannot be serialised.
pub fn to_value<T: Serialize>(v: &T) -> Result<Value, A2aError> {
    serde_json::to_value(v).map_err(|e| {
        tracing::warn!(target: "a2a", "a2a serialisation failure: {e}");
        A2aError::internal()
    })
}

/// The body answered when an envelope cannot be serialised: a well-formed
/// JSON-RPC `-32603` with a `null` id (never a bare `null` body).
fn internal_error_envelope() -> Value {
    serde_json::json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": Value::Null,
        "error": {"code": error_code::INTERNAL_ERROR, "message": INTERNAL_ERROR_MESSAGE},
    })
}

/// The serialised envelope, or the fixed `-32603` envelope plus a warn log
/// when serialisation failed.
fn envelope_or_internal_error(serialised: Result<Value, serde_json::Error>) -> Value {
    serialised.unwrap_or_else(|e| {
        tracing::warn!(target: "a2a", "a2a envelope serialisation failure: {e}");
        internal_error_envelope()
    })
}

/// `{jsonrpc, id, error}` envelope.
#[must_use]
pub fn error_envelope(id: &JsonRpcId, err: &A2aError) -> Value {
    let resp = JsonRpcResponse::error(id.clone(), err.to_error_object());
    envelope_or_internal_error(serde_json::to_value(resp))
}

/// `{jsonrpc, id, result}` envelope.
#[must_use]
pub fn result_envelope(id: &JsonRpcId, result: Value) -> Value {
    envelope_or_internal_error(serde_json::to_value(JsonRpcResponse::success(
        id.clone(),
        result,
    )))
}

mod rpc;
pub use rpc::{
    Method, RpcRequest, SendInput, check_version, classify_method, history_length, parse_params,
    parse_rpc, parse_send_message,
};

/// The artifact acknowledging the stored memory.
#[must_use]
pub fn receipt_artifact(memory_id: &str) -> Artifact {
    Artifact {
        artifact_id: format!("receipt-{memory_id}"),
        name: Some("memory-receipt".to_string()),
        description: None,
        parts: vec![
            Part::text(format!("stored as memory {memory_id}")).with_media_type("text/plain"),
        ],
        metadata: None,
        extensions: None,
    }
}

/// A2A timestamp text (RFC 3339, UTC, millisecond precision).
#[must_use]
pub fn format_timestamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The current time as A2A timestamp text.
#[must_use]
pub fn now_timestamp() -> String {
    format_timestamp(Utc::now())
}

/// The content-free history entries of a stored row, oldest first.
///
/// # Errors
///
/// `-32603` when the stored history does not decode (corrupt JSON is refused,
/// never replaced by an empty history).
pub fn history_entries(row: &A2aTaskRow) -> Result<Vec<A2aHistoryEntry>, A2aError> {
    serde_json::from_value(row.history.clone()).map_err(|_| {
        tracing::warn!(target: "a2a", "stored a2a task has an unreadable history");
        A2aError::internal()
    })
}

/// The last `history_length` entries (`None` keeps all, `Some(0)` none), so the
/// handler reads only the memories the response will show.
#[must_use]
pub fn history_window(
    entries: Vec<A2aHistoryEntry>,
    history_length: Option<usize>,
) -> Vec<A2aHistoryEntry> {
    let keep = history_length.map_or(entries.len(), |n| n.min(entries.len()));
    let drop_count = entries.len() - keep;
    entries.into_iter().skip(drop_count).collect()
}

/// The wire `Message` of one history entry, rendered from the inbox memory's
/// `content` (read through the normal memory read path by the handler).
#[must_use]
pub fn message_from_entry(entry: &A2aHistoryEntry, content: &str) -> Message {
    let role =
        serde_json::from_value(Value::String(entry.role.clone())).unwrap_or(Role::Unspecified);
    let mut m = Message::new(role, vec![Part::text(content.to_string())]);
    m.message_id.clone_from(&entry.message_id);
    m.context_id = Some(entry.context_id.clone());
    m.task_id = Some(entry.task_id.clone());
    m
}

/// The typed Task for a stored row and its already rendered `history` (the
/// handler reads each entry's content from the inbox memory; an empty vector
/// omits `history`).
///
/// # Errors
///
/// `-32603` when the stored row does not decode (never expected: rows are
/// written by this module).
pub fn task_from_row(
    row: &A2aTaskRow,
    history: Vec<Message>,
    include_artifacts: bool,
) -> Result<Task, A2aError> {
    let decode = |what: &str| {
        tracing::warn!(target: "a2a", "stored a2a task has an unreadable {what}");
        A2aError::internal()
    };
    let task_state: TaskState =
        serde_json::from_value(Value::String(row.state.clone())).map_err(|_| decode("state"))?;
    let timestamp = DateTime::parse_from_rfc3339(&row.status_timestamp)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| decode("timestamp"))?;
    let history = (!history.is_empty()).then_some(history);
    let artifacts = if include_artifacts {
        let a: Vec<Artifact> =
            serde_json::from_value(row.artifacts.clone()).map_err(|_| decode("artifacts"))?;
        Some(a)
    } else {
        None
    };
    let metadata: HashMap<String, Value> =
        serde_json::from_value(row.metadata.clone()).map_err(|_| decode("metadata"))?;
    Ok(Task {
        id: row.id.clone(),
        context_id: row.context_id.clone(),
        status: TaskStatus {
            state: task_state,
            message: None,
            timestamp: Some(timestamp),
        },
        artifacts,
        history,
        metadata: Some(metadata),
    })
}

mod public_url;
pub use public_url::{ENV_PUBLIC_URL, resolve_card_base_url, valid_public_url};

/// Base URL advertised before the daemon has recorded its own (tests, or a
/// card requested through a router built without a daemon).
const DEFAULT_CARD_BASE_URL: &str = "http://localhost";

static CARD_BASE_URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Record the card base URL once, at daemon start (the first call wins).
pub fn set_card_base_url(base: String) {
    let _ = CARD_BASE_URL.set(base);
}

/// Daemon start: resolve the card base URL from [`ENV_PUBLIC_URL`], the TLS
/// state and the bind address, and record it. Never reads request headers.
pub fn init_card_base_url(tls: bool, bind_addr: &str) {
    let configured = std::env::var(ENV_PUBLIC_URL).ok();
    set_card_base_url(resolve_card_base_url(configured.as_deref(), tls, bind_addr));
}

/// The recorded card base URL, or a fixed default before one is set.
#[must_use]
pub fn card_base_url() -> &'static str {
    CARD_BASE_URL
        .get()
        .map_or(DEFAULT_CARD_BASE_URL, String::as_str)
}

/// The Agent Card. Declares exactly what is served: JSON-RPC only, no
/// streaming, no push, no extended card, no extensions, one inbox skill, the
/// `apiKey` (header `x-api-key`) security scheme, and no `signatures`. The
/// description names no namespace, agent id or deployment fact.
#[must_use]
pub fn agent_card(base: &str) -> AgentCard {
    let modes = || vec!["text/plain".to_string(), MIME_JSON.to_string()];
    AgentCard {
        name: "ai-memory".to_string(),
        description: "Persistent memory for AI agents. Messages sent to this agent are stored in the authenticated caller's memory inbox.".to_string(),
        version: PKG_VERSION.to_string(),
        supported_interfaces: vec![AgentInterface::new(
            rpc_url(base),
            wire::TRANSPORT_PROTOCOL_JSONRPC,
        )],
        capabilities: AgentCapabilities {
            streaming: Some(false),
            push_notifications: Some(false),
            extensions: Some(Vec::new()),
            extended_agent_card: Some(false),
        },
        default_input_modes: modes(),
        default_output_modes: modes(),
        skills: vec![AgentSkill {
            id: "memory-inbox".to_string(),
            name: "Memory inbox".to_string(),
            description: "Store a message in the authenticated caller's memory inbox and track it as a task.".to_string(),
            tags: vec!["memory".to_string(), "inbox".to_string()],
            examples: None,
            input_modes: None,
            output_modes: None,
            security_requirements: None,
        }],
        provider: None,
        documentation_url: None,
        icon_url: None,
        security_schemes: Some(HashMap::from([(
            "apiKey".to_string(),
            SecurityScheme::ApiKey(ApiKeySecurityScheme {
                location: "header".to_string(),
                name: "x-api-key".to_string(),
                description: Some(
                    "Per-agent API key presented in the x-api-key request header.".to_string(),
                ),
            }),
        )])),
        security_requirements: Some(vec![HashMap::from([("apiKey".to_string(), Vec::new())])]),
        signatures: None,
    }
}

/// Recursively rebuild `v` with every object's keys sorted, whatever the
/// `serde_json` map implementation is.
fn sort_keys(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let sorted: std::collections::BTreeMap<&String, Value> =
                m.iter().map(|(k, x)| (k, sort_keys(x))).collect();
            Value::Object(sorted.into_iter().map(|(k, x)| (k.clone(), x)).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(sort_keys).collect()),
        other => other.clone(),
    }
}

/// Canonical bytes of a serialisable wire value: sorted keys, compact. The
/// crate stores card maps in a `HashMap` (nondeterministic order), so anything
/// signed or attested over Agent Card bytes MUST be taken from this form.
///
/// # Errors
///
/// `-32603` when the value cannot be serialised.
pub fn canonical_bytes<T: Serialize>(v: &T) -> Result<Vec<u8>, A2aError> {
    let value = to_value(v)?;
    serde_json::to_vec(&sort_keys(&value)).map_err(|_| A2aError::internal())
}

#[cfg(test)]
mod tests;
