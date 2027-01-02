// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, Wave 3B) — bounded protobuf ↔ JSON / domain conversion
//! helpers for Tier 2 gRPC (`grpc/`).

use std::collections::BTreeMap;

use ai_memory_a2a_grpc::lf::a2a::v1::{
    self as pb, StreamResponse, Task, TaskState, TaskStatus, TaskStatusUpdateEvent, part,
    stream_response,
};
use prost_types::{Struct as PbStruct, Timestamp, Value as PbValue, value::Kind as PbKind};
use serde_json::Value;
use tonic::Status;

use crate::a2a::{self, A2aDeliveryEvent, state};
use crate::storage::a2a_tasks::A2aTaskRow;

/// Maximum recursion depth allowed when converting `google.protobuf.Value` to JSON.
pub const MAX_PB_JSON_DEPTH: usize = 32;
/// Maximum byte length allowed when flattening `Part` payloads prior to validation.
pub const MAX_FLATTENED_PART_BYTES: usize = 1024 * 1024;

pub(super) fn map_a2a_err(err: &a2a::A2aError) -> Status {
    match err.http_status {
        400 => Status::invalid_argument(err.message.clone()),
        401 => Status::unauthenticated(err.message.clone()),
        403 => Status::permission_denied(err.message.clone()),
        404 => Status::not_found(err.message.clone()),
        409 => Status::failed_precondition(err.message.clone()),
        429 => Status::resource_exhausted(err.message.clone()),
        503 => Status::unavailable(err.message.clone()),
        _ => Status::internal(err.message.clone()),
    }
}

pub(super) fn pb_value_to_json(v: &PbValue, depth: usize) -> Result<Value, Status> {
    if depth > MAX_PB_JSON_DEPTH {
        return Err(Status::invalid_argument(
            "message data nesting depth exceeds limit",
        ));
    }
    match &v.kind {
        None | Some(PbKind::NullValue(_)) => Ok(Value::Null),
        Some(PbKind::NumberValue(n)) => {
            Ok(serde_json::Number::from_f64(*n).map_or(Value::Null, Value::Number))
        }
        Some(PbKind::StringValue(s)) => Ok(Value::String(s.clone())),
        Some(PbKind::BoolValue(b)) => Ok(Value::Bool(*b)),
        Some(PbKind::StructValue(s)) => {
            let mut map = serde_json::Map::with_capacity(s.fields.len());
            for (k, val) in &s.fields {
                map.insert(k.clone(), pb_value_to_json(val, depth + 1)?);
            }
            Ok(Value::Object(map))
        }
        Some(PbKind::ListValue(l)) => {
            let mut out = Vec::with_capacity(l.values.len());
            for item in &l.values {
                out.push(pb_value_to_json(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
    }
}

pub(super) fn flatten_pb_parts(parts: &[pb::Part]) -> Result<String, Status> {
    if parts.is_empty() {
        return Err(Status::invalid_argument("message.parts must not be empty"));
    }
    let mut out = String::new();
    for p in parts {
        let chunk = match &p.content {
            Some(part::Content::Text(t)) => t.clone(),
            Some(part::Content::Data(d)) => pb_value_to_json(d, 0)?.to_string(),
            Some(part::Content::Raw(_) | part::Content::Url(_)) => {
                return Err(Status::invalid_argument(
                    "file/raw/url parts are not supported",
                ));
            }
            None => return Err(Status::invalid_argument("empty part content")),
        };
        if out.len().saturating_add(chunk.len()) > MAX_FLATTENED_PART_BYTES {
            return Err(Status::invalid_argument(
                "flattened message parts exceed byte limit",
            ));
        }
        out.push_str(&chunk);
    }
    Ok(out)
}

pub(super) fn role_wire_string(role: i32) -> &'static str {
    match pb::Role::try_from(role).unwrap_or(pb::Role::Unspecified) {
        pb::Role::User => "ROLE_USER",
        pb::Role::Agent => "ROLE_AGENT",
        pb::Role::Unspecified => "ROLE_UNSPECIFIED",
    }
}

fn parse_pb_timestamp(rfc3339: &str) -> Option<Timestamp> {
    let dt = chrono::DateTime::parse_from_rfc3339(rfc3339).ok()?;
    Some(Timestamp {
        seconds: dt.timestamp(),
        nanos: i32::try_from(dt.timestamp_subsec_nanos()).unwrap_or(0),
    })
}

fn state_to_pb(raw: &str) -> i32 {
    match raw {
        state::SUBMITTED => TaskState::Submitted as i32,
        state::WORKING => TaskState::Working as i32,
        state::COMPLETED => TaskState::Completed as i32,
        state::FAILED => TaskState::Failed as i32,
        state::CANCELED => TaskState::Canceled as i32,
        state::INPUT_REQUIRED => TaskState::InputRequired as i32,
        state::REJECTED => TaskState::Rejected as i32,
        state::AUTH_REQUIRED => TaskState::AuthRequired as i32,
        _ => TaskState::Unspecified as i32,
    }
}

pub(super) fn wire_message_to_pb(msg: &a2a::wire::Message) -> pb::Message {
    let role = match msg.role {
        a2a::wire::Role::User => pb::Role::User as i32,
        a2a::wire::Role::Agent => pb::Role::Agent as i32,
        _ => pb::Role::Unspecified as i32,
    };
    let parts = msg
        .parts
        .iter()
        .filter_map(|p| match &p.content {
            a2a::wire::PartContent::Text(t) => Some(pb::Part {
                content: Some(part::Content::Text(t.clone())),
                metadata: None,
                filename: String::new(),
                media_type: String::new(),
            }),
            _ => None,
        })
        .collect();
    pb::Message {
        message_id: msg.message_id.clone(),
        context_id: msg.context_id.clone().unwrap_or_default(),
        task_id: msg.task_id.clone().unwrap_or_default(),
        role,
        parts,
        metadata: None,
        extensions: Vec::new(),
        reference_task_ids: Vec::new(),
    }
}

pub(super) fn row_to_pb_task(row: &A2aTaskRow) -> Task {
    row_to_pb_task_with_history(row, Vec::new())
}

pub(super) fn row_to_pb_task_with_history(
    row: &A2aTaskRow,
    history: Vec<a2a::wire::Message>,
) -> Task {
    Task {
        id: row.id.clone(),
        context_id: row.context_id.clone(),
        status: Some(TaskStatus {
            state: state_to_pb(&row.state),
            message: None,
            timestamp: parse_pb_timestamp(&row.status_timestamp),
        }),
        artifacts: Vec::new(),
        history: history.iter().map(wire_message_to_pb).collect(),
        metadata: None,
    }
}

pub(super) fn delivery_event_to_stream_response(evt: &A2aDeliveryEvent) -> StreamResponse {
    let mut fields = BTreeMap::new();
    for (k, v) in [
        ("seq", evt.seq.to_string()),
        ("message_id", evt.message_id.clone()),
        ("event_kind", evt.event_kind.clone()),
        ("namespace", evt.namespace.clone()),
    ] {
        fields.insert(
            k.to_string(),
            PbValue {
                kind: Some(PbKind::StringValue(v)),
            },
        );
    }
    StreamResponse {
        payload: Some(stream_response::Payload::StatusUpdate(
            TaskStatusUpdateEvent {
                task_id: evt.task_id.clone(),
                context_id: String::new(),
                status: Some(TaskStatus {
                    state: TaskState::Completed as i32,
                    message: None,
                    timestamp: parse_pb_timestamp(&evt.created_at),
                }),
                metadata: Some(PbStruct { fields }),
            },
        )),
    }
}

/// Server-streaming wrapper bridging `tokio::sync::broadcast` delivery events
/// into `tonic::Status`-framed [`StreamResponse`] items with strict recipient
/// and optional task-id filtering.
pub struct DeliveryGrpcStream {
    pub(super) inner: tokio_stream::wrappers::BroadcastStream<A2aDeliveryEvent>,
    pub(super) subscriber_agent: String,
    pub(super) task_id_filter: Option<String>,
}

impl futures_core::Stream for DeliveryGrpcStream {
    type Item = Result<StreamResponse, Status>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::task::Poll;
        use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
        loop {
            match std::pin::Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Ok(evt))) => {
                    if evt.recipient_agent_id != self.subscriber_agent {
                        continue;
                    }
                    if let Some(ref tid) = self.task_id_filter
                        && &evt.task_id != tid
                    {
                        continue;
                    }
                    return Poll::Ready(Some(Ok(delivery_event_to_stream_response(&evt))));
                }
                Poll::Ready(Some(Err(BroadcastStreamRecvError::Lagged(_)))) => {
                    return Poll::Ready(Some(Err(Status::resource_exhausted(
                        "delivery stream lagged; resync via GetTask or inbox",
                    ))));
                }
            }
        }
    }
}
