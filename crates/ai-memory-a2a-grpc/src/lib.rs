// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Optional Tier 2 gRPC wire bindings generated offline from the
//! SHA-256-pinned Google/LF A2A v1.0.1 `a2a.proto` (CV-A5 Option B, `#10813`).
//!
//! Zero `build.rs`, zero `protoc-bin-vendored`, zero `a2a-pb`, zero
//! `a2a-server-lf`, zero `a2a-client-lf`, zero `a2a-grpc`, and zero `reqwest`.
//! Regenerate checked-in bindings with `scripts/ci/regen_a2a_proto.py` and
//! verify integrity with `scripts/ci/check_a2a_proto_drift.py`.

#![forbid(unsafe_code)]
#![deny(clippy::disallowed_methods)]

/// Generated `lf.a2a.v1` protobuf messages, enums, and `tonic` client/server stubs.
pub mod lf {
    /// A2A protocol namespace.
    pub mod a2a {
        /// A2A v1.0.1 protobuf package (`lf.a2a.v1`).
        #[allow(
            clippy::all,
            clippy::pedantic,
            clippy::nursery,
            missing_docs,
            dead_code
        )]
        #[deny(clippy::disallowed_methods)]
        pub mod v1 {
            include!("gen/lf.a2a.v1.rs");
        }
    }
}

/// Canonical gRPC service name matching `a2a.proto`.
pub const A2A_GRPC_SERVICE_NAME: &str = lf::a2a::v1::a2a_service_server::SERVICE_NAME;

#[cfg(test)]
mod tests {
    use super::*;
    use lf::a2a::v1::{
        AgentCard, AgentCardSignature, AgentInterface, GetExtendedAgentCardRequest, Message, Part,
        Role, SendMessageRequest, Task, TaskState, TaskStatus, part,
    };
    use prost::Message as _;

    #[test]
    fn service_name_matches_spec() {
        assert_eq!(A2A_GRPC_SERVICE_NAME, "lf.a2a.v1.A2AService");
    }

    #[test]
    fn send_message_request_round_trips_prost() {
        let req = SendMessageRequest {
            tenant: String::new(),
            message: Some(Message {
                message_id: "msg-1".to_string(),
                context_id: "ctx-1".to_string(),
                task_id: String::new(),
                role: Role::User as i32,
                parts: vec![Part {
                    content: Some(part::Content::Text("hello grpc".to_string())),
                    metadata: None,
                    filename: String::new(),
                    media_type: "text/plain".to_string(),
                }],
                metadata: None,
                extensions: Vec::new(),
                reference_task_ids: Vec::new(),
            }),
            configuration: None,
            metadata: None,
        };
        let encoded = req.encode_to_vec();
        let decoded = SendMessageRequest::decode(encoded.as_slice()).expect("decode");
        assert_eq!(decoded, req);
    }

    #[test]
    fn task_and_signed_agent_card_round_trip_prost() {
        let task = Task {
            id: "task-1".to_string(),
            context_id: "ctx-1".to_string(),
            status: Some(TaskStatus {
                state: TaskState::Completed as i32,
                message: None,
                timestamp: None,
            }),
            artifacts: Vec::new(),
            history: Vec::new(),
            metadata: None,
        };
        let task_dec = Task::decode(task.encode_to_vec().as_slice()).expect("decode task");
        assert_eq!(task_dec, task);

        let card = AgentCard {
            name: "ai-memory".to_string(),
            description: "Persistent memory for AI agents.".to_string(),
            supported_interfaces: vec![AgentInterface {
                url: "https://agent.example:50051".to_string(),
                protocol_binding: "GRPC".to_string(),
                tenant: String::new(),
                protocol_version: "1.0".to_string(),
            }],
            provider: None,
            version: "1.0.2".to_string(),
            documentation_url: None,
            capabilities: None,
            security_schemes: std::collections::HashMap::default(),
            security_requirements: Vec::new(),
            default_input_modes: vec!["text/plain".to_string()],
            default_output_modes: vec!["text/plain".to_string()],
            skills: Vec::new(),
            signatures: vec![AgentCardSignature {
                protected: "eyJhbGciOiJFZERTQSIsImtpZCI6ImsxIn0".to_string(),
                signature: "AAAA".to_string(),
                header: None,
            }],
            icon_url: None,
        };
        let card_dec = AgentCard::decode(card.encode_to_vec().as_slice()).expect("decode card");
        assert_eq!(card_dec, card);

        let ext_req = GetExtendedAgentCardRequest {
            tenant: "tenant-a".to_string(),
        };
        let ext_dec = GetExtendedAgentCardRequest::decode(ext_req.encode_to_vec().as_slice())
            .expect("decode ext");
        assert_eq!(ext_dec, ext_req);
    }
}
