// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Leaf borrowed-argument bundle shared by extracted `dispatch_wrappers`
//! submodules so none of them depend back on the parent module (acyclic DAG).

use std::path::Path;

use serde_json::Value;

use crate::config::{
    McpConfig, RecallScope, ResolvedModels, ResolvedScoring, ResolvedTtl, TierConfig,
};
use crate::embeddings::Embed;
use crate::harness::Harness;
use crate::hnsw::VectorSearchIndex;
use crate::identity::authority::Authority;
use crate::identity::keypair::AgentKeypair;
use crate::llm::OllamaClient;
use crate::profile::Profile;
use crate::reranker::BatchedReranker;

/// Borrowed subset of `ToolDispatchCtx` consumed by extracted domain dispatch
/// submodules (`capabilities`, `coordination`, `governance`).
pub(super) struct CallArgs<'a> {
    pub(super) conn: &'a rusqlite::Connection,
    pub(super) db_path: &'a Path,
    pub(super) arguments: &'a Value,
    pub(super) embedder: Option<&'a dyn Embed>,
    pub(super) llm: Option<&'a OllamaClient>,
    pub(super) reranker: Option<&'a BatchedReranker>,
    pub(super) tier_config: &'a TierConfig,
    pub(super) resolved_models: &'a ResolvedModels,
    pub(super) vector_index: Option<&'a dyn VectorSearchIndex>,
    pub(super) resolved_ttl: &'a ResolvedTtl,
    pub(super) resolved_scoring: &'a ResolvedScoring,
    pub(super) archive_on_gc: bool,
    pub(super) mcp_client: Option<&'a str>,
    pub(super) profile: &'a Profile,
    pub(super) mcp_config: Option<&'a McpConfig>,
    pub(super) active_keypair: Option<&'a AgentKeypair>,
    pub(super) harness: Option<&'a Harness>,
    pub(super) federation_forward_url: Option<&'a str>,
    pub(super) recall_scope: Option<&'a RecallScope>,
    pub(super) authority: &'a Authority,
}
