// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L2 embeddings, reranker, HNSW/ANN vector index, LLM, CLI-wrap, and
//! inference backends for `ai-memory` (#10749 Phase 3C Wave 2b).

#![recursion_limit = "512"]
// Deny new `unsafe` across the crate. Three audited PROD L2 files call
// `candle_nn::VarBuilder::from_mmaped_safetensors` or `rusqlite::Connection::load_extension`,
// and test modules call `unsafe { std::env::set_var/remove_var }`; each site
// carries an explicit `// SAFETY:` comment and scoped `#[allow(unsafe_code)]`.
#![deny(unsafe_code)]
// Match root `src/lib.rs` and `crates/ai-memory-security/src/lib.rs` while L2
// modules carry pre-existing pedantic/all backlog; the later attribute
// re-denies `clippy::disallowed_methods` (#10176).
#![allow(clippy::pedantic, clippy::all)]
#![deny(clippy::disallowed_methods)]

// Shared L0 constants re-exported for L2 modules.
pub use ai_memory_core::{
    DEFAULT_NAMESPACE, DEFAULT_REFLECTION_MAX_DEPTH_CAP, INBOX_NAMESPACE_PREFIX,
    LEGACY_INBOX_NAMESPACE_PREFIX, SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_WEEK,
};

// Shared HTTP constants used by L2 LLM clients.
pub const HEADER_CONTENT_TYPE: &str = "content-type";
pub const MIME_JSON: &str = "application/json";

// Re-export L0 modules under `crate::` so moved L2 modules keep short paths.
pub use ai_memory_core::models;
#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_core::models::workspace_paths;
pub use ai_memory_core::url_display;
pub use ai_memory_core::validate;

// Re-export L1 modules under `crate::` so moved L2 modules keep short paths.
pub use ai_memory_security::config;
pub use ai_memory_security::egress;
pub use ai_memory_security::governance;
pub use ai_memory_security::identity;
pub use ai_memory_security::metrics;
pub use ai_memory_security::role_grounding;
pub use ai_memory_security::runtime_context;
#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_security::test_support;

pub mod embeddings;
pub mod hnsw;
pub mod inference;
pub mod llm;
pub mod llm_cli_wrap;
pub mod reranker;
#[cfg(feature = "vectorlite")]
pub mod vectorlite;
