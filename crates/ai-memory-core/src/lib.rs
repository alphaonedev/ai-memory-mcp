// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 pure domain models, DTOs, errors, validation, visibility, profiles,
//! receipts, and leaf utilities for `ai-memory` (#10749 Phase 3C Wave 1).

#![forbid(unsafe_code)]
// Match root `src/lib.rs` while L0 modules carry pre-existing pedantic/all
// backlog; the later attribute re-denies `clippy::disallowed_methods` (#10176).
#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]
// #10830 (`ARCH-06`) — narrow legacy allowances replacing blanket `clippy::all`.
#![allow(clippy::doc_lazy_continuation, clippy::should_implement_trait)]
#![cfg_attr(
    test,
    allow(
        clippy::assertions_on_constants,
        clippy::field_reassign_with_default,
        clippy::items_after_test_module,
        clippy::useless_borrows_in_formatting
    )
)]

// Shared L0 constants re-exported at the root of `ai_memory`.
pub const SECS_PER_HOUR: i64 = 3_600;
pub const SECS_PER_DAY: i64 = 86_400;
pub const SECS_PER_WEEK: i64 = 604_800;
pub const MILLIS_PER_SEC: u64 = 1_000;
pub const DEFAULT_REFLECTION_MAX_DEPTH_CAP: u32 = 3;
pub use crate::models::vocab::META_KEY_AGENT_ID;
pub const META_KEY_CONSOLIDATED_FROM_AGENTS: &str = "consolidated_from_agents";
pub const META_KEY_DERIVED_FROM: &str = "derived_from";
pub const META_KEY_SCOPE: &str = "scope";
pub const META_KEY_GOVERNANCE: &str = "governance";
pub const META_KEY_TARGET_AGENT_ID: &str = "target_agent_id";
pub const META_KEY_RECIPIENT_AGENT_ID: &str = "recipient_agent_id";
pub const DEFAULT_NAMESPACE: &str = "global";
pub const INBOX_NAMESPACE_PREFIX: &str = "_inbox/";
pub const LEGACY_INBOX_NAMESPACE_PREFIX: &str = "_messages/";
pub const INBOX_SUBJECT_META_KEY: &str = "subject";
pub const INBOX_TITLE_ID_CHARS: usize = 8;
pub const OP_CLEAR_NAMESPACE_STANDARD: &str = "clear_namespace_standard";
pub const OP_SET_NAMESPACE_STANDARD: &str = "set_namespace_standard";
pub const OP_KG_TIMELINE: &str = "kg_timeline";
pub const HEADER_AI_MEMORY_SIGNATURE: &str = "x-ai-memory-signature";
pub const HEADER_AI_MEMORY_TIMESTAMP: &str = "x-ai-memory-timestamp";
pub const AI_MEMORY_HOME_DIR_NAME: &str = ".ai-memory";
pub const ATTESTATION_TRACE_TARGET: &str = "federation::attestation";
pub const SQL_COUNT_EMBEDDED_MEMORIES: &str =
    "SELECT COUNT(*) FROM memories WHERE embedding IS NOT NULL";

/// Build the canonical inbox namespace for a target agent id (`_inbox/<target>`).
#[must_use]
pub fn inbox_namespace(target_agent: &str) -> String {
    format!("{INBOX_NAMESPACE_PREFIX}{target_agent}")
}

/// Canonical stored title of an inbox row: `<subject> [<id prefix>]` (#3639).
#[must_use]
pub fn inbox_stored_title(subject: &str, row_id: &str) -> String {
    let prefix: String = row_id.chars().take(INBOX_TITLE_ID_CHARS).collect();
    let budget = validate::MAX_TITLE_LEN.saturating_sub(INBOX_TITLE_ID_CHARS + 3);
    let head: String = subject.trim().chars().take(budget).collect();
    format!("{head} [{prefix}]")
}

pub mod build_features;
pub mod claim;
pub mod color;
pub mod content_patch;
pub mod durability;
pub mod errors;
pub mod harness;
pub mod kg;
pub mod log_paths;
pub mod models;
pub mod notify_dedup;
pub mod parsing;
pub mod partition;
pub mod profile;
pub mod replication;
pub mod retention;
pub mod sizes;
pub mod stop_signal;
pub mod toon;
pub mod trust_kernel;
pub mod url_display;
pub mod validate;
pub mod visibility;
pub mod write_receipt;
pub mod yaml_frontmatter;
