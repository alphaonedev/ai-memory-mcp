// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 identity, crypto, encryption, governance, config, posture, secret
//! screening, signed events, audit, logging, metrics, and cost for `ai-memory`
//! (#10749 Phase 3C Wave 2).

#![recursion_limit = "512"]
// Deny new `unsafe` across the crate. Ten audited PROD L1 files contain
// POSIX/macOS `libc` syscalls or `rusqlite::Context::get_connection()`, and
// unit-test modules call `unsafe { std::env::set_var/remove_var }` /
// `libc::mkfifo`; each carries an explicit `// SAFETY:` comment and scoped
// `#[allow(unsafe_code)]`.
#![deny(unsafe_code)]
// Match root `src/lib.rs` while L1 modules carry pre-existing pedantic/all
// backlog; the later attribute re-denies `clippy::disallowed_methods` (#10176).
#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]
// #10830 (`ARCH-06`) — narrow legacy allowances replacing blanket `clippy::all`.
#![allow(
    clippy::doc_lazy_continuation,
    clippy::large_enum_variant,
    clippy::result_large_err,
    clippy::should_implement_trait,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

// Shared L0 constants re-exported for L1 modules.
pub use ai_memory_core::{
    DEFAULT_NAMESPACE, DEFAULT_REFLECTION_MAX_DEPTH_CAP, INBOX_NAMESPACE_PREFIX,
    LEGACY_INBOX_NAMESPACE_PREFIX, META_KEY_AGENT_ID, META_KEY_CONSOLIDATED_FROM_AGENTS,
    META_KEY_GOVERNANCE, META_KEY_RECIPIENT_AGENT_ID, META_KEY_SCOPE, META_KEY_TARGET_AGENT_ID,
    OP_CLEAR_NAMESPACE_STANDARD, OP_SET_NAMESPACE_STANDARD, SECS_PER_DAY, SECS_PER_HOUR,
    SECS_PER_WEEK,
};

// Re-export L0 modules under `crate::` so moved L1 modules keep short paths.
pub use ai_memory_core::build_features;
pub use ai_memory_core::claim;
pub use ai_memory_core::color;
pub use ai_memory_core::content_patch;
pub use ai_memory_core::durability;
pub use ai_memory_core::errors;
pub use ai_memory_core::harness;
pub use ai_memory_core::kg;
pub use ai_memory_core::log_paths;
pub mod models {
    pub use ai_memory_core::models::*;
    pub mod fs_durability;
    pub mod snapshot_durability;
}
#[cfg(any(test, feature = "test-support"))]
pub(crate) use ai_memory_core::models::workspace_paths;
pub use ai_memory_core::notify_dedup;
pub use ai_memory_core::parsing;
pub use ai_memory_core::partition;
pub use ai_memory_core::profile;
pub use ai_memory_core::replication;
pub use ai_memory_core::retention;
pub use ai_memory_core::sizes;
pub use ai_memory_core::stop_signal;
pub use ai_memory_core::toon;
pub mod url_display;
pub use ai_memory_core::validate;
pub use ai_memory_core::visibility;
pub use ai_memory_core::write_receipt;
pub use ai_memory_core::yaml_frontmatter;

// Re-export `zeroize` so downstream storage crates can zeroize local secret
// buffers without adding duplicate Cargo dependencies (#10830 STD1-P1-5).
pub use zeroize;

// Shared L1 leaf constants re-exported at the root of `ai_memory`.
pub const HEADER_AGENT_ID: &str = "x-agent-id";
pub const REDACTED_PLACEHOLDER: &str = "<redacted>";
pub const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(any(test, feature = "test-support"))]
pub(crate) use ai_memory_test_support::tmp_retain as test_tmp_retain;
#[cfg(any(test, feature = "test-support"))]
#[allow(dead_code, unused_imports, unsafe_code)]
pub mod test_support;

pub mod agent_key_file;
pub mod approvals;
pub mod audit;
pub mod config;
pub mod config_redact;
pub mod coordination_audit;
pub mod coordination_guard;
pub mod cost;
pub mod effective_policy;
pub mod egress;
pub mod encryption;
pub mod enterprise_federation_posture;
pub mod export_paging;
pub mod export_scope;
pub mod export_sealed;
pub mod export_taxonomy;
pub mod governance;
pub use governance as permissions;
pub mod identity;
pub mod keys;
pub mod logging;
pub mod loopback_key_bootstrap;
pub mod metrics;
pub mod mtls_agent_binding;
pub mod ns_standard_ancestor;
pub mod quotas;
pub mod revisions;
pub mod role_grounding;
pub mod runtime_context;
pub mod secret_screen;
pub mod security_profile;
pub mod sequencer;
pub mod signed_events;
pub mod spawn_audit;
pub mod store_url;
pub mod store_url_writer;
pub mod swarm_guard;
pub mod tls;
pub mod tls_bootstrap;
pub mod transit_encryption;
pub mod trust;
