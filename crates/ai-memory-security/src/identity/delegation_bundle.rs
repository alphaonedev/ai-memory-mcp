// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 DTO and default path for the `a2a-hub/join/v1` delegation bundle
//! (#3468), lifted from `src/cli/identity_delegate.rs` so `wake_client` (L4)
//! depends downward on `identity` (L1) instead of upward on `cli` (L5).
//!
//! `src/cli/identity_delegate.rs` retains `pub use` shims for backward
//! compatibility.

use std::path::{Path, PathBuf};

/// Format version of the bundle this writes.
pub const DELEGATION_BUNDLE_VERSION: u32 = 1;

/// Default delegation lifetime when `--ttl-secs` is omitted (1 hour).
pub const DEFAULT_DELEGATION_TTL_SECS: i64 = 3_600;

/// The on-disk bundle a wake-listener consumes.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationBundle {
    /// Bundle format version.
    pub version: u32,
    /// The enrolled agent this delegation speaks for.
    pub agent_id: String,
    /// The hub it is valid at.
    pub hub_id: String,
    /// The delegation certificate, wire-encoded, URL-safe base64.
    pub delegation_b64: String,
    /// The DELEGATED private key seed, URL-safe base64. Never the enrolled key.
    pub delegate_private_b64: String,
    /// RFC3339 window start, inclusive.
    pub not_before: String,
    /// RFC3339 window end, exclusive.
    pub not_after: String,
}

/// Where a bundle lands when `--out` is omitted.
#[must_use]
pub fn default_bundle_path(key_dir: &Path, agent_id: &str) -> PathBuf {
    key_dir.join(format!("{agent_id}.a2a-hub.json"))
}
