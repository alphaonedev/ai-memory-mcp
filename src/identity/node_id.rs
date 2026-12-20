// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 local federation node identity resolution, lifted from
//! `src/federation/identity/resolver.rs` so `storage` (L3) depends downward on
//! `identity` (L1) instead of upward on `federation` (L4).
//!
//! `src/federation/identity/resolver.rs` retains `pub use` compat shims.

use std::ffi::OsStr;

/// Environment variable that overrides the federation identity. Highest
/// precedence. Part of the `AI_MEMORY_FED_*` family (cf.
/// [`crate::federation::signing::REQUIRE_SIG_ENV`]).
pub const FED_IDENTITY_ENV: &str = "AI_MEMORY_FED_IDENTITY";

/// Prefix applied to the OS hostname when synthesising the default
/// identity. Preserves the historical `host:<hostname>` wire form so a
/// node that has not opted into explicit identity keeps the exact
/// identity it presented before this module existed.
pub const HOSTNAME_IDENTITY_PREFIX: &str = "host:";

/// Deterministic stand-in when the OS hostname cannot be read or is
/// empty (degenerate environments — e.g. a minimal container with no UTS
/// hostname). Keeps the daemon bootable with a stable identity rather
/// than emitting a bare `host:` that no peer can attribute.
pub const UNKNOWN_HOSTNAME_FALLBACK: &str = "unknown-host";

/// Resolve the federation identity using a fixed precedence:
///
/// 1. The [`FED_IDENTITY_ENV`] environment variable (non-empty after trim).
/// 2. `configured` — an operator-supplied identity (config file / the
///    declarative inventory introduced in a later phase).
/// 3. `host:<hostname>` — the historical default (behaviour-preserving).
///
/// Blank / whitespace-only candidates at a higher precedence are skipped
/// so an accidentally-empty override can never collapse the identity to
/// an empty string.
#[must_use]
pub fn resolve_federation_identity(configured: Option<&str>) -> String {
    if let Some(id) = env_identity() {
        return id;
    }
    if let Some(id) = non_empty(configured) {
        return id.to_string();
    }
    default_hostname_identity()
}

/// #1757 / #1719 item 2b — process-cached LOCAL node identity for the
/// per-memory vector clock. Resolved once via
/// [`resolve_federation_identity`] (env [`FED_IDENTITY_ENV`] → host) so
/// the hot local-insert write path pays no repeated env read. This is the
/// node's own component key in [`crate::models::stamp_version_vector`];
/// it mirrors the sync-state vector-clock node identity.
#[must_use]
pub fn local_node_identity() -> &'static str {
    static NODE_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NODE_ID.get_or_init(|| resolve_federation_identity(None))
}

/// The historical default identity: `host:<hostname>`. Exposed so other
/// call sites (and tests) can assert behaviour-preservation against the
/// pre-resolver bootstrap expression.
#[must_use]
pub fn default_hostname_identity() -> String {
    let raw = gethostname::gethostname();
    format!("{HOSTNAME_IDENTITY_PREFIX}{}", hostname_component(&raw))
}

/// Read + sanitise the [`FED_IDENTITY_ENV`] override.
fn env_identity() -> Option<String> {
    let raw = std::env::var(FED_IDENTITY_ENV).ok()?;
    non_empty(Some(&raw)).map(str::to_string)
}

/// Render an OS hostname into the identity component, falling back to
/// [`UNKNOWN_HOSTNAME_FALLBACK`] when it is empty/whitespace.
pub(crate) fn hostname_component(host: &OsStr) -> String {
    let lossy = host.to_string_lossy();
    match non_empty(Some(&lossy)) {
        Some(name) => name.to_string(),
        None => UNKNOWN_HOSTNAME_FALLBACK.to_string(),
    }
}

/// `Some(trimmed)` when `s` is present and non-blank, else `None`.
fn non_empty(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|t| !t.is_empty())
}
