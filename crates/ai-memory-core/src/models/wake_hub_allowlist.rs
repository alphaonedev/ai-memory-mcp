// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 allowlist snapshot DTOs and constants shared between
//! `crate::identity::hub_cache` (L1) and `crate::wake_hub` (L4).
//!
//! Contains ONLY passive data structs and format/provenance constants; all
//! verification and `RootBindAuthority` logic remains in
//! `crate::wake_hub::allowlist_cache` (#3578 boundary preserved verbatim).

/// The `bind_authority` column/field value for
/// `crate::wake_hub::allowlist_cache::RootBindAuthority::DaemonKeyDir`.
///
/// A build that has never heard of it maps the string to
/// `RootBindAuthority::Unrecognised`, which cannot delegate — so an older hub
/// reading a newer snapshot fails CLOSED rather than admitting a binding it
/// does not understand.
pub const DAEMON_KEY_DIR_AUTHORITY: &str = "daemon_key_dir";

/// The `bind_authority` value for
/// `crate::wake_hub::allowlist_cache::RootBindAuthority::LegacyUnproven` — and
/// the value an entry that OMITS the field is read as (#3464: an unstated
/// provenance is not a proven one). Named once (pm-v3.1 ratchet).
pub const LEGACY_UNPROVEN_AUTHORITY: &str = "legacy_unproven";

/// Format version this build reads.
///
/// # Why #3505 did NOT bump this
///
/// [`AllowlistEntry::readable_prefixes`] is an ADDITIVE field with a
/// `#[serde(default)]` empty value, and both mismatch directions already fail
/// in the required direction without a bump:
///
/// * A **newer hub reading an OLDER snapshot** defaults the set to EMPTY,
///   which is own-inbox-only — the pre-#3505 posture, never "everything".
///   That is exactly the behaviour the issue asks for, and it is only
///   reachable WITHOUT a bump: `AllowlistCache::read_checked` refuses any
///   version that is not equal to this constant, so bumping would make a
///   newer hub refuse every older snapshot outright and turn an
///   exporter-lags-hub upgrade order into a total outage.
/// * An **older hub reading a NEWER snapshot** fails CLOSED already:
///   [`AllowlistEntry`] carries `#[serde(deny_unknown_fields)]`, so a build
///   that has never heard of the field refuses the file whole rather than
///   part-honouring a grant it does not understand.
///
/// The version is therefore reserved for a change that alters the meaning of
/// an EXISTING field, which this is not.
pub const ALLOWLIST_FILE_VERSION: u32 = 2;

/// Maximum age of a public identity snapshot; refresh before this expires.
pub const MAX_CACHE_AGE_SECS: i64 = 60;

/// One agent's row in the derived allowlist file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    /// The enrolled agent id.
    pub agent_id: String,
    /// Its enrolled public key, URL-safe base64 (no padding).
    pub pubkey_b64: String,
    /// #3464's `bind_authority` for that binding. An entry that omits it is
    /// treated as `legacy_unproven` — an unstated provenance is not a proven
    /// one, so it cannot delegate.
    #[serde(default = "legacy_unproven")]
    pub bind_authority: String,
    /// Start of the current open v97 key version.
    pub bound_at: String,
    /// Revoked delegated key ids, derived from durable revocation records.
    #[serde(default)]
    pub revoked_keys: Vec<String>,
    /// v1.0.0 [#3505](https://github.com/alphaonedev/ai-memory-mcp/issues/3505)
    /// — the read PREFIXES the exporter PROVED this agent holds: the store's
    /// own #1921 `team` / `unit` / `org` ancestors of the agent's id
    /// ([`crate::visibility::namespace_read_scope_prefixes`]).
    ///
    /// Entries are PREFIXES, not exact namespaces. The hub admits `#<ns>` when
    /// [`crate::visibility::namespace_subtree_contains`] — the store's own
    /// containment test — places `<ns>` inside one of them AND `<ns>` is not a
    /// #3348 substrate namespace. Carrying prefixes rather than an expanded
    /// list is what keeps the snapshot O(1) in the agent's id instead of
    /// O(corpus): an expanded list would grow without bound as namespaces are
    /// created, and refusing an oversize export would publish NOTHING, which
    /// after the snapshot TTL makes the hub refuse every hello.
    ///
    /// Bounded by `MAX_READABLE_PREFIXES`; a snapshot that exceeds it is
    /// REFUSED whole (the exporter can never produce one, so an oversize set
    /// is evidence the file is not what it claims to be).
    ///
    /// An entry that OMITS the field defaults to EMPTY, which means
    /// own-inbox-only — the pre-#3505 posture. That default is the whole
    /// forward-compatibility story: a newer hub reading an older snapshot
    /// narrows to what the older exporter could prove, and never widens to
    /// "everything".
    #[serde(default)]
    pub readable_prefixes: Vec<String>,
}

fn legacy_unproven() -> String {
    LEGACY_UNPROVEN_AUTHORITY.to_string()
}

/// The derived allowlist file the hub loads.
///
/// A CACHE of public material, refreshed out of band from ai-memory. It is not
/// a second registry: nothing here grants anything the durable identity root
/// did not already grant.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistFile {
    /// Format version. An unknown version is refused, never best-effort read.
    pub version: u32,
    /// When the cache was derived, RFC3339. Required for live admission.
    #[serde(default)]
    pub refreshed_at: Option<String>,
    /// The enrolled agents.
    pub agents: Vec<AllowlistEntry>,
}
