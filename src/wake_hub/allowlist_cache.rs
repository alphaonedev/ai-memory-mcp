// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Derived allowlist schema, binding authority, and file-backed cache for `wake_hub`.
//!
//! Leaf submodule extracted from `src/wake_hub/delegation_verifier.rs` so
//! [`crate::identity::hub_cache`], [`super::allowlist_reload`], and
//! [`super::delegation_verifier`] form a strictly acyclic dependency DAG.
//! All public items remain re-exported from `crate::wake_hub::delegation_verifier`.

use std::collections::HashMap;

use ed25519_dalek::VerifyingKey;

use crate::identity::hub_delegation::check_binding_order;

use super::identity::DenyReason;
use super::limits::{
    MAX_CACHE_AGE_SECS, MAX_ID_BYTES, MAX_READABLE_PREFIX_BYTES, MAX_READABLE_PREFIXES,
};

/// How an agent's enrolled key came to be bound.
///
/// Mirrors #3464's `bind_authority` vocabulary. `LegacyUnproven` has no Rust
/// enum variant on that side — it exists only as a SQL literal for bindings
/// made before proof of possession was required — so it is represented here
/// explicitly rather than being silently folded into "some other string".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootBindAuthority {
    /// Bound by answering a possession challenge (#3464).
    PossessionProof,
    /// Bound by a verified lineage succession (#3464).
    LineageSuccession,
    /// Bound by verified guardian recovery (#3464).
    GuardianRecovery,
    /// v1.0.0 #3469 — the HOST DAEMON's own enrolled key, bound to the
    /// reserved `wake-hub-producer` principal by an operator running
    /// `ai-memory identity hub-cache --daemon-producer` ON that host.
    ///
    /// Deliberately NOT one of the proven authorities, and
    /// [`Self::may_delegate`] is `false` for it: no possession challenge was
    /// answered and no v97 ledger row backs it, so claiming
    /// `possession_proof` would be a lie about the durable identity root. What
    /// it actually attests is narrower and honest — the operator of this host,
    /// with read access to its owner-only key directory, asserted that this
    /// host's daemon key may wake agents on this hub.
    ///
    /// That is enough for exactly ONE principal and no other, which is what
    /// [`Self::may_delegate_for`] enforces: the name is reserved
    /// ([`crate::validate::RESERVED_AGENT_IDS`]) so no wire caller can claim
    /// it, it owns no memories and no namespace, and the only authority it
    /// carries is "may deliver a content-free wake hint addressed to an
    /// agent's own inbox".
    DaemonKeyDir,
    /// Bound before #3464 required proof. MUST NOT mint a delegation.
    LegacyUnproven,
    /// An authority string this build does not recognise. Treated as unproven:
    /// an unknown provenance is not a proven one.
    Unrecognised,
}

impl RootBindAuthority {
    /// Parse #3464's `bind_authority` column value.
    #[must_use]
    pub fn from_column(value: &str) -> Self {
        use crate::identity::pubkey_bind::BindAuthority;
        if value == BindAuthority::PossessionProof.as_str() {
            Self::PossessionProof
        } else if value == BindAuthority::LineageSuccession.as_str() {
            Self::LineageSuccession
        } else if value == BindAuthority::GuardianRecovery.as_str() {
            Self::GuardianRecovery
        } else if value == DAEMON_KEY_DIR_AUTHORITY {
            Self::DaemonKeyDir
        } else if value == LEGACY_UNPROVEN_AUTHORITY {
            Self::LegacyUnproven
        } else {
            Self::Unrecognised
        }
    }

    /// May a root bound this way mint a hub delegation?
    ///
    /// Fail-closed: only recognized PROVEN authorities may. Anything else — a
    /// legacy binding, or a string a future schema introduces that this build
    /// has never heard of — is refused.
    #[must_use]
    pub const fn may_delegate(self) -> bool {
        matches!(
            self,
            Self::PossessionProof | Self::LineageSuccession | Self::GuardianRecovery
        )
    }

    /// May a root bound this way mint a delegation FOR `principal`?
    ///
    /// The principal-aware gate. [`Self::may_delegate`] answers the general
    /// question and stays `false` for [`Self::DaemonKeyDir`]; this one adds the
    /// single narrow carve-out #3469 needs — a host daemon key bound from the
    /// key directory may speak for the reserved `wake-hub-producer` name and
    /// for NOTHING else. Ordering matters: the carve-out is reached only after
    /// the general answer is `false`, so it can widen nothing that was already
    /// refused for another reason.
    #[must_use]
    pub fn may_delegate_for(self, principal: &str) -> bool {
        if self.may_delegate() {
            return true;
        }
        matches!(self, Self::DaemonKeyDir)
            && principal == crate::identity::sentinels::WAKE_HUB_PRODUCER
    }
}

/// The `bind_authority` column/field value for [`RootBindAuthority::DaemonKeyDir`].
///
/// A build that has never heard of it maps the string to
/// [`RootBindAuthority::Unrecognised`], which cannot delegate — so an older hub
/// reading a newer snapshot fails CLOSED rather than admitting a binding it
/// does not understand.
pub const DAEMON_KEY_DIR_AUTHORITY: &str = "daemon_key_dir";

/// The `bind_authority` value for [`RootBindAuthority::LegacyUnproven`] — and
/// the value an entry that OMITS the field is read as (#3464: an unstated
/// provenance is not a proven one). Named once (pm-v3.1 ratchet).
pub const LEGACY_UNPROVEN_AUTHORITY: &str = "legacy_unproven";

/// An agent's enrolled root key, with the provenance of its binding.
#[derive(Debug, Clone)]
pub struct EnrolledRoot {
    /// The enrolled public key.
    pub pubkey: VerifyingKey,
    /// How that binding was authorised.
    pub authority: RootBindAuthority,
}

/// Resolves the enrolled root key for an agent id.
///
/// A trait so the hub's derived cache and (once #3464 lands) a store-backed
/// resolver are the same seam, and so a test can supply a fixture without a
/// database.
pub trait RootKeyResolver: Send + Sync + 'static {
    /// Resolve `agent_id`'s enrolled root key.
    ///
    /// # Errors
    ///
    /// [`DenyReason::UnknownAgent`] when the agent is not in the allowlist.
    /// Implementations MUST NOT return a key on a lookup fault — a fault is a
    /// refusal, never a default.
    fn resolve(&self, agent_id: &str) -> Result<EnrolledRoot, DenyReason>;

    /// Resolve root and revocation from one snapshot.
    ///
    /// # Errors
    /// Refuses any root or revocation lookup failure.
    fn resolve_delegate(
        &self,
        agent_id: &str,
        key: &[u8; 32],
        issued: &str,
    ) -> Result<EnrolledRoot, DenyReason> {
        let root = self.resolve(agent_id)?;
        self.check_delegate(agent_id, key, issued)?;
        Ok(root)
    }

    /// Check the delegated key against the current public revocation snapshot.
    ///
    /// # Errors
    /// Refuses a revoked key or a failed lookup.
    fn check_delegate(
        &self,
        _agent_id: &str,
        _key: &[u8; 32],
        _issued: &str,
    ) -> Result<(), DenyReason> {
        Ok(())
    }

    /// v1.0.0 #3505 — the #1921 read PREFIXES the CURRENT snapshot proves
    /// `agent_id` holds. A namespace is admitted when the store's own subtree
    /// containment test places it inside one of them.
    ///
    /// The default is the EMPTY set, which means own-inbox only. A resolver
    /// that cannot answer therefore narrows rather than widens — an
    /// implementation that forgets to override this can only refuse topics it
    /// should have admitted, never admit one it should have refused.
    ///
    /// # Errors
    /// Refuses a lookup fault. A fault is a refusal, never a default set.
    fn readable_prefixes(&self, _agent_id: &str) -> Result<Vec<String>, DenyReason> {
        Ok(Vec::new())
    }
}

/// The hub's derived allowlist cache: agent id -> enrolled root key.
///
/// A CACHE, not a registry. ai-memory remains the source of truth; this is
/// refreshed out of band and holds only public material.
#[derive(Debug, Default)]
pub struct AllowlistCache {
    roots: HashMap<String, EnrolledRoot>,
    entries: HashMap<String, AllowlistEntry>,
}

impl AllowlistCache {
    /// An empty cache. Admits nobody.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or replace) an agent's enrolled root.
    pub fn insert(&mut self, agent_id: &str, root: EnrolledRoot) -> &mut Self {
        self.roots.insert(agent_id.to_owned(), root);
        self
    }

    /// Insert (or replace) an agent's full snapshot row — the binding stamp,
    /// the revoked delegated keys and the proven read prefixes.
    ///
    /// The ONE place `entries` is populated, so the row a decision is made
    /// against always came through the same door as the root key beside it
    /// ([`Self::from_file_parts`] is its production caller).
    pub(crate) fn insert_entry(&mut self, entry: AllowlistEntry) -> &mut Self {
        self.entries.insert(entry.agent_id.clone(), entry);
        self
    }

    /// Number of agents in the cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Is the cache empty?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

impl RootKeyResolver for AllowlistCache {
    fn resolve(&self, agent_id: &str) -> Result<EnrolledRoot, DenyReason> {
        self.roots
            .get(agent_id)
            .cloned()
            .ok_or(DenyReason::UnknownAgent)
    }

    fn check_delegate(
        &self,
        agent_id: &str,
        key: &[u8; 32],
        issued: &str,
    ) -> Result<(), DenyReason> {
        use base64::Engine as _;
        let Some(entry) = self.entries.get(agent_id) else {
            return Ok(());
        };
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
        // v1.0.0 #3540 — the ordering check runs at the precision the
        // delegation's stamp carries (whole seconds), through the ONE
        // definition that owns that contract. Comparing the second-floored
        // `not_before` against a sub-second `bound_at` directly refused every
        // delegation minted in the same second as its binding, which is what
        // the shipped ceremony produces.
        check_binding_order(issued, &entry.bound_at).map_err(|_| DenyReason::DelegationInvalid)?;
        if entry.revoked_keys.contains(&key) {
            return Err(DenyReason::DelegationInvalid);
        }
        Ok(())
    }

    fn readable_prefixes(&self, agent_id: &str) -> Result<Vec<String>, DenyReason> {
        // An agent with no snapshot row has proved no namespace read scope, so
        // the answer is the empty set — own-inbox only, the narrowest posture.
        Ok(self
            .entries
            .get(agent_id)
            .map(|entry| entry.readable_prefixes.clone())
            .unwrap_or_default())
    }
}

// ---------------------------------------------------------------------------
// Derived allowlist cache, on disk
// ---------------------------------------------------------------------------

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
    /// Bounded by [`MAX_READABLE_PREFIXES`]; a snapshot that
    /// exceeds it is REFUSED whole (the exporter can never produce one, so an
    /// oversize set is evidence the file is not what it claims to be).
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

/// v1.0.0 #3505 — bound and sanity-check one entry's proven-read prefixes at
/// LOAD.
///
/// The hub refuses the WHOLE snapshot rather than dropping the offending
/// prefixes: a snapshot the exporter could not have produced is evidence
/// something else is wrong with it, and silently serving the rest would make
/// which namespaces an agent may subscribe to depend on what a partial parse
/// happened to keep.
///
/// # Errors
/// Refuses an oversize set, an empty or over-long prefix, one carrying a
/// control character, and a substrate prefix (#3348 — the own-inbox proof is
/// the verifier's own unconditional arm and is never carried here).
fn check_readable_prefixes(entry: &AllowlistEntry) -> anyhow::Result<()> {
    use anyhow::bail;
    if entry.readable_prefixes.len() > MAX_READABLE_PREFIXES {
        bail!(
            "wake-hub: agent {} carries {} readable prefixes; the ceiling is {}",
            entry.agent_id,
            entry.readable_prefixes.len(),
            MAX_READABLE_PREFIXES
        );
    }
    for prefix in &entry.readable_prefixes {
        if prefix.is_empty() || prefix.len() > MAX_READABLE_PREFIX_BYTES {
            bail!(
                "wake-hub: agent {} carries a readable prefix outside 1..={} bytes",
                entry.agent_id,
                MAX_READABLE_PREFIX_BYTES
            );
        }
        if prefix.chars().any(char::is_control) {
            bail!(
                "wake-hub: agent {} carries a readable prefix with a control character",
                entry.agent_id
            );
        }
        // A substrate PREFIX would place every substrate namespace under it,
        // handing over `#_inbox/<someone-else>` wholesale. The own-inbox proof
        // is the verifier's own unconditional arm and is never carried here.
        if crate::visibility::is_substrate_namespace(prefix) {
            bail!(
                "wake-hub: agent {} carries the SUBSTRATE prefix {prefix}; substrate rows \
                 are reachable only by naming them, and the own-inbox proof is the verifier's \
                 own arm",
                entry.agent_id
            );
        }
    }
    Ok(())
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
///   reachable WITHOUT a bump: [`AllowlistCache::read_checked`] refuses any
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

/// Byte ceiling of an allowlist snapshot. One definition shared by the hub's
/// reader and the privileged publisher (#3971), so the publisher can never
/// hand over a file the hub would refuse for its size.
pub(crate) const MAX_ALLOWLIST_BYTES: u64 = 1_048_576;

impl AllowlistCache {
    /// Load a derived allowlist from disk.
    ///
    /// # Errors
    ///
    /// Refuses a file that is group- or other-readable (it names every agent
    /// permitted to join, so it is not public), an unknown format version, a
    /// malformed entry, or a duplicate agent id — a duplicate would make which
    /// key wins depend on map iteration order, and "which key is trusted" must
    /// never be order-dependent.
    ///
    /// # Panics
    ///
    /// Never.
    pub fn load_from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let file = Self::read_file(path)?;
        Self::from_file(file)
    }

    /// Read a cache through one permission-checked descriptor, including expired
    /// snapshots so the exporter can audit removals when refreshing them.
    ///
    /// # Errors
    /// Refuses unsafe files, malformed JSON and unsupported versions.
    pub fn read_file(path: &std::path::Path) -> anyhow::Result<AllowlistFile> {
        let (file, _meta) = Self::open_checked(path)?;
        Self::read_checked(file, path)
    }

    /// Open the snapshot and re-prove, through the descriptor that will be
    /// read, that it is a regular file owned by this uid at EXACTLY mode 0600
    /// and reached without traversing a symlink.
    ///
    /// Split out of [`Self::read_file`] for #3504 so the reuse path in
    /// [`super::allowlist_reload`] runs this gate on every single call while
    /// only re-parsing when the file actually changed: a snapshot whose mode is
    /// widened, whose owner changes, or which is swapped for a symlink is
    /// refused IMMEDIATELY, never served from a still-fresh parse. The
    /// [`std::fs::Metadata`] handed back is the one read from that same
    /// descriptor, so the identity a caller keys reuse on and the permissions
    /// it checked describe the same inode — there is no second `stat` for a
    /// replacement to slip between.
    ///
    /// # Errors
    /// Refuses an unopenable, non-regular, foreign-owned or non-0600 file.
    pub(crate) fn open_checked(
        path: &std::path::Path,
    ) -> anyhow::Result<(std::fs::File, std::fs::Metadata)> {
        use anyhow::{Context, bail};
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .with_context(|| format!("wake-hub: cannot open allowlist {}", path.display()))?;
        let meta = file.metadata()?;
        let mode = meta.permissions().mode() & 0o7777;
        // SAFETY: geteuid has no arguments or memory effects and cannot fail.
        let uid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != uid || mode != 0o600 {
            bail!(
                "wake-hub: allowlist {} must be an owner-only (0600) regular file owned by this uid",
                path.display()
            );
        }
        Ok((file, meta))
    }

    /// Read and decode a snapshot from an ALREADY permission-checked
    /// descriptor returned by [`Self::open_checked`].
    ///
    /// # Errors
    /// Refuses an over-long, malformed or wrong-version snapshot.
    pub(crate) fn read_checked(
        file: std::fs::File,
        path: &std::path::Path,
    ) -> anyhow::Result<AllowlistFile> {
        use anyhow::{Context, bail};
        use std::io::Read as _;

        let mut raw = String::new();
        file.take(MAX_ALLOWLIST_BYTES + 1)
            .read_to_string(&mut raw)?;
        if u64::try_from(raw.len())? > MAX_ALLOWLIST_BYTES {
            bail!("wake-hub: allowlist exceeds the byte limit");
        }
        let file: AllowlistFile = serde_json::from_str(&raw)
            .with_context(|| format!("wake-hub: allowlist {} is malformed", path.display()))?;
        if file.version != ALLOWLIST_FILE_VERSION {
            bail!(
                "wake-hub: allowlist {} is format version {}, this build reads {}",
                path.display(),
                file.version,
                ALLOWLIST_FILE_VERSION
            );
        }
        Ok(file)
    }

    fn from_file(file: AllowlistFile) -> anyhow::Result<Self> {
        Self::from_file_parts(file).map(|(cache, _refreshed_at)| cache)
    }

    /// The snapshot's own `refreshed_at`, checked against `now`.
    ///
    /// Extracted for #3504 so the age gate is ONE definition run on every
    /// identity check — including a call served from a still-fresh parse.
    /// Reusing a parse must never extend the life of an expired snapshot.
    ///
    /// # Errors
    /// Refuses a snapshot older than [`MAX_CACHE_AGE_SECS`], and a future-dated
    /// one (a clock that ran backwards is not evidence of freshness).
    pub(crate) fn check_snapshot_age(
        refreshed: chrono::DateTime<chrono::FixedOffset>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<()> {
        let age = now.signed_duration_since(refreshed);
        if age < chrono::Duration::zero() || age >= chrono::Duration::seconds(MAX_CACHE_AGE_SECS) {
            anyhow::bail!("wake-hub: identity cache is expired or future-dated");
        }
        Ok(())
    }

    /// [`Self::from_file`], also handing back the snapshot's `refreshed_at` so
    /// a caller reusing the parse can re-run [`Self::check_snapshot_age`]
    /// against it on every later call (#3504).
    ///
    /// # Errors
    /// Every refusal [`Self::from_file`] makes.
    pub(crate) fn from_file_parts(
        file: AllowlistFile,
    ) -> anyhow::Result<(Self, chrono::DateTime<chrono::FixedOffset>)> {
        use anyhow::{Context as _, bail};
        let refreshed = chrono::DateTime::parse_from_rfc3339(
            file.refreshed_at
                .as_deref()
                .context("missing cache refresh time")?,
        )?;
        Self::check_snapshot_age(refreshed, chrono::Utc::now())?;
        let mut cache = Self::new();
        for entry in file.agents {
            if entry.agent_id.is_empty() || entry.agent_id.len() > MAX_ID_BYTES {
                bail!("wake-hub: malformed allowlist agent id");
            }
            if cache.roots.contains_key(&entry.agent_id) {
                bail!(
                    "wake-hub: allowlist {} lists agent {} twice; which key is trusted must \
                     never depend on iteration order",
                    "snapshot",
                    entry.agent_id
                );
            }
            let pubkey = crate::identity::keypair::decode_public_base64(&entry.pubkey_b64)
                .with_context(|| {
                    format!(
                        "wake-hub: allowlist {} has an unreadable key for agent {}",
                        "snapshot", entry.agent_id
                    )
                })?;
            if chrono::DateTime::parse_from_rfc3339(&entry.bound_at)? > refreshed {
                bail!("wake-hub: root was bound after the cache snapshot");
            }
            check_readable_prefixes(&entry)?;
            cache.insert_entry(entry.clone());
            cache.insert(
                &entry.agent_id,
                EnrolledRoot {
                    pubkey,
                    authority: RootBindAuthority::from_column(&entry.bind_authority),
                },
            );
        }
        Ok((cache, refreshed))
    }
}
