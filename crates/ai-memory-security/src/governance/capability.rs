// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! G10.1 (#1827) — stateless macaroon-style capability tokens.
//!
//! This module is the security-critical *primitive* behind the accepted
//! v0.9.0 G10.1 design (2×5 vote): an opt-in, stateless capability token
//! that acts as a pure `Deny`/`Pending`→`Allow` grant *wrapper* around the
//! untouched coarse ACL gate. It is deliberately additive — nothing here
//! changes when capabilities are disabled (the GA default).
//!
//! # Trust model (read this before touching [`verify`])
//!
//! A token is a **macaroon**: a first-party-caveat chain authenticated by an
//! HMAC-SHA256 tag. The daemon (issuer == verifier in the single-process
//! v0.9 deployment) holds, per issuer, a secret **`root_secret`**. That
//! secret is the **SOLE mint gate** — only a holder of `root_secret` can
//! produce a token whose tag chain verifies.
//!
//! The issuer's **Ed25519 signature** over the root block ([`RootBlock`]) is
//! **ATTRIBUTION ONLY**: it names *who* minted the root grant so audits can
//! attribute it, but it confers **no authority** and is NOT what gates the
//! mint. This split is why [`resolve_capability_issuer_pubkey`] is allowed to
//! be a closed allowlist and MUST NEVER consult the broad
//! `db::agent_pubkey` registry — an attacker who registers an agent key
//! learns nothing that lets them mint, because they still lack `root_secret`.
//!
//! # Attenuation-only
//!
//! [`attenuate`] appends a [`Caveat`] to the token's `ext_caveats` and folds
//! it into the HMAC chain **keyless** (it only needs the current tag, not
//! `root_secret`). Because the chain is append-only and each caveat is an
//! *additional* predicate that must independently hold at [`verify`] time, a
//! token can only ever **narrow**. Removing or reordering a caveat breaks the
//! recomputed tag ([`CapReject::BadChain`]). This is the load-bearing
//! non-escalation property: `verify` accepting a request implies that request
//! tuple is ⊆ every ancestor grant, clamped to the issuer ceiling.
//!
//! # Revocation
//!
//! Stateless — there is no online revocation store in G10.1. A token is
//! bounded by its mandatory [`Caveat::ExpiresAt`]; emergency revocation is
//! `root_secret` rotation (which invalidates every outstanding token minted
//! under the rotated secret). Co-signer, server-side persistence, and online
//! revocation are DEFERRED (EPIC §9, override 2026-07-01).

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use super::types::GOVERNANCE_TRACE_TARGET;

mod gate;
mod token;

#[cfg(test)]
mod tests_file;
#[cfg(test)]
mod tests_gate;
#[cfg(test)]
mod tests_token;

pub use gate::{
    AUDIT_KIND_GRANT, AUDIT_KIND_REJECT, EDGE_REJECT_REMEDY, GrantOutcome, HTTP_CAPABILITY_HEADER,
    apply_at_gate, apply_capability_grant, apply_capability_grant_gov, audit_grant_outcome,
    edge_reject_message, governed_action_name, parse_presented_token,
};
pub use token::{
    CapReject, CapRequest, CapabilityToken, Caveat, RootBlock, VerifiedGrant, attenuate,
    caveats_have_expiry, mint_with_secret, mint_with_secret_and_alg, verify,
    verify_with_min_mac_alg,
};

/// Wire/version of the token envelope. `verify` fails closed on anything else.
pub const CAPABILITY_VERSION: u16 = 1;

/// Base64url-no-pad envelope prefix (`cap1:<b64url>`).
pub const TOKEN_PREFIX: &str = "cap1:";

/// Conservative cap on the encoded token length accepted at the edge, so an
/// anonymous caller cannot hand us an unbounded CBOR blob to decode.
pub const MAX_TOKEN_B64_LEN: usize = 8 * 1024;

/// Environment-variable knob mirroring `AI_MEMORY_SECRET_SCREEN_MODE`: an
/// operator override for `[capabilities].enabled`. `on`/`off` (case
/// insensitive); anything else is ignored (config value stands).
pub const ENV_CAPABILITIES: &str = "AI_MEMORY_CAPABILITIES";

/// Compiled default for `[capabilities].enabled` — the R9 (#1960)
/// **default-ON** posture for v1.0.0 (was `false`, the GA-inert G10.1
/// posture, through v0.9.0).
///
/// # Why default-on is additive-only (adds ZERO new denials)
///
/// Turning the capability grant layer on by default does NOT tighten any
/// gate. The wiring is deliberately asymmetric:
///
/// - [`apply_at_gate`] short-circuits `token.is_none() || base == Allow`
///   **before** it ever consults `enabled`, so a caller that presents NO
///   capability token is byte-identical whether the layer is on or off.
/// - [`parse_presented_token`] only does extra work for a caller that
///   *actively presents* a token (an opt-in act); an invalid token is a
///   typed `Err(CapReject)` that REFUSES the request (fail-closed), while
///   an ABSENT token still yields `Ok(None)` and the bare ACL decides.
/// - The grant path ([`apply_capability_grant`]) only ever flips an `Ask`
///   (pending human-court) base to `Allow` (attenuation-only widening); it
///   never overrides an operator/rule-derived `Deny` (terminal, #3111) and
///   never turns an `Allow` into a denial.
///
/// So default-on WIDENS what a capability-bearing owner can delegate (via
/// attenuated tokens) and adds no new denial to any pre-capability flow.
/// The "deny-semantics" reading of R9 — where a *capability-less* caller
/// would be refused by default — is a gate-TIGHTENING breaking flip and is
/// intentionally NOT enabled here; it rides the shipped v0.10.0 WARN cycle
/// (see the one-shot boot note in `AppConfig::load_capability_config`).
pub const DEFAULT_CAPABILITIES_ENABLED: bool = true;

/// Shared label for the namespace-prefix concept: both the [`IssuerConfig`]
/// Debug field and the [`CapReject::Caveat`] reason for a namespace-prefix
/// miss (hoisted to one named const per the pm-v3.1 no-hardcoded-literal
/// discipline).
const NAMESPACE_PREFIX_LABEL: &str = "namespace_prefix";

// ---------------------------------------------------------------------------
// OpLevel — the total-ordered coarse operation ceiling
// ---------------------------------------------------------------------------

/// Coarse operation level with the total order `None < Read < Write < Admin`.
///
/// The derived `Ord` follows declaration order, which is the intended total
/// order — do not reorder these variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OpLevel {
    /// No authority.
    None,
    /// Read-only authority (recall/reflect).
    Read,
    /// Mutating authority (store/promote/delete).
    Write,
    /// Namespace-administrative authority.
    Admin,
}

impl OpLevel {
    /// Stable integer tag used inside canonical CBOR (independent of the
    /// derived `Ord` discriminant so the wire form is explicit and frozen).
    #[must_use]
    fn wire_ord(self) -> i64 {
        match self {
            OpLevel::None => 0,
            OpLevel::Read => 1,
            OpLevel::Write => 2,
            OpLevel::Admin => 3,
        }
    }
}

/// Map a coarse governance action name to its [`OpLevel`], **fail-closed
/// high**: any action this function does not explicitly recognise as
/// lower-privilege is treated as [`OpLevel::Admin`], so an unknown/new action
/// can never be satisfied by a lesser token.
///
/// The explicit lower-privilege arms are the only escape from `Admin`:
/// `Store`/`Promote`/`Delete` → `Write`, `Reflect` → `Read`. Everything else
/// — including namespace-admin actions and anything unrecognised — is `Admin`.
#[must_use]
pub fn op_level_of(action: &str) -> OpLevel {
    match action {
        "Store" | "Promote" | "Delete" => OpLevel::Write,
        "Reflect" => OpLevel::Read,
        // ns-admin actions and every unknown action fail closed HIGH.
        _ => OpLevel::Admin,
    }
}

// ---------------------------------------------------------------------------
// CapabilityConfig — the closed issuer allowlist
// ---------------------------------------------------------------------------

/// Per-issuer configuration: the attribution pubkey, the `root_secret` mint
/// gate, and the issuer's authority ceiling.
#[derive(Clone)]
pub struct IssuerConfig {
    /// Ed25519 attribution pubkey (NOT the authority gate).
    pub pubkey: VerifyingKey,
    /// HMAC-SHA256 mint secret. THE SOLE MINT GATE. Never logged.
    pub root_secret: Vec<u8>,
    /// The maximum op level this issuer may ever grant (clamp).
    pub max_op: OpLevel,
    /// Optional namespace-prefix ceiling for this issuer.
    pub namespace_prefix: Option<String>,
}

impl Drop for IssuerConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.root_secret.zeroize();
    }
}

impl std::fmt::Debug for IssuerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render `root_secret`.
        f.debug_struct("IssuerConfig")
            .field("pubkey", &self.pubkey)
            .field("root_secret", &"<redacted>")
            .field("max_op", &self.max_op)
            .field(NAMESPACE_PREFIX_LABEL, &self.namespace_prefix)
            .finish()
    }
}

/// The loaded capability configuration: the on/off switch plus the closed
/// issuer allowlist. Built from `[capabilities]` + the operator key; NEVER
/// from the broad agent registry.
#[derive(Clone, Default)]
pub struct CapabilityConfig {
    /// Master enable. The compiled default is
    /// [`DEFAULT_CAPABILITIES_ENABLED`], which is **`true`** since R9
    /// #1960 (this line said "default false — the GA posture is inert"
    /// through v1.0.0). Default-on is ADDITIVE-ONLY: the gate hook
    /// short-circuits on `token.is_none() || base == Allow` BEFORE it
    /// consults this field, so a capability-LESS caller is byte-identical
    /// to the legacy inert posture and gains zero new denials.
    pub enabled: bool,
    /// The closed allowlist keyed by issuer id.
    pub issuers: BTreeMap<String, IssuerConfig>,
}

impl std::fmt::Debug for CapabilityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapabilityConfig")
            .field("enabled", &self.enabled)
            .field("issuer_count", &self.issuers.len())
            .finish()
    }
}

impl CapabilityConfig {
    /// Number of configured issuers (surfaced by doctor / `/capabilities`).
    #[must_use]
    pub fn issuer_count(&self) -> usize {
        self.issuers.len()
    }
}

/// Parse the `AI_MEMORY_CAPABILITIES` toggle value (`on`/`off`,
/// case-insensitive). Returns `None` for an unrecognised value so the config
/// value stands.
#[must_use]
pub fn parse_capabilities_toggle(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "1" | "true" | "yes" => Some(true),
        "off" | "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// The `AI_MEMORY_CAPABILITIES` env override for `[capabilities].enabled`,
/// mirroring `AI_MEMORY_SECRET_SCREEN_MODE`. `None` when unset/unrecognised.
#[must_use]
pub fn capabilities_env_override() -> Option<bool> {
    std::env::var(ENV_CAPABILITIES)
        .ok()
        .and_then(|v| parse_capabilities_toggle(&v))
}

// ---------------------------------------------------------------------------
// Issuer resolver — SECURITY CRITICAL closed allowlist
// ---------------------------------------------------------------------------

/// Resolve the Ed25519 attribution pubkey for `issuer`.
///
/// **SECURITY-CRITICAL.** This is a CLOSED allowlist sourced ONLY from
/// [`CapabilityConfig::issuers`] (which the loader builds from
/// `[capabilities.issuers]` + the narrow operator key). It MUST NEVER fall
/// through to the broad `db::agent_pubkey` registry — an unlisted issuer
/// resolves to `None` (⇒ [`CapReject::UnknownIssuer`]). Recall that the key
/// is attribution only; `root_secret` is the real mint gate.
#[must_use]
pub fn resolve_capability_issuer_pubkey(
    cfg: &CapabilityConfig,
    issuer: &str,
) -> Option<VerifyingKey> {
    cfg.issuers.get(issuer).map(|ic| ic.pubkey)
}

/// File suffix for the per-issuer HMAC mint secret in the key dir
/// (`<key_dir>/<issuer>.caproot`, mode `0o600`).
pub const CAPROOT_SUFFIX: &str = ".caproot";

/// Byte length of a freshly generated `root_secret`.
pub const ROOT_SECRET_LEN: usize = 32;

/// The reserved issuer id whose attribution pubkey resolves via the narrow
/// operator key (`rules_store::resolve_operator_pubkey`) instead of a
/// `<issuer>.pub` keypair file. Still must be listed under
/// `[capabilities.issuers]` and hold a `.caproot` — there are NO implicit
/// issuers (closed allowlist).
pub const OPERATOR_ISSUER: &str = "operator";

/// The reserved issuer id for the R9 (#1960) **zero-config owner** capability
/// key. Unlike [`OPERATOR_ISSUER`] (which requires an explicit
/// `[capabilities.issuers.operator]` config entry + the governance operator
/// key), the owner issuer is AUTO-ENROLLED from on-disk custody with NO
/// operator config: once `ai-memory capability init` (or the owner-mint
/// path) has written `owner.priv`/`owner.pub` + `owner.caproot` into the key
/// dir, [`AppConfig::load_capability_config`] injects it into the closed
/// allowlist so the owner can immediately mint attenuated tokens.
///
/// Auto-enrollment is SAFE (adds no new denial): it only makes an owner's own
/// attenuated tokens *verifiable*; a token-less caller is unaffected (see
/// [`DEFAULT_CAPABILITIES_ENABLED`]).
pub const OWNER_ISSUER: &str = "owner";

/// The authority ceiling granted to the auto-enrolled [`OWNER_ISSUER`].
///
/// [`OpLevel::Admin`] is correct and safe: the holder of `owner.priv` +
/// `owner.caproot` in the (mode-`0o600`) key dir already IS the operator, so
/// the owner key is the local root of trust. A capability token minted under
/// it can therefore only ever be used to DELEGATE an ATTENUATED (strictly
/// narrower) slice of that authority to a sub-agent — never to widen past
/// Admin (the caveat chain is non-escalating; see the module docs).
pub const OWNER_MAX_OP: OpLevel = OpLevel::Admin;

impl OpLevel {
    /// Parse the config-file spelling (`none`/`read`/`write`/`admin`,
    /// case-insensitive). Returns `None` for anything else so the loader
    /// can skip (never default) a misconfigured issuer — fail closed.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Some(OpLevel::None),
            "read" => Some(OpLevel::Read),
            "write" => Some(OpLevel::Write),
            "admin" => Some(OpLevel::Admin),
            _ => None,
        }
    }

    /// Canonical lowercase spelling (config + audit rows).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            OpLevel::None => "none",
            OpLevel::Read => "read",
            OpLevel::Write => "write",
            OpLevel::Admin => "admin",
        }
    }
}

/// #1927-class (CWE-214) — env var naming a `0600` file whose sole contents
/// are the `cap1:` capability token. A macaroon presented on `--capability`
/// lands in world-readable `/proc/<pid>/cmdline`, `ps auxww`, shell history
/// and systemd unit files, readable by ANY co-tenant local UID — and the
/// token can then be replayed within its caveats to flip a governance
/// `Deny`/`Ask` to `Allow`. This is the same non-argv channel `store_url`
/// already provides for the DB credential ([`crate::store_url::STORE_URL_FILE_ENV`]).
pub const CAPABILITY_FILE_ENV: &str = "AI_MEMORY_CAPABILITY_FILE";

/// Opt-out for the [`CAPABILITY_FILE_ENV`] owner-only permission gate, for
/// orchestrators that already gate the secret upstream. Mirrors
/// `AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS` (#1927).
pub const CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV: &str = "AI_MEMORY_CAPABILITY_FILE_ALLOW_LAX_PERMS";

/// Read a `cap1:` capability token from a `0600` file, enforcing owner-only
/// permissions fail-closed.
///
/// Opens ONCE and `fstat`s that same handle (no TOCTOU re-open window —
/// #1790 finding 2), exactly like [`read_root_secret`] above.
///
/// # Errors
///
/// - the file cannot be opened or read;
/// - (unix) its mode grants group/world access and
///   [`CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV`] is not set;
/// - the file is empty after trimming.
pub fn capability_from_file(path: &std::path::Path) -> Result<String> {
    let f = crate::open_regular_file_nonblock(path)
        .with_context(|| format!("reading capability file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f.metadata().with_context(|| {
            format!(
                "stat capability file {} for permission check",
                path.display()
            )
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            let fail_open = std::env::var(CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV)
                .map(|v| crate::security_profile::is_truthy(&v))
                .unwrap_or(false);
            if fail_open {
                tracing::warn!(
                    target: GOVERNANCE_TRACE_TARGET,
                    path = %path.display(),
                    mode = format!("{mode:o}"),
                    "capability_from_file: file is group/world-readable; \
                     {CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV}=1 — accepting (UNSAFE)."
                );
            } else {
                anyhow::bail!(
                    "capability file {} has lax permissions (mode {:o}, group/world bits set); \
                     tighten with `chmod 0600 {}` OR set {}=1 to opt out",
                    path.display(),
                    mode,
                    path.display(),
                    CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV,
                );
            }
        }
    }
    let mut raw = zeroize::Zeroizing::new(String::new());
    let cap = (MAX_TOKEN_B64_LEN as u64).saturating_add(64);
    {
        use std::io::Read as _;
        f.take(cap.saturating_add(1))
            .read_to_string(&mut raw)
            .with_context(|| format!("reading capability file {}", path.display()))?;
    }
    if (raw.len() as u64) > cap {
        anyhow::bail!(
            "capability file {} exceeds maximum size ({cap} bytes)",
            path.display()
        );
    }
    let token = raw.trim().to_string();
    if token.is_empty() {
        anyhow::bail!("capability file {} is empty", path.display());
    }
    Ok(token)
}

/// Resolve the capability token a CLI verb should present, preferring the
/// NON-argv channels so the macaroon need never appear on the command line.
///
/// Resolution order (first hit wins):
///   1. `--capability-file <path>` — a `0600` file (clap already refuses it
///      together with `--capability`);
///   2. [`CAPABILITY_FILE_ENV`] — the same file channel via the owner-only
///      environment block;
///   3. `--capability <token>` — unchanged, plus a WARN naming the
///      `/proc/<pid>/cmdline` exposure and the alternatives (#1927 grammar).
///
/// Returns `Ok(None)` when no channel supplies a token (the request then
/// proceeds on the bare ACL, exactly as before).
///
/// # Errors
///
/// Propagates [`capability_from_file`]'s fail-closed permission/empty-file
/// refusals; a caller that names a file channel (including a set-but-non-UTF-8
/// [`CAPABILITY_FILE_ENV`]) is never silently downgraded to "no token".
pub fn resolve_capability(
    argv: Option<&str>,
    file: Option<&std::path::Path>,
) -> Result<Option<String>> {
    // ERRORS-19: `env::var` returns `Err(NotUnicode)` for a set-but-non-UTF-8
    // value; `.ok()` would treat that NAMED channel as unset and fall through
    // to argv/anonymous. `var_os` + `PathBuf::from` needs no UTF-8.
    let from_env = std::env::var_os(CAPABILITY_FILE_ENV).map(std::path::PathBuf::from);
    resolve_capability_from(argv, file, from_env.as_deref())
}

/// [`resolve_capability`] with the [`CAPABILITY_FILE_ENV`] value supplied
/// explicitly instead of read from the process environment.
///
/// This split exists so the resolution order can be unit-tested WITHOUT
/// `set_var`: mutating the environment is process-global, and a sibling test
/// that ran `cmd_delete` / `cmd_promote` / `store::run` concurrently would then
/// pick up this test's capability file and change its governance outcome (the
/// #2905 env-leak class; it would also add a ninth env mutex to the #3144
/// pile). The end-to-end env wiring is covered instead by the single-test,
/// own-process integration binary `tests/capability_file_channel_3206.rs`.
///
/// # Errors
///
/// Same as [`resolve_capability`].
fn resolve_capability_from(
    argv: Option<&str>,
    file: Option<&std::path::Path>,
    env_file: Option<&std::path::Path>,
) -> Result<Option<String>> {
    if let Some(p) = file {
        return capability_from_file(p).map(Some);
    }
    if let Some(p) = env_file {
        // UTF-8 empty/whitespace is "not named" (an exported-but-empty
        // variable must not brick the verb). Non-UTF-8 cannot be
        // empty-whitespace — it is a NAMED channel and must fail closed
        // (ERRORS-19). `Path` needs no UTF-8.
        let unnamed = p.to_str().is_some_and(|s| s.trim().is_empty());
        if !unnamed {
            return capability_from_file(p).map(Some);
        }
    }
    let Some(token) = argv.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    tracing::warn!(
        target: GOVERNANCE_TRACE_TARGET,
        "--capability carries a macaroon token in argv, exposed via world-readable \
         /proc/<pid>/cmdline and `ps auxww` to any local UID; prefer \
         --capability-file / {CAPABILITY_FILE_ENV} (a 0600 file)"
    );
    Ok(Some(token.to_string()))
}

// ---------------------------------------------------------------------------
// root_secret key-file helpers (T5/T9) — 0o600 discipline, keypair-style
// ---------------------------------------------------------------------------

/// Path of the issuer's mint secret: `<dir>/<issuer>.caproot`.
///
/// # Errors
/// Rejects issuer ids that fail the agent-id shape check (path-traversal
/// guard — the id is consumed as a filename fragment, mirroring
/// `identity::keypair::load`).
pub fn caproot_path(dir: &std::path::Path, issuer: &str) -> Result<std::path::PathBuf> {
    crate::validate::validate_agent_id_shape(issuer)?;
    Ok(dir.join(format!("{issuer}{CAPROOT_SUFFIX}")))
}

/// Unix mode applied at `mkdir(2)` for a freshly-created caproot directory.
#[cfg(unix)]
const CAPROOT_DIR_MODE: u32 = 0o700;

/// Group/other WRITE bits (#3214 / the #3198 class). Directory *read*
/// does not enable a swap; write does. Refusing `0o077` would brick
/// every default-`umask 022` (`0o755`) deployment — a silent tightening
/// of a shipped default this fix must not do.
#[cfg(unix)]
const CAPROOT_DIR_FORBIDDEN_BITS: u32 = 0o022;

/// `create_dir_all` that gives every directory it CREATES mode
/// [`CAPROOT_DIR_MODE`]. `DirBuilder::mode` applies at `mkdir(2)` time,
/// so the window in which a freshly-created directory is group-writable
/// does not exist — unlike a `create_dir_all` followed by a `chmod`.
/// Pre-existing directories are left exactly as they are (checked,
/// never rewritten).
fn create_caproot_dir_secure(dir: &std::path::Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(CAPROOT_DIR_MODE);
    }
    builder.create(dir)
}

/// #3214 — refuse to read or write `.caproot` material under a directory
/// another local UID can write to. A missing directory passes (there is
/// nothing to attack yet, and [`write_root_secret`] creates it `0o700`).
/// On non-Unix this is a no-op: there are no POSIX mode bits to enforce.
///
/// # Errors
///
/// The directory exists and is group- or world-WRITABLE, or it cannot be
/// `stat`ed.
fn enforce_caproot_dir_secure(dir: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if !dir.exists() {
            return Ok(());
        }
        let md = std::fs::metadata(dir)
            .with_context(|| format!("stat caproot directory {}", dir.display()))?;
        let mode = md.permissions().mode() & 0o7777;
        if mode & CAPROOT_DIR_FORBIDDEN_BITS != 0 {
            anyhow::bail!(
                "caproot directory {} is group- or world-writable (mode {mode:o}); refusing to \
                 use it. Another local user can replace {}/<issuer>.caproot with a secret they \
                 control — the per-file 0600 check then PASSES on the planted file, so mint \
                 produces tokens that verify under the attacker's HMAC. Restore with: chmod \
                 0700 {} (#3214)",
                dir.display(),
                dir.display(),
                dir.display(),
            );
        }
        // #10830 (`SEC-P2-1`) — enforce directory UID owner check matching
        // `identity::keypair::enforce_key_dir_secure` (#3198): another UID
        // owning a 0755 caproot directory can replace `<issuer>.caproot`.
        let euid = crate::identity::keypair::current_euid();
        if !crate::identity::keypair::key_dir_owner_ok(md.uid(), euid) {
            anyhow::bail!(
                "caproot directory {} is owned by uid {}, not this process (euid {euid}) or \
                 root; refusing to use it. Restore with: chown {euid} {} && chmod 0700 {}",
                dir.display(),
                md.uid(),
                dir.display(),
                dir.display(),
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// `#10830` (`SEC-P2-1`) — enforce [`enforce_caproot_dir_secure`] across the
/// full ancestor chain from `file.parent()` up to `base` (inclusive), matching
/// `identity::keypair::enforce_key_path_chain_secure` for slashed SPIFFE issuers.
fn enforce_caproot_path_chain_secure(base: &std::path::Path, file: &std::path::Path) -> Result<()> {
    let mut cur = file.parent();
    while let Some(d) = cur {
        enforce_caproot_dir_secure(d)?;
        if d == base {
            break;
        }
        cur = d.parent();
    }
    enforce_caproot_dir_secure(base)
}

/// Generate and persist a fresh 32-byte `root_secret` for `issuer` at
/// `<dir>/<issuer>.caproot`, mode `0o600`. Refuses to overwrite an
/// existing secret (rotation is an explicit delete-then-keygen so the
/// operator consciously invalidates every outstanding token).
///
/// # Errors
/// - the path already exists;
/// - the caproot directory is group- or world-writable (#3214);
/// - directory creation or the exclusive create/write fails.
pub fn write_root_secret(dir: &std::path::Path, issuer: &str) -> Result<std::path::PathBuf> {
    use rand_core::RngCore;
    let path = caproot_path(dir, issuer)?;
    enforce_caproot_path_chain_secure(dir, &path)?;
    let target_dir = path.parent().unwrap_or(dir);
    create_caproot_dir_secure(target_dir)
        .with_context(|| format!("creating key dir {}", target_dir.display()))?;
    enforce_caproot_path_chain_secure(dir, &path)?;
    let mut secret = zeroize::Zeroizing::new([0u8; ROOT_SECRET_LEN]);
    rand_core::OsRng.fill_bytes(&mut *secret);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path).with_context(|| {
        format!(
            "creating root secret {} (already exists? rotation = delete then keygen)",
            path.display()
        )
    })?;
    use std::io::Write;
    f.write_all(&*secret)
        .with_context(|| format!("writing root secret {}", path.display()))?;
    Ok(path)
}

/// Load the issuer's `root_secret` from `<dir>/<issuer>.caproot`. On unix
/// the file mode must grant NO group/other access (mirrors the private-key
/// discipline in `identity::keypair::load` — open once, `fstat` on the same
/// handle, no TOCTOU re-open window).
///
/// # Errors
/// - missing/unreadable file;
/// - the caproot directory is group- or world-writable (#3214);
/// - insecure mode bits;
/// - wrong length (must be exactly [`ROOT_SECRET_LEN`] bytes).
pub fn read_root_secret(dir: &std::path::Path, issuer: &str) -> Result<Vec<u8>> {
    let path = caproot_path(dir, issuer)?;
    enforce_caproot_path_chain_secure(dir, &path)?;
    let f = crate::open_regular_file_nonblock(&path)
        .with_context(|| format!("reading root secret {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let meta = f
            .metadata()
            .with_context(|| format!("stat root secret {}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "root secret {} has insecure mode {:o}; refusing to load. \
                 Restore with: chmod 0600 {}",
                path.display(),
                mode,
                path.display()
            );
        }
        // #10830 (`SEC-P2-1`) — verify `.caproot` file UID owner (current euid or root).
        let euid = crate::identity::keypair::current_euid();
        if !crate::identity::keypair::key_dir_owner_ok(meta.uid(), euid) {
            anyhow::bail!(
                "root secret {} is owned by uid {}, not this process (euid {euid}) or root; \
                 refusing to load. Restore with: chown {euid} {}",
                path.display(),
                meta.uid(),
                path.display()
            );
        }
    }
    use std::io::Read;
    let mut secret = zeroize::Zeroizing::new(Vec::with_capacity(ROOT_SECRET_LEN));
    let cap = crate::identity::keypair::MAX_KEY_FILE_BYTES;
    f.take(cap.saturating_add(1))
        .read_to_end(&mut secret)
        .with_context(|| format!("reading root secret {}", path.display()))?;
    if (secret.len() as u64) > cap {
        anyhow::bail!(
            "root secret {} exceeds maximum size ({cap} bytes)",
            path.display()
        );
    }
    if secret.len() != ROOT_SECRET_LEN {
        let actual = secret.len();
        anyhow::bail!(
            "root secret {} has {actual} bytes, expected {ROOT_SECRET_LEN}",
            path.display()
        );
    }
    Ok(std::mem::take(&mut *secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_secret_round_trip_and_guards() {
        let mut b = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            b.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let tmp = b.tempdir().expect("allocate private temp dir");
        let dir = tmp.path();
        let path = write_root_secret(dir, "ai:iss").unwrap();
        assert!(path.ends_with("ai:iss.caproot"));
        let secret = read_root_secret(dir, "ai:iss").unwrap();
        assert_eq!(secret.len(), ROOT_SECRET_LEN);
        // Refuses overwrite (rotation = delete then keygen).
        assert!(write_root_secret(dir, "ai:iss").is_err());
        // Path-traversal issuer ids are rejected outright.
        assert!(caproot_path(dir, "../../etc/x").is_err());
        assert!(write_root_secret(dir, "a/../b").is_err());
        // Wrong length fails closed.
        std::fs::write(dir.join("short.caproot"), b"tiny").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("short.caproot"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(read_root_secret(dir, "short").is_err());
        // Insecure mode bits fail closed (unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = read_root_secret(dir, "ai:iss").unwrap_err();
            assert!(err.to_string().contains("insecure mode"), "{err:#}");
        }
        // #3214 — a group/world-WRITABLE caproot directory is refused
        // (the #3198 class). A merely group-readable `0o755` directory
        // (default `umask 022`) still works — directory read does not
        // enable the swap.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let writable = dir.join("writable");
            std::fs::create_dir(&writable).unwrap();
            std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o775)).unwrap();
            let err = write_root_secret(&writable, "ai:iss2").unwrap_err();
            assert!(
                err.to_string().contains("group- or world-writable"),
                "{err:#}"
            );
            let readable = dir.join("readable");
            std::fs::create_dir(&readable).unwrap();
            std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(write_root_secret(&readable, "ai:iss3").is_ok());
            assert!(read_root_secret(&readable, "ai:iss3").is_ok());
        }
    }

    pub(super) fn write_token_file(
        dir: &std::path::Path,
        name: &str,
        body: &str,
        mode: u32,
    ) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        path
    }
}
