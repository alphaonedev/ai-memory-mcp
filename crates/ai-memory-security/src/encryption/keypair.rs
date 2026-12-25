// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Per-agent X25519 keypair lifecycle, on-disk persistence, cache,
//! fingerprint, and `#3718` read-never-mints typed errors (#228, #3718).
//!
//! ## Key lifecycle
//!
//! Each per-agent X25519 keypair is **persisted to disk** under the
//! resolved key directory ([`crate::identity::keypair::default_key_dir`],
//! honoring `AI_MEMORY_KEY_DIR`) as `<agent_id>.x25519.pub` (mode 0644)
//! and `<agent_id>.x25519.priv` (mode 0600), mirroring the Ed25519
//! signing keystore. The accessor is SPLIT (#3718):
//!
//! * [`load_keypair`] — cache → load-from-disk, **never mints**. Both
//!   decrypt arms of `super::open_content` use it; a missing `.priv` is the
//!   typed [`KeyAbsent`] error, DISTINCT from an AEAD failure ("your key is
//!   missing, here is where it should be" is actionable; "wrong recipient"
//!   sends the operator hunting the wrong problem).
//! * [`get_or_create_keypair`] — the SEAL path only: create-on-miss is
//!   legitimate exactly once, on the first write for an agent that has never
//!   had a key. It refuses to mint over ARCHIVED material
//!   ([`KeyGenerationGap`]): a prior generation in the key directory means
//!   the live key was lost, not that the agent is new.
//!
//! The in-memory cache is a hot path, NOT the source of truth. On-disk
//! persistence is load-bearing for at-rest encryption — without it a daemon
//! restart would clear the cache and mint a fresh key, leaving every
//! previously-encrypted `encrypted_envelope` permanently undecryptable
//! (silent data loss). Before #3718 a READ with the key file missing did
//! exactly that mint, masking the loss as "wrong key" and forking the key
//! generation so no single restore could heal the corpus.
//! On Unix the `.priv` is refused at load time if its mode grants any
//! group/other access (`mode & 0o077 != 0`), matching the keystore's
//! S4-LOW1 guard.

use super::escrow;
use anyhow::{Context, Result, anyhow};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Per-agent X25519 keypair. The static-secret variant supports cloning
/// so the per-process cache can hand out copies without re-deriving
/// from the random generator.
#[derive(Clone)]
pub struct Keypair {
    pub agent_id: String,
    pub public: PublicKey,
    pub secret: StaticSecret,
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret material.
        f.debug_struct("Keypair")
            .field("agent_id", &self.agent_id)
            .field("public", &"<x25519 pubkey>")
            .field("secret", &crate::REDACTED_PLACEHOLDER)
            .finish()
    }
}

/// Process-wide cache of per-agent X25519 keypairs. The cache is
/// populated lazily on first [`get_or_create_keypair`] call for each
/// `agent_id` and persists for the lifetime of the process. A future
/// issue will swap this for an on-disk store; the in-memory shape lets
/// the encryption substrate land without forcing a key-rotation tool
/// design decision in the same patch.
///
/// v0.7.x (issue #1174 follow-up #1196) — the cache lives on
/// [`crate::runtime_context::RuntimeContext::keypair_cache`]. The
/// returned `&'static` reference is stable because
/// `RuntimeContext::global()` itself is a `OnceLock`-backed
/// process-wide singleton; the `Arc<Mutex<HashMap<...>>>` inside it
/// is allocated once and outlives every caller.
pub(super) fn keypair_cache() -> &'static Mutex<HashMap<String, Keypair>> {
    &crate::runtime_context::RuntimeContext::global().keypair_cache
}

/// On-disk filename suffix for the X25519 PUBLIC key (mode 0644).
/// Distinct from the Ed25519 keystore's `.pub` so the two key systems
/// never collide for the same `agent_id`.
pub(super) const X25519_PUB_SUFFIX: &str = ".x25519.pub";
/// On-disk filename suffix for the X25519 SECRET key (mode 0600).
pub(super) const X25519_PRIV_SUFFIX: &str = ".x25519.priv";
/// X25519 secret/public key length in bytes (both are 32).
pub(super) const X25519_KEY_LEN: usize = 32;

/// Resolve the shared key directory. Unit and integration builds use the same
/// test-support sandbox and resolver guard.
pub(super) fn keypair_persist_dir() -> Result<PathBuf> {
    crate::identity::keypair::default_key_dir()
}

/// `(pub_path, priv_path)` for `agent_id` under `dir`.
pub(crate) fn x25519_key_paths(agent_id: &str, dir: &Path) -> (PathBuf, PathBuf) {
    (
        dir.join(format!("{agent_id}{X25519_PUB_SUFFIX}")),
        dir.join(format!("{agent_id}{X25519_PRIV_SUFFIX}")),
    )
}

/// Persist `kp` to `dir`: the public key at mode 0644 and the secret at
/// mode 0600 (Unix), reusing the Ed25519 keystore's mode-aware writer.
///
/// #3146 — PRIVATE FIRST, same rationale (and the same now-atomic
/// stage/fsync/rename writer) as [`crate::identity::keypair::save`]: the public
/// key is derivable from the secret, so a crash between the two renames must
/// leave the recoverable half-state, never a public key with no matching
/// secret.
///
/// #3717 — the recovery ESCROW is written between the two halves: private,
/// then `<agent>.x25519.escrow` (the private half wrapped under the enrolled
/// deployment recovery key), then public. Every crash window leaves a state
/// `keys init` repairs from the private half alone. When no recovery key is
/// enrolled the mint proceeds WITHOUT an escrow and says so on the operator
/// log — the operator-accepted "a lost key loses `content`" posture the
/// shape contract already admits (`[encryption].at_rest = true` under
/// `RequiredPendingEscrow`); `keys init` is the ceremony that refuses it.
///
/// #10214: a failed directory fsync after a file is in place does not stop the
/// mint; every file is written, then the error names each one not confirmed
/// durable.
fn save_keypair_to_disk(kp: &Keypair, dir: &Path) -> Result<()> {
    use crate::models::fs_durability::NotDurableReport;
    let (pub_path, priv_path) = x25519_key_paths(&kp.agent_id, dir);
    crate::identity::keypair::ensure_parent(&pub_path)?;
    crate::identity::keypair::ensure_parent(&priv_path)?;
    // #3198 — whole-chain gate (not just the leaf `ensure_parent` checks):
    // a nested #1514 slashed `agent_id` sits under intermediates, and write
    // access to ANY of them is enough to replace the subtree.
    crate::identity::keypair::enforce_key_path_chain_secure(dir, &priv_path)?;
    // Resolve the recovery key BEFORE the first write so a malformed
    // enrolment refuses the whole mint rather than leaving a keyless escrow.
    let recovery = escrow::load_recovery_pubkey(dir)?;
    // #10214: a file not confirmed durable is still written; the mint runs to
    // its end (private, escrow, public) and then reports every such file.
    let mut report = NotDurableReport::new();
    let mut secret_bytes = kp.secret.to_bytes();
    let write_res = crate::identity::keypair::write_with_mode_durable(
        &priv_path,
        &secret_bytes,
        0o600,
        X25519_PRIVATE_WHAT,
    )
    .with_context(|| format!("writing x25519 private key {}", priv_path.display()));
    secret_bytes.zeroize();
    report.note(write_res?);
    match recovery {
        Some(recovery_pub) => {
            let (_escrow, durability) = escrow::write_escrow(kp, dir, &recovery_pub)?;
            report.note(durability);
        }
        None => tracing::warn!(
            target: TRACING_TARGET,
            agent_id = %kp.agent_id,
            "#3717: at-rest key minted for agent {:?} WITHOUT a recovery escrow — no recovery \
             key is enrolled at {}; a lost {} loses `content`. Enroll one: {}",
            kp.agent_id,
            escrow::recovery_pub_path(dir).display(),
            priv_path.display(),
            escrow::REMEDY_ENROLL_RECOVERY_KEY
        ),
    }
    report.note(
        crate::identity::keypair::write_with_mode_durable(
            &pub_path,
            kp.public.as_bytes(),
            0o644,
            X25519_PUBLIC_WHAT,
        )
        .with_context(|| format!("writing x25519 public key {}", pub_path.display()))?,
    );
    report.finish()
}

/// The `what` of an x25519 private key in a not-durable report (#10214).
pub(crate) const X25519_PRIVATE_WHAT: &str = "x25519 private key";
/// The `what` of an x25519 public key in a not-durable report (#10214).
pub(crate) const X25519_PUBLIC_WHAT: &str = "x25519 public key";

/// Load `agent_id`'s X25519 keypair from `dir`. Returns `Ok(None)` when
/// no `.x25519.priv` exists yet (first run for this agent). On Unix a
/// `.priv` whose mode grants group/other access is refused (mirrors the
/// Ed25519 keystore's S4-LOW1 load-time guard) rather than silently used.
fn load_keypair_from_disk(agent_id: &str, dir: &Path) -> Result<Option<Keypair>> {
    let (_pub_path, priv_path) = x25519_key_paths(agent_id, dir);

    // #3198 — the same directory-posture gate the Ed25519 keystore takes, for
    // the same reason: under a group-writable key directory another local UID
    // can replace this `.x25519.priv` outright, and the `0o600` fstat check
    // below happily accepts the planted file. Whole-chain, not leaf-only: a
    // nested (#1514 slashed) agent_id is covered at every ancestor up to `dir`.
    crate::identity::keypair::enforce_key_path_chain_secure(dir, &priv_path)?;

    // #1790 finding 2 — open the file ONCE, fstat the handle for the
    // perms check, then read from the SAME handle. The pre-#1790 form did
    // `fs::metadata(path)` then `fs::read(path)` — two path lookups, so the
    // key file could be swapped in the window between the check and the
    // read (TOCTOU). Opening once closes that re-open window; behaviour is
    // otherwise unchanged (a missing `.priv` is still `Ok(None)`, an
    // insecure mode is still refused).
    let f = match crate::open_regular_file_nonblock(&priv_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow!(e))
                .with_context(|| format!("reading x25519 private key {}", priv_path.display()));
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f
            .metadata()
            .with_context(|| format!("stat x25519 private key {}", priv_path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(anyhow!(
                "x25519 private key {} has insecure mode {mode:o}; refusing to load. \
                 Restore with: chmod 0600 {}",
                priv_path.display(),
                priv_path.display()
            ));
        }
    }

    let mut priv_bytes = zeroize::Zeroizing::new(Vec::new());
    let cap = crate::identity::keypair::MAX_KEY_FILE_BYTES;
    {
        use std::io::Read;
        f.take(cap.saturating_add(1))
            .read_to_end(&mut priv_bytes)
            .with_context(|| format!("reading x25519 private key {}", priv_path.display()))?;
    }
    if (priv_bytes.len() as u64) > cap {
        return Err(anyhow!(
            "x25519 private key {} exceeds maximum size ({cap} bytes)",
            priv_path.display()
        ));
    }
    if priv_bytes.len() != X25519_KEY_LEN {
        let actual = priv_bytes.len();
        return Err(anyhow!(
            "x25519 private key {} has {actual} bytes, expected {X25519_KEY_LEN}",
            priv_path.display()
        ));
    }
    let mut arr = zeroize::Zeroizing::new([0u8; X25519_KEY_LEN]);
    arr.copy_from_slice(&priv_bytes);
    let secret = StaticSecret::from(*arr);
    // Derive the public key from the secret so a tampered/stale `.pub`
    // file can never desynchronize the pair.
    let public = PublicKey::from(&secret);
    Ok(Some(Keypair {
        agent_id: agent_id.to_string(),
        public,
        secret,
    }))
}

/// #3344 — fingerprint of the X25519 key `super::open_content` would use for
/// `agent_id`. Skip markers are keyed by this value so restoring or
/// rotating the key invalidates the skip (healing path).
///
/// Prefers the in-memory cache (the same key decrypt uses) and falls
/// back to the on-disk `.priv`. Missing key material fingerprints as
/// `absent:<agent_id>` rather than minting a key (peek, never create).
#[must_use]
pub fn agent_encryption_key_fingerprint(agent_id: &str) -> String {
    match peek_public_key_bytes(agent_id) {
        Some(bytes) => fingerprint_public_bytes(&bytes),
        None => format!("absent:{agent_id}"),
    }
}

pub(super) fn fingerprint_public_bytes(bytes: &[u8; X25519_KEY_LEN]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(32);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest[..16] {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn peek_public_key_bytes(agent_id: &str) -> Option<[u8; X25519_KEY_LEN]> {
    if let Ok(guard) = keypair_cache().lock() {
        if let Some(kp) = guard.get(agent_id) {
            return Some(*kp.public.as_bytes());
        }
    }
    let dir = keypair_persist_dir().ok()?;
    load_keypair_from_disk(agent_id, &dir)
        .ok()
        .flatten()
        .map(|kp| *kp.public.as_bytes())
}

/// #3718 — issue tag of the read-never-mints rule.
pub const ISSUE_TAG: &str = "#3718";
/// #3718 — tracing target for every key-lifecycle event this module emits
/// (absent key on read, generation gap on seal). The OPERATOR log is the
/// only audience that sees key-directory paths.
pub const TRACING_TARGET: &str = "security.encryption.keys";

/// #3718 — a READ needed `agent_id`'s at-rest key and it is not on disk.
///
/// Distinct from an AEAD failure on purpose: the row is intact and sealed,
/// nothing was minted, and the fix is to restore the key file. `Display`
/// (what a CALLER sees) carries the class and the agent — never the path;
/// [`KeyAbsent::operator_line`] carries the expected path for the operator
/// log (same audience split as #3696/#3698/#3707/#3708).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAbsent {
    /// The agent whose rows are sealed to the missing key.
    pub agent_id: String,
    /// Where the `.x25519.priv` is expected. Operator-log only.
    pub expected_path: PathBuf,
}

impl KeyAbsent {
    /// The caller-facing failure class.
    pub const CLASS: &'static str = "key_absent";

    /// The operator-log line: names the expected path and the remedy.
    #[must_use]
    pub fn operator_line(&self) -> String {
        format!(
            "{ISSUE_TAG}: at-rest key ABSENT for agent {:?} — expected {} — the sealed rows are \
             untouched and NOTHING was minted; restore that file from backup (or the #3717 \
             escrow) before any write for this agent, then reads succeed again",
            self.agent_id,
            self.expected_path.display()
        )
    }
}

impl std::fmt::Display for KeyAbsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{ISSUE_TAG}: at-rest key absent for agent {:?} (class: {}) — the row is intact and \
             cannot be opened until the operator restores the key; the operator log names the \
             expected path",
            self.agent_id,
            Self::CLASS
        )
    }
}

impl std::error::Error for KeyAbsent {}

/// #3718 sibling — a SEAL for `agent_id` found no live key but the key
/// directory holds ARCHIVED material of a prior generation: the live key
/// was lost or rotated away, so minting generation N+1 would fork the
/// corpus. Refused; `Display` carries the class, the operator line the
/// archived paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyGenerationGap {
    /// The agent that would have been minted a new generation.
    pub agent_id: String,
    /// The archived key files that prove a prior generation existed.
    pub archived: Vec<PathBuf>,
}

impl KeyGenerationGap {
    /// The caller-facing failure class.
    pub const CLASS: &'static str = "key_generation_gap";

    /// The operator-log line: names every archived file and the remedy.
    #[must_use]
    pub fn operator_line(&self) -> String {
        let listed: Vec<String> = self
            .archived
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        format!(
            "{ISSUE_TAG}: refusing to mint a NEW at-rest key for agent {:?}: the key directory \
             holds archived material of a prior generation ({}) and no live .x25519.priv — a \
             new generation would fork the corpus. Restore the live key from backup (or the \
             #3717 escrow); nothing was written",
            self.agent_id,
            listed.join(", ")
        )
    }
}

impl std::fmt::Display for KeyGenerationGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{ISSUE_TAG}: at-rest key generation gap for agent {:?} (class: {}) — a prior key \
             generation is archived and the live key is missing; nothing was minted; the \
             operator log names the archived files",
            self.agent_id,
            Self::CLASS
        )
    }
}

impl std::error::Error for KeyGenerationGap {}

/// #3718 (review) — the SEAL path asked to mint a key for `agent_id`, but
/// that agent already has sealed rows in the store and no live key: the
/// key was lost (or the key directory wiped), it is not a fresh agent.
/// Minting would fork the key generation and strand every existing sealed
/// row behind a key nobody holds. Refused, same audience split as
/// [`KeyAbsent`]: the caller gets the class and the count, the operator
/// line gets the expected path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRefusedSealedRowsExist {
    /// The agent whose sealed rows would be stranded.
    pub agent_id: String,
    /// How many sealed rows (`encrypted_envelope IS NOT NULL`) that agent has.
    pub sealed_rows: u64,
    /// Where the `.x25519.priv` is expected. Operator-log only.
    pub expected_path: PathBuf,
}

impl SealRefusedSealedRowsExist {
    /// The caller-facing failure class.
    pub const CLASS: &'static str = "seal_refused_sealed_rows_exist";

    /// The operator-log line: names the expected path and the remedy.
    #[must_use]
    pub fn operator_line(&self) -> String {
        format!(
            "{ISSUE_TAG}: refusing to mint a NEW at-rest key for agent {:?}: that agent already \
             has {} sealed row(s) and no live key at {} — the key was lost, this is not a fresh \
             agent; a new key would strand every sealed row. Restore the key from backup (or \
             the #3717 escrow); nothing was written",
            self.agent_id,
            self.sealed_rows,
            self.expected_path.display()
        )
    }
}

impl std::fmt::Display for SealRefusedSealedRowsExist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{ISSUE_TAG}: refusing to seal for agent {:?} (class: {}) — {} sealed row(s) already \
             exist and the key is missing; minting would strand them; the operator log names \
             the expected path",
            self.agent_id,
            Self::CLASS,
            self.sealed_rows
        )
    }
}

impl std::error::Error for SealRefusedSealedRowsExist {}

/// #3718 (review) — `Some` when `err` is (or wraps) a
/// [`SealRefusedSealedRowsExist`].
#[must_use]
pub fn seal_refused_sealed_rows_exist(err: &anyhow::Error) -> Option<&SealRefusedSealedRowsExist> {
    err.downcast_ref::<SealRefusedSealedRowsExist>()
}

/// #3718 (review) — build the typed refusal for a seal that would strand
/// `sealed_rows` existing rows, and put the operator line on the log.
#[must_use]
pub fn seal_refusal_for_sealed_rows(agent_id: &str, sealed_rows: u64) -> anyhow::Error {
    let refusal = SealRefusedSealedRowsExist {
        agent_id: agent_id.to_string(),
        sealed_rows,
        expected_path: expected_priv_path(agent_id),
    };
    tracing::error!(
        target: TRACING_TARGET,
        agent_id = %refusal.agent_id,
        sealed_rows = refusal.sealed_rows,
        expected_path = %refusal.expected_path.display(),
        class = SealRefusedSealedRowsExist::CLASS,
        "{}",
        refusal.operator_line()
    );
    anyhow::Error::new(refusal)
}

/// #3718 — `Some` when `err` is (or wraps) a [`KeyAbsent`].
#[must_use]
pub fn key_absent(err: &anyhow::Error) -> Option<&KeyAbsent> {
    err.downcast_ref::<KeyAbsent>()
}

/// #3718 — `Some` when `err` is (or wraps) a [`KeyGenerationGap`].
#[must_use]
pub fn key_generation_gap(err: &anyhow::Error) -> Option<&KeyGenerationGap> {
    err.downcast_ref::<KeyGenerationGap>()
}

/// #3718 — the CALLER-facing detail for a failed at-rest read: the class
/// first, so a missing key is never reported as "decrypt failed" (which
/// reads as a wrong recipient), and never a key-directory path. Used by
/// both store backends' row mappers.
#[must_use]
pub fn read_failure_detail(err: &anyhow::Error) -> String {
    if let Some(absent) = key_absent(err) {
        format!("{}: {absent}", KeyAbsent::CLASS)
    } else if let Some(refused) = seal_refused_sealed_rows_exist(err) {
        format!("{}: {refused}", SealRefusedSealedRowsExist::CLASS)
    } else if let Some(gap) = key_generation_gap(err) {
        format!("{}: {gap}", KeyGenerationGap::CLASS)
    } else {
        format!("decrypt failed: {err}")
    }
}

/// #3718 — the archived key files of a prior generation for `agent_id`
/// under `dir`: anything named `<agent_id>.x25519.pub.<suffix>` or
/// `<agent_id>.x25519.priv.<suffix>` next to where the live pair lives.
/// A missing directory is an empty list (a first boot), not an error.
///
/// # Errors
/// The directory exists but cannot be listed.
fn archived_key_material(agent_id: &str, dir: &Path) -> Result<Vec<PathBuf>> {
    let (pub_path, priv_path) = x25519_key_paths(agent_id, dir);
    let Some(parent) = priv_path.parent() else {
        return Ok(Vec::new());
    };
    let prefixes: Vec<String> = [&pub_path, &priv_path]
        .iter()
        .filter_map(|p| p.file_name().map(|n| format!("{}.", n.to_string_lossy())))
        .collect();
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(anyhow!(e)).with_context(|| {
                format!(
                    "listing key directory {} for archived material",
                    parent.display()
                )
            });
        }
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("reading key directory {}", parent.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if prefixes.iter().any(|p| name.starts_with(p.as_str())) {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Cache-then-disk lookup under an already-held cache lock. Never mints.
fn cached_or_persisted(
    guard: &mut HashMap<String, Keypair>,
    agent_id: &str,
    dir: &Path,
) -> Result<Option<Keypair>> {
    if let Some(kp) = guard.get(agent_id) {
        return Ok(Some(kp.clone()));
    }
    if let Some(kp) = load_keypair_from_disk(agent_id, dir)? {
        guard.insert(agent_id.to_string(), kp.clone());
        return Ok(Some(kp));
    }
    Ok(None)
}

/// #3718 — READ-ONLY lookup of the per-agent X25519 [`Keypair`]: the
/// in-memory cache, then the on-disk keystore. `Ok(None)` when no
/// `.x25519.priv` exists — this function NEVER mints. Both decrypt arms
/// of `super::open_content` use it; the seal path uses
/// [`get_or_create_keypair`].
///
/// # Errors
/// * The keypair cache mutex is poisoned (process-fatal).
/// * The key directory cannot be resolved, or the `.priv` exists but is
///   unreadable / insecurely moded (fail-closed: never silently used).
pub fn load_keypair(agent_id: &str) -> Result<Option<Keypair>> {
    let dir =
        keypair_persist_dir().context("resolving the key directory for x25519 keypair storage")?;
    load_keypair_in(agent_id, &dir)
}

/// Directory-explicit core of [`load_keypair`].
pub(crate) fn load_keypair_in(agent_id: &str, dir: &Path) -> Result<Option<Keypair>> {
    let mut guard = keypair_cache()
        .lock()
        .map_err(|e| anyhow!("encryption keypair cache mutex poisoned: {e}"))?;
    cached_or_persisted(&mut guard, agent_id, dir)
}

/// #3718 — where `agent_id`'s `.x25519.priv` is expected (for the typed
/// [`KeyAbsent`]); when the key directory itself cannot be resolved the
/// path names that fact instead of inventing a location.
fn expected_priv_path(agent_id: &str) -> PathBuf {
    match keypair_persist_dir() {
        Ok(dir) => x25519_key_paths(agent_id, &dir).1,
        Err(_) => PathBuf::from(format!(
            "<unresolvable key dir>/{agent_id}{X25519_PRIV_SUFFIX}"
        )),
    }
}

/// #3718 — build the typed absent-key error for a READ and put the
/// operator line (with the path) on the operator log. The returned error
/// renders without the path.
pub(super) fn key_absent_error(agent_id: &str) -> anyhow::Error {
    let absent = KeyAbsent {
        agent_id: agent_id.to_string(),
        expected_path: expected_priv_path(agent_id),
    };
    tracing::error!(
        target: TRACING_TARGET,
        agent_id = %absent.agent_id,
        expected_path = %absent.expected_path.display(),
        class = KeyAbsent::CLASS,
        "{}",
        absent.operator_line()
    );
    anyhow::Error::new(absent)
}

/// #3718 — drop `agent_id`'s keypair from the in-memory cache so the next
/// lookup goes to disk. What a process restart does implicitly; used by
/// the key-restore flow (and its tests) so a restored `.priv` is picked up
/// without a restart. Touches nothing on disk.
pub fn evict_cached_keypair(agent_id: &str) {
    if let Ok(mut guard) = keypair_cache().lock() {
        guard.remove(agent_id);
    }
}

/// Look up the per-agent X25519 [`Keypair`] for the SEAL path, resolving
/// it from (in order) the in-memory cache, the on-disk keystore, or a
/// freshly-generated and persisted pair. Create-on-miss is legitimate
/// exactly once — the first write for an agent that has never had a key —
/// and is REFUSED when the key directory holds archived material of a
/// prior generation ([`KeyGenerationGap`], #3718). Reads use
/// [`load_keypair`], which never mints.
///
/// # Errors
/// * The keypair cache mutex is poisoned (process-fatal).
/// * The key directory cannot be resolved, or a disk read/write fails
///   (fail-closed: the caller must NOT fall back to an unpersisted key).
/// * [`KeyGenerationGap`]: archived key material exists and the live key
///   does not.
pub fn get_or_create_keypair(agent_id: &str) -> Result<Keypair> {
    let dir =
        keypair_persist_dir().context("resolving the key directory for x25519 keypair storage")?;
    get_or_create_keypair_in(agent_id, &dir)
}

/// Directory-explicit core of [`get_or_create_keypair`]. Holds the cache
/// lock across the load/generate/save so two threads racing on the same
/// fresh `agent_id` cannot persist divergent keys.
pub(crate) fn get_or_create_keypair_in(agent_id: &str, dir: &Path) -> Result<Keypair> {
    let cache = keypair_cache();
    let mut guard = cache
        .lock()
        .map_err(|e| anyhow!("encryption keypair cache mutex poisoned: {e}"))?;
    // Cache miss — prefer a persisted keypair so ciphertext written before
    // a restart stays decryptable. Only mint + persist when none exists.
    if let Some(kp) = cached_or_persisted(&mut guard, agent_id, dir)? {
        return Ok(kp);
    }
    // #3718 sibling — no live key, but a prior generation is archived here:
    // that is a LOST key, not a new agent. Minting would fork the corpus.
    let archived = archived_key_material(agent_id, dir)?;
    if !archived.is_empty() {
        let gap = KeyGenerationGap {
            agent_id: agent_id.to_string(),
            archived,
        };
        tracing::error!(
            target: TRACING_TARGET,
            agent_id = %gap.agent_id,
            archived = gap.archived.len(),
            class = KeyGenerationGap::CLASS,
            "{}",
            gap.operator_line()
        );
        return Err(anyhow::Error::new(gap));
    }
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let kp = Keypair {
        agent_id: agent_id.to_string(),
        public,
        secret,
    };
    save_keypair_to_disk(&kp, dir)?;
    guard.insert(agent_id.to_string(), kp.clone());
    Ok(kp)
}
