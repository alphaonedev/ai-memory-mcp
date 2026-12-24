// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Ed25519 keypair generation, persistence, rotation, loading, and listing
//! for [`crate::identity::keypair`].

use super::NotDurableReport;
use super::fs_ops::{
    PRIV_SUFFIX, PRIVATE_KEY_WHAT, PUB_SUFFIX, PUBLIC_KEY_WHAT, agent_priv_path, agent_pub_path,
    archive_public_key_at, enforce_key_dir_secure, enforce_key_path_chain_secure, ensure_parent,
    write_with_mode_durable, writing_public_key_context,
};
use crate::validate;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Length of an Ed25519 public key in bytes.
const PUBLIC_KEY_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

/// Length of an Ed25519 private/signing key seed in bytes.
pub(super) const SECRET_KEY_LEN: usize = ed25519_dalek::SECRET_KEY_LENGTH;

/// Per-agent Ed25519 keypair.
///
/// `private` is `Option` because two of the lifecycle verbs ([`load`]
/// when no `.priv` exists and [`list`] which always skips private
/// material) yield a public-only handle. Code that needs to sign must
/// match on `private` and refuse with a clear error when missing.
#[derive(Debug, Clone)]
pub struct AgentKeypair {
    /// Logical agent identifier — same vocabulary as
    /// `crate::identity::resolve_agent_id`.
    pub agent_id: String,
    /// Public verifying key. Always loaded.
    pub public: VerifyingKey,
    /// Optional private signing key. `None` for public-only loads.
    pub private: Option<SigningKey>,
}

impl AgentKeypair {
    /// Returns `true` when the private key is present and the keypair
    /// can therefore sign.
    #[must_use]
    pub fn can_sign(&self) -> bool {
        self.private.is_some()
    }

    /// URL-safe, no-padding base64 encoding of the public key bytes.
    /// Stable wire format for `export-pub` and for peer allowlists.
    #[must_use]
    pub fn public_base64(&self) -> String {
        encode_public_base64(&self.public)
    }
}

/// Generate a fresh Ed25519 keypair for `agent_id` using `OsRng`.
///
/// `agent_id` is validated against
/// [`crate::validate::validate_agent_id_shape`] (shape-only — char
/// class + length) so callers cannot smuggle invalid characters into
/// the on-disk filename. The reserved-name reject lives at the WIRE
/// boundary ([`crate::validate::validate_agent_id`]) so internal
/// callers using reserved sentinels (e.g. the daemon's own
/// [`DAEMON_KEYPAIR_LABEL`] self-signing keypair) can still
/// load/generate cleanly. Wire entry points that route caller-supplied
/// agent_ids into this function must validate FIRST via
/// `validate_agent_id` before reaching here.
pub fn generate(agent_id: &str) -> Result<AgentKeypair> {
    validate::validate_agent_id_shape(agent_id)?;
    // ed25519-dalek 2.x consumes a `CryptoRngCore` (rand_core 0.6).
    // `OsRng` is the platform CSPRNG; it never blocks on modern OSes.
    let mut csprng = rand_core::OsRng;
    let private = SigningKey::generate(&mut csprng);
    let public = private.verifying_key();
    Ok(AgentKeypair {
        agent_id: agent_id.to_string(),
        public,
        private: Some(private),
    })
}

/// Persist `keypair` to `dir`.
///
/// Creates the directory tree on first use — on Unix every directory it
/// creates is born mode `0o700` and the resolved key directory is refused
/// outright if it is group- or world-WRITABLE (#3198; see
/// [`enforce_key_dir_secure`]). The public file is written with mode `0o644`
/// and the private file with mode `0o600`.
///
/// # Atomicity — what is and is NOT guaranteed (#3146)
///
/// EACH FILE is replaced atomically and durably by [`write_with_mode`]
/// (staging file in the same directory -> `fsync` -> `rename` -> directory
/// `fsync`), so no crash can leave EITHER file absent, truncated, or partially
/// written. The pre-#3146 doc claimed `fs::write` made this "a single syscall …
/// and a partial write is recoverable by `generate` again"; all three claims
/// were false. `write_with_mode` was remove-then-create, not `fs::write`; a
/// write is not one syscall; and `generate` mints a DIFFERENT identity, so
/// "recovering" that way makes every prior signature unverifiable — the exact
/// key-loss event this function must not be able to cause.
///
/// The PAIR is two files, so two renames, and no filesystem we target offers a
/// cross-file transaction. A crash between them therefore leaves a NEW `.priv`
/// beside a stale-or-absent `.pub`, which [`load`] refuses (its
/// private-derives-public cross-check fails). That shape is deliberate and
/// RECOVERABLE, which is why the private key is written FIRST:
///
/// * the public key is derivable from the private key, so `.priv` present +
///   `.pub` absent loses nothing — [`ensure_keypair`] re-derives the `.pub`;
/// * the reverse (`.pub` present + `.priv` absent) is UNRECOVERABLE, and it is
///   also the shape that pinned the daemon into permanent silent
///   non-signing (#3147), because the `.pub` file is the existence gate.
///
/// Refuses if `keypair.private` is `None` — there is nothing to save
/// beyond a public key, and saving a public-only file is the job of
/// [`save_public_only`] (used by `import` when `--priv` is omitted).
///
/// # Errors
///
/// Surfaces directory-creation and key-write failures, each with the offending
/// path named. #10214: a failed directory fsync after a key file is in place
/// does not stop the pair: both files are written, then the error names every
/// file that is written but not confirmed durable.
pub fn save(keypair: &AgentKeypair, dir: &Path) -> Result<()> {
    let mut report = NotDurableReport::new();
    save_reporting(keypair, dir, &mut report)?;
    report.finish()
}

/// [`save`] with its not-durable outcomes collected into `report` (#10214),
/// so [`rotate`] can finish the whole rotation before it reports. An `Err`
/// means a file was NOT written.
pub(super) fn save_reporting(
    keypair: &AgentKeypair,
    dir: &Path,
    report: &mut NotDurableReport,
) -> Result<()> {
    let private = keypair.private.as_ref().ok_or_else(|| {
        anyhow!(
            "AgentKeypair for {} has no private key to save",
            keypair.agent_id
        )
    })?;

    let pub_path = dir.join(format!("{}{PUB_SUFFIX}", keypair.agent_id));
    let priv_path = dir.join(format!("{}{PRIV_SUFFIX}", keypair.agent_id));

    // #1514 — a SPIFFE-style slashed agent_id (e.g. `campaign/region/host`)
    // nests the key files under sub-directories of `dir`; create the parent
    // of each FILE, not just `dir`, or the nested write ENOENTs. For a plain
    // (slash-free) agent_id the parent IS `dir`, so behaviour is unchanged.
    ensure_parent(&pub_path)?;
    ensure_parent(&priv_path)?;
    // #3198 — `ensure_parent` created (or found) the chain and checked the leaf;
    // re-check the WHOLE chain up to the caller's key dir before any key
    // material is written, so a nested #1514 layout cannot be planted through a
    // loose intermediate.
    enforce_key_path_chain_secure(dir, &priv_path)?;

    // #3146 — PRIVATE FIRST. See the atomicity section above: a crash between
    // the two renames must leave the RECOVERABLE half-state (`.priv` current,
    // `.pub` derivable from it), never the unrecoverable one (`.pub` current,
    // no matching `.priv`) that also wedges the #3147 existence gate.
    // #10214: a `.priv` not confirmed durable is still written; the `.pub`
    // follows it so the pair is complete, and `report` carries the outcome.
    report.note(
        write_with_mode_durable(&priv_path, &private.to_bytes(), 0o600, PRIVATE_KEY_WHAT)
            .with_context(|| format!("writing private key {}", priv_path.display()))?,
    );
    report.note(
        write_with_mode_durable(
            &pub_path,
            &keypair.public.to_bytes(),
            0o644,
            PUBLIC_KEY_WHAT,
        )
        .with_context(|| writing_public_key_context(&pub_path))?,
    );
    Ok(())
}

/// Persist only the public-key file. Used by `identity import` when the
/// caller supplies a public key without a private key (e.g., importing
/// a peer's allowlist entry). The corresponding `.priv` is left absent;
/// [`load`] will then return a public-only [`AgentKeypair`].
pub fn save_public_only(keypair: &AgentKeypair, dir: &Path) -> Result<()> {
    let pub_path = dir.join(format!("{}{PUB_SUFFIX}", keypair.agent_id));
    // #1514 — create the parent of the FILE (nested for slashed agent_ids),
    // not just `dir`; for a slash-free id the parent IS `dir`.
    ensure_parent(&pub_path)?;
    // #3198 — same whole-chain gate as `save`.
    enforce_key_path_chain_secure(dir, &pub_path)?;
    // COVERAGE: with_context closure (line 192) same class as save's
    //           pub-write closure (line 178) — reachable on EACCES/
    //           ENOSPC; not portable to unit tests on macOS/Linux.
    let mut report = NotDurableReport::new();
    report.note(
        write_with_mode_durable(
            &pub_path,
            &keypair.public.to_bytes(),
            0o644,
            PUBLIC_KEY_WHAT,
        )
        .with_context(|| writing_public_key_context(&pub_path))?,
    );
    report.finish()
}

/// #1679 — outcome of a [`rotate`] call.
#[derive(Debug)]
pub struct RotateOutcome {
    /// Path the prior PUBLIC key was archived to — a timestamped
    /// sibling `<agent_id>.pub.<unix_secs>` written mode `0o644`. The
    /// archived public key is the retained verification anchor: an
    /// operator can `identity import` it to verify historical
    /// `signed_events` made with the rotated-out key.
    pub archived_pub: PathBuf,
    /// Path of the newly-active public key (`<agent_id>.pub`).
    pub new_pub: PathBuf,
}

/// #1679 — rotate the daemon/agent Ed25519 signing keypair SAFELY.
///
/// Generates a fresh keypair and makes it the active
/// `<agent_id>.{pub,priv}` — but FIRST archives the existing PUBLIC key
/// to a timestamped sibling `<agent_id>.pub.<unix_secs>` (mode `0o644`)
/// so rotation does **not** silently destroy the verification anchor for
/// historical `signed_events` signed with the old key. Without this, the
/// pre-#1679 `--force` path overwrote the `.pub` in place and the prior
/// public key — the only thing that can verify those old rows' Ed25519
/// signatures — was gone forever.
///
/// The old PRIVATE key is deliberately **not** archived: the subsequent
/// [`save`] overwrites `<agent_id>.priv` in place, destroying the
/// rotated-out signing key. That is the forward-secure posture — a
/// retired signing key never needs to sign again, so retaining a copy on
/// disk would add attack surface with zero verification benefit. The
/// archived `.pub` is non-secret (mode `0o644`).
///
/// Requires an existing `<agent_id>.pub`; for first-time creation use
/// [`generate`] + [`save`] instead.
///
/// Note (see the module-level "Key lifecycle & rotation" section): the
/// single-key signed-events verifier does NOT automatically consume the
/// archived key, so after a rotation, historical SIGNED rows surface as
/// `signature_failures` under the new key — expected (rotated key), not
/// tamper; the cross-row hash chain remains the authoritative
/// tamper-evidence bit. Cross-rotation auto-verification is a documented
/// additive follow-up, not built here (5-agent vote `4d3ea1c5`).
///
/// # Errors
///
/// - no current `<agent_id>.pub` to rotate;
/// - archive write, new-key generation, or save failure.
pub fn rotate(agent_id: &str, dir: &Path) -> Result<RotateOutcome> {
    validate::validate_agent_id_shape(agent_id)?;
    let pub_path = agent_pub_path(dir, agent_id);
    if !pub_path.exists() {
        bail!(
            "no existing keypair to rotate for {agent_id} at {} — use `identity generate` \
             for first-time creation",
            pub_path.display()
        );
    }
    // Read the current public-key bytes (the verification anchor) and
    // archive them to a timestamped, PUBLIC-ONLY sibling BEFORE the new
    // key overwrites the live files.
    let old_pub = fs::read(&pub_path)
        .with_context(|| format!("reading current public key {}", pub_path.display()))?;
    // #3146 — `create_new` + a unique `-N` suffix on collision. The prior form
    // named the archive at 1-second granularity and wrote it with a
    // remove-then-create primitive, so two rotations inside one second silently
    // OVERWROTE the earlier archive — destroying the only retained verification
    // anchor for the identity that rotation had just retired.
    let (archived_pub, archive_durability) =
        archive_public_key_at(dir, agent_id, &old_pub, chrono::Utc::now().timestamp())?;
    // #10214: an archive not confirmed durable is still written; the
    // rotation runs to its end and reports every not-durable file after.
    let mut report = NotDurableReport::new();
    report.note(archive_durability);

    // Generate + persist the new keypair. `save` overwrites the old
    // `.pub`/`.priv` in place — destroying the rotated-out PRIVATE key
    // (forward security). The archived `.pub` above is the only retained
    // trace of the prior identity.
    let new_kp = generate(agent_id)?;
    save_reporting(&new_kp, dir, &mut report)?;
    report.finish()?;
    Ok(RotateOutcome {
        archived_pub,
        new_pub: pub_path,
    })
}

/// v0.9.0 G13 (#1828) — rotate the keypair WITH a signed lineage
/// succession, so the retiring key cryptographically hands the identity
/// off before it is destroyed.
///
/// The ordering is the entire point of this seam: legacy [`rotate`]
/// `generate`s + `save`s immediately, destroying `K_old.private` with
/// no signed link — the exact "rotation orphans history" defect G13
/// closes. This variant:
///
/// 1. loads the CURRENT keypair (`K_old`) — it must exist and carry its
///    private key (a public-only handle cannot sign a handoff);
/// 2. generates the successor (`K_new`) IN MEMORY (nothing on disk yet);
/// 3. runs `sign_and_persist(K_old, K_new)` — the caller signs the
///    succession record with `K_old` and lands it (body + flat-pubkey
///    sync + `signed_events` witness, one transaction — see
///    `crate::storage::append_lineage_record`). Any failure here leaves
///    the on-disk keys UNTOUCHED — the rotation simply did not happen;
/// 4. only then archives the prior `.pub` and overwrites `.pub`/`.priv`
///    with `K_new` (same forward-secure posture as [`rotate`]: the old
///    PRIVATE key is destroyed, the archived `.pub` survives).
///
/// Residual crash window: if the process dies between step 3 and step 4
/// the DB head is `K_new` while the disk still holds `K_old`. That is
/// recoverable (re-import `K_new` or re-run the succession CLI, which
/// detects the head) and — unlike the inverse order — never destroys
/// the only key able to sign the handoff. Legacy [`rotate`] is
/// UNTOUCHED for callers that want the old behaviour.
///
/// # Errors
///
/// - no current keypair (or a public-only one) for `agent_id`;
/// - `sign_and_persist` failure (keys on disk unchanged);
/// - archive/save failure after a successful persist (see above).
pub fn rotate_with_succession<F>(
    agent_id: &str,
    dir: &Path,
    sign_and_persist: F,
) -> Result<RotateOutcome>
where
    F: FnOnce(&AgentKeypair, &AgentKeypair) -> Result<()>,
{
    validate::validate_agent_id_shape(agent_id)?;
    let old_kp = load(agent_id, dir)?;
    if !old_kp.can_sign() {
        bail!(
            "keypair for {agent_id} is public-only — cannot sign a lineage succession; \
             a rotation without the old private key is a key-LOSS event (recovery lands in v1.0)"
        );
    }
    // Successor exists only in memory until the succession is durably
    // signed + persisted — a failure below leaves the identity intact.
    let new_kp = generate(agent_id)?;
    sign_and_persist(&old_kp, &new_kp)?;

    // Succession persisted — now (and only now) touch the disk. Same
    // archive-then-overwrite discipline as `rotate` (#1679).
    let pub_path = agent_pub_path(dir, agent_id);
    let old_pub = fs::read(&pub_path)
        .with_context(|| format!("reading current public key {}", pub_path.display()))?;
    // #3146 — collision-safe archive naming, same rationale as `rotate`.
    let (archived_pub, archive_durability) =
        archive_public_key_at(dir, agent_id, &old_pub, chrono::Utc::now().timestamp())?;
    // #10214: same finish-then-report discipline as `rotate`.
    let mut report = NotDurableReport::new();
    report.note(archive_durability);
    save_reporting(&new_kp, dir, &mut report)?;
    report.finish()?;
    Ok(RotateOutcome {
        archived_pub,
        new_pub: pub_path,
    })
}

/// Load only an agent's public verifying key from `<agent_id>.pub`.
///
/// This path never opens or materializes the sibling private key. Use it for
/// verification, trust-anchor export, and other read-only identity flows.
///
/// # Errors
/// Returns an error when the agent-id shape or public-key file is invalid.
pub fn load_public(agent_id: &str, dir: &Path) -> Result<VerifyingKey> {
    // #977 — shape-only here; the daemon loads its own keypair under
    // the reserved label `DAEMON_KEYPAIR_LABEL = "daemon"` and must
    // continue to succeed. Wire-routed callers validate at entry points.
    validate::validate_agent_id_shape(agent_id)?;
    let pub_path = agent_pub_path(dir, agent_id);
    // #3198 — re-stat the directory the key files actually live in on EVERY
    // read, not just at resolution: a directory can be chmod-loosened after
    // boot, and a group-writable key dir makes every file-level control below
    // (mode bits, the private-derives-public cross-check, the #1790 single-open
    // fstat) meaningless — an attacker swaps in a matched pair they control.
    // The FILE's parent, not `dir`, because a slashed #1514 agent_id nests the
    // key files below `dir`; for a plain agent_id the two are the same.
    enforce_key_path_chain_secure(dir, &pub_path)?;
    let pub_bytes = fs::read(&pub_path)
        .with_context(|| format!("reading public key {}", pub_path.display()))?;
    if pub_bytes.len() != PUBLIC_KEY_LEN {
        bail!(
            "public key {} has {} bytes, expected {PUBLIC_KEY_LEN}",
            pub_path.display(),
            pub_bytes.len()
        );
    }
    let mut pub_arr = [0u8; PUBLIC_KEY_LEN];
    pub_arr.copy_from_slice(&pub_bytes);
    VerifyingKey::from_bytes(&pub_arr)
        .with_context(|| format!("decoding public key {}", pub_path.display()))
}

/// v1.0.0 [#3540](https://github.com/alphaonedev/ai-memory-mcp/issues/3540) —
/// the instant `<agent_id>.pub` came into existence under `dir`: when THIS
/// host's binding to that key was made.
///
/// # Why the file's own timestamp is the binding instant
///
/// A key bound from the host key directory has no v97 ledger row to read a
/// `bound_at` from — that is exactly what makes it `daemon_key_dir` rather than
/// a proven authority. The public-key FILE is therefore the only durable record
/// of when the binding happened, and it is a genuine one: [`ensure_keypair`] is
/// idempotent when both halves are present, so a daemon restart does not rewrite
/// it and the instant only moves when the key genuinely does.
///
/// It is deliberately NOT "now": a stamp re-read from the clock on every
/// snapshot publish is a property of the SNAPSHOT, not of the binding, and the
/// hub's binding-order check then evicts every session established before the
/// latest publish.
///
/// # Trust
///
/// This grants nothing. It runs the same `enforce_key_path_chain_secure` gate
/// [`load_public`] runs, so a key directory another local uid can write is
/// refused before the timestamp is believed; and an attacker who could set this
/// mtime already holds the `.priv` beside it and needs no timestamp to forge
/// anything.
///
/// # Errors
/// Returns an error when the agent-id shape is invalid, the key path chain is
/// not owner-secure, the public key file is absent, or the platform cannot
/// report a modification time for it.
pub fn public_key_bound_at(agent_id: &str, dir: &Path) -> Result<chrono::DateTime<chrono::Utc>> {
    validate::validate_agent_id_shape(agent_id)?;
    let pub_path = agent_pub_path(dir, agent_id);
    enforce_key_path_chain_secure(dir, &pub_path)?;
    let modified = fs::metadata(&pub_path)
        .and_then(|meta| meta.modified())
        .with_context(|| {
            format!(
                "reading the bind instant (modification time) of {}",
                pub_path.display()
            )
        })?;
    Ok(chrono::DateTime::<chrono::Utc>::from(modified))
}

/// Load `agent_id`'s keypair from `dir`.
///
/// The public file must exist (errors otherwise). The private file is
/// optional — if absent the returned `AgentKeypair.private` is `None`
/// and the caller can verify but not sign.
///
/// # v0.7.0 S4-LOW1 — load-time mode-bits enforcement (Unix)
///
/// `save` writes the private file with mode `0o600`, but an operator
/// (or a misconfigured restore-from-backup) can chmod-loosen the
/// file on disk after the fact. Without a load-time check the
/// daemon would happily sign with a world-readable key. On Unix we
/// now stat the `.priv` file before reading and refuse to load
/// when any group/other bit is set (`mode & 0o077 != 0`).
///
/// The error message names the path and the offending mode, and
/// includes the `chmod` invocation that restores 0600 — so an
/// operator hitting this in production has a copy-pasteable fix.
///
/// On non-Unix targets this check is a no-op (mode bits don't
/// apply to NTFS ACLs; hardware-backed key storage is the
/// commercial AgenticMem layer's responsibility — see the
/// "Hardware-backed key storage" section above).
pub fn load(agent_id: &str, dir: &Path) -> Result<AgentKeypair> {
    let public = load_public(agent_id, dir)?;
    let pub_path = agent_pub_path(dir, agent_id);
    let priv_path = agent_priv_path(dir, agent_id);

    let private = read_private_key_file(&priv_path)?;
    if let Some(signing) = private.as_ref() {
        // Cross-check: the private key must derive the same public
        // key we just loaded. Mismatch means file tampering or a
        // stale .pub — refuse loudly rather than sign with the
        // wrong identity.
        if signing.verifying_key().to_bytes() != public.to_bytes() {
            bail!(
                "private key {} does not match public key {}",
                priv_path.display(),
                pub_path.display()
            );
        }
    }

    Ok(AgentKeypair {
        agent_id: agent_id.to_string(),
        public,
        private,
    })
}

/// Read and validate `<agent_id>.priv` at `priv_path`, returning `None` when
/// the file does not exist (a valid public-only state).
///
/// Extracted from [`load`] by #3147 so the self-heal path in [`ensure_keypair`]
/// re-uses the IDENTICAL mode/length/TOCTOU discipline instead of
/// re-implementing a second, drift-prone private-key reader.
///
/// # v0.7.0 S4-LOW1 — load-time mode-bits enforcement (Unix)
///
/// [`save`] writes the private file with mode `0o600`, but an operator (or a
/// misconfigured restore-from-backup) can chmod-loosen the file on disk after
/// the fact. Without a load-time check the daemon would happily sign with a
/// world-readable key, so on Unix we stat the `.priv` file before reading and
/// refuse when any group/other bit is set (`mode & 0o077 != 0`). The error
/// names the path and the offending mode and includes the `chmod` that restores
/// `0600`. On non-Unix targets this check is a no-op (mode bits don't apply to
/// NTFS ACLs; hardware-backed key storage is the commercial AgenticMem layer's
/// responsibility — see the "Hardware-backed key storage" section above).
///
/// # Errors
///
/// Insecure mode bits, a wrong-length key, or a read failure other than
/// "not found".
pub(super) fn read_private_key_file(priv_path: &Path) -> Result<Option<SigningKey>> {
    // #1790 finding 2 — open the file ONCE and perform the perms check on
    // that handle (`f.metadata()` = fstat), then read the bytes from the
    // SAME handle. The pre-#1790 form did `fs::metadata(path)` then
    // `fs::read(path)` — two path lookups, so a key file could be swapped
    // (perms-OK decoy → real key, or vice versa) in the window between the
    // check and the read (TOCTOU). Opening once closes that re-open window;
    // behaviour is otherwise unchanged.
    match fs::File::open(priv_path) {
        Ok(mut f) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let meta = f
                    .metadata()
                    .with_context(|| format!("stat private key {}", priv_path.display()))?;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    bail!(
                        "private key {} has insecure mode {:o}; refusing to load. \
                         Restore with: chmod 0600 {}",
                        priv_path.display(),
                        mode,
                        priv_path.display()
                    );
                }
            }
            use std::io::Read;
            let mut priv_bytes = Vec::new();
            f.read_to_end(&mut priv_bytes)
                .with_context(|| format!("reading private key {}", priv_path.display()))?;
            if priv_bytes.len() != SECRET_KEY_LEN {
                let actual_len = priv_bytes.len();
                // #1258 — zeroize the (wrong-length) buffer before the
                // bail; even a partial private key is a secret.
                use zeroize::Zeroize;
                priv_bytes.zeroize();
                bail!(
                    "private key {} has {} bytes, expected {SECRET_KEY_LEN}",
                    priv_path.display(),
                    actual_len
                );
            }
            let mut priv_arr = [0u8; SECRET_KEY_LEN];
            priv_arr.copy_from_slice(&priv_bytes);
            let signing = SigningKey::from_bytes(&priv_arr);
            // #1258 — zeroize both copies of the raw private-key bytes
            // before they fall out of scope. `SigningKey` owns its own
            // internal `secret` field which `ed25519-dalek` zeroizes on
            // Drop; the two intermediate buffers here are ours to
            // wipe.
            {
                use zeroize::Zeroize;
                priv_bytes.zeroize();
                priv_arr.zeroize();
            }
            Ok(Some(signing))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            Err(anyhow!(e)).with_context(|| format!("reading private key {}", priv_path.display()))
        }
    }
}

/// Enumerate every `<agent_id>.pub` under `dir` and return the
/// public-only keypairs. Private keys are **not** loaded — `list` is
/// the safe verb for ops dashboards and shell autocompletion.
///
/// Returns an empty `Vec` (not an error) when `dir` does not exist —
/// "no keys generated yet" is the common first-run state.
pub fn list(dir: &Path) -> Result<Vec<AgentKeypair>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    // #3198 — a listing is where an operator picks a public key to hand out as a
    // peer trust anchor, so it must not present keys from a directory another
    // local UID can write to as if they were ours. Same gate as every other
    // read path; refuses rather than filtering, because a silently-shortened
    // list is exactly the "wrong answer, not a degraded one" shape.
    enforce_key_dir_secure(dir)?;
    let mut out = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("reading key directory {}", dir.display()))?
    {
        // COVERAGE: entry? Err-arm (line 273) reachable when a
        //           specific dir entry fails to stat mid-iteration
        //           — typically the file was deleted between
        //           read_dir and entry materialisation. Not
        //           deterministic to trigger.
        let entry = entry?;
        let name = entry.file_name();
        // COVERAGE: name.to_str() None arm (line 276) reachable only
        //           on Linux with a non-UTF-8 filesystem encoding.
        //           macOS NFD-normalises everything to UTF-8 so the None
        //           arm doesn't fire on the dev host.
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(stem) = name_str.strip_suffix(PUB_SUFFIX) else {
            continue;
        };
        // Skip .pub files whose stem is not a valid agent_id — they
        // can't have been written by this module's `save`. Shape-only
        // check because on-disk keys can legitimately be labelled
        // with reserved-sentinel names (e.g. the daemon's own
        // `DAEMON_KEYPAIR_LABEL = "daemon"` pubkey).
        if validate::validate_agent_id_shape(stem).is_err() {
            continue;
        }
        let path = entry.path();
        let pub_bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if pub_bytes.len() != PUBLIC_KEY_LEN {
            continue;
        }
        let mut pub_arr = [0u8; PUBLIC_KEY_LEN];
        pub_arr.copy_from_slice(&pub_bytes);
        let Ok(public) = VerifyingKey::from_bytes(&pub_arr) else {
            continue;
        };
        out.push(AgentKeypair {
            agent_id: stem.to_string(),
            public,
            private: None,
        });
    }
    out.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
    Ok(out)
}

/// Encode a decoded Ed25519 public key in the one canonical persisted/wire
/// spelling: URL-safe base64 without padding (exactly 43 ASCII characters).
#[must_use]
pub fn encode_public_base64(key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes())
}

/// Read a 32-byte raw key file and return the bytes. Used by
/// `identity import` for `--pub <path> --priv <path>` when the operator
/// hands us files instead of base64. Errors loudly on a length mismatch.
pub fn read_raw_key_file(path: &Path) -> Result<[u8; SECRET_KEY_LEN]> {
    let bytes = fs::read(path).with_context(|| format!("reading key file {}", path.display()))?;
    if bytes.len() != SECRET_KEY_LEN {
        bail!(
            "key file {} has {} bytes, expected {SECRET_KEY_LEN}",
            path.display(),
            bytes.len()
        );
    }
    let mut arr = [0u8; SECRET_KEY_LEN];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// NHI-P0-3 (#10830) — load every archived public key `<agent_id>.pub.<ts>`
/// (and same-second collision siblings `<agent_id>.pub.<ts>-<N>`) for
/// `agent_id` in `dir`, returning `(archive_unix_secs, VerifyingKey)` pairs
/// sorted newest-first and deduplicated by raw 32-byte key.
///
/// Enforces the same key-directory security chain as [`load_public`]
/// (#3198). Returns `Ok(vec![])` when the parent directory does not exist or
/// holds no archived keys.
///
/// # Errors
/// Fails closed if `agent_id` fails shape validation, if the key directory
/// chain violates #3198 ownership/mode rules, or if `read_dir` fails.
pub fn load_archived_public_keys(agent_id: &str, dir: &Path) -> Result<Vec<(i64, VerifyingKey)>> {
    validate::validate_agent_id_shape(agent_id)?;
    let pub_path = agent_pub_path(dir, agent_id);
    let Some(parent) = pub_path.parent() else {
        return Ok(Vec::new());
    };
    if !parent.exists() {
        return Ok(Vec::new());
    }
    enforce_key_path_chain_secure(dir, &pub_path)?;
    let Some(pub_file_name) = pub_path.file_name().and_then(std::ffi::OsStr::to_str) else {
        return Ok(Vec::new());
    };
    let archive_prefix = format!("{pub_file_name}.");

    let mut entries: Vec<(i64, VerifyingKey)> = Vec::new();
    for entry in fs::read_dir(parent)
        .with_context(|| format!("reading key directory {}", parent.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix(&archive_prefix) else {
            continue;
        };
        // Archived names are `<id>.pub.<unix_secs>` or `<id>.pub.<unix_secs>-<N>`.
        let ts_str = match rest.split_once('-') {
            Some((ts_part, suffix)) => {
                if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                ts_part
            }
            None => rest,
        };
        let Ok(archive_ts) = ts_str.parse::<i64>() else {
            continue;
        };
        let path = entry.path();
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(
                    agent_id = %agent_id,
                    path = %path.display(),
                    error = %e,
                    "archived public key unreadable — skipping (NHI-P0-3)"
                );
                continue;
            }
        };
        if bytes.len() != PUBLIC_KEY_LEN {
            tracing::warn!(
                agent_id = %agent_id,
                path = %path.display(),
                len = bytes.len(),
                "archived public key has invalid length — skipping (NHI-P0-3)"
            );
            continue;
        }
        let mut key_bytes = [0u8; PUBLIC_KEY_LEN];
        key_bytes.copy_from_slice(&bytes);
        let Ok(vk) = VerifyingKey::from_bytes(&key_bytes) else {
            tracing::warn!(
                agent_id = %agent_id,
                path = %path.display(),
                "archived public key is not a valid Ed25519 point — skipping (NHI-P0-3)"
            );
            continue;
        };
        entries.push((archive_ts, vk));
    }

    // Sort newest-first, then deduplicate by raw 32-byte key keeping newest ts.
    entries.sort_by(|a, b| b.0.cmp(&a.0));
    let mut seen: Vec<[u8; PUBLIC_KEY_LEN]> = Vec::with_capacity(entries.len());
    entries.retain(|(_, vk)| {
        let raw = vk.to_bytes();
        if seen.contains(&raw) {
            false
        } else {
            seen.push(raw);
            true
        }
    });
    Ok(entries)
}
