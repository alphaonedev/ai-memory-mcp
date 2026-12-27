// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` (`PQC-P1-4`) — explicit recovery-key rotation (`keys rotate-recovery`):
//! re-wrap every per-agent at-rest escrow (`*.x25519.escrow`) and every
//! scope-key record escrow stanza (`scope-keys/*.scope.*.json`) under a fresh
//! or operator-supplied recovery public key, archive the retired
//! `recovery.x25519.pub`, and enroll the new `recovery.x25519.pub`.
//!
//! All existing escrows and scope-key records are unwrapped and verified in
//! memory BEFORE any file on disk is modified, so a wrong `--old-recovery-key`
//! or a corrupted escrow fails closed with zero partial rotation.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::Serialize;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize as _, Zeroizing};

use super::{
    ESCROW_SEPARATOR, ESCROW_WHAT, Envelope, MODE_PRIVATE, RECOVERY_PUBLIC_WHAT,
    X25519_ESCROW_SUFFIX, decrypt_bytes, encrypt_bytes, load_recovery_pubkey, load_recovery_secret,
    read_32, read_regular_file_bounded, recovery_pub_path,
};
use crate::encryption::fingerprint_public_bytes;
use crate::encryption::scope::store::{FileScopeKeyStore, SCOPE_KEY_SUBDIR};
use crate::models::fs_durability::{Durability, NotDurableReport};

/// Maximum directory depth scanned for per-agent `*.x25519.escrow` files
/// (mirrors `row_attest_anchor::MAX_ANCHOR_DEPTH`).
const MAX_SCAN_DEPTH: usize = 8;
/// Maximum directory entries visited while scanning for escrows (bounded cost).
const MAX_SCAN_ENTRIES: usize = 65_536;
/// Maximum byte length of one `.x25519.escrow` envelope file (an agent escrow
/// is ~100–250 bytes; 4 KiB caps memory against hostile/corrupt huge files).
const MAX_ESCROW_FILE_BYTES: usize = 4_096;
/// Maximum collision retries when archiving a retired recovery public key.
const MAX_ARCHIVE_SUFFIX_ATTEMPTS: u32 = 10_000;
/// Operator-facing label for a newly minted recovery private key file.
const NEW_RECOVERY_PRIVATE_WHAT: &str = "new recovery private key";

/// Target new recovery key source for [`rotate_recovery_key`].
#[derive(Debug, Clone)]
pub enum RotateRecoveryTarget {
    /// Mint a fresh X25519 recovery keypair and write its private half
    /// exclusively (`0o600`, `create_new`) to this path.
    MintTo(PathBuf),
    /// Re-wrap to an already-minted recovery public key file (32 raw bytes).
    ExistingPubFile(PathBuf),
}

/// Structured outcome of [`rotate_recovery_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RotateRecoveryReport {
    /// True when no files were written (`--dry-run`).
    pub dry_run: bool,
    /// Fingerprint of the retired recovery public key.
    pub old_recovery_fingerprint: String,
    /// Fingerprint of the new recovery public key (`None` for `--dry-run` with `MintTo`).
    pub new_recovery_fingerprint: Option<String>,
    /// Path where the retired `recovery.x25519.pub` was archived (`None` on `dry_run`).
    pub archived_old_pub_path: Option<PathBuf>,
    /// Path of the newly minted recovery private key (`None` on `dry_run` or `ExistingPubFile`).
    pub new_recovery_key_path: Option<PathBuf>,
    /// Agent ids whose `.x25519.escrow` files were (or would be) re-wrapped.
    pub rewrapped_agents: Vec<String>,
    /// Scope-key `(namespace, epoch)` records whose escrow stanzas were (or would be) re-wrapped.
    pub rewrapped_scope_records: Vec<(String, u32)>,
}

/// One validated in-memory agent escrow ready to re-wrap.
struct VerifiedAgentEscrow {
    agent_id: String,
    escrow_path: PathBuf,
    secret_bytes: Zeroizing<[u8; super::X25519_KEY_LEN]>,
}

fn collect_escrow_files(
    root: &Path,
    dir: &Path,
    prefix: &str,
    depth: usize,
    seen: &mut usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    crate::identity::keypair::enforce_key_dir_secure(dir)?;
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("listing escrow directory {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("iterating key directory {}", dir.display()))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        *seen = seen.saturating_add(1);
        if *seen > MAX_SCAN_ENTRIES {
            bail!(
                "key directory {} exceeds maximum entry cap ({MAX_SCAN_ENTRIES}); refusing rotation",
                root.display()
            );
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with('.') || (depth == 0 && name == SCOPE_KEY_SUBDIR) {
            continue;
        }
        let path = entry.path();
        let ty = entry
            .file_type()
            .with_context(|| format!("stat {}", path.display()))?;
        if let Some(stem) = name.strip_suffix(X25519_ESCROW_SUFFIX)
            && !stem.is_empty()
        {
            if !ty.is_file() {
                bail!(
                    "at-rest key escrow {} is not a regular file (refusing symlink/FIFO/special file)",
                    path.display()
                );
            }
            out.push((format!("{prefix}{stem}"), path));
            continue;
        }
        if ty.is_symlink() {
            continue;
        }
        if ty.is_dir() && depth < MAX_SCAN_DEPTH {
            let nested = format!("{prefix}{name}/");
            collect_escrow_files(root, &path, &nested, depth + 1, seen, out)?;
        }
    }
    Ok(())
}

fn unwrap_and_verify_agent_escrow(
    dir: &Path,
    agent_id: &str,
    escrow_path: &Path,
    old_secret: &StaticSecret,
) -> Result<VerifiedAgentEscrow> {
    crate::identity::keypair::enforce_key_path_chain_secure(dir, escrow_path)?;
    let Some(bytes) = read_regular_file_bounded(
        escrow_path,
        "at-rest key escrow",
        MAX_ESCROW_FILE_BYTES,
        true,
    )?
    else {
        bail!(
            "at-rest key escrow {} disappeared during rotation",
            escrow_path.display()
        );
    };
    let envelope = Envelope::from_bytes(&bytes)
        .with_context(|| format!("parsing at-rest key escrow {}", escrow_path.display()))?;
    let mut plaintext = decrypt_bytes(&envelope, old_secret).with_context(|| {
        format!(
            "unwrapping {} — old recovery key does not match or escrow is corrupt",
            escrow_path.display()
        )
    })?;
    let Some(sep) = plaintext.iter().position(|b| *b == ESCROW_SEPARATOR) else {
        plaintext.zeroize();
        bail!(
            "escrow {} is malformed (missing agent separator)",
            escrow_path.display()
        );
    };
    if &plaintext[..sep] != agent_id.as_bytes()
        || plaintext.len() != sep + 1 + super::X25519_KEY_LEN
    {
        let named = String::from_utf8_lossy(&plaintext[..sep]).into_owned();
        plaintext.zeroize();
        bail!(
            "escrow {} was wrapped for agent {named:?}, not {agent_id:?}; refusing rotation",
            escrow_path.display()
        );
    }
    let mut raw = [0u8; super::X25519_KEY_LEN];
    raw.copy_from_slice(&plaintext[sep + 1..]);
    plaintext.zeroize();
    let secret_bytes = Zeroizing::new(raw);
    raw.zeroize();

    // Cross-check against live `.x25519.pub` when present so a stale/mismatched
    // escrow is never silently re-wrapped as live.
    let (pub_path, _) = crate::encryption::x25519_key_paths(agent_id, dir);
    if let Some(existing_pub) = read_32(&pub_path, "x25519 public key")? {
        let derived = PublicKey::from(&StaticSecret::from(*secret_bytes));
        if derived.as_bytes() != &existing_pub {
            bail!(
                "escrow {} disagrees with live public key {}; refusing rotation",
                escrow_path.display(),
                pub_path.display()
            );
        }
    }
    Ok(VerifiedAgentEscrow {
        agent_id: agent_id.to_string(),
        escrow_path: escrow_path.to_path_buf(),
        secret_bytes,
    })
}

fn write_rewrapped_agent_escrow(
    dir: &Path,
    item: &VerifiedAgentEscrow,
    new_recovery_pub: &PublicKey,
) -> Result<crate::models::fs_durability::Durability> {
    let mut plaintext = Vec::with_capacity(item.agent_id.len() + 1 + super::X25519_KEY_LEN);
    plaintext.extend_from_slice(item.agent_id.as_bytes());
    plaintext.push(ESCROW_SEPARATOR);
    plaintext.extend_from_slice(item.secret_bytes.as_slice());
    let sealed = encrypt_bytes(&plaintext, new_recovery_pub);
    plaintext.zeroize();
    let envelope = sealed.context("re-wrapping at-rest key escrow under new recovery key")?;
    crate::identity::keypair::enforce_key_path_chain_secure(dir, &item.escrow_path)?;
    crate::identity::keypair::write_with_mode_durable(
        &item.escrow_path,
        &envelope.to_bytes(),
        MODE_PRIVATE,
        ESCROW_WHAT,
    )
    .with_context(|| format!("writing re-wrapped escrow {}", item.escrow_path.display()))
}

/// Stage `bytes` into a unique sibling file in `dest`'s parent directory with
/// `mode` + `O_NOFOLLOW | O_CLOEXEC`, `fsync` the staged file, publish
/// exclusively via `hard_link` (atomic `AlreadyExists` without overwriting even
/// a dangling symlink), ALWAYS unlink the staged sibling, and `fsync` the
/// parent directory.
fn write_exclusive_staged(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    what: &str,
) -> std::io::Result<Durability> {
    use std::io::Write as _;

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("cannot stage {what} without a parent directory"),
            )
        })?;
    let base = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("staged");
    let pid = std::process::id();
    let mut nonce = [0u8; 8];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    let nonce_hex = u64::from_le_bytes(nonce);
    let staged = parent.join(format!(".{base}.stage.{pid}.{nonce_hex:016x}"));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(mode);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut f = opts.open(&staged)?;
    let write_res = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    let link_res = std::fs::hard_link(&staged, dest);
    let _ = std::fs::remove_file(&staged);
    link_res?;
    Ok(crate::identity::keypair::sync_parent_dir(dest, what))
}

fn write_new_recovery_private_file(path: &Path, secret: &StaticSecret) -> Result<Durability> {
    let bytes = Zeroizing::new(secret.to_bytes());
    write_exclusive_staged(
        path,
        bytes.as_slice(),
        MODE_PRIVATE,
        NEW_RECOVERY_PRIVATE_WHAT,
    )
    .with_context(|| {
        format!(
            "creating new recovery private file {} (refusing to overwrite an existing file)",
            path.display()
        )
    })
}

fn archive_old_recovery_pubkey(dir: &Path, old_pub: &PublicKey) -> Result<(PathBuf, Durability)> {
    let ts = chrono::Utc::now().timestamp();
    let base = recovery_pub_path(dir);
    for attempt in 0..=MAX_ARCHIVE_SUFFIX_ATTEMPTS {
        let candidate = if attempt == 0 {
            PathBuf::from(format!("{}.{ts}", base.display()))
        } else {
            PathBuf::from(format!("{}.{ts}-{attempt}", base.display()))
        };
        if std::fs::symlink_metadata(&candidate).is_ok() {
            continue;
        }
        crate::identity::keypair::enforce_key_path_chain_secure(dir, &candidate)?;
        match write_exclusive_staged(&candidate, old_pub.as_bytes(), 0o644, RECOVERY_PUBLIC_WHAT) {
            Ok(durability) => return Ok((candidate, durability)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("archiving retired recovery pubkey {}", candidate.display())
                });
            }
        }
    }
    Err(anyhow!("exhausted recovery pubkey archive suffixes"))
}

/// Rotate the deployment recovery key under `dir` and re-wrap every per-agent
/// at-rest escrow and every scope-key record escrow stanza (#10521, `PQC-P1-4`).
///
/// # Errors
/// Fails closed BEFORE writing any file if no recovery key is enrolled,
/// `old_recovery_key` does not match `recovery.x25519.pub`, target key is
/// identical or destination file already exists, or any escrow / scope-key
/// record fails verification.
pub fn rotate_recovery_key(
    dir: &Path,
    old_recovery_key: &Path,
    target: &RotateRecoveryTarget,
    actor: &str,
    dry_run: bool,
) -> Result<RotateRecoveryReport> {
    crate::identity::keypair::enforce_key_dir_secure(dir)?;
    let Some(enrolled_old_pub) = load_recovery_pubkey(dir)? else {
        bail!(
            "no recovery key is enrolled at {} — run `{}` first",
            recovery_pub_path(dir).display(),
            super::REMEDY_ENROLL_RECOVERY_KEY
        );
    };
    let old_recovery = load_recovery_secret(old_recovery_key)?;
    let derived_old_pub = PublicKey::from(&old_recovery);
    if derived_old_pub.as_bytes() != enrolled_old_pub.as_bytes() {
        bail!(
            "old recovery private file {} does not match enrolled {}; refusing rotation",
            old_recovery_key.display(),
            recovery_pub_path(dir).display()
        );
    }
    let old_fp = fingerprint_public_bytes(enrolled_old_pub.as_bytes());

    // Pre-validate target before decrypting or writing anything.
    let (minted_secret, new_pub): (Option<StaticSecret>, Option<PublicKey>) = match target {
        RotateRecoveryTarget::MintTo(out_path) => {
            if std::fs::symlink_metadata(out_path).is_ok() {
                bail!(
                    "new recovery private key output {} already exists; refusing to overwrite",
                    out_path.display()
                );
            }
            if dry_run {
                (None, None)
            } else {
                let s = StaticSecret::random_from_rng(rand_core::OsRng);
                let p = PublicKey::from(&s);
                (Some(s), Some(p))
            }
        }
        RotateRecoveryTarget::ExistingPubFile(pub_path) => {
            let Some(bytes) = read_32(pub_path, "new recovery public key")? else {
                bail!(
                    "new recovery public key file {} does not exist",
                    pub_path.display()
                );
            };
            let pk = PublicKey::from(bytes);
            if pk.as_bytes() == enrolled_old_pub.as_bytes() {
                bail!(
                    "new recovery public key {} is identical to the currently enrolled key; \
                     refusing no-op rotation",
                    pub_path.display()
                );
            }
            (None, Some(pk))
        }
    };

    // Phase 1: discover and verify EVERY per-agent escrow in memory.
    let mut discovered = Vec::new();
    let mut seen = 0usize;
    collect_escrow_files(dir, dir, "", 0, &mut seen, &mut discovered)?;
    let mut verified_agents = Vec::with_capacity(discovered.len());
    for (agent_id, path) in &discovered {
        verified_agents.push(unwrap_and_verify_agent_escrow(
            dir,
            agent_id,
            path,
            &old_recovery,
        )?);
    }

    // Phase 1b: validate every scope-key escrow if `scope-keys/` exists.
    // On `dry_run`, use the strictly read-only preview path that NEVER creates
    // or opens `scope-keys/.lock` for writing (works on read-only directories).
    let scope_dir = dir.join(SCOPE_KEY_SUBDIR);
    let scope_present = match std::fs::symlink_metadata(&scope_dir) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_dir() {
                bail!(
                    "scope-key directory {} is not a real directory",
                    scope_dir.display()
                );
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(e).with_context(|| {
                format!("inspecting scope-key directory {}", scope_dir.display())
            });
        }
    };

    let preview_pub = new_pub.unwrap_or_else(|| {
        let dummy = StaticSecret::random_from_rng(rand_core::OsRng);
        PublicKey::from(&dummy)
    });
    let scope_preview = if scope_present {
        FileScopeKeyStore::preview_rewrap_all_escrows_readonly(dir, &old_recovery, &preview_pub)?
    } else {
        Vec::new()
    };

    let rewrapped_agents: Vec<String> =
        verified_agents.iter().map(|v| v.agent_id.clone()).collect();
    if dry_run {
        return Ok(RotateRecoveryReport {
            dry_run: true,
            old_recovery_fingerprint: old_fp,
            new_recovery_fingerprint: new_pub
                .as_ref()
                .map(|p| fingerprint_public_bytes(p.as_bytes())),
            archived_old_pub_path: None,
            new_recovery_key_path: None,
            rewrapped_agents,
            rewrapped_scope_records: scope_preview,
        });
    }

    let scope_store = if scope_present {
        Some(FileScopeKeyStore::open(dir.to_path_buf(), actor)?)
    } else {
        None
    };

    let new_pub = new_pub.ok_or_else(|| anyhow!("missing target new recovery public key"))?;
    let new_fp = fingerprint_public_bytes(new_pub.as_bytes());
    let mut report = NotDurableReport::new();

    // Phase 2a: write newly minted private key FIRST (so operator never loses it).
    let new_recovery_key_path = match (target, &minted_secret) {
        (RotateRecoveryTarget::MintTo(out_path), Some(secret)) => {
            report.note(write_new_recovery_private_file(out_path, secret)?);
            Some(out_path.clone())
        }
        _ => None,
    };

    // Phase 2b: re-wrap every per-agent escrow atomically.
    for item in &verified_agents {
        report.note(write_rewrapped_agent_escrow(dir, item, &new_pub)?);
    }

    // Phase 2c: re-wrap every scope-key escrow stanza + append RotateRecovery audit entries.
    let rewrapped_scope_records = if let Some(store) = &scope_store {
        store.rewrap_all_escrows(&old_recovery, &new_pub, false)?
    } else {
        Vec::new()
    };

    // Phase 2d: archive retired recovery.x25519.pub and atomically publish new pubkey.
    let (archived_path, arch_dur) = archive_old_recovery_pubkey(dir, &enrolled_old_pub)?;
    report.note(arch_dur);
    let pub_path = recovery_pub_path(dir);
    crate::identity::keypair::enforce_key_path_chain_secure(dir, &pub_path)?;
    report.note(
        crate::identity::keypair::write_with_mode_durable(
            &pub_path,
            new_pub.as_bytes(),
            0o644,
            RECOVERY_PUBLIC_WHAT,
        )
        .with_context(|| {
            format!(
                "updating enrolled recovery public key {}",
                pub_path.display()
            )
        })?,
    );
    report.finish()?;

    Ok(RotateRecoveryReport {
        dry_run: false,
        old_recovery_fingerprint: old_fp,
        new_recovery_fingerprint: Some(new_fp),
        archived_old_pub_path: Some(archived_path),
        new_recovery_key_path,
        rewrapped_agents,
        rewrapped_scope_records,
    })
}
