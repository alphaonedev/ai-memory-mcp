// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Keystore lifecycle verbs (`generate`, `import`, `list`, `export-pub`) for `ai-memory identity`.

use super::types::{
    ARCHIVED_PUB_FIELD, IMPORT_REFUSED_DIFFERENT_KEY, PUBLIC_KEY_B64_FIELD, resolve_id,
    write_archived_prior_pub_line,
};
use crate::cli::CliOutput;
use crate::identity::keypair;
use crate::validate;
use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};

/// Unforgeable proof (private fields, constructible ONLY by
/// [`decide_import_slot`]) that no different key exists for `kp.agent_id` in
/// `dir` and that writing `kp` to disk is permitted (#10110, CBC-03/05).
#[must_use]
pub(super) struct FreshImportProof<'a> {
    dir: &'a Path,
    kp: &'a keypair::AgentKeypair,
}

/// Exhaustive decision for `identity import` before touching disk (#10110,
/// CBC-04). There is no boolean "exists" flag a caller can ignore: the write
/// helper [`persist_fresh_import`] accepts ONLY [`FreshImportProof`].
#[must_use]
pub(super) enum ImportDecision<'a> {
    /// No key (or only a matching orphaned private half) exists — safe to write.
    Fresh(FreshImportProof<'a>),
    /// The existing public key on disk matches the imported public key — no-op.
    Identical,
    /// A different key already exists on disk — refuse and write nothing.
    RefusedDifferentKey { existing_path: PathBuf },
}

/// Classify `dir`'s key slot for `kp.agent_id` BEFORE any write (#10110).
/// Fails closed if existing key files are unreadable, corrupt, or under an
/// insecure directory chain.
pub(super) fn decide_import_slot<'a>(
    dir: &'a Path,
    kp: &'a keypair::AgentKeypair,
) -> Result<ImportDecision<'a>> {
    let pub_path = keypair::agent_pub_path(dir, &kp.agent_id);
    match std::fs::symlink_metadata(&pub_path) {
        Ok(_) => {
            let existing = keypair::load_public(&kp.agent_id, dir)?;
            if existing.to_bytes() == kp.public.to_bytes() {
                Ok(ImportDecision::Identical)
            } else {
                Ok(ImportDecision::RefusedDifferentKey {
                    existing_path: pub_path,
                })
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let priv_path = keypair::agent_priv_path(dir, &kp.agent_id);
            match std::fs::symlink_metadata(&priv_path) {
                Err(pe) if pe.kind() == std::io::ErrorKind::NotFound => {
                    Ok(ImportDecision::Fresh(FreshImportProof { dir, kp }))
                }
                Ok(_) => {
                    keypair::enforce_key_path_chain_secure(dir, &priv_path)?;
                    let priv_bytes = zeroize::Zeroizing::new(
                        keypair::read_raw_key_file(&priv_path).with_context(|| {
                            format!("reading existing private key {}", priv_path.display())
                        })?,
                    );
                    let existing_pub = SigningKey::from_bytes(&priv_bytes).verifying_key();
                    if existing_pub.to_bytes() == kp.public.to_bytes() {
                        Ok(ImportDecision::Fresh(FreshImportProof { dir, kp }))
                    } else {
                        Ok(ImportDecision::RefusedDifferentKey {
                            existing_path: priv_path,
                        })
                    }
                }
                Err(pe) => Err(pe).with_context(|| {
                    format!("checking existing private key {}", priv_path.display())
                }),
            }
        }
        Err(e) => {
            Err(e).with_context(|| format!("checking existing public key {}", pub_path.display()))
        }
    }
}

/// The sole write funnel for `identity import`: accepts ONLY a
/// [`FreshImportProof`] minted by [`decide_import_slot`] (#10110).
pub(super) fn persist_fresh_import(proof: FreshImportProof<'_>) -> Result<()> {
    if proof.kp.private.is_some() {
        keypair::save(proof.kp, proof.dir)
    } else {
        keypair::save_public_only(proof.kp, proof.dir)
    }
}

/// Exhaustively execute an [`ImportDecision`]: only `Fresh` writes to disk,
/// `Identical` is a no-op, and `RefusedDifferentKey` bails with
/// [`IMPORT_REFUSED_DIFFERENT_KEY`] (#10110).
pub(super) fn apply_import_decision(decision: ImportDecision<'_>) -> Result<()> {
    match decision {
        ImportDecision::Fresh(proof) => persist_fresh_import(proof),
        ImportDecision::Identical => Ok(()),
        ImportDecision::RefusedDifferentKey { existing_path } => bail!(
            "{IMPORT_REFUSED_DIFFERENT_KEY} (existing key at {})",
            existing_path.display()
        ),
    }
}

pub(super) fn generate(
    dir: &Path,
    explicit_agent_id: Option<&str>,
    force: bool,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // `identity generate` is an internal-bootstrap surface that must
    // legitimately accept [`validate::RESERVED_AGENT_IDS`] sentinels
    // (the daemon's own self-signing keypair label
    // `DAEMON_KEYPAIR_LABEL` = "daemon", the federation-catchup label,
    // etc.). Use [`validate::validate_agent_id_shape`] (shape-only,
    // doesn't reject reserved sentinels) for the explicit caller path,
    // bypassing the strict [`validate::validate_agent_id`] that
    // `resolve_id` → `identity::resolve_agent_id` applies. The
    // wire-side ingress boundaries (HTTP body, MCP tool param) still
    // strict-validate at their own boundary — this carve-out is
    // CLI-key-generation-only. Closes #1234 (RCA: this site was
    // missed when #977 introduced RESERVED_AGENT_IDS + the
    // shape/wire split).
    let id = match explicit_agent_id {
        Some(explicit) if !explicit.is_empty() => {
            validate::validate_agent_id_shape(explicit)?;
            explicit.to_string()
        }
        _ => resolve_id(explicit_agent_id)?,
    };
    let pub_path = dir.join(format!("{id}.pub"));
    // Round-4 — refuse-by-default. The pre-Round-4 default was OVERWRITE,
    // which let a typo silently rotate (and destroy) a daemon or peer
    // keypair. Now `generate` refuses if a key already exists; the
    // operator must pass `--force` to opt into rotation. The legacy
    // `--no-overwrite` flag is preserved as a hidden no-op for
    // backward compatibility with scripts that invoked it.
    if !force && pub_path.exists() {
        bail!(
            "keypair for {id} already exists at {} (pass --force to rotate; refused by default to prevent accidental key overwrite)",
            pub_path.display()
        );
    }
    // #1679 — a `--force` rotation over an EXISTING key goes through
    // `keypair::rotate`, which archives the prior PUBLIC key to a
    // timestamped sibling BEFORE overwriting (so the verification anchor
    // for historical signed_events is not silently destroyed; the old
    // PRIVATE key is destroyed by the overwrite = forward security). A
    // first-time create (no existing key) is the plain generate+save.
    let (kp, archived_pub) = if force && pub_path.exists() {
        let outcome = keypair::rotate(&id, dir)?;
        (keypair::load(&id, dir)?, Some(outcome.archived_pub))
    } else {
        let kp = keypair::generate(&id)?;
        keypair::save(&kp, dir)?;
        (kp, None)
    };
    if json_out {
        let mut obj = serde_json::json!({
            "generated": true,
            "rotated": archived_pub.is_some(),
            "agent_id": id,
            "key_dir": dir,
            (PUBLIC_KEY_B64_FIELD): kp.public_base64(),
        });
        if let Some(ref ap) = archived_pub {
            obj[ARCHIVED_PUB_FIELD] = serde_json::json!(ap.display().to_string());
        }
        writeln!(out.stdout, "{obj}")?;
    } else {
        let verb = if archived_pub.is_some() {
            "rotated"
        } else {
            "generated"
        };
        writeln!(out.stdout, "{verb} keypair for {id}")?;
        writeln!(out.stdout, "  key_dir = {}", dir.display())?;
        writeln!(out.stdout, "  pub_b64 = {}", kp.public_base64())?;
        if let Some(ref ap) = archived_pub {
            write_archived_prior_pub_line(out, ap)?;
        }
    }
    Ok(())
}

pub(super) fn import(
    dir: &Path,
    agent_id: &str,
    pub_path: &Path,
    priv_path: Option<&Path>,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    crate::validate::validate_agent_id(agent_id)?;
    let pub_bytes = keypair::read_raw_key_file(pub_path)
        .with_context(|| format!("reading --pub {}", pub_path.display()))?;
    let public = ed25519_dalek::VerifyingKey::from_bytes(&pub_bytes)
        .with_context(|| "decoding imported public key".to_string())?;

    let private = if let Some(p) = priv_path {
        let priv_bytes = keypair::read_raw_key_file(p)
            .with_context(|| format!("reading --priv {}", p.display()))?;
        let signing = SigningKey::from_bytes(&priv_bytes);
        // Cross-check before persisting — refuse mismatched pairs.
        if signing.verifying_key().to_bytes() != public.to_bytes() {
            bail!(
                "imported --priv {} does not match --pub {}",
                p.display(),
                pub_path.display()
            );
        }
        Some(signing)
    } else {
        None
    };

    let kp = keypair::AgentKeypair {
        agent_id: agent_id.to_string(),
        public,
        private,
    };
    let decision = decide_import_slot(dir, &kp)?;
    apply_import_decision(decision)?;

    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "imported": true,
                "agent_id": agent_id,
                "key_dir": dir,
                "private_imported": kp.private.is_some(),
                (PUBLIC_KEY_B64_FIELD): kp.public_base64(),
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "imported keypair for {agent_id} (private={})",
            if kp.private.is_some() { "yes" } else { "no" }
        )?;
        writeln!(out.stdout, "  key_dir = {}", dir.display())?;
        writeln!(out.stdout, "  pub_b64 = {}", kp.public_base64())?;
    }
    Ok(())
}

pub(super) fn list(dir: &Path, json_out: bool, out: &mut CliOutput<'_>) -> Result<()> {
    let keys = keypair::list(dir)?;
    if json_out {
        let entries: Vec<_> = keys
            .iter()
            .map(|k| {
                serde_json::json!({
                    "agent_id": k.agent_id,
                    (PUBLIC_KEY_B64_FIELD): k.public_base64(),
                })
            })
            .collect();
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "count": entries.len(),
                "key_dir": dir,
                "keys": entries,
            })
        )?;
    } else if keys.is_empty() {
        writeln!(out.stdout, "no keypairs in {}", dir.display())?;
    } else {
        for k in &keys {
            writeln!(out.stdout, "{}  {}", k.agent_id, k.public_base64())?;
        }
        writeln!(out.stdout, "{} keypair(s) in {}", keys.len(), dir.display())?;
    }
    Ok(())
}

pub(super) fn export_pub(
    dir: &Path,
    agent_id: &str,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let kp = keypair::load(agent_id, dir)?;
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "agent_id": agent_id,
                (PUBLIC_KEY_B64_FIELD): kp.public_base64(),
            })
        )?;
    } else {
        // Plain text path: just the base64 — pipe-friendly for
        // `ai-memory identity export-pub --agent-id alice | xclip`.
        writeln!(out.stdout, "{}", kp.public_base64())?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// v0.9.0 G13 (#1828) — identity-lineage verbs.
//
// Honest scope (C7): single-node key-ROTATION survival. NOT key-loss
// resilience (the recovery VERIFY path lands in v1.0), and invisible
// cross-host (federation peers resolve via the on-disk key store, not
// this chain). Advisory-only (C6): the attest_write enforcement path
// keeps reading the flat `metadata.agent_pubkey`, which every lineage
// append keeps in sync.
// ---------------------------------------------------------------------------
