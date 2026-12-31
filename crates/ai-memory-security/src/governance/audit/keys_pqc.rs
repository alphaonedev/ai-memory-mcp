// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` Phase 3 — Post-quantum FIPS 204 ML-DSA-87 audit-witness custody
//! inspection and out-of-band verifying key resolution.

use anyhow::{Context as _, Result};

use super::constants::{WITNESS_KEY_LABEL, WITNESS_MLDSA87_PUBKEY_ENV};
use super::keys::witness_key_dir;

/// `#10521` Phase 3 — three-state ceremony disposition for the audit-witness
/// FIPS 204 ML-DSA-87 post-quantum signing custody.
#[derive(Debug)]
pub enum WitnessMlDsa87Custody {
    /// No ML-DSA-87 witness key material exists on disk.
    Absent,
    /// ML-DSA-87 key material exists on disk but cannot sign (corrupt, lax
    /// mode, mismatched `.mldsa87.pub`/`.mldsa87.priv`, or public-only).
    Unloadable(String),
    /// A signing-capable ML-DSA-87 witness keypair loaded cleanly.
    Signer(Box<crate::identity::mldsa87::MlDsa87Keypair>),
}

/// Inspect the audit-witness ML-DSA-87 custody (`audit-witness.mldsa87.{pub,priv}`)
/// under [`witness_key_dir`].
///
/// # Errors
/// The witness key directory cannot be resolved.
pub fn inspect_witness_mldsa87_custody() -> Result<WitnessMlDsa87Custody> {
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(WitnessMlDsa87Custody::Absent);
    }
    match crate::identity::mldsa87::load(WITNESS_KEY_LABEL, &dir) {
        Ok(kp) if kp.can_sign() => Ok(WitnessMlDsa87Custody::Signer(Box::new(kp))),
        Ok(_) => Ok(WitnessMlDsa87Custody::Unloadable(
            "public-only ml-dsa-87 witness custody (no .mldsa87.priv) — cannot sign re-anchor"
                .to_string(),
        )),
        Err(e) => {
            if crate::identity::mldsa87::mldsa87_key_material_present(WITNESS_KEY_LABEL, &dir) {
                Ok(WitnessMlDsa87Custody::Unloadable(format!("{e:#}")))
            } else {
                Ok(WitnessMlDsa87Custody::Absent)
            }
        }
    }
}

/// Load the out-of-band enrolled audit-witness ML-DSA-87 public key (2,592 raw
/// bytes). Precedence: `AI_MEMORY_WITNESS_MLDSA87_PUBKEY` env var (base64),
/// then `<witness_key_dir>/audit-witness.mldsa87.pub`.
///
/// # Errors
/// Fails if `AI_MEMORY_WITNESS_MLDSA87_PUBKEY` is set but malformed, or the
/// witness key dir cannot be resolved.
pub fn load_enrolled_witness_mldsa87_pubkey() -> Result<Option<Vec<u8>>> {
    if let Ok(v) = std::env::var(WITNESS_MLDSA87_PUBKEY_ENV) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            let bytes = crate::identity::mldsa87::decode_mldsa87_public_base64(trimmed)
                .context("decode AI_MEMORY_WITNESS_MLDSA87_PUBKEY")?;
            return Ok(Some(bytes));
        }
    }
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::mldsa87::load_public(WITNESS_KEY_LABEL, &dir) {
        Ok(public) => Ok(Some(public)),
        Err(_) => Ok(None),
    }
}
