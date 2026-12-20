// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 checkpoint resolution signing and verification helpers lifted from
//! `src/checkpoints/mod.rs` so `governance` (L1) verifies and signs checkpoint
//! resolutions without upward edges into `checkpoints` (L3).
//!
//! `src/checkpoints/mod.rs` retains `pub use` / `pub(crate) use` shims.

use crate::identity::keypair::AgentKeypair;
use crate::identity::sign::{SignableCheckpointResolution, sign_checkpoint_resolution};
use crate::identity::verify::verify_checkpoint_resolution;
use crate::models::Checkpoint;

/// Build the [`SignableCheckpointResolution`] view of a [`Checkpoint`].
///
/// FED-RQ-01 (#1936) — also consumed by the federation receive funnel to
/// re-derive canonical bytes for inbound resolution verification.
#[must_use]
pub(crate) fn resolution_signable(cp: &Checkpoint) -> SignableCheckpointResolution<'_> {
    SignableCheckpointResolution {
        checkpoint_id: &cp.id,
        namespace: &cp.namespace,
        state: cp.state.as_str(),
        resolved_by: cp.resolved_by.as_deref().unwrap_or(""),
        resolution: cp.resolution.as_deref(),
        resolved_at: cp.resolved_at.unwrap_or(0),
    }
}

/// Sign `cp`'s resolution in place with `keypair`'s private key.
///
/// # Errors
/// Returns the [`sign_checkpoint_resolution`] error when `keypair` is
/// public-only (`can_sign() == false`) or the CBOR encode fails.
pub fn sign_resolution_into(cp: &mut Checkpoint, keypair: &AgentKeypair) -> anyhow::Result<()> {
    let sig = sign_checkpoint_resolution(keypair, &resolution_signable(cp))?;
    cp.signature = sig;
    cp.resolver_pubkey = keypair.public.to_bytes().to_vec();
    Ok(())
}

/// Verify `cp`'s resolution attestation against its embedded `resolver_pubkey`.
///
/// Returns `false` for unattested checkpoints or invalid signatures. Never panics.
#[must_use]
pub fn verify(cp: &Checkpoint) -> bool {
    if cp.signature.is_empty() || cp.resolver_pubkey.is_empty() {
        return false;
    }
    verify_checkpoint_resolution(&resolution_signable(cp), &cp.signature, &cp.resolver_pubkey)
}
