// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 checkpoint resolution signing and verification helpers lifted from
//! `src/checkpoints/mod.rs` so `governance` (L1) verifies and signs checkpoint
//! resolutions without upward edges into `checkpoints` (L3).
//!
//! `src/checkpoints/mod.rs` retains `pub use` / `pub(crate) use` shims.

use crate::identity::keypair::AgentKeypair;
use crate::identity::sign::{
    SignableCheckpointResolution, SignableCheckpointResolutionV2, checkpoint_condition_sha256,
    sign_checkpoint_resolution_v2,
};
use crate::identity::verify::verify_checkpoint_resolution_v2_or_v1;
use crate::models::Checkpoint;

/// Build the [`SignableCheckpointResolution`] v1 view of a [`Checkpoint`].
///
/// FED-RQ-01 (#1936) — also consumed by the federation receive funnel to
/// re-derive canonical bytes for inbound resolution verification.
#[must_use]
pub fn resolution_signable(cp: &Checkpoint) -> SignableCheckpointResolution<'_> {
    SignableCheckpointResolution {
        checkpoint_id: &cp.id,
        namespace: &cp.namespace,
        state: cp.state.as_str(),
        resolved_by: cp.resolved_by.as_deref().unwrap_or(""),
        resolution: cp.resolution.as_deref(),
        resolved_at: cp.resolved_at.unwrap_or(0),
    }
}

/// `#10830` (`S3-P2-2`) — build the [`SignableCheckpointResolutionV2`] view of
/// `cp`, committing `condition_sha256` and `resolution_note` alongside v1.
#[must_use]
pub fn resolution_signable_v2<'a>(
    cp: &'a Checkpoint,
    condition_sha256: &'a [u8; 32],
) -> SignableCheckpointResolutionV2<'a> {
    SignableCheckpointResolutionV2 {
        v1: resolution_signable(cp),
        condition_sha256,
        resolution_note: cp.resolution_note.as_deref(),
    }
}

/// Sign `cp`'s resolution in place with `keypair`'s private key using
/// `SignableCheckpointResolutionV2` (`_dst = "ai-memory/checkpoint-resolution/v2"`).
///
/// # Errors
/// Returns the [`sign_checkpoint_resolution_v2`] error when `keypair` is
/// public-only (`can_sign() == false`) or the CBOR encode fails.
pub fn sign_resolution_into(cp: &mut Checkpoint, keypair: &AgentKeypair) -> anyhow::Result<()> {
    let cond_hash = checkpoint_condition_sha256(&cp.condition);
    let sig = sign_checkpoint_resolution_v2(keypair, &resolution_signable_v2(cp, &cond_hash))?;
    cp.signature = sig;
    cp.resolver_pubkey = keypair.public.to_bytes().to_vec();
    Ok(())
}

/// Verify `cp`'s resolution attestation against its embedded `resolver_pubkey`
/// (accepts v2 first, with legacy v1 fallback).
///
/// Returns `false` for unattested checkpoints or invalid signatures. Never panics.
#[must_use]
pub fn verify(cp: &Checkpoint) -> bool {
    if cp.signature.is_empty() || cp.resolver_pubkey.is_empty() {
        return false;
    }
    let cond_hash = checkpoint_condition_sha256(&cp.condition);
    verify_checkpoint_resolution_v2_or_v1(
        &resolution_signable_v2(cp, &cond_hash),
        &cp.signature,
        &cp.resolver_pubkey,
    )
}
