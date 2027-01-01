// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.1 W1 / gap G29 — pre-write credential screening.
//!
//! Public L1 facade re-exporting the pure L0 credential-screening engine hosted
//! under [`crate::validate::screen`] (#10749) so `validate` (L0) enforces
//! caller-origin screening directly with zero upward dependency and zero
//! bypass window while preserving every `crate::secret_screen::*` path.

pub use crate::validate::screen::{
    KIND_DEPTH_BOUND, KIND_RESIDUAL, KIND_SIZE_BOUND, MAX_NESTED_SCREEN_DEPTH,
    MAX_VIEW_SCREEN_BYTES, METADATA_SCREEN_ATTESTATION_B64_KEYS, METADATA_SCREEN_CARVE_OUT_KEYS,
    REDACTION_PLACEHOLDER, ResidualRefusal, ScreenOutcome, SecretRefusal, SecretScreenMode,
    redact_checkpoint_for_storage, redact_for_storage, redact_memory_for_receive,
    redact_memory_for_receive_checked, redact_memory_for_storage,
    redact_memory_for_storage_checked, redact_memory_for_storage_forced, redact_metadata_values,
    redact_pending_action_for_storage, redact_signal_for_storage, screen, screen_for_caller,
    screen_json_field_for_caller, screen_metadata_values_for_caller, screen_mode,
    screen_text_field_for_caller, set_screen_mode,
};

#[cfg(test)]
pub(crate) use crate::validate::screen::{
    AWS_AKIA_PREFIX, AWS_KEY_BODY_LEN, BEARER_PREFIX, DottedRun, GITHUB_FINEGRAINED_PREFIX,
    GITHUB_PAT_PREFIX, KIND_AWS_ACCESS_KEY, KIND_BEARER_TOKEN, KIND_GITHUB_TOKEN, KIND_JWT,
    KIND_PEM_PRIVATE_KEY, MIN_PREFIXED_TOKEN_LEN, MIN_TOKEN_ENTROPY_BITS, OPENAI_KEY_PREFIX,
    PEM_BEGIN_MARKER, PEM_PRIVATE_KEY_MARKER, credential_forms, redact_jwts, scan_meter, views,
};
#[cfg(test)]
use crate::validate::{KIND_OPENAI_KEY, KIND_XAI_KEY, XAI_KEY_PREFIX};

#[cfg(test)]
#[path = "secret_screen_linear_9599_tests.rs"]
mod linear_9599_tests;

/// Screen an inbound memory before attestation and drop any presented
/// `write_signature` if the signed surface (`content` / `title`) was redacted
/// (#2340 / #2353 / #10749 Wave 5b / #10830 `SEC-P1-1`).
///
/// # Errors
///
/// Propagates [`ResidualRefusal`] fail-closed whenever any field (including
/// depth/size bounds or residual credential hits after redaction) cannot be
/// safely redacted, so callers reject the row rather than persisting raw or
/// unscreened bytes.
pub fn redact_inbound_before_attestation(
    mem: &mut crate::models::Memory,
) -> Result<bool, ResidualRefusal> {
    let screened = redact_memory_for_receive_checked(mem)?;
    Ok(apply_screened_inbound(mem, screened))
}

/// Pure core of [`redact_inbound_before_attestation`].
pub fn apply_screened_inbound(
    mem: &mut crate::models::Memory,
    screened: Option<crate::models::Memory>,
) -> bool {
    let Some(screened) = screened else {
        return false;
    };
    let signed_surface_mutated = screened.content != mem.content || screened.title != mem.title;
    *mem = screened;
    if !ai_memory_core::trust_kernel::egress_and_screen::should_drop_write_signature_after_screen(
        signed_surface_mutated,
    ) {
        return false;
    }
    let dropped = mem.metadata.as_object_mut().is_some_and(|obj| {
        obj.remove(crate::models::field_names::WRITE_SIGNATURE)
            .is_some()
    });
    if dropped {
        tracing::warn!(
            target: ai_memory_core::ATTESTATION_TRACE_TARGET,
            memory_id = %mem.id,
            "sync_push: secret screen redacted the SIGNED surface of an inbound \
             relayed memory; dropping the presented write_signature (it covers raw \
             bytes this node will not persist) so the row cannot land falsely \
             agent_attested (#2340). Origin should redact-before-sign (#1801)."
        );
    }
    signed_surface_mutated
}
