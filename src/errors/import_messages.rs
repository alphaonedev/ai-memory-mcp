// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10400 — Pure L0 per-row admin-import diagnostic formatters shared across
//! `handlers::admin`, `store::sqlite`, and `store::postgres::import_10400`.
//!
//! Lifted out of `src/handlers/errors.rs` so `store` (L3) depends downward on
//! `errors` (L0) instead of upward on `handlers` (L5). `src/handlers/errors.rs`
//! keeps a `pub(crate) use` shim for backward compatibility.

#[cfg(feature = "sal")]
pub(crate) fn import_pubkey_stripped_warning(id: &str) -> String {
    format!(
        "{id}: warning — imported agent_pubkey binding stripped; admin role is not target-agent key possession"
    )
}

#[cfg(feature = "sal")]
pub(crate) fn import_key_history_unavailable_msg() -> String {
    "import refused: destination key history unavailable".to_string()
}

#[cfg(feature = "sal")]
pub(crate) fn import_attest_refused_msg(cause: &dyn std::fmt::Display) -> String {
    format!("import refused: {cause}")
}

#[cfg(feature = "sal")]
pub(crate) fn import_pre_governance_refusal_msg(id: &str, reason: &str) -> String {
    format!("{id}: {reason}")
}

#[cfg(feature = "sal")]
pub(crate) fn import_governance_error_msg(id: &str, err: &dyn std::fmt::Display) -> String {
    format!("{id}: governance error: {err}")
}
