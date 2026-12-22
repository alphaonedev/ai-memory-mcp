// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Test-only hook slots so root's `recover::in_tx_fault` harness drives the
//! extracted `ai-memory-store-sqlite` crate without adding any runtime hooks
//! or env var reads to shipped artifacts.

use std::sync::OnceLock;

type InTxFaultHook = fn(&str);

static IN_TX_FAULT_HOOK: OnceLock<InTxFaultHook> = OnceLock::new();

/// Install the `#3152` in-transaction fault hook (first-writer-wins).
pub fn set_in_tx_fault_hook(hook: InTxFaultHook) {
    let _ = IN_TX_FAULT_HOOK.set(hook);
}

/// Invoke the `#3152` in-transaction fault point if installed.
pub fn patched_before_lifecycle(id: &str) {
    if let Some(hook) = IN_TX_FAULT_HOOK.get() {
        hook(id);
    }
}
