// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed `PreCompaction` decision-gate seam (`#2637` / `#10749`).
//!
//! Extracted from `src/curator/compaction.rs` so `compaction.rs` stays under
//! its base line count and `curator` (L4) never depends upward on `mcp` (L5).
//! The default gate **fails closed** — refusing every destructive
//! hard-DELETE consolidation merge unless an L5 caller explicitly injects the
//! live MCP enforcement gate (or a test explicitly injects a stub).

use std::sync::Arc;

/// Error message returned by [`FailClosedPreCompactionGate`].
pub const PRE_COMPACTION_GATE_UNWIRED: &str =
    "pre_compaction gate not wired — refusing destructive consolidation merge (fail-closed, #2637)";

/// Seam consulted before a destructive hard-DELETE consolidation merge.
pub trait PreCompactionGate: Send + Sync {
    /// Return `Ok(())` to allow the destructive merge or `Err(reason)` to abort it.
    fn check(&self, namespaces: &[String], payload: &serde_json::Value) -> anyhow::Result<()>;
}

impl<F> PreCompactionGate for F
where
    F: Fn(&[String], &serde_json::Value) -> anyhow::Result<()> + Send + Sync,
{
    fn check(&self, namespaces: &[String], payload: &serde_json::Value) -> anyhow::Result<()> {
        self(namespaces, payload)
    }
}

/// Default fail-closed [`PreCompactionGate`]: refuses every destructive merge
/// when an L5 caller has not wired the live MCP `pre_compaction` gate (#2637).
pub struct FailClosedPreCompactionGate;

impl PreCompactionGate for FailClosedPreCompactionGate {
    fn check(&self, _namespaces: &[String], _payload: &serde_json::Value) -> anyhow::Result<()> {
        Err(anyhow::anyhow!(PRE_COMPACTION_GATE_UNWIRED))
    }
}

/// Return the default fail-closed [`PreCompactionGate`].
#[must_use]
pub(crate) fn default_pre_compaction_gate() -> Arc<dyn PreCompactionGate> {
    Arc::new(FailClosedPreCompactionGate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_gate_fails_closed_2637() {
        let gate = default_pre_compaction_gate();
        let err = gate
            .check(&["ns".to_string()], &serde_json::json!({}))
            .expect_err("unwired pre_compaction gate must fail closed (#2637)")
            .to_string();
        assert!(err.contains("fail-closed"), "got: {err}");
        assert!(err.contains("#2637"), "got: {err}");
    }
}
