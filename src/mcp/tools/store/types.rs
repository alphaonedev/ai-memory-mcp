// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Leaf types and shared constants for the `memory_store` pipeline.
//!
//! Kept in a dedicated leaf module so sibling stages (`embed`,
//! `legacy_classifier`, `synthesis`) never depend back on `store/mod.rs`,
//! keeping the `src/mcp/` module graph strictly acyclic.

/// Minimum content length (bytes) before the post-store autonomy hook
/// will invoke LLM `auto_tag` / `detect_contradiction`. Below this the
/// LLM round-trip cost exceeds the informational payoff. Shared
/// across the per-stage sub-modules.
pub(super) const AUTONOMY_MIN_CONTENT_LEN: usize = 50;

/// How the incoming `memory_store` was attested before any detour (#10011).
/// A detour that rewrites an existing row through `db::update` (which never
/// mints, #3420) must re-seal that row for every signed variant, so the
/// merged row is never committed as `claimed` (CBC-02, CBC-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IncomingAttestation {
    /// The stdio session signer sealed the write (#9926).
    SessionSealed,
    /// The caller presented a v1 `signature` or a v2 `write_v2` envelope.
    CallerSigned,
    /// No signature and no session signer for this agent: lands `claimed`.
    Unsigned,
}

impl IncomingAttestation {
    /// Re-seal row `id` after a detour rewrote it, inside the caller's write
    /// transaction. `Unsigned` keeps the `db::update` outcome unchanged and
    /// returns `None`; every signed variant returns the seal proof.
    ///
    /// # Errors
    ///
    /// The exact refusal of
    /// [`crate::identity::session_signer::reseal_row_sync`].
    pub(super) fn reseal_merged_row(
        self,
        conn: &rusqlite::Connection,
        id: &str,
        agent_id: &str,
    ) -> Result<Option<crate::identity::session_signer::Resealed>, String> {
        match self {
            Self::SessionSealed | Self::CallerSigned => {
                crate::identity::session_signer::reseal_row_sync(conn, id, agent_id).map(Some)
            }
            Self::Unsigned => Ok(None),
        }
    }
}
