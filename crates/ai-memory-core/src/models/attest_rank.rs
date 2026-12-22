// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 trust-ranking order for [`AttestLevel`] values (lifted from
//! `src/mcp/tools/recall_decorate.rs` so `store` (L3) depends downward).

use crate::models::AttestLevel;

/// Rank an [`AttestLevel`] from weakest (`0`) to strongest (`2`).
#[must_use]
pub const fn attest_rank(level: AttestLevel) -> u8 {
    // v0.7.0 #1430 fix: new SignedByPeer (L4 capture_turn) + DaemonSigned
    // (governance audit) variants ranked alongside the original 3.
    // Ranking semantics:
    //   - Unsigned     (0) — no signature, lowest trust
    //   - SelfSigned   (1) — writer-local signature
    //   - DaemonSigned (1) — substrate-self signature on its own
    //                        audit emission (semantically equivalent
    //                        rank to SelfSigned — daemon writing about
    //                        its own actions)
    //   - SignedByPeer (2) — host-supplied signature, allowlist-verified
    //                        (equivalent rank to PeerAttested: both
    //                        require an external pubkey enrollment +
    //                        signature verification)
    //   - PeerAttested (2) — federation H3 inbound, allowlist-verified
    match level {
        AttestLevel::Unsigned => 0,
        // RecorderSigned (v0.9.0 G9 #1826) — the substrate's own recorder-role
        // signature on its own governance-audit emission; same rank as
        // DaemonSigned (substrate self-signature, distinct role key).
        // LineageSigned (v0.9.0 G13 #1828) — an identity-lineage witness
        // row's succession signature: signed by the agent's own retiring
        // key over its own handoff, so it ranks with the writer-local
        // self-signature class (it never appears on recall rows in
        // practice — the level is exclusive to signed_events witnesses).
        AttestLevel::SelfSigned
        | AttestLevel::DaemonSigned
        | AttestLevel::RecorderSigned
        | AttestLevel::LineageSigned => 1,
        AttestLevel::PeerAttested | AttestLevel::SignedByPeer => 2,
    }
}
