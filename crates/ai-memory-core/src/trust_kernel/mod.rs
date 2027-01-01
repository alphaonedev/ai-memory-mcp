// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure Layer-L0 Ecosystem Trust Kernel (`#10874` / `#10882` — Pre-`v1.1.0` GA).
//!
//! Zero I/O, zero `unsafe`, zero network/DB/crypto-asm dependencies. Every
//! function in this module is:
//! 1. Called directly by live production security gates across `ai-memory-core`
//!    and `ai-memory-security` (zero duplicate "proof-only" logic).
//! 2. Verified at the Rust MIR level by Kani (`cargo kani -p ai-memory-mcp-core`).
//! 3. Proved unbounded (`0 → ∞`) in Lean 4 (`proofs/lean/EcosystemTrustKernel.lean`,
//!    `0 sorry`, `0` custom axioms, `0 native_decide`).
//! 4. Cross-checked bit-for-bit against Lean's compiled executable oracle
//!    (`proofs/lean/ecosystem_diff_oracle.csv`) on every `cargo test`.

pub mod audit_chain;
pub mod boid_quorum;
pub mod global_posture_and_tools;
pub mod pqc_suite;
pub mod quorum_and_cap;
pub mod sovereign_export;
pub mod swarm_fsm;
pub mod visibility_iso;

#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod oracle_tests;
