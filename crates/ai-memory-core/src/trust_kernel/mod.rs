// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 Ecosystem Trust Kernel (`#10874` / `#10882`) — 17 Security-Critical
//! Pillars verified by BOTH Kani Rust MIR model checking AND unbounded Lean 4
//! theorems with compiled kernel `AxiomAudit` + Rust ↔ Lean differential oracles.
//!
//! Every module in this package contains pure, zero-I/O decision logic called
//! directly by live production security gates across `ai-memory-core`,
//! `ai-memory-security`, `ai-memory-federation`, `ai-memory-http`,
//! `ai-memory-sal`, `ai-memory-store-sqlite`, `ai-memory-store-postgres`, and
//! `src/daemon_runtime`.
//!
//! - **Pillar 1**: `crates/ai-memory-a2a` (A2A 1.0 + PQC attestation, JWS, URL, RPC, SSE)
//! - **Pillar 2** ([`boid_quorum`]): M-13 Boid anti-echo quorum + `asi-hard` floor flags
//! - **Pillar 3** ([`swarm_fsm`]): SwarmGuard circuit-breaker FSM + thresholds
//! - **Pillar 4** ([`pqc_suite`]): PQC suite binding, anti-downgrade & CNSA 2.0 TLS profile
//! - **Pillar 5** ([`sovereign_export`]): Sovereign export lattice (`E1..E4`)
//! - **Pillar 6** ([`audit_chain`]): Tamper-evident audit chain v1→v2 ratchet + canonical framing
//! - **Pillar 7** ([`quorum_and_cap`]): M-of-N signed quorum + capability/macaroon gate
//! - **Pillar 8** ([`global_posture_and_tools`]): Composed Global Deployment Posture + MCP tool-family algebra
//! - **Pillar 9** ([`visibility_iso`]): Multi-tenant & cross-agent visibility scope isolation
//! - **Pillar 10** ([`authority_rbac`]): Key-bound admin admission & mTLS agent-binding mode
//! - **Pillar 11** ([`envelope_crypto`]): At-rest PQC Envelope v3 (`0x06`), AAD binding & crypto-erase (`0x04`)
//! - **Pillar 12** ([`federation_authz`]): Federation inbound taint, push sig matrix & remote transition authz
//! - **Pillar 13** ([`replay_and_backoff`]): Replay nonce settling, exponential auth backoff & quotas
//! - **Pillar 14** ([`governance_rules`]): Governance deny-first + H8 combiner & inert-matcher fail-closed
//! - **Pillar 15** ([`egress_and_screen`]): Inference egress SSRF/plaintext gate & secret-screen sig drop
//! - **Pillar 16** ([`identity_spine`]): Identity lineage precedence (`Forged > Revoked`) & `D11` cross-org gate
//! - **Pillar 17** ([`crypto_spine_and_floors`]): Byzantine equivocation safety, subkey validity window, PQ checkpoint re-anchor & `asi-hard` boot-floor grammar

pub mod audit_chain;
pub mod authority_rbac;
pub mod boid_quorum;
pub mod crypto_spine_and_floors;
pub mod egress_and_screen;
pub mod envelope_crypto;
pub mod federation_authz;
pub mod global_posture_and_tools;
pub mod governance_rules;
pub mod identity_spine;
pub mod pqc_suite;
pub mod quorum_and_cap;
pub mod replay_and_backoff;
pub mod sovereign_export;
pub mod swarm_fsm;
pub mod visibility_iso;

#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod oracle_tests;
