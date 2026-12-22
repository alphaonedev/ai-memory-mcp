// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) reserved principal sentinels, domain scopes,
//! audit operation labels, durability/SQL names, and test-seam env-var names
//! shared across L0–L5 modules without upward dependencies.
//!
//! Zero imports, zero logic, zero SQL, zero `rusqlite`/`sqlx`/`axum`/`tokio`.
//! Every original owner module re-exports its constant(s) via `pub use` so
//! all existing paths and external callers remain unchanged.

// ---------------------------------------------------------------------------
// Reserved caller-identity sentinels (`identity::sentinels`)
// ---------------------------------------------------------------------------

/// Privileged internal daemon principal.
pub const DAEMON_PRINCIPAL: &str = "daemon";

/// Audit-trail actor recorded when caller-authority resolution refuses a request.
pub const ANONYMOUS_RESOLVE_FAILED: &str = "anonymous:resolve-failed";

/// Legacy unowned-marker / system principal.
pub const SYSTEM_PRINCIPAL: &str = "system";

/// Internal federation catch-up principal.
pub const FEDERATION_CATCHUP: &str = "federation-catchup";

/// Internal subscription approval-dispatch principal.
pub const SUBSCRIPTION_DISPATCH: &str = "subscription-dispatch";

/// Internal HTTP-daemon maintenance principal.
pub const AI_HTTP_INTERNAL: &str = "ai:http-internal";

/// Internal store-migration principal.
pub const AI_MIGRATE: &str = "ai:migrate";

/// Internal export-path principal.
pub const EXPORT_INTERNAL: &str = "export-internal";

/// Internal governance-maintenance principal.
pub const GOVERNANCE_INTERNAL: &str = "governance-internal";

/// Internal embedding-backfill sweep principal (#1579 A4).
pub const EMBEDDING_BACKFILL: &str = "embedding-backfill";

/// Default agent id stamped by the HTTP daemon surface when acting as itself.
pub const AI_HTTP: &str = "ai:http";

/// Agent id the curator daemon writes with (reserved, #8443).
pub const AI_CURATOR: &str = "ai:curator";

/// Principal label for an admin/operator CLI context (#1727).
pub const AI_OPERATOR: &str = "ai:operator";

/// Identity stamped on substrate-originated wakes (#3469).
pub const WAKE_HUB_PRODUCER: &str = "wake-hub-producer";

/// Prefix for per-request synthesized anonymous HTTP principals (#1560).
pub const ANONYMOUS_REQ_PREFIX: &str = "anonymous:req-";

/// Prefix marking an NHI (AI) agent identity.
pub const AI_AGENT_ID_PREFIX: &str = "ai:";

// ---------------------------------------------------------------------------
// Cross-layer domain / op / durability / SQL / metadata / env constants
// ---------------------------------------------------------------------------

/// The only scope the A2A hub delegation domain admits (`identity::hub_delegation`).
pub const A2A_HUB_SCOPE: &str = "a2a-hub";

/// Canonical `consolidate` audit operation label (`audit::types`).
pub const OP_CONSOLIDATE: &str = "consolidate";

/// Single-node SQLite durability class token (`storage::connection::synchronous`).
pub const DURABILITY_CLASS_LOCAL_ONLY: &str = "local-only";

/// SQLite scalar function name for RFC3339 epoch-micros projection (#2266).
pub const SQL_FN_RFC3339_EPOCH_MICROS: &str = "rfc3339_epoch_micros";

/// System metadata key naming whose content a memory is (#8443).
pub const META_CONTENT_PRINCIPAL: &str = "content_principal";

/// Test-seam env var to inject signal-handler installation failure (#4347).
pub const TEST_FAIL_STOP_INSTALL_ENV: &str = "AI_MEMORY_TEST_FAIL_STOP_SIGNAL_INSTALL";

/// Env knob gating the v1.0.0 R19/A3 (#1948) route-IN quarantine of
/// provenance-less inbound federation-receive memory writes.
pub const FED_QUARANTINE_UNATTRIBUTED_ENV: &str = "AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED";
