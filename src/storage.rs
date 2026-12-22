// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Thin root re-export shim for `ai_memory_store_sqlite::storage` (#10749 Phase 3C Wave 4a).
//! Keeps the `MIGRATION_V96_POSTGRES` re-export shim and L4/L5-referencing unit tests
//! out of `ai-memory-store-sqlite` so the SQLite crate has zero PostgreSQL/L4/L5 deps.

pub use ai_memory_store_sqlite::storage::*;

#[cfg(test)]
pub use ai_memory_core::models::vocab::MAX_SCHEMA_VERSION;
#[cfg(test)]
use ai_memory_core::models::{ConfidenceSource, MemoryLink, field_names};
#[cfg(test)]
use ai_memory_store_sqlite::storage::migrations::migrate;
#[cfg(test)]
use anyhow::Result;
#[cfg(test)]
use chrono::Utc;
#[cfg(test)]
use rusqlite::{Connection, params};

/// Postgres v96 DDL constant re-export kept in root so `ai-memory-store-sqlite`
/// stays free of PostgreSQL surface references (#10749 Wave 4a).
#[cfg(feature = "sal-postgres")]
#[allow(unused_imports)]
pub use ai_memory_sal::sal_sql_consts::MIGRATION_V96_POSTGRES;

#[cfg(test)]
#[path = "storage/forensic_ident_namespace_3774_tests.rs"]
mod forensic_ident_namespace_3774_tests;
#[cfg(test)]
#[path = "storage/governance_read_fault_4043_tests.rs"]
mod governance_read_fault_4043_tests;
#[cfg(test)]
#[path = "storage/lifecycle_erasure_tests.rs"]
mod lifecycle_erasure_tests;
#[cfg(test)]
#[path = "storage/mod_tests.rs"]
mod mod_tests;
#[cfg(all(test, unix))]
#[path = "storage/snapshot_dir_sync_10214_tests.rs"]
mod snapshot_dir_sync_10214_tests;
#[cfg(all(test, unix))]
#[path = "storage/snapshot_mode_8679_tests.rs"]
mod snapshot_mode_8679_tests;
#[cfg(all(test, unix))]
#[path = "storage/snapshot_nofollow_8950_r1_tests.rs"]
mod snapshot_nofollow_8950_r1_tests;
#[cfg(test)]
#[path = "storage/snapshot_nofollow_8950_tests.rs"]
mod snapshot_nofollow_8950_tests;
#[cfg(test)]
use mod_tests as tests;
#[cfg(test)]
#[path = "storage/migrations_rebuild_tests.rs"]
mod migrations_rebuild_tests;
#[cfg(test)]
#[path = "storage/migrations/migrations_tests.rs"]
mod migrations_tests;
#[cfg(test)]
#[path = "storage/row_attest/recall_cost_10144.rs"]
mod recall_cost_10144;
#[cfg(test)]
#[path = "storage/txn_immediate_5084_tests.rs"]
pub(crate) mod txn_immediate_5084_tests;

#[cfg(test)]
fn register_and_bind_for_test(
    conn: &rusqlite::Connection,
    agent: &str,
    kp: &crate::identity::keypair::AgentKeypair,
) {
    crate::db::register_agent(conn, agent, "nhi", &[]).expect("register");
    crate::db::bind_agent_pubkey_with_keypair(conn, agent, kp).expect("bind");
}
