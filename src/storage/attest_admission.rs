// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite adapters for `ai_memory_security::identity::attest` synchronous port
//! traits (`SyncPubkeyLookup` and `SyncAttestedWriteLedger`), keeping `identity`
//! (L1) free of any upward dependency on `crate::storage` (L3).

use anyhow::Result;

use crate::models::Memory;
use ai_memory_security::identity::attest::{
    AttestedWriteAdmission, SyncAttestedWriteLedger, SyncPubkeyLookup, WriteSurface,
};

/// Local newtype around `&rusqlite::Connection` satisfying the Rust orphan rule
/// across `ai-memory-security` (L1) and `ai-memory` (L5) (#10749 Wave 2).
pub(crate) struct SqliteAttestConn<'a>(pub(crate) &'a rusqlite::Connection);

impl SyncPubkeyLookup for SqliteAttestConn<'_> {
    fn lookup_agent_pubkey(&self, agent_id: &str) -> Result<Option<String>> {
        crate::db::agent_pubkey(self.0, agent_id)
    }
}

impl SyncAttestedWriteLedger for SqliteAttestConn<'_> {
    fn admit_attested_write_row(
        &self,
        fingerprint: &[u8; 32],
        agent_id: &str,
        created_at: &str,
    ) -> Result<bool> {
        crate::storage::admit_attested_write(self.0, fingerprint, agent_id, created_at)
    }
}

/// Root wrapper matching the pre-Wave-2 `stamp_attestation_sync(&conn, ..)` signature.
///
/// # Errors
/// Propagates a key-lookup failure or a gate rejection.
pub fn stamp_attestation_sync(
    conn: &rusqlite::Connection,
    mem: &mut Memory,
    agent_id: &str,
    signature: Option<&[u8]>,
    surface: WriteSurface,
) -> Result<ai_memory_security::identity::verify::AttestLevel> {
    ai_memory_security::identity::attest::stamp_attestation_sync(
        &SqliteAttestConn(conn),
        mem,
        agent_id,
        signature,
        surface,
    )
}

/// Root wrapper matching the pre-Wave-2 `finalize_signed_write_sync(&conn, ..)` signature.
///
/// # Errors
/// Propagates `admit_attested_write_sync` failures when `level == AgentAttested`.
pub fn finalize_signed_write_sync(
    conn: &rusqlite::Connection,
    mem: &mut Memory,
    agent_id: &str,
    signature: &[u8],
    level: crate::identity::verify::AttestLevel,
) -> std::result::Result<AttestedWriteAdmission, String> {
    ai_memory_security::identity::attest::finalize_signed_write_sync(
        &SqliteAttestConn(conn),
        mem,
        agent_id,
        signature,
        level,
    )
}
