// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite adapters for `crate::identity::attest` synchronous port traits
//! (`SyncPubkeyLookup` and `SyncAttestedWriteLedger`), keeping `identity` (L1)
//! free of any upward dependency on `crate::storage` (L3).

use anyhow::Result;

use crate::identity::attest::{SyncAttestedWriteLedger, SyncPubkeyLookup};

impl SyncPubkeyLookup for rusqlite::Connection {
    fn lookup_agent_pubkey(&self, agent_id: &str) -> Result<Option<String>> {
        crate::db::agent_pubkey(self, agent_id)
    }
}

impl SyncAttestedWriteLedger for rusqlite::Connection {
    fn admit_attested_write_row(
        &self,
        fingerprint: &[u8; 32],
        agent_id: &str,
        created_at: &str,
    ) -> Result<bool> {
        crate::storage::admit_attested_write(self, fingerprint, agent_id, created_at)
    }
}
