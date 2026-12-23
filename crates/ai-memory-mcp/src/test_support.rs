// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Test-support re-export shim for `ai-memory-mcp` lib tests (#10749 Wave 6a).

pub use ai_memory_security::test_support::*;

/// Reader-side entry to the passphrase window for lib tests that open a plain
/// (non-sqlcipher) sqlite store (#3539).
#[cfg(test)]
pub fn no_passphrase_guard() -> crate::storage::connection::PassphraseEnvIsolation {
    let iso = crate::storage::connection::PassphraseEnvIsolation::enter();
    assert!(
        crate::storage::connection::db_passphrase().is_none(),
        "passphrase slot non-empty while holding PassphraseEnvIsolation (#3539)"
    );
    iso
}
