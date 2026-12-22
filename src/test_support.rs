// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Thin root re-export of [`ai_memory_security::test_support`] plus the
//! root-only SQLCipher passphrase isolation funnel (#3539, #10749 Wave 2).

use std::sync::MutexGuard;

#[allow(unused_imports)]
pub(crate) use ai_memory_security::test_support::*;

/// #3539 — the ONE window in which a lib test may touch the SQLCipher
/// passphrase channel (the [`crate::storage::ENV_DB_PASSPHRASE`] variable
/// AND the `cfg(test)` process-private passphrase slot behind
/// [`crate::storage::connection::db_passphrase`]).
///
/// # Drop order
///
/// Field order IS drop order (OWNERSHIP-24): `_env` restores the variable to
/// its pre-guard value FIRST, and only then does `_lock` release the mutex —
/// so no other test can ever observe the cleared value. `Drop` is infallible
/// (OWNERSHIP-25).
#[must_use = "dropping this guard reopens the passphrase window"]
pub(crate) struct PassphraseEnvIsolation {
    _env: EnvGuard,
    _lock: MutexGuard<'static, ()>,
}

impl PassphraseEnvIsolation {
    /// Acquire the crate-wide env mutex and clear
    /// [`crate::storage::ENV_DB_PASSPHRASE`] for the guard's lifetime.
    pub(crate) fn enter() -> Self {
        let lock = env_lock();
        let env = EnvGuard::capture(crate::storage::ENV_DB_PASSPHRASE);
        env.unset();
        Self {
            _env: env,
            _lock: lock,
        }
    }
}

/// #3539 — reader-side entry to the passphrase window for any lib test that
/// opens a plain (non-sqlcipher) sqlite store or boots a daemon.
///
/// Holds [`PassphraseEnvIsolation`] for the caller's whole body and asserts
/// the process-private passphrase slot is empty.
///
/// # Panics
///
/// If the passphrase slot is non-empty while this lock is held.
pub(crate) fn no_passphrase_guard() -> PassphraseEnvIsolation {
    let iso = PassphraseEnvIsolation::enter();
    assert!(
        crate::storage::connection::db_passphrase().is_none(),
        "#3539: the process-private passphrase slot must be empty inside the \
         passphrase window — a seeder mutated it without holding \
         PassphraseEnvIsolation"
    );
    iso
}
