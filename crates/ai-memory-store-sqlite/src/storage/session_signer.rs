// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite adapters and boot-connection arming wrappers for
//! `crate::identity::session_signer` (#9926 / #10012 / #10040), keeping
//! `identity` (L1) free of upward dependencies on `crate::storage` (L3).

use anyhow::Result;

use crate::identity::session_signer::{
    FunnelState, REFUSE_FUNNEL_NOT_INSTALLED, REFUSE_ROW_ATTEST_NOT_INSTALLED, SessionResealStore,
    install_from_env_with, install_write_seal_funnel_with, reseal_with,
};
use crate::models::Memory;

use crate::storage::attest_admission::SqliteAttestConn;

impl SessionResealStore for SqliteAttestConn<'_> {
    fn get_any_memory(&self, id: &str) -> Result<Option<Memory>> {
        crate::db::get_any(self.0, id)
    }

    fn set_memory_row_attestation(
        &self,
        id: &str,
        attest_level: &str,
        write_signature_b64: &str,
    ) -> Result<()> {
        crate::storage::row_attestation::set_row_attestation(
            self.0,
            id,
            attest_level,
            write_signature_b64,
        )
    }
}

/// Arm `conn` with the #10012 write-seal funnel when a session signer is
/// installed.
///
/// # Errors
///
/// Registering the SQL functions or creating the TEMP triggers failed.
pub fn install_write_seal_funnel(conn: &rusqlite::Connection) -> Result<FunnelState> {
    install_write_seal_funnel_with(conn, crate::db::get_any, |c, id, signer, proof| {
        reseal_with(&SqliteAttestConn(c), id, signer, proof)
    })
}

/// Read the session-key file at boot, install the process-global signer, and
/// arm `conn` with both the #10040 row-attestation funnel and the #10012
/// write-seal funnel.
///
/// `session_agent` is the resolved `AI_MEMORY_AGENT_ID`;
/// `forward_configured` is whether the session forwards tool calls to a
/// federation peer.
///
/// With the variable unset this is a no-op and returns `Ok(())`.
///
/// # Errors
///
/// One of the `REFUSE_*` reasons, verbatim, as a refusal; the `mcp` boot
/// aborts before the stdio loop opens.
pub fn install_from_env(
    conn: &rusqlite::Connection,
    session_agent: Option<&str>,
    forward_configured: bool,
) -> Result<()> {
    install_from_env_with(
        conn,
        session_agent,
        forward_configured,
        crate::db::agent_pubkey,
        arm_boot_connection,
    )
}

fn arm_boot_connection(conn: &rusqlite::Connection) -> Result<()> {
    // #10040 — the boot connection gets the row-attestation funnel (every
    // later `db::open` arms it too); boot refuses when it cannot arm. It is
    // installed before the seal triggers so the seal check fires first
    // (SQLite fires the most recently created trigger first).
    match crate::storage::row_attest::sqlite::install(conn)
        .map_err(|e| crate::errors::refusal(format!("{REFUSE_ROW_ATTEST_NOT_INSTALLED}: {e:#}")))?
    {
        crate::storage::row_attest::sqlite::ArmState::Armed => {}
        crate::storage::row_attest::sqlite::ArmState::NoSigner
        | crate::storage::row_attest::sqlite::ArmState::Refusing => {
            return Err(crate::errors::refusal(REFUSE_ROW_ATTEST_NOT_INSTALLED));
        }
    }
    // #10012 — the boot connection opened before the signer existed, so it
    // gets the write-seal funnel here; every later `db::open` installs it.
    match install_write_seal_funnel(conn)? {
        FunnelState::Installed => Ok(()),
        FunnelState::NoSigner => Err(crate::errors::refusal(REFUSE_FUNNEL_NOT_INSTALLED)),
    }
}

/// Root wrapper matching the pre-Wave-2 `reseal_row_sync(&conn, ..)` signature.
///
/// # Errors
/// Returns a refusal string when the row cannot be verified or resealed.
pub fn reseal_row_sync(
    conn: &rusqlite::Connection,
    id: &str,
    agent_id: &str,
) -> std::result::Result<ai_memory_security::identity::session_signer::Resealed, String> {
    ai_memory_security::identity::session_signer::reseal_row_sync(
        &SqliteAttestConn(conn),
        id,
        agent_id,
    )
}

/// Root wrapper matching the pre-Wave-2 `seal_sync(&conn, ..)` signature.
pub fn seal_sync(
    conn: &rusqlite::Connection,
    mem: &mut Memory,
    agent_id: &str,
) -> ai_memory_security::identity::session_signer::SealOutcome {
    ai_memory_security::identity::session_signer::seal_sync(&SqliteAttestConn(conn), mem, agent_id)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn seal_with_stamp_sqlite(
    conn: &rusqlite::Connection,
    mem: &mut Memory,
    signer: &ai_memory_security::identity::session_signer::SessionSigner,
    stamp: fn(
        &mut Memory,
        &str,
        Option<&str>,
        Option<&[u8]>,
        bool,
    ) -> anyhow::Result<ai_memory_security::identity::verify::AttestLevel>,
) -> std::result::Result<(), String> {
    ai_memory_security::identity::session_signer::test_support::seal_with_stamp(
        &SqliteAttestConn(conn),
        mem,
        signer,
        stamp,
    )
    .map(|_| ())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reseal_with_stamp_sqlite(
    conn: &rusqlite::Connection,
    id: &str,
    signer: &ai_memory_security::identity::session_signer::SessionSigner,
    stamp: fn(
        &mut Memory,
        &str,
        Option<&str>,
        Option<&[u8]>,
        bool,
    ) -> anyhow::Result<ai_memory_security::identity::verify::AttestLevel>,
) -> std::result::Result<ai_memory_security::identity::session_signer::Resealed, String> {
    ai_memory_security::identity::session_signer::test_support::reseal_with_stamp(
        &SqliteAttestConn(conn),
        id,
        signer,
        stamp,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reseal_with_sqlite(
    conn: &rusqlite::Connection,
    id: &str,
    signer: &ai_memory_security::identity::session_signer::SessionSigner,
) -> std::result::Result<ai_memory_security::identity::session_signer::Resealed, String> {
    ai_memory_security::identity::session_signer::test_support::reseal_with(
        &SqliteAttestConn(conn),
        id,
        signer,
    )
}
