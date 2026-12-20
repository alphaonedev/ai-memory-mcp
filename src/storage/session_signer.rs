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

impl SessionResealStore for rusqlite::Connection {
    fn get_any_memory(&self, id: &str) -> Result<Option<Memory>> {
        crate::db::get_any(self, id)
    }

    fn set_memory_row_attestation(
        &self,
        id: &str,
        attest_level: &str,
        write_signature_b64: &str,
    ) -> Result<()> {
        crate::storage::row_attestation::set_row_attestation(
            self,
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
        reseal_with(c, id, signer, proof)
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
