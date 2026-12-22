// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 storage write-side v2 attestation stamping (moved from
//! `identity::attest_v2` so `identity` carries no upward `storage` edge).

use crate::identity::attest_v2::{
    AttestV2Error, PresentedWriteV2, adopt_created_at, stamp_agent_attested, verify_v2_write,
};

/// Run the full live v2 ingest for a presented envelope on a direct
/// `rusqlite::Connection` surface (MCP `memory_store`, CLI `store`): adopt +
/// freshness-check `created_at`, resolve the principal-root key from the C3
/// binding, run the mandatory §2.3 chain, stamp `agent_attested`, and
/// TOFU-persist the (root-signed) cert. Any failure is a hard REJECT.
///
/// # Errors
///
/// On any verification, key-resolution, or freshness failure; the rendered
/// message is suitable for a 4xx / MCP error envelope (QUAL-7: typed
/// `anyhow`, not `String`). A presented-but-unverifiable envelope is NEVER
/// silently downgraded.
pub fn stamp_v2_sync(
    conn: &rusqlite::Connection,
    mem: &mut crate::models::Memory,
    agent_id: &str,
    presented: &PresentedWriteV2,
) -> anyhow::Result<()> {
    adopt_created_at(mem, presented)?;
    let root_b64 = crate::storage::agent_pubkey(conn, agent_id)?
        .ok_or_else(|| anyhow::anyhow!(AttestV2Error::NoRootKey))?;
    let root = crate::identity::keypair::decode_public_base64(&root_b64)
        .map_err(|_| anyhow::anyhow!(AttestV2Error::BadRootKey))?;
    let now = chrono::Utc::now().to_rfc3339();
    verify_v2_write(
        &root,
        agent_id,
        &mem.namespace,
        &mem.title,
        mem.memory_kind.as_str(),
        &mem.created_at,
        &mem.content,
        presented,
        &now,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    if crate::storage::subkey_is_revoked(conn, agent_id, &presented.cert.instance_key_id)? {
        anyhow::bail!("{}", AttestV2Error::SubkeyRevoked);
    }
    stamp_agent_attested(mem);
    if let Err(e) = crate::storage::insert_subkey_cert(conn, &presented.to_record()) {
        tracing::warn!(error = %e, "v2 subkey-cert TOFU persist failed (write still attested)");
    }
    Ok(())
}
