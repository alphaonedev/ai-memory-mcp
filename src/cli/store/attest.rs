// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Attestation UX messages and v1/v2 signing helpers for `cli::store`.

use crate::{db, identity, models};
use anyhow::Result;
use std::io::Write;
use std::path::Path;

/// v1.0.0 #3409 — the ONE spelling of the command that binds an agent's local
/// public key so `--sign` can verify as `agent_attested`. `agents bind-key`
/// requires the agent to be registered and proves possession from the local
/// key store (`src/cli/agents.rs`).
#[must_use]
pub fn bind_key_command(agent_id: &str) -> String {
    format!(
        "ai-memory agents register --agent-id {agent_id} --agent-type <type> && \
         ai-memory agents bind-key --agent-id {agent_id} \
         --pubkey \"$(ai-memory identity export-pub --agent-id {agent_id})\""
    )
}

/// v1.0.0 #3409 — the refusal for `--sign` with no bound public key. Names
/// the degradation the caller would otherwise get, the fix, and the
/// deliberate override.
#[must_use]
pub fn sign_unbound_refusal(agent_id: &str) -> String {
    format!(
        "--sign: agent '{agent_id}' has a local keypair but no public key is bound in this \
         store, so the write cannot be verified as agent_attested — it would be stored as \
         `claimed`. Fix: {}, or pass --allow-claimed to store it as claimed on purpose (#3409)",
        bind_key_command(agent_id)
    )
}

/// v1.0.0 #3409 — the once-per-write WARN printed when `--allow-claimed`
/// accepts the unverifiable signed write.
#[must_use]
pub fn sign_unbound_warning(agent_id: &str) -> String {
    format!(
        "#3409: --allow-claimed — agent '{agent_id}' has no bound public key in this store; \
         the --sign write is stored as `claimed` (unverified). Bind the key with {} to store \
         agent_attested writes.",
        bind_key_command(agent_id)
    )
}

/// Parse and stamp a `--write-v2` presentation envelope onto `mem`.
pub(super) fn apply_write_v2(
    conn: &rusqlite::Connection,
    v2_path: &Path,
    mem: &mut models::Memory,
    agent_id: &str,
) -> Result<()> {
    let raw = std::fs::read_to_string(v2_path)
        .map_err(|e| anyhow::anyhow!("read --write-v2 file {}: {e}", v2_path.display()))?;
    let inner: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("parse --write-v2 JSON: {e}"))?;
    let params = serde_json::json!({ identity::attest_v2::WRITE_V2_PARAM: inner });
    let presented = identity::attest_v2::parse_presented(&params)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .ok_or_else(|| anyhow::anyhow!("--write-v2 file did not contain a write_v2 envelope"))?;
    crate::storage::attest_v2_write::stamp_v2_sync(conn, mem, agent_id, &presented)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Load the local keypair, verify store key binding (or warn with
/// `--allow-claimed`), redact to storage form, and mint the v1 signature.
pub(super) fn prepare_v1_signature(
    conn: &rusqlite::Connection,
    mem: &mut models::Memory,
    agent_id: &str,
    allow_claimed: bool,
    stderr: &mut dyn Write,
) -> Result<Vec<u8>> {
    let dir = identity::keypair::default_key_dir()?;
    let kp = identity::keypair::load(agent_id, &dir).map_err(|e| {
        anyhow::anyhow!("--sign requires a local keypair for agent '{agent_id}': {e:#}")
    })?;
    // v1.0.0 #3409 — the caller asked for a SIGNED write. A local
    // keypair whose public half is not bound in this store can never
    // verify, so the permissive gate would silently land the row as
    // `claimed` with exit 0. Refuse up front (naming the fix) unless
    // the operator states `--allow-claimed`; a bound key that differs
    // from the local one is named too (the gate would reject it as
    // forged, but the cause is a rotated/mismatched binding).
    let bound = db::agent_pubkey(conn, agent_id)?;
    match bound.as_deref() {
        None if allow_claimed => {
            let warn = sign_unbound_warning(agent_id);
            tracing::warn!("{warn}");
            writeln!(stderr, "ai-memory: WARN {warn}")?;
        }
        None => anyhow::bail!("{}", sign_unbound_refusal(agent_id)),
        Some(b) if b != kp.public_base64() => anyhow::bail!(
            "--sign: the public key bound in this store for agent '{agent_id}' does not \
             match the local keypair, so the signature would be rejected as forged. Fix: \
             rotate the binding with `ai-memory identity succeed`, or bind the current \
             key with `{}` (#3409)",
            bind_key_command(agent_id)
        ),
        Some(_) => {}
    }
    // #1801→#1954 item 4 — redact to storage form BEFORE signing so the
    // signed envelope commits to the persisted bytes (`db::insert`
    // re-redacts idempotently). Without this a `redact`-mode secret
    // would mutate content after signing → the propagated signature is
    // unconditionally Forged at every receiver (5-agent vote w9mr01vi8).
    identity::attest::redact_before_sign(mem);
    identity::attest::sign_memory_write(&kp, mem, agent_id)
}

/// #1801→#1954 item 2 + #9510 — persist the author's detached signature
/// ONLY when attestation reached `agent_attested`; a `claimed` row
/// (e.g. `--sign --allow-claimed` with no bound key) stores no signature.
pub(super) fn finalize_v1_signature(
    mem: &mut models::Memory,
    level: identity::verify::AttestLevel,
    signature: Option<&[u8]>,
) {
    if level == identity::verify::AttestLevel::AgentAttested
        && let Some(sig) = signature
    {
        if let Some(obj) = mem.metadata.as_object_mut() {
            obj.remove(models::field_names::WRITE_SIGNATURE);
        }
        identity::attest::persist_write_signature(mem, sig);
    } else if let Some(obj) = mem.metadata.as_object_mut() {
        obj.remove(models::field_names::WRITE_SIGNATURE);
    }
}
