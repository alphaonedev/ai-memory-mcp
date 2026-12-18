// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_agents` and `cmd_pending` migrations. See `cli::store` for the
//! design pattern.

mod manage;
mod pending;
mod types;

pub use manage::run_agents;
pub use pending::run_pending;
pub use types::{AgentsAction, AgentsArgs, PendingAction, PendingArgs};

#[cfg(feature = "sal")]
use crate::validate;
use anyhow::Result;
use std::path::Path;

// #9367 V-1 — the env names and the reader live in the neutral
// `crate::agent_key_file` module the MCP forwarder shares. The lax-perms name
// keeps its #3813 `pub` (test/test-support) / `pub(crate)` pair here so
// `crate::cli::agents::AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV` still resolves.
#[cfg(any(test, feature = "test-support"))]
pub use crate::agent_key_file::AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV;
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) use crate::agent_key_file::AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV;

/// Resolve the per-agent API-key token for `ai-memory agents bind-api-key`.
///
/// Precedence (#3781): `--token-file` > `AI_MEMORY_AGENT_API_KEY_FILE` >
/// REFUSE `--token` argv > error when none is given.
#[cfg_attr(not(feature = "sal"), allow(dead_code))]
pub(crate) fn resolve_bind_api_key_token(
    argv_token: Option<&str>,
    token_file: Option<&Path>,
) -> Result<String> {
    types::resolve_bind_api_key_token_inner(argv_token, token_file)
}

/// #2095 — per-agent HTTP api-key ENROLLMENT against the CONFIGURED SAL store.
///
/// Extracted from the `Command::Agents` dispatch in `daemon_runtime.rs` so the
/// (validate → hash → store → output, incl. json + error branches) logic lives
/// in one small, fully-unit-testable place instead of dragging the
/// `daemon_runtime.rs` monolith's per-module coverage floor. The caller
/// (`daemon_runtime.rs`) resolves the backend via `build_store_handle` and hands
/// the `Arc<dyn MemoryStore>` here; both sqlite and postgres route identically.
///
/// # Errors
///
/// Surfaces `validate_agent_id`, empty-token, and SAL `bind_agent_api_key`
/// failures.
#[cfg(feature = "sal")]
pub async fn run_bind_api_key(
    store: &std::sync::Arc<dyn crate::store::MemoryStore>,
    agent_id: &str,
    token: &str,
    json_out: bool,
) -> Result<()> {
    validate::validate_agent_id(agent_id)?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        anyhow::bail!("api-key token must not be empty");
    }
    let token_sha256 = crate::handlers::identity_binding::api_key_sha256_hex(trimmed);
    let ctx = crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
    // v1.0.0 #3535 — the SAL twin of the sqlite arm above: conflict-refuse,
    // never a silent re-point, on whichever backend `--store-url` selected.
    if matches!(
        store
            .bind_agent_api_key(&ctx, agent_id, &token_sha256)
            .await?,
        crate::storage::BindApiKeyOutcome::DigestBoundToAnotherAgent
    ) {
        anyhow::bail!(
            "{}",
            crate::errors::msg::api_key_digest_bound_to_another_agent(agent_id)
        );
    }
    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "bound": true,
                "agent_id": agent_id,
                "token_sha256": token_sha256,
            })
        );
    } else {
        println!(
            "bound api-key for {agent_id} (sha256={token_sha256}); \
             live within the daemon's refresh window (#3418)"
        );
    }
    Ok(())
}

/// #2095 — per-agent HTTP api-key REVOCATION against the CONFIGURED SAL store.
/// Companion of [`run_bind_api_key`]; invalidates a leaked key (the PK is the
/// token digest, so revocation is by agent binding).
///
/// # Errors
///
/// Surfaces `validate_agent_id` + SAL `revoke_agent_api_key` failures.
#[cfg(feature = "sal")]
pub async fn run_revoke_api_key(
    store: &std::sync::Arc<dyn crate::store::MemoryStore>,
    agent_id: &str,
    json_out: bool,
) -> Result<()> {
    validate::validate_agent_id(agent_id)?;
    let ctx = crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
    let removed = store.revoke_agent_api_key(&ctx, agent_id).await?;
    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "revoked": true,
                "agent_id": agent_id,
                "bindings_removed": removed,
            })
        );
    } else {
        println!(
            "revoked {removed} api-key binding(s) for {agent_id}; \
             live within the daemon's refresh window (#3418)"
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "agents/api_key_tests.rs"]
mod api_key_tests;
#[cfg(test)]
#[path = "agents/manage_tests.rs"]
mod manage_tests;
#[cfg(test)]
#[path = "agents/pending_tests.rs"]
mod pending_tests;
