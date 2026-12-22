// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SAL adapters for `ai_memory_security::identity` (L1) types and port traits
//! so `identity` carries zero upward dependency on `crate::store` (L3).

use crate::identity::object_owner::MutationPrincipal;
use crate::identity::replay::{
    FederationNonceCache, NonceClaimKey, ReplayDecision, log_store_unavailable,
};
use crate::models::Memory;
use crate::store::{CallerContext, MemoryStore};
use ai_memory_security::identity::attest::{
    AsyncAttestedWriteLedger, AsyncPubkeyLookup, AttestedWriteAdmission, WriteSurface,
};

/// Local newtype wrapping `&T` (`T: MemoryStore + ?Sized`) for Rust orphan rules (#10749 Wave 2).
pub(crate) struct SalStoreAdapter<'a, T: MemoryStore + ?Sized>(pub(crate) &'a T);

/// The principal of a SAL call: [`MutationPrincipal::Granted`] for an operator
/// context that already bypasses visibility, else the context's resolved caller.
#[must_use]
pub fn mutation_principal_from_context(ctx: &CallerContext) -> MutationPrincipal {
    if ctx.bypass_visibility {
        MutationPrincipal::Granted
    } else {
        MutationPrincipal::Agent(ctx.agent_id.clone())
    }
}

/// Decide `key` through the SAL store (the PostgreSQL federation paths).
/// Cancel-safe: the cache is touched only after the store answered.
pub async fn federation_nonce_check_store(
    cache: &FederationNonceCache,
    store: &dyn MemoryStore,
    key: &NonceClaimKey,
) -> ReplayDecision {
    let guard = cache.enter_in_flight(key);
    let answer = store
        .federation_nonce_claim(key)
        .await
        .inspect_err(|e| log_store_unavailable(key, e))
        .ok();
    cache.settle_with_flight(key, answer, guard.is_some())
}

impl<T: MemoryStore + ?Sized> AsyncPubkeyLookup for SalStoreAdapter<'_, T> {
    fn lookup_agent_pubkey<'a>(
        &'a self,
        agent_id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<Option<String>>> + Send + 'a>,
    > {
        Box::pin(async move {
            self.0
                .agent_pubkey(agent_id)
                .await
                .map_err(|e| anyhow::anyhow!("resolve bound agent pubkey: {e}"))
        })
    }
}

impl<T: MemoryStore + ?Sized> AsyncAttestedWriteLedger for SalStoreAdapter<'_, T> {
    fn admit_attested_write_row<'a>(
        &'a self,
        fingerprint: &'a [u8; 32],
        agent_id: &'a str,
        created_at: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<bool>> + Send + 'a>>
    {
        Box::pin(async move {
            self.0
                .admit_attested_write(fingerprint, agent_id, created_at)
                .await
                .map_err(anyhow::Error::from)
        })
    }
}

/// Root wrapper matching the pre-Wave-2 `stamp_attestation_async(store, ..)` signature.
///
/// # Errors
/// Propagates a key-lookup failure or a gate rejection.
pub async fn stamp_attestation_async<S: MemoryStore + ?Sized>(
    store: &S,
    mem: &mut Memory,
    agent_id: &str,
    signature: Option<&[u8]>,
    surface: WriteSurface,
) -> anyhow::Result<ai_memory_security::identity::verify::AttestLevel> {
    ai_memory_security::identity::attest::stamp_attestation_async(
        &SalStoreAdapter(store),
        mem,
        agent_id,
        signature,
        surface,
    )
    .await
}

/// Root wrapper matching the pre-Wave-2 `finalize_signed_write_async(store, ..)` signature.
///
/// # Errors
/// Propagates `admit_attested_write_async` failures when `level == AgentAttested`.
pub async fn finalize_signed_write_async<S: MemoryStore + ?Sized>(
    store: &S,
    mem: &mut Memory,
    agent_id: &str,
    signature: &[u8],
    level: crate::identity::verify::AttestLevel,
) -> std::result::Result<AttestedWriteAdmission, String> {
    ai_memory_security::identity::attest::finalize_signed_write_async(
        &SalStoreAdapter(store),
        mem,
        agent_id,
        signature,
        level,
    )
    .await
}
