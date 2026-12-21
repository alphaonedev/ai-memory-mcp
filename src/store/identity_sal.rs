// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SAL adapters for `crate::identity` (L1) types and port traits so
//! `identity` carries zero upward dependency on `crate::store` (L3).

use crate::identity::attest::{AsyncAttestedWriteLedger, AsyncPubkeyLookup};
use crate::identity::object_owner::MutationPrincipal;
use crate::identity::replay::{
    FederationNonceCache, NonceClaimKey, ReplayDecision, log_store_unavailable,
};
use crate::store::{CallerContext, MemoryStore};

impl MutationPrincipal {
    /// The principal of a SAL call: [`Self::Granted`] for an operator
    /// context that already bypasses visibility, else the context's
    /// resolved caller (never an argument-supplied `agent_id`).
    #[must_use]
    pub fn from_context(ctx: &CallerContext) -> Self {
        if ctx.bypass_visibility {
            Self::Granted
        } else {
            Self::Agent(ctx.agent_id.clone())
        }
    }
}

impl FederationNonceCache {
    /// Decide `key` through the SAL store (the PostgreSQL federation paths).
    /// Cancel-safe: the cache is touched only after the store answered.
    pub async fn check_store(
        &self,
        store: &dyn MemoryStore,
        key: &NonceClaimKey,
    ) -> ReplayDecision {
        let guard = self.enter_in_flight(key);
        let answer = store
            .federation_nonce_claim(key)
            .await
            .inspect_err(|e| log_store_unavailable(key, e))
            .ok();
        self.settle_with_flight(key, answer, guard.is_some())
    }
}

impl<T: MemoryStore + ?Sized> AsyncPubkeyLookup for T {
    fn lookup_agent_pubkey<'a>(
        &'a self,
        agent_id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<Option<String>>> + Send + 'a>,
    > {
        Box::pin(async move {
            self.agent_pubkey(agent_id)
                .await
                .map_err(|e| anyhow::anyhow!("resolve bound agent pubkey: {e}"))
        })
    }
}

impl<T: MemoryStore + ?Sized> AsyncAttestedWriteLedger for T {
    fn admit_attested_write_row<'a>(
        &'a self,
        fingerprint: &'a [u8; 32],
        agent_id: &'a str,
        created_at: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<bool>> + Send + 'a>>
    {
        Box::pin(async move {
            self.admit_attested_write(fingerprint, agent_id, created_at)
                .await
                .map_err(anyhow::Error::from)
        })
    }
}
