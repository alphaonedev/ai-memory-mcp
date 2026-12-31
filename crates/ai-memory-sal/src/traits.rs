// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! The `MemoryStore` Storage Abstraction Layer (SAL) trait contract.
//!
//! Decomposed into 10 cohesive domain supertraits re-exported here;
//! callers continue to depend on [`MemoryStore`] and `dyn MemoryStore`
//! unchanged.

mod archive_portability;
mod batch_embed;
mod cognition;
mod coordination;
mod core;
mod federation;
mod governance;
mod identity;
mod introspection_kg;
mod offload;
mod safety;

pub use archive_portability::MemoryStoreArchivePortability;
pub use batch_embed::MemoryStoreBatchEmbed;
pub use cognition::MemoryStoreCognition;
pub use coordination::{
    MemoryStoreCoordination, SUBSCRIPTION_DLQ_LIST_LIMIT, SubscriptionDlqJsonRow,
};
pub use core::MemoryStoreCore;
pub use federation::{FleetControlLock, MemoryStoreFederation};
pub use governance::{
    MemoryStoreGovernance, NamespaceStandardState, SalSubscriptionDlqEntry,
    SalSubscriptionEventEntry, SalSubscriptionReplayResult, SalTranscriptSweepReport,
};
pub use identity::MemoryStoreIdentity;
pub use introspection_kg::MemoryStoreIntrospectionKg;
pub use offload::{MemoryStoreOffload, OffloadDerefResult, OffloadPutRequest, OffloadPutResult};
pub use safety::MemoryStoreSafety;

use crate::{CallerContext, StoreResult};

/// Unified Storage Abstraction Layer (SAL) trait composing the 10 cohesive
/// domain supertraits. Fully object-safe (`dyn MemoryStore`).
pub trait MemoryStore:
    Send
    + Sync
    + MemoryStoreCore
    + MemoryStoreBatchEmbed
    + MemoryStoreSafety
    + MemoryStoreIdentity
    + MemoryStoreFederation
    + MemoryStoreGovernance
    + MemoryStoreCognition
    + MemoryStoreCoordination
    + MemoryStoreArchivePortability
    + MemoryStoreIntrospectionKg
    + MemoryStoreOffload
{
}

/// #9945 (GA standard 1) — the serve loop holds `Arc<dyn MemoryStore>`.
impl dyn MemoryStore + '_ {
    /// One maintenance-loop archive retention pass.
    ///
    /// `retention` is the resolved `[storage].archive_max_days`
    /// ([`crate::config::AppConfig::archive_retention`]). `None` (the key
    /// unset, zero, negative or past [`crate::validate::MAX_DURATION_DAYS`])
    /// deletes NOTHING and returns `Ok(0)` without calling the store; a
    /// bound deletes only rows archived strictly before `now - retention`.
    /// The loop can never reach [`MemoryStoreArchivePortability::archive_purge_all`]: this
    /// is the `PostgreSQL` twin of the `SQLite` loop's
    /// [`crate::storage::auto_purge_archive`].
    ///
    /// # Errors
    ///
    /// The error of [`MemoryStoreArchivePortability::archive_purge`] when a bound is set.
    pub async fn retention_purge(
        &self,
        ctx: &CallerContext,
        retention: Option<crate::validate::RetentionDays>,
    ) -> StoreResult<usize> {
        match retention {
            Some(days) => self.archive_purge(ctx, days).await,
            None => Ok(0),
        }
    }
}

#[cfg(test)]
#[path = "traits_default_cov_tests.rs"]
mod default_cov_tests;
