// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Context-offload surface of [`super::MemoryStore`] (`#10830` `ARCH-03` / `ARCH-02`).
//!
//! Backed by SQLite `offloaded_blobs` (`ContextOffloader`) on SQLite and by
//! PostgreSQL `offloaded_blobs` (migration `0016_v07_offloaded_blobs.sql`) on
//! PostgreSQL, with identical zstd + SHA-256 + Ed25519 signature + `signed_events`
//! integrity guarantees.

use crate::{StoreError, StoreResult};

/// Input for [`MemoryStoreOffload::offload_put`].
#[derive(Debug, Clone)]
pub struct OffloadPutRequest {
    pub namespace: String,
    pub content: String,
    pub agent_id: String,
    pub ttl_seconds: Option<u64>,
    pub max_blob_bytes: u32,
    pub signature_b64: String,
    pub stored_at: i64,
    pub ref_id: String,
    pub content_sha256: String,
    pub content_zstd: Vec<u8>,
    pub audit_payload: Vec<u8>,
}

/// Output of [`MemoryStoreOffload::offload_put`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffloadPutResult {
    pub ref_id: String,
    pub content_sha256: String,
    pub stored_at: i64,
}

/// Output of [`MemoryStoreOffload::offload_deref`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffloadDerefResult {
    pub content: String,
    pub stored_at: i64,
    pub sha256: String,
    pub agent_id: String,
    pub namespace: String,
    pub signature_b64: String,
    pub ttl_seconds: Option<i64>,
}

/// Context-offload (`offloaded_blobs`) SAL domain supertrait (`#10830` `ARCH-03`).
#[async_trait::async_trait]
pub trait MemoryStoreOffload: Send + Sync {
    /// Persist an offloaded blob and its sibling `context_offloaded` audit event
    /// atomically in one transaction.
    async fn offload_put(&self, _req: &OffloadPutRequest) -> StoreResult<OffloadPutResult> {
        Err(StoreError::UnsupportedCapability {
            capability: "OFFLOAD_PUT".to_string(),
        })
    }

    /// Fetch, decompress, integrity-verify, and (when `verify_keys` is non-empty)
    /// signature-verify an offloaded blob, recording a `context_dereferenced`
    /// audit row when the record plane is live.
    async fn offload_deref(
        &self,
        _ref_id: &str,
        _namespace: &str,
        _agent_id: &str,
        _verify_keys: &[ed25519_dalek::VerifyingKey],
    ) -> StoreResult<OffloadDerefResult> {
        Err(StoreError::UnsupportedCapability {
            capability: "OFFLOAD_DEREF".to_string(),
        })
    }

    /// Reap expired (`ttl_seconds IS NOT NULL AND stored_at + ttl_seconds <= now`)
    /// and aged-out orphan (`ttl_seconds IS NULL AND stored_at + orphan_max_age_secs <= now`)
    /// offloaded blobs (`#10830` `ARCH-02`).
    async fn offload_sweep_expired(
        &self,
        _now: i64,
        _orphan_max_age_secs: i64,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "OFFLOAD_SWEEP_EXPIRED".to_string(),
        })
    }
}
