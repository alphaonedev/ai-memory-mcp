// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the SAL trait defaults, errors, caller context, and DTOs.

use super::*;
use crate::models::{AgentRegistration, Memory, MemoryLink, Tier};
use async_trait::async_trait;

mod trait_defaults_core_tests;
mod trait_defaults_extended_tests;
mod types_and_errors_tests;

/// Minimal mock adapter that implements only the trait-required
/// methods. Every default-bodied method on `MemoryStore` is exercised
/// through this adapter so the default bodies have coverage.
pub(super) struct MinimalStore;

pub(self) fn dummy_memory(id: &str) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: "mock".to_string(),
        title: "mock title".to_string(),
        content: "mock content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "mock".to_string(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id": "alice"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
    }
}

#[async_trait]
impl crate::store::MemoryStoreCore for MinimalStore {
    fn capabilities(&self) -> Capabilities {
        Capabilities::DURABLE
    }

    async fn store(&self, _ctx: &CallerContext, mem: &Memory) -> StoreResult<String> {
        Ok(mem.id.clone())
    }

    async fn get(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        if id == "exists" {
            Ok(dummy_memory(id))
        } else {
            Err(StoreError::NotFound { id: id.to_string() })
        }
    }

    async fn update(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _patch: UpdatePatch,
    ) -> StoreResult<()> {
        Ok(())
    }

    async fn delete(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<()> {
        Ok(())
    }

    async fn list(&self, _ctx: &CallerContext, _filter: &Filter) -> StoreResult<Vec<Memory>> {
        Ok(vec![dummy_memory("listed")])
    }

    async fn search(
        &self,
        _ctx: &CallerContext,
        _query: &str,
        _filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        Ok(vec![dummy_memory("searched")])
    }

    async fn verify(&self, _ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        Ok(VerifyReport {
            memory_id: id.to_string(),
            integrity_ok: true,
            findings: vec![],
            signature_verified: false,
            cid_ok: None,
            cid_mismatch: None,
        })
    }

    async fn link(&self, _ctx: &CallerContext, _link: &MemoryLink) -> StoreResult<()> {
        Ok(())
    }

    async fn list_links(&self, _ns: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        Ok(vec![])
    }
}

impl crate::store::MemoryStoreBatchEmbed for MinimalStore {}

impl crate::store::MemoryStoreSafety for MinimalStore {}

#[async_trait]
impl crate::store::MemoryStoreIdentity for MinimalStore {
    async fn register_agent(
        &self,
        _ctx: &CallerContext,
        _agent: &AgentRegistration,
    ) -> StoreResult<()> {
        Ok(())
    }
}

impl crate::store::MemoryStoreCoordination for MinimalStore {}

impl crate::store::MemoryStoreGovernance for MinimalStore {}

#[async_trait]
impl crate::store::MemoryStoreArchivePortability for MinimalStore {
    async fn read_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _ids: &[String],
    ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _entries: &[crate::portability::dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &crate::store::CallerContext,
        _req: crate::store::AdminImportRequest,
    ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

impl crate::store::MemoryStoreIntrospectionKg for MinimalStore {}

impl crate::store::MemoryStoreCognition for MinimalStore {}

impl crate::store::MemoryStoreFederation for MinimalStore {}

impl MemoryStore for MinimalStore {}

/// Configurable backfill double for the sweep loop-termination
/// pins: `list_unembedded` always reports `rows` candidate rows
/// (a stalled scan — the pathological re-scan-forever shape), and
/// `set_embeddings_batch` reports `written_per_chunk` rows
/// actually updated (0 models every row vanishing between scan
/// and write).
pub(self) struct StalledBackfillStore {
    pub(self) rows: usize,
    pub(self) written_per_chunk: usize,
}

#[async_trait]
impl crate::store::MemoryStoreCore for StalledBackfillStore {
    fn capabilities(&self) -> Capabilities {
        Capabilities::DURABLE
    }

    async fn store(&self, _: &CallerContext, m: &Memory) -> StoreResult<String> {
        Ok(m.id.clone())
    }

    async fn get(&self, _: &CallerContext, id: &str) -> StoreResult<Memory> {
        Err(StoreError::NotFound { id: id.to_string() })
    }

    async fn update(&self, _: &CallerContext, _: &str, _: UpdatePatch) -> StoreResult<()> {
        Ok(())
    }

    async fn delete(&self, _: &CallerContext, _: &str) -> StoreResult<()> {
        Ok(())
    }

    async fn list(&self, _: &CallerContext, _: &Filter) -> StoreResult<Vec<Memory>> {
        Ok(vec![])
    }

    async fn search(&self, _: &CallerContext, _: &str, _: &Filter) -> StoreResult<Vec<Memory>> {
        Ok(vec![])
    }

    async fn verify(&self, _: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        Ok(VerifyReport {
            memory_id: id.to_string(),
            integrity_ok: true,
            findings: vec![],
            signature_verified: false,
            cid_ok: None,
            cid_mismatch: None,
        })
    }

    async fn link(&self, _: &CallerContext, _: &MemoryLink) -> StoreResult<()> {
        Ok(())
    }

    async fn list_links(&self, _: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        Ok(vec![])
    }
}

#[async_trait]
impl crate::store::MemoryStoreBatchEmbed for StalledBackfillStore {
    async fn list_unembedded(
        &self,
        _ctx: &CallerContext,
        limit: usize,
    ) -> StoreResult<Vec<(String, String, String)>> {
        Ok((0..self.rows.min(limit))
            .map(|i| {
                (
                    format!("stalled-{i}"),
                    format!("title {i}"),
                    format!("content {i}"),
                )
            })
            .collect())
    }

    async fn set_embeddings_batch(
        &self,
        _ctx: &CallerContext,
        _entries: &[(String, Vec<f32>)],
        _space: &str,
    ) -> StoreResult<usize> {
        Ok(self.written_per_chunk)
    }
}

impl crate::store::MemoryStoreSafety for StalledBackfillStore {}

#[async_trait]
impl crate::store::MemoryStoreIdentity for StalledBackfillStore {
    async fn register_agent(&self, _: &CallerContext, _: &AgentRegistration) -> StoreResult<()> {
        Ok(())
    }
}

impl crate::store::MemoryStoreCoordination for StalledBackfillStore {}

impl crate::store::MemoryStoreGovernance for StalledBackfillStore {}

#[async_trait]
impl crate::store::MemoryStoreArchivePortability for StalledBackfillStore {
    async fn read_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _ids: &[String],
    ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _entries: &[crate::portability::dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &crate::store::CallerContext,
        _req: crate::store::AdminImportRequest,
    ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

impl crate::store::MemoryStoreIntrospectionKg for StalledBackfillStore {}

impl crate::store::MemoryStoreCognition for StalledBackfillStore {}

impl crate::store::MemoryStoreFederation for StalledBackfillStore {}

impl MemoryStore for StalledBackfillStore {}

/// Minimal adapter that implements only the required trait methods
/// and deliberately does NOT override `begin_transaction`, so the
/// default-impl body in the trait definition is actually executed
/// (the older `default_begin_transaction_errors` test only
/// constructed the error variant by hand).
pub(self) struct DefaultImplProbeStore;

#[async_trait::async_trait]
impl crate::store::MemoryStoreCore for DefaultImplProbeStore {
    fn capabilities(&self) -> Capabilities {
        Capabilities::empty()
    }

    async fn store(&self, _ctx: &CallerContext, _memory: &Memory) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "store".to_string(),
        })
    }

    async fn get(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        Err(StoreError::NotFound { id: id.to_string() })
    }

    async fn update(&self, _ctx: &CallerContext, id: &str, _patch: UpdatePatch) -> StoreResult<()> {
        Err(StoreError::NotFound { id: id.to_string() })
    }

    async fn delete(&self, _ctx: &CallerContext, id: &str) -> StoreResult<()> {
        Err(StoreError::NotFound { id: id.to_string() })
    }

    async fn list(&self, _ctx: &CallerContext, _filter: &Filter) -> StoreResult<Vec<Memory>> {
        Ok(Vec::new())
    }

    async fn search(
        &self,
        _ctx: &CallerContext,
        _query: &str,
        _filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        Ok(Vec::new())
    }

    async fn verify(&self, _ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        Ok(VerifyReport {
            memory_id: id.to_string(),
            integrity_ok: true,
            findings: Vec::new(),
            signature_verified: false,
            cid_ok: None,
            cid_mismatch: None,
        })
    }

    async fn link(&self, _ctx: &CallerContext, _link: &MemoryLink) -> StoreResult<()> {
        Ok(())
    }

    async fn list_links(&self, _namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        Ok(vec![])
    }
}

impl crate::store::MemoryStoreBatchEmbed for DefaultImplProbeStore {}

impl crate::store::MemoryStoreSafety for DefaultImplProbeStore {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreIdentity for DefaultImplProbeStore {
    async fn register_agent(
        &self,
        _ctx: &CallerContext,
        _agent: &AgentRegistration,
    ) -> StoreResult<()> {
        Ok(())
    }
}

impl crate::store::MemoryStoreCoordination for DefaultImplProbeStore {}

impl crate::store::MemoryStoreGovernance for DefaultImplProbeStore {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreArchivePortability for DefaultImplProbeStore {
    async fn read_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _ids: &[String],
    ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _entries: &[crate::portability::dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &crate::store::CallerContext,
        _req: crate::store::AdminImportRequest,
    ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

impl crate::store::MemoryStoreIntrospectionKg for DefaultImplProbeStore {}

impl crate::store::MemoryStoreCognition for DefaultImplProbeStore {}

impl crate::store::MemoryStoreFederation for DefaultImplProbeStore {}

impl MemoryStore for DefaultImplProbeStore {}
