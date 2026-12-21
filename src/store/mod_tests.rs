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
    ) -> crate::store::StoreResult<Vec<crate::store::sal_portability_dto::AtomColumnsDto>> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _entries: &[crate::store::sal_portability_dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::store::sal_portability_dto::AtomColumnsApplied> {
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
    ) -> crate::store::StoreResult<Vec<crate::store::sal_portability_dto::AtomColumnsDto>> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _entries: &[crate::store::sal_portability_dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::store::sal_portability_dto::AtomColumnsApplied> {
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
    ) -> crate::store::StoreResult<Vec<crate::store::sal_portability_dto::AtomColumnsDto>> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _entries: &[crate::store::sal_portability_dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::store::sal_portability_dto::AtomColumnsApplied> {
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

#[test]
fn shared_sal_guards_and_error_mappers() {
    let admin = CallerContext::for_admin("admin-cov");
    let agent = CallerContext::for_agent("alice");

    assert!(require_atom_columns_admin(&admin, OP_READ_ATOM_COLUMNS).is_ok());
    let err = require_atom_columns_admin(&agent, OP_READ_ATOM_COLUMNS).unwrap_err();
    assert!(matches!(err, StoreError::PermissionDenied { .. }), "{err}");

    let refused = anyhow::Error::new(crate::store::sal_portability_dto::AtomColumnsRefused {
        reason: "bad sidecar".to_string(),
    });
    match atom_columns_store_err(&refused) {
        StoreError::InvalidInput { detail } => assert_eq!(detail, "bad sidecar"),
        other => panic!("expected InvalidInput, got {other}"),
    }
    let generic = anyhow::anyhow!("io boom");
    assert!(matches!(
        atom_columns_store_err(&generic),
        StoreError::Backend(_)
    ));

    assert!(reject_unattributed_space("embed", "minilm-384").is_ok());
    assert!(matches!(
        reject_unattributed_space("embed", "   ").unwrap_err(),
        StoreError::InvalidInput { .. }
    ));

    let ids = vec!["a".to_string(), "b".to_string()];
    assert!(validate_consolidation_input(&ids, "valid summary", Some(&[1, 2])).is_ok());
    assert!(matches!(
        validate_consolidation_input(&ids, "   ", None).unwrap_err(),
        StoreError::InvalidInput { .. }
    ));
    assert!(matches!(
        validate_consolidation_input(&ids, "ok", Some(&[1])).unwrap_err(),
        StoreError::InvalidInput { .. }
    ));

    match consolidation_version_conflict("mem-42", 1, 3) {
        StoreError::Conflict { id } => assert_eq!(id, "mem-42"),
        other => panic!("expected Conflict, got {other}"),
    }
}

#[test]
fn integrity_cid_and_restamp_helpers() {
    let mut mem = dummy_memory("int-1");
    assert!(integrity_findings(&mem).is_empty());

    mem.title = "  ".to_string();
    mem.content = String::new();
    mem.created_at = "not-rfc3339".to_string();
    mem.metadata = serde_json::json!({});
    let findings = integrity_findings(&mem);
    assert_eq!(findings.len(), 4, "expected 4 findings, got {findings:?}");

    assert_eq!(cid_verify_fields(None, None), (None, None));
    assert_eq!(cid_verify_fields(Some("bafk"), None), (None, None));
    let genesis = b"genesis-preimage";
    let cid = crate::identity::cid::compute_cid(genesis);
    assert_eq!(
        cid_verify_fields(Some(&cid), Some(genesis)),
        (Some(true), None)
    );
    let (ok, mismatch) = cid_verify_fields(Some(&cid), Some(b"tampered"));
    assert_eq!(ok, Some(false));
    assert!(mismatch.is_some());

    // Non-object metadata resets to object; differing origin preserved.
    let mut non_obj = dummy_memory("rs-1");
    non_obj.metadata = serde_json::json!([1, 2]);
    assert_eq!(restamp_imported_agent_id(&mut non_obj, "ai:importer"), None);
    assert_eq!(non_obj.metadata["agent_id"], "ai:importer");

    let mut diff_origin = dummy_memory("rs-2");
    diff_origin.metadata = serde_json::json!({"agent_id": "ai:original"});
    assert_eq!(
        restamp_imported_agent_id(&mut diff_origin, "ai:importer").as_deref(),
        Some("ai:original")
    );
    assert_eq!(diff_origin.metadata["agent_id"], "ai:importer");
    assert_eq!(
        diff_origin.metadata[crate::models::field_names::IMPORTED_FROM_AGENT_ID],
        "ai:original"
    );
}

#[tokio::test]
async fn backfill_sweep_handles_zero_batch_embed_err_and_write_err() {
    struct BackfillStore {
        fail_write: bool,
    }
    #[async_trait]
    impl crate::store::MemoryStoreCore for BackfillStore {
        fn capabilities(&self) -> Capabilities {
            Capabilities::DURABLE
        }
        async fn store(&self, _ctx: &CallerContext, m: &Memory) -> StoreResult<String> {
            Ok(m.id.clone())
        }
        async fn get(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
            Err(StoreError::NotFound { id: id.to_string() })
        }
        async fn update(
            &self,
            _ctx: &CallerContext,
            _id: &str,
            _patch: UpdatePatch,
        ) -> StoreResult<()> {
            Ok(())
        }
        async fn delete(&self, _ctx: &CallerContext, id: &str) -> StoreResult<()> {
            Err(StoreError::NotFound { id: id.to_string() })
        }
        async fn list(&self, _ctx: &CallerContext, _filter: &Filter) -> StoreResult<Vec<Memory>> {
            Ok(vec![])
        }
        async fn search(
            &self,
            _ctx: &CallerContext,
            _query: &str,
            _filter: &Filter,
        ) -> StoreResult<Vec<Memory>> {
            Ok(vec![])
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
    #[async_trait]
    impl crate::store::MemoryStoreBatchEmbed for BackfillStore {
        async fn list_unembedded(
            &self,
            _ctx: &CallerContext,
            _limit: usize,
        ) -> StoreResult<Vec<(String, String, String)>> {
            Ok(vec![("m1".to_string(), "t".to_string(), "c".to_string())])
        }
        async fn set_embeddings_batch(
            &self,
            _ctx: &CallerContext,
            _entries: &[(String, Vec<f32>)],
            _space: &str,
        ) -> StoreResult<usize> {
            if self.fail_write {
                Err(StoreError::Backend(BoxBackendError::new("write fault")))
            } else {
                Ok(0)
            }
        }
    }
    impl crate::store::MemoryStoreSafety for BackfillStore {}
    #[async_trait]
    impl crate::store::MemoryStoreIdentity for BackfillStore {
        async fn register_agent(
            &self,
            _ctx: &CallerContext,
            _agent: &AgentRegistration,
        ) -> StoreResult<()> {
            Ok(())
        }
    }
    impl crate::store::MemoryStoreCoordination for BackfillStore {}
    impl crate::store::MemoryStoreGovernance for BackfillStore {}
    #[async_trait]
    impl crate::store::MemoryStoreArchivePortability for BackfillStore {
        async fn read_atom_columns(
            &self,
            _ctx: &CallerContext,
            _ids: &[String],
        ) -> StoreResult<Vec<crate::store::sal_portability_dto::AtomColumnsDto>> {
            Err(StoreError::UnsupportedCapability {
                capability: "READ_ATOM_COLUMNS".to_string(),
            })
        }
        async fn apply_atom_columns(
            &self,
            _ctx: &CallerContext,
            _entries: &[crate::store::sal_portability_dto::AtomColumnsDto],
        ) -> StoreResult<crate::store::sal_portability_dto::AtomColumnsApplied> {
            Err(StoreError::UnsupportedCapability {
                capability: "APPLY_ATOM_COLUMNS".to_string(),
            })
        }
        async fn import_rows(
            &self,
            _ctx: &CallerContext,
            _req: AdminImportRequest,
        ) -> StoreResult<AdminImportOutcome> {
            Err(StoreError::UnsupportedCapability {
                capability: "IMPORT_ROWS".to_string(),
            })
        }
    }
    impl crate::store::MemoryStoreIntrospectionKg for BackfillStore {}
    impl crate::store::MemoryStoreCognition for BackfillStore {}
    impl crate::store::MemoryStoreFederation for BackfillStore {}
    impl MemoryStore for BackfillStore {}

    struct FailingEmbedder;
    impl crate::embeddings::Embed for FailingEmbedder {
        fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
            anyhow::bail!("synthetic embed failure")
        }
        fn space_fingerprint(&self) -> String {
            "failing-test-3".to_string()
        }
    }

    let ctx = CallerContext::for_admin("backfill-cov");
    let ok_emb = crate::embeddings::test_support::MockEmbedder::new_ollama();
    // batch_size == 0 coerces to default, then set_embeddings_batch fails and stops.
    assert_eq!(
        run_embedding_backfill_on_store(&BackfillStore { fail_write: true }, &ctx, &ok_emb, 0)
            .await,
        0
    );
    // embed_batch error stops sweep cleanly without panicking.
    assert_eq!(
        run_embedding_backfill_on_store(
            &BackfillStore { fail_write: false },
            &ctx,
            &FailingEmbedder,
            4
        )
        .await,
        0
    );
}
