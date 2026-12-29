// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated `ai-memory-sal` cross-crate trait-default tests (#10749 Phase 3C).
//!
//! Exercises `MemoryStore` trait defaults and `run_embedding_backfill_on_store`
//! together with `embeddings`, `storage`/`db`, and `portability::link_restore`.

#![cfg(feature = "sal")]

use ai_memory::models::{AgentRegistration, Memory, MemoryLink, Tier};
use ai_memory::store::{
    AdminImportOutcome, AdminImportRequest, BoxBackendError, CallerContext, Capabilities, Filter,
    MemoryStore, MemoryStoreBatchEmbed, MemoryStoreCore, MemoryStoreIdentity, StoreError,
    StoreResult, UpdatePatch, VerifyReport, run_embedding_backfill_on_store,
};
use async_trait::async_trait;

struct MockOllamaEmbedder;

impl ai_memory::embeddings::Embed for MockOllamaEmbedder {
    fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        let hash = text.bytes().fold(0u32, |acc, b| {
            acc.wrapping_mul(31).wrapping_add(u32::from(b))
        });
        let base = f32::from(u16::try_from(hash % 1000).expect("mod 1000 fits u16")) / 1000.0;
        Ok((0u16..768)
            .map(|i| base + (f32::from(i) * 0.0001).sin().abs())
            .collect())
    }

    fn space_fingerprint(&self) -> String {
        ai_memory::models::embedding_contract::MOCK_EMBEDDER_SPACE_FINGERPRINT.to_string()
    }
}

/// Minimal mock adapter that implements only the trait-required
/// methods. Every default-bodied method on `MemoryStore` is exercised
/// through this adapter so the default bodies have coverage.
struct MinimalStore;

fn dummy_memory(id: &str) -> Memory {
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
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ai_memory::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: ai_memory::models::LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[async_trait]
impl ai_memory::store::MemoryStoreCore for MinimalStore {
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

impl ai_memory::store::MemoryStoreBatchEmbed for MinimalStore {}

impl ai_memory::store::MemoryStoreSafety for MinimalStore {}

#[async_trait]
impl ai_memory::store::MemoryStoreIdentity for MinimalStore {
    async fn register_agent(
        &self,
        _ctx: &CallerContext,
        _agent: &AgentRegistration,
    ) -> StoreResult<()> {
        Ok(())
    }
}

impl ai_memory::store::MemoryStoreCoordination for MinimalStore {}

impl ai_memory::store::MemoryStoreGovernance for MinimalStore {}

#[async_trait]
impl ai_memory::store::MemoryStoreArchivePortability for MinimalStore {
    async fn read_atom_columns(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _ids: &[String],
    ) -> ai_memory::store::StoreResult<Vec<ai_memory::portability::dto::AtomColumnsDto>> {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _entries: &[ai_memory::portability::dto::AtomColumnsDto],
    ) -> ai_memory::store::StoreResult<ai_memory::portability::atom_columns::AtomColumnsApplied>
    {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _req: ai_memory::store::AdminImportRequest,
    ) -> ai_memory::store::StoreResult<ai_memory::store::AdminImportOutcome> {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

impl ai_memory::store::MemoryStoreIntrospectionKg for MinimalStore {}

impl ai_memory::store::MemoryStoreCognition for MinimalStore {}

impl ai_memory::store::MemoryStoreFederation for MinimalStore {}

impl ai_memory::store::MemoryStoreOffload for MinimalStore {}
impl MemoryStore for MinimalStore {}

/// Configurable backfill double for the sweep loop-termination
/// pins: `list_unembedded` always reports `rows` candidate rows
/// (a stalled scan — the pathological re-scan-forever shape), and
/// `set_embeddings_batch` reports `written_per_chunk` rows
/// actually updated (0 models every row vanishing between scan
/// and write).
struct StalledBackfillStore {
    rows: usize,
    written_per_chunk: usize,
}

#[async_trait]
impl ai_memory::store::MemoryStoreCore for StalledBackfillStore {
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
impl ai_memory::store::MemoryStoreBatchEmbed for StalledBackfillStore {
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

impl ai_memory::store::MemoryStoreSafety for StalledBackfillStore {}

#[async_trait]
impl ai_memory::store::MemoryStoreIdentity for StalledBackfillStore {
    async fn register_agent(&self, _: &CallerContext, _: &AgentRegistration) -> StoreResult<()> {
        Ok(())
    }
}

impl ai_memory::store::MemoryStoreCoordination for StalledBackfillStore {}

impl ai_memory::store::MemoryStoreGovernance for StalledBackfillStore {}

#[async_trait]
impl ai_memory::store::MemoryStoreArchivePortability for StalledBackfillStore {
    async fn read_atom_columns(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _ids: &[String],
    ) -> ai_memory::store::StoreResult<Vec<ai_memory::portability::dto::AtomColumnsDto>> {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _entries: &[ai_memory::portability::dto::AtomColumnsDto],
    ) -> ai_memory::store::StoreResult<ai_memory::portability::atom_columns::AtomColumnsApplied>
    {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _req: ai_memory::store::AdminImportRequest,
    ) -> ai_memory::store::StoreResult<ai_memory::store::AdminImportOutcome> {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

impl ai_memory::store::MemoryStoreIntrospectionKg for StalledBackfillStore {}

impl ai_memory::store::MemoryStoreCognition for StalledBackfillStore {}

impl ai_memory::store::MemoryStoreFederation for StalledBackfillStore {}

impl ai_memory::store::MemoryStoreOffload for StalledBackfillStore {}
impl MemoryStore for StalledBackfillStore {}

/// Minimal adapter that implements only the required trait methods
/// and deliberately does NOT override `begin_transaction`, so the
/// default-impl body in the trait definition is actually executed
/// (the older `default_begin_transaction_errors` test only
/// constructed the error variant by hand).
struct DefaultImplProbeStore;

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreCore for DefaultImplProbeStore {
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

impl ai_memory::store::MemoryStoreBatchEmbed for DefaultImplProbeStore {}

impl ai_memory::store::MemoryStoreSafety for DefaultImplProbeStore {}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreIdentity for DefaultImplProbeStore {
    async fn register_agent(
        &self,
        _ctx: &CallerContext,
        _agent: &AgentRegistration,
    ) -> StoreResult<()> {
        Ok(())
    }
}

impl ai_memory::store::MemoryStoreCoordination for DefaultImplProbeStore {}

impl ai_memory::store::MemoryStoreGovernance for DefaultImplProbeStore {}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreArchivePortability for DefaultImplProbeStore {
    async fn read_atom_columns(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _ids: &[String],
    ) -> ai_memory::store::StoreResult<Vec<ai_memory::portability::dto::AtomColumnsDto>> {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _entries: &[ai_memory::portability::dto::AtomColumnsDto],
    ) -> ai_memory::store::StoreResult<ai_memory::portability::atom_columns::AtomColumnsApplied>
    {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _req: ai_memory::store::AdminImportRequest,
    ) -> ai_memory::store::StoreResult<ai_memory::store::AdminImportOutcome> {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

impl ai_memory::store::MemoryStoreIntrospectionKg for DefaultImplProbeStore {}

impl ai_memory::store::MemoryStoreCognition for DefaultImplProbeStore {}

impl ai_memory::store::MemoryStoreFederation for DefaultImplProbeStore {}

impl ai_memory::store::MemoryStoreOffload for DefaultImplProbeStore {}
impl MemoryStore for DefaultImplProbeStore {}

#[tokio::test]
async fn backfill_sweep_handles_zero_batch_embed_err_and_write_err() {
    struct BackfillStore {
        fail_write: bool,
    }
    #[async_trait]
    impl ai_memory::store::MemoryStoreCore for BackfillStore {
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
    impl ai_memory::store::MemoryStoreBatchEmbed for BackfillStore {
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
    impl ai_memory::store::MemoryStoreSafety for BackfillStore {}
    #[async_trait]
    impl ai_memory::store::MemoryStoreIdentity for BackfillStore {
        async fn register_agent(
            &self,
            _ctx: &CallerContext,
            _agent: &AgentRegistration,
        ) -> StoreResult<()> {
            Ok(())
        }
    }
    impl ai_memory::store::MemoryStoreCoordination for BackfillStore {}
    impl ai_memory::store::MemoryStoreGovernance for BackfillStore {}
    #[async_trait]
    impl ai_memory::store::MemoryStoreArchivePortability for BackfillStore {
        async fn read_atom_columns(
            &self,
            _ctx: &CallerContext,
            _ids: &[String],
        ) -> StoreResult<Vec<ai_memory::portability::dto::AtomColumnsDto>> {
            Err(StoreError::UnsupportedCapability {
                capability: "READ_ATOM_COLUMNS".to_string(),
            })
        }
        async fn apply_atom_columns(
            &self,
            _ctx: &CallerContext,
            _entries: &[ai_memory::portability::dto::AtomColumnsDto],
        ) -> StoreResult<ai_memory::portability::atom_columns::AtomColumnsApplied> {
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
    impl ai_memory::store::MemoryStoreIntrospectionKg for BackfillStore {}
    impl ai_memory::store::MemoryStoreCognition for BackfillStore {}
    impl ai_memory::store::MemoryStoreFederation for BackfillStore {}
    impl ai_memory::store::MemoryStoreOffload for BackfillStore {}
    impl MemoryStore for BackfillStore {}

    struct FailingEmbedder;
    impl ai_memory::embeddings::Embed for FailingEmbedder {
        fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
            anyhow::bail!("synthetic embed failure")
        }
        fn space_fingerprint(&self) -> String {
            "failing-test-3".to_string()
        }
    }

    let ctx = CallerContext::for_admin("backfill-cov");
    let ok_emb = MockOllamaEmbedder;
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

#[tokio::test]
async fn default_update_embedding_refuses_rather_than_dropping_the_vector_3242() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    match s
        .update_embedding(
            &ctx,
            "any",
            Some(&[0.5_f32]),
            &ai_memory::embeddings::embedding_space_fingerprint("test-space"),
        )
        .await
    {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "UPDATE_EMBEDDING");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(()) => panic!("returned success while discarding the embedding"),
    }
}

/// v1.0.0 #2639 (was: #1579 A4 "sqlite serve surface unchanged") — an
/// adapter that does NOT implement `list_unembedded` no longer answers
/// `Ok(vec![])`. The sweep therefore stops on the ERROR arm (WARN,
/// zero rows written) instead of reading an empty first scan as
/// end-of-corpus and reporting a clean pass over a corpus it never
/// looked at. `SqliteStore` now implements the scan, so the real sqlite
/// `serve` surface gains the backfill rather than losing anything.
#[tokio::test]
async fn backfill_sweep_stops_loudly_on_unsupported_list_unembedded_2639() {
    let s = MinimalStore;
    let ctx = CallerContext::for_admin(ai_memory::identity::sentinels::EMBEDDING_BACKFILL);
    // The scan refuses before the embedder is consulted.
    match s.list_unembedded(&ctx, 8).await {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "LIST_UNEMBEDDED");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(rows) => panic!(
            "an adapter with no scan must refuse, not report {} row(s)",
            rows.len()
        ),
    }
    let emb = MockOllamaEmbedder;
    let written = run_embedding_backfill_on_store(&s, &ctx, &emb, 8).await;
    assert_eq!(
        written, 0,
        "an unsupported scan writes nothing (and logs the refusal)"
    );
}

/// #3242 item 6 — the default `set_embeddings_batch` loops
/// `update_embedding`, which now refuses. An adapter that implements
/// neither must not report a fully-written batch.
#[tokio::test]
async fn default_set_embeddings_batch_refuses_when_update_embedding_is_unimplemented_3242() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let entries = vec![
        ("a".to_string(), vec![0.1_f32]),
        ("b".to_string(), vec![0.2_f32]),
    ];
    match s
        .set_embeddings_batch(
            &ctx,
            &entries,
            &ai_memory::embeddings::embedding_space_fingerprint("test-space"),
        )
        .await
    {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "UPDATE_EMBEDDING");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(n) => panic!("reported {n} written rows while dropping the vectors"),
    }
}

/// #1579 A4 — zero-progress guard: a scan that keeps reporting the
/// same candidate rows while the batch write lands 0 of them (rows
/// deleted between scan and write, or a pathological adapter) MUST
/// terminate the sweep instead of re-scanning forever. Also passes
/// `batch_size = 0` to pin the zero→default chunk-size coercion
/// (a `LIMIT 0` scan would otherwise silently skip the sweep). The
/// timeout converts a guard regression into a test failure rather
/// than a hung suite.
#[tokio::test]
async fn backfill_sweep_zero_progress_guard_terminates() {
    let s = StalledBackfillStore {
        rows: 3,
        written_per_chunk: 0,
    };
    let ctx = CallerContext::for_admin(ai_memory::identity::sentinels::EMBEDDING_BACKFILL);
    let emb = MockOllamaEmbedder;
    let written = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_embedding_backfill_on_store(&s, &ctx, &emb, 0),
    )
    .await
    .expect("zero-progress sweep must terminate, not loop forever");
    assert_eq!(written, 0, "zero-progress pass writes nothing");
}

/// #1579 A4 — embedder/scan misalignment guard: when `embed_batch`
/// returns a different number of vectors than inputs, pairing ids
/// with the wrong vectors would corrupt semantic recall. The sweep
/// must stop WITHOUT writing the misaligned chunk (and without
/// spinning on the unchanged scan).
#[tokio::test]
async fn backfill_sweep_stops_on_embedder_vector_count_mismatch() {
    /// Trait-only fake: always returns ONE vector regardless of
    /// input count (the `MockEmbedder` is documented never to
    /// misalign, so the guard arm needs this fake to be reachable).
    struct MisalignedEmbedder;
    impl ai_memory::embeddings::Embed for MisalignedEmbedder {
        fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
            Ok(vec![0.0_f32])
        }
        fn embed_batch(&self, _texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
            Ok(vec![vec![0.0_f32]])
        }
    }

    let s = StalledBackfillStore {
        rows: 3,
        // Would-be progress if the misaligned chunk were written —
        // the guard must stop BEFORE the write, so the sweep still
        // returns 0.
        written_per_chunk: 3,
    };
    let ctx = CallerContext::for_admin(ai_memory::identity::sentinels::EMBEDDING_BACKFILL);
    let written = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_embedding_backfill_on_store(&s, &ctx, &MisalignedEmbedder, 8),
    )
    .await
    .expect("misaligned sweep must terminate, not loop forever");
    assert_eq!(written, 0, "misaligned chunk must be dropped, not written");
}

// -----------------------------------------------------------------
// Coverage lift (per-module floor): exercise the default trait
// method body, the remaining StoreError display arms, and the
// Track-J row shapes' serde derives — all previously untested.
// -----------------------------------------------------------------

/// Companion to the api-key default probe: pins the SAME
/// fail-loud-vs-inert contract for the adjacent #626 Layer-3 agent-PUBKEY
/// default impls on an adapter that does not override key provisioning.
/// `bind`/`revoke` fail loudly with `UnsupportedCapability` (an operator
/// who believes a key is bound/revoked gets an error, not a silent drop);
/// `agent_pubkey` returns `Ok(None)` (no attestable key), so the write-gate
/// disposition decides an unsigned write's fate.
#[test]
fn default_agent_pubkey_impls_are_inert_and_provisioning_is_unsupported() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store = DefaultImplProbeStore;
    let ctx = CallerContext::for_agent("test-agent");

    // #3464 — the two challenge defaults must fail LOUD, never hand back a
    // challenge no `consume` will honour (or a `None` that looks like a
    // legitimately refused bind).
    match rt.block_on(store.issue_pubkey_bind_challenge(&ctx, "alice", "cHVia2V5", "d")) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "ISSUE_PUBKEY_BIND_CHALLENGE");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(_) => panic!("default issue_pubkey_bind_challenge must error"),
    }
    match rt.block_on(store.consume_pubkey_bind_challenge(&ctx, "alice", "nonce")) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "CONSUME_PUBKEY_BIND_CHALLENGE");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(_) => panic!("default consume_pubkey_bind_challenge must error"),
    }

    // A `PossessionProof` cannot be constructed without a store that can
    // issue and consume a challenge — which is the whole point — so mint a
    // real one against an in-memory database to drive the default
    // `bind_agent_pubkey` below.
    let probe_kp = ai_memory::identity::keypair::generate("alice").expect("gen");
    let probe_sk = probe_kp.private.as_ref().expect("generated private key");
    let probe_conn =
        ai_memory::db::open(std::path::Path::new(":memory:")).expect("in-memory db for proof");
    let probe_proof =
        ai_memory::storage::prove_possession_with_conn(&probe_conn, "alice", probe_sk)
            .expect("prove possession against a real challenge table");
    match rt.block_on(store.bind_agent_pubkey(&ctx, "alice", "cHVia2V5", probe_proof)) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "BIND_AGENT_PUBKEY");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(()) => panic!("default bind_agent_pubkey must error"),
    }

    match rt.block_on(store.revoke_agent_pubkey(&ctx, "alice")) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "REVOKE_AGENT_PUBKEY");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(()) => panic!("default revoke_agent_pubkey must error"),
    }

    assert_eq!(
        rt.block_on(store.agent_pubkey("alice"))
            .expect("agent_pubkey default is infallible"),
        None
    );
}

/// #10388 / #10393 (3-agent vote (71472661) T-1) — an adapter that does
/// NOT override `restore_link` fails closed with `UnsupportedCapability`
/// naming `RESTORE_LINK`, never a silent fallback to a re-stamped `link`,
/// and its tally and warnings stay untouched.
#[test]
fn default_restore_link_returns_unsupported_capability_10388() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store = DefaultImplProbeStore;
    let ctx = CallerContext::for_agent("test-agent");
    let link = MemoryLink {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: ai_memory::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: Some("ai:peer".into()),
        signature: Some(vec![7; 64]),
        attest_level: Some(
            ai_memory::models::AttestLevel::PeerAttested
                .as_str()
                .to_string(),
        ),
        source_cid: None,
        target_cid: None,
    };
    let mut tally = ai_memory::portability::link_restore::LinkAdmission::default();
    let mut warnings = Vec::new();
    let err = rt
        .block_on(store.restore_link(
            &ctx,
            &link,
            ai_memory::portability::link_restore::LinkRestoreGates::Import,
            &mut tally,
            &mut warnings,
        ))
        .expect_err("default restore_link must refuse");
    assert!(
        matches!(&err, StoreError::UnsupportedCapability { capability }
            if capability == "RESTORE_LINK"),
        "expected UnsupportedCapability{{RESTORE_LINK}}, got: {err}"
    );
    assert_eq!((tally.lowered, tally.forged_skipped), (0, 0));
    assert!(
        warnings.is_empty(),
        "the refusal writes no warning: {warnings:?}"
    );
}

/// Coverage (per-module floor): drive the existing test-mod mock
/// adapters through their FULL method surface. The backfill tests
/// only call `list_unembedded` + `set_embeddings_batch` on
/// `StalledBackfillStore`, and only `begin_transaction` on
/// `DefaultImplProbeStore`, leaving their other stub bodies (and
/// the inherited trait defaults they expose) unexercised. A
/// conformance sweep covers them and pins that the mocks behave as
/// documented — cheap, real, and zero new mock surface.
#[tokio::test]
async fn mock_adapters_method_surface_conformance_cov() {
    let ctx = CallerContext::for_agent("cov-agent");
    let mem = {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            id: "cov-mem".into(),
            tier: Tier::Mid,
            namespace: "cov".into(),
            title: "t".into(),
            content: "c".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
            ..Memory::default()
        }
    };
    let link = MemoryLink {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: ai_memory::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let reg = AgentRegistration {
        agent_id: "ai:cov".into(),
        agent_type: "nhi".into(),
        capabilities: vec![],
        registered_at: chrono::Utc::now().to_rfc3339(),
        last_seen_at: chrono::Utc::now().to_rfc3339(),
    };
    let filter = Filter::default();

    // --- StalledBackfillStore: exercise the methods the backfill
    // tests never call.
    let sb = StalledBackfillStore {
        rows: 1,
        written_per_chunk: 1,
    };
    assert!(!sb.capabilities().is_empty());
    assert_eq!(sb.store(&ctx, &mem).await.unwrap(), mem.id);
    assert!(sb.get(&ctx, "x").await.is_err());
    sb.update(&ctx, "x", UpdatePatch::default()).await.unwrap();
    sb.delete(&ctx, "x").await.unwrap();
    assert!(sb.list(&ctx, &filter).await.unwrap().is_empty());
    assert!(sb.search(&ctx, "q", &filter).await.unwrap().is_empty());
    assert!(sb.verify(&ctx, "x").await.unwrap().integrity_ok);
    sb.link(&ctx, &link).await.unwrap();
    assert!(sb.list_links(None).await.unwrap().is_empty());
    sb.register_agent(&ctx, &reg).await.unwrap();

    // --- DefaultImplProbeStore: exercise every stub + the inherited
    // trait defaults it does NOT override (list_by_namespace_prefix
    // now surfaces UnsupportedCapability per #1625).
    let dp = DefaultImplProbeStore;
    assert!(dp.capabilities().is_empty());
    assert!(dp.store(&ctx, &mem).await.is_err());
    assert!(dp.get(&ctx, "x").await.is_err());
    assert!(dp.update(&ctx, "x", UpdatePatch::default()).await.is_err());
    assert!(dp.delete(&ctx, "x").await.is_err());
    assert!(dp.list(&ctx, &filter).await.unwrap().is_empty());
    assert!(dp.search(&ctx, "q", &filter).await.unwrap().is_empty());
    assert!(dp.verify(&ctx, "x").await.unwrap().integrity_ok);
    dp.link(&ctx, &link).await.unwrap();
    assert!(dp.list_links(None).await.unwrap().is_empty());
    dp.register_agent(&ctx, &reg).await.unwrap();
    // Inherited defaults (no override on DefaultImplProbeStore):
    assert!(
        matches!(
            dp.list_by_namespace_prefix(&ctx, "x", 10).await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#1625: default surfaces UnsupportedCapability"
    );
    // v1.0.0 #2638 — the store_with_embedding / store_batch defaults now
    // REFUSE with UnsupportedCapability instead of silently dropping the
    // vector / approximating the all-or-nothing batch contract.
    assert!(
        matches!(
            dp.store_with_embedding(&ctx, &mem, Some(&[0.1]), Some("test#none"))
                .await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#2638: the default must refuse, not drop the vector"
    );
    assert!(
        matches!(
            dp.store_batch(&ctx, std::slice::from_ref(&mem)).await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#2638: the default must refuse, not approximate atomicity"
    );
    // v1.0.0 #2639 — the list_unembedded default REFUSES rather than
    // answering `Ok(vec![])`: "nothing to embed" and "I never looked" must
    // not be the same value, or the backfill sweep reads an unimplemented
    // scan as end-of-corpus and reports a clean pass.
    assert!(
        matches!(
            dp.list_unembedded(&ctx, 8).await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#2639: the default must refuse, not claim an empty corpus"
    );
    // v1.0.0 #3242 item 6 — update_embedding default REFUSES rather
    // than Ok(()) dropping the vector (same #2444 / #2638 class as
    // store_with_embedding). DefaultImplProbeStore does not override.
    assert!(
        matches!(
            dp.update_embedding(
                &ctx,
                "x",
                Some(&[0.5_f32]),
                &ai_memory::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#3242: the default must refuse, not drop the vector"
    );
}
