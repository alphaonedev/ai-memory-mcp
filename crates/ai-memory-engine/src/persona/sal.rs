// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10830 (`NHI-P1-4`) — SAL-backed [`SalPersonaGenerator`] and
//! [`get_latest_persona_via_store`] for full SQLite + PostgreSQL parity.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use sha2::{Digest, Sha256};

use super::{
    ANONYMOUS_CURATOR_AGENT_ID, CROSS_NAMESPACE_SENTINEL, Persona, PersonaConfig, PersonaError,
    PersonaScope, SignablePersona, persona_title, render_body_with_footnotes, validate_entity_id,
};
use crate::autonomy::AutonomyLlm;
use crate::identity::keypair::AgentKeypair;
use crate::models::{ConfidenceSource, Memory, MemoryKind, field_names};
use crate::store::{CallerContext, MemoryStore};
use crate::validate;

/// Convert a persisted `MemoryKind::Persona` row into its public [`Persona`] DTO.
#[must_use]
pub fn persona_from_memory(mem: &Memory) -> Persona {
    let envelope = mem
        .metadata
        .get("persona")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let sources = envelope
        .get("sources")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let attest_level = envelope
        .get(field_names::ATTEST_LEVEL)
        .and_then(|v| v.as_str())
        .unwrap_or(crate::models::AttestLevel::Unsigned.as_str())
        .to_string();
    Persona {
        id: mem.id.clone(),
        entity_id: mem.entity_id.clone().unwrap_or_default(),
        namespace: mem.namespace.clone(),
        body_md: mem.content.clone(),
        sources,
        generated_at: mem.created_at.clone(),
        version: mem.persona_version.unwrap_or(1),
        attest_level,
    }
}

/// Read the latest lifecycle-visible, caller-visible [`Persona`] via SAL
/// (`MemoryStore`) — uniform across SQLite and PostgreSQL (`NHI-P1-4`).
///
/// # Errors
/// Propagates underlying SAL store errors.
pub async fn get_latest_persona_via_store(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    entity_id: &str,
    namespace: &str,
) -> anyhow::Result<Option<Persona>> {
    let mem = store
        .get_latest_persona_memory(ctx, entity_id, namespace)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(mem.as_ref().map(persona_from_memory))
}

/// SAL-backed persona generator (`NHI-P1-4`) providing full PostgreSQL + SQLite
/// parity with [`super::PersonaGenerator`], including `min(source.confidence)`
/// propagation, contradiction exclusion, `agent_attested`/`established`
/// prioritization, and atomic persistence + signing.
pub struct SalPersonaGenerator<'a> {
    store: &'a dyn MemoryStore,
    llm: &'a dyn AutonomyLlm,
    signer: Option<&'a AgentKeypair>,
    config: PersonaConfig,
    reader: Option<&'a str>,
}

impl<'a> SalPersonaGenerator<'a> {
    /// Construct a new SAL-backed persona generator.
    #[must_use]
    pub fn new(
        store: &'a dyn MemoryStore,
        llm: &'a dyn AutonomyLlm,
        signer: Option<&'a AgentKeypair>,
        config: PersonaConfig,
    ) -> Self {
        Self {
            store,
            llm,
            signer,
            config,
            reader: None,
        }
    }

    /// Bind source-reflection loading to `reader`'s `memory_get` visibility.
    #[must_use]
    pub fn reading_as(mut self, reader: Option<&'a str>) -> Self {
        self.reader = reader;
        self
    }

    fn agent_id(&self) -> String {
        self.signer
            .map(|kp| kp.agent_id.clone())
            .unwrap_or_else(|| ANONYMOUS_CURATOR_AGENT_ID.to_string())
    }

    /// Generate a fresh Persona for `(entity_id, namespace)` via SAL.
    ///
    /// # Errors
    /// Returns [`PersonaError`] on validation, empty pool, LLM, or store failure.
    pub async fn generate(
        &self,
        entity_id: &str,
        namespace: &str,
    ) -> std::result::Result<Persona, PersonaError> {
        self.generate_in_scope(entity_id, PersonaScope::Single(namespace))
            .await
    }

    /// Cross-namespace SAL persona generation targeting `target_namespace`.
    ///
    /// # Errors
    /// Returns [`PersonaError`] on validation, empty pool, LLM, or store failure.
    pub async fn generate_cross_namespace(
        &self,
        entity_id: &str,
        target_namespace: &str,
    ) -> std::result::Result<Persona, PersonaError> {
        self.generate_in_scope(entity_id, PersonaScope::AnyTargeting(target_namespace))
            .await
    }

    async fn generate_in_scope(
        &self,
        entity_id: &str,
        scope: PersonaScope<'_>,
    ) -> std::result::Result<Persona, PersonaError> {
        validate_entity_id(entity_id)?;
        let namespace = match scope {
            PersonaScope::Single(ns) | PersonaScope::AnyTargeting(ns) => ns,
        };
        validate::validate_namespace(namespace)
            .map_err(|e| PersonaError::Validation(e.to_string()))?;

        let writer = match self.signer {
            Some(kp) => kp.agent_id.clone(),
            None => self
                .reader
                .map(str::to_string)
                .unwrap_or_else(|| self.agent_id()),
        };
        let ctx = CallerContext::for_agent(self.reader.unwrap_or(&writer));
        let query_ns = match scope {
            PersonaScope::Single(ns) => Some(ns),
            PersonaScope::AnyTargeting(_) => None,
        };
        let sources = self
            .store
            .load_reflections_for_entity(
                &ctx,
                entity_id,
                query_ns,
                self.config.max_reflection_sources,
                self.reader,
            )
            .await
            .map_err(|e| PersonaError::Db(anyhow::anyhow!("{e}")))?;

        if sources.is_empty() {
            let reported_ns = match scope {
                PersonaScope::Single(ns) => ns.to_string(),
                PersonaScope::AnyTargeting(_) => CROSS_NAMESPACE_SENTINEL.to_string(),
            };
            return Err(PersonaError::NoReflections {
                entity_id: entity_id.to_string(),
                namespace: reported_ns,
            });
        }

        let version = self
            .store
            .next_persona_version(&ctx, entity_id, namespace)
            .await
            .map_err(|e| PersonaError::Db(anyhow::anyhow!("{e}")))?;

        let std_owner = match self.store.get_namespace_standard(&ctx, namespace).await {
            Ok(Some((std_id, _))) => self.store.get(&ctx, &std_id).await.ok().and_then(|m| {
                m.metadata
                    .get("agent_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            }),
            _ => None,
        };
        let ns_owner = crate::role_grounding::substrate_owner_hint(std_owner, namespace);
        let (grounded_owner, llm_input) = crate::role_grounding::summary_inputs_with(
            &sources,
            ns_owner.as_deref(),
            Some(&writer),
        );
        let body_md_raw = self
            .llm
            .summarize_memories_grounded(grounded_owner.as_deref(), &llm_input)
            .map_err(|e| PersonaError::Llm(e.to_string()))?;
        let body_md = render_body_with_footnotes(&body_md_raw, &sources);

        let now = Utc::now().to_rfc3339();
        let title = persona_title(entity_id, version);
        let source_ids: Vec<String> = sources.iter().map(|m| m.id.clone()).collect();
        let persona_id_local = uuid::Uuid::new_v4().to_string();

        let body_hash = {
            let mut h = Sha256::new();
            h.update(body_md.as_bytes());
            let mut out = [0u8; 32];
            out.copy_from_slice(&h.finalize());
            out
        };
        let signature_bytes: Option<Vec<u8>> = match self.signer {
            Some(kp) if kp.can_sign() => {
                let p = SignablePersona {
                    persona_id: persona_id_local.as_str(),
                    entity_id,
                    namespace,
                    version,
                    generated_at: now.as_str(),
                    sources: &source_ids,
                    body_md_sha256: &body_hash,
                };
                Some(
                    crate::identity::sign::sign_persona(kp, &p)
                        .map_err(|e| PersonaError::Db(anyhow::anyhow!("sign persona: {e}")))?,
                )
            }
            _ => None,
        };
        let attest_level = if signature_bytes.is_some() {
            crate::models::AttestLevel::SelfSigned.as_str().to_string()
        } else {
            crate::models::AttestLevel::Unsigned.as_str().to_string()
        };

        let mut persona_env = serde_json::json!({
            "entity_id": entity_id,
            "sources": source_ids.clone(),
            "version": version,
            (field_names::ATTEST_LEVEL): attest_level,
            (field_names::GENERATED_AT): now,
        });
        if let Some(ref sig) = signature_bytes
            && let Some(obj) = persona_env.as_object_mut()
        {
            obj.insert(
                "signature".to_string(),
                serde_json::Value::String(BASE64_STANDARD.encode(sig)),
            );
        }
        let mut metadata = serde_json::json!({
            "agent_id": writer,
            "persona": persona_env,
        });
        crate::role_grounding::stamp_folded_with(
            &mut metadata,
            &sources,
            ns_owner.as_deref(),
            Some(&writer),
        );

        let min_confidence = sources
            .iter()
            .map(|m| {
                if m.confidence.is_finite() {
                    m.confidence
                } else {
                    0.0
                }
            })
            .min_by(f64::total_cmp)
            .unwrap_or(0.0)
            .clamp(0.0, 1.0);

        let persona_mem = Memory {
            id: persona_id_local,
            tier: self.config.tier.clone(),
            namespace: namespace.to_string(),
            title,
            content: body_md.clone(),
            tags: vec!["persona".to_string()],
            priority: 7,
            confidence: min_confidence,
            source: "curator".to_string(),
            created_at: now.clone(),
            updated_at: now.clone(),
            metadata,
            memory_kind: MemoryKind::Persona,
            entity_id: Some(entity_id.to_string()),
            persona_version: Some(version),
            confidence_source: ConfidenceSource::CuratorDerived,
            lifecycle_state: crate::models::LifecycleState::Open,
            ..Memory::default()
        };

        let persisted_id = self
            .store
            .persist_persona_atomic(
                &ctx,
                &persona_mem,
                &source_ids,
                &writer,
                signature_bytes.as_deref(),
                &attest_level,
                self.signer,
            )
            .await
            .map_err(|e| PersonaError::Db(anyhow::anyhow!("{e}")))?;

        Ok(Persona {
            id: persisted_id,
            entity_id: entity_id.to_string(),
            namespace: namespace.to_string(),
            body_md,
            sources: source_ids,
            generated_at: now,
            version,
            attest_level,
        })
    }
}
