// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Canonical name strings for the legacy v1 flat config keys (plus the
//! `[embeddings]` section name) that appear on multiple production
//! sites (#1558).

/// Legacy flat `archive_max_days` key (v2: `[storage].archive_max_days`).
pub const ARCHIVE_MAX_DAYS: &str = "archive_max_days";
/// Legacy flat `archive_on_gc` key (v2: `[storage].archive_on_gc`).
pub const ARCHIVE_ON_GC: &str = "archive_on_gc";
/// Legacy flat `auto_tag_model` key (v2: `[llm.auto_tag].model`).
pub const AUTO_TAG_MODEL: &str = "auto_tag_model";
/// Legacy flat `cross_encoder` key (v2: `[reranker].enabled`).
pub const CROSS_ENCODER: &str = "cross_encoder";
/// Legacy flat `default_namespace` key (v2: `[storage].default_namespace`).
pub const DEFAULT_NAMESPACE: &str = "default_namespace";
/// Legacy flat `embedding_model` key (v2: `[embeddings].model`).
pub const EMBEDDING_MODEL: &str = "embedding_model";
/// `[embeddings].url` sectioned config-key label (#3823 SSOT so the
/// bracketed label is not scattered across the deprecation replacement,
/// the transit-scheme validator, and the doctor egress readout).
pub const EMBEDDINGS_URL: &str = "[embeddings].url";
/// Legacy flat `max_memory_mb` key. PARSED but NOT ENFORCED (FBL-13):
/// it has no runtime consumer — it does not cap memory or storage and is
/// NOT an auto-tier-selection input on any live path. `resolve_storage`
/// emits a one-shot WARN when it is set. Use `[limits].max_storage_bytes`
/// (`AI_MEMORY_MAX_STORAGE_BYTES`) for an actual per-agent storage ceiling.
pub const MAX_MEMORY_MB: &str = "max_memory_mb";
/// Legacy flat `ollama_url` key (v2: `[llm].base_url` / `[embeddings].url`).
pub const OLLAMA_URL: &str = "ollama_url";
/// `[embeddings]` config-section name (#1146 sectioned schema).
pub const SECTION_EMBEDDINGS: &str = "embeddings";
