// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic reflection input, outcome, hook, and error types
//! (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from
//! `crate::storage::reflect` so existing callers compile unchanged.

use crate::identity::keypair::AgentKeypair;
use crate::models::Tier;

pub(crate) mod decorrelation_quorum;
pub(crate) mod fed_helpers;

/// Typed substrate-level error surface for `reflect`.
#[derive(Debug)]
pub enum ReflectError {
    /// Input violated a validator.
    Validation(String),
    /// One of the requested source memories does not exist.
    SourceNotFound(String),
    /// Proposed reflection depth exceeds the resolved namespace cap.
    DepthExceeded {
        attempted: u32,
        cap: u32,
        namespace: String,
    },
    /// A `pre_reflect` hook callback returned [`ReflectHookDecision::Deny`].
    HookVeto { reason: String, code: i32 },
    /// An `enforce`-mode reflection write lacked the required distinct attested
    /// model-family quorum (#1767).
    DecorrelationRefused {
        distinct_attested_families: usize,
        attested_rows: usize,
        quorum_n: usize,
        namespace: String,
    },
    /// Database error during the atomic write.
    Database(String),
}

impl std::fmt::Display for ReflectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(m) | Self::SourceNotFound(m) | Self::Database(m) => f.write_str(m),
            Self::DepthExceeded {
                attempted,
                cap,
                namespace,
            } => write!(
                f,
                "reflection depth {attempted} would exceed namespace \
                 max_reflection_depth {cap} (namespace='{namespace}')"
            ),
            Self::HookVeto { reason, code } => {
                write!(
                    f,
                    "pre_reflect hook vetoed reflection (code={code}): {reason}"
                )
            }
            Self::DecorrelationRefused {
                distinct_attested_families,
                attested_rows,
                quorum_n,
                namespace,
            } => write!(
                f,
                "reflection refused: attested model-family decorrelation quorum not met \
                 ({distinct_attested_families} distinct attested families across \
                 {attested_rows} attested rows < required {quorum_n}, namespace='{namespace}')"
            ),
        }
    }
}

impl std::error::Error for ReflectError {}

/// Outcome of a successful `reflect` write.
#[derive(Debug, Clone)]
pub struct ReflectOutcome {
    /// Newly minted reflection memory id.
    pub id: String,
    /// Depth assigned to the new memory (max source depth + 1).
    pub reflection_depth: i32,
    /// Source memory ids the new memory reflects on, in input order.
    pub reflects_on: Vec<String>,
    /// Namespace the reflection landed in.
    pub namespace: String,
}

/// Substrate-level decision surface returned by a `pre_reflect` hook callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReflectHookDecision {
    /// Continue evaluating the reflect — proceed to the cap check.
    Allow,
    /// Veto the reflect with the supplied reason and HTTP-style status code.
    Deny { reason: String, code: i32 },
}

/// Optional in-substrate hook callbacks fired by `reflect_with_hooks`.
pub struct ReflectHooks<'a> {
    /// Fired before the cap check; `Deny` vetoes the write.
    pub pre_reflect: Option<Box<dyn Fn(&ReflectInput) -> ReflectHookDecision + Send + Sync + 'a>>,
    /// Fired after transaction commit (notify-class).
    pub post_reflect: Option<Box<dyn Fn(&ReflectOutcome) + Send + Sync + 'a>>,
    /// Signing keypair for `reflects_on` edges written inside the transaction.
    pub active_keypair: Option<&'a AgentKeypair>,
}

impl<'a> ReflectHooks<'a> {
    /// Empty bundle — both callbacks `None`, no signing keypair.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            pre_reflect: None,
            post_reflect: None,
            active_keypair: None,
        }
    }
}

impl<'a> Default for ReflectHooks<'a> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<'a> std::fmt::Debug for ReflectHooks<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReflectHooks")
            .field("pre_reflect", &self.pre_reflect.as_ref().map(|_| "<fn>"))
            .field("post_reflect", &self.post_reflect.as_ref().map(|_| "<fn>"))
            .field(
                "active_keypair",
                &self.active_keypair.map(|k| k.agent_id.as_str()),
            )
            .finish()
    }
}

/// Input bundle for `reflect`.
#[derive(Debug, Clone)]
pub struct ReflectInput {
    pub source_ids: Vec<String>,
    pub title: String,
    pub content: String,
    /// `None` resolves to the namespace of the first source memory.
    pub namespace: Option<String>,
    pub tier: Tier,
    pub tags: Vec<String>,
    pub priority: i32,
    pub confidence: f64,
    pub source: String,
    pub agent_id: String,
    /// Caller-supplied metadata (caller keys win on collision).
    pub metadata: serde_json::Value,
}

/// Validate the author of a reflection write, exempting only the trusted
/// `derived_principal` from the reserved-id check while preserving shape checks.
///
/// # Errors
///
/// [`ReflectError::Validation`] with the validator's message.
pub fn validate_reflection_author(
    agent_id: &str,
    derived_principal: Option<&str>,
) -> Result<(), ReflectError> {
    let checked = if derived_principal == Some(agent_id) {
        crate::validate::validate_agent_id_shape(agent_id)
    } else {
        crate::validate::validate_agent_id(agent_id)
    };
    checked.map_err(|e| ReflectError::Validation(e.to_string()))
}

/// Write-time check of a derived reflection across both backends (#9185).
///
/// # Errors
///
/// [`ReflectError::Validation`] prefixed with `DERIVED_REFUSAL_PREFIX`.
pub fn verify_derived_sources(
    principal: &str,
    target_namespace: &str,
    metadata: &serde_json::Value,
    fresh: &[crate::models::Memory],
) -> Result<(), ReflectError> {
    let prefix = crate::models::vocab::DERIVED_REFUSAL_PREFIX;
    for m in fresh {
        if !m.lifecycle_state.is_recall_visible()
            || !crate::visibility::is_readable_on_query(
                m,
                Some(principal),
                Some(m.namespace.as_str()),
            )
        {
            return Err(ReflectError::Validation(format!(
                "{prefix}: source {} is not readable by {principal}",
                m.id
            )));
        }
        if m.namespace != target_namespace {
            return Err(ReflectError::Validation(format!(
                "{prefix}: source {} is in namespace '{}', not '{target_namespace}'",
                m.id, m.namespace
            )));
        }
    }
    let narrowest = crate::visibility::narrowest_scope(fresh);
    let stamped = metadata
        .get(crate::META_KEY_SCOPE)
        .and_then(serde_json::Value::as_str);
    if stamped != Some(narrowest.as_str()) {
        return Err(ReflectError::Validation(format!(
            "{prefix}: the sources narrow to scope '{}', the reflection carries '{}'",
            narrowest.as_str(),
            stamped.unwrap_or("<none>")
        )));
    }
    Ok(())
}

/// Extract the attested model-family candidate from row metadata before
/// checking the backing `model_attestations` table.
#[must_use]
pub fn attested_family_candidate(metadata: &serde_json::Value) -> Option<String> {
    let attest = metadata
        .get(crate::identity::META_KEY_MODEL_FAMILY_ATTEST)
        .and_then(serde_json::Value::as_str)?;
    if attest != crate::identity::ATTEST_MODEL_LOADER_OBSERVED {
        return None;
    }
    let family = metadata
        .get(crate::identity::META_KEY_MODEL_FAMILY)
        .and_then(serde_json::Value::as_str)?;
    if family.is_empty() {
        None
    } else {
        Some(family.to_string())
    }
}

/// Canonical-CBOR encoding of the `reflection.depth_exceeded` audit payload
/// (v0.7.0 recursive-learning Task 5/8; lifted to `sal_reflect` in #10749 Phase 3C).
///
/// # Errors
///
/// Returns the underlying CBOR encoder error if encoding fails.
#[allow(clippy::too_many_arguments)]
pub fn canonical_cbor_reflection_depth_exceeded(
    agent_id: &str,
    attempted: u32,
    cap: u32,
    namespace: &str,
    source_ids: &[String],
    proposed_title: &str,
    created_at: &str,
    peer_origin: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context;
    use std::collections::BTreeMap;
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert("agent_id", ciborium::Value::Text(agent_id.to_string()));
    map.insert("attempted", ciborium::Value::Integer(attempted.into()));
    map.insert("cap", ciborium::Value::Integer(cap.into()));
    map.insert(
        crate::models::field_names::CREATED_AT,
        ciborium::Value::Text(created_at.to_string()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    if let Some(peer) = peer_origin {
        map.insert(
            crate::models::field_names::PEER_ORIGIN,
            ciborium::Value::Text(peer.to_string()),
        );
    }
    map.insert(
        "proposed_title",
        ciborium::Value::Text(proposed_title.to_string()),
    );
    map.insert(
        crate::models::field_names::SOURCE_IDS,
        ciborium::Value::Array(
            source_ids
                .iter()
                .map(|s| ciborium::Value::Text(s.clone()))
                .collect(),
        ),
    );
    let entries: Vec<(ciborium::Value, ciborium::Value)> = map
        .into_iter()
        .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
        .collect();
    let value = ciborium::Value::Map(entries);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out)
        .context("CBOR encode reflection_depth_exceeded audit payload")?;
    Ok(out)
}

/// Canonical-CBOR encoding of the `reflection.decorrelation_refused` audit payload
/// (v0.9.0 §25.3 S2; lifted to `sal_reflect` in #10749 Phase 3C).
///
/// # Errors
///
/// Returns the CBOR encoder error (unreachable for the fixed shape).
#[allow(clippy::too_many_arguments)]
pub fn canonical_cbor_reflection_decorrelation_refused(
    agent_id: &str,
    namespace: &str,
    distinct_attested_families: u64,
    attested_rows: u64,
    quorum_n: u64,
    source_ids: &[String],
    proposed_title: &str,
    created_at: &str,
) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context;
    use std::collections::BTreeMap;
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert("agent_id", ciborium::Value::Text(agent_id.to_string()));
    map.insert(
        "attested_rows",
        ciborium::Value::Integer(attested_rows.into()),
    );
    map.insert(
        crate::models::field_names::CREATED_AT,
        ciborium::Value::Text(created_at.to_string()),
    );
    map.insert(
        "distinct_attested_families",
        ciborium::Value::Integer(distinct_attested_families.into()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    map.insert(
        "proposed_title",
        ciborium::Value::Text(proposed_title.to_string()),
    );
    map.insert("quorum_n", ciborium::Value::Integer(quorum_n.into()));
    map.insert(
        crate::models::field_names::SOURCE_IDS,
        ciborium::Value::Array(
            source_ids
                .iter()
                .map(|s| ciborium::Value::Text(s.clone()))
                .collect(),
        ),
    );
    let entries: Vec<(ciborium::Value, ciborium::Value)> = map
        .into_iter()
        .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
        .collect();
    let value = ciborium::Value::Map(entries);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out)
        .context("CBOR encode reflection_decorrelation_refused audit payload")?;
    Ok(out)
}
