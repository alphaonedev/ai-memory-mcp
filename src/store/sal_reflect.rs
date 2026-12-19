// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic reflection input, outcome, hook, and error types
//! (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from
//! `crate::storage::reflect` so existing callers compile unchanged.

use crate::identity::keypair::AgentKeypair;
use crate::models::Tier;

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
