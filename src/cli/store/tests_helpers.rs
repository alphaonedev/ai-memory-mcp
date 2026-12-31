// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared fixture builders for `cli::store` unit tests.

use super::args::StoreArgs;
use crate::atomisation::curator::{Atom, Curator, CuratorError};
use crate::atomisation::{Atomiser, AtomiserConfig};
use crate::config::FeatureTier;
use crate::db;
use crate::models::{
    self, ApproverType, AtomisationPolicy, AutoAtomiseMode, CorePolicy, GovernanceLevel,
    GovernancePolicy, Tier,
};
use chrono::Utc;
use std::sync::Arc;

pub(super) fn default_args() -> StoreArgs {
    StoreArgs {
        tier: Tier::Mid.as_str().to_string(),
        namespace: Some("test-ns".to_string()),
        title: "test title".to_string(),
        content: "test content".to_string(),
        tags: String::new(),
        priority: 5,
        confidence: None,
        source: "cli".to_string(),
        expires_at: None,
        review_due_at: None,
        ttl_secs: None,
        scope: None,
        // v0.7.0 F2.3 (#1427) — Form-4 + Form-6 CLI flag additions.
        kind: None,
        citations: None,
        source_uri: None,
        source_span: None,
        valid_from: None,
        valid_until: None,
        entity_id: None,
        sign: false,
        allow_claimed: false,
        write_v2: None,
        capability: None,
        capability_file: None,
        authority_origin: None,
        falsifiers: None,
        on_conflict: None,
    }
}

/// Process-global env lock shared with
/// [`crate::identity::keypair::key_dir_env_lock`]. Every test across the
/// crate that mutates `AI_MEMORY_KEY_DIR` (keypair, mcp, governance::audit,
/// cli::verify) serialises on this ONE mutex; a module-local lock would let
/// those suites race this one on the shared `AI_MEMORY_KEY_DIR` /
/// `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` process env and flake. #626 Layer-3.
fn env_lock() -> &'static std::sync::Mutex<()> {
    crate::identity::keypair::key_dir_env_lock()
}

/// Poison-resilient acquire of the shared env lock. Centralises the
/// `into_inner` recovery in one place (via the `PoisonError::into_inner`
/// fn-pointer, not a per-call-site closure) so the never-firing-in-green
/// poison branch is a single covered instantiation rather than one
/// uncovered closure per test.
pub(super) fn locked_env() -> std::sync::MutexGuard<'static, ()> {
    env_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Deterministic stand-in for the LLM curator: always two atoms, no
/// network, no tokens. Lets the parity assertions below name an EXACT
/// atom count instead of hedging on a live model's output.
struct TwoAtoms;
impl Curator for TwoAtoms {
    fn decompose(
        &self,
        _body: &str,
        _max_atom_tokens: u32,
        _max_retries: u32,
    ) -> std::result::Result<Vec<Atom>, CuratorError> {
        Ok(vec![
            Atom {
                text: "first atomic proposition".into(),
            },
            Atom {
                text: "second atomic proposition".into(),
            },
        ])
    }
}

pub(super) fn two_atom_atomiser() -> Arc<Atomiser> {
    Arc::new(Atomiser::new(
        Box::new(TwoAtoms),
        None,
        AtomiserConfig::default(),
        FeatureTier::Smart,
    ))
}

/// Seed `ns`'s namespace standard with an `auto_atomise` policy —
/// the same shape `ai-memory namespace set-standard` writes and the
/// same one `db::resolve_governance_policy` walks.
pub(super) fn seed_atomise_policy(
    conn: &rusqlite::Connection,
    ns: &str,
    mode: Option<AutoAtomiseMode>,
) {
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Human,
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        atomisation: AtomisationPolicy {
            auto_atomise: Some(true),
            auto_atomise_threshold_cl100k: Some(50),
            auto_atomise_max_atom_tokens: Some(20),
            auto_atomise_max_retries: None,
            auto_atomise_mode: mode,
        },
        ..Default::default()
    };
    let now = Utc::now().to_rfc3339();
    let std_mem = models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("__standard_{ns}"),
        content: "standard".into(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({
            "agent_id": "ai:test",
            "governance": serde_json::to_value(&policy).unwrap(),
        }),
        ..Default::default()
    };
    let std_id = db::insert(conn, &std_mem).unwrap();
    db::set_namespace_standard(conn, ns, &std_id, None).unwrap();
}

/// Comfortably over the seeded 50-token threshold.
pub(super) fn over_threshold_body() -> String {
    "proposition token padding here. ".repeat(400)
}

pub(super) fn atom_count(conn: &rusqlite::Connection, source_id: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE atom_of = ?1",
        rusqlite::params![source_id],
        |r| r.get(0),
    )
    .unwrap_or(0)
}
