// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! System-level HTTP handlers — capabilities, health, metrics.
//!
//! Extracted from `src/handlers/mod.rs` as part of the issue #650
//! file-architecture cleanup.

use crate::models::field_names;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde_json::json;

use super::transport::AppState;

// --- /api/v1/capabilities (GET) -------------------------------------------

/// #3340 — `capabilities.atomisation` key overlaid on a postgres-backed daemon.
const CAP_ATOMISATION: &str = "atomisation";
/// #3340 — additive postgres-disclosure flag on `capabilities.atomisation`.
const CAP_ATOMISATION_UNSUPPORTED_ON_POSTGRES: &str = "unsupported_on_postgres";
/// #3340 — additive human-readable reason on `capabilities.atomisation`.
const CAP_ATOMISATION_UNSUPPORTED_REASON: &str = "unsupported_reason";
/// #3340 — the value the engine-bound sub-feature strings take on postgres.
/// `CapabilityAtomisation::current()` hardcodes each to `"implemented"`, a
/// backend-blind claim; on postgres the engine never runs.
const CAP_ATOMISATION_UNSUPPORTED_VALUE: &str = "unsupported_on_postgres";
/// #3340 — the engine-bound sub-feature keys the postgres daemon skips on
/// every write. `recall_preference` / `forensic` / `link_relation` are
/// read/label surfaces, not engine execution, so they are left untouched.
const CAP_ATOMISATION_ENGINE_FIELDS: [&str; 4] = ["tool", "cli", "auto", "curator"];
/// #3340 — the reason text. Names the tracking issue and states the failure
/// mode (every store reports `atomise_outcome=skipped_backend_unsupported`;
/// the HTTP atomise route refuses with `EngineRequired`) rather than implying
/// a degraded mode.
const CAP_ATOMISATION_POSTGRES_REASON: &str = "the atomisation engine is sqlite-only: it is typed on a rusqlite::Connection, so on a \
     postgres-backed daemon every auto/tool/cli/curator path reports \
     atomise_outcome=skipped_backend_unsupported (the HTTP atomise route refuses with \
     EngineRequired) and no decomposition is written (#3340)";

/// #3340 — honest postgres overlay for the `capabilities.atomisation` object,
/// mirroring the #3183 skills overlay one plane over. Flips the engine-bound
/// sub-feature strings from the backend-blind `"implemented"` to
/// `"unsupported_on_postgres"` and discloses additively, leaving the
/// read/label surfaces (`recall_preference`/`forensic`/`link_relation`)
/// untouched. Pure so it is pinnable without a live postgres.
fn overlay_atomisation_for_postgres(atomisation: &mut serde_json::Map<String, serde_json::Value>) {
    for field in CAP_ATOMISATION_ENGINE_FIELDS {
        atomisation.insert(
            field.to_string(),
            serde_json::Value::String(CAP_ATOMISATION_UNSUPPORTED_VALUE.to_string()),
        );
    }
    atomisation.insert(
        CAP_ATOMISATION_UNSUPPORTED_ON_POSTGRES.to_string(),
        serde_json::Value::Bool(true),
    );
    atomisation.insert(
        CAP_ATOMISATION_UNSUPPORTED_REASON.to_string(),
        serde_json::Value::String(CAP_ATOMISATION_POSTGRES_REASON.to_string()),
    );
}

pub async fn get_capabilities(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // Mirrors `mcp::handle_capabilities_with_conn`. Reranker state isn't
    // tracked on the HTTP AppState (HTTP daemons that wire a cross-encoder
    // record it via the tier config's `cross_encoder` flag, which is
    // enough for scenario S30's equivalence check).
    //
    // v0.6.2 (S18): forward the *runtime* embedder state so
    // `features.embedder_loaded` reports whether the HF model actually
    // materialized at serve startup (not just whether the tier config
    // asked for one). An offline CI runner can fail the model fetch and
    // end up with `semantic_search=true` (from config) but no embedder in
    // the AppState — setup scripts need this signal to refuse to start
    // scenarios that depend on semantic recall.
    //
    // v0.6.3 (capabilities schema v2): hold the DB lock briefly so the
    // dynamic blocks (active_rules, registered_count, pending_requests)
    // can be filled from live counts. Each query is a single COUNT(*) so
    // the lock window stays sub-millisecond.
    //
    // v0.6.3.1 (P1 honesty patch): honour the `Accept-Capabilities`
    // header. `v1` returns the legacy pre-v0.6.3.1 shape; anything else
    // (including absent) returns v2.
    let accept = headers
        .get("accept-capabilities")
        .and_then(|v| v.to_str().ok())
        .map_or(crate::mcp::CapabilitiesAccept::V3, |raw| {
            crate::mcp::CapabilitiesAccept::parse(raw)
        });
    // v0.7.0 A5 — HTTP path now serves v3 by default (A5 flips the
    // default + threads `Profile` + `McpConfig` through `AppState`).
    // Old clients that pinned `Accept-Capabilities: v2` keep getting
    // the v2 shape unchanged; everyone else gets v3 (additive over
    // v2, so reading-by-name stays compatible).
    //
    // v0.7.0 A4 — `agent_permitted_families` requires an `agent_id`.
    // HTTP doesn't yet thread one (it would come from a future
    // session-bound auth header); for now pass None and the field is
    // omitted from the wire per the A4 contract.
    // #1594 / #1598 — report the LIVE posture: a remote embedder whose
    // most recent call failed (dead endpoint, auth rejection) is
    // degraded and reports `false` so `recall_mode_active` follows.
    let embedder_loaded = app
        .embedder
        .as_ref()
        .as_ref()
        .is_some_and(|e| !e.is_degraded());
    // #3063 — the `models.*` block must report the CONSTRUCTED embedder's
    // model + dim, not the resolved-config default (they diverge under the
    // embedding-guard-gap: config resolves nomic-768 while boot fell back to
    // the local MiniLM-384 embedder). Reconcile against the live embedder;
    // a loud one-shot WARN fires when they disagree.
    let reconciled_models = crate::embeddings::reconcile_capability_models(
        app.resolved_models.current().as_ref(),
        app.embedder
            .as_ref()
            .as_ref()
            .map(|e| e as &dyn crate::embeddings::Embed),
    );
    let lock = app.db.lock().await;
    let conn = &lock.0;
    let result = match accept {
        crate::mcp::CapabilitiesAccept::V3 => crate::mcp::handle_capabilities_with_conn_v3(
            app.tier_config.as_ref(),
            // v0.7.x (issue #1168) — the operator-resolved models
            // triple drives the `models.*` block so it matches the
            // boot banner + the live LLM client wiring, not the
            // compiled tier preset. #3063 — reconciled to the
            // constructed embedder above.
            &reconciled_models,
            None,
            embedder_loaded,
            Some(conn),
            app.profile.as_ref(),
            app.mcp_config.as_ref().as_ref(),
            None,
            // v0.7.0 B4 — HTTP path has no MCP `initialize` handshake,
            // so harness is always None here. The
            // `your_harness_supports_deferred_registration` field is
            // omitted on the wire via `skip_serializing_if`.
            None,
        ),
        _ => crate::mcp::handle_capabilities_with_conn(
            app.tier_config.as_ref(),
            &reconciled_models,
            None,
            embedder_loaded,
            Some(conn),
            accept,
        ),
    };
    drop(lock);
    // v0.7.0.1 S75 — capture the live DB schema-migration version
    // BEFORE we land in the response-shaping match so a SAL error
    // surfaces as a logged warning + a `0` fallback rather than a
    // 500 over the whole capabilities endpoint. Operators reading
    // this field consult it as a live progress indicator versus the
    // binary's expected `CURRENT_SCHEMA_VERSION` (57 at v0.7.0; #1650); a
    // mismatch is meaningful, but a transient SAL hiccup must not
    // hide every other capability bit.
    #[cfg(feature = "sal")]
    let db_schema_version: i64 = match app.store.schema_version().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                target: "capabilities",
                error = %e,
                "schema_version lookup via SAL failed; reporting 0"
            );
            0
        }
    };
    #[cfg(not(feature = "sal"))]
    let db_schema_version: i64 = {
        // #1674 — the non-sal build previously hard-coded 0, mis-reporting the
        // shipping default binary's schema as un-migrated while §24 advertises
        // lockstep v57. Read the live MAX(version) from the schema_version
        // table — exactly what the sqlite SAL adapter does
        // (SqliteStore::schema_version via SELECT_SCHEMA_VERSION_SQL). Falls
        // back to 0 only when the table is empty (fresh pre-migration DB) so
        // the endpoint never 500s on a cold-start race.
        let lock = app.db.lock().await;
        lock.0
            .query_row(
                crate::storage::migrations::SELECT_SCHEMA_VERSION_SQL,
                [],
                |r| r.get(0),
            )
            .unwrap_or(0)
    };

    // PR-C pg-parity (5-agent vote 4d3ea1c5) — resolve the live KG backend
    // tag once, cfg-split like `db_schema_version` above because `app.store`
    // (the SAL trait handle) exists only under the `sal` feature. In the
    // non-sal default build the daemon is sqlite-only and traverses
    // `memory_links` via recursive CTE, so the tag is compile-time `cte`.
    #[cfg(feature = "sal")]
    let kg_backend_tag: &str = app.store.kg_backend().as_str();
    // `crate::store` (home of `KgBackend`) is itself `sal`-gated, so the
    // non-sal arm uses the literal recursive-CTE tag directly — the default
    // sqlite-only build has no AGE and no alternate KG path.
    #[cfg(not(feature = "sal"))]
    let kg_backend_tag: &str = "cte";

    #[cfg(feature = "sal")]
    let pg_live_governance_rules: Option<Vec<crate::governance::rules_store::Rule>> =
        if matches!(app.storage_backend, super::StorageBackend::Postgres) {
            match app.store.list_governance_rules(None, false).await {
                Ok(rules) => Some(rules),
                Err(e) => {
                    tracing::warn!(
                        target: "capabilities",
                        error = %e,
                        "#3032: list_governance_rules via SAL failed; keeping zero counts"
                    );
                    None
                }
            }
        } else {
            None
        };

    match result {
        Ok(mut v) => {
            // v0.7.0 Wave-3 — surface the resolved storage backend so
            // operators can confirm which adapter their daemon is
            // running against without reading the launch log. Always
            // emitted (sqlite | postgres) so polling clients can rely
            // on the field shape.
            if let Some(obj) = v.as_object_mut() {
                #[cfg(feature = "sal")]
                if let Some(pg_rules) = pg_live_governance_rules {
                    let mut gov = crate::config::CapabilityGovernance::current();
                    gov.apply_live_rules(&pg_rules);
                    if let Some(gov_obj) = obj
                        .get_mut("governance")
                        .and_then(serde_json::Value::as_object_mut)
                    {
                        gov_obj.insert("rules_total".into(), serde_json::json!(gov.rules_total));
                        gov_obj
                            .insert("rules_enabled".into(), serde_json::json!(gov.rules_enabled));
                        gov_obj.insert(
                            "rules_enforced".into(),
                            serde_json::json!(gov.rules_enforced),
                        );
                        gov_obj.insert(
                            "rules_enabled_but_inert".into(),
                            serde_json::json!(gov.rules_enabled_but_inert),
                        );
                        if gov.rules.is_empty() {
                            gov_obj.remove("rules");
                        } else if let Ok(v_rules) = serde_json::to_value(&gov.rules) {
                            gov_obj.insert("rules".into(), v_rules);
                        }
                    }
                }
                obj.insert(
                    field_names::STORAGE_BACKEND.to_string(),
                    serde_json::Value::String(app.storage_backend.as_str().to_string()),
                );
                // PR-C pg-parity (5-agent vote 4d3ea1c5) — surface the live
                // knowledge-graph traversal backend (`age` on an AGE-enabled
                // postgres daemon, else `cte`) resolved from the SAL store,
                // NOT the config-construction default `kg_backend: None`. The
                // MCP `memory_capabilities` path is structurally sqlite-only
                // (#1675/n24 — `ai-memory mcp` always opens a local rusqlite
                // Connection), so its overlay correctly reports the recursive
                // CTE posture; the postgres KG lives only behind the HTTP
                // daemon, which is exactly this handler. Always emitted here
                // (cte | age) so a polling client can rely on the field shape
                // — closing the pre-PR-C gap where the field was omitted on a
                // postgres daemon (the `skip_serializing_if = None` default).
                obj.insert(
                    "kg_backend".to_string(),
                    serde_json::Value::String(kg_backend_tag.to_string()),
                );
                // v0.7.0.1 S75 — surface the live DB schema-migration
                // version (`MAX(version)` from the `schema_version`
                // table) so operators can confirm their deployed
                // daemon's database is on the schema the binary
                // expects. Distinct from the wire-format
                // `schema_version` discriminator (which is the
                // capabilities-document version, currently `"3"`); the
                // new `db_schema_version` is the integer migration
                // ladder of the underlying store. Always emitted so
                // polling clients can branch on it without parsing
                // magic strings.
                obj.insert(
                    "db_schema_version".to_string(),
                    serde_json::Value::Number(serde_json::Number::from(db_schema_version)),
                );
                // #8259 — additive `embedding` corpus-property disclosure
                // (`dimension_stored`, `dimension_configured`, `mismatch`) on
                // both SQLite and PostgreSQL backends.
                let dimension_stored: Option<i32> = {
                    #[cfg(feature = "sal")]
                    {
                        if matches!(app.storage_backend, super::StorageBackend::Postgres) {
                            app.store.stored_embedding_dim().await.ok().flatten()
                        } else {
                            let lock = app.db.lock().await;
                            use rusqlite::OptionalExtension as _;
                            lock.0
                                .query_row(
                                    "SELECT embedding_dim FROM memories \
                                     WHERE embedding IS NOT NULL AND embedding_dim IS NOT NULL \
                                     GROUP BY embedding_dim ORDER BY COUNT(*) DESC, embedding_dim ASC LIMIT 1",
                                    [],
                                    |r| r.get::<_, i32>(0),
                                )
                                .optional()
                                .ok()
                                .flatten()
                        }
                    }
                    #[cfg(not(feature = "sal"))]
                    {
                        let lock = app.db.lock().await;
                        use rusqlite::OptionalExtension as _;
                        lock.0
                            .query_row(
                                "SELECT embedding_dim FROM memories \
                                 WHERE embedding IS NOT NULL AND embedding_dim IS NOT NULL \
                                 GROUP BY embedding_dim ORDER BY COUNT(*) DESC, embedding_dim ASC LIMIT 1",
                                [],
                                |r| r.get::<_, i32>(0),
                            )
                            .optional()
                            .ok()
                            .flatten()
                    }
                };
                let dimension_configured: Option<usize> = reconciled_models
                    .embeddings
                    .embedding_dim
                    .filter(|&d| d > 0)
                    .map(|d| d as usize);
                let embedding_mismatch = match (dimension_stored, dimension_configured) {
                    (Some(s), Some(c)) => usize::try_from(s).ok() != Some(c),
                    _ => false,
                };
                obj.insert(
                    "embedding".to_string(),
                    json!({
                        "dimension_stored": dimension_stored,
                        "dimension_configured": dimension_configured,
                        "mismatch": embedding_mismatch,
                    }),
                );
                // #2804 (#2803) — all 8 `/api/v1/skill/*` routes are now natively
                // backed by PostgreSQL v112 `skills` + `skill_resources`, so
                // `skills.implemented` truthfully remains `true` on both backends.
                // #3340 — claims-truth on the atomisation plane, mirroring the
                // #3183 skills overlay above. `CapabilityAtomisation::current()`
                // hardcodes every sub-feature to `"implemented"` because the
                // engine is compiled in; but that engine is typed on a
                // `rusqlite::Connection`, so on a postgres-backed daemon
                // `try_enqueue_auto_atomise` returns diverged and every store
                // reports `atomise_outcome=skipped_backend_unsupported`. Overlay
                // the honest posture additively; sqlite is untouched.
                if matches!(app.storage_backend, super::StorageBackend::Postgres)
                    && let Some(atomisation) = obj
                        .get_mut(CAP_ATOMISATION)
                        .and_then(serde_json::Value::as_object_mut)
                {
                    overlay_atomisation_for_postgres(atomisation);
                }
            }
            (StatusCode::OK, Json(v)).into_response()
        }
        Err(e) => {
            tracing::error!("capabilities: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod atomisation_capability_truth_3340_tests {
    use super::*;

    /// #3340 — the pre-overlay atomisation capability is backend-blind: every
    /// engine sub-feature reports `"implemented"`, which is what a postgres
    /// daemon wrongly advertised while every store returned
    /// `atomise_outcome=skipped_backend_unsupported`.
    #[test]
    fn atomisation_current_is_backend_blind_all_implemented_3340() {
        let cap = crate::config::CapabilityAtomisation::current();
        let val = serde_json::to_value(&cap).expect("serialize CapabilityAtomisation");
        let obj = val.as_object().expect("atomisation is a JSON object");
        for field in CAP_ATOMISATION_ENGINE_FIELDS {
            assert_eq!(
                obj.get(field).and_then(serde_json::Value::as_str),
                Some("implemented"),
                "pre-overlay engine field {field} must read as implemented"
            );
        }
        assert!(
            obj.get(CAP_ATOMISATION_UNSUPPORTED_ON_POSTGRES).is_none(),
            "pre-overlay must carry no postgres-unsupported disclosure"
        );
    }

    /// #3340 — the postgres overlay makes the claim honest: the engine-bound
    /// sub-features flip to `unsupported_on_postgres`, the additive disclosure
    /// + reason are present, and the read/label surfaces are untouched.
    #[test]
    fn atomisation_postgres_overlay_flips_engine_fields_only_3340() {
        let cap = crate::config::CapabilityAtomisation::current();
        let mut val = serde_json::to_value(&cap).expect("serialize CapabilityAtomisation");
        let obj = val.as_object_mut().expect("atomisation is a JSON object");

        // Capture the read/label surfaces that MUST stay untouched.
        let recall_pref_before = obj.get("recall_preference").cloned();
        let forensic_before = obj.get("forensic").cloned();
        let link_relation_before = obj.get("link_relation").cloned();

        overlay_atomisation_for_postgres(obj);

        for field in CAP_ATOMISATION_ENGINE_FIELDS {
            assert_eq!(
                obj.get(field).and_then(serde_json::Value::as_str),
                Some(CAP_ATOMISATION_UNSUPPORTED_VALUE),
                "engine field {field} must be flipped to unsupported_on_postgres"
            );
        }
        assert_eq!(
            obj.get(CAP_ATOMISATION_UNSUPPORTED_ON_POSTGRES)
                .and_then(serde_json::Value::as_bool),
            Some(true),
            "the additive postgres-unsupported disclosure flag must be true"
        );
        assert!(
            obj.get(CAP_ATOMISATION_UNSUPPORTED_REASON)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|r| r.contains("#3340")),
            "the unsupported_reason must be present and cite the tracking issue"
        );

        // The read/label surfaces are NOT engine execution — they must survive
        // the overlay byte-identical.
        assert_eq!(obj.get("recall_preference").cloned(), recall_pref_before);
        assert_eq!(obj.get("forensic").cloned(), forensic_before);
        assert_eq!(obj.get("link_relation").cloned(), link_relation_before);
    }
}
