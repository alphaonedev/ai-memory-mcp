// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit & live-PG coverage tests for `store::postgres::age_graph` pure
//! classifiers, warnings, search-path normalization, quota helpers, and
//! backend/registry probes.

use super::age_graph::{
    AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX, age_graph_registry_present_pool, detect_kg_backend,
    is_age_adapter_statement_defect, is_age_graph_orphan, is_age_runtime_failure,
    memory_storage_bytes, normalize_app_search_path, resolve_quota_agent_id, warn_age_fallback,
    warn_age_fallback_pair,
};
use super::{CallerContext, Memory, StoreError, Tier};

#[test]
fn age_error_classifiers_distinguish_all_three_classes() {
    let transient = StoreError::BackendUnavailable {
        backend: "postgres".to_string(),
        detail: "connection reset by peer".to_string(),
        sqlstate: None,
    };
    let defect = StoreError::BackendUnavailable {
        backend: "postgres".to_string(),
        detail: "third argument of cypher function must be a parameter".to_string(),
        sqlstate: Some("0A000".to_string()),
    };
    let orphan = StoreError::BackendUnavailable {
        backend: "postgres".to_string(),
        detail: format!("{AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX} memory_graph missing"),
        sqlstate: None,
    };
    let invalid = StoreError::InvalidInput {
        detail: "bad id".to_string(),
    };

    assert!(is_age_runtime_failure(&transient));
    assert!(is_age_runtime_failure(&defect));
    assert!(is_age_runtime_failure(&orphan));
    assert!(!is_age_runtime_failure(&invalid));

    assert!(!is_age_adapter_statement_defect(&transient));
    assert!(is_age_adapter_statement_defect(&defect));
    assert!(!is_age_adapter_statement_defect(&invalid));

    assert!(!is_age_graph_orphan(&transient));
    assert!(is_age_graph_orphan(&orphan));
    assert!(!is_age_graph_orphan(&invalid));

    // Exercise all 3 arms of both structured warning emitters (must never panic).
    warn_age_fallback("query", "src-1", &transient);
    warn_age_fallback("query", "src-1", &defect);
    warn_age_fallback("query", "src-1", &orphan);
    warn_age_fallback_pair("find_paths", "src-1", "tgt-1", &transient);
    warn_age_fallback_pair("find_paths", "src-1", "tgt-1", &defect);
    warn_age_fallback_pair("find_paths", "src-1", "tgt-1", &orphan);
}

#[test]
fn normalize_app_search_path_demotes_ag_catalog_and_user() {
    assert_eq!(normalize_app_search_path(""), None);
    assert_eq!(normalize_app_search_path("public, ag_catalog"), None);
    assert_eq!(
        normalize_app_search_path("ag_catalog, \"$user\", public"),
        Some("public, ag_catalog".to_string())
    );
    assert_eq!(
        normalize_app_search_path("\"$user\", ag_catalog"),
        Some("public, ag_catalog".to_string())
    );
    assert_eq!(
        normalize_app_search_path("custom, \"ag_catalog\", $user"),
        Some("custom, ag_catalog".to_string())
    );
}

#[test]
fn quota_agent_id_and_storage_bytes_match_sqlite_parity() {
    let ctx = CallerContext::for_agent("fallback-agent".to_string());
    assert_eq!(
        resolve_quota_agent_id(&ctx, &serde_json::json!({"agent_id": "meta-agent"})),
        "meta-agent"
    );
    assert_eq!(
        resolve_quota_agent_id(&ctx, &serde_json::json!({"agent_id": ""})),
        "fallback-agent"
    );
    assert_eq!(
        resolve_quota_agent_id(&ctx, &serde_json::json!({})),
        "fallback-agent"
    );

    let mem = Memory {
        id: "q-1".to_string(),
        tier: Tier::Mid,
        namespace: "ns".to_string(),
        title: "hello".to_string(),
        content: "world!".to_string(),
        ..Memory::default()
    };
    assert_eq!(
        memory_storage_bytes(&mem),
        ai_memory_security::quotas::memory_charge_bytes(&mem)
    );
}

#[tokio::test]
async fn live_age_registry_and_backend_probes() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let store = super::PostgresStore::connect(&url)
        .await
        .expect("connect pg");
    let present = age_graph_registry_present_pool(store.pool())
        .await
        .expect("registry probe");
    let backend = detect_kg_backend(store.pool()).await;
    if present {
        assert_eq!(backend, super::KgBackend::Age);
    }
}
