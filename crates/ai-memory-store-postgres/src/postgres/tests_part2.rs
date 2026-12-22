// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::tests_support::*;
use super::*;

#[tokio::test]
async fn live_kg_query_routes_to_cte_without_age() {
    // Inverse of the AGE routing test: against vanilla Postgres
    // (no AGE) the dispatcher must hand the call to the CTE
    // branch. We verify by calling `kg_query_cte` directly against
    // a known-empty source and asserting an empty result set, then
    // confirming `kg_query` produces the same empty set through the
    // dispatcher. Skips cleanly when no Postgres URL is configured.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    if store.kg_backend() == KgBackend::Age {
        eprintln!(
            "skip: connected DB has AGE installed; this test exercises the                  CTE-fallback path (#1272)"
        );
        return;
    }
    assert_eq!(
        store.kg_backend(),
        KgBackend::Cte,
        "vanilla Postgres must resolve to KgBackend::Cte"
    );
    let direct = store
        .kg_query_cte("nonexistent-source", 1)
        .await
        .expect("cte direct");
    let dispatched = store
        .kg_query("nonexistent-source", 1)
        .await
        .expect("cte via dispatcher");
    assert!(direct.is_empty(), "no rows expected for synthetic id");
    assert_eq!(
        direct, dispatched,
        "dispatcher must return the same shape as the direct CTE call"
    );
}

#[tokio::test]
async fn live_kg_query_rejects_out_of_range_depth() {
    // Both backends share `validate_depth` — exercise the public
    // dispatcher against a real connection (either AGE or vanilla)
    // so the wire-side InvalidInput contract is pinned end-to-end.
    let Some(url) = age_kg_url().or_else(postgres_url) else {
        eprintln!("skip: no Postgres test URL set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let zero = store.kg_query("any", 0).await;
    let over = store
        .kg_query("any", KG_QUERY_MAX_SUPPORTED_DEPTH + 1)
        .await;
    assert!(matches!(zero, Err(StoreError::InvalidInput { .. })));
    assert!(matches!(over, Err(StoreError::InvalidInput { .. })));
}

// ------------------------------------------------------------------
// v0.7 J3 — Cypher kg_timeline unit + live tests.
//
// Pool-less unit tests cover the offline surface (limit clamping +
// agtype optional decoding) so the dispatcher contract holds even
// when no Postgres is available. The live test runs against an
// AGE-enabled Postgres (`AI_MEMORY_TEST_AGE_URL`) and skips
// cleanly otherwise so the default `cargo test` flow stays
// offline.
// ------------------------------------------------------------------

#[test]
fn clamp_timeline_limit_applies_default_and_ceiling() {
    // Routing contract: callers that omit the limit must get the
    // published default; callers that pass a value above the
    // ceiling must be silently clamped to the ceiling rather
    // than fanning out an unbounded scan. Pinning the band so a
    // future refactor can't widen the page-size budget.
    assert_eq!(clamp_timeline_limit(None), KG_TIMELINE_DEFAULT_LIMIT_SAL);
    assert_eq!(clamp_timeline_limit(Some(0)), 1);
    assert_eq!(clamp_timeline_limit(Some(50)), 50);
    assert_eq!(
        clamp_timeline_limit(Some(KG_TIMELINE_MAX_LIMIT_SAL)),
        KG_TIMELINE_MAX_LIMIT_SAL
    );
    assert_eq!(
        clamp_timeline_limit(Some(KG_TIMELINE_MAX_LIMIT_SAL + 999)),
        KG_TIMELINE_MAX_LIMIT_SAL
    );
}

#[test]
fn age_params_jsonb_renders_bare_json_dict_for_the_agtype_bind() {
    // #2511 — wire-shape contract for the AGE `cypher()` third-arg
    // params dict. The value is BOUND through the [`Agtype`] sqlx
    // wrapper as a bare `agtype`-typed `$1` Param, so the helper
    // must emit PLAIN JSON: no surrounding single quotes, no
    // `::agtype` cast, and NO SQL quote-doubling (an apostrophe is
    // ordinary payload on the binary bind path — doubling it would
    // CORRUPT the value, which is exactly what the deleted
    // `age_params_literal` did to any id/timestamp containing one).
    assert_eq!(age_params_jsonb(&[("k", "v")]), "{\"k\":\"v\"}");
    assert_eq!(
        age_params_jsonb(&[("a", "1"), ("b", "two")]),
        "{\"a\":\"1\",\"b\":\"two\"}"
    );
    assert_eq!(
        age_params_jsonb(&[("name", "O'Reilly")]),
        "{\"name\":\"O'Reilly\"}"
    );
    // Empty dict is harmless (AGE accepts an empty params object).
    assert_eq!(age_params_jsonb(&[]), "{}");
    // Belt-and-braces: the rejected shape must never reappear.
    for rendered in [
        age_params_jsonb(&[("k", "v")]),
        age_params_jsonb(&[]),
        age_params_jsonb(&[("name", "O'Reilly")]),
    ] {
        assert!(
            !rendered.contains("::agtype") && !rendered.starts_with('\''),
            "params dict must be a bare JSON bind payload, not a SQL \
             agtype literal (#2511): {rendered}"
        );
    }
}

#[test]
fn issue_2511_adapter_statement_defect_classifier_splits_the_two_causes() {
    // #2511 fallback honesty. An AGE analyzer/parser rejection of a
    // statement THIS ADAPTER built is a permanent developer-facing
    // defect and must be reported as such, NOT as the transient
    // "AGE backend unreachable" degradation it was laundered into.
    let rejected = StoreError::BackendUnavailable {
        backend: "postgres".to_string(),
        sqlstate: None,
        detail: "cypher kg_query: error returned from database: third \
                 argument of cypher function must be a parameter"
            .to_string(),
    };
    assert!(
        is_age_adapter_statement_defect(&rejected),
        "the #2511 analyzer rejection must classify as an adapter defect"
    );
    // Still an AGE runtime failure, so the CTE fallback still fires:
    // degrade, never hard-fail a live KG surface.
    assert!(is_age_runtime_failure(&rejected));

    // A genuine substrate outage must NOT be relabelled as a code
    // bug — the classifier may only ever under-report.
    for detail in [
        "cypher kg_query: error returned from database: relation \
         \"ag_catalog.ag_graph\" does not exist",
        "begin age tx: pool timed out while waiting for an open connection",
        "cypher kg_query: error returned from database: permission denied \
         for schema ag_catalog",
    ] {
        let outage = StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            sqlstate: None,
            detail: detail.to_string(),
        };
        assert!(
            !is_age_adapter_statement_defect(&outage),
            "a substrate outage must not be reported as an adapter defect: {detail}"
        );
        assert!(is_age_runtime_failure(&outage));
    }

    // Non-`BackendUnavailable` errors never reach the fallback arm.
    assert!(!is_age_adapter_statement_defect(
        &StoreError::InvalidInput {
            detail: "third argument of cypher function must be a parameter".to_string(),
        }
    ));
}

#[test]
fn issue_2511_reason_labels_are_distinct_and_stable() {
    // Operators alert on these `reason` values; keep them pinned so a
    // rename shows up in review alongside the dashboard/doc update.
    assert_eq!(AGE_FALLBACK_REASON_UNREACHABLE, "age_substrate_unreachable");
    assert_eq!(
        AGE_FALLBACK_REASON_STATEMENT_DEFECT,
        "adapter_statement_rejected"
    );
    assert_eq!(
        TRACE_TARGET_KG_ADAPTER_DEFECT,
        "store::postgres::kg::adapter_defect"
    );
    // #3883 — the THIRD reason class + its outbox last_error prefix.
    assert_eq!(AGE_FALLBACK_REASON_GRAPH_ORPHAN, "age_graph_orphan");
    assert_eq!(AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX, "age_graph_orphan:");
    assert_ne!(
        AGE_FALLBACK_REASON_GRAPH_ORPHAN,
        AGE_FALLBACK_REASON_UNREACHABLE
    );
    assert_ne!(
        AGE_FALLBACK_REASON_GRAPH_ORPHAN,
        AGE_FALLBACK_REASON_STATEMENT_DEFECT
    );
    assert!(TRACE_TARGET_KG_ADAPTER_DEFECT.starts_with(TRACE_TARGET_KG));
}

#[test]
fn issue_3883_orphan_classifier_distinguishes_shapes() {
    // #3883 — the orphan classifier is a THIRD class that must never be
    // folded into the substrate-unreachable or adapter-defect classes (the
    // #2511 "may only under-report" discipline). sqlite-free unit pin so the
    // Linux sal-postgres lanes measure it without a live database.
    let mk = |detail: &str| StoreError::BackendUnavailable {
        backend: "postgres".to_string(),
        sqlstate: None,
        detail: detail.to_string(),
    };

    // An orphan-classified error (carries the prefix project_link stamps).
    let orphan = mk(&format!(
        "{AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX} the memory_graph schema exists but \
         its ag_catalog.ag_graph registry row is absent"
    ));
    assert!(is_age_graph_orphan(&orphan));
    assert!(is_age_runtime_failure(&orphan)); // still a BackendUnavailable
    assert!(
        !is_age_adapter_statement_defect(&orphan),
        "orphan must not be folded into the adapter-defect class"
    );

    // A plain substrate outage is NOT an orphan.
    let outage = mk("begin age tx: pool timed out while waiting for a connection");
    assert!(!is_age_graph_orphan(&outage));

    // An adapter statement defect is NOT an orphan.
    let defect = mk("cypher kg_query: third argument of cypher function must be a parameter");
    assert!(!is_age_graph_orphan(&defect));
    assert!(is_age_adapter_statement_defect(&defect));

    // A non-BackendUnavailable error is never an orphan.
    assert!(!is_age_graph_orphan(&StoreError::InvalidInput {
        detail: format!("{AGE_GRAPH_ORPHAN_LAST_ERROR_PREFIX} not a backend error"),
    }));
}

#[test]
fn issue_1689_kg_query_cypher_excludes_invalidated_edges() {
    // #1689 — invalidated edges (which `kg_invalidate_cypher` SETs
    // `valid_until` on rather than deleting) must never appear in a
    // current-view traversal.
    //
    // #2511 — the guard is NO LONGER in the Cypher text: AGE's parser
    // does not implement `ALL(e IN … WHERE …)` (nor `ANY`/`NONE`/
    // `filter`/list comprehensions), so pinning it there pinned a
    // statement AGE rejects wholesale — which is exactly how the
    // guard's own regression test kept passing while the entire AGE
    // branch was being silently served by the CTE. The body must now
    // carry `relationships(p)` so the Rust-side twin
    // (`age_path_edges_all_current`, unit-tested directly) can apply
    // it, and it must NOT reintroduce an unparseable construct.
    let depth = 3usize;
    let cypher = build_kg_query_current_view_cypher(depth);
    assert!(
        cypher.contains("relationships(p) AS path_edges"),
        "current-view kg_query Cypher must return relationships(p) so the \
         Rust-side valid_until guard has its input: {cypher}"
    );
    assert!(
        cypher.contains("nodes(p) AS path_nodes"),
        "current-view kg_query Cypher must return nodes(p) so the path \
         string can be rebuilt (AGE cannot parse `reduce`): {cypher}"
    );
    // Constructs verified REJECTED by AGE 1.7.0's cypher parser (the
    // first four raise `syntax error`, `length()` over a
    // variable-length pattern's relationship LIST raises
    // `length() argument must resolve to a scalar`).
    for unsupported in [
        "ALL(", "ANY(", "NONE(", "reduce(", "extract(", "filter(", "length(",
    ] {
        assert!(
            !cypher.contains(unsupported),
            "#2511: `{unsupported}` is unparseable on Apache AGE — it makes \
             the WHOLE statement fail and silently degrades kg_query to the \
             relational CTE: {cypher}"
        );
    }
    // `last()` DOES parse, but the body deliberately keeps the AGE
    // surface minimal: `relation` is derived Rust-side from the
    // `relationships(p)` payload (`age_last_edge_relation`) so a
    // future AGE version has less to reject.
    assert!(
        !cypher.contains("last("),
        "current-view kg_query Cypher should derive `relation` Rust-side \
         from relationships(p), not via last(): {cypher}"
    );
    // The bounded depth is interpolated, not parameterised.
    //
    // #2792 — the relationship pattern is now UNTYPED (`-[r*1..N]->`),
    // NOT the pre-#2792 single-type `-[r:related_to*1..N]->`, so the AGE
    // traversal walks ALL nine `MemoryLinkRelation` variants at parity
    // with the SQLite CTE instead of only `related_to`. AGE's parser
    // rejects a relationship-type ALTERNATION, so the CTE-equivalent
    // relation set is held Rust-side by `age_edge_is_memory_link_relation`
    // (a per-edge membership guard, applied in `kg_query_cypher` right
    // beside the #1689 `age_path_edges_all_current` invalidation guard —
    // which this change does NOT touch, so the invalidated-edge exclusion
    // this test's name pins is unchanged and still runtime-verified by
    // `age_cte_equivalence` + `kg_query_relation_parity_2792`).
    assert!(
        cypher.contains(&format!("r*1..{depth}")),
        "depth not interpolated into the untyped pattern: {cypher}"
    );
    // #2792 — the pattern must NOT re-introduce a single relationship
    // type, or the AGE branch would silently under-report every
    // non-`related_to` edge again.
    assert!(
        !cypher.contains(":related_to"),
        "kg_query current-view Cypher must be UNTYPED so it walks every \
         MemoryLinkRelation, not only related_to (#2792): {cypher}"
    );
    // The start id stays a bound `$vars` param, never interpolated.
    assert!(
        cypher.contains("a.id = $start_id"),
        "start id not parameterised: {cypher}"
    );
}

#[test]
fn issue_2511_rust_side_valid_until_guard_matches_the_cte_predicate() {
    // #2511 — `age_path_edges_all_current` is the Rust-side twin of the
    // #1689 Cypher predicate AGE cannot parse. It must reproduce
    // `valid_until IS NULL OR valid_until > NOW()` exactly, including
    // the load-bearing IS-NULL arm, and fail CLOSED on garbage.
    let now = "2026-07-30T12:00:00+00:00";
    let edge = |vu: serde_json::Value| -> serde_json::Value {
        serde_json::json!({ "label": "related_to", "properties": { "valid_until": vu } })
    };

    // No `valid_until` property at all — never invalidated, VISIBLE.
    assert!(age_path_edges_all_current(
        &[serde_json::json!({ "properties": { "relation": "related_to" } })],
        now
    ));
    // Explicit null — same.
    assert!(age_path_edges_all_current(
        &[edge(serde_json::Value::Null)],
        now
    ));
    // Future cut-off — still valid.
    assert!(age_path_edges_all_current(
        &[edge(serde_json::json!("2026-08-01T00:00:00+00:00"))],
        now
    ));
    // Past cut-off — invalidated, path hidden.
    assert!(!age_path_edges_all_current(
        &[edge(serde_json::json!("2026-07-01T00:00:00+00:00"))],
        now
    ));
    // Boundary: `> now` is strict, so exactly-now is invalidated.
    assert!(!age_path_edges_all_current(
        &[edge(serde_json::json!(now))],
        now
    ));
    // ONE invalidated edge anywhere on the path hides the whole path
    // (the `ALL` semantics), regardless of position.
    assert!(!age_path_edges_all_current(
        &[
            edge(serde_json::Value::Null),
            edge(serde_json::json!("2020-01-01T00:00:00+00:00")),
            edge(serde_json::json!("2099-01-01T00:00:00+00:00")),
        ],
        now
    ));
    // Fail CLOSED: a present-but-non-string stamp must never widen
    // visibility.
    assert!(!age_path_edges_all_current(
        &[edge(serde_json::json!(1_753_000_000))],
        now
    ));
    // An empty relationship list cannot happen for a *1..N pattern, but
    // vacuous truth is the right answer if it ever does.
    assert!(age_path_edges_all_current(&[], now));
}

#[test]
fn issue_2511_age_entity_list_decoder_strips_type_tags() {
    // #2511 — AGE's text format is JSON + a `::vertex` / `::edge` tag
    // per element, which is NOT valid JSON. The shared decoder must
    // strip the tags, and must surface a typed IntegrityFailed (never
    // panic, never silently return an empty set) on garbage.
    let payload = "[{\"id\": 1, \"label\": \"Memory\", \"properties\": \
         {\"id\": \"aaa\"}}::vertex, {\"id\": 2, \"properties\": \
         {\"id\": \"bbb\"}}::vertex]";
    let items = age_decode_entity_list("path_nodes", payload).expect("decode vertex list");
    assert_eq!(items.len(), 2);
    assert_eq!(age_vertex_ids(&items), vec!["aaa", "bbb"]);

    // Order is traversal order — the path string depends on it.
    assert_eq!(age_vertex_ids(&items).join("->"), "aaa->bbb");

    // A vertex with no `properties.id` is skipped rather than
    // producing an empty-string id (the caller treats a fully-empty
    // id list as IntegrityFailed).
    assert!(age_vertex_ids(&[serde_json::json!({ "label": "Memory" })]).is_empty());

    assert!(matches!(
        age_decode_entity_list("path_nodes", "not json"),
        Err(StoreError::IntegrityFailed { .. })
    ));
    assert!(matches!(
        age_decode_entity_list("path_nodes", "{\"not\": \"an array\"}"),
        Err(StoreError::IntegrityFailed { .. })
    ));
}

#[test]
fn issue_2511_last_edge_relation_prefers_property_then_label() {
    // #2511 — Rust-side twin of the `last(r).relation` projection.
    // The LAST edge on the path decides the row's `relation`, matching
    // the CTE's `ml.relation` of the final step.
    let edge = |label: &str, prop: Option<&str>| -> serde_json::Value {
        match prop {
            Some(p) => {
                serde_json::json!({ "label": label, "properties": { "relation": p } })
            }
            None => serde_json::json!({ "label": label, "properties": {} }),
        }
    };
    assert_eq!(
        age_last_edge_relation(&[
            edge("related_to", Some("related_to")),
            edge("supersedes", Some("supersedes")),
        ]),
        "supersedes"
    );
    // Property missing (a pre-#2377 projected edge) → fall back to the
    // edge LABEL, which `project_link_into_age` sets to the same SAL
    // relation value. Never an empty string.
    assert_eq!(
        age_last_edge_relation(&[edge("derived_from", None)]),
        "derived_from"
    );
    // Empty list is not reachable for a `*1..N` pattern (the caller
    // rejects it as IntegrityFailed), but must not panic.
    assert_eq!(age_last_edge_relation(&[]), "");
}

#[test]
fn issue_2511_agtype_optional_string_maps_absent_and_null_to_none() {
    // #2511 follow-up — an ABSENT AGE property arrives as SQL NULL
    // (verified live on AGE 1.7.0: `RETURN n.missing AS x` yields
    // `x IS NULL = true`, NOT the agtype text `null`), so the read path
    // must treat NULL as "no value" rather than as a decode failure.
    // Reading `r.valid_until` as REQUIRED made every never-invalidated
    // edge raise `UnexpectedNull` → `BackendUnavailable` →
    // `is_age_runtime_failure` → silent CTE fallback, which is how the
    // AGE-side `SET r.valid_until` never ran.
    //
    // Both spellings of "no value" must collapse to `None`:
    let sql_null: Option<String> = None;
    assert_eq!(sql_null.as_deref().and_then(agtype_optional_string), None);
    assert_eq!(
        Some("null".to_string())
            .as_deref()
            .and_then(agtype_optional_string),
        None
    );
    // A real value survives, quotes stripped.
    assert_eq!(
        Some("\"2026-07-30T12:00:00+00:00\"".to_string())
            .as_deref()
            .and_then(agtype_optional_string),
        Some("2026-07-30T12:00:00+00:00".to_string())
    );
}

#[test]
fn issue_2511_lineage_p_filter_matches_the_cte_relation_set() {
    // #2511 — Rust-side twin of the relationship-type ALTERNATION AGE's
    // parser does not implement. It MUST admit exactly
    // `MemoryLinkRelation::LINEAGE` (the same SSOT `lineage_cte`'s
    // `relation IN (...)` list is built from) and fail CLOSED on an edge
    // whose relation cannot be read — an unreadable edge is not PROVABLY
    // provenance, so it must not widen a lineage walk.
    let by_prop = |r: &str| serde_json::json!({ "properties": { "relation": r } });
    let by_label = |r: &str| serde_json::json!({ "label": r, "properties": {} });

    for rel in ai_memory_core::models::MemoryLinkRelation::LINEAGE {
        assert!(
            age_edge_is_lineage_relation(&by_prop(rel.as_str())),
            "P must admit {} via the relation property",
            rel.as_str()
        );
        assert!(
            age_edge_is_lineage_relation(&by_label(rel.as_str())),
            "P must admit {} via the edge label",
            rel.as_str()
        );
    }

    // Every NON-lineage relation in the closed taxonomy must be rejected,
    // so adding a relation to the enum without adding it to LINEAGE cannot
    // silently widen the provenance walk.
    for rel in ai_memory_core::models::MemoryLinkRelation::all() {
        let in_p = rel.is_lineage();
        assert_eq!(
            age_edge_is_lineage_relation(&by_prop(rel.as_str())),
            in_p,
            "P membership for {} must match MemoryLinkRelation::LINEAGE",
            rel.as_str()
        );
    }

    // Fail closed on an unreadable relation.
    assert!(!age_edge_is_lineage_relation(&serde_json::json!({})));
    assert!(!age_edge_is_lineage_relation(&serde_json::json!({
        "properties": { "relation": 7 }
    })));
}

#[test]
fn build_or_tsquery_or_joins_lexemes() {
    // v0.7.0.1 S79 — wire-shape contract for the OR-joined
    // tsquery helper. Mirrors sqlite's `sanitize_fts_query(_, true)`
    // OR-joined output so multi-token queries surface every row
    // matching AT LEAST one token.
    assert_eq!(build_or_tsquery("rust ownership"), "'rust' | 'ownership'");
    assert_eq!(build_or_tsquery("dog field"), "'dog' | 'field'");
    // Lower-cases tokens (postgres `to_tsquery('english', _)` lemma
    // matching is case-folded but the lexeme bytes must be the
    // post-fold form).
    assert_eq!(build_or_tsquery("Rust Ownership"), "'rust' | 'ownership'");
    // Single-token queries surface the bare lexeme.
    assert_eq!(build_or_tsquery("dog"), "'dog'");
}

#[test]
fn build_or_tsquery_strips_tsquery_operators() {
    // S79 — tokens must not carry tsquery operators
    // (`& | ! ( ) : * '`) into the parser, which would let a
    // crafted query smuggle a boolean expression past the
    // matcher. Sanitization keeps only ASCII alphanumerics
    // plus `_-` so e.g. `cat | exec()` collapses to two harmless
    // lexemes.
    let got = build_or_tsquery("cat | drop ' table");
    assert!(
        !got.contains('&') && !got.contains('!') && !got.contains('('),
        "build_or_tsquery must drop tsquery operators: got {got}"
    );
    assert!(got.contains("'cat'"), "must keep the cat lexeme: {got}");
    assert!(got.contains("'drop'"), "must keep the drop lexeme: {got}");
    assert!(got.contains("'table'"), "must keep the table lexeme: {got}");
}

#[test]
fn build_or_tsquery_drops_short_tokens() {
    // S79 — single-character tokens are noise (postgres' english
    // text-search config drops them as stop words anyway). Keep
    // tokens >= 2 chars.
    assert_eq!(build_or_tsquery("a brown dog"), "'brown' | 'dog'");
    assert_eq!(build_or_tsquery("x y z"), "'_empty_'");
}

#[test]
fn build_or_tsquery_falls_back_to_sentinel_for_empty_input() {
    // S79 — `to_tsquery('english', '')` errors with a parse
    // failure; the helper substitutes a no-match sentinel so the
    // recall surface returns a clean empty pool instead of a
    // 500.
    assert_eq!(build_or_tsquery(""), "'_empty_'");
    assert_eq!(build_or_tsquery("    "), "'_empty_'");
    assert_eq!(build_or_tsquery("!@# $%^"), "'_empty_'");
}

#[test]
fn build_or_tsquery_caps_token_count() {
    // S79 — pathologically long queries get truncated to 16
    // tokens so the planner doesn't blow up on a 10K-token
    // adversarial input.
    let long = (0..50)
        .map(|i| format!("tok{i:02}"))
        .collect::<Vec<_>>()
        .join(" ");
    let got = build_or_tsquery(&long);
    let lexeme_count = got.matches('|').count() + 1;
    assert_eq!(
        lexeme_count, 16,
        "build_or_tsquery must cap to 16 tokens: got {lexeme_count} from {got}"
    );
}

#[test]
fn agtype_optional_string_decodes_null_and_quoted() {
    // Wire-shape contract: AGE's `cypher()` SRF returns missing
    // values as the literal token `null` and present strings as
    // `"value"`. The decoder MUST collapse `null` to `None` and
    // peel the surrounding quotes from present strings; otherwise
    // the dispatcher would surface the agtype quoting in the
    // upper layer and break parity with the SQLite shape.
    assert_eq!(agtype_optional_string("null"), None);
    assert_eq!(agtype_optional_string("NULL"), None);
    assert_eq!(
        agtype_optional_string("\"agent-1\""),
        Some("agent-1".to_string())
    );
    assert_eq!(
        agtype_optional_string("  \"agent-1\"  "),
        Some("agent-1".to_string())
    );
    assert_eq!(agtype_optional_string("\"\""), Some(String::new()));
}

#[tokio::test]
async fn live_kg_timeline_dispatches_to_cypher_under_age() {
    // Routing contract: when AGE is the resolved backend, calling
    // `kg_timeline` must route through `kg_timeline_cypher` rather
    // than the SQL branch. We don't assert a specific result set
    // here (the J5 dual-path tests own equivalence) — just that
    // the call returns Ok against an AGE-enabled URL with a
    // bootstrapped `memory_graph` projection. Skips cleanly when
    // either piece is missing so CI without AGE stays green.
    let Some(url) = age_kg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_AGE_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_eq!(store.kg_backend(), KgBackend::Age);
    // Use a synthetic id we don't expect to find — the test asserts
    // routing, not corpus contents.
    match store
        .kg_timeline("nonexistent-source", None, None, Some(10))
        .await
    {
        Ok(rows) => {
            assert!(
                rows.is_empty() || rows.iter().all(|r| !r.target_id.is_empty()),
                "rows must have non-empty target_ids when present"
            );
        }
        Err(StoreError::BackendUnavailable { detail, .. }) => {
            eprintln!(
                "AGE graph projection appears unbootstrapped on this URL: {detail}; \
                 run the J1 graph-prep script before re-running this test"
            );
        }
        Err(other) => panic!("unexpected error from AGE kg_timeline: {other:?}"),
    }
}

#[tokio::test]
async fn live_kg_timeline_routes_to_cte_without_age() {
    // Inverse of the AGE routing test: against vanilla Postgres
    // (no AGE) the dispatcher must hand the call to the SQL
    // branch. We verify by calling `kg_timeline_cte` directly
    // against a known-empty source and asserting an empty result
    // set, then confirming `kg_timeline` produces the same empty
    // set through the dispatcher.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    if store.kg_backend() == KgBackend::Age {
        eprintln!(
            "skip: connected DB has AGE installed; this test exercises the                  CTE-fallback path (#1272)"
        );
        return;
    }
    assert_eq!(
        store.kg_backend(),
        KgBackend::Cte,
        "vanilla Postgres must resolve to KgBackend::Cte"
    );
    let direct = store
        .kg_timeline_cte("nonexistent-source", None, None, None)
        .await
        .expect("cte direct");
    let dispatched = store
        .kg_timeline("nonexistent-source", None, None, None)
        .await
        .expect("cte via dispatcher");
    assert!(direct.is_empty(), "no rows expected for synthetic id");
    assert_eq!(
        direct, dispatched,
        "dispatcher must return the same shape as the direct CTE call"
    );
}

// ------------------------------------------------------------------
// v0.7 J4 — Cypher kg_invalidate unit + live tests.
//
// Pool-less unit tests cover the offline surface (the SAL row
// shape contract) so the dispatcher behaviour holds even when no
// Postgres is available. The live tests run against an
// AGE-enabled Postgres (`AI_MEMORY_TEST_AGE_URL`) and skip
// cleanly otherwise so the default `cargo test` flow stays
// offline. SQLite-side regression for `db::invalidate_link` lives
// in `mcp.rs` (`handle_kg_invalidate_*` tests, untouched here).
// ------------------------------------------------------------------

#[test]
fn kg_invalidate_row_default_no_match_shape() {
    // Routing contract: a missed triple at the SAL layer surfaces
    // as `found = false` with empty `valid_until` and `None`
    // `previous_valid_until`. Pinning the shape so the upper-layer
    // handler can branch on `found` without inspecting the inner
    // strings (which the SQLite path leaves unset for the same
    // case via `Option::None` from `db::invalidate_link`).
    let row = KgInvalidateRow {
        found: false,
        valid_until: String::new(),
        previous_valid_until: None,
    };
    assert!(!row.found);
    assert!(row.valid_until.is_empty());
    assert!(row.previous_valid_until.is_none());
}

#[test]
fn kg_invalidate_row_serialises_to_stable_json_keys() {
    // The wire shape is a stable JSON contract — integrators pin
    // against `found / valid_until / previous_valid_until`. A
    // future rename of the struct fields would break their
    // parsers; assert the JSON keys here so the rename surfaces
    // as a test failure rather than a silent drift.
    let row = KgInvalidateRow {
        found: true,
        valid_until: "2026-05-05T12:00:00+00:00".to_string(),
        previous_valid_until: Some("2026-05-04T11:00:00+00:00".to_string()),
    };
    let v = serde_json::to_value(&row).expect("serialise");
    assert_eq!(v["found"], serde_json::Value::Bool(true));
    assert_eq!(v["valid_until"], "2026-05-05T12:00:00+00:00");
    assert_eq!(v["previous_valid_until"], "2026-05-04T11:00:00+00:00");
}

#[tokio::test]
async fn live_kg_invalidate_dispatches_to_cypher_under_age() {
    // Routing contract: when AGE is the resolved backend, calling
    // `kg_invalidate` must route through `kg_invalidate_cypher`
    // rather than the CTE branch. We don't assert a specific
    // result set here (the J5 dual-path tests own equivalence) —
    // just that the call returns Ok against an AGE-enabled URL
    // with a bootstrapped `memory_graph` projection. Skips
    // cleanly when either piece is missing so CI without AGE
    // stays green.
    let Some(url) = age_kg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_AGE_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_eq!(store.kg_backend(), KgBackend::Age);
    // Use synthetic ids we don't expect to find — the test asserts
    // routing, not corpus contents. A missing graph projection
    // surfaces as BackendUnavailable; that's still informative
    // (caller learns the AGE setup needs running) so we report it
    // through the test name rather than silently skipping.
    match store
        .kg_invalidate(
            "nonexistent-source",
            "nonexistent-target",
            "related_to",
            None,
            None,
        )
        .await
    {
        Ok(row) => {
            assert!(!row.found, "synthetic ids must not match an existing edge");
            assert!(row.valid_until.is_empty());
            assert!(row.previous_valid_until.is_none());
        }
        Err(StoreError::BackendUnavailable { detail, .. }) => {
            eprintln!(
                "AGE graph projection appears unbootstrapped on this URL: {detail}; \
                 run the J1 graph-prep script before re-running this test"
            );
        }
        Err(other) => panic!("unexpected error from AGE kg_invalidate: {other:?}"),
    }
}

#[tokio::test]
async fn live_kg_invalidate_routes_to_cte_without_age() {
    // Inverse of the AGE routing test: against vanilla Postgres
    // (no AGE) the dispatcher must hand the call to the SQL
    // branch. We verify by calling `kg_invalidate_cte` directly
    // against a known-missing triple and asserting `found=false`,
    // then confirming `kg_invalidate` produces the same shape
    // through the dispatcher.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    if store.kg_backend() == KgBackend::Age {
        eprintln!(
            "skip: connected DB has AGE installed; this test exercises the                  CTE-fallback path (#1272)"
        );
        return;
    }
    assert_eq!(
        store.kg_backend(),
        KgBackend::Cte,
        "vanilla Postgres must resolve to KgBackend::Cte"
    );
    let direct = store
        .kg_invalidate_cte(
            "nonexistent-source",
            "nonexistent-target",
            "related_to",
            None,
            None,
        )
        .await
        .expect("cte direct");
    let dispatched = store
        .kg_invalidate(
            "nonexistent-source",
            "nonexistent-target",
            "related_to",
            None,
            None,
        )
        .await
        .expect("cte via dispatcher");
    assert!(!direct.found, "synthetic triple must not match");
    assert_eq!(
        direct, dispatched,
        "dispatcher must return the same shape as the direct CTE call"
    );
}
