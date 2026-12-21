// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `POST /api/v1/check_duplicate` HTTP handler, request body, shared
//! wire projection, and fail-closed embedder-error response.

#![allow(clippy::too_many_lines)]

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde::Deserialize;
use serde_json::json;

use crate::db;
use crate::handlers::identity_binding::IdentityHeaders;
use crate::models::field_names;
use crate::validate;

use super::super::AppState;
#[cfg(feature = "sal")]
use super::super::{StorageBackend, store_err_to_response};

/// Request body for `POST /api/v1/check_duplicate` (Pillar 2 / Stream D).
#[derive(Debug, Deserialize)]
pub struct CheckDuplicateBody {
    pub title: String,
    pub content: String,
    /// Restrict the duplicate scan to this namespace. Omit to scan all
    /// namespaces.
    pub namespace: Option<String>,
    /// Cosine similarity threshold for declaring a duplicate. Clamped
    /// to >= 0.5 inside `db::check_duplicate`. Defaults to the tuned
    /// `DUPLICATE_THRESHOLD_DEFAULT` when omitted.
    pub threshold: Option<f32>,
}

/// #3424 — the ONE wire projection for a `POST /api/v1/check_duplicate`
/// response.
///
/// `docs/API_REFERENCE.md` documents `nearest.similarity` (rounded for display)
/// and `suggested_merge` as the nearest row's **id**, or null when the
/// candidate is not a duplicate. The sqlite branch emitted exactly that; the
/// postgres branch hand-built a different object that renamed `similarity` to
/// `score`, skipped the display rounding, and put `check.is_duplicate` — a
/// BOOLEAN — in `suggested_merge`, where a consumer expects an id to merge
/// INTO. Two hand-maintained projections is the defect, not a symptom of it:
/// both branches now call this function, so the shape can only change in one
/// place.
///
/// `nearest` is `null` when the candidate pool was empty or the nearest row was
/// masked from this caller by the #947 visibility filter.
fn check_duplicate_response(check: &crate::models::DuplicateCheck) -> serde_json::Value {
    let nearest_json = check.nearest.as_ref().map(|m| {
        json!({
            "id": m.id,
            "title": m.title,
            "namespace": m.namespace,
            // Display rounding is part of the documented contract, not a
            // cosmetic detail: two backends emitting different precision for
            // the same pair is itself a wire-shape break.
            (field_names::SIMILARITY): (f64::from(m.similarity)
                * crate::SCORE_DISPLAY_ROUND_FACTOR)
                .round()
                / crate::SCORE_DISPLAY_ROUND_FACTOR,
        })
    });
    // The merge TARGET, never a flag: `suggested_merge` is the id a caller
    // would merge into, and is null unless the candidate really is a duplicate.
    let suggested_merge = if check.is_duplicate {
        check.nearest.as_ref().map(|m| m.id.clone())
    } else {
        None
    };
    json!({
        (field_names::IS_DUPLICATE): check.is_duplicate,
        "threshold": check.threshold,
        "nearest": nearest_json,
        (field_names::SUGGESTED_MERGE): suggested_merge,
        (field_names::CANDIDATES_SCANNED): check.candidates_scanned,
    })
}

/// #3234 / #4089 — the ONE `check_duplicate` response for an embedder that
/// could not encode the input (an embed error, or an embed task that did
/// not complete). Fail closed: never an empty vector (a silent miss).
fn embedder_failed_response() -> axum::response::Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": "embedder failed to encode input"})),
    )
        .into_response()
}

/// `POST /api/v1/check_duplicate` — REST mirror of the MCP
/// `memory_check_duplicate` tool. Embeds `title + content`, scans
/// embedded live memories, and returns the highest-cosine match plus
/// `is_duplicate`/`suggested_merge` derived from the (clamped)
/// threshold.
pub async fn check_duplicate(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<CheckDuplicateBody>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_title(&body.title) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid title: {e}")})),
        )
            .into_response();
    }
    if let Err(e) = validate::validate_content(&body.content) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid content: {e}")})),
        )
            .into_response();
    }
    let namespace = body
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(ns) = namespace
        && let Err(e) = validate::validate_namespace(ns)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("namespace", e)})),
        )
            .into_response();
    }
    let threshold = body.threshold.unwrap_or(db::DUPLICATE_THRESHOLD_DEFAULT);

    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #947 nearest-duplicate visibility mask below. Under `enforce`, a
    // shared-key `Claimed` caller forging `X-Agent-Id: <victim>` cannot probe
    // whether their input matches the victim's private memory (existence +
    // similarity oracle). Inert for zero-config deployments. (This gate also
    // makes `headers` used in every build, so the former non-sal
    // `let _ = &headers;` suppression is no longer needed.)
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "check_duplicate",
    ) {
        return resp;
    }

    // v0.7.0 SAL-routing batch-4 (FX-C2) — postgres-backed daemons
    // route through the canonical `MemoryStore::check_duplicate_with_text`
    // trait method. Mirrors the SQLite `db::check_duplicate_with_text`
    // shape byte-for-byte: SHA-256 exact-content short-circuit (returns
    // `similarity=1.0` on byte-equal `crate::embeddings::embedding_document(title, content)`),
    // then pgvector cosine distance for nearest-neighbor on near hits.
    // Pre-fix branch was hand-rolled (`list` + client-side exact-match
    // walk + `recall_hybrid` fallback); the trait method consolidates
    // both phases into single SQL round-trips so the byte-shape stays
    // identical across backends.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let embedding_text = crate::embeddings::embedding_document(&body.title, &body.content);
        // When the embedder is loaded, compute the query vector so phase 2
        // (cosine nearest) is available. Without it the trait method falls
        // through to phase-1 hash-only. #3234 — embed *failure* is 503
        // (sqlite parity; ERRORS-01 / ERRORS-06), never `unwrap_or_default()`
        // (empty vec = silent miss / fail-open).
        // #4089 (rust-1.98 CONCURRENCY-22) — `embed` is CPU-bound; run it
        // on the blocking pool, never inline on this worker. A task that
        // did not complete fails closed with the same 503 (never
        // `unwrap_or_default()`); `embed_offload` warns + counts it.
        let query_embedding: Vec<f32> = match app.embedder.as_ref().as_ref() {
            Some(emb) => match super::super::embed_offload::embed_document(
                crate::metrics::EMBED_SURFACE_CHECK_DUPLICATE,
                emb,
                embedding_text.clone(),
            )
            .await
            {
                Some(Ok(v)) => v,
                Some(Err(e)) => {
                    tracing::warn!("embedding generation failed: {e}");
                    return embedder_failed_response();
                }
                None => return embedder_failed_response(),
            },
            None => Vec::new(),
        };
        // #947 / #3234 — resolve caller for the visibility post-filter.
        // The pg trait scan is namespace-scoped only (no caller mask);
        // an attacker must not learn whether their input matches another
        // tenant's private memory. Admin bypasses. Same disposition as
        // the sqlite arm below.
        let caller = match crate::handlers::caller_identity::http_caller(&headers) {
            Ok(caller) => caller,
            Err(refusal) => return refusal,
        };
        let caller_is_admin =
            crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
        return match app
            .store
            .check_duplicate_with_text(&query_embedding, &embedding_text, namespace, threshold)
            .await
        {
            Ok(mut check) => {
                if !caller_is_admin && let Some(near) = check.nearest.as_ref() {
                    // Clone the id so the SAL get does not hold a borrow of
                    // `check` across `.await` (CONCURRENCY-20 / OWNERSHIP-11).
                    let near_id = near.id.clone();
                    let ctx = match crate::handlers::parity::http_caller_ctx_checked(&headers, None)
                    {
                        Ok(ctx) => ctx,
                        Err(refusal) => return refusal,
                    };
                    // SAL `get` is already visibility-filtered (unlike sqlite
                    // `db::get`): NotFound / any Err ⇒ hide. On Ok, still
                    // apply `is_visible_to_caller` so an adapter that
                    // returns the row cannot leak it.
                    let hide = match app.store.get(&ctx, &near_id).await {
                        Ok(full_mem) => !crate::visibility::is_readable_on_query(
                            &full_mem,
                            Some(&caller),
                            Some(full_mem.namespace.as_str()),
                        ),
                        Err(_) => true,
                    };
                    if hide {
                        check.nearest = None;
                        check.is_duplicate = false;
                    }
                }
                // #3424 — project through the SHARED response projection. The
                // hand-built object this replaces renamed `similarity` ->
                // `score`, dropped the display rounding, and put the
                // `is_duplicate` BOOLEAN in `suggested_merge`, where the
                // contract (and the sqlite lane) put the nearest row's id.
                // `storage_backend` stays additive on this lane.
                let mut body = check_duplicate_response(&check);
                if let Some(obj) = body.as_object_mut() {
                    obj.insert(
                        field_names::STORAGE_BACKEND.to_string(),
                        serde_json::Value::String("postgres".to_string()),
                    );
                }
                Json(body).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // Embed before taking the DB lock — same rationale as create_memory
    // (issue #219). The embedder call is 10-200ms; we don't want it
    // serialised behind the connection mutex.
    // #4089 (rust-1.98 CONCURRENCY-22) — `embed` is CPU-bound; run it on
    // the blocking pool, never inline on this worker. A task that did not
    // complete fails closed with the same 503; `embed_offload` warns +
    // counts it.
    let embedding_text = crate::embeddings::embedding_document(&body.title, &body.content);
    let query_embedding = match app.embedder.as_ref().as_ref() {
        Some(emb) => match super::super::embed_offload::embed_document(
            crate::metrics::EMBED_SURFACE_CHECK_DUPLICATE,
            emb,
            embedding_text.clone(),
        )
        .await
        {
            Some(Ok(v)) => v,
            Some(Err(e)) => {
                tracing::warn!("embedding generation failed: {e}");
                return embedder_failed_response();
            }
            None => return embedder_failed_response(),
        },
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "error": "memory_check_duplicate requires the embedder; daemon must be started with semantic tier or above"
                })),
            )
                .into_response();
        }
    };

    // #947 SECURITY-medium (Track A QC sweep, 2026-05-20) — resolve
    // caller for the visibility post-filter on the nearest-duplicate
    // result. Pre-fix `db::check_duplicate_with_text` scanned the
    // full namespace's embeddings without a caller filter; an
    // attacker could probe whether their input matches another
    // tenant's private memory. Admin bypasses the filter.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    let caller_is_admin =
        crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);

    let lock = app.db.lock().await;
    // Round-2 F18 — short-circuit on raw-content hash equality before
    // falling through to embedding cosine similarity (parity with MCP
    // path).
    let mut check = match db::check_duplicate_with_text(
        &lock.0,
        &query_embedding,
        &embedding_text,
        namespace,
        threshold,
    ) {
        Ok(c) => c,
        Err(e) => {
            return crate::handlers::errors::handler_error_500(&e);
        }
    };

    // #947 — if the nearest match is a row the caller cannot see
    // (private + different owner + not the inbox target), mask it
    // and clear the `is_duplicate` flag. This prevents the duplicate-
    // detection surface from leaking the existence + similarity of
    // private rows authored by other tenants.
    if !caller_is_admin && let Some(near) = check.nearest.as_ref() {
        if let Ok(Some(full_mem)) = db::get(&lock.0, &near.id)
            && !crate::visibility::is_readable_on_query(
                &full_mem,
                Some(&caller),
                Some(full_mem.namespace.as_str()),
            )
        {
            check.nearest = None;
            check.is_duplicate = false;
        }
    }

    // #3424 — the SAME shared projection the postgres branch uses.
    Json(check_duplicate_response(&check)).into_response()
}

#[cfg(test)]
mod check_duplicate_wire_shape_tests_3424 {
    //! #3424 — the `POST /api/v1/check_duplicate` wire shape, pinned on the ONE
    //! projection BOTH backend branches call.
    //!
    //! The postgres branch used to hand-build a different object: it renamed
    //! `nearest.similarity` to `score`, skipped the display rounding, and put
    //! the `is_duplicate` BOOLEAN in `suggested_merge` where the contract puts
    //! the nearest row's id. Testing the shared projection is what makes the
    //! assertion binding on both lanes — the two branches differ only by the
    //! additive `storage_backend` key, so a shape regression has to go through
    //! this function.

    use super::check_duplicate_response;
    use crate::models::field_names;
    use crate::models::{DuplicateCheck, DuplicateMatch};

    fn check(is_duplicate: bool, nearest: Option<DuplicateMatch>) -> DuplicateCheck {
        DuplicateCheck {
            is_duplicate,
            threshold: 0.85,
            nearest,
            candidates_scanned: 412,
        }
    }

    fn a_match() -> DuplicateMatch {
        DuplicateMatch {
            id: "11111111-1111-4111-8111-111111111111".to_string(),
            title: "Project uses PostgreSQL 15".to_string(),
            namespace: "my-app".to_string(),
            similarity: 0.923_456_7,
        }
    }

    /// The documented key set, exactly — no `score`, no extra keys.
    #[test]
    fn projection_emits_the_documented_keys_3424() {
        let body = check_duplicate_response(&check(true, Some(a_match())));
        let obj = body.as_object().expect("object body");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                field_names::CANDIDATES_SCANNED,
                field_names::IS_DUPLICATE,
                "nearest",
                field_names::SUGGESTED_MERGE,
                "threshold",
            ],
            "envelope key set drifted: {body}"
        );

        let near = obj["nearest"].as_object().expect("nearest object");
        let mut near_keys: Vec<&str> = near.keys().map(String::as_str).collect();
        near_keys.sort_unstable();
        assert_eq!(
            near_keys,
            vec!["id", "namespace", field_names::SIMILARITY, "title"],
            "nearest key set drifted (the postgres lane used to emit `score`): {body}"
        );
        assert!(
            near.get("score").is_none(),
            "`score` is the postgres-only misnomer this fix removes: {body}"
        );
    }

    /// `suggested_merge` is the merge TARGET id, never the `is_duplicate` flag.
    #[test]
    fn suggested_merge_is_the_nearest_id_not_a_bool_3424() {
        let m = a_match();
        let body = check_duplicate_response(&check(true, Some(m.clone())));
        assert_eq!(
            body[field_names::SUGGESTED_MERGE].as_str(),
            Some(m.id.as_str()),
            "suggested_merge must be the nearest row's id: {body}"
        );
        assert!(
            !body[field_names::SUGGESTED_MERGE].is_boolean(),
            "the postgres lane used to put the is_duplicate BOOLEAN here: {body}"
        );
    }

    /// Not a duplicate → nothing to merge into.
    #[test]
    fn suggested_merge_is_null_when_not_a_duplicate_3424() {
        let body = check_duplicate_response(&check(false, Some(a_match())));
        assert!(
            body[field_names::SUGGESTED_MERGE].is_null(),
            "no merge target unless the candidate IS a duplicate: {body}"
        );
        // The nearest row is still reported — only the merge suggestion is
        // withheld.
        assert!(body["nearest"].is_object(), "{body}");
    }

    /// Display rounding is part of the contract: the postgres lane emitted the
    /// raw f32, so the same pair produced different precision per backend.
    #[test]
    fn similarity_is_display_rounded_3424() {
        let body = check_duplicate_response(&check(true, Some(a_match())));
        let sim = body["nearest"][field_names::SIMILARITY]
            .as_f64()
            .expect("similarity is a number");
        assert!(
            (sim - 0.923).abs() < 1e-9,
            "similarity must be rounded for display, got {sim}: {body}"
        );
    }

    /// An empty candidate pool (or a visibility-masked nearest) reports null.
    #[test]
    fn nearest_is_null_when_absent_3424() {
        let body = check_duplicate_response(&check(false, None));
        assert!(body["nearest"].is_null(), "{body}");
        assert!(body[field_names::SUGGESTED_MERGE].is_null(), "{body}");
        assert_eq!(body[field_names::CANDIDATES_SCANNED], 412);
    }
}
