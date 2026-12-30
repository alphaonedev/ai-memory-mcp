// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_detect_contradiction` handler.
//!
//! Tier D (LLM-bound) module. The envelope below — input validation,
//! optional-client gating, two-memory lookup, error surfacing,
//! response shaping — is deterministically tested at ≥95% via a
//! `wiremock`-backed real `OllamaClient`. The single
//! `llm.detect_contradiction(...)` dispatch is exercised through the
//! same path. Real-LLM judgement quality is validated by the
//! LongMemEval benchmark (see `benchmarks/longmemeval/`); see L0.7-5
//! playbook §6 for the contract.

use crate::get::mask_invisible;
use crate::llm::OllamaClient;
use crate::{db, validate};
use serde_json::{Value, json};

/// v1.0.0 #3387 — existence-hiding refusal for `id_a`.
///
/// Returned BOTH when the id resolves to no row AND when it resolves to a row
/// the caller may not see, so the two arms are byte-identical on the wire and
/// the tool cannot be used as a cross-tenant presence oracle. The wire string
/// is unchanged from the pre-#3387 absent-row arm.
const NOT_FOUND_A: &str = "memory A not found";

/// v1.0.0 #3387 — existence-hiding refusal for `id_b`. See [`NOT_FOUND_A`].
const NOT_FOUND_B: &str = "memory B not found";

const OP_LABEL: &str = "detect_contradiction";

/// `memory_detect_contradiction` — LLM-judge whether two memories conflict.
///
/// # Caller scoping (v1.0.0 #3387)
///
/// `caller` is the resolved read-visibility principal
/// ([`crate::identity::resolve_read_visibility_caller`]), NOT a wire-supplied
/// `agent_id` — the tool declares no such parameter, so the principal is not
/// caller-choosable. BOTH ids are funnelled through
/// [`crate::get::mask_invisible`] — the same canonical visibility
/// predicate `memory_get` applies — BEFORE the LLM dispatch, because this tool
/// is doubly content-disclosing: it returns both rows' titles to the caller AND
/// ships both rows' full bodies to an external model. Pre-#3387 there was no
/// gate at all, so a caller who gets a bare "memory not found" from
/// `memory_get` on either id still got that id's title back and had its body
/// exfiltrated to the LLM endpoint.
///
/// `caller == None` is the single-tenant trust-all posture and is preserved.
pub fn handle_detect_contradiction(
    conn: &rusqlite::Connection,
    llm: Option<&OllamaClient>,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    let id_a = params["id_a"].as_str().ok_or("id_a is required")?;
    let id_b = params["id_b"].as_str().ok_or("id_b is required")?;
    let conserve = params[crate::param_names::CONSERVE]
        .as_bool()
        .unwrap_or(false);
    validate::validate_id(id_a).map_err(|e| e.to_string())?;
    validate::validate_id(id_b).map_err(|e| e.to_string())?;
    // #3387 — resolve BOTH ids through the caller-scoped read before any judge
    // call. Fails closed: an unreadable row refuses with the same message an
    // absent row does, and the refusal happens above the judge dispatch so a
    // denied caller causes ZERO egress of either body.
    let mem_a = mask_invisible(
        db::get(conn, id_a).map_err(|e| crate::error_text::mcp_foreign_err("get", e))?,
        caller,
    )
    .ok_or(NOT_FOUND_A)?;
    let mem_b = mask_invisible(
        db::get(conn, id_b).map_err(|e| crate::error_text::mcp_foreign_err("get", e))?,
        caller,
    )
    .ok_or(NOT_FOUND_B)?;

    let (contradicts, confidence, abstained, provider, rationale) = if let Some(llm) = llm {
        let c = llm
            .detect_contradiction(&mem_a.content, &mem_b.content)
            .map_err(|e| crate::error_text::mcp_foreign_err(OP_LABEL, crate::error_text::llm(e)))?;
        (
            c,
            if c { 1.0_f64 } else { 0.0_f64 },
            false,
            llm.backend_name().to_string(),
            "configured llm judgement".to_string(),
        )
    } else {
        // #3806 / #10646 (G-07): offline calibrated `[decision]` provider slot.
        let cfg = crate::decision::DecisionConfig::from_env();
        let prov = crate::decision::build_provider(&cfg);
        let outcome = prov
            .judge_contradiction(&mem_a.content, &mem_b.content, cfg.abstain_threshold)
            .map_err(|e| crate::error_text::mcp_foreign_err(OP_LABEL, e))?;
        (
            outcome.is_contradiction(),
            outcome.confidence,
            outcome.abstained,
            outcome.provider,
            outcome.rationale,
        )
    };

    let mut conserved = false;
    let mut winner_id: Option<String> = None;
    let mut loser_id: Option<String> = None;
    if conserve && contradicts && !abstained {
        crate::storage::record_stop::gate_storage_conn(conn)
            .map_err(|e| crate::storage::record_stop::caller_message(&e))?;
        let (winner, loser) = crate::decision::pick_contradiction_winner_loser(&mem_a, &mem_b);
        if let Some(c) = caller
            && !crate::identity::owner_stamp::caller_owns_for_mutation(
                loser,
                c,
                false,
                crate::identity::owner_stamp::MutationSite::sqlite(
                    crate::identity::owner_stamp::funnel::LINK,
                ),
            )
        {
            return Err(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into());
        }
        db::conserve_contradiction(conn, loser, &winner.id, None)
            .map_err(|e| crate::error_text::mcp_foreign_err("conserve_contradiction", e))?;
        conserved = true;
        winner_id = Some(winner.id.clone());
        loser_id = Some(loser.id.clone());
    }

    let mut mem_a_json = json!({"id": id_a, "title": mem_a.title});
    let mut mem_b_json = json!({"id": id_b, "title": mem_b.title});
    let mut total_triggered = 0_usize;
    let mut any_recheck = false;
    if !mem_a.falsifiers.is_empty()
        && let Some(obj) = mem_a_json.as_object_mut()
    {
        let refs_a = crate::models::resolve_live_source_refs(&mem_a.falsifiers);
        let sum_a = crate::models::attach_falsifier_signals(obj, &mem_a.falsifiers, &refs_a);
        total_triggered += sum_a.triggered;
        any_recheck |= sum_a.needs_recheck > 0;
    }
    if !mem_b.falsifiers.is_empty()
        && let Some(obj) = mem_b_json.as_object_mut()
    {
        let refs_b = crate::models::resolve_live_source_refs(&mem_b.falsifiers);
        let sum_b = crate::models::attach_falsifier_signals(obj, &mem_b.falsifiers, &refs_b);
        total_triggered += sum_b.triggered;
        any_recheck |= sum_b.needs_recheck > 0;
    }
    let mut resp = json!({
        (crate::models::link::REL_CONTRADICTS): contradicts,
        (crate::models::field_names::CONFIDENCE): confidence,
        "abstained": abstained,
        "provider": provider,
        "rationale": rationale,
        "conserved": conserved,
        "winner_id": winner_id,
        "loser_id": loser_id,
        "memory_a": mem_a_json,
        "memory_b": mem_b_json
    });
    if let Some(obj) = resp.as_object_mut() {
        if total_triggered > 0 {
            obj.insert("falsifiers_triggered".to_string(), json!(total_triggered));
        }
        if any_recheck {
            obj.insert(
                crate::models::field_names::NEEDS_RECHECK.to_string(),
                json!(true),
            );
        }
    }
    Ok(resp)
}

// --- D1.5 (#986): per-tool McpTool impl for memory_detect_contradiction ---

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_detect_contradiction`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct DetectContradictionRequest {
    /// First memory ID.
    pub id_a: String,

    /// Second memory ID.
    pub id_b: String,

    /// When true, persist a `contradicts` edge and stamp `contradiction_soft_loser`
    /// on the losing memory when a contradiction is detected (default: false).
    #[serde(default)]
    pub conserve: bool,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_detect_contradiction`.
#[allow(dead_code)]
pub struct DetectContradictionTool;

impl McpTool for DetectContradictionTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_DETECT_CONTRADICTION
    }
    fn description() -> &'static str {
        "LLM-check whether two memories contradict each other (smart/autonomous tier)."
    }
    fn docs() -> &'static str {
        "LLM contradiction check. Smart/autonomous tier."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<DetectContradictionRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_detect_contradiction`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn detect_contradiction_parity_986() {
        let derived = derived_props_for::<DetectContradictionRequest>();
        assert_property_set_parity("memory_detect_contradiction", &derived);
        assert_descriptions_match("memory_detect_contradiction", &derived);
    }

    #[test]
    fn detect_contradiction_tool_metadata_986() {
        assert_eq!(
            DetectContradictionTool::name(),
            "memory_detect_contradiction"
        );
        assert_eq!(DetectContradictionTool::family(), "power");
    }
}

// =====================================================================
// L0.7-5 Tier D — envelope unit tests
//
// Drives the production `OllamaClient` against an in-process wiremock
// server. `detect_contradiction` uses /api/chat (not /api/generate)
// and reads `message.content`. The client's blocking nature is bridged
// through `tokio::task::spawn_blocking`.
// =====================================================================
/// v1.0.0 #3523 — TEST-ONLY public entry for the own-binary `*_3387` suite
/// (`tests/detect_contradiction_3387.rs`).
///
/// # Why the tests moved out of this file
///
/// `src/**/*.rs` compiles into ONE `cargo test --lib` binary whose `#[test]`
/// functions run in PARALLEL THREADS. The five `*_3387` cases pass an
/// EXPLICIT caller (`Some("ai:attacker")`) and assert an existence-hiding
/// REFUSAL, so they are precisely the #3517 VICTIM shape: any concurrent
/// sibling that installs `AI_MEMORY_AGENT_ID` steers every reader in the
/// process, and a refusal test that silently starts passing for the wrong
/// reason is worse than one that fails. Per the #3475 pattern the cure is
/// PROCESS isolation — a `tests/*.rs` file is its own binary, so nothing the
/// lib cohort does to the environment can reach it under any scheduling.
///
/// The five cases moved BYTE-FOR-BYTE (only the handler name and the
/// `crate::` -> `ai_memory::` paths changed); their assertions are unchanged.
///
/// # Why a wrapper rather than widening the handler
///
/// [`handle_detect_contradiction`] stays `pub(super)` in every build. This
/// wrapper is `cfg(any(test, feature = "test-support"))`, so it is absent
/// from `cargo build --release` (default features) entirely — the seam is
/// STRUCTURAL, not a runtime flag. It adds no logic: it forwards its four
/// arguments verbatim, so the own-binary suite exercises the same code path
/// the MCP dispatch does.
///
/// # Errors
///
/// Returns whatever [`handle_detect_contradiction`] returns: the tier-gating
/// message when `llm` is `None`, a validation message for a malformed id,
/// the existence-hiding [`NOT_FOUND_A`] / [`NOT_FOUND_B`] refusal when an id
/// resolves to no row OR to a row `caller` may not see, or the upstream
/// model error.
#[cfg(any(test, feature = "test-support"))]
pub fn handle_detect_contradiction_for_tests(
    conn: &rusqlite::Connection,
    llm: Option<&OllamaClient>,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    handle_detect_contradiction(conn, llm, params, caller)
}

#[cfg(test)]
mod tests {
    use super::handle_detect_contradiction;
    use crate::llm::OllamaClient;
    use crate::storage as db;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn fresh_db() -> (
        rusqlite::Connection,
        crate::test_tmp_retain::SidecarTempFile,
    ) {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = db::open(tmp.path()).expect("db::open");
        (conn, tmp)
    }

    fn seed(conn: &rusqlite::Connection, title: &str, content: &str) -> String {
        seed_owned(conn, title, content, "ai:test")
    }

    /// v1.0.0 #3387 — seed a `scope`-less (i.e. private-by-default) row owned
    /// by `owner`, so the visibility funnel has something to refuse.
    fn seed_owned(conn: &rusqlite::Connection, title: &str, content: &str, owner: &str) -> String {
        seed_scoped(conn, title, content, owner, None)
    }

    /// v1.0.0 #3387 — as [`seed_owned`], with an explicit `metadata.scope`.
    fn seed_scoped(
        conn: &rusqlite::Connection,
        title: &str,
        content: &str,
        owner: &str,
        scope: Option<&str>,
    ) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        let metadata = match scope {
            Some(scope) => json!({"agent_id": owner, "scope": scope}),
            None => json!({"agent_id": owner}),
        };
        let mem = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "tier-d".to_string(),
            title: title.to_string(),
            content: content.to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        db::insert(conn, &mem).expect("insert")
    }

    async fn mount_tags_ok(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
            .mount(server)
            .await;
    }

    /// Envelope (1/N): client absent → offline calibrated `[decision]` provider
    /// evaluates without requiring Ollama (#3806 / #10646 G-07).
    #[test]
    fn uses_builtin_decision_provider_when_llm_absent() {
        let (conn, _tmp) = fresh_db();
        let id_a = seed(
            &conn,
            "tls-on",
            "TLS encryption is enabled on the postgres cluster",
        );
        let id_b = seed(
            &conn,
            "tls-off",
            "TLS encryption is disabled on the postgres cluster",
        );
        let res =
            handle_detect_contradiction(&conn, None, &json!({"id_a": id_a, "id_b": id_b}), None)
                .expect("offline decision provider succeeds");
        assert_eq!(res["contradicts"], true);
        assert_eq!(res["abstained"], false);
        assert_eq!(res["provider"], "heuristic");
        assert_eq!(res["conserved"], false);
    }

    /// Envelope (2/N): id_a missing → typed error.
    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_when_id_a_missing() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(&conn, Some(&client), &json!({"id_b": "y"}), None)
                .err()
                .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(err.contains("id_a"), "expected id_a-required, got: {err}");
    }

    /// Envelope (3/N): id_b missing → typed error.
    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_when_id_b_missing() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(&conn, Some(&client), &json!({"id_a": "x"}), None)
                .err()
                .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(err.contains("id_b"), "expected id_b-required, got: {err}");
    }

    /// Envelope (4/N): bad id_a fails validation.
    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_when_id_a_fails_validation() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(
                &conn,
                Some(&client),
                &json!({"id_a": "bad; rm -rf /", "id_b": "anything"}),
                None,
            )
            .err()
            .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(!err.is_empty(), "expected validation error on bad id_a");
    }

    /// Envelope (5/N): id_a not present in DB.
    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_when_memory_a_not_found() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(
                &conn,
                Some(&client),
                &json!({
                    "id_a": "00000000-0000-0000-0000-000000000000",
                    "id_b": "11111111-1111-1111-1111-111111111111"
                }),
                None,
            )
            .err()
            .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(
            err.contains("memory A not found") || err.contains("not found"),
            "expected memory-A-not-found, got: {err}"
        );
    }

    /// Envelope (6/N): id_a in DB but id_b not — must surface
    /// "memory B not found" specifically.
    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_when_memory_b_not_found() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let id_a = seed(&conn, "A", "alpha");
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(
                &conn,
                Some(&client),
                &json!({
                    "id_a": id_a,
                    "id_b": "11111111-1111-1111-1111-111111111111"
                }),
                None,
            )
            .err()
            .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(
            err.contains("memory B not found") || err.contains("not found"),
            "expected memory-B-not-found, got: {err}"
        );
    }

    /// Envelope (7/N): happy path — LLM says "yes" → contradicts=true.
    /// Response shape must carry both titles and ids.
    #[tokio::test(flavor = "multi_thread")]
    async fn success_yes_response_yields_contradicts_true() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": {"content": "yes\n"}, "done_reason": "stop",
            })))
            .mount(&server)
            .await;

        let uri = server.uri();
        let out = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let id_a = seed(&conn, "title-a", "the sky is blue");
            let id_b = seed(&conn, "title-b", "the sky is green");
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(
                &conn,
                Some(&client),
                &json!({"id_a": id_a, "id_b": id_b}),
                None,
            )
            .expect("ok")
        })
        .await
        .unwrap();
        assert_eq!(out["contradicts"], json!(true));
        assert_eq!(out["memory_a"]["title"], "title-a");
        assert_eq!(out["memory_b"]["title"], "title-b");
        assert!(out["memory_a"]["id"].as_str().is_some());
        assert!(out["memory_b"]["id"].as_str().is_some());
    }

    /// Envelope (8/N): "no" response → contradicts=false.
    #[tokio::test(flavor = "multi_thread")]
    async fn success_no_response_yields_contradicts_false() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": {"content": "no"}, "done_reason": "stop",
            })))
            .mount(&server)
            .await;

        let uri = server.uri();
        let out = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let id_a = seed(&conn, "A", "alpha");
            let id_b = seed(&conn, "B", "consistent with alpha");
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(
                &conn,
                Some(&client),
                &json!({"id_a": id_a, "id_b": id_b}),
                None,
            )
            .expect("ok")
        })
        .await
        .unwrap();
        assert_eq!(out["contradicts"], json!(false));
    }

    /// Envelope (9/N): LLM 500 surfaces through `?`.
    #[tokio::test(flavor = "multi_thread")]
    async fn surfaces_llm_500_error() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;

        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let id_a = seed(&conn, "A", "a");
            let id_b = seed(&conn, "B", "b");
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(
                &conn,
                Some(&client),
                &json!({"id_a": id_a, "id_b": id_b}),
                None,
            )
            .err()
            .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(
            err.contains("500") || err.contains("Chat generate failed"),
            "expected upstream error, got: {err}"
        );
    }

    /// Envelope (10/N): malformed JSON from LLM → parse error.
    #[tokio::test(flavor = "multi_thread")]
    async fn surfaces_llm_malformed_json_error() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("oops not json")
                    .insert_header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON),
            )
            .mount(&server)
            .await;

        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let id_a = seed(&conn, "A", "a");
            let id_b = seed(&conn, "B", "b");
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(
                &conn,
                Some(&client),
                &json!({"id_a": id_a, "id_b": id_b}),
                None,
            )
            .err()
            .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(
            err.to_lowercase().contains("parse") || err.to_lowercase().contains("json"),
            "expected parse-error, got: {err}"
        );
    }

    /// Envelope (11/N): LLM returns garbage (not yes/no) → #8945 the
    /// handler refuses with the unclassifiable error; it never reports a
    /// default `contradicts=false`, and the model text is not echoed.
    #[tokio::test(flavor = "multi_thread")]
    async fn garbage_response_is_unclassifiable_error_8945() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": {"content": "mu-koan-reply"}, "done_reason": "stop",
            })))
            .mount(&server)
            .await;

        let uri = server.uri();
        let out = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let id_a = seed(&conn, "A", "a");
            let id_b = seed(&conn, "B", "b");
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_detect_contradiction(
                &conn,
                Some(&client),
                &json!({"id_a": id_a, "id_b": id_b}),
                None,
            )
            .err()
            .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(
            out.contains(crate::llm::ERR_CONTRADICTION_UNCLASSIFIABLE),
            "expected unclassifiable error, got: {out}"
        );
        assert!(!out.contains("mu-koan-reply"), "model reply echoed: {out}");
    }
}
