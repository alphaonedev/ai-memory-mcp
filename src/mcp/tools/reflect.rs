// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_reflect` handler.

#[path = "reflect/errors.rs"]
mod errors;
#[path = "reflect/gates.rs"]
mod gates;
#[path = "reflect/parse.rs"]
mod parse;
#[path = "reflect/post_write.rs"]
mod post_write;
#[path = "reflect/schema.rs"]
mod schema;

pub(crate) use errors::map_reflect_error_to_wire_string;
pub(crate) use parse::parse_reflect_input;
#[cfg_attr(not(test), allow(unused_imports))]
pub use schema::ReflectRequest;
pub use schema::ReflectTool;

use crate::db;
use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::models::field_names;
use serde_json::{Value, json};
use std::path::Path;

/// v0.7.0 recursive-learning Task 4/8 (issue #655) — handler for the
/// `memory_reflect` MCP tool.
///
/// Wraps [`db::reflect()`] (the atomic substrate primitive) with MCP-shape
/// arg parsing, agent_id resolution, embedding generation (best effort),
/// and the post-write subscription dispatch. Returns the JSON envelope
/// `{id, reflection_depth, reflects_on, namespace}` documented in the
/// tool's input schema.
///
/// Errors are returned as plain strings (MCP convention). Substrate
/// errors are matched in arm-priority order so Task 5/8 can plug in the
/// `signed_events` audit emission against the `DepthExceeded` variant
/// without touching the happy-path code.
pub fn handle_reflect(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    mcp_client: Option<&str>,
    // Issue #815 — when `Some`, every `reflects_on` edge written by
    // this reflect call is signed with this keypair. When `None`
    // (operator hasn't generated a daemon keypair, or the caller is
    // a test harness without one) the edges land unsigned, matching
    // the pre-#815 behaviour. Same signature shape as `handle_link`
    // and `handle_persona_generate` use for the H2 link-signing
    // surface so the dispatcher in `mcp::mod` can pass through the
    // shared `active_keypair` argument verbatim.
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<Value, String> {
    handle_reflect_caller(
        conn,
        db_path,
        params,
        embedder,
        vector_index,
        mcp_client,
        active_keypair,
        None,
        None,
    )
}

/// #3423 — [`handle_reflect`] for a surface that has ALREADY AUTHENTICATED its
/// caller, mirroring the shipped `handle_recall` / `handle_recall_caller` split.
///
/// `authenticated_caller` is a TRANSPORT-authenticated principal, not a wire
/// field: on HTTP it is the `X-Agent-Id` identity resolved through
/// `handlers::parity::resolve_caller_agent_id` (validated, and under an
/// enrolled posture bound by the `identity_binding` IDOR gate, with any body
/// `agent_id` only a refinement that must MATCH). When it is `Some`, it IS the
/// reflection's owner.
///
/// Why it BYPASSES the #3171 `resolve_governance_subject` binding rather than
/// feeding it: that binding exists to stop a SELF-ASSERTED wire value from
/// overriding the process identity (`AI_MEMORY_AGENT_ID`) on the MCP/CLI
/// surfaces, where the process IS the principal. On HTTP the process is the
/// SERVER and the principal is per-request, so routing an authenticated tenant
/// through the wire binding would judge them against the daemon's own env id
/// and refuse every legitimate reflect on a daemon that sets one. The postgres
/// branch of `POST /api/v1/memory_reflect` has always overridden the parsed id
/// with the header caller for exactly this reason (#2857); this entry point
/// gives the sqlite branch the same semantics instead of leaving it to fall
/// through to `resolve_agent_id`'s `host:<hostname>` default — which is what
/// #3423 reported: a 200 with an id the caller then could not GET, because the
/// row was owned by the daemon host principal.
///
/// `None` preserves every existing caller byte-for-byte: the #3171 binding runs
/// exactly as before.
///
/// # Errors
/// Propagates every [`handle_reflect`] refusal, plus an `agent_id` validation
/// failure when `authenticated_caller` is not a valid wire agent id.
#[allow(clippy::too_many_arguments)]
pub fn handle_reflect_caller(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    mcp_client: Option<&str>,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    authenticated_caller: Option<&str>,
    // #4089 — `(vector, space)` precomputed on the blocking pool BEFORE any
    // lock was taken (the HTTP surface; title + content are required params
    // so the text is known pre-write). When the HTTP surface attempted the
    // precompute it passes `embedder: None` alongside, so a FAILED
    // precompute (`None` here) is NOT retried inline under the locks — the
    // reflection commits vectorless exactly as an inline failure would.
    // `None` with an embedder preserves every existing caller byte-for-byte:
    // the MCP dispatch embeds inline (it already runs inside
    // `spawn_blocking`).
    precomputed_embedding: Option<(Vec<f32>, String)>,
) -> Result<Value, String> {
    // ─── Argument parsing ───────────────────────────────────────────
    let (mut input, caller_depth) = parse_reflect_input(params, mcp_client, authenticated_caller)?;

    // #3014 — the reflection is a memory-creating TENANT write; cross the
    // attestation posture like `store`. `memory_reflect` presents no caller
    // signature, so under global-strict attestation it is REFUSED here
    // (fail-closed, BEFORE the approval-queue branch below — no pending row is
    // queued and no provenance-less durable row lands). The INTERNAL curator
    // reflection pass runs through the SAL trait (`MemoryStore::reflect`,
    // for_admin/bypass_visibility) and never reaches this MCP handler, so it
    // is exempt.
    //
    // The permissive-path `attest_level="claimed"` STAMP is directed at a
    // THROWAWAY object, NOT `input.metadata`, so it does NOT ride into the
    // pending-approval `pending_actions` payload (the #1176 caller-intent /
    // lossless-capture invariant: the queued payload.metadata must be exactly
    // what the caller supplied). The durable `attest_level` is stamped at the
    // shared reflect WRITE funnel (`db::reflect_with_hooks`) instead, so BOTH
    // a directly-created reflection AND an approve→execute one land it. Any
    // caller-supplied `attest_level` is scrubbed first — it is a
    // substrate-stamped system key, never caller-authoritative (a caller
    // cannot forge `agent_attested` onto an unsigned reflection).
    if let Some(obj) = input.metadata.as_object_mut() {
        obj.remove(crate::models::field_names::ATTEST_LEVEL);
    }
    // #9926 — a reflection of the stdio session agent is sealed (signed and
    // verified) at the reflect write funnel, so it is not an unsigned write
    // and the strict unsigned-surface refusal does not apply to it; a seal
    // failure there refuses the reflection.
    if !crate::identity::session_signer::covers(&input.agent_id) {
        let mut attest_sink = serde_json::Value::Object(serde_json::Map::new());
        crate::identity::attest::gate_unsigned_surface_attestation(&mut attest_sink)
            .map_err(|e| e.to_string())?;
    }

    match gates::evaluate_pre_write_gates(conn, db_path, &input, caller_depth)? {
        gates::PreWriteGateOutcome::Proceed => {}
        gates::PreWriteGateOutcome::Pending(resp) => return Ok(resp),
    }

    // ─── Substrate write ────────────────────────────────────────────
    let hooks = post_write::build_reflect_hooks(conn, db_path, &input, active_keypair);
    // #3282 — the SOURCE READ is a READ, so it must be scoped by the
    // read-visibility caller (`resolve_read_visibility_caller` — the same
    // resolver recall/list/search/get and the #2988 recall ledger use),
    // NOT the write-ladder governance subject `input.agent_id`. The prior
    // #3176 / #3237-item-4 wiring bound this READ to the WRITE subject,
    // which mis-gated it: in the default single-operator config
    // (`AI_MEMORY_AGENT_ID` unset) the write subject resolves to a
    // synthesized `ai:<client>@<host>:pid-<pid>` principal, so a source
    // written by ANY other principal (CLI, HTTP, curator, federation, a
    // second MCP client) folded to `SourceNotFound` even though
    // recall/list/search/get on the same session apply no filter and SHOW
    // it — a read gated as if it were a write (the #3282 default-config
    // regression). `resolve_read_visibility_caller()` is `None` when
    // `AI_MEMORY_AGENT_ID` is unset (trust-all read, byte-identical to
    // every other read surface) and `Some(enforced)` under the
    // multi-tenant opt-in, where it gates each source through
    // `is_visible_to_caller` exactly like the recall path — so a tenant
    // still cannot pull another agent's private source into a reflection.
    // The WRITE owner stays `input.agent_id` (bound above via
    // `resolve_governance_subject`): writes remain on the write ladder.
    let read_caller = crate::identity::resolve_read_visibility_caller();
    let outcome =
        match db::reflect_with_hooks_for_caller(conn, &input, &hooks, read_caller.as_deref()) {
            Ok(o) => o,
            Err(e) => return Err(map_reflect_error_to_wire_string(e)),
        };

    post_write::apply_post_write_side_effects(
        conn,
        db_path,
        &input,
        &outcome,
        embedder,
        vector_index,
        precomputed_embedding,
    );

    Ok(json!({
        "id": outcome.id,
        (field_names::REFLECTION_DEPTH): outcome.reflection_depth,
        (crate::models::link::REL_REFLECTS_ON): outcome.reflects_on,
        "namespace": outcome.namespace,
    }))
}

#[cfg(test)]
#[path = "reflect/tests_errors.rs"]
mod tests_errors;
#[cfg(test)]
#[path = "reflect/tests_parse.rs"]
mod tests_parse;
#[cfg(test)]
#[path = "reflect/tests_schema.rs"]
mod tests_schema;
#[cfg(test)]
#[path = "reflect/tests_support.rs"]
mod tests_support;

#[cfg(test)]
mod tests {
    //! Coverage C-2 — handler tests for `handle_reflect` (17 #3517
    //! reader-baseline sites pinned to `src/mcp/tools/reflect.rs`).

    use super::tests_support::{enable_auto_export_on_namespace, fresh_db, seed_observation};
    use super::*;
    use crate::embeddings::test_support::{FailingEmbedder, MockEmbedder};
    use crate::hnsw::VectorIndex;
    use crate::storage as db;
    use serde_json::json;

    // Integration: top-level entity_id flows through handle_reflect (stdio
    // parser) into the denormalised `mentioned_entity_id` column that
    // `count_entity_reflections` reads for auto-persona cadence — proving
    // the param → metadata → extractor → indexed-column chain end-to-end.
    #[test]
    fn handle_reflect_top_level_entity_id_populates_mentioned_column() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "team/alpha", "seed");
        let out = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src], "title": "refl", "content": "body",
                "namespace": "team/alpha", "entity_id": "  ent-42  ",
            }),
            None,
            None,
            None,
            None,
        )
        .expect("reflect ok");
        let id = out["id"].as_str().expect("id");
        let mem = db::get(&conn, id).expect("get").expect("exists");
        assert_eq!(
            mem.metadata[crate::models::field_names::ENTITY_ID],
            json!("ent-42"),
            "stored metadata.entity_id must be the trimmed top-level value"
        );
        let mentioned: Option<String> = conn
            .query_row(
                "SELECT mentioned_entity_id FROM memories WHERE id = ?1",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .expect("query mentioned_entity_id");
        assert_eq!(
            mentioned.as_deref(),
            Some("ent-42"),
            "denormalised mentioned_entity_id must match for cadence counting"
        );
    }

    /// #3390 — type-strict optionals: a PRESENT wrong-typed value is refused
    /// (naming the field), while a well-typed request with every optional
    /// set still succeeds.
    #[test]
    fn reflect_refuses_wrong_typed_optionals_3390() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "ns-3390", "source for the reflect optionals");
        let base = json!({ "source_ids": [src.clone()], "title": "t", "content": "c" });
        let table = [
            ("tier", json!(123), "expected a non-empty string"),
            ("namespace", json!(7), "expected a non-empty string"),
            ("priority", json!("high"), "must be an integer"),
            // Wrong RANGE, correctly typed: outside the documented 1..=10
            // domain, and an i64 that does not fit an i32 (pre-fix: silently 5).
            ("priority", json!(0), "priority must be between 1 and 10"),
            (
                "priority",
                json!(3_000_000_000_i64),
                "priority must be between 1 and 10",
            ),
            ("tags", json!("notarray"), "tags must be an array"),
            ("tags", json!(["ok", 5]), "tags must be an array"),
            ("confidence", json!("hi"), "confidence must be a number"),
        ];
        for (key, bad, want) in &table {
            let mut p = base.clone();
            p[*key] = bad.clone();
            let err = handle_reflect(&conn, tmp.path(), &p, None, None, None, None)
                .expect_err("#3390: a present wrong-typed optional must be refused");
            assert!(
                err.contains(want),
                "#3390 {key}={bad}: expected refusal naming the type, got: {err}"
            );
        }
        // The caller-bound twin carries the same parser block: same table.
        for (key, bad, want) in &table {
            let mut p = base.clone();
            p[*key] = bad.clone();
            let err =
                handle_reflect_caller(&conn, tmp.path(), &p, None, None, None, None, None, None)
                    .expect_err(
                        "#3390: handle_reflect_caller refuses the same wrong-typed optional",
                    );
            assert!(err.contains(want), "#3390 (caller) {key}={bad}: got: {err}");
        }
        // CONTROL — absent optionals default, and well-typed optionals succeed.
        handle_reflect(&conn, tmp.path(), &base, None, None, None, None)
            .expect("#3390: absent optionals still default");
        let full = json!({
            "source_ids": [src], "title": "t2", "content": "c2",
            "tier": "long", "namespace": "ns-3390", "priority": 8,
            "tags": ["a", "b"], "confidence": 0.9
        });
        let out = handle_reflect(&conn, tmp.path(), &full, None, None, None, None)
            .expect("#3390: well-typed optionals succeed");
        assert!(out.get("id").is_some(), "a reflection was written: {out}");
    }

    #[test]
    fn missing_source_ids_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"title": "t", "content": "c"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("source_ids"), "got: {err}");
    }

    #[test]
    fn empty_source_ids_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": [], "title": "t", "content": "c"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("empty"), "got: {err}");
    }

    #[test]
    fn non_string_source_id_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": ["ok", 42], "title": "t", "content": "c"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("must be a string"), "got: {err}");
    }

    #[test]
    fn missing_title_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": ["x"], "content": "c"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("title"), "got: {err}");
    }

    #[test]
    fn missing_content_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": ["x"], "title": "t"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("content"), "got: {err}");
    }

    #[test]
    fn invalid_tier_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": ["x"], "title": "t", "content": "c", "tier": "bogus"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("invalid tier"), "got: {err}");
    }

    #[test]
    fn source_not_found_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": ["11111111-2222-3333-4444-555555555555"],
                "title": "t",
                "content": "c",
            }),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("source memory not found"), "got: {err}");
    }

    #[test]
    fn happy_path_without_embedder() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-ns", "obs");
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "reflection",
                "content": "I see the observation",
            }),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .expect("ok");
        assert!(resp["id"].is_string());
        assert_eq!(resp["reflection_depth"].as_i64(), Some(1));
        assert_eq!(resp["namespace"].as_str(), Some("rfl-ns"));
    }

    #[test]
    fn happy_path_with_embedder_stores_embedding() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-emb", "obs");
        let emb = MockEmbedder::new_local().unwrap();
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "t",
                "content": "c",
            }),
            Some(&emb),
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .expect("ok");
        let new_id = resp["id"].as_str().unwrap();
        let has_emb: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE id = ?1 AND embedding IS NOT NULL",
                rusqlite::params![new_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(has_emb, 1, "embedding must be set");
    }

    // Approval-gate path: governance threshold triggers the K10 pending queue.
    #[test]
    fn approval_gate_above_depth_queues_pending() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-gate", "obs");
        // Seed a namespace_meta row + standard memory with governance
        // setting `max_reflection_depth: 5` (compiled default) and
        // `require_approval_above_depth: 0` so a depth=1 reflection
        // immediately falls above the threshold.
        let std_mem_id = seed_observation(&conn, "rfl-gate", "std");
        // v0.7.0 #1036 (Agent-3 #7) — test fixture seed. Non-version-
        // bumping by design: pinned by `tests/non_version_bumping_sites_1036.rs`.
        let gov_metadata = json!({
            "governance": {
                "write": "any",
                "require_approval_above_depth": 0,
            },
        });
        conn.execute(
            "UPDATE memories SET metadata = json(?1) WHERE id = ?2",
            rusqlite::params![gov_metadata.to_string(), &std_mem_id],
        )
        .unwrap();
        db::set_namespace_standard(&conn, "rfl-gate", &std_mem_id, None).unwrap();
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "t",
                "content": "c",
                "namespace": "rfl-gate",
            }),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .expect("ok");
        assert_eq!(resp["status"].as_str(), Some("pending"));
        assert!(resp["pending_id"].is_string());
    }

    /// #1338 — the `auto_export = true` branch fires `build_post_reflect_hook`.
    #[test]
    fn auto_export_branch_builds_post_reflect_hook() {
        let (conn, tmp) = fresh_db();
        enable_auto_export_on_namespace(&conn, "rfl-auto-export");
        let src = seed_observation(&conn, "rfl-auto-export", "obs");
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "reflection that fires auto-export hook",
                "content": "body",
                "namespace": "rfl-auto-export",
            }),
            None,
            None,
            None,
            None,
        )
        .expect("auto-export branch must not change reflect success semantics");
        assert!(resp["id"].is_string(), "got: {resp}");
        assert_eq!(resp["reflection_depth"].as_i64(), Some(1));
        assert_eq!(resp["namespace"].as_str(), Some("rfl-auto-export"));
    }

    /// #1338 — substrate-side `ReflectError::Validation` surfaces verbatim.
    #[test]
    fn substrate_validation_error_propagates_raw_reason() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                // Space character — passes MCP `.as_str()` parse but
                // tripwires substrate validate_id's `[A-Za-z0-9_:.@-]`
                // charset gate.
                "source_ids": ["bad id with spaces"],
                "title": "t",
                "content": "c",
            }),
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            err.contains("source_ids[0]"),
            "substrate Validation error must surface verbatim with index prefix; got: {err}"
        );
    }

    /// #1338 — when an embedder succeeds AND a vector index is supplied,
    /// the post-write side-effect inserts into the index.
    #[test]
    fn embedder_success_populates_vector_index() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-vec", "obs");
        let emb = MockEmbedder::new_local().unwrap();
        let idx = VectorIndex::empty();
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "vec-indexed",
                "content": "the in-memory hnsw index sees this",
            }),
            Some(&emb),
            Some(&idx),
            None,
            None,
        )
        .expect("ok");
        let new_id = resp["id"].as_str().unwrap();
        let probe = emb
            .embed("vec-indexed the in-memory hnsw index sees this")
            .unwrap();
        let hits = idx.search(&probe, 1);
        assert_eq!(
            hits.len(),
            1,
            "vector index must have indexed the reflection"
        );
        assert_eq!(hits[0].id, new_id, "top hit must be the new reflection id");
    }

    /// #1338 — `db::set_embedding` failure path is a warn-log, not fatal.
    #[test]
    fn set_embedding_failure_logs_warn_and_still_returns_ok() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-emb-fail", "obs");
        let stable_seed_embedding: Vec<f32> = (0..768).map(|i| (i as f32) * 0.001).collect();
        db::set_embedding(
            &conn,
            &src,
            &stable_seed_embedding,
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .expect("seed 768-dim embedding");
        let emb = MockEmbedder::new_local().unwrap(); // 384-dim
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "embedding store will fail",
                "content": "but the reflection still commits",
                "namespace": "rfl-emb-fail",
            }),
            Some(&emb),
            None,
            None,
            None,
        )
        .expect("substrate write succeeds; set_embedding failure is logged not propagated");
        let new_id = resp["id"].as_str().unwrap();
        let has_emb: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE id = ?1 AND embedding IS NOT NULL",
                rusqlite::params![new_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(
            has_emb, 0,
            "embedding column must be NULL — set_embedding refused the dim-mismatched vector"
        );
    }

    /// #1338 — `embedder.embed` failure path is a warn-log, not fatal.
    #[test]
    fn embedder_generation_failure_logs_warn_and_still_returns_ok() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-emb-gen-fail", "obs");
        let emb = FailingEmbedder;
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "embedder will refuse",
                "content": "the reflection still commits",
            }),
            Some(&emb),
            None,
            None,
            None,
        )
        .expect("substrate write succeeds; embedder failure is logged not propagated");
        let new_id = resp["id"].as_str().unwrap();
        let has_emb: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE id = ?1 AND embedding IS NOT NULL",
                rusqlite::params![new_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(has_emb, 0, "embedder.embed Err arm must skip set_embedding");
    }
}
