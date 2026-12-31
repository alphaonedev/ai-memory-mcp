// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10765`, `#10806`) MCP tool dispatch adapters for `v110_surfaces`.
//!
//! Split out of `dispatch.rs` to keep the top-level JSON-RPC router under the
//! `QUAL-10` module-size ceiling while keeping every v1.1.0 surface behind the
//! `#3549` authority, record-stop, and panic-isolation chokepoint.

use serde_json::Value;

use super::dispatch_wrappers::{DispatchFn, ToolDispatchCtx};
use crate::v110_surfaces;

const TOOL_MEMORY_PAYLOAD_PUT: &str = "memory_payload_put";
const TOOL_MEMORY_PAYLOAD_GET: &str = "memory_payload_get";
const TOOL_SKILL_RECORD_OUTCOME: &str = "skill_record_outcome";
const TOOL_SKILL_ROLLBACK_V3: &str = "skill_rollback_v3";
const TOOL_SOVEREIGN_D11_VERIFY: &str = "sovereign_d11_verify";
const TOOL_SOVEREIGN_D12_VERIFY: &str = "sovereign_d12_verify";

/// Profile gate for `v110_surfaces` MCP tools without inflating `tools/list`
/// past the 8,450-token ceiling.
pub(super) fn v110_surface_profile_allows(
    profile: &crate::profile::Profile,
    tool_name: &str,
) -> bool {
    match tool_name {
        TOOL_MEMORY_PAYLOAD_PUT | TOOL_MEMORY_PAYLOAD_GET => profile.loads("memory_store"),
        TOOL_SKILL_RECORD_OUTCOME | TOOL_SKILL_ROLLBACK_V3 => {
            profile.loads("memory_skill_register")
        }
        TOOL_SOVEREIGN_D11_VERIFY | TOOL_SOVEREIGN_D12_VERIFY => {
            profile.loads("memory_capabilities")
        }
        _ => false,
    }
}

/// Read-only classification for `v110_surfaces` MCP tools so record-stop
/// gating keeps reads live unless `freeze_reads` is engaged.
pub(super) fn v110_surface_is_read_only(tool_name: &str) -> bool {
    matches!(
        tool_name,
        TOOL_MEMORY_PAYLOAD_GET | TOOL_SOVEREIGN_D11_VERIFY | TOOL_SOVEREIGN_D12_VERIFY
    )
}

fn mcp_v110_trust_context(
    ctx: &ToolDispatchCtx<'_>,
) -> ai_memory_sal::sal_v110::ServerV110TrustContext {
    ai_memory_sal::sal_v110::ServerV110TrustContext {
        is_asi_hard: ai_memory_security::security_profile::is_asi_hard(),
        is_federated: ctx.federation_forward_url.is_some(),
        ..ai_memory_sal::sal_v110::ServerV110TrustContext::default()
    }
}

fn dispatch_v110_memory_payload_put(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::MemoryPayloadPutParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid memory_payload_put arguments: {e}"))?;
    let caller = ctx.authority.read_caller().or(ctx.mcp_client).unwrap_or("");
    let val = v110_surfaces::handle_memory_payload_put(ctx.conn, caller, false, &params);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .unwrap_or("memory_payload_put refused")
            .to_string())
    }
}

fn dispatch_v110_memory_payload_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::MemoryPayloadGetParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid memory_payload_get arguments: {e}"))?;
    let caller = ctx.authority.read_caller().or(ctx.mcp_client).unwrap_or("");
    let val = v110_surfaces::handle_memory_payload_get(ctx.conn, caller, false, &params);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .unwrap_or("memory_payload_get refused")
            .to_string())
    }
}

fn dispatch_v110_skill_record_outcome(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::SkillRecordOutcomeParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid skill_record_outcome arguments: {e}"))?;
    let trust = mcp_v110_trust_context(ctx);
    let val = v110_surfaces::handle_skill_record_outcome(ctx.conn, &params, &trust);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .unwrap_or("skill_record_outcome refused")
            .to_string())
    }
}

fn dispatch_v110_skill_rollback_v3(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::SkillRollbackV3Params =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid skill_rollback_v3 arguments: {e}"))?;
    let trust = mcp_v110_trust_context(ctx);
    let val = v110_surfaces::handle_skill_rollback_v3(ctx.conn, &params, &trust);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .or_else(|| val["code"].as_str())
            .unwrap_or("skill_rollback_v3 refused")
            .to_string())
    }
}

fn dispatch_v110_sovereign_d11_verify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::SovereignD11VerifyParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid sovereign_d11_verify arguments: {e}"))?;
    let trust = mcp_v110_trust_context(ctx);
    let val = v110_surfaces::handle_sovereign_d11_verify(&params, &trust);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .or_else(|| val["code"].as_str())
            .unwrap_or("sovereign_d11_verify refused")
            .to_string())
    }
}

fn dispatch_v110_sovereign_d12_verify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::SovereignD12VerifyParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid sovereign_d12_verify arguments: {e}"))?;
    let trust = mcp_v110_trust_context(ctx);
    let val = v110_surfaces::handle_sovereign_d12_verify(&params, &trust);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val[ai_memory_sal::sal_v110::KEY_REASON_TAG]
            .as_str()
            .or_else(|| val["error"].as_str())
            .unwrap_or("sovereign_d12_verify refused")
            .to_string())
    }
}

pub(super) fn lookup_v110_surface_dispatch(tool_name: &str) -> Option<DispatchFn> {
    match tool_name {
        TOOL_MEMORY_PAYLOAD_PUT => Some(dispatch_v110_memory_payload_put),
        TOOL_MEMORY_PAYLOAD_GET => Some(dispatch_v110_memory_payload_get),
        TOOL_SKILL_RECORD_OUTCOME => Some(dispatch_v110_skill_record_outcome),
        TOOL_SKILL_ROLLBACK_V3 => Some(dispatch_v110_skill_rollback_v3),
        TOOL_SOVEREIGN_D11_VERIFY => Some(dispatch_v110_sovereign_d11_verify),
        TOOL_SOVEREIGN_D12_VERIFY => Some(dispatch_v110_sovereign_d12_verify),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FeatureTier, ResolvedModels, ResolvedScoring, ResolvedTtl};
    use crate::identity::authority::Authority;
    use crate::profile::Profile;
    use serde_json::json;

    fn make_ctx<'a>(
        conn: &'a rusqlite::Connection,
        arguments: &'a Value,
        tier_config: &'a crate::config::TierConfig,
        resolved_models: &'a ResolvedModels,
        resolved_ttl: &'a ResolvedTtl,
        resolved_scoring: &'a ResolvedScoring,
        profile: &'a Profile,
        authority: &'a Authority,
    ) -> ToolDispatchCtx<'a> {
        ToolDispatchCtx {
            conn,
            db_path: std::path::Path::new(":memory:"),
            arguments,
            embedder: None,
            llm: None,
            reranker: None,
            tier_config,
            resolved_models,
            vector_index: None,
            resolved_ttl,
            resolved_scoring,
            archive_on_gc: false,
            autonomous_hooks: false,
            mcp_client: Some("alice"),
            profile,
            mcp_config: None,
            active_keypair: None,
            harness: None,
            federation_forward_url: None,
            recall_scope: None,
            atomise_handler: None,
            atomise_queue: None,
            ingest_multistep_handler: None,
            authority,
        }
    }

    #[test]
    fn v110_surface_profile_read_only_and_lookup_tables() {
        let full = Profile::full();
        let all = [
            TOOL_MEMORY_PAYLOAD_PUT,
            TOOL_MEMORY_PAYLOAD_GET,
            TOOL_SKILL_RECORD_OUTCOME,
            TOOL_SKILL_ROLLBACK_V3,
            TOOL_SOVEREIGN_D11_VERIFY,
            TOOL_SOVEREIGN_D12_VERIFY,
        ];
        for name in all {
            assert!(
                v110_surface_profile_allows(&full, name),
                "full allows {name}"
            );
            assert!(
                lookup_v110_surface_dispatch(name).is_some(),
                "lookup {name}"
            );
        }
        assert!(!v110_surface_profile_allows(&full, "unknown_v110_tool"));
        assert!(lookup_v110_surface_dispatch("unknown_v110_tool").is_none());

        assert!(v110_surface_is_read_only(TOOL_MEMORY_PAYLOAD_GET));
        assert!(v110_surface_is_read_only(TOOL_SOVEREIGN_D11_VERIFY));
        assert!(v110_surface_is_read_only(TOOL_SOVEREIGN_D12_VERIFY));
        assert!(!v110_surface_is_read_only(TOOL_MEMORY_PAYLOAD_PUT));
        assert!(!v110_surface_is_read_only(TOOL_SKILL_RECORD_OUTCOME));
        assert!(!v110_surface_is_read_only(TOOL_SKILL_ROLLBACK_V3));
    }

    #[test]
    fn v110_dispatch_adapters_cover_ok_and_error_paths() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let conn =
            crate::storage::open_armed(&dir.path().join("mcp_v110_test.db")).expect("open_armed");
        conn.execute_batch(ai_memory_store_sqlite::storage::migrations::schema::SCHEMA)
            .expect("schema");
        conn.execute("DELETE FROM schema_version", [])
            .expect("clear version");
        conn.execute("INSERT INTO schema_version (version) VALUES (0)", [])
            .expect("seed version");
        crate::storage::migrations::migrate(&conn).expect("migrate");
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, metadata, created_at, updated_at, sovereign_class) \
             VALUES ('m-mcp-1', 'long', 'default', 't', 'body', '{\"agent_id\":\"alice\"}', '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z', 'internal')",
            [],
        )
        .expect("seed memory");

        let tier = FeatureTier::Keyword.config();
        let models = ResolvedModels::from_tier_preset(&tier);
        let ttl = ResolvedTtl::default();
        let scoring = ResolvedScoring::default();
        let profile = Profile::full();
        let auth = Authority::resolve_mcp(Some("alice")).expect("authority");

        // Invalid args hit serde error path for every adapter.
        let bad_args = json!({ "unexpected": true });
        let bad_ctx = make_ctx(
            &conn, &bad_args, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        for name in [
            TOOL_MEMORY_PAYLOAD_PUT,
            TOOL_MEMORY_PAYLOAD_GET,
            TOOL_SKILL_RECORD_OUTCOME,
            TOOL_SKILL_ROLLBACK_V3,
            TOOL_SOVEREIGN_D11_VERIFY,
            TOOL_SOVEREIGN_D12_VERIFY,
        ] {
            let f = lookup_v110_surface_dispatch(name).expect("fn");
            assert!(f(&bad_ctx).is_err(), "{name} should reject bad args");
        }

        // Payload PUT + GET happy path + missing-memory error path.
        let put_args = json!({
            "memory_id": "m-mcp-1",
            "encoding": "utf8_text",
            "text": "mcp payload body",
            "sovereign_class": "internal"
        });
        let put_ctx = make_ctx(
            &conn, &put_args, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        let put_res = dispatch_v110_memory_payload_put(&put_ctx).expect("payload put ok");
        assert_eq!(put_res["ok"], json!(true));

        let get_args = json!({ "memory_id": "m-mcp-1" });
        let get_ctx = make_ctx(
            &conn, &get_args, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        let get_res = dispatch_v110_memory_payload_get(&get_ctx).expect("payload get ok");
        assert_eq!(get_res["ok"], json!(true));

        let miss_put = json!({
            "memory_id": "m-missing",
            "encoding": "utf8_text",
            "text": "x",
            "sovereign_class": "internal"
        });
        let miss_put_ctx = make_ctx(
            &conn, &miss_put, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        assert!(dispatch_v110_memory_payload_put(&miss_put_ctx).is_err());

        let miss_get = json!({ "memory_id": "m-missing" });
        let miss_get_ctx = make_ctx(
            &conn, &miss_get, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        assert!(dispatch_v110_memory_payload_get(&miss_get_ctx).is_err());

        // Skill outcome + rollback refusal paths (unenrolled verifier / unknown skill).
        let out_args = json!({
            "outcome_id": "out-1",
            "skill_id": "sk-none",
            "skill_version": 1,
            "verifier_kind": 4,
            "pass": true,
            "metric_ref": "m",
            "score_delta_fixed": 10,
            "verifier_pubkey_hex": "aa".repeat(32),
            "model_generation": "g1",
            "suite_tag": 1,
            "created_at": "2026-12-22T00:00:00Z",
            "signature_hex": "bb".repeat(64)
        });
        let out_ctx = make_ctx(
            &conn, &out_args, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        assert!(dispatch_v110_skill_record_outcome(&out_ctx).is_err());

        let rb_args = json!({ "skill_id": "sk-none", "namespace": "default", "name": "s" });
        let rb_ctx = make_ctx(
            &conn, &rb_args, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        assert!(dispatch_v110_skill_rollback_v3(&rb_ctx).is_err());

        // Sovereign D11 + D12 verify refusal paths (empty trust context).
        let d11_args = json!({
            "agreement_id": "ag-1",
            "origin_domain": "org:a",
            "recipient_domain": "org:b",
            "max_data_class": "internal",
            "expires_at_epoch_secs": 4_000_000_000_u64,
            "suite_tag": 1,
            "op1": { "suite_tag": 1, "pubkey_hex": "11".repeat(32), "signature_hex": "22".repeat(64) },
            "op2": { "suite_tag": 1, "pubkey_hex": "33".repeat(32), "signature_hex": "44".repeat(64) }
        });
        let d11_ctx = make_ctx(
            &conn, &d11_args, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        assert!(dispatch_v110_sovereign_d11_verify(&d11_ctx).is_err());

        let d12_args = json!({
            "receipt_id": "rc-1",
            "outbox_id": "ob-1",
            "peer_id": "peer-1",
            "erased_count": 3,
            "cold_merkle_root_hex": "55".repeat(32),
            "key_destroyed": true,
            "suite_tag": 1,
            "recorded_at": "2026-12-22T00:00:00Z",
            "signature_hex": "22".repeat(64)
        });
        let d12_ctx = make_ctx(
            &conn, &d12_args, &tier, &models, &ttl, &scoring, &profile, &auth,
        );
        assert!(dispatch_v110_sovereign_d12_verify(&d12_ctx).is_err());
    }
}
