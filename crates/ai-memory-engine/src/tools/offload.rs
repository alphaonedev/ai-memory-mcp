// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 QW-3 — MCP handlers for the context-offload substrate
//! primitive.
//!
//! Ships two tools' worth of plumbing:
//!   * `memory_offload(content, namespace?, ttl_seconds?)` — semantic
//!     tier+ surface for offloading verbatim content into the
//!     `offloaded_blobs` substrate. Returns the `ref_id` callers
//!     keep in their working window.
//!   * `memory_deref(ref_id)` — semantic tier+ surface for
//!     dereferencing a previously-offloaded `ref_id`. Refuses
//!     tampered rows.
//!
//! The handlers are registered for v0.7.0 as substrate-only — the
//! v0.8.0 short-term-context-compression patch wires them into
//! `tool_definitions_for_profile` once the surrounding profile-count
//! test fleet is rolled forward. Until then, callers can drive these
//! handlers directly from the daemon's MCP dispatcher (or from
//! integration tests via `pub use`).

use serde_json::{Value, json};

use crate::param_names;
use ai_memory_store_sqlite::offload::{ContextOffloader, OffloadConfig};

/// Resolve the namespace for an offload call. Falls back to
/// `"auto"` so a tier-gated MCP caller that omits the field gets a
/// non-empty, audit-friendly bucket rather than a NULL violation.
fn resolve_namespace(params: &Value) -> String {
    params
        .get(param_names::NAMESPACE)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(|| "auto".to_string(), str::to_string)
}

/// `memory_offload(content, namespace?, ttl_seconds?)`.
///
/// With a stdio session signer installed (#9926) the blob is signed by
/// the session key when the session covers `agent_id`
/// (`session_signer::side_row_signer`, #10012); under strict mode a blob
/// the session cannot sign is refused with
/// `session_signer::SIDE_ROW_STRICT_REFUSAL` and nothing is stored.
/// Without a session the blob stays unsigned (the v0.7.0 behaviour).
pub fn handle_offload(
    conn: &rusqlite::Connection,
    params: &Value,
    agent_id: &str,
) -> Result<Value, String> {
    let content = params
        .get(param_names::CONTENT)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or(crate::errors::msg::CONTENT_REQUIRED)?;
    let offload_config = OffloadConfig::default();
    let limit = offload_config.max_offload_blob_bytes as usize;
    if content.len() > limit {
        return Err(crate::error_text::mcp_foreign_err(
            "offload",
            anyhow::Error::new(
                ai_memory_store_sqlite::offload::OffloadError::SizeLimitExceeded {
                    actual: content.len(),
                    limit,
                },
            ),
        ));
    }
    let mut content = content.to_string();
    // STD2-P1-6 (#10830) — screen caller offload content before persistence
    // (refuse under Refuse mode, mask under Redact mode). Size cap runs first
    // so oversized payloads cannot trigger unbounded scanning.
    crate::secret_screen::screen_text_field_for_caller(&mut content).map_err(|r| r.to_string())?;
    let content = content.as_str();
    let namespace = resolve_namespace(params);
    // #3171 — `ttl_seconds` is declared `integer` (i64) but read via
    // `as_u64`, so a schema-valid NEGATIVE read as `None` and the blob
    // silently took the CONFIGURED DEFAULT retention instead of the caller's
    // (much shorter, or explicitly-zero) intent — a retention-integrity gap
    // that keeps caller data alive longer than asked. Refuse the negative.
    let ttl_seconds =
        crate::param_guard::optional_non_negative_u64(params, param_names::TTL_SECONDS)?;

    // #1690 — pure-MCP (`ai-memory mcp`) deployments never run the
    // serve-only background offload TTL sweep
    // (`background::offload_ttl_sweep` is wired into `bootstrap_serve`
    // only), so a TTL'd blob written over stdio MCP would otherwise never
    // be reaped. Opportunistically reap expired blobs on each offload
    // write: connection-local (the MCP loop owns a plain synchronous
    // `rusqlite::Connection` with no tokio runtime to spawn a background
    // task), bounded by `MAX_PER_RUN`, and self-cleaning — every new
    // offload sheds the rows that expired since the last one, so the
    // table can never grow unbounded on a write-active MCP DB. No
    // inter-delete sleep is needed (the stdio loop is single-threaded, no
    // concurrent writer to yield to). Best-effort: a sweep error must NOT
    // fail the offload write.
    let now_unix = chrono::Utc::now().timestamp();
    match ai_memory_store_sqlite::offload::sweep_expired(
        conn,
        now_unix,
        crate::background::offload_ttl_sweep::MAX_PER_RUN,
        std::time::Duration::ZERO,
    ) {
        Ok(0) => {}
        Ok(n) => {
            tracing::debug!("memory_offload: opportunistic TTL sweep reaped {n} expired blob(s)");
        }
        Err(e) => {
            tracing::warn!("memory_offload: opportunistic TTL sweep failed (non-fatal): {e}");
        }
    }

    // #10012 — with a session signer installed the blob is signed by the
    // session key when the session covers its agent; under strict mode a blob
    // the session cannot sign is refused before anything is stored.
    let session_kp = match crate::identity::session_signer::side_row_signer(agent_id)? {
        crate::identity::session_signer::SideRowSigner::Session(kp) => Some(kp),
        crate::identity::session_signer::SideRowSigner::NoSession
        | crate::identity::session_signer::SideRowSigner::NotCoveredPermissive => None,
    };
    let off = ContextOffloader::new(conn, session_kp.as_ref(), offload_config);
    let result = off
        .offload(content, &namespace, ttl_seconds, agent_id)
        .map_err(|e| crate::error_text::mcp_foreign_err("offload", e))?;
    Ok(json!({
        "ref_id": result.ref_id,
        (crate::models::field_names::CONTENT_SHA256): result.content_sha256,
        "stored_at": result.stored_at,
        "namespace": namespace,
    }))
}

/// `memory_deref(ref_id)`.
///
/// SEC-4 (Cluster D, issue #767) — IDOR fix. The handler now requires
/// the caller's authenticated `agent_id` and forwards it to
/// [`ContextOffloader::deref`] which refuses with `NotFound` (leak-
/// resistant) when the caller is not the row's stored owner. Mirrors
/// the `handle_offload` signer-aware contract.
pub fn handle_deref(
    conn: &rusqlite::Connection,
    params: &Value,
    agent_id: &str,
) -> Result<Value, String> {
    let ref_id = params
        .get("ref_id")
        .and_then(Value::as_str)
        .ok_or("ref_id is required")?;

    let off = ContextOffloader::new(conn, None, OffloadConfig::default());
    let result = off
        .deref(ref_id, Some(agent_id))
        .map_err(|e| crate::error_text::mcp_foreign_err("deref", e))?;
    Ok(json!({
        "ref_id": ref_id,
        "content": result.content,
        "stored_at": result.stored_at,
        "sha256": result.sha256,
    }))
}

// --- D1.5 (#986): per-tool McpTool impls for memory_offload + memory_deref ---

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_offload`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct OffloadRequest {
    /// Verbatim content.
    pub content: String,

    /// Namespace bucket. Default 'auto'.
    #[serde(default)]
    pub namespace: Option<String>,

    /// Retention hint (seconds).
    #[serde(default)]
    pub ttl_seconds: Option<i64>,

    /// #3171 — the id stamped as the blob's owner. Bound to the caller under
    /// the multi-tenant posture (its read twin `memory_deref` gates on it).
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_offload`.
#[allow(dead_code)]
pub struct OffloadTool;

impl McpTool for OffloadTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_OFFLOAD
    }
    fn description() -> &'static str {
        "Offload verbatim content; returns ref_id (Family::Power)."
    }
    fn docs() -> &'static str {
        "QW-3 follow-up: store verbatim in offloaded_blobs. Returns {ref_id, content_sha256, stored_at}. Dereference via memory_deref. Semantic+ tier."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<OffloadRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_deref`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct DerefRequest {
    /// Ref from memory_offload.
    pub ref_id: String,

    /// #3171 — the principal the blob's ownership gate (SEC-4) compares
    /// against. Under the multi-tenant posture it is BOUND to the caller, so
    /// a self-asserted value can no longer read another agent's blob.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_deref`.
#[allow(dead_code)]
pub struct DerefTool;

impl McpTool for DerefTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_DEREF
    }
    fn description() -> &'static str {
        "Dereference a memory_offload ref_id (Family::Power)."
    }
    fn docs() -> &'static str {
        "QW-3 follow-up: sha256-verified lookup. Returns {ref_id, content, stored_at, sha256}. Refuses tampered rows. Semantic+ tier."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<DerefRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_offload` + `memory_deref`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn offload_parity_986() {
        let derived = derived_props_for::<OffloadRequest>();
        assert_property_set_parity("memory_offload", &derived);
        assert_descriptions_match("memory_offload", &derived);
    }

    #[test]
    fn offload_tool_metadata_986() {
        assert_eq!(OffloadTool::name(), "memory_offload");
        assert_eq!(OffloadTool::family(), "power");
    }

    #[test]
    fn deref_parity_986() {
        let derived = derived_props_for::<DerefRequest>();
        assert_property_set_parity("memory_deref", &derived);
        assert_descriptions_match("memory_deref", &derived);
    }

    #[test]
    fn deref_tool_metadata_986() {
        assert_eq!(DerefTool::name(), "memory_deref");
        assert_eq!(DerefTool::family(), "power");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage as db;
    use std::path::Path;

    fn fresh_conn() -> rusqlite::Connection {
        db::open(Path::new(":memory:")).expect("open in-memory db")
    }

    #[test]
    fn handle_offload_requires_content() {
        let conn = fresh_conn();
        let err = handle_offload(&conn, &json!({}), "ai:alice").unwrap_err();
        assert!(err.contains("content"));
    }

    #[test]
    fn handle_deref_requires_ref_id() {
        let conn = fresh_conn();
        let err = handle_deref(&conn, &json!({}), "ai:alice").unwrap_err();
        assert!(err.contains("ref_id"));
    }

    #[test]
    fn handle_deref_refuses_expired_blob_3392() {
        // #3392 (RETENTION) — TTL must be enforced on READ, not only by the
        // write-side reaper. An already-expired blob (stored_at far in the past +
        // a tiny ttl) must be REFUSED to a caller (leak-resistant NotFound), never
        // served verbatim. The ttl gate fires right after the row read, before
        // decompression, so a placeholder content_zstd is fine — we assert the
        // refusal, which precedes it.
        let conn = fresh_conn();
        conn.execute(
            "INSERT INTO offloaded_blobs
                (ref_id, namespace, content_zstd, content_sha256,
                 stored_at, ttl_seconds, agent_id, signature_b64)
             VALUES ('expired-ref', 'mcp/test', X'00', 'deadbeef', 1000, 60, 'ai:alice', '')",
            [],
        )
        .expect("seed expired blob");
        let err = handle_deref(&conn, &json!({"ref_id": "expired-ref"}), "ai:alice")
            .expect_err("#3392: an expired blob must be refused on deref");
        assert!(
            err.contains("not found"),
            "#3392: expired deref must be leak-resistant NotFound, got: {err}"
        );
        // CONTROL — a freshly offloaded (non-expired) blob is still served, so the
        // ttl gate does not over-refuse. Use the real write path (valid zstd + sha).
        let off = handle_offload(
            &conn,
            &json!({"content": "live", "namespace": "mcp/test", "ttl_seconds": 3600}),
            "ai:alice",
        )
        .expect("offload live blob");
        let live_ref = off["ref_id"].as_str().expect("ref_id").to_string();
        let ok = handle_deref(&conn, &json!({"ref_id": live_ref}), "ai:alice")
            .expect("#3392: a non-expired blob is still served");
        assert_eq!(ok["content"].as_str(), Some("live"));
    }

    #[test]
    fn issue_1690_offload_opportunistically_reaps_expired_blobs() {
        // #1690 — pure-MCP deployments have no background sweep, so
        // handle_offload must reap expired blobs on write or the table
        // grows unbounded. Seed an ALREADY-EXPIRED row directly
        // (stored_at far in the past + a tiny ttl), then a fresh offload
        // must delete it while landing the new blob.
        let conn = fresh_conn();
        conn.execute(
            "INSERT INTO offloaded_blobs
                (ref_id, namespace, content_zstd, content_sha256,
                 stored_at, ttl_seconds, agent_id, signature_b64)
             VALUES ('stale-ref', 'mcp/test', X'00', 'deadbeef', 1000, 60, 'ai:alice', '')",
            [],
        )
        .expect("seed expired blob");
        // Sanity: the expired row is present before the next offload.
        let before: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM offloaded_blobs WHERE ref_id = 'stale-ref'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(before, 1);

        let off = handle_offload(
            &conn,
            &json!({"content": "fresh blob", "namespace": "mcp/test"}),
            "ai:alice",
        )
        .expect("offload");
        let new_ref = off["ref_id"].as_str().expect("ref_id").to_string();

        // The expired blob was reaped by the opportunistic sweep …
        let stale_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM offloaded_blobs WHERE ref_id = 'stale-ref'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            stale_left, 0,
            "#1690: expired blob must be reaped on offload write"
        );
        // … and the new blob landed and is still deref-able.
        let back = handle_deref(&conn, &json!({"ref_id": new_ref}), "ai:alice").expect("deref");
        assert_eq!(back["content"].as_str(), Some("fresh blob"));
    }

    #[test]
    fn handle_offload_then_deref_round_trip() {
        let conn = fresh_conn();
        let off = handle_offload(
            &conn,
            &json!({"content": "hello mcp", "namespace": "mcp/test"}),
            "ai:alice",
        )
        .expect("offload");
        let ref_id = off["ref_id"].as_str().expect("ref_id").to_string();
        let back = handle_deref(&conn, &json!({"ref_id": ref_id}), "ai:alice").expect("deref");
        assert_eq!(back["content"].as_str(), Some("hello mcp"));
    }

    /// SEC-4 (Cluster D, issue #767) — MCP-level IDOR pin: bob cannot
    /// deref a blob alice offloaded; the error must look like a
    /// not-found rather than a permission error so probing cannot
    /// enumerate ref_ids by message differentiation.
    #[test]
    fn handle_deref_refuses_cross_agent_caller_mcp_layer() {
        let conn = fresh_conn();
        let off = handle_offload(
            &conn,
            &json!({"content": "alice secret", "namespace": "mcp/test"}),
            "ai:alice",
        )
        .expect("offload");
        let ref_id = off["ref_id"].as_str().expect("ref_id").to_string();
        let err = handle_deref(&conn, &json!({"ref_id": ref_id}), "ai:bob")
            .expect_err("cross-agent deref must reject");
        assert!(
            err.contains("not found"),
            "leak-resistant deref error must look like not-found, got: {err}"
        );
    }

    #[test]
    fn handle_offload_defaults_namespace_when_omitted() {
        let conn = fresh_conn();
        let resp = handle_offload(&conn, &json!({"content": "x"}), "ai:alice").expect("ok");
        assert_eq!(resp["namespace"].as_str(), Some("auto"));
    }

    #[test]
    fn handle_offload_passes_through_ttl() {
        let conn = fresh_conn();
        let resp = handle_offload(
            &conn,
            &json!({"content": "ttl-payload", "ttl_seconds": crate::SECS_PER_HOUR}),
            "ai:alice",
        )
        .expect("ok");
        let ref_id = resp["ref_id"].as_str().unwrap();
        let ttl: Option<i64> = conn
            .query_row(
                "SELECT ttl_seconds FROM offloaded_blobs WHERE ref_id = ?1",
                rusqlite::params![ref_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ttl, Some(crate::SECS_PER_HOUR));
    }

    /// #3171 — `ttl_seconds` is declared `integer` (i64) but was read via
    /// `as_u64`, so a schema-valid NEGATIVE read as ABSENT and the blob
    /// silently took the CONFIGURED DEFAULT retention instead of the
    /// caller's intent (retention-integrity gap: data kept alive longer
    /// than asked, with a success response). Refuse the negative.
    #[test]
    fn offload_refuses_negative_ttl_seconds_3171() {
        let conn = fresh_conn();
        for bad in [
            json!({"content": "c", "ttl_seconds": -1}),
            json!({"content": "c", "ttl_seconds": "60"}),
            json!({"content": "c", "ttl_seconds": 1.5}),
        ] {
            let e = handle_offload(&conn, &bad, "ai:alice").expect_err("refused");
            assert_eq!(e, "ttl_seconds must be a non-negative integer", "{bad}");
        }
        // CONTROL: an absent ttl still takes the default, and 0 is honoured.
        handle_offload(&conn, &json!({"content": "c1"}), "ai:alice").expect("absent ok");
        handle_offload(
            &conn,
            &json!({"content": "c2", "ttl_seconds": 0}),
            "ai:alice",
        )
        .expect("zero ok");
    }
}
