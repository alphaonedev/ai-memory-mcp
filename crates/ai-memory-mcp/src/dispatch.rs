// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Top-level JSON-RPC 2.0 request router (`handle_request`) and panic-isolation boundary.

#![allow(clippy::too_many_lines)]

use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde_json::{Value, json};

use crate::config::{ResolvedModels, TierConfig};
use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::llm::OllamaClient;
use crate::models::field_names;
use crate::reranker::BatchedReranker;
use crate::toon::WireFormat;

use super::atomise;
use super::audit_bridge::{audit_emit_for_mcp_dispatch, observe_capture_nag};
use super::dispatch_v110::{
    lookup_v110_surface_dispatch, v110_surface_is_read_only, v110_surface_profile_allows,
};
use super::dispatch_wrappers::{ToolDispatchCtx, lookup_dispatch};
use super::ingest_multistep;
use super::jsonrpc;
use super::protocol::{
    RpcRequest, RpcResponse, err_response, mcp_wire_format, ok_response, prompt_content,
    prompt_definitions,
};
use super::read_only_tools::mcp_tool_is_read_only;
use super::registry_wire::tool_definitions_for_profile;
use super::server_identity;

/// Set after the first `initialize` protocolVersion downgrade diagnostic is
/// written, so the advisory stderr line is emitted once per process (#6157).
pub(super) static DOWNGRADE_DIAGNOSTIC_EMITTED: AtomicBool = AtomicBool::new(false);

/// Run one synchronous MCP tool behind an unwind boundary so a handler panic
/// becomes a per-request error instead of terminating the shared stdio server.
pub(super) fn dispatch_with_panic_isolation<F>(
    tool_name: &str,
    dispatch: F,
) -> Result<Value, String>
where
    F: FnOnce() -> Result<Value, String>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(dispatch)) {
        Ok(result) => result,
        Err(_) => {
            tracing::error!(
                tool = tool_name,
                "MCP tool panic isolated at dispatch boundary"
            );
            Err(format!(
                "tool '{tool_name}' panicked; the request was isolated"
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
pub(super) fn handle_request(
    conn: &rusqlite::Connection,
    db_path: &Path,
    req: &RpcRequest,
    embedder: Option<&dyn Embed>,
    llm: Option<&OllamaClient>,
    reranker: Option<&BatchedReranker>,
    tier_config: &TierConfig,
    // v0.7.x (issue #1168) — operator-resolved models triple. See
    // `ToolDispatchCtx::resolved_models` for rationale. Threaded from
    // `run_mcp_server` (and tests) through to
    // `dispatch_memory_capabilities`.
    resolved_models: &ResolvedModels,
    vector_index: Option<&dyn VectorSearchIndex>,
    resolved_ttl: &crate::config::ResolvedTtl,
    resolved_scoring: &crate::config::ResolvedScoring,
    archive_on_gc: bool,
    autonomous_hooks: bool,
    mcp_client: Option<&str>,
    profile: &crate::profile::Profile,
    mcp_config: Option<&crate::config::McpConfig>,
    // v0.7 Track H — H2 outbound link signing. When `Some`, every
    // `memory_link` call signs the link with this keypair. When `None`
    // (operator hasn't generated one), links go in unsigned, preserving
    // v0.6.4 behaviour.
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    // v0.7 Track B (B4) — harness detected from `clientInfo.name` at
    // MCP `initialize` handshake time. Threaded into the
    // capabilities-v3 dispatch so the response can carry
    // `your_harness_supports_deferred_registration` (presence + value
    // both signal). `None` when no `initialize` has been observed yet
    // — the field is omitted from the wire on that fall-through.
    harness: Option<&crate::harness::Harness>,
    // v0.7.0 (#318) — when `Some`, all MCP write tools forward to the
    // local HTTP daemon at this base URL so its federation fanout
    // coordinator runs. `None` keeps the legacy direct-SQLite path
    // (single-node MCP deployments without a sibling `serve` daemon).
    federation_forward_url: Option<&str>,
    // v0.7.0 (issue #518) — `[agents.defaults.recall_scope]`
    // resolved from the running daemon's `AppConfig`. `Some` enables
    // `session_default=true` callers to splice these defaults into
    // their `memory_recall` request before the storage call. `None`
    // (single-tenant default) preserves v0.6.x recall semantics.
    recall_scope: Option<&crate::config::RecallScope>,
    // v0.7.0 WT-1-C — `memory_atomise` MCP tool handler bundle. `Some`
    // when an LLM is wired (smart/autonomous tier); `None` collapses
    // the dispatch path to a tier-locked advisory envelope.
    atomise_handler: Option<&atomise::AtomiseToolHandler>,
    // v1.0.0 #2986 — producer handle for the bounded single-consumer
    // auto-atomise worker. `None` in test scaffolds.
    atomise_queue: Option<&crate::background::atomise_worker::AtomiseQueue>,
    // v0.7.0 Form 3 (issue #756) — `memory_ingest_multistep` handler
    // bundle. `Some` when an LLM is wired; `None` collapses to the
    // tier-locked advisory.
    ingest_multistep_handler: Option<&ingest_multistep::IngestMultistepHandler>,
    // v0.7.0 #1389 / #1398 L1 — capture-nag watcher singleton, owned by
    // `run_mcp_server` for the lifetime of the stdio session. `Some`
    // wires the dispatch loop to observe non-capture tool-call streaks
    // and emit `capture_lag` WARN + signed events past the configured
    // threshold; `None` disables the layer (tests that don't exercise
    // L1, and any future transport that opts out).
    nag_watcher: Option<&crate::recover::nag::CaptureNagWatcher>,
    // Per-session key for the nag watcher's `(agent_id, session_id)`
    // counter. In the stdio path this is a process-lifetime id minted
    // once in `run_mcp_server`.
    nag_session_id: &str,
) -> RpcResponse {
    let id = req.id.clone().unwrap_or(Value::Null);

    // Validate JSON-RPC 2.0 version
    if req.jsonrpc != jsonrpc::VERSION {
        return err_response(
            id,
            jsonrpc::INVALID_REQUEST,
            format!(
                "invalid JSON-RPC version (must be \"{}\")",
                jsonrpc::VERSION
            ),
        );
    }

    match req.method.as_str() {
        jsonrpc::METHOD_INITIALIZE => {
            // v0.7.x (#1154) — daemon serverInfo Ed25519 signing.
            // Closes NSA CSI MCP Security concern (j) Tool invocation
            // path confusion at the substrate boundary. When the
            // daemon has an Ed25519 keypair on disk (loaded by
            // `crate::governance::audit::load_daemon_signing_key`
            // at startup and threaded as `active_keypair`), the
            // `serverInfo` block carries a signed `ai_memory_identity`
            // sub-block clients can pin via Trust On First Use. When
            // no keypair is present, the sub-block is OMITTED — same
            // wire shape as v0.7.0, preserving the "continuing
            // unsigned" posture documented at `src/main.rs:96-98`.
            // Per MCP / JSON-RPC convention, clients ignore unknown
            // response fields, so this is zero-risk on wire compat.
            let mut server_info = json!({
                "name": "ai-memory",
                "version": crate::PKG_VERSION,
            });
            let now_rfc3339 = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            if let Ok(Some(identity_block)) =
                server_identity::build_signed_identity(active_keypair, &now_rfc3339)
                && let Some(obj) = server_info.as_object_mut()
            {
                obj.insert("ai_memory_identity".to_string(), identity_block);
            }
            // #1868 (B7-STREAM) — the advertised capabilities are `tools` +
            // `prompts` ONLY: NO progress/streaming capability. MCP tool
            // responses are single-terminal here — the stdio loop dispatches
            // `handle_request` inline and writes exactly ONE response per
            // request (stdout is response-only; diagnostics go to stderr; the
            // one-in-one-out model is pinned by `issue_965_audit_serial_dispatch_*`).
            // Incremental `notifications/progress` streaming is FEASIBLE on this
            // inline single-threaded loop (progress writes serialize for free —
            // it is NOT blocked by any sync↔async transport re-architecture), but
            // is DEFERRED to v1.x (#2076): shipping the first-ever unsolicited
            // server→stdout frame + the emit contract at a GA compat freeze,
            // with zero in-tree consumer and a T1 ripple through `handle_request`,
            // is premature. Pinned by `initialize_advertises_no_streaming_capability_1868`.
            // #6157 — negotiate `protocolVersion` against
            // `SUPPORTED_PROTOCOL_REVISIONS` (echo a supported request,
            // otherwise downgrade to the newest supported revision and say
            // so on stderr; stdout stays response-only).
            let (protocol_revision, downgraded) = jsonrpc::negotiate_protocol_revision(&req.params);
            if downgraded && !DOWNGRADE_DIAGNOSTIC_EMITTED.swap(true, Ordering::Relaxed) {
                // Once per process: the diagnostic is advisory, and a host
                // that never drains stderr would otherwise fill the pipe and
                // stall this single-threaded loop (#6157 S3; CONCURRENCY-06,
                // an independent flag so Relaxed suffices). A closed or
                // broken stderr must not panic the stdio loop (`eprintln!`
                // panics on a write error); the response still goes out
                // (ERRORS-19).
                let _ = writeln!(
                    io::stderr(),
                    "{}",
                    jsonrpc::protocol_downgrade_diagnostic(&req.params, protocol_revision)
                );
            }
            ok_response(
                id,
                json!({
                    (jsonrpc::PROTOCOL_VERSION_FIELD): protocol_revision,
                    (field_names::CAPABILITIES): { "tools": {}, "prompts": {} },
                    "serverInfo": server_info,
                }),
            )
        }
        jsonrpc::METHOD_NOTIFICATIONS_INITIALIZED | jsonrpc::METHOD_PING => {
            ok_response(id, json!({}))
        }
        jsonrpc::METHOD_TOOLS_LIST => ok_response(id, tool_definitions_for_profile(profile)),
        jsonrpc::METHOD_PROMPTS_LIST => ok_response(id, prompt_definitions()),
        jsonrpc::METHOD_PROMPTS_GET => {
            let prompt_name = match req.params["name"].as_str() {
                Some(name) if !name.is_empty() => name,
                _ => {
                    return err_response(
                        id,
                        jsonrpc::INVALID_PARAMS,
                        "missing or empty prompt name".into(),
                    );
                }
            };
            match prompt_content(prompt_name, &req.params) {
                Ok(val) => ok_response(id, val),
                Err(e) => err_response(id, jsonrpc::INVALID_PARAMS, e),
            }
        }
        jsonrpc::METHOD_TOOLS_CALL => {
            let tool_name = match req.params["name"].as_str() {
                Some(name) if !name.is_empty() => name,
                _ => {
                    return err_response(
                        id,
                        jsonrpc::INVALID_PARAMS,
                        "missing or empty tool name".into(),
                    );
                }
            };

            // v0.6.4-002 (RFC S28) — reject calls to tools that are not
            // loaded under the active profile. The error message names
            // the profile that would load the tool, so a confused agent
            // can self-correct via `--profile <hint>` or use
            // `memory_capabilities --include-schema family=<f>` to opt in
            // at runtime (Track C, v0.6.4-006).
            //
            // #1254 (MED, 2026-05-25) — the helpful "tool exists in
            // family X, use --profile Y to load it" hint leaks the
            // higher-profile tool name + family membership to a
            // lower-profile client. Multi-tenant operators MUST be able
            // to opt out so a probing client sees a uniform
            // "unknown tool" response regardless of whether the name
            // exists in another family. The escape hatch is the
            // `profile_hint_in_errors` McpConfig field (default
            // `false`); operators flip it on for single-tenant dev
            // posture where every caller sees the full surface anyway.
            if !profile.loads(tool_name) && !v110_surface_profile_allows(profile, tool_name) {
                let hint_enabled = mcp_config.is_some_and(|c| c.profile_hint_in_errors);
                let hint = if hint_enabled {
                    let owning_family = crate::profile::Family::for_tool(tool_name);
                    match owning_family {
                        Some(f) => format!(
                            "tool '{tool_name}' is in family '{}' which is not loaded under \
                             the active profile. Restart with `--profile <name>` or \
                             `--profile core,{}` to load it, or call `memory_capabilities \
                             --include-schema family={}` to expand at runtime.",
                            f.name(),
                            f.name(),
                            f.name()
                        ),
                        None => format!(
                            "tool '{tool_name}' is not registered in this build. Call \
                             `memory_capabilities` to see available tools."
                        ),
                    }
                } else {
                    // Default (production-secure): uniform error
                    // regardless of whether the tool exists in another
                    // family. Pairs with a debug-level tracing line so
                    // operators with `RUST_LOG=ai_memory::mcp=debug`
                    // can still see the precise refusal cause.
                    tracing::debug!(
                        target: "ai_memory::mcp",
                        tool = tool_name,
                        owning_family = ?crate::profile::Family::for_tool(tool_name).map(crate::profile::Family::name),
                        "tools/call refused: tool not loaded under active profile (\
                         #1254 — set mcp.profile_hint_in_errors=true to surface family hint)",
                    );
                    format!("unknown tool: {tool_name}")
                };
                return err_response(id, jsonrpc::METHOD_NOT_FOUND, hint);
            }

            // Pillar 3 / Stream E — emit a structured tracing span around
            // every MCP tool dispatch so production observability can
            // attribute latency per tool. The span carries the tool name
            // and JSON-RPC id; outcome and elapsed wall time are emitted
            // as a child event after dispatch returns.
            let span = tracing::info_span!(
                "mcp_tool_call",
                tool = tool_name,
                rpc_id = ?id,
            );
            let _enter = span.enter();
            let started = Instant::now();

            // #3204 item 4 — a PRESENT but non-object `arguments` is a
            // protocol violation, not "no arguments". Coercing it to `{}`
            // meant `{"arguments": "namespace=acme"}` (or an array, or a
            // number) silently ran the tool with EVERY argument absent: a
            // destructive tool then took its unscoped defaults, and a
            // schema-required field took whatever fallback its handler had.
            // MCP 2025-03-26 puts malformed request STRUCTURE in the
            // envelope-level error channel, so refuse with -32602. An ABSENT
            // `arguments` still means "no arguments" (the documented default
            // for tools whose fields are all optional).
            let empty_obj = json!({});
            let arguments = match &req.params["arguments"] {
                v if v.is_object() => v,
                Value::Null => &empty_obj,
                other => {
                    return err_response(
                        id,
                        jsonrpc::INVALID_PARAMS,
                        format!(
                            "tools/call `arguments` must be a JSON object, got {}",
                            match other {
                                Value::Array(_) => "an array",
                                Value::String(_) => "a string",
                                Value::Bool(_) => "a boolean",
                                _ => "a number",
                            }
                        ),
                    );
                }
            };

            // v0.7.0 #1389 / #1398 L1 — observe this call against the
            // capture-nag watcher BEFORE dispatch. Emits a `capture_lag`
            // WARN + signed event when the agent crosses the
            // consecutive-non-capture-tool-call threshold. Strictly
            // observation-only: the returned action does not gate or
            // alter the dispatch below.
            observe_capture_nag(nag_watcher, nag_session_id, tool_name, mcp_client);

            // v1.0.0 #3549 — THE caller-authority chokepoint: resolve ONCE,
            // before the table lookup; an unusable configured identity refuses
            // every tool call with a protocol-level `-32603` (see
            // `crate::identity::authority`).
            let authority = match crate::identity::authority::Authority::resolve_mcp(mcp_client) {
                Ok(authority) => authority,
                Err(e) => {
                    tracing::error!(
                        target: "ai_memory::authz",
                        tool = tool_name,
                        error = %e,
                        "#3549: tools/call refused — caller authority unresolvable"
                    );
                    return err_response(id, jsonrpc::INTERNAL_ERROR, e.to_string());
                }
            };
            // #867 — registry-driven dispatch. The legacy per-tool match
            // is gone; every tool now resolves through
            // [`TOOL_DISPATCH_TABLE`] which keys on `tool_name` and
            // returns a `DispatchFn` that un-bundles the
            // `ToolDispatchCtx` back into the underlying handler's
            // positional arguments. New tools register via
            // `register_mcp_tool!` next to their module instead of
            // editing this central dispatcher.
            let ctx = ToolDispatchCtx {
                conn,
                db_path,
                arguments,
                embedder,
                llm,
                reranker,
                tier_config,
                resolved_models,
                vector_index,
                resolved_ttl,
                resolved_scoring,
                archive_on_gc,
                autonomous_hooks,
                mcp_client,
                profile,
                mcp_config,
                active_keypair,
                harness,
                federation_forward_url,
                recall_scope,
                atomise_handler,
                atomise_queue,
                ingest_multistep_handler,
                authority: &authority,
            };
            // Wave-2 B6 + #10830 (`SEC-P1-5`) — MCP dispatch-layer record-stop
            // fence (defense-in-depth). Mutating tools are fenced whenever
            // record-stop is engaged; read-only tools stay live under normal
            // record-stop (`freeze_reads == false`) and fail closed when
            // `freeze_reads == true`.
            if mcp_tool_is_read_only(tool_name) || v110_surface_is_read_only(tool_name) {
                if let Err(e) = crate::storage::record_stop::gate_read_conn(conn) {
                    tracing::warn!(code = e.code(), detail = %e, "record-stop read-freeze gate refused an MCP read tool call");
                    return err_response(
                        id,
                        jsonrpc::INTERNAL_ERROR,
                        crate::storage::record_stop::caller_message(&e),
                    );
                }
            } else if let Err(e) = crate::storage::record_stop::gate_storage_conn(conn) {
                // #4400: the caller gets our own text only; the error's
                // foreign detail goes to the log.
                tracing::warn!(code = e.code(), detail = %e, "record-stop gate refused an MCP tool call");
                return err_response(
                    id,
                    jsonrpc::INTERNAL_ERROR,
                    crate::storage::record_stop::caller_message(&e),
                );
            }
            let Some(dispatch) =
                lookup_dispatch(tool_name).or_else(|| lookup_v110_surface_dispatch(tool_name))
            else {
                // Ultrareview #349: unknown tool is a JSON-RPC 2.0
                // "method not found" condition — return -32601, not
                // an ok_response with `isError: true`. Clients that
                // switch on error code can then misroute / retry
                // correctly. We surface the tool name in `data` so
                // clients can log it without parsing the message.
                return err_response(
                    id,
                    jsonrpc::METHOD_NOT_FOUND,
                    format!("unknown tool: {tool_name}"),
                );
            };
            // #3803 — the rendering `format` of the four TOON tools is an
            // enum, parsed at the boundary BEFORE the handler runs (a
            // recall writes the observation ledger; refusing after it ran
            // would charge the caller for a call it did not get). An
            // unrecognised value is a typed refusal carrying the SAME
            // sentence the HTTP surface returns as 400 — never a silent
            // fall-through to pretty JSON.
            let wire_format = match mcp_wire_format(tool_name, arguments) {
                Ok(format) => format,
                Err(message) => {
                    return ok_response(
                        id,
                        json!({
                            "content": [{"type": "text", "text": message}],
                            "isError": true
                        }),
                    );
                }
            };
            // #3384 — a panic in one synchronous handler must not unwind the
            // task that owns the shared stdio session. Transactions and locks
            // still unwind normally inside this boundary; the caller receives
            // an ordinary tool error and subsequent requests remain live.
            let result = dispatch_with_panic_isolation(tool_name, || dispatch(&ctx));

            // Outcome + elapsed reported under the `mcp_tool_call` span so
            // exporters can chart per-tool p95/p99 against PERFORMANCE.md
            // budgets without needing per-handler instrumentation.
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match &result {
                Ok(_) => tracing::info!(elapsed_ms, "ok"),
                Err(err) => tracing::warn!(elapsed_ms, error = %err, "err"),
            }

            // PR-5 (issue #487): MCP-dispatch-level audit emission for
            // mutation/recall tools that the per-handler instrumentation
            // doesn't already cover. `memory_store` and `memory_delete`
            // each emit their own canonical event from inside the
            // handler so we skip them here to avoid double-counting.
            audit_emit_for_mcp_dispatch(tool_name, arguments, &result, mcp_client);

            match result {
                Ok(val) => {
                    // Render in the format parsed at the boundary above;
                    // tools outside the rendering set always ship JSON.
                    use super::tool_schema::tool_names as tn;
                    let text = match wire_format {
                        Some(WireFormat::Toon) if tool_name == tn::MEMORY_SEARCH => {
                            crate::toon::search_to_toon_for(&val, false, authority.read_caller())
                        }
                        Some(WireFormat::ToonCompact) if tool_name == tn::MEMORY_SEARCH => {
                            crate::toon::search_to_toon_for(&val, true, authority.read_caller())
                        }
                        Some(WireFormat::Toon) => {
                            crate::toon::memories_to_toon_for(&val, false, authority.read_caller())
                        }
                        Some(WireFormat::ToonCompact) => {
                            crate::toon::memories_to_toon_for(&val, true, authority.read_caller())
                        }
                        Some(WireFormat::Json) | None => {
                            serde_json::to_string_pretty(&val).unwrap_or_default()
                        }
                    };
                    ok_response(
                        id,
                        json!({
                            "content": [{
                                "type": "text",
                                "text": text
                            }]
                        }),
                    )
                }
                // B4 (R2-LOW) — MCP-spec error envelope.
                //
                // Per MCP 2025-03-26 §"Tool result", handler-level errors
                // are returned to the client as a successful JSON-RPC
                // `result` carrying `isError: true` and a `content`
                // array of text blocks — NOT as a JSON-RPC `error`
                // object (`code` / `message` / `data`). The JSON-RPC
                // error channel is reserved for protocol-layer
                // failures (parse error, method-not-found,
                // invalid-params at the framing layer) so tool
                // semantics ride a uniform wire shape regardless of
                // which tool ran.
                //
                // This means the typed `MemoryError` variants in
                // `crate::errors` necessarily collapse to a plain
                // string here. The richer typing surfaces through the
                // HTTP transport (which DOES preserve error code +
                // structured `data` per `errors::ApiError`); MCP
                // clients that want the typed shape should use
                // `memory_capabilities` to discover the HTTP endpoint
                // and call it directly.
                //
                // This collapse is intentional and load-bearing for
                // MCP-spec compliance — do not "fix" it by routing
                // handler errors to `err_response`.
                Err(e) => ok_response(
                    id,
                    json!({
                        "content": [{"type": "text", "text": e}],
                        "isError": true
                    }),
                ),
            }
        }
        _ => err_response(
            id,
            jsonrpc::METHOD_NOT_FOUND,
            format!("method not found: {}", req.method),
        ),
    }
}

#[cfg(test)]
mod trust_kernel_registry_bijection_10874 {
    use std::collections::BTreeSet;

    use ai_memory_core::profile::{ALWAYS_ON_TOOLS, Family, Profile};
    use ai_memory_core::trust_kernel::global_posture_and_tools::PROFILE_MASK_FULL;

    use super::super::registry_wire::tool_definitions;
    use super::tool_definitions_for_profile;

    #[test]
    fn live_mcp_registry_full_profile_bijects_with_trust_kernel_8_families() {
        let full = Profile::full();
        assert_eq!(full.family_bitmask(), PROFILE_MASK_FULL);

        // Compare UNFILTERED live registry (`tool_definitions()`) against
        // `tool_definitions_for_profile(&Profile::full())` AND the exact
        // Trust Kernel 8-family union (`BTreeSet` bijection, zero duplicates,
        // zero orphan tools silently dropped by `retain`).
        let raw_defs = tool_definitions();
        let raw_tools = raw_defs["tools"]
            .as_array()
            .expect("tool_definitions() must return a JSON object with a tools array");
        let full_defs = tool_definitions_for_profile(&full);
        let full_tools = full_defs["tools"]
            .as_array()
            .expect("tool_definitions_for_profile must return a JSON object with a tools array");

        let mut raw_names: BTreeSet<&str> = BTreeSet::new();
        for def in raw_tools {
            let name = def["name"]
                .as_str()
                .expect("every live MCP tool definition must carry a string name");
            assert!(
                raw_names.insert(name),
                "duplicate live MCP tool name {name:?} in unfiltered registry"
            );
            assert!(
                ALWAYS_ON_TOOLS.contains(&name) || Family::for_tool(name).is_some(),
                "unfiltered live MCP tool {name:?} is orphaned outside Trust Kernel 8-family partition"
            );
        }

        let mut full_names: BTreeSet<&str> = BTreeSet::new();
        for def in full_tools {
            let name = def["name"]
                .as_str()
                .expect("every full-profile MCP tool definition must carry a string name");
            assert!(
                full_names.insert(name),
                "duplicate live MCP tool name {name:?} in Profile::full()"
            );
        }

        let mut expected_names: BTreeSet<&str> = BTreeSet::new();
        for fam in [
            Family::Core,
            Family::Lifecycle,
            Family::Graph,
            Family::Governance,
            Family::Power,
            Family::Meta,
            Family::Archive,
            Family::Other,
        ] {
            for &t in fam.tool_names() {
                expected_names.insert(t);
            }
        }
        assert_eq!(
            raw_names, expected_names,
            "unfiltered live MCP registry must biject 1:1 with the Trust Kernel 8-family partition"
        );
        assert_eq!(
            full_names, expected_names,
            "Profile::full() must expose the exact unfiltered MCP registry with zero dropped orphans"
        );
        assert_eq!(full_names.len(), full.expected_tool_count());
    }
}
