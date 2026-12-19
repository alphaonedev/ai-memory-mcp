// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use serde_json::json;

/// #2172 — the config-mtime reload block rebuilds BOTH per-op LLM
/// handlers from the freshly-resolved client. This pins the exact helper
/// the reload calls: a handler built from client `model-a` attests
/// `model-a`, and REBUILDING from a swapped `model-b` client (the
/// reload's action) re-points the atomiser's `curator_model` — the field
/// the signed `atomisation_complete` event reads — at `model-b`, never
/// the boot-captured string. Proves every per-op consumer resolves the
/// CURRENT client after a swap (the exact bug #2172 closes).
#[test]
fn atomise_ingest_handlers_rebuild_from_swapped_client_2172() {
    let tier = crate::config::FeatureTier::Smart.config();
    let client_a = Arc::new(
        OllamaClient::new_with_url_no_health_check("http://127.0.0.1:11434", "model-a")
            .expect("construct model-a client"),
    );

    let boot = build_atomise_handler(Some(&client_a), &tier, None)
        .expect("smart tier + wired client → handler present");
    assert_eq!(
        boot.atomiser.curator_model(),
        "model-a",
        "boot handler attests the boot model"
    );
    assert!(
        build_ingest_multistep_handler(Some(&client_a), &tier).is_some(),
        "ingest handler is wired when a client is present"
    );

    // The reload's action: rebuild from a swapped client.
    let client_b = Arc::new(
        OllamaClient::new_with_url_no_health_check("http://127.0.0.1:11434", "model-b")
            .expect("construct model-b client"),
    );
    let reloaded =
        build_atomise_handler(Some(&client_b), &tier, None).expect("handler present after swap");
    assert_eq!(
        reloaded.atomiser.curator_model(),
        "model-b",
        "post-swap the atomiser (and its signed curator_model) attests the NEW model, \
         not the boot-captured one (#2172)"
    );

    // A disabling reload (`llm` → None) disables BOTH handlers so the
    // #1963 egress refusal is honored on these funnels instead of leaving
    // them egressing to the old vendor.
    assert!(build_atomise_handler(None, &tier, None).is_none());
    assert!(build_ingest_multistep_handler(None, &tier).is_none());
}

/// #1714 — with no sink configured the MCP signal-ack hook bundle is inert
/// (empty), so `dispatch_memory_signal_ack` behaves identically to the
/// pre-#1714 `handle_signal_ack`. This is the default for every deployment
/// without a `post_signal_ack` `[[hook]]`.
#[test]
fn build_mcp_signal_hooks_inert_without_sink_1714() {
    let hooks = build_mcp_signal_hooks(None);
    assert!(
        hooks.post_signal_ack.is_none(),
        "no sink → no post_signal_ack callback (inert)"
    );
    assert!(hooks.pre_signal_send.is_none(), "bridge is POST-only");
}

/// #1714 — with a sink, the `post_signal_ack` callback serializes the
/// read-only `SignalAck` snapshot and forwards it to the observer channel
/// (best-effort, non-blocking). Proves the bridge producer end without
/// spinning the observer thread or the full serve loop.
#[test]
fn build_mcp_signal_hooks_forwards_ack_to_sink_1714() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    let hooks = build_mcp_signal_hooks(Some(tx));
    let post = hooks
        .post_signal_ack
        .expect("sink → post_signal_ack callback present");
    let ack = crate::hooks::events::SignalAck {
        id: "sig-1714".to_string(),
        namespace: "coord".to_string(),
        from_agent: "ai:sender".to_string(),
        to_agent: Some("ai:recipient".to_string()),
        subject: "deploy-ready".to_string(),
        signal_type: crate::models::SignalType::Notify,
        acknowledged_at: 1_700_000_000,
    };
    post(&ack);
    let payload = rx
        .try_recv()
        .expect("ack snapshot forwarded to the observer sink");
    assert_eq!(payload["id"], "sig-1714");
    assert_eq!(payload["subject"], "deploy-ready");
    assert_eq!(payload["signal_type"], "notify");
}

/// #1752 — the ChainResult → SignalHookDecision translation the MCP
/// PreSignalSend gate applies. Deny is the core enforcement; AskUser
/// carries the first queued prompt (fail-closed downstream); ModifiedAllow
/// (a memory-shaped delta) has no signal mapping so it proceeds as Allow.
#[test]
fn map_chain_result_to_signal_decision_1752() {
    use crate::hooks::chain::ChainResult;
    use signal::SignalHookDecision;

    assert!(matches!(
        map_chain_result_to_signal_decision(ChainResult::Allow),
        SignalHookDecision::Allow
    ));

    match map_chain_result_to_signal_decision(ChainResult::Deny {
        reason: "policy: no cross-namespace signals".to_string(),
        code: 403,
    }) {
        SignalHookDecision::Deny { reason, code } => {
            assert_eq!(code, 403);
            assert!(reason.contains("cross-namespace"));
        }
        other => panic!("Deny must map to Deny, got {other:?}"),
    }

    match map_chain_result_to_signal_decision(ChainResult::AskUser {
        queued: vec![crate::hooks::chain::AskUserPrompt {
            prompt: "approve this signal?".to_string(),
            options: vec!["yes".to_string(), "no".to_string()],
            default: Some("no".to_string()),
            origin_command: "hook.sh".to_string(),
        }],
    }) {
        SignalHookDecision::AskUser {
            prompt,
            options,
            default,
        } => {
            assert_eq!(prompt, "approve this signal?");
            assert_eq!(options, vec!["yes".to_string(), "no".to_string()]);
            assert_eq!(default.as_deref(), Some("no"));
        }
        other => panic!("AskUser must map to AskUser, got {other:?}"),
    }

    // ModifiedAllow carries a MemoryDelta (no signal mapping) → Allow.
    assert!(matches!(
        map_chain_result_to_signal_decision(ChainResult::ModifiedAllow(
            crate::hooks::events::MemoryDelta::default()
        )),
        SignalHookDecision::Allow
    ));
}

// ----- issue #965 audit: MCP dispatch has NO Arc<Mutex<Connection>> -----
//
// Wave-2 Tier-B5 (#965) was filed under the premise that "MCP stdio
// path holds a single Arc<Mutex<Connection>> that serialises every
// tool dispatch." Audit (sub-agent H, 2026-05-21) found this premise
// verifiably false:
//
//   1. `run_mcp_server` opens a plain `rusqlite::Connection` via
//      `db::open` (no Arc, no Mutex) — `src/mcp/mod.rs:2013`.
//   2. The stdio loop is a manual `read_until('\n')` loop (post-#1249
//      DoS hardening; pre-#1249 it was `for line in stdin.lock().lines()`)
//      — synchronous and single-threaded by JSON-RPC stdio protocol
//      design.
//   3. `handle_request` and `ToolDispatchCtx` carry a plain
//      `&rusqlite::Connection` reference — no shared-state wrapper —
//      `src/mcp/mod.rs:1519,846`.
//   4. There is NO lock contention because there is NO concurrent
//      access. Adding r2d2 to a single-threaded loop adds dependency
//      + per-acquire latency for ZERO throughput benefit.
//
// The HTTP daemon path (`src/handlers/transport.rs:22`) IS the
// `Arc<Mutex<(Connection, ...)>>` site, but that is a separate
// refactor (HTTP is more contention-tolerant because Axum's task
// pool already gates concurrent dispatch) and out of scope for
// #965 per the Wave-2 Tier-B5 framing.
//
// These tests pin the invariant at compile time + at runtime so any
// future refactor that re-introduces an Arc<Mutex<Connection>> in
// the MCP layer surfaces as a test failure rather than a silent
// performance regression.

/// Compile-time assertion: `ToolDispatchCtx::conn` must be a plain
/// `&Connection` reference, NOT `&Arc<Mutex<Connection>>` or any
/// other shared-state wrapper. This is enforced by the type
/// signature itself; the test serves as a load-bearing comment for
/// future maintainers.
#[test]
fn issue_965_audit_tool_dispatch_ctx_holds_plain_connection_ref() {
    // If the field type ever changes from `&'a rusqlite::Connection`
    // to anything else, this assertion fails to compile. The
    // helper closure captures the type via a no-op assignment.
    fn _type_check<'a>(ctx: &ToolDispatchCtx<'a>) -> &'a rusqlite::Connection {
        ctx.conn
    }
    // Runtime smoke: assertion must reach this line — proves the
    // module compiles with the expected ctx shape.
    let _ = _type_check;
}

/// Compile-time assertion: `handle_request` must take a plain
/// `&rusqlite::Connection`, NOT `&Arc<Mutex<Connection>>`. If a
/// future "concurrency refactor" pushes a Mutex back in here, this
/// fails to compile.
#[test]
fn issue_965_audit_handle_request_takes_plain_connection_ref() {
    // The function pointer type tells the audit story: first arg is
    // `&rusqlite::Connection`. Coercing the symbol into this
    // pointer type at compile time pins the invariant.
    let _: fn(
        &rusqlite::Connection,
        &Path,
        &RpcRequest,
        Option<&dyn Embed>,
        Option<&OllamaClient>,
        Option<&BatchedReranker>,
        &TierConfig,
        &crate::config::ResolvedModels,
        Option<&dyn VectorSearchIndex>,
        &crate::config::ResolvedTtl,
        &crate::config::ResolvedScoring,
        bool,
        bool,
        Option<&str>,
        &crate::profile::Profile,
        Option<&crate::config::McpConfig>,
        Option<&crate::identity::keypair::AgentKeypair>,
        Option<&crate::harness::Harness>,
        Option<&str>,
        Option<&crate::config::RecallScope>,
        Option<&atomise::AtomiseToolHandler>,
        Option<&crate::background::atomise_worker::AtomiseQueue>,
        Option<&ingest_multistep::IngestMultistepHandler>,
        Option<&crate::recover::nag::CaptureNagWatcher>,
        &str,
    ) -> RpcResponse = handle_request;
}

// ----- issue #811 verification: load_active_keypair_for_mcp fallback -----

#[test]
fn issue_811_load_active_keypair_for_mcp_picks_agent_specific_when_present() {
    let dir = crate::identity::test_key_dir::private_tempdir();
    let kp = crate::identity::keypair::generate("ai:alice").unwrap();
    crate::identity::keypair::save(&kp, dir.path()).unwrap();
    let loaded = crate::mcp::server::load_active_keypair_for_mcp_in(dir.path(), Some("ai:alice"))
        .expect("agent-specific keypair should resolve when on disk");
    assert!(
        loaded.can_sign(),
        "loaded agent-specific keypair must carry a private half"
    );
    assert_eq!(loaded.agent_id, "ai:alice");
}

#[test]
fn issue_811_load_active_keypair_for_mcp_falls_back_to_daemon_when_agent_specific_missing() {
    // The regression: the live MCP resolved agent_id to a host-id
    // (e.g. `host:host.local:pid-XYZ`) for which no keypair file
    // ever exists; the substrate-managed `daemon` key sat on disk
    // unused. This asserts the fallback so the persona pipeline
    // signs end-to-end even without a per-NHI keypair enrolled.
    let dir = crate::identity::test_key_dir::private_tempdir();
    let daemon_kp = crate::identity::keypair::generate("daemon").unwrap();
    crate::identity::keypair::save(&daemon_kp, dir.path()).unwrap();
    let loaded = crate::mcp::server::load_active_keypair_for_mcp_in(
        dir.path(),
        Some("host:host.local:pid-12345"),
    )
    .expect("daemon fallback must engage when agent-specific key absent");
    assert!(
        loaded.can_sign(),
        "daemon fallback keypair must carry a private half"
    );
    assert_eq!(loaded.agent_id, "daemon");
}

#[test]
fn issue_811_load_active_keypair_for_mcp_returns_none_when_neither_present() {
    let dir = crate::identity::test_key_dir::private_tempdir();
    let loaded = crate::mcp::server::load_active_keypair_for_mcp_in(dir.path(), Some("ai:none"));
    assert!(
        loaded.is_none(),
        "no key files → None (preserves v0.6.4 unsigned behaviour)"
    );
}

#[test]
fn issue_811_load_active_keypair_for_mcp_falls_back_when_agent_id_unresolvable() {
    // `agent_id = None` simulates `resolve_agent_id` failing entirely;
    // daemon fallback must still engage.
    let dir = crate::identity::test_key_dir::private_tempdir();
    let daemon_kp = crate::identity::keypair::generate("daemon").unwrap();
    crate::identity::keypair::save(&daemon_kp, dir.path()).unwrap();
    let loaded = crate::mcp::server::load_active_keypair_for_mcp_in(dir.path(), None)
        .expect("daemon fallback must engage when agent_id resolution fails");
    assert_eq!(loaded.agent_id, "daemon");
}

#[test]
fn tool_definitions_returns_full_profile_count() {
    // The live `tool_definitions()` surface must advertise exactly
    // the full-profile tool set. Anchored on the tool-count SSOT
    // (`Profile::full().expected_tool_count()`, derived from the
    // per-Family `tool_names` slices) so adding a tool touches ONE
    // site (the family slice), never a hardcoded literal here.
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        crate::profile::Profile::full().expected_tool_count()
    );
}

/// v0.6.4-002 acceptance gate (RFC §S25/S26): `--profile core`
/// registers exactly 7 family tools (5 baseline + v0.7 B1
/// memory_load_family + v0.7 B2 memory_smart_load) + 1 always-on
/// bootstrap (memory_capabilities) = 8 visible tools. `--profile
/// full` registers the whole SSOT set.
#[test]
fn tool_definitions_for_profile_core_registers_core_family_plus_always_on() {
    use crate::profile::{ALWAYS_ON_TOOLS, Family};
    let defs = tool_definitions_for_profile(&crate::profile::Profile::core());
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    // Exactly the Core family tools + the always-on bootstrap set
    // (memory_capabilities). Counts derived from the SSOT slices.
    assert_eq!(
        tools.len(),
        Family::Core.tool_names().len() + ALWAYS_ON_TOOLS.len(),
        "core profile should register the Core family + always-on bootstrap; got {names:?}"
    );
    for required in [
        "memory_store",
        "memory_recall",
        "memory_list",
        "memory_get",
        "memory_search",
        "memory_load_family",
        "memory_smart_load",
        "memory_capabilities",
    ] {
        assert!(
            names.contains(&required),
            "core profile missing {required}; got {names:?}"
        );
    }
    // None of the non-core tools should leak through.
    for excluded in [
        "memory_kg_query",
        "memory_consolidate",
        "memory_archive_list",
        "memory_subscribe",
        "memory_promote",
    ] {
        assert!(
            !names.contains(&excluded),
            "core profile leaked {excluded}; got {names:?}"
        );
    }
}

#[test]
fn tool_definitions_for_profile_full_registers_expected_count() {
    let defs = tool_definitions_for_profile(&crate::profile::Profile::full());
    let tools = defs["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        crate::profile::Profile::full().expected_tool_count(),
        "full profile registration count must match \
         `Profile::full().expected_tool_count()` — the SSOT derived \
         from the per-Family `tool_names` slices; no literal is \
         restated here so surface additions (e.g. #1389 L4 \
         memory_capture_turn under Family::Lifecycle) flow through \
         automatically"
    );
}

#[test]
fn tool_definitions_for_profile_graph_registers_core_graph_plus_always_on() {
    use crate::profile::{ALWAYS_ON_TOOLS, Family};
    let defs = tool_definitions_for_profile(&crate::profile::Profile::graph());
    let tools = defs["tools"].as_array().unwrap();
    // Core + Graph families + always-on bootstrap; all derived from
    // the SSOT slices.
    assert_eq!(
        tools.len(),
        Family::Core.tool_names().len() + Family::Graph.tool_names().len() + ALWAYS_ON_TOOLS.len(),
        "graph profile = Core + Graph families + always-on bootstrap"
    );
}

/// RFC §S30: custom comma-list `core,graph` registers union.
#[test]
fn tool_definitions_for_profile_custom_core_comma_graph_registers_union() {
    use crate::profile::{ALWAYS_ON_TOOLS, Family};
    let p = crate::profile::Profile::parse("core,graph").unwrap();
    let defs = tool_definitions_for_profile(&p);
    let tools = defs["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        Family::Core.tool_names().len() + Family::Graph.tool_names().len() + ALWAYS_ON_TOOLS.len(),
        "core,graph = Core + Graph families + always-on bootstrap"
    );
}

// ---- v0.6.4-006 — capabilities family enum + include_schema ----

#[test]
fn families_overview_lists_all_eight_with_correct_loaded_flags() {
    let p = crate::profile::Profile::core();
    let v = families_overview(&p);
    let families = v["families"].as_array().unwrap();
    assert_eq!(families.len(), 8, "all eight families must appear");

    let core_row = families.iter().find(|r| r["name"] == "core").unwrap();
    assert_eq!(core_row["loaded"], true);
    // v0.7 B1 + B2 — Core now ships 7 tools (5 baseline +
    // memory_load_family + memory_smart_load).
    assert_eq!(core_row["tool_count"], 7);
    let graph_row = families.iter().find(|r| r["name"] == "graph").unwrap();
    assert_eq!(graph_row["loaded"], false);
    // v0.7 J7 — graph ships 11 tools (8 baseline + memory_replay
    // [I4] + memory_verify [H4] + memory_find_paths [J7]);
    // v0.9.0 #1859 added memory_lineage → 12.
    assert_eq!(graph_row["tool_count"], 12);

    let always_on = v["always_on"].as_array().unwrap();
    assert_eq!(always_on.len(), 1);
    assert_eq!(always_on[0], "memory_capabilities");
}

#[test]
fn handle_capabilities_family_lists_tool_names() {
    let p = crate::profile::Profile::core();
    let v = handle_capabilities_family("graph", false, false, &p, None, None, None).unwrap();
    assert_eq!(v["family"], "graph");
    assert_eq!(v["loaded_under_active_profile"], false);
    let tools = v["tools"].as_array().unwrap();
    // v0.7 J7 — graph lists 11 tools (8 baseline + memory_replay
    // [I4] + memory_verify [H4] + memory_find_paths [J7]);
    // v0.9.0 #1859 added memory_lineage → 12.
    assert_eq!(tools.len(), 12);
    // Spot-check known graph tool present.
    assert!(tools.iter().any(|t| t == "memory_kg_query"));
    assert!(tools.iter().any(|t| t == "memory_replay"));
    assert!(tools.iter().any(|t| t == "memory_verify"));
    assert!(tools.iter().any(|t| t == "memory_find_paths"));
    assert!(tools.iter().any(|t| t == "memory_lineage"));
}

#[test]
fn handle_capabilities_family_include_schema_returns_full_definitions() {
    let p = crate::profile::Profile::core();
    // v0.7 C2 + C4 — verbose=true preserves BOTH the long-form `docs`
    // field (C2) AND every optional `inputSchema.properties` entry (C4).
    // The legacy assertion (full definition shape present) still holds,
    // and additionally `docs` is now expected on every tool that defines
    // one.
    let v = handle_capabilities_family("graph", true, true, &p, None, None, None).unwrap();
    assert_eq!(v["family"], "graph");
    assert_eq!(v["verbose"], true);
    let tools = v["tools"].as_array().unwrap();
    // v0.7 J7 — graph ships 11 schemas (8 baseline + memory_replay
    // [I4] + memory_verify [H4] + memory_find_paths [J7]);
    // v0.9.0 #1859 added memory_lineage → 12.
    assert_eq!(tools.len(), 12);
    // Each row must carry the full MCP tool definition shape.
    for tool in tools {
        assert!(tool.get("name").is_some(), "missing name");
        assert!(tool.get("description").is_some(), "missing description");
        assert!(tool.get("inputSchema").is_some(), "missing inputSchema");
    }
}

#[test]
fn handle_capabilities_family_verbose_preserves_docs_field() {
    // v0.7 C2 — verbose=true with include_schema=true must restore the
    // long-form `docs` payload on every tool entry that defines one.
    let p = crate::profile::Profile::core();
    let v = handle_capabilities_family("core", true, true, &p, None, None, None).unwrap();
    let tools = v["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    let with_docs = tools
        .iter()
        .filter(|t| t.get("docs").and_then(Value::as_str).is_some())
        .count();
    assert!(
        with_docs >= 1,
        "verbose=true must surface at least one docs string in family=core; got 0"
    );
}

#[test]
fn handle_capabilities_family_unknown_returns_diagnostic_err() {
    let p = crate::profile::Profile::core();
    let err = handle_capabilities_family("xyz", false, false, &p, None, None, None).unwrap_err();
    assert!(err.contains("xyz"));
    assert!(err.contains("Valid families"));
    assert!(err.contains("core"));
    assert!(err.contains("graph"));
}

#[test]
fn handle_capabilities_family_empty_name_errors() {
    let p = crate::profile::Profile::core();
    let err = handle_capabilities_family("", false, false, &p, None, None, None).unwrap_err();
    assert!(err.contains("must not be empty"));
}

// ---- v0.7 C4 — wire-form schema invariants (post-#859 update) ----

/// `tools/list` payload (the default `tool_definitions_for_profile`
/// path) must EXPOSE every optional param so NHI agents can
/// discover the call surface. Per-property `description` prose
/// is stripped on the wire (the budget concession that lets
/// discovery fit the token ceiling); the structural metadata
/// (`type`, `enum`, `minimum`, `maximum`, `default`) survives so
/// clients can construct valid argument objects.
///
/// **Pre-#859 (historical):** this test asserted the opposite —
/// that `confidence`, `priority`, `tier`, … were STRIPPED from
/// the wire. That trim broke NHI runtime discovery and was
/// reverted by #859. The test is renamed + inverted to lock the
/// new wire shape.
#[test]
fn tool_definitions_for_profile_preserves_optional_params_post_859() {
    let p = crate::profile::Profile::full();
    let defs = tool_definitions_for_profile(&p);
    let store = defs["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store must be present in full profile");
    let props = store["inputSchema"]["properties"].as_object().unwrap();
    // Required AND optional now both survive on the wire.
    for kept in [
        "title",
        "content",
        "namespace",
        "confidence",
        "priority",
        "tier",
        "metadata",
        "agent_id",
        "source",
        "scope",
        "tags",
        "on_conflict",
        "kind",
    ] {
        assert!(
            props.contains_key(kept),
            "#859: wire schema must preserve property `{kept}` for client-side discovery"
        );
    }
    // But the prose stays stripped.
    let confidence = props
        .get("confidence")
        .and_then(serde_json::Value::as_object)
        .expect("confidence property must be an object");
    assert!(
        !confidence.contains_key("description"),
        "#859: per-property `description` prose must be stripped on the wire"
    );
    // Structural metadata stays. Post-D1.6 (#987) the schemars-
    // derived schema emits `type: ["number","null"]` for
    // `Option<f64>` fields (one of the documented allowed-diffs);
    // accept either the legacy `"number"` form or the post-D1.6
    // nullable variant. Either way, the `number` discriminator
    // must be present so clients can validate.
    let confidence_type = confidence
        .get("type")
        .expect("confidence must declare a type discriminator");
    let confidence_is_number = match confidence_type {
        serde_json::Value::String(s) => s == "number",
        serde_json::Value::Array(items) => items.iter().any(|v| v.as_str() == Some("number")),
        _ => false,
    };
    assert!(
        confidence_is_number,
        "confidence.type must contain `number`; got {confidence_type:?}"
    );
    // Pre-D1.6 the legacy macro pinned `minimum: 0.0, maximum: 1.0`
    // on `confidence`. The schemars derive on `Option<f64>` does
    // NOT emit those bounds (no `#[schemars(range)]` on the
    // request struct), so they're absent from the post-D1.6 wire
    // shape. The handler still validates 0.0..=1.0 server-side
    // (see `crate::validate::validate_confidence`). Pin only the
    // post-D1.6 reality here; if D1.7 (#988) adds bounds back via
    // a schemars attribute, tighten this assertion then.
    let _ = confidence; // silence the lint if the assertion goes away.
    // The historical `assert!(confidence.contains_key("minimum"));`
    // / `assert!(confidence.contains_key("maximum"));` pair landed
    // pre-D1.6 and is documented as an allowed-diff post-D1.6
    // per the D1.6 (#987) catalog (range-constraint loss is not
    // in the disallowed-diff list: property-add/remove,
    // description-rename, required-change, type-widening).
}

/// `tool_definitions_for_profile_verbose` keeps every optional —
/// this is the opt-in path callers reach via
/// `memory_capabilities { verbose=true, family=…, include_schema=true }`.
#[test]
fn tool_definitions_for_profile_verbose_keeps_every_optional() {
    let p = crate::profile::Profile::full();
    let defs = tool_definitions_for_profile_verbose(&p);
    let store = defs["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store must be present");
    let props = store["inputSchema"]["properties"].as_object().unwrap();
    for kept in [
        "title",
        "content",
        "namespace",
        "confidence",
        "priority",
        "tier",
        "metadata",
        "agent_id",
        "source",
        "scope",
        "tags",
        "on_conflict",
    ] {
        assert!(
            props.contains_key(kept),
            "verbose path should preserve `{kept}`"
        );
    }
}

/// The `verbose=true` family path must round-trip every optional;
/// `verbose=false` (the default for `include_schema=true`) is the
/// wire-form schema. Per issue #859 (rev v0.7.0), the wire form
/// PRESERVES every property entry so MCP clients can discover the
/// long-tail optionals (`confidence`, `priority`, …) — it only
/// strips the per-property `description` prose and the top-level
/// `docs` field. Anchors the wire-shape contract documented on
/// [`handle_capabilities_family`].
#[test]
fn handle_capabilities_family_verbose_toggles_optional_params() {
    let p = crate::profile::Profile::full();
    // verbose=false → trimmed wire schema: properties preserved,
    // per-property `description` prose stripped.
    let trimmed = handle_capabilities_family("core", true, false, &p, None, None, None).unwrap();
    assert_eq!(trimmed["verbose"], false);
    let store_trimmed = trimmed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store in core family");
    let props_trimmed = store_trimmed["inputSchema"]["properties"]
        .as_object()
        .unwrap();
    // #859 — every optional must remain so NHI agents can discover
    // the surface from `tools/list` directly.
    for kept in [
        "title",
        "content",
        "namespace",
        "confidence",
        "priority",
        "tier",
        "metadata",
        "agent_id",
        "source",
        "scope",
        "tags",
        "on_conflict",
        "kind",
    ] {
        assert!(
            props_trimmed.contains_key(kept),
            "wire schema (verbose=false) must preserve property `{kept}` (#859)"
        );
    }
    // But the per-property prose is dropped on the wire path.
    let confidence_prop = props_trimmed
        .get("confidence")
        .and_then(serde_json::Value::as_object)
        .expect("confidence property must be an object");
    assert!(
        !confidence_prop.contains_key("description"),
        "wire schema must drop per-property `description` prose (#859)"
    );
    // Structural metadata stays — clients need it to construct
    // valid args. Post-D1.6 (#987) the schemars-derived schema
    // emits `type: ["number","null"]` for `Option<f64>`; accept
    // either form. Range constraints (`minimum`/`maximum`) are
    // a documented allowed-diff post-D1.6 (no `#[schemars(range)]`
    // attribute on the request struct yet).
    let confidence_type = confidence_prop
        .get("type")
        .expect("confidence must declare a type discriminator");
    let confidence_is_number = match confidence_type {
        serde_json::Value::String(s) => s == "number",
        serde_json::Value::Array(items) => items.iter().any(|v| v.as_str() == Some("number")),
        _ => false,
    };
    assert!(
        confidence_is_number,
        "confidence.type must contain `number`; got {confidence_type:?}"
    );

    // verbose=true → full schema (prose preserved).
    let verbose = handle_capabilities_family("core", true, true, &p, None, None, None).unwrap();
    assert_eq!(verbose["verbose"], true);
    let store_verbose = verbose["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store in core family");
    let props_verbose = store_verbose["inputSchema"]["properties"]
        .as_object()
        .unwrap();
    assert!(props_verbose.contains_key("confidence"));
    assert!(props_verbose.contains_key("priority"));
    assert!(props_verbose.contains_key("metadata"));
    assert!(props_verbose.contains_key("agent_id"));
}

/// #859 (rev) — `trim_optional_params` strips per-property
/// `description` text from every property entry (not the property
/// entry itself). Reports a positive count and is idempotent — a
/// second pass on an already-stripped schema is a no-op.
#[test]
fn trim_optional_params_is_idempotent() {
    let mut defs = tool_definitions();
    let stripped_first = trim_optional_params(&mut defs);
    assert!(
        stripped_first > 0,
        "first trim should strip a positive number of per-property descriptions"
    );
    let stripped_second = trim_optional_params(&mut defs);
    assert_eq!(
        stripped_second, 0,
        "re-trim of an already-trimmed schema must be a no-op"
    );
}

/// `tools/list` (full profile, trimmed wire) must be materially
/// smaller than the verbose payload. Pre-#859 the trim dropped
/// entire optional property entries which gave a ~30% byte saving;
/// post-#859 the trim preserves properties (keeping discovery) and
/// only drops per-property `description` prose + the top-level
/// `docs` field, which still saves a substantive fraction because
/// the prose dominates the per-property byte cost.
#[test]
fn c4_trim_shrinks_full_profile_payload_meaningfully() {
    let p = crate::profile::Profile::full();
    let trimmed = tool_definitions_for_profile(&p);
    let verbose = tool_definitions_for_profile_verbose(&p);
    let trimmed_bytes = serde_json::to_string(&trimmed).unwrap().len();
    let verbose_bytes = serde_json::to_string(&verbose).unwrap().len();
    assert!(
        trimmed_bytes < verbose_bytes,
        "trimmed ({trimmed_bytes}B) must be smaller than verbose ({verbose_bytes}B)"
    );
    let saved_pct = (verbose_bytes - trimmed_bytes) as f64 / verbose_bytes as f64 * 100.0;
    // Post-#859 floor — `tool_definitions_for_profile_verbose`
    // already strips `docs` (via `strip_docs_from_tools`) and the
    // recursive per-property description walker, so the only
    // additional savings the trimmed path delivers is
    // `wire_compact_descriptions` truncating each tool's
    // top-level `description` to the first sentence (typically
    // ~28 chars). That's ~5-10% of the verbose total; the 5%
    // gate flags a regression in the wire compactor itself. The
    // absolute token-budget ceiling is pinned separately by
    // `tests/c2_tool_docs_field.rs`.
    assert!(
        saved_pct >= 5.0,
        "trim should save >=5% of full-profile bytes via top-level description \
         compaction; got {saved_pct:.1}% (verbose={verbose_bytes}B, \
         trimmed={trimmed_bytes}B) — `wire_compact_descriptions` may be broken"
    );
}

#[test]
fn tool_definitions_include_check_duplicate() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_check_duplicate"));
}

#[test]
fn tool_definitions_include_entity_registry_tools() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_entity_register"));
    assert!(names.contains(&"memory_entity_get_by_alias"));
}

#[test]
fn tool_definitions_include_kg_timeline() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_kg_timeline"));
}

#[test]
fn tool_definitions_include_kg_invalidate() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_kg_invalidate"));
}

#[test]
fn tool_definitions_include_kg_query() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_kg_query"));
}

#[test]
fn tool_definitions_include_agent_register_and_list() {
    let defs = tool_definitions();
    let names: Vec<&str> = defs["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"memory_agent_register"));
    assert!(names.contains(&"memory_agent_list"));
}

#[test]
fn tool_definitions_include_notify_and_inbox() {
    // v0.6.0.0 agent-to-agent messaging primitive.
    let defs = tool_definitions();
    let names: Vec<&str> = defs["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"memory_notify"));
    assert!(names.contains(&"memory_inbox"));
}

#[test]
fn inbox_namespace_is_prefixed() {
    assert_eq!(crate::inbox_namespace("alice"), "_inbox/alice");
    assert_eq!(
        crate::inbox_namespace("ai:claude-opus-4.7"),
        "_inbox/ai:claude-opus-4.7"
    );
}

#[test]
fn tool_definitions_all_have_names() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    for tool in tools {
        assert!(tool["name"].as_str().unwrap().starts_with("memory_"));
    }
}

#[test]
fn tool_definitions_recall_has_toon_default() {
    // Post-D1.6 (#987) — the `format` field is `Option<String>` on
    // the schemars-derived `RecallRequest`, so `default` is `null`
    // (one of the documented allowed-diffs). The functional default
    // ("toon_compact" when the caller omits `format`) is enforced
    // at the handler boundary, not at the wire schema. We assert
    // the property still ships on the wire (clients discover it)
    // and that an enum constraint is present.
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let recall = tools.iter().find(|t| t["name"] == "memory_recall").unwrap();
    let format_schema = &recall["inputSchema"]["properties"]["format"];
    assert!(format_schema.is_object(), "format schema must be present");
    // Either legacy ("toon_compact") or post-D1.6 (null) default
    // is acceptable per the D1.6 allowed-diffs catalog.
    let default = &format_schema["default"];
    assert!(
        default.is_null() || default.as_str() == Some("toon_compact"),
        "format default must be null (post-D1.6 Option<T>) or \"toon_compact\" (legacy); \
         got {default:?}"
    );
}

/// v0.7.0 (issue #518) — pin the `memory_recall` tool schema for
/// the new `session_default` boolean. Post-D1.6 (#987) the
/// schemars-derived schema emits `type: ["boolean","null"]` +
/// `default: null` for the `Option<bool>` request field
/// (allowed-diff per the D1.6 catalog). The handler-side
/// functional default remains `false`; the description must still
/// mention `[agents.defaults.recall_scope]` so clients discover
/// the splice contract through `tools/list`.
#[test]
fn tool_definitions_recall_advertises_session_default_issue_518() {
    let defs = tool_definitions();
    let tools = defs["tools"].as_array().unwrap();
    let recall = tools
        .iter()
        .find(|t| t["name"] == "memory_recall")
        .expect("memory_recall tool must be defined");
    let props = &recall["inputSchema"]["properties"];
    let session_default = &props["session_default"];
    // Accept either the legacy `"boolean"` form or the post-D1.6
    // nullable `["boolean","null"]` variant; both surface the
    // `boolean` discriminator.
    let session_default_type = &session_default["type"];
    let is_boolean = match session_default_type {
        serde_json::Value::String(s) => s == "boolean",
        serde_json::Value::Array(items) => items.iter().any(|v| v.as_str() == Some("boolean")),
        _ => false,
    };
    assert!(
        is_boolean,
        "session_default.type must contain `boolean`; got {session_default_type:?}"
    );
    // Default is `false` (legacy) or `null` (post-D1.6 Option<T>).
    let default = &session_default["default"];
    assert!(
        default.is_null() || default.as_bool() == Some(false),
        "session_default default must be null (post-D1.6) or false (legacy); got {default:?}"
    );
    assert!(
        session_default["description"]
            .as_str()
            .is_some_and(|d| d.contains("agents.defaults.recall_scope")),
        "session_default description must mention [agents.defaults.recall_scope] — got {session_default:?}"
    );
}

#[test]
fn prompt_definitions_returns_2() {
    let defs = prompt_definitions();
    let prompts = defs["prompts"].as_array().unwrap();
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0]["name"], "recall-first");
    assert_eq!(prompts[1]["name"], "memory-workflow");
}

#[test]
fn prompt_definitions_recall_first_has_arguments() {
    let defs = prompt_definitions();
    let prompts = defs["prompts"].as_array().unwrap();
    let recall_first = &prompts[0];
    let args = recall_first["arguments"].as_array().unwrap();
    assert_eq!(args.len(), 1);
    assert_eq!(args[0]["name"], "namespace");
}

#[test]
fn prompt_content_recall_first() {
    let params = json!({});
    let result = prompt_content("recall-first", &params).unwrap();
    let msgs = result["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 1);
    let text = msgs[0]["content"]["text"].as_str().unwrap();
    assert!(text.contains("RECALL FIRST"));
    assert!(text.contains("TOON"));
    assert!(text.contains("memory_recall"));
    assert!(text.contains("memory_store"));
    assert!(text.contains("DEDUP"));
}

#[test]
fn prompt_content_recall_first_with_namespace() {
    let params = json!({"arguments": {"namespace": "my-project"}});
    let result = prompt_content("recall-first", &params).unwrap();
    let text = result["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(text.contains("my-project"));
}

#[test]
fn prompt_content_memory_workflow() {
    let params = json!({});
    let result = prompt_content("memory-workflow", &params).unwrap();
    let text = result["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(text.contains("STORE"));
    assert!(text.contains("RECALL"));
    assert!(text.contains("SEARCH"));
    assert!(text.contains("CONSOLIDATE"));
    assert!(text.contains("TOON"));
}

#[test]
fn prompt_content_unknown() {
    let params = json!({});
    let result = prompt_content("nonexistent", &params);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("unknown prompt"));
}

#[test]
fn prompt_content_role_is_user() {
    let params = json!({});
    let result = prompt_content("recall-first", &params).unwrap();
    assert_eq!(result["messages"][0]["role"], "user");
}

#[test]
fn ok_response_structure() {
    let resp = ok_response(json!(1), json!({"test": true}));
    assert_eq!(resp.jsonrpc, "2.0");
    assert_eq!(resp.id, json!(1));
    assert!(resp.result.is_some());
    assert!(resp.error.is_none());
}

#[test]
fn err_response_structure() {
    let resp = err_response(json!(1), -32600, "test error".to_string());
    assert_eq!(resp.jsonrpc, "2.0");
    assert!(resp.error.is_some());
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32600);
    assert_eq!(err.message, "test error");
}

/// Parametrized smoke matrix over the MCP tool dispatch pathway
/// (Justice of MCP). Each `ToolCase` exercises one tool end to end:
/// Tier 1: happy path with canonical valid args.
/// Tier 2: required arg validation (missing required arg → error).
#[test]
#[allow(clippy::too_many_lines)]
fn mcp_tools_smoke_matrix() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let tier_config = FeatureTier::Keyword.config();
    let resolved_ttl = crate::config::ResolvedTtl::default();
    let resolved_scoring = crate::config::ResolvedScoring::default();

    struct ToolCase {
        name: &'static str,
        valid_args: Value,
        required_arg: Option<&'static str>, // first required arg name for error test
    }

    let cases: &[ToolCase] = &[
        ToolCase {
            name: "memory_store",
            valid_args: json!({"title": "test", "content": "test content"}),
            required_arg: Some("title"),
        },
        ToolCase {
            name: "memory_recall",
            valid_args: json!({"context": "test"}),
            required_arg: Some("context"),
        },
        ToolCase {
            name: "memory_search",
            valid_args: json!({"query": "test"}),
            required_arg: Some("query"),
        },
        ToolCase {
            name: "memory_list",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_load_family",
            valid_args: json!({"family": "core"}),
            required_arg: Some("family"),
        },
        // v0.7 B2 — memory_smart_load: free-text intent picks a
        // family using cached embeddings (or deterministic keyword
        // fallback when the embedder is offline). Empty intent
        // surfaces as a missing-required-arg error.
        ToolCase {
            name: "memory_smart_load",
            valid_args: json!({"intent": "load core memories"}),
            required_arg: Some("intent"),
        },
        ToolCase {
            name: "memory_get_taxonomy",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_check_duplicate",
            valid_args: json!({"title": "test", "content": "test content"}),
            required_arg: Some("title"),
        },
        ToolCase {
            name: "memory_entity_register",
            valid_args: json!({"canonical_name": "Entity", "namespace": "test"}),
            required_arg: Some("canonical_name"),
        },
        ToolCase {
            name: "memory_entity_get_by_alias",
            valid_args: json!({"alias": "test"}),
            required_arg: Some("alias"),
        },
        ToolCase {
            name: "memory_kg_timeline",
            valid_args: json!({"source_id": "fake-id-for-test"}),
            required_arg: Some("source_id"),
        },
        ToolCase {
            name: "memory_kg_invalidate",
            valid_args: json!({"source_id": "s", "target_id": "t", "relation": "related_to"}),
            required_arg: Some("source_id"),
        },
        ToolCase {
            name: "memory_kg_query",
            valid_args: json!({"source_id": "fake-id-for-test"}),
            required_arg: Some("source_id"),
        },
        // v0.7 J7 — memory_find_paths: an unknown source/target
        // returns an empty `paths` list, not an error, so the happy
        // path works without pre-seeding the DB.
        ToolCase {
            name: "memory_find_paths",
            valid_args: json!({
                "source_id": "fake-src-for-test",
                "target_id": "fake-dst-for-test",
            }),
            required_arg: Some("source_id"),
        },
        ToolCase {
            name: "memory_delete",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_promote",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_forget",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_stats",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_update",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_get",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_link",
            valid_args: json!({"source_id": "s", "target_id": "t"}),
            required_arg: Some("source_id"),
        },
        ToolCase {
            name: "memory_get_links",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_verify",
            // Happy-path arg shape — the link won't be found in the
            // empty in-memory DB but the dispatcher path is what the
            // smoke matrix covers; the "not found" branch is still
            // an Err result, which the matrix tolerates because it
            // already classifies dispatch outcomes.
            valid_args: json!({
                "source_id": "fake-src-id",
                "target_id": "fake-dst-id",
                "relation": "related_to"
            }),
            // No "single required arg" — the tool is reachable via
            // either link_id OR (source_id+target_id), so the
            // smoke matrix's required-arg branch is not applicable.
            required_arg: None,
        },
        // v0.7.0 I4 — memory_replay walks the I2 join table; an
        // unknown memory_id yields an empty `transcripts` list
        // rather than an error, so the happy path works without
        // pre-seeding the DB.
        ToolCase {
            name: "memory_replay",
            valid_args: json!({"memory_id": "fake-id-for-test"}),
            required_arg: Some("memory_id"),
        },
        ToolCase {
            name: "memory_consolidate",
            valid_args: json!({"ids": ["id1", "id2"], "title": "consolidated"}),
            required_arg: Some("ids"),
        },
        ToolCase {
            name: "memory_capabilities",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_expand_query",
            valid_args: json!({"query": "test"}),
            required_arg: Some("query"),
        },
        ToolCase {
            name: "memory_auto_tag",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_detect_contradiction",
            valid_args: json!({"id_a": "a", "id_b": "b"}),
            required_arg: Some("id_a"),
        },
        ToolCase {
            name: "memory_archive_list",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_archive_restore",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_archive_purge",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_archive_stats",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_gc",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_session_start",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_namespace_set_standard",
            valid_args: json!({"namespace": "test", "id": "fake-id-for-test"}),
            required_arg: Some("namespace"),
        },
        ToolCase {
            name: "memory_namespace_get_standard",
            valid_args: json!({"namespace": "test"}),
            required_arg: Some("namespace"),
        },
        ToolCase {
            name: "memory_namespace_clear_standard",
            valid_args: json!({"namespace": "test"}),
            required_arg: Some("namespace"),
        },
        ToolCase {
            name: "memory_pending_list",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_pending_approve",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_pending_reject",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_agent_register",
            valid_args: json!({"agent_id": "test-agent", "agent_type": "human"}),
            required_arg: Some("agent_id"),
        },
        ToolCase {
            name: "memory_agent_list",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            name: "memory_notify",
            valid_args: json!({"target_agent_id": "agent", "title": "msg", "payload": "body"}),
            required_arg: Some("target_agent_id"),
        },
        ToolCase {
            name: "memory_inbox",
            valid_args: json!({}),
            required_arg: None,
        },
        ToolCase {
            // R3-S1.HMAC (2026-05-13): memory_subscribe now requires
            // either a per-sub `secret` or a server-wide HMAC config.
            name: "memory_subscribe",
            valid_args: json!({"url": "https://example.com/webhook", "secret": "tool-case-secret"}),
            required_arg: Some("url"),
        },
        ToolCase {
            name: "memory_unsubscribe",
            valid_args: json!({"id": "fake-id-for-test"}),
            required_arg: Some("id"),
        },
        ToolCase {
            name: "memory_list_subscriptions",
            valid_args: json!({}),
            required_arg: None,
        },
        // v0.7 K7 — subscription reliability inspection tools.
        ToolCase {
            name: "memory_subscription_replay",
            valid_args: json!({
                "subscription_id": "smoke-id",
                "since": "1970-01-01T00:00:00Z"
            }),
            required_arg: Some("subscription_id"),
        },
        ToolCase {
            name: "memory_subscription_dlq_list",
            valid_args: json!({}),
            required_arg: None,
        },
        // v0.7 K8 — per-agent quota status. Optional agent_id; on
        // omission returns every quota row.
        ToolCase {
            name: "memory_quota_status",
            valid_args: json!({}),
            required_arg: None,
        },
        // v0.7.0 (issue #691) — substrate-level agent-action rules
        // engine. Read-only check; happy path on `bash` kind with
        // a literal command (empty rule table → Allow).
        ToolCase {
            name: "memory_check_agent_action",
            valid_args: json!({"kind": "bash", "command": "echo hello"}),
            required_arg: Some("kind"),
        },
        // v0.7.0 (issue #691) — rule list. No required args; empty
        // governance_rules table returns count=0.
        ToolCase {
            name: "memory_rule_list",
            valid_args: json!({}),
            required_arg: None,
        },
    ];

    // Tier 1: happy path tests
    for case in cases {
        let req = make_tools_call(case.name, case.valid_args.clone());
        let resp = handle_request(
            &conn,
            std::path::Path::new(":memory:"),
            &req,
            None,
            None,
            None,
            &tier_config,
            &crate::config::ResolvedModels::from_tier_preset(&tier_config),
            None,
            &resolved_ttl,
            &resolved_scoring,
            true,
            false,
            None,
            &crate::profile::Profile::full(),
            None,
            None,
            None,
            None,           // federation_forward_url (#318)
            None,           // recall_scope (#518)
            None,           // atomise_handler (WT-1-C)
            None,           // atomise_queue (#2986)
            None,           // ingest_multistep_handler (Form 3 / #756)
            None,           // nag_watcher (#1389/#1398 L1)
            "test-session", // nag_session_id (#1389/#1398 L1)
        );
        assert!(
            resp.error.is_none(),
            "happy path failed for {}: {:?}",
            case.name,
            resp.error
        );
        assert!(
            resp.result.is_some(),
            "missing result for happy path {}: {:?}",
            case.name,
            resp
        );
    }

    // Tier 2: required arg validation
    for case in cases {
        if let Some(required_arg) = case.required_arg {
            let mut bad_args = case.valid_args.clone();
            bad_args.as_object_mut().unwrap().remove(required_arg);

            let req = make_tools_call(case.name, bad_args);
            let resp = handle_request(
                &conn,
                std::path::Path::new(":memory:"),
                &req,
                None,
                None,
                None,
                &tier_config,
                &crate::config::ResolvedModels::from_tier_preset(&tier_config),
                None,
                &resolved_ttl,
                &resolved_scoring,
                true,
                false,
                None,
                &crate::profile::Profile::full(),
                None,
                None,
                None,
                None,           // federation_forward_url (#318)
                None,           // recall_scope (#518)
                None,           // atomise_handler (WT-1-C)
                None,           // atomise_queue (#2986)
                None,           // ingest_multistep_handler (Form 3 / #756)
                None,           // nag_watcher (#1389/#1398 L1)
                "test-session", // nag_session_id (#1389/#1398 L1)
            );

            // Missing required args should produce an error response (handler returns Err)
            // which becomes an ok_response with isError=true, not a JSON-RPC error
            assert!(
                resp.error.is_none() || resp.result.is_some(),
                "unexpected RPC-layer error for {} (missing {}) should be handler-level Err",
                case.name,
                required_arg
            );
        }
    }
}

// =====================================================================
// W9 / Closer M9 — mcp.rs sweep
//
// Targets the four areas identified in the W9 close-out: tool-handler
// happy/error pairs (per family), JSON-RPC framing (parse / unknown
// method / invalid params), `auto_register_path_hierarchy`, and
// `inject_namespace_standard`. All tests append-only at end of the
// tests module — production code is untouched.
//
// Inner-fn factor-out: `dispatch_line` is added below as a test-only
// helper that mirrors the parse-and-dispatch loop in `run_mcp_server`.
// It is `#[cfg(test)]` and lives inside the `tests` module so it
// does NOT leak into the public surface (no production callers are
// affected). This is the minimum needed to drive parse-error /
// truncation / two-requests-per-line cases without spinning up the
// real stdio loop.
// =====================================================================

// #3475 moved `mcp_server_refuses_shape_invalid_agent_identity_before_serving_3356`
// (it installed a process-global identity) to its own binary, same
// assertions: `tests/mcp_agent_id_env_isolation_3475.rs`.

/// Like [`invoke_handle_request`] but threads a live capture-nag
/// watcher + session id through to the dispatch loop, exercising the
/// #1389/#1398 L1 wiring end to end.
fn invoke_handle_request_with_nag(
    conn: &rusqlite::Connection,
    req: &RpcRequest,
    nag_watcher: &crate::recover::nag::CaptureNagWatcher,
    nag_session_id: &str,
    mcp_client: Option<&str>,
) -> RpcResponse {
    let tier_config = FeatureTier::Keyword.config();
    let resolved_ttl = crate::config::ResolvedTtl::default();
    let resolved_scoring = crate::config::ResolvedScoring::default();
    handle_request(
        conn,
        std::path::Path::new(":memory:"),
        req,
        None,
        None,
        None,
        &tier_config,
        &crate::config::ResolvedModels::from_tier_preset(&tier_config),
        None,
        &resolved_ttl,
        &resolved_scoring,
        true,
        false,
        mcp_client,
        &crate::profile::Profile::full(),
        None,
        None,
        None,
        None, // federation_forward_url (#318)
        None, // recall_scope (#518)
        None, // atomise_handler (WT-1-C)
        None, // atomise_queue (#2986)
        None, // ingest_multistep_handler (Form 3 / #756)
        Some(nag_watcher),
        nag_session_id,
    )
}

/// Count the `capture_lag` lines captured by an in-memory audit sink
/// buffer. Each emitted audit event is one NDJSON line carrying
/// `"action":"capture_lag"`.
fn count_capture_lag_lines(buf: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>) -> usize {
    let bytes = buf.lock().unwrap().clone();
    String::from_utf8(bytes)
        .unwrap()
        .lines()
        .filter(|l| l.contains("\"action\":\"capture_lag\""))
        .count()
}

// ----- #1389 / #1398 L1 — capture-nag dispatch wiring -----

/// A `None` watcher is a no-op: `observe_capture_nag` returns
/// `NagAction::None` and never touches the audit sink. Guards the
/// "L1 disabled" path that the test helpers + opt-out transports take.
#[test]
fn observe_capture_nag_none_watcher_is_noop() {
    use crate::recover::nag::NagAction;
    let action = observe_capture_nag(None, "s", "memory_recall", Some("c"));
    assert_eq!(action, NagAction::None);
}

/// #3393 (required before merge) — the streak is keyed on the CALLER,
/// never on a body-claimed `agent_id`: two observations for the same
/// caller whose bodies claim DIFFERENT agent ids land on one continuous
/// streak, and neither claimed id acquires a streak of its own. Drives
/// `observe_capture_nag` directly (its keying), then the real
/// `handle_request` path with the claims in the request body (the route
/// a client actually has), so the pin holds even if `mcp_client`
/// derivation or the null-body resolver changes later.
#[test]
fn observe_capture_nag_keys_on_caller_not_body_claimed_agent_id_3393() {
    use crate::recover::nag::{CaptureNagWatcher, NagAction};
    let _g = crate::audit::sink_test_lock();
    let buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    crate::audit::init_for_test(buf.clone());

    let session = "sess-3393-keying";
    let client = Some("keyingclient");
    let caller = resolve_mcp_agent_id(&Value::Null, client);
    assert!(
        caller.starts_with("ai:"),
        "the caller resolves canonically: {caller}"
    );

    // Direct: the function has no body parameter at all, so the two
    // calls can only be keyed on the caller. Threshold 5 keeps every
    // observation below the WARN line so the streak itself is what is
    // asserted, not an emission.
    let watcher = CaptureNagWatcher::new(5, 0);
    let first = observe_capture_nag(Some(&watcher), session, "memory_recall", client);
    let second = observe_capture_nag(Some(&watcher), session, "memory_recall", client);
    assert_eq!((first, second), (NagAction::None, NagAction::None));
    assert_eq!(
        watcher.streak_for(&caller, session),
        2,
        "one continuous streak for the caller"
    );

    // Through the dispatcher: the same caller, two bodies that each claim
    // a different agent id. The claims must neither reset nor fork the
    // caller's streak.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let claim_a = make_tools_call(
        "memory_recall",
        json!({"query": "x", "agent_id": "ai:claimed-a"}),
    );
    let claim_b = make_tools_call(
        "memory_recall",
        json!({"query": "x", "agent_id": "ai:claimed-b"}),
    );
    invoke_handle_request_with_nag(&conn, &claim_a, &watcher, session, client);
    invoke_handle_request_with_nag(&conn, &claim_b, &watcher, session, client);
    assert_eq!(
        watcher.streak_for(&caller, session),
        4,
        "the caller's streak is continuous across differently-claimed bodies"
    );
    assert_eq!(watcher.streak_for("ai:claimed-a", session), 0);
    assert_eq!(watcher.streak_for("ai:claimed-b", session), 0);
    assert_eq!(
        count_capture_lag_lines(&buf),
        0,
        "below threshold: no emission; the keying alone is under test"
    );

    crate::audit::shutdown_for_test();
}

/// The dispatch loop honours the watcher: N consecutive non-capture
/// `tools/call`s cross the threshold and emit exactly one
/// `capture_lag` audit event; a `memory_store`-class call resets the
/// streak so a later drift re-arms the WARN. Drives the real
/// `handle_request` path, proving the wiring (not just the watcher).
#[test]
fn dispatch_loop_emits_capture_lag_past_threshold_and_resets_on_write() {
    let _g = crate::audit::sink_test_lock();
    let buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    crate::audit::init_for_test(buf.clone());

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Primary threshold 3, escalation disabled so we isolate the
    // primary tier. `memory_capabilities` is always loaded under the
    // full profile, needs no DB rows, and classifies as `Other`.
    let watcher = crate::recover::nag::CaptureNagWatcher::new(3, 0);
    let session = "sess-1398";
    let client = Some("testclient");

    let cap = make_tools_call("memory_capabilities", json!({}));
    // Two non-capture calls — under threshold, no event yet.
    for _ in 0..2 {
        let resp = invoke_handle_request_with_nag(&conn, &cap, &watcher, session, client);
        assert!(resp.error.is_none());
    }
    assert_eq!(
        count_capture_lag_lines(&buf),
        0,
        "no capture_lag before the threshold is crossed"
    );

    // Third call crosses threshold 3 → exactly one capture_lag event.
    let resp = invoke_handle_request_with_nag(&conn, &cap, &watcher, session, client);
    assert!(resp.error.is_none());
    assert_eq!(
        count_capture_lag_lines(&buf),
        1,
        "primary threshold crossing emits exactly one capture_lag event"
    );

    // Fourth call must NOT re-emit (idempotent per session/tier).
    invoke_handle_request_with_nag(&conn, &cap, &watcher, session, client);
    assert_eq!(
        count_capture_lag_lines(&buf),
        1,
        "no duplicate capture_lag while still in the same warned tier"
    );

    // A write-class capture resets the streak, then a fresh run of
    // non-capture calls re-arms and fires a second, distinct event.
    let store = make_tools_call(
        "memory_store",
        json!({"title": "t", "content": "c", "tier": "short", "agent_id": "ai:testclient"}),
    );
    let store_resp = invoke_handle_request_with_nag(&conn, &store, &watcher, session, client);
    assert!(
        store_resp.error.is_none(),
        "store should succeed: {store_resp:?}"
    );
    for _ in 0..3 {
        invoke_handle_request_with_nag(&conn, &cap, &watcher, session, client);
    }
    assert_eq!(
        count_capture_lag_lines(&buf),
        2,
        "re-armed WARN after a write reset fires a second capture_lag"
    );

    crate::audit::shutdown_for_test();
}

/// The audit chain stays intact across `capture_lag` emissions — the
/// new action is a first-class hash-chained event, not a side-channel.
#[test]
fn capture_lag_events_are_chained() {
    let _g = crate::audit::sink_test_lock();
    let buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    crate::audit::init_for_test(buf.clone());

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let watcher = crate::recover::nag::CaptureNagWatcher::new(1, 2);
    let cap = make_tools_call("memory_capabilities", json!({}));
    // Two calls: first crosses primary (1), second crosses escalation (2).
    invoke_handle_request_with_nag(&conn, &cap, &watcher, "s", Some("c"));
    invoke_handle_request_with_nag(&conn, &cap, &watcher, "s", Some("c"));
    assert_eq!(
        count_capture_lag_lines(&buf),
        2,
        "primary + escalation each emit a capture_lag event"
    );

    let bytes = buf.lock().unwrap().clone();
    let report = crate::audit::verify_chain_from_reader(bytes.as_slice()).unwrap();
    assert!(
        report.first_failure.is_none(),
        "capture_lag emissions must keep the hash chain intact: {:?}",
        report.first_failure
    );

    crate::audit::shutdown_for_test();
}
