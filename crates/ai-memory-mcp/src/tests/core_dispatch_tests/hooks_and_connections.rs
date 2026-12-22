// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
    #[allow(clippy::type_complexity)]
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
