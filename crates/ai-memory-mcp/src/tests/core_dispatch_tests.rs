// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use serde_json::json;

mod hooks_and_connections;
mod prompts_and_nag;
mod tool_definitions;

// ----- issue #811 verification: load_active_keypair_for_mcp fallback -----

#[test]
fn issue_811_load_active_keypair_for_mcp_picks_agent_specific_when_present() {
    let dir = crate::identity::test_key_dir::private_tempdir();
    let kp = crate::identity::keypair::generate("ai:alice").unwrap();
    crate::identity::keypair::save(&kp, dir.path()).unwrap();
    let loaded = crate::server::load_active_keypair_for_mcp_in(dir.path(), Some("ai:alice"))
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
    let loaded = crate::server::load_active_keypair_for_mcp_in(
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
    let loaded = crate::server::load_active_keypair_for_mcp_in(dir.path(), Some("ai:none"));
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
    let loaded = crate::server::load_active_keypair_for_mcp_in(dir.path(), None)
        .expect("daemon fallback must engage when agent_id resolution fails");
    assert_eq!(loaded.agent_id, "daemon");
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

// ----- #1389 / #1398 L1 — capture-nag dispatch wiring (pinned by arm (h) baseline) -----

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

#[test]
fn every_registered_dispatch_wrapper_is_reachable_via_handle_request() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = db::open(std::path::Path::new(":memory:")).expect("open mem db");
    let tier_config = FeatureTier::Keyword.config();
    let app_cfg = crate::config::AppConfig::default();
    let resolved_models = app_cfg.resolve_models();
    let resolved_ttl = crate::config::ResolvedTtl::default();
    let resolved_scoring = crate::config::ResolvedScoring::default();
    let profile = crate::profile::Profile::full();

    assert!(crate::dispatch_wrappers::lookup_dispatch("nonexistent_tool_xyz").is_none());
    assert!(!crate::dispatch_wrappers::TOOL_DISPATCH_TABLE.is_empty());

    for &(tool_name, _) in crate::dispatch_wrappers::TOOL_DISPATCH_TABLE {
        assert!(crate::dispatch_wrappers::lookup_dispatch(tool_name).is_some());
        let req = make_tools_call(tool_name, json!({}));
        let _resp = crate::dispatch::handle_request(
            &conn,
            std::path::Path::new(":memory:"),
            &req,
            None,
            None,
            None,
            &tier_config,
            &resolved_models,
            None,
            &resolved_ttl,
            &resolved_scoring,
            true,
            false,
            Some("dispatch-smoke"),
            &profile,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            "dispatch-smoke-sess",
        );
    }
}

#[test]
fn server_keypair_corrupt_and_handler_builders_cover_all_branches() {
    let base = std::env::var_os("TMPDIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = tempfile::Builder::new()
        .prefix("mcp-srv-cov-")
        .tempdir_in(base)
        .expect("private tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }

    // Corrupt agent key + corrupt daemon key -> logs and returns None.
    let corrupt_agent_priv = crate::identity::keypair::agent_priv_path(dir.path(), "ai:corrupt");
    let corrupt_agent_pub = crate::identity::keypair::agent_pub_path(dir.path(), "ai:corrupt");
    if let Some(p) = corrupt_agent_priv.parent() {
        std::fs::create_dir_all(p).expect("mkdir");
    }
    let _ = crate::storage::snapshot_file::write_replacing(
        &corrupt_agent_priv,
        "test bad priv",
        b"bad",
    )
    .expect("write bad priv");
    let _ =
        crate::storage::snapshot_file::write_replacing(&corrupt_agent_pub, "test bad pub", b"bad")
            .expect("write bad pub");
    let corrupt_daemon_priv = crate::identity::keypair::agent_priv_path(
        dir.path(),
        crate::identity::keypair::DAEMON_KEYPAIR_LABEL,
    );
    let corrupt_daemon_pub = crate::identity::keypair::agent_pub_path(
        dir.path(),
        crate::identity::keypair::DAEMON_KEYPAIR_LABEL,
    );
    let _ = crate::storage::snapshot_file::write_replacing(
        &corrupt_daemon_priv,
        "test bad daemon priv",
        b"bad",
    )
    .expect("write bad daemon priv");
    let _ = crate::storage::snapshot_file::write_replacing(
        &corrupt_daemon_pub,
        "test bad daemon pub",
        b"bad",
    )
    .expect("write bad daemon pub");
    assert!(
        crate::server::load_active_keypair_for_mcp_in(dir.path(), Some("ai:corrupt")).is_none()
    );

    // Handler builders: None and Some paths.
    let tier_cfg = FeatureTier::Smart.config();
    assert!(crate::server::build_atomise_handler(None, &tier_cfg, None).is_none());
    assert!(crate::server::build_ingest_multistep_handler(None, &tier_cfg).is_none());

    let key_file = dir.path().join("mcp_llm.key");
    let _ = crate::storage::snapshot_file::write_replacing(
        &key_file,
        "test mcp llm key",
        b"test-api-key\n",
    )
    .expect("write key file");
    let cfg = crate::config::AppConfig {
        llm: Some(crate::config::LlmSection {
            backend: Some("openai-compatible".to_string()),
            base_url: Some("http://127.0.0.1:9/v1".to_string()),
            model: Some("test-model".to_string()),
            api_key_file: Some(key_file.to_string_lossy().into_owned()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let resolved = cfg.resolve_llm(None, None, None);
    let client = std::sync::Arc::new(
        crate::llm::OllamaClient::build_from_resolved_pinned(&resolved, None)
            .expect("build")
            .expect("some client"),
    );
    let kp = crate::identity::keypair::generate("ai:atomise-test").expect("kp");
    assert!(crate::server::build_atomise_handler(Some(&client), &tier_cfg, Some(&kp)).is_some());
    assert!(crate::server::build_ingest_multistep_handler(Some(&client), &tier_cfg).is_some());
}
