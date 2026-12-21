// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// Unit tests for delta helpers, `ChainResult`/`AskUserPrompt` equality,
// eviction/observer helpers, pre-event subscription dispatch, and PE-1
// (#1885) mandatory-presence dispatch gating.

#![cfg(test)]

use super::delta::{apply_delta_to_payload, merge_delta_into};
use super::*;
use crate::hooks::config::{FailMode, HookMode};
use crate::hooks::enforce::HookEnforceMode;
use serde_json::json;
use std::path::PathBuf;

// ---- helper-function direct coverage -----------------------------------

#[test]
fn apply_delta_overwrites_top_level_object_keys() {
    let mut payload = json!({"title": "old", "untouched": "keep"});
    let delta = MemoryDelta {
        title: Some("new".into()),
        tags: Some(vec!["t".into()]),
        ..Default::default()
    };
    apply_delta_to_payload(&mut payload, &delta);
    assert_eq!(payload["title"], json!("new"));
    assert_eq!(payload["tags"], json!(["t"]));
    assert_eq!(
        payload["untouched"],
        json!("keep"),
        "untouched payload fields must survive merge"
    );
}

#[test]
fn apply_delta_replaces_non_object_payload() {
    let mut payload = json!("scalar");
    let delta = MemoryDelta {
        title: Some("recovered".into()),
        ..Default::default()
    };
    apply_delta_to_payload(&mut payload, &delta);
    assert!(payload.is_object());
    assert_eq!(payload["title"], json!("recovered"));
}

#[test]
fn merge_delta_into_overwrites_some_fields_only() {
    let mut acc = MemoryDelta {
        tags: Some(vec!["old".into()]),
        priority: Some(1),
        ..Default::default()
    };
    let incoming = MemoryDelta {
        tags: Some(vec!["new".into()]),
        title: Some("t".into()),
        ..Default::default()
    };
    merge_delta_into(&mut acc, incoming);
    assert_eq!(acc.tags.as_deref(), Some(&["new".to_string()][..]));
    assert_eq!(acc.title.as_deref(), Some("t"));
    // priority survives — incoming had None there.
    assert_eq!(acc.priority, Some(1));
}

#[tokio::test]
async fn hook_chain_fire_empty_returns_allow_directly() {
    let chain = HookChain::new(vec![]);
    let mut reg = ExecutorRegistry::new();
    let r = chain
        .fire(HookEvent::PreStore, json!({"k":"v"}), &mut reg)
        .await;
    assert_eq!(r, ChainResult::Allow);
}

#[tokio::test]
async fn fire_on_index_eviction_empty_chain_returns_allow() {
    let chain = HookChain::new(vec![]);
    let mut reg = ExecutorRegistry::new();
    let ev = EvictionEvent {
        memory_id: "1".into(),
        namespace: "test".into(),
        evicted_at: "2026-01-01T00:00:00Z".into(),
        reason: "max_entries_reached".into(),
    };
    let r = fire_on_index_eviction(&chain, &mut reg, ev).await;
    assert_eq!(r, ChainResult::Allow);
}

#[tokio::test]
async fn spawn_eviction_observer_exits_when_sender_drops() {
    let chain = Arc::new(HookChain::new(vec![]));
    let reg = ExecutorRegistry::new();
    let tx = spawn_eviction_observer(chain, reg);
    // Drop the sender — observer task should exit cleanly without
    // panicking. We can't observe the task directly, but the test
    // verifies no panic surfaces and the send-half drops cleanly.
    drop(tx);
    // Give the task a brief moment to exit.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
}

#[test]
fn chain_result_partial_eq_modified_allow_equal_deltas() {
    let a = ChainResult::ModifiedAllow(MemoryDelta {
        tags: Some(vec!["x".into()]),
        ..Default::default()
    });
    let b = ChainResult::ModifiedAllow(MemoryDelta {
        tags: Some(vec!["x".into()]),
        ..Default::default()
    });
    assert_eq!(a, b);
}

#[test]
fn chain_result_partial_eq_distinct_variants_not_equal() {
    let allow = ChainResult::Allow;
    let deny = ChainResult::Deny {
        reason: "x".into(),
        code: 500,
    };
    let ask = ChainResult::AskUser {
        queued: vec![AskUserPrompt {
            prompt: "?".into(),
            options: vec!["a".into()],
            default: None,
            origin_command: "/h".into(),
        }],
    };
    let mod_allow = ChainResult::ModifiedAllow(MemoryDelta::default());
    assert_ne!(allow, deny);
    assert_ne!(allow, ask);
    assert_ne!(allow, mod_allow);
    assert_ne!(deny, ask);
    assert_ne!(deny, mod_allow);
    assert_ne!(ask, mod_allow);
}

#[test]
fn chain_result_partial_eq_deny_different_codes_not_equal() {
    let a = ChainResult::Deny {
        reason: "x".into(),
        code: 403,
    };
    let b = ChainResult::Deny {
        reason: "x".into(),
        code: 503,
    };
    assert_ne!(a, b);
}

#[test]
fn ask_user_prompt_partial_eq_round_trip() {
    let p1 = AskUserPrompt {
        prompt: "p".into(),
        options: vec!["a".into(), "b".into()],
        default: Some("a".into()),
        origin_command: "/h".into(),
    };
    let p2 = p1.clone();
    assert_eq!(p1, p2);
}

#[test]
fn apply_delta_to_payload_does_nothing_on_empty_delta() {
    let mut payload = json!({"keep": "me"});
    apply_delta_to_payload(&mut payload, &MemoryDelta::default());
    assert_eq!(payload["keep"], json!("me"));
}

#[test]
fn merge_delta_into_overwrites_all_fields() {
    let mut acc = MemoryDelta::default();
    let incoming = MemoryDelta {
        tier: Some(crate::models::Tier::Short),
        namespace: Some("ns".into()),
        title: Some("t".into()),
        content: Some("c".into()),
        tags: Some(vec!["tag".into()]),
        priority: Some(7),
        confidence: Some(0.5),
        source: Some("src".into()),
        expires_at: Some("2026-01-01".into()),
        metadata: Some(json!({"k": "v"})),
    };
    merge_delta_into(&mut acc, incoming);
    assert!(acc.tier.is_some());
    assert_eq!(acc.namespace.as_deref(), Some("ns"));
    assert_eq!(acc.title.as_deref(), Some("t"));
    assert_eq!(acc.content.as_deref(), Some("c"));
    assert_eq!(acc.priority, Some(7));
    assert_eq!(acc.confidence, Some(0.5));
    assert_eq!(acc.source.as_deref(), Some("src"));
    assert_eq!(acc.expires_at.as_deref(), Some("2026-01-01"));
    assert_eq!(acc.metadata.as_ref().unwrap()["k"], json!("v"));
}

#[test]
fn merge_delta_into_none_fields_dont_overwrite() {
    let mut acc = MemoryDelta {
        tier: Some(crate::models::Tier::Long),
        namespace: Some("orig".into()),
        title: Some("orig-title".into()),
        content: Some("orig-content".into()),
        tags: Some(vec!["orig".into()]),
        priority: Some(1),
        confidence: Some(0.1),
        source: Some("orig-src".into()),
        expires_at: Some("orig-exp".into()),
        metadata: Some(json!({"orig": true})),
    };
    // All None — should not change anything.
    merge_delta_into(&mut acc, MemoryDelta::default());
    assert!(acc.tier.is_some());
    assert_eq!(acc.namespace.as_deref(), Some("orig"));
    assert_eq!(acc.title.as_deref(), Some("orig-title"));
    assert_eq!(acc.content.as_deref(), Some("orig-content"));
    assert_eq!(acc.priority, Some(1));
}

#[tokio::test]
async fn dispatch_event_with_hooks_pre_event_deny_skips_subscription() {
    // The G5 contract: on pre- events, if the hook chain Denies,
    // the subscription dispatch is skipped (the operation isn't
    // happening, so subscribers shouldn't see it).
    //
    // Because we can't plumb a MockExecutor through ExecutorRegistry,
    // we verify the converse cleanly: on a pre- event with an empty
    // chain (which trivially Allows), the subscription closure DOES
    // run. Coupled with the source-level Deny short-circuit branch
    // (covered by inspection / clippy), this pins the path.
    use std::sync::atomic::{AtomicBool, Ordering};
    let ran = std::sync::Arc::new(AtomicBool::new(false));
    let ran2 = ran.clone();

    let mut registry = ExecutorRegistry::new();
    let pre_chain = HookChain::new(vec![]);
    let result = dispatch_event_with_hooks(
        HookEvent::PreStore,
        json!({}),
        &pre_chain,
        &mut registry,
        move || {
            ran2.store(true, Ordering::SeqCst);
        },
    )
    .await;
    assert_eq!(result, ChainResult::Allow);
    assert!(
        ran.load(Ordering::SeqCst),
        "Allow on pre-event must let subscription dispatch run"
    );
}

// ---- PE-1 (#1885) mandatory-presence dispatch gate ---------------------

/// The core #1885 acceptance: under `enforce` with `pre_store` declared
/// required but NO hook configured, the dispatch gate a `memory_store`
/// would route through must DENY (503) — not silently Allow the write via
/// an empty chain. This is the end-to-end contract the pure helpers could
/// not assert in isolation.
#[tokio::test]
async fn dispatch_gate_denies_store_when_required_hook_absent() {
    let mut reg = ExecutorRegistry::new();
    // Operator declared pre_store REQUIRED under enforce but configured no
    // hook (misconfig / crash-loop auto-disable / etc.).
    let all_hooks: Vec<HookConfig> = vec![];
    let required = [HookEvent::PreStore];
    let store_payload = json!({"title": "secret", "namespace": "default", "content": "x"});

    let result = dispatch_pre_event_enforced(
        HookEvent::PreStore,
        store_payload,
        &["default".to_string()],
        &all_hooks,
        HookEnforceMode::Enforce,
        &required,
        &mut reg,
    )
    .await;

    match result {
        ChainResult::Deny { code, reason } => {
            assert_eq!(code, 503, "enforce presence-gap denies with 503");
            assert!(
                reason.contains("pre_store"),
                "deny reason names the required event: {reason}"
            );
        }
        other => {
            panic!("enforce + required pre_store + no hook must DENY a store, got {other:?}")
        }
    }
}

/// A present-but-DISABLED required hook does not satisfy presence — the
/// gate still denies (a crash-loop-disabled governance hook must not open
/// the write path).
#[tokio::test]
async fn dispatch_gate_denies_when_required_hook_disabled() {
    let mut reg = ExecutorRegistry::new();
    let disabled = HookConfig {
        event: HookEvent::PreStore,
        command: PathBuf::from("/bin/governance"),
        priority: 0,
        timeout_ms: 1_000,
        mode: HookMode::Exec,
        enabled: false,
        namespace: "*".into(),
        fail_mode: FailMode::Closed,
    };
    let all_hooks = vec![disabled];
    let required = [HookEvent::PreStore];

    let result = dispatch_pre_event_enforced(
        HookEvent::PreStore,
        json!({}),
        &[],
        &all_hooks,
        HookEnforceMode::Enforce,
        &required,
        &mut reg,
    )
    .await;
    assert!(
        matches!(result, ChainResult::Deny { code: 503, .. }),
        "a disabled required hook must not satisfy presence: {result:?}"
    );
}

/// Default `off` mode is byte-identical to pre-#1734: even with a required
/// event + no hook, the gate Allows (empty chain → Allow).
#[tokio::test]
async fn dispatch_gate_off_mode_allows_missing_hook() {
    let mut reg = ExecutorRegistry::new();
    let required = [HookEvent::PreStore];
    let result = dispatch_pre_event_enforced(
        HookEvent::PreStore,
        json!({}),
        &[],
        &[],
        HookEnforceMode::Off,
        &required,
        &mut reg,
    )
    .await;
    assert_eq!(result, ChainResult::Allow, "off → no enforcement");
}

/// `advisory` warns but Allows (the safe-rollout soak rung) — the gate
/// returns Allow from the empty chain after the presence WARN.
#[tokio::test]
async fn dispatch_gate_advisory_allows_missing_hook() {
    let mut reg = ExecutorRegistry::new();
    let required = [HookEvent::PreStore];
    let result = dispatch_pre_event_enforced(
        HookEvent::PreStore,
        json!({}),
        &[],
        &[],
        HookEnforceMode::Advisory,
        &required,
        &mut reg,
    )
    .await;
    assert_eq!(result, ChainResult::Allow, "advisory → allow (soak rung)");
}

/// An event NOT declared required is never gated even under enforce.
#[tokio::test]
async fn dispatch_gate_non_required_event_allows() {
    let mut reg = ExecutorRegistry::new();
    let required = [HookEvent::PreDelete]; // pre_store NOT required
    let result = dispatch_pre_event_enforced(
        HookEvent::PreStore,
        json!({}),
        &[],
        &[],
        HookEnforceMode::Enforce,
        &required,
        &mut reg,
    )
    .await;
    assert_eq!(result, ChainResult::Allow);
}

#[cfg(unix)]
fn write_exec_script(dir: &tempfile::TempDir, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    crate::governance::wire_check::ensure_installed_for_test();
    let path = dir.path().join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write hook script");
    let mut perms = std::fs::metadata(&path).expect("metadata").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).expect("chmod +x");
    path
}

#[cfg(unix)]
fn exec_cfg(
    event: HookEvent,
    command: PathBuf,
    timeout_ms: u32,
    fail_mode: FailMode,
) -> HookConfig {
    HookConfig {
        event,
        command,
        priority: 0,
        timeout_ms,
        mode: HookMode::Exec,
        enabled: true,
        namespace: "*".into(),
        fail_mode,
    }
}

#[tokio::test]
async fn dispatch_event_with_hooks_post_event_runs_subscription_before_chain() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let ran = Arc::new(AtomicBool::new(false));
    let ran2 = ran.clone();
    let mut registry = ExecutorRegistry::new();
    let chain = HookChain::new(vec![]);
    let result = dispatch_event_with_hooks(
        HookEvent::PostStore,
        json!({"id": "m1"}),
        &chain,
        &mut registry,
        move || {
            ran2.store(true, Ordering::SeqCst);
        },
    )
    .await;
    assert_eq!(result, ChainResult::Allow);
    assert!(ran.load(Ordering::SeqCst));
}

#[cfg(unix)]
#[tokio::test]
async fn dispatch_event_with_hooks_pre_event_deny_skips_subscription_real_hook() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().expect("tempdir");
    let deny_script = write_exec_script(
        &dir,
        "deny.sh",
        "cat >/dev/null\nprintf '{\"action\":\"deny\",\"reason\":\"policy\",\"code\":403}\\n'",
    );
    let chain = HookChain::new(vec![exec_cfg(
        HookEvent::PreStore,
        deny_script,
        10_000,
        FailMode::Closed,
    )]);
    let mut registry = ExecutorRegistry::new();
    let ran = Arc::new(AtomicBool::new(false));
    let ran2 = ran.clone();
    let result = dispatch_event_with_hooks(
        HookEvent::PreStore,
        json!({}),
        &chain,
        &mut registry,
        move || {
            ran2.store(true, Ordering::SeqCst);
        },
    )
    .await;
    assert!(matches!(result, ChainResult::Deny { code: 403, .. }));
    assert!(
        !ran.load(Ordering::SeqCst),
        "pre-event deny must skip closure"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn fire_scoped_ask_user_and_modify_and_allow_clear() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ask_script = write_exec_script(
        &dir,
        "ask.sh",
        "cat >/dev/null\nprintf '{\"action\":\"ask_user\",\"prompt\":\"proceed?\",\"options\":[\"yes\",\"no\"],\"default\":\"yes\"}\\n'",
    );
    let mod_script = write_exec_script(
        &dir,
        "modify.sh",
        "cat >/dev/null\nprintf '{\"action\":\"modify\",\"delta\":{\"title\":\"patched\"}}\\n'",
    );
    let mut reg = ExecutorRegistry::new();

    let ask_chain = HookChain::new(vec![exec_cfg(
        HookEvent::PreStore,
        ask_script.clone(),
        10_000,
        FailMode::Open,
    )]);
    let res = ask_chain
        .fire(HookEvent::PreStore, json!({}), &mut reg)
        .await;
    match res {
        ChainResult::AskUser { queued } => {
            assert_eq!(queued.len(), 1);
            assert_eq!(queued[0].prompt, "proceed?");
            assert_eq!(queued[0].default.as_deref(), Some("yes"));
        }
        other => panic!("expected AskUser, got {other:?}"),
    }

    let mut cfg1 = exec_cfg(HookEvent::PreStore, ask_script, 10_000, FailMode::Open);
    cfg1.priority = 2;
    let mut cfg2 = exec_cfg(HookEvent::PreStore, mod_script, 10_000, FailMode::Open);
    cfg2.priority = 1;
    let mod_chain = HookChain::new(vec![cfg1, cfg2]);
    let res2 = mod_chain
        .fire(HookEvent::PreStore, json!({"title": "old"}), &mut reg)
        .await;
    assert_eq!(
        res2,
        ChainResult::ModifiedAllow(MemoryDelta {
            title: Some("patched".into()),
            ..Default::default()
        })
    );
}

#[cfg(unix)]
#[tokio::test]
async fn fire_scoped_timeout_open_and_closed_503() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slow_script = write_exec_script(&dir, "slow.sh", "sleep 2");
    let slow_spelling = slow_script.display().to_string();
    let mut reg = ExecutorRegistry::new();

    let open_chain = HookChain::new(vec![exec_cfg(
        HookEvent::PreStore,
        slow_script.clone(),
        80,
        FailMode::Open,
    )]);
    let open_res = open_chain
        .fire(HookEvent::PreStore, json!({}), &mut reg)
        .await;
    assert_eq!(open_res, ChainResult::Allow);

    let closed_chain = HookChain::new(vec![exec_cfg(
        HookEvent::PreStore,
        slow_script,
        80,
        FailMode::Closed,
    )]);
    let closed_res = closed_chain
        .fire(HookEvent::PreStore, json!({}), &mut reg)
        .await;
    match closed_res {
        ChainResult::Deny { code, reason } => {
            assert_eq!(code, 503);
            assert!(
                !reason.contains(&slow_spelling),
                "#3708: command path must not leak in deny reason: {reason}"
            );
        }
        other => panic!("expected Deny 503, got {other:?}"),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn fire_scoped_class_deadline_exhausted_open_and_closed_504() {
    let dir = tempfile::tempdir().expect("tempdir");
    let deadline_ms = u32::try_from(
        crate::hooks::timeouts::class_deadline_for_event(HookEvent::PreRecallExpand).as_millis(),
    )
    .unwrap_or(500);
    let sleep_secs = (deadline_ms / 1_000) + 2;
    let slow_script = write_exec_script(&dir, "slow_ev.sh", &format!("sleep {sleep_secs}"));
    let allow_script = write_exec_script(&dir, "allow_ev.sh", "printf '{\"action\":\"allow\"}\\n'");
    let mut reg = ExecutorRegistry::new();

    let mut h1 = exec_cfg(
        HookEvent::PreRecallExpand,
        slow_script.clone(),
        deadline_ms.saturating_add(1_000),
        FailMode::Open,
    );
    h1.priority = 3;
    let mut h2_pad = exec_cfg(HookEvent::PreRecallExpand, slow_script, 500, FailMode::Open);
    h2_pad.priority = 2;
    let mut h3_open = exec_cfg(
        HookEvent::PreRecallExpand,
        allow_script.clone(),
        500,
        FailMode::Open,
    );
    h3_open.priority = 1;
    let open_chain = HookChain::new(vec![h1.clone(), h2_pad.clone(), h3_open]);
    assert_eq!(
        open_chain
            .fire(HookEvent::PreRecallExpand, json!({}), &mut reg)
            .await,
        ChainResult::Allow
    );

    let mut h3_closed = exec_cfg(
        HookEvent::PreRecallExpand,
        allow_script,
        500,
        FailMode::Closed,
    );
    h3_closed.priority = 1;
    let closed_chain = HookChain::new(vec![h1, h2_pad, h3_closed]);
    let res = closed_chain
        .fire(HookEvent::PreRecallExpand, json!({}), &mut reg)
        .await;
    assert!(
        matches!(res, ChainResult::Deny { code: 504, .. }),
        "expected Deny 504 after exhausting class deadline ({deadline_ms}ms), got {res:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn observers_drain_real_allow_hook_and_exit_on_drop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("fired.txt");
    let allow_script = write_exec_script(
        &dir,
        "allow_mark.sh",
        &format!(
            "printf 'x' >> '{}'\nprintf '{{\"action\":\"allow\"}}\\n'",
            marker.display()
        ),
    );

    let ev_chain = Arc::new(HookChain::new(vec![exec_cfg(
        HookEvent::OnIndexEviction,
        allow_script.clone(),
        1_000,
        FailMode::Open,
    )]));
    let ev_tx = spawn_eviction_observer(ev_chain, ExecutorRegistry::new());
    ev_tx
        .send(EvictionEvent::new("m1", "ns", "max_entries_reached"))
        .expect("send eviction event");
    drop(ev_tx);

    let post_chain = Arc::new(HookChain::new(vec![exec_cfg(
        HookEvent::PostStore,
        allow_script,
        1_000,
        FailMode::Open,
    )]));
    let post_tx =
        spawn_post_event_observer(post_chain, ExecutorRegistry::new(), HookEvent::PostStore);
    post_tx
        .send(json!({"memory_id": "m2"}))
        .expect("send post event");
    drop(post_tx);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if std::fs::read_to_string(&marker)
            .map(|s| s.len() >= 2)
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let fired = std::fs::read_to_string(&marker).unwrap_or_default();
    assert_eq!(fired.len(), 2, "both observers should fire their hook");
}

// ---------------------------------------------------------------------------
// Coverage top-up (#10779 / cov-topup-i): chain.rs + payload.rs + observers.rs
// ---------------------------------------------------------------------------

#[test]
fn cov_i_payload_namespaces_and_stamp_namespaces_all_arms() {
    use super::payload::{PAYLOAD_KEY_NAMESPACE, PAYLOAD_KEY_NAMESPACES, stamp_namespaces};

    // Array with blank + non-string + valid entries keeps only valid.
    let v = json!({ PAYLOAD_KEY_NAMESPACES: ["", "   ", 42, "alpha", "beta"] });
    assert_eq!(payload_namespaces(&v), vec!["alpha", "beta"]);

    // Array with only blank/non-string falls back to scalar namespace.
    let v = json!({ PAYLOAD_KEY_NAMESPACES: [" ", 7], PAYLOAD_KEY_NAMESPACE: "fallback" });
    assert_eq!(payload_namespaces(&v), vec!["fallback"]);

    // Blank scalar / missing / non-object return empty.
    assert!(payload_namespaces(&json!({ PAYLOAD_KEY_NAMESPACE: "   " })).is_empty());
    assert!(payload_namespaces(&json!({})).is_empty());
    assert!(payload_namespaces(&json!("scalar")).is_empty());

    // stamp_namespaces on non-object is a no-op.
    let mut scalar = json!(123);
    stamp_namespaces(&mut scalar, &["ns".to_string()]);
    assert_eq!(scalar, json!(123));

    // Empty slice drops `namespaces` while preserving caller's scalar `namespace`.
    let mut empty_case = json!({ PAYLOAD_KEY_NAMESPACE: "", PAYLOAD_KEY_NAMESPACES: ["spoof"] });
    stamp_namespaces(&mut empty_case, &[]);
    assert_eq!(empty_case.get(PAYLOAD_KEY_NAMESPACE), Some(&json!("")));
    assert!(empty_case.get(PAYLOAD_KEY_NAMESPACES).is_none());

    // Single entry overwrites scalar and removes array.
    let mut one_case =
        json!({ PAYLOAD_KEY_NAMESPACE: "spoof", PAYLOAD_KEY_NAMESPACES: ["a", "b"] });
    stamp_namespaces(&mut one_case, &["real".to_string()]);
    assert_eq!(one_case.get(PAYLOAD_KEY_NAMESPACE), Some(&json!("real")));
    assert!(one_case.get(PAYLOAD_KEY_NAMESPACES).is_none());

    // Multiple entries stamp both scalar [0] and array.
    let mut many_case = json!({ PAYLOAD_KEY_NAMESPACE: "spoof" });
    stamp_namespaces(&mut many_case, &["ns1".to_string(), "ns2".to_string()]);
    assert_eq!(many_case.get(PAYLOAD_KEY_NAMESPACE), Some(&json!("ns1")));
    assert_eq!(
        many_case.get(PAYLOAD_KEY_NAMESPACES),
        Some(&json!(["ns1", "ns2"]))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cov_i_observers_and_dispatch_pre_event_unresolved_namespace_deny() {
    use super::observers::{build_post_event_runtime, recv_next_eviction, spawn_eviction_rx};
    use crate::hooks::enforce::HookEnforceMode;

    // Sender drop terminates recv_next_eviction cleanly.
    let (tx, rx) = spawn_eviction_rx();
    drop(tx);
    assert!(recv_next_eviction(&rx).await.is_none());

    // Post-event runtime builds successfully (dropped on a dedicated non-async thread).
    assert!(
        std::thread::spawn(|| build_post_event_runtime(HookEvent::PostStore).is_some())
            .join()
            .expect("join runtime builder")
    );

    // Unresolved namespace + scoped hook under enforce denies closed.
    let dir = tempfile::TempDir::new().expect("tempdir");
    let allow = write_exec_script(
        &dir,
        "allow_scoped.sh",
        "cat >/dev/null\nprintf '{\"decision\":\"allow\"}\\n'\n",
    );
    let mut scoped = exec_cfg(HookEvent::PreStore, allow, 1_000, FailMode::Open);
    scoped.namespace = "team/*".to_string();
    let mut reg = ExecutorRegistry::new();
    let deny = dispatch_pre_event_enforced(
        HookEvent::PreStore,
        json!({"content": "x"}),
        &[],
        &[scoped.clone()],
        HookEnforceMode::Enforce,
        &[HookEvent::PreStore],
        &mut reg,
    )
    .await;
    assert!(matches!(deny, ChainResult::Deny { code: 503, .. }));

    // Multi-namespace stamp path + hooks() accessor + fire_on_index_eviction non-empty chain.
    let chain = HookChain::new(vec![scoped]);
    assert!(!chain.hooks().is_empty());
    let ev_res = fire_on_index_eviction(
        &chain,
        &mut reg,
        EvictionEvent::new("m1", "other", "max_entries_reached"),
    )
    .await;
    assert_eq!(ev_res, ChainResult::Allow);
}
