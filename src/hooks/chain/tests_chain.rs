// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// Unit tests for `HookChain` ordering, namespace scoping, first-deny-wins,
// modify accumulation, fail-open/fail-closed crash handling, and AskUser
// queueing.

use super::delta::{apply_delta_to_payload, merge_delta_into};
use super::*;
use crate::hooks::config::{FailMode, HookMode};
use crate::hooks::decision::ModifyPayload;
use crate::hooks::executor::{
    ExecutorError, ExecutorMetrics, HookExecutor, Result as ExecutorResult,
};
use serde_json::json;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

// ---- Test executor: deterministic, in-process replacement ----------------
//
// We can't spawn real subprocesses in unit tests (the integration
// tests in `tests/hooks_executor_test.rs` cover that). The chain
// logic is decoupled from the executor implementation via the
// `HookExecutor` trait, so we plug a `MockExecutor` that returns
// a scripted decision (or error) per fire and counts how often it
// was invoked.
//
// The mock has to be installed into an `ExecutorRegistry`;
// `ExecutorRegistry::get` chooses between `ExecExecutor` /
// `DaemonExecutor` based on `HookConfig.mode` and there's no
// public hook for swapping in a custom executor. We work around
// by building a "registry" ad-hoc in the test — see
// `mock_registry` below.

enum Scripted {
    Decision(HookDecision),
    Error,
}

struct MockExecutor {
    responses: Mutex<Vec<Scripted>>,
    fire_count: AtomicUsize,
    seen_payloads: Mutex<Vec<Value>>,
}

impl MockExecutor {
    fn new(responses: Vec<Scripted>) -> Self {
        Self {
            responses: Mutex::new(responses),
            fire_count: AtomicUsize::new(0),
            seen_payloads: Mutex::new(Vec::new()),
        }
    }
}

impl HookExecutor for MockExecutor {
    fn fire<'a>(
        &'a self,
        _event: HookEvent,
        payload: Value,
    ) -> Pin<Box<dyn std::future::Future<Output = ExecutorResult<HookDecision>> + Send + 'a>> {
        self.fire_count.fetch_add(1, Ordering::SeqCst);
        self.seen_payloads.lock().unwrap().push(payload);
        let mut responses = self.responses.lock().unwrap();
        // Pop the next scripted response; default to Allow if
        // the test under-supplied (defensive — a test that
        // expects N fires should script N responses).
        let next = if responses.is_empty() {
            Scripted::Decision(HookDecision::Allow)
        } else {
            responses.remove(0)
        };
        Box::pin(async move {
            match next {
                Scripted::Decision(d) => Ok(d),
                Scripted::Error => Err(ExecutorError::Decode {
                    reason: "mock: scripted error".into(),
                }),
            }
        })
    }

    fn metrics(&self) -> ExecutorMetrics {
        ExecutorMetrics {
            events_fired: self.fire_count.load(Ordering::SeqCst) as u64,
            events_dropped: 0,
            mean_latency_us: 0,
        }
    }
}

// Build a `HookChain` and a registry-shaped lookup over `MockExecutor`s.
// `ExecutorRegistry` doesn't expose an "insert this executor"
// API (its constructor builds Exec/Daemon executors from the
// mode tag), so we drive `HookChain::fire` with a custom
// dispatch loop in the tests below — the chain's logic lives
// in pure code paths anyway (decision merging, ordering, fail-mode
// handling) and is exercised end-to-end via the chain's
// helpers we expose for tests.

fn make_cfg(priority: i32, fail_mode: FailMode, command: &str) -> HookConfig {
    HookConfig {
        event: HookEvent::PreStore,
        command: PathBuf::from(command),
        priority,
        timeout_ms: 1_000,
        mode: HookMode::Exec,
        enabled: true,
        namespace: "*".into(),
        fail_mode,
    }
}

/// Drive a chain of (cfg, mock-executor) pairs. Mirrors what
/// `HookChain::fire` does internally but talks to mocks instead
/// of the real `ExecutorRegistry`. We re-use the chain's pure
/// helpers (`apply_delta_to_payload`, `merge_delta_into`) so the
/// tested code path is the production one for everything except
/// the executor adapter.
async fn drive_with_mocks(
    event: HookEvent,
    payload: Value,
    steps: Vec<(HookConfig, Arc<MockExecutor>)>,
) -> ChainResult {
    // Sort priority-desc to mirror HookChain::new behaviour.
    let mut sorted = steps;
    sorted.sort_by(|a, b| b.0.priority.cmp(&a.0.priority));

    let mut current_payload = payload;
    let mut accumulated_delta = MemoryDelta::default();
    let mut modified = false;
    let mut askuser_queue: Vec<AskUserPrompt> = Vec::new();

    for (hook_index, (cfg, executor)) in sorted.into_iter().enumerate() {
        let fire_result = executor.fire(event, current_payload.clone()).await;
        let decision = match fire_result {
            Ok(d) => d.degrade_modify_for_post_event(event),
            Err(e) => match cfg.fail_mode {
                FailMode::Open => HookDecision::Allow,
                FailMode::Closed => {
                    // #3708 — this POST-EVENT arm had NO operator log line,
                    // so the caller-facing `reason` was the ONLY place the
                    // error text went. Redacting it without adding the log
                    // would make a post-event hook failure undiagnosable,
                    // so the `warn!` lands together with the closed
                    // vocabulary, matching the pre-event arm above.
                    tracing::warn!(
                        command = %cfg.command.display(),
                        event = ?event,
                        error = %e,
                        "hooks: post-event chain hook errored; fail_mode=closed, denying"
                    );
                    return ChainResult::Deny {
                        // #3708 — index, not the operator's command path.
                        reason: format!(
                            "hook #{hook_index} errored under fail_mode=closed: {}",
                            crate::hooks::executor::caller_safe_kind(&e)
                        ),
                        code: 503,
                    };
                }
            },
        };

        match decision {
            HookDecision::Allow => {
                askuser_queue.clear();
            }
            HookDecision::Modify(mp) => {
                apply_delta_to_payload(&mut current_payload, &mp.delta);
                merge_delta_into(&mut accumulated_delta, mp.delta);
                modified = true;
                askuser_queue.clear();
            }
            HookDecision::Deny { reason, code } => {
                return ChainResult::Deny { reason, code };
            }
            HookDecision::AskUser {
                prompt,
                options,
                default,
            } => {
                askuser_queue.push(AskUserPrompt {
                    prompt,
                    options,
                    default,
                    origin_command: cfg.command.display().to_string(),
                });
            }
        }
    }

    if !askuser_queue.is_empty() {
        ChainResult::AskUser {
            queued: askuser_queue,
        }
    } else if modified {
        ChainResult::ModifiedAllow(accumulated_delta)
    } else {
        ChainResult::Allow
    }
}

// ---- ordering -----------------------------------------------------------

#[test]
fn priority_desc_sort_stable_on_ties() {
    let hooks = vec![
        make_cfg(50, FailMode::Open, "/bin/a"),
        make_cfg(100, FailMode::Open, "/bin/b"),
        make_cfg(50, FailMode::Open, "/bin/c"), // tie with /bin/a
        make_cfg(0, FailMode::Open, "/bin/d"),
    ];
    let chain = HookChain::new(hooks);
    let order: Vec<_> = chain
        .hooks()
        .iter()
        .map(|h| h.command.display().to_string())
        .collect();
    // Expect 100, 50 (a — first in input), 50 (c), 0
    assert_eq!(order, vec!["/bin/b", "/bin/a", "/bin/c", "/bin/d"]);
}

#[test]
fn for_event_filters_disabled_and_other_events() {
    let mut wrong_event = make_cfg(100, FailMode::Open, "/bin/wrong");
    wrong_event.event = HookEvent::PostStore;
    let mut disabled = make_cfg(50, FailMode::Open, "/bin/off");
    disabled.enabled = false;
    let kept = make_cfg(0, FailMode::Open, "/bin/keep");

    let all = vec![wrong_event, disabled, kept];
    let chain = HookChain::for_event(&all, HookEvent::PreStore);
    assert_eq!(chain.hooks().len(), 1);
    assert_eq!(chain.hooks()[0].command, PathBuf::from("/bin/keep"));
}

#[tokio::test]
async fn fire_skips_hook_scoped_out_of_namespace() {
    // FBL-29 — a hook scoped `namespace = "team/*"` must NOT fire on a
    // write into `personal/notes`. The hook is `fail_mode = Closed` with a
    // nonexistent command: if the namespace gate skips it (correct), the
    // chain returns Allow WITHOUT ever spawning; if the gate were absent it
    // would try to exec the missing command, error, and — under Closed —
    // Deny. Asserting Allow proves the scoped-out hook was skipped.
    let mut scoped = make_cfg(0, FailMode::Closed, "/nonexistent/deny-hook-bin");
    scoped.namespace = "team/*".to_string();
    let chain = HookChain::new(vec![scoped]);
    let mut registry = ExecutorRegistry::new();

    let out_of_scope = chain
        .fire(
            HookEvent::PreStore,
            json!({ "namespace": "personal/notes", "title": "t", "content": "c" }),
            &mut registry,
        )
        .await;
    assert!(
        matches!(out_of_scope, ChainResult::Allow),
        "a team/* hook must not fire (Modify/Deny) on a personal/notes write; got {out_of_scope:?}"
    );

    // A namespace-less payload also leaves a scoped hook dormant.
    let no_ns = chain
        .fire(
            HookEvent::PreStore,
            json!({ "title": "t", "content": "c" }),
            &mut registry,
        )
        .await;
    assert!(
        matches!(no_ns, ChainResult::Allow),
        "a scoped hook must not fire on a namespace-less payload; got {no_ns:?}"
    );
}

// ---- first-deny-wins ----------------------------------------------------

#[tokio::test]
async fn three_hooks_first_denies_chain_stops() {
    let high = (
        make_cfg(100, FailMode::Open, "/bin/high"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Deny {
                reason: "redact required".into(),
                code: 451,
            },
        )])),
    );
    // The mid + low hooks must NOT be invoked.
    let mid = (
        make_cfg(50, FailMode::Open, "/bin/mid"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Allow,
        )])),
    );
    let low = (
        make_cfg(0, FailMode::Open, "/bin/low"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Allow,
        )])),
    );

    let high_count = high.1.clone();
    let mid_count = mid.1.clone();
    let low_count = low.1.clone();

    let result = drive_with_mocks(
        HookEvent::PreStore,
        json!({"title": "x"}),
        vec![mid, low, high], // shuffled input — sort is the unit under test
    )
    .await;

    match result {
        ChainResult::Deny { reason, code } => {
            assert_eq!(reason, "redact required");
            assert_eq!(code, 451);
        }
        other => panic!("expected Deny, got {other:?}"),
    }
    assert_eq!(high_count.fire_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        mid_count.fire_count.load(Ordering::SeqCst),
        0,
        "mid-priority hook fired despite earlier Deny"
    );
    assert_eq!(
        low_count.fire_count.load(Ordering::SeqCst),
        0,
        "low-priority hook fired despite earlier Deny"
    );
}

// ---- modify accumulation ------------------------------------------------

#[tokio::test]
async fn three_hooks_all_modify_compose_into_final_delta() {
    let h1 = (
        make_cfg(100, FailMode::Open, "/bin/h1"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Modify(ModifyPayload {
                delta: MemoryDelta {
                    tags: Some(vec!["redacted".into()]),
                    ..Default::default()
                },
            }),
        )])),
    );
    let h2 = (
        make_cfg(50, FailMode::Open, "/bin/h2"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Modify(ModifyPayload {
                delta: MemoryDelta {
                    priority: Some(9),
                    ..Default::default()
                },
            }),
        )])),
    );
    let h3 = (
        make_cfg(0, FailMode::Open, "/bin/h3"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Modify(ModifyPayload {
                delta: MemoryDelta {
                    title: Some("rewritten".into()),
                    // Override h1's tags — last writer wins.
                    tags: Some(vec!["audited".into()]),
                    ..Default::default()
                },
            }),
        )])),
    );

    let h2_seen = h2.1.clone();
    let h3_seen = h3.1.clone();

    let result = drive_with_mocks(
        HookEvent::PreStore,
        json!({"title": "original", "content": "original"}),
        vec![h1, h2, h3],
    )
    .await;

    match result {
        ChainResult::ModifiedAllow(d) => {
            // Last-writer-wins: h3's tags override h1's.
            assert_eq!(d.tags.as_deref(), Some(&["audited".to_string()][..]));
            // h2 contributed priority that no later hook touched.
            assert_eq!(d.priority, Some(9));
            // h3 contributed title.
            assert_eq!(d.title.as_deref(), Some("rewritten"));
            // No hook touched content — accumulator stays None.
            assert!(d.content.is_none());
        }
        other => panic!("expected ModifiedAllow, got {other:?}"),
    }

    // h2 must have seen h1's "redacted" tag in its payload —
    // i.e. later hooks see the latest delta.
    let h2_payload = h2_seen.seen_payloads.lock().unwrap()[0].clone();
    assert_eq!(h2_payload["tags"], json!(["redacted"]));
    // h3 must have seen h2's priority bump in its payload.
    let h3_payload = h3_seen.seen_payloads.lock().unwrap()[0].clone();
    assert_eq!(h3_payload["priority"], json!(9));
    assert_eq!(h3_payload["tags"], json!(["redacted"]));
}

// ---- crash / fail-open / fail-closed -----------------------------------

#[tokio::test]
async fn hook_crash_default_fail_open_continues_as_allow() {
    let crashy = (
        make_cfg(100, FailMode::Open, "/bin/crashy"),
        Arc::new(MockExecutor::new(vec![Scripted::Error])),
    );
    let calm = (
        make_cfg(50, FailMode::Open, "/bin/calm"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Allow,
        )])),
    );

    let calm_count = calm.1.clone();

    let result = drive_with_mocks(HookEvent::PreStore, json!({}), vec![crashy, calm]).await;
    assert_eq!(result, ChainResult::Allow);
    assert_eq!(
        calm_count.fire_count.load(Ordering::SeqCst),
        1,
        "fail-open must let the chain continue"
    );
}

#[tokio::test]
async fn hook_crash_fail_closed_yields_deny_503() {
    let crashy = (
        make_cfg(100, FailMode::Closed, "/bin/strict"),
        Arc::new(MockExecutor::new(vec![Scripted::Error])),
    );
    let calm = (
        make_cfg(50, FailMode::Open, "/bin/calm"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Allow,
        )])),
    );
    let calm_count = calm.1.clone();

    let result = drive_with_mocks(HookEvent::PreStore, json!({}), vec![crashy, calm]).await;
    match result {
        ChainResult::Deny { reason, code } => {
            assert_eq!(code, 503);
            // #3708 — this used to assert the reason CONTAINS "/bin/strict",
            // i.e. it required the operator's command PATH in a caller-facing
            // string. That encoded the defect as a requirement. The intent
            // (name the failing hook) is legitimate and is now served by the
            // chain INDEX, which an operator can map from their own config
            // and which tells a caller nothing they did not supply.
            assert!(
                reason.contains("hook #"),
                "deny reason should name the failing hook by index: {reason}"
            );
            assert!(
                !reason.contains("/bin/strict"),
                "#3708: the operator command path must NOT reach the caller: {reason}"
            );
            assert!(
                reason.contains("fail_mode=closed"),
                "deny reason should name the posture: {reason}"
            );
        }
        other => panic!("expected Deny, got {other:?}"),
    }
    assert_eq!(
        calm_count.fire_count.load(Ordering::SeqCst),
        0,
        "fail-closed must short-circuit the chain"
    );
}

// ---- AskUser queueing ---------------------------------------------------

#[tokio::test]
async fn two_askusers_then_allow_queue_dropped() {
    let ask1 = (
        make_cfg(100, FailMode::Open, "/bin/ask1"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::AskUser {
                prompt: "promote?".into(),
                options: vec!["yes".into(), "no".into()],
                default: Some("no".into()),
            },
        )])),
    );
    let ask2 = (
        make_cfg(50, FailMode::Open, "/bin/ask2"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::AskUser {
                prompt: "tag PII?".into(),
                options: vec!["yes".into(), "no".into()],
                default: None,
            },
        )])),
    );
    // First non-AskUser wins — Allow at priority 0 should override
    // the queue and result in ChainResult::Allow.
    let allow = (
        make_cfg(0, FailMode::Open, "/bin/allow"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Allow,
        )])),
    );

    let result = drive_with_mocks(HookEvent::PreStore, json!({}), vec![ask1, ask2, allow]).await;
    assert_eq!(
        result,
        ChainResult::Allow,
        "later Allow must override queued AskUsers"
    );
}

#[tokio::test]
async fn askuser_queue_surfaces_when_no_clear_winner() {
    let ask1 = (
        make_cfg(100, FailMode::Open, "/bin/ask1"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::AskUser {
                prompt: "promote?".into(),
                options: vec!["yes".into(), "no".into()],
                default: Some("no".into()),
            },
        )])),
    );
    let ask2 = (
        make_cfg(50, FailMode::Open, "/bin/ask2"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::AskUser {
                prompt: "tag PII?".into(),
                options: vec!["yes".into(), "no".into()],
                default: None,
            },
        )])),
    );
    let allow_filler = (
        make_cfg(75, FailMode::Open, "/bin/filler"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::Allow,
        )])),
    );

    // Even with an Allow in the chain, if the LAST run hooks are
    // AskUsers (priority 50 runs after priority 75), the queue
    // wins. Priority order: 100 (ask1), 75 (allow), 50 (ask2).
    // ask1 queues, allow clears, ask2 re-queues, end-of-chain →
    // AskUser with one entry.
    let result = drive_with_mocks(
        HookEvent::PreStore,
        json!({}),
        vec![ask1, allow_filler, ask2],
    )
    .await;
    match result {
        ChainResult::AskUser { queued } => {
            assert_eq!(queued.len(), 1);
            assert_eq!(queued[0].prompt, "tag PII?");
            assert_eq!(queued[0].origin_command, "/bin/ask2");
        }
        other => panic!("expected AskUser, got {other:?}"),
    }
}

#[tokio::test]
async fn two_askusers_only_yields_two_queued() {
    let ask1 = (
        make_cfg(100, FailMode::Open, "/bin/ask1"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::AskUser {
                prompt: "first?".into(),
                options: vec!["a".into(), "b".into()],
                default: None,
            },
        )])),
    );
    let ask2 = (
        make_cfg(50, FailMode::Open, "/bin/ask2"),
        Arc::new(MockExecutor::new(vec![Scripted::Decision(
            HookDecision::AskUser {
                prompt: "second?".into(),
                options: vec!["x".into(), "y".into()],
                default: Some("x".into()),
            },
        )])),
    );
    let result = drive_with_mocks(HookEvent::PreStore, json!({}), vec![ask1, ask2]).await;
    match result {
        ChainResult::AskUser { queued } => {
            assert_eq!(queued.len(), 2);
            assert_eq!(queued[0].prompt, "first?");
            assert_eq!(queued[1].prompt, "second?");
            assert_eq!(queued[1].default.as_deref(), Some("x"));
        }
        other => panic!("expected AskUser, got {other:?}"),
    }
}

// ---- empty chain --------------------------------------------------------

#[tokio::test]
async fn empty_chain_returns_allow() {
    let result = drive_with_mocks(HookEvent::PreStore, json!({}), vec![]).await;
    assert_eq!(result, ChainResult::Allow);
}
