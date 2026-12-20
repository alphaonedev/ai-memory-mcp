// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Focused coverage tests for `hooks::chain`.

#![cfg(all(test, unix))]

use super::*;
use crate::hooks::config::{FailMode, HookMode};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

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

fn write_script(dir: &tempfile::TempDir, name: &str, body: &str) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write hook script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod hook script");
    path
}

/// Exercises all four `tracing::warn!` arms in `HookChain::fire_scoped`
/// (hook error under Open/Closed, and class deadline exhausted under
/// Open/Closed) inside an isolated child with a WARN-level subscriber (#4090).
#[test]
fn cov_l_warn_logs_for_error_and_deadline_exhaustion() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "hooks::chain::cov_l_tests::cov_l_warn_logs_for_error_and_deadline_exhaustion",
    ) {
        return;
    }
    crate::governance::wire_check::ensure_installed_for_test();
    let (subscriber, buf) = crate::test_support::error_debug_capture();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let fail_script = write_script(&dir, "fail.sh", "cat >/dev/null\nexit 7");
            let slow_script = write_script(&dir, "slow.sh", "sleep 0.3");
            let ok_script = write_script(
                &dir,
                "ok.sh",
                "cat >/dev/null\nprintf '{\"action\":\"allow\"}\\n'",
            );

            // 1. FailMode::Open hook error degrades to Allow.
            let mut reg = ExecutorRegistry::new();
            let open_err = HookChain::new(vec![exec_cfg(
                HookEvent::PostStore,
                fail_script.clone(),
                2_000,
                FailMode::Open,
            )]);
            assert_eq!(
                open_err
                    .fire(HookEvent::PostStore, json!({}), &mut reg)
                    .await,
                ChainResult::Allow
            );

            // 2. FailMode::Closed hook error denies with 503.
            let closed_err = HookChain::new(vec![exec_cfg(
                HookEvent::PostStore,
                fail_script,
                2_000,
                FailMode::Closed,
            )]);
            let res = closed_err
                .fire(HookEvent::PostStore, json!({}), &mut reg)
                .await;
            assert!(
                matches!(res, ChainResult::Deny { code: 503, .. }),
                "got: {res:?}"
            );

            // 3. HotPath (50ms class deadline) exhausted before second Open hook.
            let mut first = exec_cfg(
                HookEvent::PreRecallExpand,
                slow_script.clone(),
                500,
                FailMode::Open,
            );
            first.priority = 10;
            let mut filler = exec_cfg(
                HookEvent::PreRecallExpand,
                slow_script.clone(),
                500,
                FailMode::Open,
            );
            filler.priority = 5;
            let mut second_open = exec_cfg(
                HookEvent::PreRecallExpand,
                ok_script.clone(),
                500,
                FailMode::Open,
            );
            second_open.priority = 1;
            let open_deadline = HookChain::new(vec![first.clone(), filler.clone(), second_open]);
            assert_eq!(
                open_deadline
                    .fire(HookEvent::PreRecallExpand, json!({}), &mut reg)
                    .await,
                ChainResult::Allow
            );

            // 4. HotPath (50ms class deadline) exhausted before final Closed hook.
            // Two Open slow hooks absorb any sub-millisecond timer quantization
            // on loaded CI runners so the final Closed hook hits code 504
            // (`deadline exhausted`) deterministically rather than 503.
            let mut second_closed =
                exec_cfg(HookEvent::PreRecallExpand, ok_script, 500, FailMode::Closed);
            second_closed.priority = 1;
            let closed_deadline = HookChain::new(vec![first, filler, second_closed]);
            let res = closed_deadline
                .fire(HookEvent::PreRecallExpand, json!({}), &mut reg)
                .await;
            assert!(
                matches!(res, ChainResult::Deny { code: 504, .. }),
                "got: {res:?}"
            );
        });
    });
    let logged = crate::test_support::captured_text(&buf);
    assert!(logged.contains("fail_mode=open"), "missing open warn log");
    assert!(
        logged.contains("fail_mode=closed"),
        "missing closed warn log"
    );
    assert!(
        logged.contains("deadline exhausted"),
        "missing deadline exhausted warn log"
    );
}
