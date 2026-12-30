// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::hooks::chain::{AskUserPrompt, ChainResult};
use crate::hooks::events::MemoryDelta;

#[test]
fn map_chain_result_and_build_mcp_signal_hooks_cov() {
    assert!(matches!(
        map_chain_result_to_signal_decision(ChainResult::Allow),
        signal::SignalHookDecision::Allow
    ));
    assert!(matches!(
        map_chain_result_to_signal_decision(ChainResult::Deny {
            reason: "blocked".into(),
            code: 403,
        }),
        signal::SignalHookDecision::Deny { code: 403, .. }
    ));
    assert!(matches!(
        map_chain_result_to_signal_decision(ChainResult::AskUser { queued: Vec::new() }),
        signal::SignalHookDecision::AskUser { .. }
    ));
    assert!(matches!(
        map_chain_result_to_signal_decision(ChainResult::AskUser {
            queued: vec![AskUserPrompt {
                prompt: "approve?".into(),
                options: vec!["yes".into(), "no".into()],
                default: Some("no".into()),
                origin_command: "h1".into(),
            }],
        }),
        signal::SignalHookDecision::AskUser { .. }
    ));
    assert!(matches!(
        map_chain_result_to_signal_decision(ChainResult::ModifiedAllow(MemoryDelta::default())),
        signal::SignalHookDecision::Allow
    ));

    let empty = build_mcp_signal_hooks(None);
    assert!(empty.post_signal_ack.is_none());

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let hooks = build_mcp_signal_hooks(Some(tx));
    let cb = hooks.post_signal_ack.expect("post_signal_ack present");
    let ack = crate::hooks::events::SignalAck {
        id: "sig-1".into(),
        namespace: "ns".into(),
        from_agent: "a".into(),
        to_agent: Some("b".into()),
        subject: "subj".into(),
        signal_type: crate::models::SignalType::Notify,
        acknowledged_at: 1_767_052_800,
    };
    cb(&ack);
    let received = rx.try_recv().expect("received ack json");
    assert_eq!(received["id"], "sig-1");
}
