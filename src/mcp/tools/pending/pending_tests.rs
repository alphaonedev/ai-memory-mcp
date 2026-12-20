// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Schema-parity and pure helper tests extracted from
//! `src/mcp/tools/pending.rs`.
//!
//! All tests that mutate `AI_MEMORY_AGENT_ID`, call env-guard helpers, or
//! belong to the unguarded reader baseline remain in the root module's
//! bottom `#[cfg(test)] mod tests`.

use super::*;
use serde_json::json;

mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_subscription_dlq_list`.
    //! Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn subscription_dlq_list_parity_986() {
        let derived = derived_props_for::<SubscriptionDlqListRequest>();
        assert_property_set_parity("memory_subscription_dlq_list", &derived);
        assert_descriptions_match("memory_subscription_dlq_list", &derived);
    }

    #[test]
    fn subscription_dlq_list_tool_metadata_986() {
        assert_eq!(
            SubscriptionDlqListTool::name(),
            "memory_subscription_dlq_list"
        );
        assert_eq!(SubscriptionDlqListTool::family(), "power");
    }
}

mod d1_4_985_tests {
    //! D1.4 (#985) — schema-parity for `memory_pending_list`,
    //! `memory_pending_approve`, `memory_pending_reject`.
    use super::*;
    use crate::mcp::d1_4_985_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn memory_pending_list_parity_985() {
        let derived = derived_props_for::<PendingListRequest>();
        assert_property_set_parity("memory_pending_list", &derived);
        assert_descriptions_match("memory_pending_list", &derived);
    }

    #[test]
    fn memory_pending_list_tool_metadata_985() {
        assert_eq!(PendingListTool::name(), "memory_pending_list");
        assert_eq!(PendingListTool::family(), "governance");
    }

    #[test]
    fn memory_pending_approve_parity_985() {
        let derived = derived_props_for::<PendingApproveRequest>();
        assert_property_set_parity("memory_pending_approve", &derived);
        assert_descriptions_match("memory_pending_approve", &derived);
    }

    #[test]
    fn memory_pending_approve_tool_metadata_985() {
        assert_eq!(PendingApproveTool::name(), "memory_pending_approve");
        assert_eq!(PendingApproveTool::family(), "governance");
    }

    #[test]
    fn memory_pending_reject_parity_985() {
        let derived = derived_props_for::<PendingRejectRequest>();
        assert_property_set_parity("memory_pending_reject", &derived);
        assert_descriptions_match("memory_pending_reject", &derived);
    }

    #[test]
    fn memory_pending_reject_tool_metadata_985() {
        assert_eq!(PendingRejectTool::name(), "memory_pending_reject");
        assert_eq!(PendingRejectTool::family(), "governance");
    }
}

// parse_remember_param: each of the four branches.
#[test]
fn parse_remember_param_returns_session() {
    let r = super::parse_remember_param(&json!({"remember": "session"})).expect("session");
    assert!(matches!(r, crate::approvals::Remember::Session));
}

#[test]
fn parse_remember_param_refuses_forever_3394() {
    let err = super::parse_remember_param(&json!({"remember": "forever"})).expect_err("forever");
    assert_eq!(err, crate::errors::msg::REMEMBER_FOREVER_UNHONOURABLE);
}

#[test]
fn parse_remember_param_returns_once_when_explicit() {
    let r = super::parse_remember_param(&json!({"remember": "once"})).expect("once");
    assert!(matches!(r, crate::approvals::Remember::Once));
}

#[test]
fn parse_remember_param_returns_once_when_absent() {
    let r = super::parse_remember_param(&json!({})).expect("absent");
    assert!(matches!(r, crate::approvals::Remember::Once));
}

// Unknown value defaults to Once (with WARN log).
#[test]
fn parse_remember_param_unknown_defaults_to_once() {
    let r = super::parse_remember_param(&json!({"remember": "weird-value"})).expect("typo");
    assert!(matches!(r, crate::approvals::Remember::Once));
}
