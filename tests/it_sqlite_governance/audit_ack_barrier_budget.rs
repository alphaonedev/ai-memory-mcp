// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::governance::audit::ack_barrier_9864_tests`
//! (#10749 Phase 3c): cross-crate deadline budget assertion against
//! `mcp::shutdown::IN_FLIGHT_BUDGET`.

use std::time::Duration;

use ai_memory::governance::audit::{ACK_BARRIER_DEADLINE, FORENSIC_LOCK_BUDGET};

#[test]
fn the_deadline_sits_between_the_lock_budget_and_the_stop_budget() {
    assert!(FORENSIC_LOCK_BUDGET < ACK_BARRIER_DEADLINE);
    assert!(ACK_BARRIER_DEADLINE < ai_memory::mcp::shutdown::IN_FLIGHT_BUDGET);
    assert_eq!(ACK_BARRIER_DEADLINE, Duration::from_secs(5));
}
