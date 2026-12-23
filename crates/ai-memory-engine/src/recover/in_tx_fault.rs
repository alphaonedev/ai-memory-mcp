// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-export shim for [`crate::durability::test_in_tx_fault`] (#3152).
//! Existing callers under `ai_memory::recover::in_tx_fault` continue to
//! compile unchanged while `store` (L3) depends downward on L0 `durability`.

pub use crate::durability::test_in_tx_fault::*;
