// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-export shim for `ai_memory_core::durability` (#10749 Wave 1).

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use ai_memory_core::durability::snapshot_fs::seam as snapshot_fs_seam_for_test;
pub use ai_memory_core::durability::*;
