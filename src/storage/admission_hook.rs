// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Compatibility re-export of [`crate::store::sal_admission_hook`] (#4029 / #10749 Phase 3C).

pub(crate) use crate::store::sal_admission_hook::checkpoint;
#[cfg(any(test, feature = "test-support"))]
pub use crate::store::sal_admission_hook::test_seam;
