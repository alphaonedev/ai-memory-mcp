// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Public input, outcome, hook, and error types for [`super::reflect`].
//!
//! Re-exported from the backend-agnostic [`crate::store::sal_reflect`] leaf
//! module so existing callers compile unchanged during Phase 3A.

pub use crate::store::sal_reflect::{
    ReflectError, ReflectHookDecision, ReflectHooks, ReflectInput, ReflectOutcome,
};
