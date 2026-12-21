// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Compatibility re-export of L0 durability outcome types (#10214 / #10749 Phase 3C).
//!
//! Canonical definitions live in [`crate::durability::snapshot_file`].

#[allow(unused_imports)]
pub(crate) use crate::durability::snapshot_file::{Durability, NotDurable, require_durable};
