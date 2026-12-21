// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Compatibility re-export shim for [`crate::models::snapshot_durability`].

#[cfg_attr(not(feature = "sal-postgres"), allow(unused_imports))]
pub(crate) use crate::models::snapshot_durability::require_durable;
