// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Compatibility re-export of the single-SSOT durability types in
//! [`crate::models::fs_durability`] (`#10214` / `#10749`).

pub(crate) use crate::models::fs_durability::{
    Durability, NotDurable, NotDurableReport, require_durable,
};
