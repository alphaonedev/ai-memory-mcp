// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic portability DTOs, link-restore admission/receipt types,
//! atom-column sidecar helpers, lineage rebind rules, and hex byte codecs
//! (`ai-memory-sal` L3 leaf).
//!
//! Lifted from `src/portability/*` so `store` (L3) depends downward instead
//! of upward on `portability` (L4). Re-exported from the original
//! `crate::portability::*` paths for backward compatibility.

pub(crate) mod atom_columns_pure;
pub(crate) mod dto_pure;
pub(crate) mod hex_bytes;
pub(crate) mod lineage_rebind_pure;
pub(crate) mod link_restore_pure;
