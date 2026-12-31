// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic substrate error envelope (`StorageError`, `LinkEnd`)
//! re-exported from pure L0 leaf `crate::errors::storage_error`.
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported verbatim from
//! `crate::storage::error` and `crate::storage::*`.

pub use crate::errors::storage_error::{
    LINK_CYCLE_ERR_PREFIX, LINK_FORWARD_TIMESTAMP_ERR_PREFIX, LINK_PERMISSION_DENIED_ERR_PREFIX,
    LinkEnd, StorageError,
};
