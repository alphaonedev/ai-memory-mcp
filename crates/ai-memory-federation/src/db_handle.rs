// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared SQLite connection handle type alias for federation receive/DLQ/renewal
//! paths (`#10749` Batch `3A-3c`).
//!
//! Moved from `src/handlers/transport.rs` (L5) so `federation` (L4) never
//! imports upward into `handlers`. Re-exported verbatim by
//! `crate::handlers::Db`.

use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::config::ResolvedTtl;

/// Shared mutex-guarded SQLite connection bundle used by the HTTP daemon and
/// federation background tasks.
pub type Db = Arc<Mutex<(rusqlite::Connection, PathBuf, ResolvedTtl, bool)>>;
