// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Thin root re-export shim for `ai_memory_store_sqlite::migrate` (#10749 Phase 3C Wave 4a).
//! Keeps `store_open` (which dispatches to concrete `SqliteStore` / `PostgresStore`)
//! and integration-style unit tests in root.

#![cfg(feature = "sal")]

pub use ai_memory_store_sqlite::migrate::*;

mod store_open;
pub(crate) use store_open::unrecognised_store_url;
pub use store_open::{open_source_store, open_store};

#[cfg(test)]
mod migrate_extra_tests;
#[cfg(test)]
mod migrate_tests;
