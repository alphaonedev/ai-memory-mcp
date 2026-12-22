// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Knowledge-graph and entity HTTP handlers (`entity_register`,
//! `entity_get_by_alias`, `kg_timeline`, `kg_invalidate`, `kg_find_paths`,
//! `kg_query`).
//!
//! Wire compatibility preserved via `pub use kg::*` in [`super`].

mod entities;
mod query;
mod timeline;

pub use entities::{EntityByAliasQuery, EntityRegisterBody, entity_get_by_alias, entity_register};
pub use query::{FindPathsBody, KgQueryBody, kg_find_paths, kg_query};
pub use timeline::{KgInvalidateBody, KgTimelineQuery, kg_invalidate, kg_timeline};
