// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Single-memory CRUD and lifecycle handlers (`get_memory`, `update_memory`,
//! `delete_memory`, `promote_memory`).
//!
//! Wire compatibility preserved via `pub use memories::*` in [`super`].

mod delete;
mod get;
mod helpers;
mod promote;
mod update;
mod update_helpers;

pub use delete::delete_memory;
pub use get::get_memory;
pub use promote::promote_memory;
pub use update::update_memory;
