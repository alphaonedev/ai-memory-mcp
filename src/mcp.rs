// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Thin root re-export shim for `ai_memory_mcp` (#10749 Phase 3C Wave 6a).
//!
//! Note: `src/mcp/` had zero production references to `crate::handlers`, and
//! `forward_key_daemon_9367_tests.rs` was already relocated into
//! `tests/it_sqlite_mcp/` and `tests/it_pg_pool_protocol/`, so the entire
//! MCP module tree lives directly in `crates/ai-memory-mcp/src/`.

pub use ai_memory_mcp::*;
