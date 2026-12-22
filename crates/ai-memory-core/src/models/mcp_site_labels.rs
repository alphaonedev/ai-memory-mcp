// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared operation site-name literals lifted from `src/mcp/error_text.rs`
//! so `store` (L3) depends downward instead of upward on `mcp` (L5).

/// Site label for the `list_agents` store/MCP operation.
pub const LIST_AGENTS: &str = "list_agents";
