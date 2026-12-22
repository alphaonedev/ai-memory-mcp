// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8444 - thin compatibility re-export of [`ai_memory_a2a`], the pure Google
//! Agent2Agent (A2A 1.0) protocol layer.
//!
//! S1 exposes the JSON-RPC binding ONLY. The `A2A-Version` rule
//! ([`check_version`]) is enforced on that binding; if a REST binding is ever
//! added it must call the same check so the gap cannot reappear.

pub use ai_memory_a2a::*;
