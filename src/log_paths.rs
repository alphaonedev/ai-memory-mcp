// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-export shim for `ai_memory_core::log_paths` (#10749 Wave 1).

pub use ai_memory_core::log_paths::*;

#[cfg(all(test, unix))]
fn current_pid() -> u32 {
    std::process::id()
}

#[cfg(test)]
mod tests;
