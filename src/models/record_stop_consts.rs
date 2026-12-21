// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 record-stop scope constant lifted from `src/storage/record_stop.rs`
//! so `swarm_guard` (L1) references it downward instead of upward into
//! `storage` (L3).
//!
//! `src/storage/record_stop.rs` retains a `pub use` shim.

/// The single scope the record-stop actuator governs: the substrate's whole
/// mutating record plane.
pub const SCOPE_RECORD_PLANE: &str = "record-plane";
