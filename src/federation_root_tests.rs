// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Root-crate unit tests extracted from `src/federation/**` because they
//! exercise root-crate (`L5` / `SqliteStore` / `inbox_wake`) types alongside
//! the extracted `ai-memory-federation` (`L4a`) crate (#10749 Wave 5a).

#[path = "federation_root_tests/applied_wake_tests.rs"]
mod applied_wake_tests;
#[path = "federation_root_tests/catchup.rs"]
mod catchup;
#[path = "federation_root_tests/inbound_taint_tests.rs"]
mod inbound_taint_tests;
#[path = "federation_root_tests/push_lanes_tests.rs"]
mod push_lanes_tests;
#[path = "federation_root_tests/receive_tests.rs"]
mod receive_tests;
#[path = "federation_root_tests/shared_source_tests.rs"]
mod shared_source_tests;
