// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres route-gate middleware + storage-error sanitiser.
//!
//! Wire compatibility preserved via `pub use postgres_gate::*` in [`super`].

mod route_allowlist;
mod store_err;

#[cfg(all(test, feature = "sal"))]
mod store_err_sanitize_tests;

#[cfg(all(test, feature = "sal"))]
mod transport_postgres_gate_tests;

#[cfg(feature = "sal")]
pub use route_allowlist::{
    path_is_registered_route, postgres_endpoint_supported, postgres_not_implemented,
    postgres_route_gate,
};
#[cfg(feature = "sal")]
pub use store_err::{sanitize_store_err_message, store_err_to_response, store_err_to_response_for};
