// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3b PostgreSQL + Apache AGE + pgvector Storage Abstraction Layer adapter
//! (`#10749` Phase 3C Wave 4b).
//!
//! Gated on the `sal-postgres` feature. Carries zero dependency on
//! `store-sqlite` or `rusqlite`.

#![deny(unsafe_code)]
#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]
// #10830 (`ARCH-06`) — narrow legacy allowances replacing blanket `clippy::all`.
#![allow(
    clippy::doc_lazy_continuation,
    clippy::too_many_arguments,
    clippy::type_complexity
)]
#![cfg_attr(
    test,
    allow(
        clippy::assertions_on_constants,
        clippy::bind_instead_of_map,
        clippy::cloned_ref_to_slice_refs,
        clippy::field_reassign_with_default,
        clippy::needless_borrows_for_generic_args
    )
)]

pub use ai_memory_core::durability;

/// #3152 / #7029 / #7103 — test-only hook slots wired by the root crate's
/// test harness (`recover::in_tx_fault`, `recover::durability`, `eval_clock`).
/// Absent from shipped binaries.
#[cfg(any(test, feature = "test-support"))]
pub mod test_hooks;

#[cfg(all(feature = "sal-postgres", not(any(test, feature = "test-support"))))]
pub(crate) mod test_hooks {
    use chrono::{DateTime, Utc};

    #[inline]
    pub(crate) fn eval_clock_at(real: DateTime<Utc>) -> DateTime<Utc> {
        real
    }

    #[inline]
    pub(crate) fn eval_clock_pg_now_sql() -> String {
        "NOW()".to_string()
    }
}

#[cfg(feature = "sal-postgres")]
pub mod postgres;

/// v1.0.0 SAL parity cluster (#3174 / #3175 / #3177 / #3180).
#[cfg(feature = "sal-postgres")]
pub mod postgres_parity;

/// v1.0.0 #3288 — postgres half of the bounded, keyset-paged admin export.
#[cfg(feature = "sal-postgres")]
pub mod postgres_export_page;

/// #10034 — postgres half of the `memory_atom_columns[]` restore sidecar.
#[cfg(feature = "sal-postgres")]
pub mod postgres_atom_columns;

/// #10830 (`ARCH-05`) — PostgreSQL implementation of `FederationDlqSink`.
#[cfg(feature = "sal-postgres")]
pub mod push_dlq;

#[cfg(feature = "sal-postgres")]
pub use postgres::PostgresStore;
