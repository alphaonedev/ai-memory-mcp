// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! v1.0.0 #3507 — the ONE visibility-clause generator serves both
//! backends, and only the parameter dialect differs.
//!
//! Two properties are load-bearing and neither is obvious from reading
//! the generator:
//!
//! 1. the SQLite rendering is BYTE-IDENTICAL to the pre-#3507 literal, so
//!    adding the dialect knob cannot have silently changed what `recall`,
//!    `search`, `list` and the source-uri paths admit;
//! 2. the PostgreSQL rendering differs from it ONLY by substituting `?n`
//!    with `$n::text` — if a future edit spelled the pg predicate
//!    differently in any other way, the two backends would start
//!    disagreeing about visibility, which is the #951 drift this crate
//!    treats as a defect.

use super::SqlParamStyle;

/// The verbatim pre-#3507 SQLite rendering for `(start = 4, caller = 8,
/// alias = "m")` — the shape `crate::storage::list_by_source_uri` binds.
/// Frozen as a literal on purpose: deriving it from the generator would
/// make the assertion a tautology.
const FROZEN_SQLITE_4_8_M: &str = "AND (\
        ?4 IS NULL \
        OR m.scope_idx = 'collective' \
        OR (m.scope_idx = 'private' AND ?8 IS NOT NULL AND (m.agent_id_idx = ?8 OR m.target_agent_id_idx = ?8)) \
        OR (m.scope_idx = 'team' AND ?5 IS NOT NULL AND (m.namespace = ?5 OR m.namespace LIKE replace(replace(?5, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
        OR (m.scope_idx = 'unit' AND ?6 IS NOT NULL AND (m.namespace = ?6 OR m.namespace LIKE replace(replace(?6, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
        OR (m.scope_idx = 'org'  AND ?7  IS NOT NULL AND (m.namespace = ?7  OR m.namespace LIKE replace(replace(?7, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\'))\
    )";

#[test]
fn sqlite_rendering_is_byte_identical_to_the_pre_3507_literal() {
    assert_eq!(
        crate::storage::visibility_clause(SqlParamStyle::Sqlite, 4, 8, "m"),
        FROZEN_SQLITE_4_8_M,
        "#3507: the dialect knob must not have changed the SQLite predicate — \
         every existing recall/search/list call site renders through it"
    );
}

#[test]
fn postgres_rendering_differs_only_in_parameter_dialect() {
    let sqlite = crate::storage::visibility_clause(SqlParamStyle::Sqlite, 4, 8, "m");
    let postgres = crate::storage::visibility_clause(SqlParamStyle::Postgres, 4, 8, "m");
    assert_ne!(sqlite, postgres, "the two dialects must not be identical");
    // Rewrite the sqlite form into the pg dialect and demand equality.
    // Highest index first so `?4` cannot be rewritten before `?8`.
    let mut rewritten = sqlite;
    for n in (4..=8).rev() {
        rewritten = rewritten.replace(&format!("?{n}"), &format!("${n}::text"));
    }
    assert_eq!(
        rewritten, postgres,
        "#3507: the postgres predicate must differ from the sqlite one ONLY by \
         the bound-parameter spelling — any other divergence makes the two \
         backends disagree about who can read what"
    );
}

#[test]
fn text_param_renders_each_dialect() {
    assert_eq!(SqlParamStyle::Sqlite.text_param(3), "?3");
    assert_eq!(SqlParamStyle::Postgres.text_param(3), "$3::text");
}
