// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 Form 5 — freshness-decay updater.
//!
//! The [`decayed`] function returns an exponentially decayed copy of
//! the input confidence value. Recall paths can call it on touch to
//! soft-floor stale rows; the actual write back into
//! `memories.confidence` happens only when
//! `AI_MEMORY_CONFIDENCE_DECAY=1` or the namespace policy carries
//! `confidence_decay_half_life_days`.
//!
//! The recall-time substrate touch lives in [`apply_decay_touch`]:
//! when `AI_MEMORY_CONFIDENCE_DECAY=1` and a memory is recalled,
//! `crate::store::sqlite::touch_after_recall` calls this helper to
//! UPDATE the row in place, stamp `confidence_decayed_at`, overwrite
//! `confidence` with the decayed value, and flip `confidence_source`
//! to [`crate::models::ConfidenceSource::Decayed`].
//!
//! Audit-honest contract: this module is pure (the math) plus one
//! tightly-scoped substrate writer ([`apply_decay_touch`]) that lives
//! here — not in `src/storage/mod.rs` — so the Cluster F recall SQL
//! stays untouched.

use rusqlite::{Connection, params};

/// Environment-variable opt-in for the recall-time decay updater.
pub use crate::models::vocab::ENV_DECAY;

/// Returns true when [`ENV_DECAY`] is set to `"1"`.
pub use crate::store::sal_signals::{
    decay_enabled, half_life_for_namespace, namespace_half_life_overrides,
    set_namespace_half_life_overrides,
};

/// Compute a decayed confidence value.
///
/// `base` is the stored value; `age_days` is the time elapsed since
/// the value was last written (typically `now - max(created_at,
/// confidence_decayed_at)`); `half_life_days` is the namespace-policy
/// override or [`crate::confidence::DEFAULT_HALF_LIFE_DAYS`].
///
/// Formula: `base * 2^(-age / half_life)`, i.e.
/// `base * exp(-age * ln(2) / half_life)`. Honours the standard
/// half-life convention: at `age = half_life`, the value collapses to
/// `0.5 * base`. Clamped to `[0.0, 1.0]`. Negative `age_days` is
/// treated as `0.0` (no future-dated decay). `half_life_days <= 0`
/// is treated as `f64::EPSILON` so the divisor never goes to zero
/// (the value collapses to 0 in that case, which is the documented
/// degenerate-input contract).
#[must_use]
pub fn decayed(base: f64, age_days: f64, half_life_days: f64) -> f64 {
    let age = age_days.max(0.0);
    let half_life = half_life_days.max(f64::EPSILON);
    let factor = (-age * std::f64::consts::LN_2 / half_life).exp();
    (base * factor).clamp(0.0, 1.0)
}

/// NHI-P0-1 (#10830) — returns `true` when a memory row MUST be exempted from
/// blind multiplicative confidence decay so long-term directives, personas,
/// synthesized reflections, and corroborated `established` beliefs never
/// collapse toward zero over time or bloat `row_attestations` on daily recall.
///
/// Exempt set (exact parity with PostgreSQL `apply_confidence_decay_stamp`):
/// - `tier == Tier::Long` (`"long"`)
/// - `memory_kind` in `{MemoryKind::Persona, MemoryKind::Reflection}`
/// - `metadata.corroboration.status == CorroborationStatus::Established`
#[must_use]
pub fn is_exempt_from_decay(tier: &str, memory_kind: &str, metadata_json: Option<&str>) -> bool {
    if crate::models::Tier::from_str(tier) == Some(crate::models::Tier::Long) {
        return true;
    }
    if matches!(
        crate::models::MemoryKind::from_str(memory_kind),
        Some(crate::models::MemoryKind::Persona | crate::models::MemoryKind::Reflection)
    ) {
        return true;
    }
    metadata_json
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|val| crate::corroboration::corroboration_status_from_metadata(&val))
        == Some(crate::store::sal_signals::CorroborationStatus::Established)
}

/// Substrate-side decay touch fired from `touch_after_recall` when
/// `AI_MEMORY_CONFIDENCE_DECAY=1`. Reads the row's current `confidence`,
/// `created_at`, `confidence_decayed_at`, `namespace`, `tier`, `memory_kind`,
/// and `metadata`.
///
/// Rows matching [`is_exempt_from_decay`] (`Tier::Long`, `MemoryKind::Persona`,
/// `MemoryKind::Reflection`, or `corroboration.status == "established"`) are
/// skipped with zero SQL writes and return `Ok(false)` (NHI-P0-1, #10830).
/// Non-exempt rows (`Short`/`Mid` unconfirmed observations) are decayed via
/// [`decayed`] using the per-namespace half-life resolved by
/// [`half_life_for_namespace`] and updated in place without bumping `version`.
///
/// Idempotent — re-running on a row that has already been decayed
/// uses the most recent `confidence_decayed_at` as the age anchor, so
/// repeated touches converge rather than collapsing the value to zero.
/// Returns `Ok(true)` when a row was updated, `Ok(false)` when no row
/// matched the id or the row was exempt from decay.
///
/// # Errors
///
/// Returns the underlying `rusqlite` error on SQL failure.
pub fn apply_decay_touch(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    use chrono::{DateTime, Utc};
    // Read the row's age anchor, current confidence, namespace, and NHI-P0-1
    // exemption fields in one shot. Only `QueryReturnedNoRows` maps to
    // `Ok(false)`; every other SQL error propagates via `?` (#1906).
    let row: (
        f64,
        String,
        Option<String>,
        String,
        String,
        String,
        Option<String>,
    ) = match conn.query_row(
        "SELECT confidence, created_at, confidence_decayed_at, namespace, \
             tier, memory_kind, metadata
             FROM memories WHERE id = ?1",
        params![id],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        },
    ) {
        Ok(row) => row,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(false),
        Err(e) => return Err(e),
    };
    let (current_confidence, created_at, decayed_at, namespace, tier, memory_kind, metadata) = row;

    // NHI-P0-1 (#10830) — exempt long-term, persona, reflection, and
    // corroborated established rows before executing any UPDATE.
    if is_exempt_from_decay(&tier, &memory_kind, metadata.as_deref()) {
        return Ok(false);
    }

    let now = Utc::now();
    let anchor_str = decayed_at.unwrap_or(created_at);
    let anchor = DateTime::parse_from_rfc3339(&anchor_str)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now);
    let age_days = (now - anchor).num_seconds() as f64 / crate::SECS_PER_DAY as f64;
    // n15 — per-namespace half-life override > compiled default.
    let new_value = decayed(
        current_confidence,
        age_days,
        half_life_for_namespace(&namespace),
    );
    // #10403 — write the canonical microsecond-floored clock so a decayed row
    // round-trips byte-for-byte through export/import on both backends.
    let stamp = crate::models::write_clock::WriteClock::from_instant(
        now,
        crate::models::field_names::CONFIDENCE_DECAYED_AT,
        &now.to_rfc3339(),
    )
    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?
    .canonical();
    // v0.7.0 #1036 (Agent-3 #7) — intentionally non-version-bumping
    // write. This is a periodic system sweep updating confidence
    // calibration metadata, NOT a user-initiated content edit. The
    // optimistic-concurrency contract (Gap-1 #884) protects against
    // concurrent USER edits via `memories.version`. Bumping version
    // here would cause spurious VersionConflict on the next user
    // `update_with_expected_version` call (the user's stale `version`
    // would diverge from the row's decay-bumped value), breaking
    // the user-facing concurrency story without protecting any
    // real cross-edit race (the decay sweep is monotonic + idempotent
    // — re-running on the same row converges to the same value
    // modulo the slow time decay).
    //
    // Pinned by `tests/non_version_bumping_sites_1036.rs` —
    // a fresh `version` MUST equal the pre-decay `version` post-call.
    let exempt_tier = crate::models::Tier::Long.as_str();
    let exempt_kind_persona = crate::models::MemoryKind::Persona.as_str();
    let exempt_kind_reflection = crate::models::MemoryKind::Reflection.as_str();
    let n = conn.execute(
        "UPDATE memories
         SET confidence = ?1,
             confidence_source = 'decayed',
             confidence_decayed_at = ?2
         WHERE id = ?3
           AND tier <> ?4
           AND memory_kind NOT IN (?5, ?6)",
        params![
            new_value,
            stamp,
            id,
            exempt_tier,
            exempt_kind_persona,
            exempt_kind_reflection
        ],
    )?;
    Ok(n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_age_returns_base() {
        assert!((decayed(0.9, 0.0, 30.0) - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn half_life_halves_value() {
        // base=1.0, age=half_life ⇒ ~0.5
        let v = decayed(1.0, 30.0, 30.0);
        assert!((v - 0.5).abs() < 1e-6, "expected ~0.5 got {v}");
    }

    #[test]
    fn very_old_collapses_toward_zero() {
        let v = decayed(0.9, 365.0, 30.0);
        assert!(v < 0.05, "expected near-zero got {v}");
    }

    #[test]
    fn negative_age_treated_as_zero() {
        assert!((decayed(0.7, -5.0, 30.0) - 0.7).abs() < f64::EPSILON);
    }

    #[test]
    fn n15_half_life_for_unseeded_namespace_is_default() {
        // n15 — a namespace with no seeded override resolves to the
        // compiled default. Uses a sentinel namespace no other test
        // seeds, so the assertion is order-independent against the
        // process-global OnceLock (the seed→read value logic is covered
        // deterministically by the AppConfig resolver tests).
        let hl = half_life_for_namespace("__n15_definitely_unseeded_namespace__");
        assert!((hl - crate::confidence::DEFAULT_HALF_LIFE_DAYS).abs() < f64::EPSILON);
    }

    #[test]
    fn zero_half_life_collapses_to_zero() {
        // Degenerate input: half_life=0 ⇒ value collapses to 0
        // immediately (no future-dated decay; this is the contract).
        let v = decayed(0.9, 1.0, 0.0);
        assert!(v < 1e-6, "expected ~0 got {v}");
    }

    #[test]
    fn output_clamped_to_unit_interval() {
        // base > 1.0 is a bug elsewhere but the function must not
        // propagate it.
        let v = decayed(2.0, 0.0, 30.0);
        assert!((v - 1.0).abs() < f64::EPSILON);
        let v = decayed(-0.5, 0.0, 30.0);
        assert!((v - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn monotonic_in_age() {
        let a = decayed(1.0, 0.0, 30.0);
        let b = decayed(1.0, 10.0, 30.0);
        let c = decayed(1.0, 30.0, 30.0);
        assert!(a > b && b > c, "should decay monotonically: {a} {b} {c}");
    }

    #[test]
    fn apply_decay_touch_missing_id_returns_ok_false() {
        // The legitimate "no such id" contract must still hold after
        // #1906 narrowed the swallowed-error case to
        // `QueryReturnedNoRows` specifically.
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("t.db");
        let _ = crate::storage::open(&path).expect("open storage");
        let conn = Connection::open(&path).expect("open conn");
        let found = apply_decay_touch(&conn, "does-not-exist").expect("must not error");
        assert!(!found, "unknown id must yield Ok(false), not an error");
    }

    #[test]
    fn apply_decay_touch_propagates_real_sql_errors_instead_of_swallowing_them() {
        // #1906 — before the fix, `.ok()` collapsed EVERY
        // `rusqlite::Error` (not just "no rows") into `None`, which
        // `let ... else` then turned into the same `Ok(false)` as a
        // legitimate "no such id". A real fault — here, the `memories`
        // table not existing at all (e.g. a partial/failed migration)
        // — must propagate as `Err`, not silently report "nothing to
        // decay".
        let conn = Connection::open_in_memory().expect("open in-memory conn");
        let err = apply_decay_touch(&conn, "any-id")
            .expect_err("a missing table is a real SQL fault, not a benign not-found");
        let msg = err.to_string();
        assert!(
            msg.to_lowercase().contains("no such table"),
            "expected a real rusqlite error surfaced to the caller, got: {msg}"
        );
    }

    #[test]
    fn decay_env_gating_default_off() {
        #[allow(unsafe_code)]
        unsafe {
            std::env::remove_var(ENV_DECAY)
        };
        assert!(!decay_enabled());
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var(ENV_DECAY, "1")
        };
        assert!(decay_enabled());
        #[allow(unsafe_code)]
        unsafe {
            std::env::remove_var(ENV_DECAY)
        };
    }

    #[test]
    fn nhi_p0_1_exempts_long_persona_reflection_and_established_while_decaying_short_mid() {
        use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};

        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("nhi_p0_1.db");
        let conn = crate::storage::open(&path).expect("open storage");

        let old_ts = (chrono::Utc::now() - chrono::Duration::days(365)).to_rfc3339();
        let make_mem = |id: &str, tier: Tier, kind: MemoryKind, meta: serde_json::Value| Memory {
            id: id.to_string(),
            tier,
            namespace: "nhi-p0-1".to_string(),
            title: format!("title-{id}"),
            content: format!("content-{id}"),
            confidence: 0.95,
            created_at: old_ts.clone(),
            updated_at: old_ts.clone(),
            metadata: meta,
            memory_kind: kind,
            confidence_source: ConfidenceSource::CallerProvided,
            ..Memory::default()
        };

        let exempt_cases = [
            make_mem(
                "exempt-long",
                Tier::Long,
                MemoryKind::Observation,
                serde_json::json!({}),
            ),
            make_mem(
                "exempt-persona",
                Tier::Mid,
                MemoryKind::Persona,
                serde_json::json!({}),
            ),
            make_mem(
                "exempt-reflection",
                Tier::Mid,
                MemoryKind::Reflection,
                serde_json::json!({}),
            ),
            make_mem(
                "exempt-established",
                Tier::Short,
                MemoryKind::Observation,
                serde_json::json!({
                    "corroboration": {
                        "status": "established",
                        "distinct_writers": ["agent-a", "agent-b"]
                    }
                }),
            ),
        ];
        let decay_cases = [
            make_mem(
                "decay-short",
                Tier::Short,
                MemoryKind::Observation,
                serde_json::json!({}),
            ),
            make_mem(
                "decay-mid-asserted",
                Tier::Mid,
                MemoryKind::Observation,
                serde_json::json!({
                    "corroboration": {
                        "status": "asserted"
                    }
                }),
            ),
        ];

        for m in exempt_cases.iter().chain(decay_cases.iter()) {
            crate::storage::insert(&conn, m).expect("insert memory");
        }

        for m in &exempt_cases {
            let updated = apply_decay_touch(&conn, &m.id).expect("apply_decay_touch");
            assert!(
                !updated,
                "exempt row {} must NOT be updated by confidence decay",
                m.id
            );
            let (conf, src, dec_at): (f64, String, Option<String>) = conn
                .query_row(
                    "SELECT confidence, confidence_source, confidence_decayed_at \
                     FROM memories WHERE id = ?1",
                    params![&m.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .expect("read exempt row");
            assert!(
                (conf - 0.95).abs() < 1e-9,
                "exempt row {} must keep confidence 0.95, got {conf}",
                m.id
            );
            assert_eq!(src, "caller_provided", "exempt row {} source changed", m.id);
            assert!(
                dec_at.is_none(),
                "exempt row {} must not stamp confidence_decayed_at",
                m.id
            );
        }

        for m in &decay_cases {
            let updated = apply_decay_touch(&conn, &m.id).expect("apply_decay_touch");
            assert!(
                updated,
                "non-exempt row {} must be decayed by apply_decay_touch",
                m.id
            );
            let (conf, src, dec_at): (f64, String, Option<String>) = conn
                .query_row(
                    "SELECT confidence, confidence_source, confidence_decayed_at \
                     FROM memories WHERE id = ?1",
                    params![&m.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .expect("read decayed row");
            assert!(
                conf < 0.05,
                "non-exempt 365-day-old row {} must decay below 0.05, got {conf}",
                m.id
            );
            assert_eq!(src, "decayed", "decayed row {} source must flip", m.id);
            assert!(
                dec_at.is_some(),
                "decayed row {} must stamp confidence_decayed_at",
                m.id
            );
        }
    }

    #[test]
    fn nhi_p0_1_is_exempt_from_decay_truth_table() {
        // Exhaustive decision table over tier, memory_kind, and corroboration metadata.
        let cases = [
            // Tier::Long always exempt regardless of kind/metadata
            ("long", "observation", None, true),
            ("long", "claim", Some("{}"), true),
            // Persona and Reflection always exempt regardless of tier/metadata
            ("short", "persona", None, true),
            ("mid", "persona", Some("{}"), true),
            ("short", "reflection", None, true),
            ("mid", "reflection", Some("{}"), true),
            // Established corroboration always exempt regardless of tier/kind
            (
                "short",
                "observation",
                Some(r#"{"corroboration":{"status":"established"}}"#),
                true,
            ),
            (
                "mid",
                "claim",
                Some(r#"{"corroboration":{"status":"established","distinct_writers":["a","b"]}}"#),
                true,
            ),
            // Non-exempt Short/Mid observations and unconfirmed corroboration states
            ("short", "observation", None, false),
            ("mid", "observation", Some("{}"), false),
            (
                "short",
                "observation",
                Some(r#"{"corroboration":{"status":"asserted"}}"#),
                false,
            ),
            (
                "mid",
                "observation",
                Some(r#"{"corroboration":{"status":"corroborated"}}"#),
                false,
            ),
            // Malformed or non-object corroboration metadata fails safe (does not panic)
            ("mid", "observation", Some("not-valid-json"), false),
            (
                "mid",
                "observation",
                Some(r#"{"corroboration":"established"}"#),
                false,
            ),
        ];
        for (tier, kind, meta, expected) in cases {
            assert_eq!(
                is_exempt_from_decay(tier, kind, meta),
                expected,
                "mismatch for tier={tier} kind={kind} meta={meta:?}"
            );
        }
    }
}
