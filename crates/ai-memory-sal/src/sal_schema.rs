// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic schema-guard and watermark DTOs (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies (carries only the once-per-version
//! atomic `LIVE_HATCH_WARNED` guard for `live_write_verdict`); re-exported
//! from `crate::storage::schema_guard` and `crate::storage::schema_integrity`
//! so existing callers compile unchanged.

use std::fmt;

/// Backend discriminator for SQLite.
pub use crate::models::layer_consts::BACKEND_SQLITE;

/// Backend discriminator for PostgreSQL.
pub use crate::models::layer_consts::BACKEND_POSTGRES;

/// Selector that points the CLI at a sqlite backup copy.
pub const COPY_SELECTOR_SQLITE: &str = "--db <copy>";

/// Selector that points the CLI at a postgres backup copy (#8679).
pub const COPY_SELECTOR_POSTGRES: &str = "--store-url <copy-url>";

/// Append-only bootstrap-`SCHEMA` relation whose identity-lineage chain is
/// guarded by a high-water mark (#3172).
pub const TABLE_AGENT_LINEAGE: &str = "agent_lineage";

/// Core relation names shared by SQLite and PostgreSQL integrity checks
/// (`#3113` / `#10830` `STD5-P1-1`).
pub const TABLE_MEMORIES: &str = "memories";
/// Core memory-links relation.
pub const TABLE_MEMORY_LINKS: &str = "memory_links";
/// Core audit hash-chain relation.
pub const TABLE_SIGNED_EVENTS: &str = "signed_events";
/// Core revision hash-chain relation.
pub const TABLE_MEMORY_REVISIONS: &str = "memory_revisions";
/// Core checkpoint / witness relation.
pub const TABLE_CHECKPOINTS: &str = "checkpoints";
/// Core namespace metadata relation.
pub const TABLE_NAMESPACE_META: &str = "namespace_meta";

/// Core PostgreSQL relations verified on connect when
/// `AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES=1` (`#10830` `STD5-P1-1`).
pub const PG_CORE_TABLES: &[&str] = &[
    TABLE_MEMORIES,
    TABLE_MEMORY_LINKS,
    TABLE_SIGNED_EVENTS,
    TABLE_AGENT_LINEAGE,
    TABLE_MEMORY_REVISIONS,
    TABLE_CHECKPOINTS,
    TABLE_NAMESPACE_META,
];

/// Durable high-water-mark side table (bootstrap-`SCHEMA`, both backends).
pub const TABLE_LINEAGE_WATERMARK: &str = "lineage_integrity_watermark";

/// Result of the pre-bootstrap schema-version probe (#2445 / #2564).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaStamp {
    /// Genuinely fresh database (no `schema_version` or no durable rows).
    Fresh,
    /// Zero or negative stamp on a database that is provably not fresh.
    Zeroed(i64),
    /// Recorded `MAX(version)`, always `>= 1`.
    Known(i64),
}

impl SchemaStamp {
    /// Diagnostic reading of the recorded stamp (`Fresh` as `0`).
    #[must_use]
    pub const fn version(self) -> i64 {
        match self {
            Self::Fresh => 0,
            Self::Zeroed(v) | Self::Known(v) => v,
        }
    }
}

/// Typed refusal for a zeroed or negative schema stamp on a populated database (#2564).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaStampZeroed {
    pub observed: i64,
    pub supported: i64,
    pub backend: &'static str,
    pub target: String,
    pub detail: String,
}

impl fmt::Display for SchemaStampZeroed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SchemaStampZeroed {}

/// Typed refusal when a database's schema is ahead of this binary (#2445).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaAheadOfBinary {
    pub observed: i64,
    pub supported: i64,
    pub backend: &'static str,
    pub target: String,
    pub detail: String,
}

impl fmt::Display for SchemaAheadOfBinary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SchemaAheadOfBinary {}

/// Typed refusal when `schema_version` exceeds `MAX_SCHEMA_VERSION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaVersionPoisoned {
    pub observed: i64,
    pub max: i64,
    pub supported: i64,
    pub backend: &'static str,
    pub target: String,
    pub detail: String,
}

impl SchemaStamp {
    /// v1.0.0 #2564 — the version this stamp authorises the caller to operate
    /// at, or a typed refusal.
    ///
    /// # Errors
    ///
    /// [`SchemaStampZeroed`] when the stamp is [`Self::Zeroed`].
    pub fn operable_version(
        self,
        backend: &'static str,
        target: &str,
    ) -> Result<i64, SchemaStampZeroed> {
        match self {
            Self::Fresh => Ok(0),
            Self::Known(v) => Ok(v),
            Self::Zeroed(observed) => {
                let supported = CURRENT_SCHEMA_VERSION;
                let refusal = SchemaStampZeroed {
                    observed,
                    supported,
                    backend,
                    target: target.to_string(),
                    detail: render_zeroed(observed, supported, backend, target),
                };
                tracing::warn!(
                    target: crate::models::vocab::SCHEMA_GUARD_TRACE_TARGET,
                    observed,
                    backend,
                    target,
                    "schema-stamp guard REFUSED an open — the recorded schema version is                      zero/negative on a database that is provably not fresh"
                );
                Err(refusal)
            }
        }
    }
}

fn render_zeroed(observed: i64, supported: i64, backend: &str, target: &str) -> String {
    format!(
        "database schema stamp is INVALID: {target} ({backend}) records schema version          {observed}, but the database is provably NOT a fresh one — it holds durable rows          AND carries schema structure no version-0 database ever had. A `schema_version`          row that was deleted, zeroed or set negative reads as 0, which would replay the          ENTIRE v1 -> v{supported} migration ladder over your populated data — with the          pre-migration safety snapshot SUPPRESSED, because that snapshot is gated on a          non-zero stamp. Refusing to operate it. `ai-memory backup` STILL WORKS against          this database (it copies the bytes through the read-oriented funnel without          migrating them) — snapshot it before doing anything else; `ai-memory boot` and          `ai-memory doctor` report this refusal by name rather than an opaque open          failure. To proceed: restore the correct `schema_version` row (the version this          database was last migrated to), or restore a snapshot taken before the stamp          was lost (#2564)."
    )
}

/// Canonical schema version tip mirrored for [`SchemaVersionPoisoned::new`]
/// (`src/storage/migrations.rs::CURRENT_SCHEMA_VERSION`, `src/store/postgres.rs`).
const CURRENT_SCHEMA_VERSION: i64 = 109;

impl SchemaVersionPoisoned {
    /// Build the refusal for `observed`, rendering the operator message and
    /// filling `max`/`supported` from the live ladder constants.
    #[must_use]
    pub fn new(observed: i64, backend: &'static str, target: &str) -> Self {
        let max = crate::models::vocab::MAX_SCHEMA_VERSION;
        let supported = CURRENT_SCHEMA_VERSION;
        Self {
            observed,
            max,
            supported,
            backend,
            target: target.to_string(),
            detail: render_poisoned(observed, max, supported, backend, target),
        }
    }
}

fn render_poisoned(observed: i64, max: i64, supported: i64, backend: &str, target: &str) -> String {
    let remediation = if backend == crate::models::layer_consts::BACKEND_POSTGRES {
        format!(
            "This shared postgres ledger cannot be repaired through the CLI (which refuses to \
             write a served store, #2572): remove the out-of-band row with an admin connection \
             — `DELETE FROM schema_version WHERE version > {supported};` — so `MAX(version)` \
             reads a real value again, then restart the fleet. New out-of-band writes are \
             rejected at the boundary by the `schema_version` CHECK once this database has \
             migrated."
        )
    } else {
        format!(
            "To repair: `ai-memory doctor --repair-schema-version <N>` restamps this database to \
             version <N> (SNAPSHOT-FIRST — it writes a sibling backup before touching the \
             stamp), where <N> is the version this database was last migrated to (at most \
             {supported}, the tip this binary understands)."
        )
    };
    format!(
        "database schema stamp is POISONED: {target} ({backend}) records schema version \
         {observed}, which is ABOVE the maximum any real migration ladder can reach \
         (v{max}). No ai-memory binary ever wrote this — it is a fabricated / corrupted \
         `schema_version` value (an unconstrained integer let one be written), NOT a database \
         from a newer binary, so \"run a newer binary\" and \"restore a pre-upgrade snapshot\" \
         cannot recover it. Refusing to operate it — treating it as a downgrade would replay \
         nothing and leave every daemon reading this ledger locked out. Reads still work: \
         `ai-memory backup` continues to operate against this database, so snapshot it before \
         doing anything else. {remediation} On postgres this schema is SHARED by every daemon \
         on the cluster (#2555)."
    )
}

impl fmt::Display for SchemaVersionPoisoned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SchemaVersionPoisoned {}

/// One append-only bootstrap-`SCHEMA` relation guarded by a high-water mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatermarkedRelation {
    pub name: &'static str,
    pub integrity_note: &'static str,
}

/// SSOT of watermarked append-only bootstrap relations.
pub const WATERMARKED_RELATIONS: &[WatermarkedRelation] = &[WatermarkedRelation {
    name: TABLE_AGENT_LINEAGE,
    integrity_note: "the identity-succession lineage chain (genesis → rotation → recovery → \
                     revocation records keyed by (agent_id, epoch)) is gone — every agent's \
                     cryptographic provenance back to genesis, and the v80 custody/revocation \
                     history, cannot be verified",
}];

/// Verdict of comparing a watermarked relation's live count against its mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkVerdict {
    /// Live count is at or above the recorded mark.
    Intact { advance_to: Option<i64> },
    /// Stored mark strictly exceeds live count: append-only relation lost rows.
    Regressed { high_water: i64, current: i64 },
}

/// Pure classification of a live count against a stored high-water mark.
#[must_use]
pub fn classify_watermark(stored: Option<i64>, current: i64) -> WatermarkVerdict {
    let high_water = stored.unwrap_or(0);
    if high_water > current {
        WatermarkVerdict::Regressed {
            high_water,
            current,
        }
    } else if current > high_water {
        WatermarkVerdict::Intact {
            advance_to: Some(current),
        }
    } else {
        WatermarkVerdict::Intact { advance_to: None }
    }
}

/// Operator-facing refusal raised when a watermarked relation regressed (#3172).
#[must_use]
pub fn lineage_loss_message(
    relation: &str,
    integrity_note: &str,
    high_water: i64,
    current: i64,
) -> String {
    format!(
        "refusing to open: the append-only relation `{relation}` REGRESSED from a \
         previously-recorded high-water mark of {high_water} row(s) to {current} — {integrity_note}. \
         This is schema-masked data loss: the bootstrap schema re-creates `{relation}` EMPTY on \
         every open, so the drop is invisible to table-existence checks and would otherwise be \
         rebuilt over zero rows and stamped as success. The database is UNCHANGED and remains \
         readable at its current version. Restore `{relation}` from a backup that contains its \
         rows, or set {env}=1 to ACKNOWLEDGE the loss and proceed — which RESETS the high-water \
         mark to {current} and is not reversible.",
        env = crate::config::ENV_ALLOW_LINEAGE_REGRESSION,
    )
}

/// Render the schema-ahead-of-binary refusal shared by both backends (#2445).
#[must_use]
pub fn render_schema_ahead(observed: i64, supported: i64, backend: &str, target: &str) -> String {
    let copy_selector = if backend == BACKEND_POSTGRES {
        COPY_SELECTOR_POSTGRES
    } else {
        COPY_SELECTOR_SQLITE
    };
    format!(
        "database schema is AHEAD of this binary: {target} ({backend}) is on schema \
         v{observed}. This database was written by a newer ai-memory build (schema \
         v{observed}); this binary (ai-memory {bin}) supports schema v{supported}; \
         upgrade ai-memory to the build that wrote this database, or open a backup copy \
         with {copy_selector}. Refusing to operate it — an older binary writing a newer \
         schema drops columns it does not know and violates invariants the newer \
         migrations established, which is silent corruption of the durable tier. Reads \
         still work: `ai-memory backup`, `boot` and `doctor` continue to operate against \
         this database, so snapshot it before doing anything else, or restore a snapshot \
         taken BEFORE the schema moved. If you have verified this binary can safely \
         operate this database, set {env}={observed} for this process only (it is \
         refused under the asi-hard security profile, and it stops applying the moment \
         the database moves again). On postgres this schema is SHARED by every daemon on \
         the cluster — one node's upgrade moves it for all of them (#2445).",
        bin = crate::PKG_VERSION,
        env = crate::models::vocab::ENV_ALLOW_SCHEMA_AHEAD,
    )
}

/// Render the refusal for an override hatch that does not match `observed`.
#[must_use]
pub(crate) fn render_schema_hatch_mismatch(
    observed: i64,
    supported: i64,
    backend: &str,
    target: &str,
    raw: &str,
) -> String {
    format!(
        "{base} NOTE: {env} is set to `{raw}`, which does not authorise this database \
         (it must be the exact observed version, {observed}); the guard is refusing as if \
         it were unset.",
        base = render_schema_ahead(observed, supported, backend, target),
        env = crate::models::vocab::ENV_ALLOW_SCHEMA_AHEAD,
    )
}

/// Pure schema-ahead-of-binary verdict shared verbatim by both backends (#2445).
///
/// # Errors
///
/// [`SchemaAheadOfBinary`] when `observed > supported` (or `< 0`) and no exact
/// override hatch is active.
pub fn evaluate_schema_guard(
    observed: i64,
    supported: i64,
    backend: &'static str,
    target: &str,
) -> Result<(), SchemaAheadOfBinary> {
    if (0..=supported).contains(&observed) {
        return Ok(());
    }
    let raw = if observed < 0 {
        String::new()
    } else if let Some(val) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.allow_schema_ahead.clone().unwrap_or_default()
    }) {
        val
    } else {
        std::env::var(crate::models::vocab::SCHEMA_AHEAD_OVERRIDE_ENV).unwrap_or_default()
    };
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.parse::<i64>() == Ok(observed) {
        tracing::warn!(
            target: crate::models::vocab::SCHEMA_GUARD_TRACE_TARGET,
            observed,
            supported,
            backend,
            target,
            "schema-downgrade guard OVERRIDDEN by operator hatch — this binary is \
             operating a database newer than it understands; the bootstrap schema and \
             the migration ladder are BOTH skipped, and any write may corrupt rows the \
             newer schema owns"
        );
        return Ok(());
    }
    let detail = if trimmed.is_empty() {
        render_schema_ahead(observed, supported, backend, target)
    } else {
        render_schema_hatch_mismatch(observed, supported, backend, target, trimmed)
    };
    tracing::warn!(
        target: crate::models::vocab::SCHEMA_GUARD_TRACE_TARGET,
        observed,
        supported,
        backend,
        target,
        "schema-downgrade guard REFUSED an open — database is newer than this binary"
    );
    Err(SchemaAheadOfBinary {
        observed,
        supported,
        backend,
        target: target.to_string(),
        detail,
    })
}

/// Refuse any observed schema version above `MAX_SCHEMA_VERSION` (#2555).
///
/// # Errors
///
/// [`SchemaVersionPoisoned`] when `observed > MAX_SCHEMA_VERSION`.
pub fn assert_schema_not_poisoned(
    observed: i64,
    backend: &'static str,
    target: &str,
) -> Result<(), SchemaVersionPoisoned> {
    if observed > crate::models::vocab::MAX_SCHEMA_VERSION {
        let refusal = SchemaVersionPoisoned::new(observed, backend, target);
        tracing::warn!(
            target: crate::models::vocab::SCHEMA_GUARD_TRACE_TARGET,
            observed,
            max = refusal.max,
            backend,
            target,
            "schema-version guard REFUSED an open — the recorded schema version is above the \
             maximum any real migration ladder can reach (a poisoned ledger)"
        );
        return Err(refusal);
    }
    Ok(())
}

/// v1.0.0 #5035 — the last observed version the hatch authorised for a
/// LIFETIME write, so the "OVERRIDDEN" WARN fires once per version instead of
/// once per write.
static LIVE_HATCH_WARNED: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(i64::MIN);

/// v1.0.0 #5035 — the QUIET lifetime twin of [`evaluate_schema_guard`],
/// shared by both backends' write gates.
///
/// # Errors
///
/// [`SchemaAheadOfBinary`] rendered against [`crate::models::vocab::LIVE_TARGET_LABEL`].
pub fn live_write_verdict(
    observed: i64,
    supported: i64,
    backend: &'static str,
) -> Result<(), SchemaAheadOfBinary> {
    use std::sync::atomic::Ordering;
    let target = crate::models::vocab::LIVE_TARGET_LABEL;
    // STD2-P1-1 (#10830) — a live open connection can never legitimately
    // observe schema_version < 1 (deleted, zeroed, or negative stamp).
    // Refuse unconditionally regardless of any schema-ahead hatch.
    if observed < 1 {
        return Err(SchemaAheadOfBinary {
            observed,
            supported,
            backend,
            target: target.to_string(),
            detail: render_zeroed(observed, supported, backend, target),
        });
    }
    if observed <= supported {
        return Ok(());
    }
    if observed > crate::models::vocab::MAX_SCHEMA_VERSION {
        return Err(SchemaAheadOfBinary {
            observed,
            supported,
            backend,
            target: target.to_string(),
            detail: SchemaVersionPoisoned::new(observed, backend, target).detail,
        });
    }
    let raw = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.allow_schema_ahead.clone().unwrap_or_default()
    })
    .unwrap_or_else(|| {
        std::env::var(crate::models::vocab::SCHEMA_AHEAD_OVERRIDE_ENV).unwrap_or_default()
    });
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.parse::<i64>() == Ok(observed) {
        if LIVE_HATCH_WARNED.swap(observed, Ordering::AcqRel) != observed {
            tracing::warn!(
                target: crate::models::vocab::SCHEMA_GUARD_TRACE_TARGET,
                observed,
                supported,
                backend,
                "schema-downgrade guard OVERRIDDEN by operator hatch for writes on an \
                 already-open connection — the schema moved ahead after open; any write \
                 may corrupt rows the newer schema owns (warned once per version)"
            );
        }
        return Ok(());
    }
    let detail = if trimmed.is_empty() {
        render_schema_ahead(observed, supported, backend, target)
    } else {
        render_schema_hatch_mismatch(observed, supported, backend, target, trimmed)
    };
    Err(SchemaAheadOfBinary {
        observed,
        supported,
        backend,
        target: target.to_string(),
        detail,
    })
}
