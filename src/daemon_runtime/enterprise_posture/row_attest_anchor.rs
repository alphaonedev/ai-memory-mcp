// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10086 A-4 — check #23 of the certified enterprise-federation posture: the
//! row-attestation verifier has an out-of-database trust anchor.
//!
//! Split out of `enterprise_federation_posture.rs` under the QUAL-10
//! submodule-over-bump rule (the #3553 `synchronous.rs` precedent). The
//! predicate is `TrustAnchor::from_key_dir`, the one source
//! `row_attest::sqlite::verify_sqlite` takes its verifying keys from, so a
//! green row proves the verifier runs anchored. The row reads only the key
//! directory: it opens no database and needs no schema migration.

use super::{PostureCheck, check};
use crate::enterprise_federation_posture::pg_data_tier::{
    LivePgDataTierObservation, redact_probe_error,
};
use crate::storage::row_attest::anchor::{AnchorLoad, TrustAnchor};

/// Control label of check #24 (the doctor report line).
pub(super) const CONTROL: &str = "row attestation trust anchor";

/// Check #24 over the deployment's key directory and, on PostgreSQL, live
/// `row_attestations` activation (`S3-P0-4` / `#10830`).
pub(super) fn check_row_attest_anchor(
    backend_is_postgres: bool,
    live_pg: Option<&LivePgDataTierObservation>,
) -> PostureCheck {
    row_from_backend(&TrustAnchor::from_key_dir(), backend_is_postgres, live_pg)
}

/// Render the row from `load` (SQLite compatibility wrapper for tests).
#[cfg(test)]
pub(super) fn row_from(load: &AnchorLoad) -> PostureCheck {
    row_from_backend(load, false, None)
}

/// Render the row from `load`, `backend_is_postgres`, and optional `live_pg`.
///
/// On SQLite, an `Anchored` key directory passes and `Unanchored` fails closed.
/// On PostgreSQL (`S3-P0-4` / `#10830`), the key directory alone is NEVER
/// sufficient when a live observation is present (or when `sal-postgres` is not
/// compiled): Check #24 fails closed unless `live_pg.probe_error.is_none()` AND
/// `live_pg.row_attest_active == Some(true)`.
pub(super) fn row_from_backend(
    load: &AnchorLoad,
    backend_is_postgres: bool,
    live_pg: Option<&LivePgDataTierObservation>,
) -> PostureCheck {
    let (anchor_ok, anchor_actual) = match load {
        AnchorLoad::Anchored(a) => (
            true,
            format!(
                "anchored at {} ({} key(s))",
                a.source().display(),
                a.fingerprints().len()
            ),
        ),
        AnchorLoad::Unanchored(why) => (false, format!("unanchored: {why}")),
    };

    if !backend_is_postgres || !anchor_ok {
        return check(
            CONTROL,
            "the key directory loads as the row-attestation trust anchor (anchored)",
            anchor_actual,
            anchor_ok,
            "provision the agent public keys in the key directory (AI_MEMORY_KEY_DIR or the default \
             key directory) so row attestations verify against an out-of-database anchor",
        );
    }

    let required = "the key directory loads as the row-attestation trust anchor (anchored) AND \
                    PostgreSQL row_attestations is active (signed cutover watermark present)";
    let remediation = "arm PostgreSQL row_attestations with an anchored signing key and verify \
                       with `ai-memory audit verify-rows --store-url <dsn>` (S3-P0-4 / #10830)";

    match live_pg {
        Some(obs) if obs.probe_error.is_some() => {
            let err = redact_probe_error(obs.probe_error.as_deref().unwrap_or("probe failed"));
            check(
                CONTROL,
                required,
                format!("{anchor_actual}; postgres row_attestations probe failed: {err}"),
                false,
                remediation,
            )
        }
        Some(obs) if obs.row_attest_active == Some(true) => check(
            CONTROL,
            required,
            format!("{anchor_actual}; postgres row_attestations active"),
            true,
            remediation,
        ),
        Some(_) => check(
            CONTROL,
            required,
            format!(
                "{anchor_actual}; postgres row_attestations inactive (no signed cutover watermark)"
            ),
            false,
            remediation,
        ),
        None => {
            if pg_feature_compiled() {
                // Static pre-runtime boot evaluation (`evaluate` with no live
                // DB connection, mirroring Check #25 `pg_data_tier.rs`). Live
                // verification runs under `doctor --posture enterprise-federation`.
                check(
                    CONTROL,
                    required,
                    format!(
                        "{anchor_actual}; backend=postgres; static pre-runtime check only \
                         (run `ai-memory doctor --posture enterprise-federation` for live \
                         PostgreSQL row_attestations verification)"
                    ),
                    true,
                    remediation,
                )
            } else {
                check(
                    CONTROL,
                    required,
                    format!(
                        "{anchor_actual}; backend=postgres cannot be verified without \
                         PostgreSQL SAL support compiled into this binary"
                    ),
                    false,
                    remediation,
                )
            }
        }
    }
}

#[cfg(feature = "sal-postgres")]
const fn pg_feature_compiled() -> bool {
    true
}

#[cfg(not(feature = "sal-postgres"))]
const fn pg_feature_compiled() -> bool {
    false
}

#[cfg(test)]
#[path = "row_attest_anchor_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::seed_anchor_key;
