// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #2006 — the symmetric Portability-v2 importer (spec §V2-1 L2/L3).
//!
//! ## Data-integrity contract (the highest-order constraint)
//!
//! The importer is a BULK WRITE into the source-of-truth memory TEXT, so it is
//! **FAIL-CLOSED and ALL-OR-NOTHING**:
//!
//! - **One transaction.** Every class is applied inside ONE
//!   `BEGIN IMMEDIATE` [`rusqlite::Transaction`]. A fatal per-row error (a
//!   malformed DTO, a DB fault) short-circuits via `?`, the [`rusqlite::Transaction`]
//!   drops WITHOUT commit, and SQLite rolls the whole import back — so a rejected
//!   bundle applies **ZERO rows**. There is no partial apply.
//! - **The signed spine is re-verified before commit.** After the rows are
//!   staged in the transaction, [`crate::signed_events::verify_audit_trail`] runs
//!   over the STAGED state. If the imported audit chain is not internally sound
//!   (a broken hash link from a tampered row, a sequence gap from a truncated
//!   bundle, or detected tail-truncation) the transaction is rolled back and the
//!   import is REFUSED with a loud error. A malformed / tampered / truncated
//!   bundle can never land.
//! - **Verbatim, never re-signed.** The signed classes cross byte-preserved and
//!   are RAW-inserted (their `append_*` helpers would recompute
//!   `prev_hash`/`sequence`/`record_bytes` and rewrite the signed pre-image); the
//!   destination re-verify therefore sees the ORIGINAL signatures. This IS the L2
//!   guarantee: the integrity guarantee is verbatim preservation.
//!
//! ## Ordering (spec §V2-5a + the #2006 vote's lineage finding)
//! 1. `forget_tombstones` FIRST — tombstone-before-admit, so a forgotten row
//!    can never resurrect through the memory insert;
//! 2. `memories` (tombstoned ids skipped, id-keyed idempotent) + `links`;
//! 3. `signed_events` (the audit spine) — RAW, byte-preserved;
//! 4. `memory_revisions` — RAW, byte-preserved;
//! 5. `agent_lineage` — RAW, byte-preserved (the record body + its ORIGINAL
//!    signature; `record_bytes` is recomputed byte-identically via the record's
//!    own canonical-CBOR encoder, and the succession WITNESSES ride the
//!    `signed_events` array — so the importer never re-witnesses / re-signs and
//!    never double-anchors). The `metadata.agent_pubkey` binding is NOT
//!    auto-synced on import (advisory, like the trust anchors — the destination
//!    keeps its own enrolled keys);
//! 6. `model_attestations` — RAW, write-once TOFU;
//! 7. `governance_rules` — verify-or-drop (an unverifiable operator signature is
//!    dropped with a WARN + counted, never silently trusted);
//! 8. `trust_anchors` — ADVISORY only, recorded in the report, never adopted as a
//!    trust root (the destination K1-pins its own out-of-band keys).
//!
//! ## v85 schema composition (#1825 cid, #2167 embedding_space, #1834 valid-time)
//! `memories` cross via the screened [`crate::models::Memory`] path, so their
//! DURABLE truth (title/content/tags/namespace/kind/metadata/created_at/…)
//! round-trips losslessly. The v85 columns compose as follows and are NOT a
//! data-loss: the `cid` content-address is content-addressed and
//! DETERMINISTICALLY re-derived by `db::insert` from the genesis fields (which
//! round-trip); `kind_provenance` is re-denormalised from `metadata`;
//! `embedding_space` is a DERIVED-artifact tag on the (unexported, regenerable)
//! embedding vector and is CORRECTLY re-stamped when the destination re-embeds
//! the durable text — carrying the source tag without the vector would falsely
//! label a non-existent vector (a fail-closed violation); the `memories`
//! `valid_from`/`valid_until` v79 claim-bitemporal columns (#1834/#2204) are
//! [`crate::models::Memory`] fields, so they ride the envelope and land through
//! `insert_imported`'s column bindings — a lossless round-trip (pinned by
//! `tests/portability_roundtrip_2006.rs`).

mod apply_archived;
mod apply_live;
mod apply_signed;
mod attestation;
mod lineage_state;
mod pipeline;
mod types;

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests_attestation;
#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_merge;

pub use types::{
    IMPORT_QUARANTINE_REASON_KEY, IMPORT_QUARANTINE_REASON_UNVERIFIED, ImportOptions, ImportReport,
    normalise_import_overlay, quarantine_if_unverified_import,
};

/// Import the full v2 envelope into `conn`, FAIL-CLOSED and ALL-OR-NOTHING.
///
/// Returns a per-class [`ImportReport`] ONLY when the whole bundle landed and
/// the imported signed spine re-verified. Idempotent at the row level (every
/// raw insert is `INSERT OR IGNORE` on the primary key; memories are id-keyed
/// skip-if-present), so re-importing the same envelope is a no-op. Never
/// re-signs; preserves every signed byte.
///
/// # Errors
/// Returns `Err` (and applies ZERO rows — the transaction rolls back) when:
/// - the envelope's `spec_version` is not the supported `"2"`, or its
///   `db_schema_version` is NEWER than the destination's applied schema
///   (#2210 — a newer-producer bundle must refuse loudly, never partially
///   ingest);
/// - a DTO cannot be reconstructed (a closed-vocabulary slug outside its enum —
///   a malformed / tampered bundle);
/// - a row insert hits a DB fault;
/// - the imported audit spine does not re-verify (a tampered / truncated /
///   malformed bundle) — the fail-closed spine gate;
/// - the staged `memory_revisions` chain does not replay (#2209 — a tampered
///   revision row, a duplicate/gapped sequence from merging a foreign chain
///   into a non-empty destination, or a broken `prev_hash` link);
/// - the staged `agent_lineage` succession chains verify as FORGED (#2209 —
///   a tampered lineage record, or a bundle chain that forks the
///   destination's existing key-succession history);
/// - a RAW `INSERT OR IGNORE` lane's insert was suppressed by a DIVERGENT
///   surviving row at the same key (#3149 — a `forget_tombstones` erasure
///   receipt or a write-once `model_attestations` TOFU pin whose destination
///   twin carries different bytes). Silently keeping the destination row while
///   REPORTING the bundle's as staged would falsify the report, so the import
///   refuses instead.
///
/// The `#2571` lanes (`archived_memories`, `archived_memory_links`,
/// `namespace_meta`) are deliberately NOT in that list. A same-key row there
/// is a MERGE outcome between two independently-running nodes, not evidence
/// that the bundle is corrupt — two nodes that each edited a federated memory
/// hold different `in_place_edit` snapshots under the same id as a matter of
/// course. Refusing the bundle would make a repeat restore permanently red on
/// a steady-state condition (the same objection-O9 reasoning `cli::io`'s
/// import exit code already records), so #3151 gives them the LIVE lane's
/// disposition instead: keep the destination's row, do NOT count it as
/// staged, and emit a per-row WARN + a `*_skipped_divergent` counter so the
/// drop is never silent.
pub fn import_full_envelope(
    conn: &rusqlite::Connection,
    env: &crate::portability::emit::ExportEnvelope,
    opts: &ImportOptions,
) -> anyhow::Result<ImportReport> {
    pipeline::import_full_envelope(conn, env, opts)
}

// Symbols kept in scope for the pre-existing `lineage_rebind_10027_tests`
// sibling test file (which uses `super::*`).
#[cfg(test)]
use crate::identity::lineage::LineageCheck;
#[cfg(test)]
use lineage_state::{destination_prior_state, rebind_kept};
#[cfg(test)]
use rusqlite::{Connection, params};

#[cfg(test)]
#[path = "import_lineage_rebind_10027_tests.rs"]
mod lineage_rebind_10027_tests;

#[cfg(test)]
mod tests {
    use super::pipeline::begin_atomic_import;
    use super::test_support::{fresh_conn, memory_fixture, opts_trusted};
    use super::*;
    use crate::portability::emit::build_full_envelope;
    use std::sync::Mutex;

    static IMPORT_TRACE_LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static IMPORT_TRACE_GUARD: Mutex<()> = Mutex::new(());

    fn import_trace_callback(statement: &str) {
        IMPORT_TRACE_LOG
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(statement.to_string());
    }

    #[test]
    fn atomic_import_reserves_the_writer_up_front_2250() {
        let conn = fresh_conn("begin-immediate-2250");
        conn.execute_batch("CREATE TABLE import_lock_probe (value INTEGER NOT NULL)")
            .unwrap();
        let db_path = conn
            .path()
            .expect("file-backed test connection")
            .to_string();
        let competitor = Connection::open(db_path).unwrap();
        competitor.busy_timeout(std::time::Duration::ZERO).unwrap();

        let tx = begin_atomic_import(&conn).expect("BEGIN IMMEDIATE");
        let err = competitor
            .execute("INSERT INTO import_lock_probe (value) VALUES (1)", [])
            .expect_err("a competing writer must not enter during import staging");
        assert!(
            matches!(
                err,
                rusqlite::Error::SqliteFailure(ref inner, _)
                    if matches!(
                        inner.code,
                        rusqlite::ErrorCode::DatabaseBusy
                            | rusqlite::ErrorCode::DatabaseLocked
                    )
            ),
            "expected SQLite busy/locked from the reserved writer, got {err:?}"
        );

        drop(tx);
        competitor
            .execute("INSERT INTO import_lock_probe (value) VALUES (1)", [])
            .expect("writer proceeds after import rollback");
    }

    #[test]
    fn import_entrypoint_reserves_writer_before_per_row_key_lookup_2250() {
        use base64::Engine as _;

        let _trace_guard = IMPORT_TRACE_GUARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        IMPORT_TRACE_LOG
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();

        let src = fresh_conn("entrypoint-order-src-2250-");
        let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
        let mut dst = fresh_conn("entrypoint-order-dst-2250-");
        let signer = crate::identity::keypair::generate("ai:source-2250").expect("keygen");
        crate::storage::register_agent(&dst, "ai:source-2250", "ai:generic", &[])
            .expect("register signer");
        crate::storage::bind_agent_pubkey_with_keypair(&dst, "ai:source-2250", &signer)
            .expect("bind signer");
        let mut incoming = memory_fixture(
            "mem-entrypoint-order-2250",
            "transaction ordering",
            "ai:source-2250",
        );
        let bound_at = crate::storage::agent_pubkey_versions(&dst, "ai:source-2250")
            .expect("history")
            .pop()
            .expect("bound key version")
            .bound_at;
        let signed_at = crate::identity::attest::canonicalize_attested_created_at(&bound_at)
            .expect("history timestamp canonicalizes for a signed write");
        incoming.created_at.clone_from(&signed_at);
        incoming.updated_at = signed_at;
        let signature =
            crate::identity::attest::sign_memory_write(&signer, &incoming, "ai:source-2250")
                .expect("sign incoming row");
        incoming.metadata.as_object_mut().unwrap().insert(
            crate::models::field_names::WRITE_SIGNATURE.to_string(),
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(signature)),
        );
        env.memories.push(incoming);
        dst.trace(Some(import_trace_callback));
        let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
        dst.trace(None);
        assert_eq!(report.memories, 1);
        assert_eq!(report.attestation_downgraded, 0);

        let trace = IMPORT_TRACE_LOG
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let begin = trace
            .iter()
            .position(|statement| statement.trim_start().starts_with("BEGIN IMMEDIATE"))
            .expect("entrypoint must open BEGIN IMMEDIATE");
        let snapshot = trace
            .iter()
            .position(|statement| {
                statement.contains("json_extract(metadata, '$.agent_pubkey')")
                    && statement.contains("WHERE namespace")
            })
            .expect("a signed row must resolve the destination-enrolled author key");
        assert!(
            begin < snapshot,
            "writer reservation must precede each signed row's key lookup; trace={trace:?}"
        );
    }

    fn opts_caller_3625(trust: bool) -> ImportOptions {
        ImportOptions {
            trust_source: trust,
            caller_agent_id: "ai:caller".into(),
            ..ImportOptions::default()
        }
    }

    fn v2_import_read_3625(id: &str, metadata: serde_json::Value) -> crate::models::Memory {
        let src = fresh_conn("src-3625-");
        let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
        let mut m = memory_fixture(id, "t3625", "seed-author");
        m.metadata = metadata;
        env.memories.push(m);
        let dst = fresh_conn("dst-3625-");
        import_full_envelope(&dst, &env, &opts_caller_3625(true)).expect("import");
        crate::db::get(&dst, id).expect("get").expect("row")
    }

    #[test]
    fn v2_import_trust_source_keeps_present_author_3625() {
        // (a) object WITH agent_id -> Kept (control).
        let m = v2_import_read_3625(
            "20000000-0000-0000-0000-000000000001",
            serde_json::json!({"agent_id": "src-author"}),
        );
        assert_eq!(
            m.metadata.get("agent_id").and_then(|v| v.as_str()),
            Some("src-author")
        );
    }

    #[test]
    fn v2_import_stamps_authorless_even_under_trust_source_3625() {
        // (b) object WITHOUT agent_id -> Applied. RED pre-wire.
        let m = v2_import_read_3625(
            "20000000-0000-0000-0000-000000000002",
            serde_json::json!({}),
        );
        assert_eq!(
            m.metadata.get("agent_id").and_then(|v| v.as_str()),
            Some("ai:caller"),
            "metadata={}",
            m.metadata
        );
    }
}
