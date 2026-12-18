// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3149 and #3151 write-once identity-probe and archived/namespace merge-disposition tests.

use super::pipeline::import_full_envelope;
use super::test_support::{fresh_conn, memory_fixture, opts_trusted};
use crate::portability::emit::build_full_envelope;
use rusqlite::{Connection, params};

// ───────────────────────────────────────────────────────────────────
// #3149 — the RAW `INSERT OR IGNORE` lanes must never report a row
// that did not land. `execute`'s affected-row count was discarded, so
// a bundle row suppressed by a DIFFERENT surviving row at the PK was
// counted as staged — a report that lies about the imported state.
// ───────────────────────────────────────────────────────────────────

/// Seed a `forget_tombstones` row directly (the destination's OWN prior
/// erasure receipt, not one that came from this bundle).
fn seed_tombstone(
    conn: &Connection,
    memory_id: &str,
    forgotten_at: &str,
    signature: Option<&[u8]>,
) {
    conn.execute(
        "INSERT INTO forget_tombstones \
            (memory_id, namespace, forgotten_at, agent_id, signature) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            memory_id,
            "portability",
            forgotten_at,
            "dest-eraser",
            signature
        ],
    )
    .expect("seed tombstone");
}

fn tombstone_dto(
    memory_id: &str,
    forgotten_at: &str,
    signature: Option<Vec<u8>>,
) -> crate::portability::dto::ForgetTombstoneDto {
    crate::portability::dto::ForgetTombstoneDto {
        memory_id: memory_id.into(),
        namespace: "portability".into(),
        forgotten_at: forgotten_at.into(),
        agent_id: Some("dest-eraser".into()),
        signature: signature.map(crate::portability::hex_bytes::HexBytes),
    }
}

/// ★ #3149: a bundle tombstone whose PK is already occupied by a
/// DIFFERENT erasure receipt is REFUSED (fail-closed, zero rows), never
/// silently dropped-and-counted. Fails on pre-fix code, which returned
/// `Ok` with `forget_tombstones == 1` while the destination kept its own
/// bytes.
#[test]
fn divergent_forget_tombstone_is_refused_3149() {
    let src = fresh_conn("tomb-diverge-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.forget_tombstones.push(tombstone_dto(
        "mem-diverge-3149",
        "2026-08-01T00:00:00Z",
        Some(vec![2u8; 64]),
    ));

    let dst = fresh_conn("tomb-diverge-dst-");
    seed_tombstone(
        &dst,
        "mem-diverge-3149",
        "2026-01-01T00:00:00Z",
        Some(&[1u8; 64]),
    );

    let err = import_full_envelope(&dst, &env, &opts_trusted())
        .expect_err("a divergent erasure receipt must REFUSE the import");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("mem-diverge-3149") && msg.contains("DIFFERENT erasure receipt"),
        "the refusal names the row and the reason, got: {msg}"
    );

    // ALL-OR-NOTHING: the destination's own receipt is untouched.
    let (kept_at, kept_sig): (String, Option<Vec<u8>>) = dst
        .query_row(
            "SELECT forgotten_at, signature FROM forget_tombstones WHERE memory_id = ?1",
            params!["mem-diverge-3149"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("dest receipt still present");
    assert_eq!(kept_at, "2026-01-01T00:00:00Z");
    assert_eq!(kept_sig, Some(vec![1u8; 64]));
}

/// ★ #3149: a BYTE-IDENTICAL tombstone already at the destination is an
/// honest idempotent re-import — counted in
/// `idempotent_rows_already_present`, NOT in `forget_tombstones` (nothing
/// was written).
#[test]
fn identical_forget_tombstone_counts_idempotent_not_staged_3149() {
    let src = fresh_conn("tomb-idem-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.forget_tombstones.push(tombstone_dto(
        "mem-idem-3149",
        "2026-01-01T00:00:00Z",
        Some(vec![7u8; 64]),
    ));

    let dst = fresh_conn("tomb-idem-dst-");
    // First import stages it for real.
    let first = import_full_envelope(&dst, &env, &opts_trusted()).expect("first import");
    assert_eq!(first.forget_tombstones, 1, "the receipt landed");
    assert_eq!(first.idempotent_rows_already_present, 0);

    // Re-import the SAME bundle: nothing is written, and the report says so.
    let second = import_full_envelope(&dst, &env, &opts_trusted()).expect("re-import");
    assert_eq!(
        second.forget_tombstones, 0,
        "no row landed, so none is reported as staged"
    );
    assert!(
        second.idempotent_rows_already_present >= 1,
        "the byte-identical row is reported as an idempotent no-op"
    );
}

fn attestation_dto(
    id: &str,
    digest: &str,
    signature: Option<Vec<u8>>,
) -> crate::portability::dto::ModelAttestationDto {
    crate::portability::dto::ModelAttestationDto {
        id: id.into(),
        provider: "openrouter".into(),
        model_ref: "vendor/model-3149".into(),
        model_digest: Some(digest.into()),
        model_family: "model-3149".into(),
        attest_level: "loader_observed".into(),
        agent_id: "ai:attestor-3149".into(),
        signature: signature.map(crate::portability::hex_bytes::HexBytes),
        created_at: "2026-07-14T00:00:00Z".into(),
    }
}

fn seed_attestation(conn: &Connection, id: &str, digest: &str) {
    conn.execute(
        "INSERT INTO model_attestations \
            (id, provider, model_ref, model_digest, model_family, attest_level, \
             agent_id, signature, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            id,
            "openrouter",
            "vendor/model-3149",
            digest,
            "model-3149",
            "loader_observed",
            "ai:attestor-3149",
            Option::<Vec<u8>>::None,
            "2026-07-14T00:00:00Z"
        ],
    )
    .expect("seed attestation");
}

/// ★ #3149: a divergent TOFU model attestation (same id — and the same
/// `UNIQUE (provider, model_ref, model_family, agent_id)` pin — but a
/// DIFFERENT digest) is REFUSED, never reported as staged. Fails on
/// pre-fix code (`Ok`, `model_attestations == 1`, destination digest
/// unchanged).
#[test]
fn divergent_model_attestation_is_refused_3149() {
    let src = fresh_conn("attest-diverge-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.model_attestations
        .push(attestation_dto("attest-3149", "sha256:bundle", None));

    let dst = fresh_conn("attest-diverge-dst-");
    seed_attestation(&dst, "attest-3149", "sha256:destination");

    let err = import_full_envelope(&dst, &env, &opts_trusted())
        .expect_err("a divergent TOFU pin must REFUSE the import");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("attest-3149") && msg.contains("DIFFERENT attestation"),
        "the refusal names the pin and the reason, got: {msg}"
    );

    let kept: String = dst
        .query_row(
            "SELECT model_digest FROM model_attestations WHERE id = ?1",
            params!["attest-3149"],
            |r| r.get(0),
        )
        .expect("dest pin still present");
    assert_eq!(
        kept, "sha256:destination",
        "the destination's write-once TOFU pin is untouched"
    );
}

/// ★ #3149: a byte-identical attestation re-import is an honest
/// idempotent no-op, not a claimed staging.
#[test]
fn identical_model_attestation_counts_idempotent_not_staged_3149() {
    let src = fresh_conn("attest-idem-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.model_attestations
        .push(attestation_dto("attest-idem-3149", "sha256:same", None));

    let dst = fresh_conn("attest-idem-dst-");
    let first = import_full_envelope(&dst, &env, &opts_trusted()).expect("first import");
    assert_eq!(first.model_attestations, 1, "the pin landed");

    let second = import_full_envelope(&dst, &env, &opts_trusted()).expect("re-import");
    assert_eq!(
        second.model_attestations, 0,
        "no row landed, so none is reported as staged"
    );
    assert!(
        second.idempotent_rows_already_present >= 1,
        "the byte-identical pin is reported as an idempotent no-op"
    );
}

// ───────────────────────────────────────────────────────────────────
// #3151 — the #2571 lanes must SIGNAL a same-id row they could not
// apply. Pre-fix `INSERT OR IGNORE` / `ON CONFLICT DO NOTHING` dropped a
// DIVERGENT bundle row with no identity probe, no warning and no
// counter, so a restore/merge onto an older destination snapshot kept
// the stale bytes and discarded the newer ones silently.
// ───────────────────────────────────────────────────────────────────

fn archived_dto(
    id: &str,
    content: &str,
    archived_at: &str,
) -> crate::portability::dto::ArchivedMemoryDto {
    let mut mem = memory_fixture(id, "archived snapshot", "alice");
    mem.content = content.into();
    crate::portability::dto::ArchivedMemoryDto {
        memory: mem,
        archived_at: archived_at.into(),
        archive_reason: "ttl_expired".into(),
        original_tier: None,
        original_expires_at: None,
        embedding: None,
        embedding_dim: None,
        embedding_space: None,
        atomised_into: None,
        atom_of: None,
        mentioned_entity_id: None,
        kind_provenance: None,
    }
}

/// ★ #3151: a bundle `archived_memories` row whose id is already occupied
/// by a DIFFERENT archived snapshot is COUNTED + WARNed, never silently
/// dropped — and the destination's snapshot is KEPT (the LIVE lane's
/// disposition, not a refusal: divergent archived snapshots are an
/// ordinary steady-state merge outcome between two nodes). Fails on
/// pre-fix code: `archived_memories == 0` with no counter and no warning.
#[test]
fn divergent_archived_memory_is_counted_and_warned_3151() {
    let src = fresh_conn("arch-diverge-src-");
    let base = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let dst = fresh_conn("arch-diverge-dst-");
    let mut first = base.clone();
    first.archived_memories.push(archived_dto(
        "mem-arch-3151",
        "the DESTINATION's older snapshot",
        "2026-01-01T00:00:00Z",
    ));
    let seeded = import_full_envelope(&dst, &first, &opts_trusted()).expect("seed import");
    assert_eq!(seeded.archived_memories, 1);

    let mut second = base.clone();
    second.archived_memories.push(archived_dto(
        "mem-arch-3151",
        "the BUNDLE's newer snapshot",
        "2026-08-01T00:00:00Z",
    ));
    let report = import_full_envelope(&dst, &second, &opts_trusted()).expect("import");
    assert_eq!(
        report.archived_memories, 0,
        "the destination's snapshot is KEPT, so nothing was staged"
    );
    assert_eq!(
        report.archived_memories_skipped_divergent, 1,
        "the unapplied snapshot is ACCOUNTED for"
    );
    assert_eq!(
        report.idempotent_rows_already_present, 0,
        "a DIVERGENT survivor is never miscounted as an idempotent no-op"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("mem-arch-3151") && w.contains("DIFFERENT archived snapshot")),
        "a WARN names the dropped snapshot, got: {:?}",
        report.warnings
    );

    // The destination's snapshot is untouched.
    let kept: String = dst
        .query_row(
            "SELECT content FROM archived_memories WHERE id = ?1",
            params!["mem-arch-3151"],
            |r| r.get(0),
        )
        .expect("dest snapshot still present");
    assert_eq!(kept, "the DESTINATION's older snapshot");
}

/// ★ #3151: a byte-identical archived re-import is an honest idempotent
/// no-op — counted, not reported as staged, and never a refusal.
#[test]
fn identical_archived_memory_reimport_is_idempotent_3151() {
    let src = fresh_conn("arch-idem-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.archived_memories.push(archived_dto(
        "mem-arch-idem-3151",
        "a stable archived snapshot",
        "2026-01-01T00:00:00Z",
    ));

    let dst = fresh_conn("arch-idem-dst-");
    let first = import_full_envelope(&dst, &env, &opts_trusted()).expect("first import");
    assert_eq!(first.archived_memories, 1);

    let second = import_full_envelope(&dst, &env, &opts_trusted()).expect("re-import");
    assert_eq!(
        second.archived_memories, 0,
        "no row landed, so none is reported as staged"
    );
    assert!(
        second.idempotent_rows_already_present >= 1,
        "the byte-identical snapshot is reported as an idempotent no-op"
    );
}

fn archived_link_dto(
    created_at: &str,
    attest_level: Option<&str>,
) -> crate::portability::dto::ArchivedMemoryLinkDto {
    crate::portability::dto::ArchivedMemoryLinkDto {
        source_id: "arch-link-src-3151".into(),
        target_id: "arch-link-dst-3151".into(),
        relation: "related_to".into(),
        created_at: created_at.into(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: attest_level.map(ToString::to_string),
        archived_at: "2026-01-01T00:00:00Z".into(),
        source_cid: None,
        target_cid: None,
    }
}

/// ★ #3151: a divergent `archived_memory_links` edge at the same
/// `(source_id, target_id, relation)` PK is COUNTED + WARNed and the
/// destination's edge is KEPT — never silently dropped. Fails on pre-fix
/// code (edge count 0, no counter, no signal).
#[test]
fn divergent_archived_memory_link_is_counted_and_warned_3151() {
    let src = fresh_conn("archlink-diverge-src-");
    let base = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let dst = fresh_conn("archlink-diverge-dst-");
    let mut first = base.clone();
    first
        .archived_memory_links
        .push(archived_link_dto("2026-01-01T00:00:00Z", None));
    let seeded = import_full_envelope(&dst, &first, &opts_trusted()).expect("seed import");
    assert_eq!(seeded.archived_memory_links, 1);

    let mut second = base.clone();
    second
        .archived_memory_links
        .push(archived_link_dto("2026-08-01T00:00:00Z", Some("claimed")));
    let report = import_full_envelope(&dst, &second, &opts_trusted()).expect("import");
    assert_eq!(
        report.archived_memory_links, 0,
        "the destination's edge is KEPT, so nothing was staged"
    );
    assert_eq!(
        report.archived_memory_links_skipped_divergent, 1,
        "the unapplied edge is ACCOUNTED for"
    );
    assert!(
        report.warnings.iter().any(|w| {
            w.contains("arch-link-src-3151")
                && w.contains(crate::portability::link_restore::LINK_CONFLICT_PHRASE)
        }),
        "a WARN names the dropped edge, got: {:?}",
        report.warnings
    );

    let kept: String = dst
        .query_row(
            "SELECT created_at FROM archived_memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
            params!["arch-link-src-3151", "arch-link-dst-3151", "related_to"],
            |r| r.get(0),
        )
        .expect("dest edge still present");
    assert_eq!(kept, "2026-01-01T00:00:00Z");
}

/// ★ #3151: `namespace_meta`'s `ON CONFLICT DO NOTHING` policy is
/// DELIBERATE and unchanged — an import never overrides a binding the
/// destination operator established — but the drop is no longer SILENT:
/// it is counted in `namespace_meta_skipped_divergent` and carries a WARN.
/// A byte-identical binding stays an idempotent no-op. Fails on pre-fix
/// code (counter absent, `warnings` empty).
#[test]
fn divergent_namespace_meta_is_counted_and_warned_3151() {
    let src = fresh_conn("nsmeta-diverge-src-");
    let base = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let dst = fresh_conn("nsmeta-diverge-dst-");
    let mut first = base.clone();
    first
        .namespace_meta
        .push(crate::portability::dto::NamespaceMetaDto {
            namespace: "ns-3151".into(),
            standard_id: Some("dest-standard".into()),
            parent_namespace: None,
            updated_at: "2026-01-01T00:00:00Z".into(),
        });
    let seeded = import_full_envelope(&dst, &first, &opts_trusted()).expect("seed import");
    assert_eq!(seeded.namespace_meta, 1);
    assert_eq!(seeded.namespace_meta_skipped_divergent, 0);

    let mut second = base.clone();
    second
        .namespace_meta
        .push(crate::portability::dto::NamespaceMetaDto {
            namespace: "ns-3151".into(),
            standard_id: Some("bundle-standard".into()),
            parent_namespace: None,
            updated_at: "2026-08-01T00:00:00Z".into(),
        });
    let report = import_full_envelope(&dst, &second, &opts_trusted()).expect("import");
    assert_eq!(
        report.namespace_meta, 0,
        "the destination binding is KEPT (DO NOTHING is deliberate)"
    );
    assert_eq!(
        report.namespace_meta_skipped_divergent, 1,
        "the unapplied binding is now ACCOUNTED for"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("ns-3151") && w.contains("DIFFERENT binding")),
        "a WARN names the dropped binding, got: {:?}",
        report.warnings
    );

    let kept: String = dst
        .query_row(
            "SELECT standard_id FROM namespace_meta WHERE namespace = ?1",
            params!["ns-3151"],
            |r| r.get(0),
        )
        .expect("dest binding still present");
    assert_eq!(kept, "dest-standard");

    // Control: re-importing the destination's OWN binding is a silent,
    // counted idempotent no-op — never a divergence warning.
    let idem = import_full_envelope(&dst, &first, &opts_trusted()).expect("idempotent import");
    assert_eq!(idem.namespace_meta_skipped_divergent, 0);
    assert!(idem.idempotent_rows_already_present >= 1);
}

/// ★ #3151: the divergence probe must never be able to FAIL an import.
/// `read_archived_memory` is fail-closed on an at-rest envelope it cannot
/// open, and a crypto-ERASED row (#1956 — a forget destroys the wrapped
/// DEK) is undecryptable BY DESIGN. An unreadable destination row is
/// therefore treated as "cannot be proven identical": the destination's
/// row is KEPT (never resurrect content an erasure destroyed), the
/// bundle's copy is NOT applied, and it is counted + WARNed — the import
/// as a whole still succeeds.
#[test]
fn unreadable_destination_archived_row_does_not_abort_the_import_3151() {
    let src = fresh_conn("arch-erased-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.archived_memories.push(archived_dto(
        "mem-arch-erased-3151",
        "pre-erasure archived text",
        "2026-01-01T00:00:00Z",
    ));

    let dst = fresh_conn("arch-erased-dst-");
    let seeded = import_full_envelope(&dst, &env, &opts_trusted()).expect("seed import");
    assert_eq!(seeded.archived_memories, 1);

    // Simulate the #1956 crypto-erasure of the destination's snapshot:
    // the content column is emptied and the envelope is rewritten to the
    // ERASED marker, exactly the shape `open_content` refuses.
    dst.execute(
        "UPDATE archived_memories SET content = '', encrypted_envelope = ?2 WHERE id = ?1",
        params![
            "mem-arch-erased-3151",
            [crate::encryption::ERASED_ENVELOPE_VERSION].as_slice()
        ],
    )
    .expect("erase the destination snapshot");

    let report = import_full_envelope(&dst, &env, &opts_trusted())
        .expect("an unreadable destination row must NOT abort the import");
    assert_eq!(
        report.archived_memories, 0,
        "the erased destination row is KEPT, so nothing was staged"
    );
    assert_eq!(
        report.archived_memories_skipped_divergent, 1,
        "the unapplied snapshot is ACCOUNTED for"
    );
    assert_eq!(
        report.idempotent_rows_already_present, 0,
        "an UNREADABLE survivor is never miscounted as byte-identical"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| { w.contains("mem-arch-erased-3151") && w.contains("could not be read") }),
        "a WARN names the unreadable row, got: {:?}",
        report.warnings
    );

    // The erasure stands: the bundle's pre-erasure copy is NOT resurrected.
    let (content, envelope): (String, Option<Vec<u8>>) = dst
        .query_row(
            "SELECT content, encrypted_envelope FROM archived_memories WHERE id = ?1",
            params!["mem-arch-erased-3151"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("erased row still present");
    assert_eq!(content, "");
    assert_eq!(
        envelope.as_deref(),
        Some([crate::encryption::ERASED_ENVELOPE_VERSION].as_slice()),
        "the erased envelope is untouched"
    );
}
