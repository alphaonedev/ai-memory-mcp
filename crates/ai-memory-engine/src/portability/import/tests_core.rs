// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core round-trip, idempotence, tamper, tombstone/archive, revision, lineage, and version-gate tests.

use super::pipeline::import_full_envelope;
use super::test_support::{append_row, fresh_conn, memory_fixture, opts_default, opts_trusted};
use crate::portability::emit::{ExportEnvelope, build_full_envelope};
use crate::signed_events::list_signed_events;
use crate::storage::ConflictMode;

#[test]
fn signed_events_round_trip_byte_exact_and_reverify() {
    let src = fresh_conn("src-");
    for i in 0..5 {
        append_row(&src, i);
    }
    let src_rows = list_signed_events(&src, None, usize::MAX, 0).expect("src rows");
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    assert_eq!(env.signed_events.len(), 5);

    let dst = fresh_conn("dst-");
    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
    assert_eq!(report.signed_events, 5);
    assert!(report.committed, "the fail-closed import committed");

    let dst_rows = list_signed_events(&dst, None, usize::MAX, 0).expect("dst rows");
    assert_eq!(dst_rows.len(), src_rows.len());
    for (a, b) in src_rows.iter().zip(dst_rows.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(
            a.payload_hash, b.payload_hash,
            "payload_hash byte-preserved"
        );
        assert_eq!(a.prev_hash, b.prev_hash, "prev_hash byte-preserved");
        assert_eq!(a.sequence, b.sequence, "sequence preserved");
        assert_eq!(a.signature, b.signature);
        assert_eq!(a.cause_hash, b.cause_hash);
    }
    assert!(report.reverify_chain_ok, "imported chain re-verifies");
}

#[test]
fn import_is_idempotent() {
    let src = fresh_conn("idem-src-");
    for i in 0..3 {
        append_row(&src, i);
    }
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let dst = fresh_conn("idem-dst-");
    let first = import_full_envelope(&dst, &env, &opts_trusted()).expect("import 1");
    let second = import_full_envelope(&dst, &env, &opts_trusted()).expect("import 2");
    assert_eq!(first.signed_events, 3);
    assert_eq!(second.signed_events, 3);
    let rows = list_signed_events(&dst, None, usize::MAX, 0).expect("rows");
    assert_eq!(rows.len(), 3, "no duplicate rows on re-import");
    assert!(second.reverify_chain_ok);
    assert!(second.committed);
}

/// ★ FAIL-CLOSED: a TAMPERED bundle (an interior signed_events row whose
/// bytes were altered) is REJECTED and applies ZERO rows — no partial apply.
#[test]
fn tampered_bundle_is_rejected_with_zero_rows_applied() {
    let src = fresh_conn("tamper-src-");
    for i in 0..5 {
        append_row(&src, i);
    }
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    // Tamper an INTERIOR row's payload_hash: the next row's `prev_hash` was
    // computed over the ORIGINAL bytes, so the imported chain no longer links.
    env.signed_events[1].payload_hash = crate::portability::hex_bytes::HexBytes(vec![0xba, 0xad]);

    let dst = fresh_conn("tamper-dst-");
    let err = import_full_envelope(&dst, &env, &opts_trusted())
        .expect_err("tampered bundle must be rejected");
    assert!(
        err.to_string().contains("REJECTED"),
        "loud fail-closed error, got: {err}"
    );
    // NO partial apply: the destination is untouched.
    assert!(
        list_signed_events(&dst, None, usize::MAX, 0)
            .expect("rows")
            .is_empty(),
        "a rejected import must leave ZERO rows"
    );
}

/// ★ FAIL-CLOSED: a TRUNCATED bundle (an interior signed_events row removed,
/// opening a sequence gap) is REJECTED and applies ZERO rows.
#[test]
fn truncated_bundle_is_rejected_with_zero_rows_applied() {
    let src = fresh_conn("trunc-src-");
    for i in 0..5 {
        append_row(&src, i);
    }
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    // Drop an interior row → the surviving chain has a sequence gap AND a
    // broken hash link.
    env.signed_events.remove(2);

    let dst = fresh_conn("trunc-dst-");
    let err = import_full_envelope(&dst, &env, &opts_trusted())
        .expect_err("truncated bundle must be rejected");
    assert!(err.to_string().contains("REJECTED"), "got: {err}");
    assert!(
        list_signed_events(&dst, None, usize::MAX, 0)
            .expect("rows")
            .is_empty(),
        "a rejected import must leave ZERO rows"
    );
}

/// ★ #2208 FORGET COVENANT: a memory the DESTINATION forgot (row erased +
/// dest tombstone recorded) must NOT resurrect on a re-import of a bundle
/// that still carries it. Fails on pre-#2208 code (only the BUNDLE's
/// tombstones were consulted; `storage::insert` re-admitted the row).
#[test]
fn dest_forgotten_memory_is_not_resurrected_2208() {
    let src = fresh_conn("forget-src-");
    let mem = memory_fixture("mem-forget-2208", "forgettable", "alice");
    crate::storage::insert_imported(&src, &mem).expect("seed unsigned source row");
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let dst = fresh_conn("forget-dst-");
    import_full_envelope(&dst, &env, &opts_trusted()).expect("first import");
    assert!(
        crate::storage::get(&dst, "mem-forget-2208")
            .expect("get")
            .is_some(),
        "first import landed the row"
    );

    // The destination operator forgets it — the durable erasure receipt.
    let forgotten =
        crate::storage::forget(&dst, Some("portability"), None, None, false).expect("dest forget");
    assert_eq!(forgotten, 1, "dest forgot the row");
    assert!(
        crate::storage::memory_is_tombstoned(&dst, "mem-forget-2208").expect("probe"),
        "dest recorded a forget tombstone"
    );

    // Re-import the SAME bundle: the forgotten content must stay gone.
    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("re-import");
    assert!(
        crate::storage::get(&dst, "mem-forget-2208")
            .expect("get")
            .is_none(),
        "the forgotten memory must NOT resurrect through the import"
    );
    assert_eq!(report.tombstoned_skipped, 1, "the skip is counted");
    assert!(
        crate::storage::memory_is_tombstoned(&dst, "mem-forget-2208").expect("probe"),
        "the tombstone survives the import"
    );
}

/// #2208 adjacent: a memory the DESTINATION archived must not be
/// re-admitted LIVE (dual residency in `memories` + `archived_memories`).
#[test]
fn dest_archived_memory_is_not_readmitted_live_2208() {
    let src = fresh_conn("arch-src-");
    let mem = memory_fixture("mem-arch-2208", "archivable", "alice");
    crate::storage::insert_imported(&src, &mem).expect("seed unsigned source row");
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let dst = fresh_conn("arch-dst-");
    import_full_envelope(&dst, &env, &opts_trusted()).expect("first import");
    assert!(
        crate::storage::archive_memory(&dst, "mem-arch-2208", Some("test")).expect("archive"),
        "dest archived the row"
    );

    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("re-import");
    assert_eq!(report.archived_skipped, 1, "the archived skip is counted");
    assert!(
        crate::storage::get(&dst, "mem-arch-2208")
            .expect("get")
            .is_none(),
        "the archived memory must NOT be re-admitted live"
    );
    assert!(
        crate::storage::memory_is_archived(&dst, "mem-arch-2208").expect("probe"),
        "the archived row is untouched"
    );
}

/// ★ #2209: a bundle whose `memory_revisions` chain was TAMPERED (an
/// identity field mutated after export) is REJECTED with zero rows.
/// Fails on pre-#2209 code (revisions committed with no chain walk).
#[test]
fn tampered_revision_chain_is_rejected_with_zero_rows_2209() {
    use crate::revisions::{RecordKind, RevisionLeaf, append_revision_leaf};
    let src = fresh_conn("rev-tamper-src-");
    for i in 0..3 {
        let leaf = RevisionLeaf::new(
            format!("rev-{i}"),
            format!("mem-{i}"),
            RecordKind::Supersede,
            Some(1),
            "ns",
            Some("alice".into()),
            "2026-07-14T00:00:00Z",
        );
        append_revision_leaf(&src, &leaf).expect("append leaf");
    }
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    assert_eq!(env.memory_revisions.len(), 3);
    // Tamper an INTERIOR row's identity field: the NEXT row's prev_hash
    // was computed over the ORIGINAL bytes, so the replay must break.
    env.memory_revisions[1].namespace = "tampered-ns".into();

    let dst = fresh_conn("rev-tamper-dst-");
    let err = import_full_envelope(&dst, &env, &opts_trusted())
        .expect_err("tampered revision chain must be rejected");
    assert!(
        err.to_string().contains("REJECTED"),
        "loud fail-closed error, got: {err}"
    );
    let n: i64 = dst
        .query_row("SELECT COUNT(*) FROM memory_revisions", [], |r| r.get(0))
        .expect("count");
    assert_eq!(n, 0, "a rejected import must leave ZERO revision rows");
}

/// ★ #2209 uniqueness guard: importing a bundle with its OWN revision
/// chain into a destination that already carries a DIFFERENT chain would
/// commit duplicate/forked sequences (`memory_revisions.sequence` has no
/// UNIQUE constraint) — the staged replay must refuse. Fails on
/// pre-#2209 code (both chains committed interleaved).
#[test]
fn diverging_dest_revision_chain_refuses_merge_2209() {
    use crate::revisions::{RecordKind, RevisionLeaf, append_revision_leaf};
    let src = fresh_conn("rev-fork-src-");
    append_revision_leaf(
        &src,
        &RevisionLeaf::new(
            "rev-src",
            "mem-src",
            RecordKind::Supersede,
            Some(1),
            "ns",
            Some("alice".into()),
            "2026-07-14T00:00:00Z",
        ),
    )
    .expect("src leaf");
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let dst = fresh_conn("rev-fork-dst-");
    append_revision_leaf(
        &dst,
        &RevisionLeaf::new(
            "rev-dst",
            "mem-dst",
            RecordKind::Tombstone,
            Some(2),
            "other-ns",
            Some("bob".into()),
            "2026-07-15T00:00:00Z",
        ),
    )
    .expect("dst leaf");

    let err = import_full_envelope(&dst, &env, &opts_trusted())
        .expect_err("a forked revision merge must refuse");
    assert!(
        format!("{err:#}").contains("DIFFERENT row"),
        "loud fail-closed fork error, got: {err:#}"
    );
    // The destination keeps EXACTLY its own pre-existing chain.
    let n: i64 = dst
        .query_row("SELECT COUNT(*) FROM memory_revisions", [], |r| r.get(0))
        .expect("count");
    assert_eq!(n, 1, "the destination chain is untouched");
}

/// ★ #2209: a bundle carrying a FORGED `agent_lineage` record (garbage
/// signature) is REJECTED with zero rows. Fails on pre-#2209 code (the
/// gate ignored `audit.lineage`, committing the forged succession row).
#[test]
fn forged_agent_lineage_is_rejected_with_zero_rows_2209() {
    use base64::Engine as _;
    let src = fresh_conn("lin-forge-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let pk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42_u8; 32].as_slice());
    env.agent_lineage.push(crate::portability::dto::LineageDto {
        agent_id: "mallory".into(),
        epoch: 0,
        reason: "genesis".into(),
        predecessor_pubkey_b64: pk_b64.clone(),
        successor_pubkey_b64: pk_b64,
        recovery_pubkey_b64: None,
        not_before: "2026-07-14T00:00:00Z".into(),
        prev_record_hash: crate::portability::hex_bytes::HexBytes(vec![0u8; 32]),
        custody_class: "software-file".into(),
        suspected_compromise_from_seq: None,
        guardian_set_id: None,
        recovery_threshold: None,
        signature: crate::portability::hex_bytes::HexBytes(vec![0xab_u8; 64]),
    });

    let dst = fresh_conn("lin-forge-dst-");
    let err = import_full_envelope(&dst, &env, &opts_trusted())
        .expect_err("a forged lineage record must be rejected");
    assert!(
        err.to_string().contains("REJECTED"),
        "loud fail-closed error, got: {err}"
    );
    let n: i64 = dst
        .query_row("SELECT COUNT(*) FROM agent_lineage", [], |r| r.get(0))
        .expect("count");
    assert_eq!(n, 0, "a rejected import must leave ZERO lineage rows");
}

/// ★ #2211: a SPINE-LESS v2 bundle (empty `signed_events` — the empty
/// chain passes the audit gate trivially) must NOT import forged
/// `agent_id` claims verbatim: without `--trust-source` the identity is
/// RESTAMPED exactly like the L1 path. Fails on pre-#2211 code (verbatim
/// preservation with zero verification).
#[test]
fn spine_less_bundle_restamps_identity_by_default_2211() {
    let src = fresh_conn("restamp-src-");
    let mem = memory_fixture("mem-restamp-2211", "claimed", "forged-agent");
    crate::storage::insert_imported(&src, &mem).expect("seed unsigned source row");
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    assert!(
        env.signed_events.is_empty(),
        "fixture: the bundle is spine-less"
    );

    let dst = fresh_conn("restamp-dst-");
    let report = import_full_envelope(&dst, &env, &opts_default()).expect("import");
    assert_eq!(report.restamped, 1, "the restamp is counted: {report:?}");
    let got = crate::storage::get(&dst, "mem-restamp-2211")
        .expect("get")
        .expect("row landed");
    assert_eq!(
        got.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("importer"),
        "the forged agent_id must be restamped with the caller's id"
    );
    assert_eq!(
        got.metadata
            .get(crate::models::field_names::IMPORTED_FROM_AGENT_ID)
            .and_then(|v| v.as_str()),
        Some("forged-agent"),
        "the original claim is preserved as provenance, not honoured"
    );

    // The explicit operator flag restores the verbatim posture.
    let dst2 = fresh_conn("restamp-dst2-");
    import_full_envelope(&dst2, &env, &opts_trusted()).expect("trusted import");
    let got2 = crate::storage::get(&dst2, "mem-restamp-2211")
        .expect("get")
        .expect("row landed");
    assert_eq!(
        got2.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("forged-agent"),
        "--trust-source preserves the source identity verbatim"
    );
}

/// #2211: imported rows are REMOTE-ADMITTED — the destination's own
/// vector-clock component is NOT advanced (mirrors `insert_if_newer`).
/// Fails on pre-#2211 code (`storage::insert` stamped the local clock).
#[test]
fn imported_rows_do_not_bump_local_vector_clock_2211() {
    use crate::models::field_names;
    let src = fresh_conn("clock-src-");
    // Seed WITHOUT the local-authorship stamp so the exported metadata
    // carries NO version vector at all.
    crate::storage::insert_imported(
        &src,
        &memory_fixture("mem-clock-2211", "clockless", "alice"),
    )
    .expect("seed src");
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let dst = fresh_conn("clock-dst-");
    import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
    let got = crate::storage::get(&dst, "mem-clock-2211")
        .expect("get")
        .expect("row landed");
    assert!(
        got.metadata.get(field_names::VERSION_VECTOR).is_none(),
        "a remote-admitted row must not gain a destination clock component, got: {}",
        got.metadata
    );
}

/// ★ #2211: a `(title, namespace)` collision with an EXISTING destination
/// row (different id) must NOT silently clobber the destination's durable
/// text — the default `Version` disposition suffixes the INCOMING title.
/// Fails on pre-#2211 code (`storage::insert`'s upsert-merge overwrote
/// the destination row's content).
#[test]
fn title_collision_does_not_clobber_dest_row_2211() {
    let src = fresh_conn("clobber-src-");
    let mut incoming = memory_fixture("mem-incoming-2211", "shared title", "alice");
    incoming.content = "bundle content".into();
    crate::storage::insert_imported(&src, &incoming).expect("seed unsigned source row");
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let dst = fresh_conn("clobber-dst-");
    let mut existing = memory_fixture("mem-existing-2211", "shared title", "bob");
    existing.content = "destination content".into();
    crate::storage::insert(&dst, &existing).expect("seed dst");

    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
    assert_eq!(report.memories, 1);
    let kept = crate::storage::get(&dst, "mem-existing-2211")
        .expect("get")
        .expect("dest row survives");
    assert_eq!(
        kept.content, "destination content",
        "the destination row's durable text must NOT be clobbered"
    );
    let landed = crate::storage::get(&dst, "mem-incoming-2211")
        .expect("get")
        .expect("incoming row landed");
    assert_eq!(
        landed.title, "shared title (2)",
        "the incoming title is version-suffixed (never-clobber default)"
    );

    // `--on-conflict error` refuses + skips the colliding row.
    let dst2 = fresh_conn("clobber-dst2-");
    crate::storage::insert(&dst2, &existing).expect("seed dst2");
    let mut opts = opts_trusted();
    opts.on_conflict = ConflictMode::Error;
    let report2 = import_full_envelope(&dst2, &env, &opts).expect("import");
    assert_eq!(report2.conflicts_skipped, 1, "the skip is counted");
    assert!(
        crate::storage::get(&dst2, "mem-incoming-2211")
            .expect("get")
            .is_none(),
        "the colliding row is refused under error mode"
    );
}

/// ★ #2208 re-audit N2: a bundle `forget_tombstone` for an id that is
/// currently LIVE at the destination is NOT staged (skip + WARN) — an
/// unauthenticated bundle tombstone must not plant the contradictory
/// live-row+tombstone state or suppress the id's future admission.
/// Fails on pre-N2 code (the tombstone raw-inserted unconditionally).
#[test]
fn bundle_tombstone_for_live_dest_row_is_not_staged_n2() {
    let src = fresh_conn("tomb-live-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.forget_tombstones
        .push(crate::portability::dto::ForgetTombstoneDto {
            memory_id: "mem-live-n2".into(),
            namespace: "portability".into(),
            forgotten_at: "2026-07-14T00:00:00Z".into(),
            agent_id: Some("mallory".into()),
            signature: None,
        });

    let dst = fresh_conn("tomb-live-dst-");
    crate::storage::insert(&dst, &memory_fixture("mem-live-n2", "alive", "bob"))
        .expect("seed live dest row");

    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
    assert_eq!(report.tombstones_skipped_live, 1, "the skip is counted");
    assert_eq!(report.forget_tombstones, 0, "the tombstone was NOT staged");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("mem-live-n2") && w.contains("LIVE")),
        "a WARN names the suppressed tombstone, got: {:?}",
        report.warnings
    );
    assert!(
        !crate::storage::memory_is_tombstoned(&dst, "mem-live-n2").expect("probe"),
        "no tombstone row landed for the live id"
    );
    assert!(
        crate::storage::get(&dst, "mem-live-n2")
            .expect("get")
            .is_some(),
        "the live destination row is untouched"
    );

    // Control: a tombstone for a NOT-live id still stages (the
    // legitimate erasure-receipt transfer path is unchanged).
    let dst2 = fresh_conn("tomb-live-dst2-");
    let report2 = import_full_envelope(&dst2, &env, &opts_trusted()).expect("import 2");
    assert_eq!(report2.forget_tombstones, 1, "not-live tombstone staged");
    assert_eq!(report2.tombstones_skipped_live, 0);
    assert!(
        crate::storage::memory_is_tombstoned(&dst2, "mem-live-n2").expect("probe"),
        "the erasure receipt transferred on the empty destination"
    );
}

/// ★ #2210: the envelope gate refuses a NEWER `db_schema_version` and a
/// non-"2" `spec_version` loudly (fail-closed) instead of partially
/// ingesting. Fails on pre-#2210 code (neither value was checked).
#[test]
fn newer_producer_envelope_is_refused_2210() {
    let src = fresh_conn("newer-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.db_schema_version += 1_000;
    let dst = fresh_conn("newer-dst-");
    let err = import_full_envelope(&dst, &env, &opts_trusted())
        .expect_err("a newer-schema bundle must be refused");
    assert!(err.to_string().contains("db_schema_version"), "got: {err}");

    let mut env2 = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env2.spec_version = "3".into();
    let err2 = import_full_envelope(&dst, &env2, &opts_trusted())
        .expect_err("a spec_version-3 bundle must be refused");
    assert!(err2.to_string().contains("spec_version"), "got: {err2}");
}

/// ★ #2210: the strict envelope parse refuses an unknown top-level
/// record class (a future spec's class array must never be silently
/// dropped). Fails on pre-#2210 code (no `deny_unknown_fields`).
#[test]
fn unknown_record_class_is_refused_at_parse_2210() {
    let src = fresh_conn("unknown-src-");
    let env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let mut value = serde_json::to_value(&env).expect("to_value");
    value
        .as_object_mut()
        .expect("object")
        .insert("future_class".into(), serde_json::json!([{"x": 1}]));
    let parsed: std::result::Result<ExportEnvelope, _> = serde_json::from_value(value);
    assert!(
        parsed.is_err(),
        "an unknown top-level class must refuse to parse, not be dropped"
    );
}

#[test]
fn import_refuses_bad_archived_and_namespace_meta_clocks_and_keeps_legacy_bytes_10417() {
    let src = fresh_conn("wc10417-src-");
    let dst = fresh_conn("wc10417-dst-");

    // Bad archived_memories.archived_at is skipped (never lands).
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let bad_mem = memory_fixture("arch-bad-10417", "bad", "alice");
    env.archived_memories
        .push(crate::portability::dto::ArchivedMemoryDto {
            memory: bad_mem.clone(),
            archived_at: "not-a-clock".into(),
            archive_reason: "ttl".into(),
            embedding: None,
            embedding_dim: None,
            embedding_space: None,
            original_tier: None,
            original_expires_at: None,
            atomised_into: None,
            atom_of: None,
            mentioned_entity_id: None,
            kind_provenance: None,
        });
    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("per-row skip");
    assert_eq!(report.invalid_skipped, 1);
    assert_eq!(report.archived_memories, 0);

    // Valid legacy Z bytes are preserved verbatim on archived_memories and namespace_meta.
    let mut good_env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let mut legacy_mem = memory_fixture("arch-ok-10417", "ok", "alice");
    legacy_mem.created_at = "2026-07-14T00:00:00Z".into();
    legacy_mem.updated_at = "2026-07-14T00:00:00Z".into();
    good_env
        .archived_memories
        .push(crate::portability::dto::ArchivedMemoryDto {
            memory: legacy_mem,
            archived_at: "2026-07-15T00:00:00Z".into(),
            archive_reason: "ttl".into(),
            embedding: None,
            embedding_dim: None,
            embedding_space: None,
            original_tier: None,
            original_expires_at: None,
            atomised_into: None,
            atom_of: None,
            mentioned_entity_id: None,
            kind_provenance: None,
        });
    good_env
        .namespace_meta
        .push(crate::portability::dto::NamespaceMetaDto {
            namespace: "ns-legacy-10417".into(),
            standard_id: None,
            parent_namespace: None,
            updated_at: "2026-07-14T00:00:00Z".into(),
        });
    let good_report = import_full_envelope(&dst, &good_env, &opts_trusted()).expect("good import");
    assert_eq!(good_report.archived_memories, 1);
    assert_eq!(good_report.namespace_meta, 1);
    let stored_arch: (String, String) = dst
        .query_row(
            "SELECT created_at, archived_at FROM archived_memories WHERE id = 'arch-ok-10417'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read archived");
    assert_eq!(stored_arch.0, "2026-07-14T00:00:00Z");
    assert_eq!(stored_arch.1, "2026-07-15T00:00:00Z");
    let stored_ns: String = dst
        .query_row(
            "SELECT updated_at FROM namespace_meta WHERE namespace = 'ns-legacy-10417'",
            [],
            |r| r.get(0),
        )
        .expect("read namespace_meta");
    assert_eq!(stored_ns, "2026-07-14T00:00:00Z");

    // Bad namespace_meta.updated_at refuses the import naming the namespace.
    let mut bad_ns_env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    bad_ns_env
        .namespace_meta
        .push(crate::portability::dto::NamespaceMetaDto {
            namespace: "ns-bad-10417".into(),
            standard_id: None,
            parent_namespace: None,
            updated_at: "garbage".into(),
        });
    let err = import_full_envelope(&dst, &bad_ns_env, &opts_trusted())
        .expect_err("garbage namespace_meta updated_at must refuse");
    assert!(err.to_string().contains("ns-bad-10417"), "got {err}");
    let bad_count: i64 = dst
        .query_row(
            "SELECT COUNT(*) FROM namespace_meta WHERE namespace = 'ns-bad-10417'",
            [],
            |r| r.get(0),
        )
        .expect("count bad ns");
    assert_eq!(bad_count, 0);
}

#[test]
fn import_refuses_bad_optional_archived_memory_clocks_10417() {
    let src = fresh_conn("wc10417-opt-src-");
    let dst = fresh_conn("wc10417-opt-dst-");
    let cases = [
        "original_expires_at",
        "confidence_decayed_at",
        "expires_at",
        "valid_from",
        "valid_until",
    ];
    for field in cases {
        let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
        let mut mem = memory_fixture(&format!("arch-opt-{field}"), "opt", "alice");
        let mut original_expires_at = None;
        match field {
            "original_expires_at" => original_expires_at = Some("10000-01-01T00:00:00Z".into()),
            "confidence_decayed_at" => {
                mem.confidence_decayed_at = Some("not-a-clock".into());
            }
            "expires_at" => mem.expires_at = Some("9".repeat(65)),
            "valid_from" => mem.valid_from = Some("10000-01-01T00:00:00Z".into()),
            "valid_until" => mem.valid_until = Some("not-a-clock".into()),
            _ => unreachable!(),
        }
        env.archived_memories
            .push(crate::portability::dto::ArchivedMemoryDto {
                memory: mem,
                archived_at: "2026-07-15T00:00:00Z".into(),
                archive_reason: "ttl".into(),
                embedding: None,
                embedding_dim: None,
                embedding_space: None,
                original_tier: None,
                original_expires_at,
                atomised_into: None,
                atom_of: None,
                mentioned_entity_id: None,
                kind_provenance: None,
            });
        let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("per-row skip");
        assert_eq!(report.invalid_skipped, 1, "field {field} must be skipped");
        assert_eq!(report.archived_memories, 0, "field {field} must not land");
    }
}
