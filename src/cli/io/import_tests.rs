// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-import covenant, v2 portability, and redaction tests for `cli::io`.

use super::export_tests::*;
use super::types::*;
use super::*;
use crate::cli::test_utils::{TestEnv, seed_memory};

/// ★ #2569 — a same-id re-import whose DURABLE content diverges from the
/// live row is still an idempotent no-op (never a clobber), but surfaces a
/// per-row WARNING so the divergent backup is not silently swallowed
/// (5-agent vote 4d3ea1c5, A-with-reporting).
#[test]
fn v1_divergent_same_id_reimport_warns_and_never_clobbers_2569() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let id = seed_memory(&src_db, "ns", "z-title", "OLD backup content");
    let payload_old = export_payload_at(&src_db); // carries the OLD content

    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: false,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = dst.output();
        import_from_str(&payload_old, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    // The live row drifts (edited after the backup was taken).
    {
        let conn = db::open(&dst_db).unwrap();
        db::update(
            &conn,
            &id,
            None,
            Some("LIVE newer content"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
    }
    // Re-import the OLD backup: same id, DIFFERENT content.
    {
        let mut out = dst.output();
        import_from_str(&payload_old, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let v: serde_json::Value =
        serde_json::from_str(dst.stdout_str().lines().last().unwrap()).unwrap();
    assert_eq!(
        v["idempotent_skipped"], 1,
        "#2569: a diverged same-id row is still a no-op"
    );
    assert_eq!(v["refused"], 0);
    let errs = v["errors"].as_array().unwrap();
    assert!(
        errs.iter()
            .any(|e| e.as_str().unwrap_or_default().contains("content differs")),
        "#2569: a divergent backup must warn, got: {errs:?}",
    );

    // The durable NEWER live row is never overwritten by the OLD backup.
    let conn = db::open(&dst_db).unwrap();
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().content,
        "LIVE newer content",
        "#2878: the older backup never clobbers the durable live row",
    );
}

/// The FULL Portability-v2 envelope payload (the `--full` wire form).
fn export_full_payload_at(db_path: &Path) -> String {
    let mut buf = Vec::<u8>::new();
    let mut errbuf = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut buf, &mut errbuf);
    export(
        db_path,
        &ExportArgs {
            full: true,
            store_url: None,
            expect_withheld: None,
        },
        &mut out,
    )
    .unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn v1_and_v2_skip_non_object_metadata_but_import_valid_sibling_2264() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let bad_id = seed_memory(&src_db, "metadata-shape", "bad", "bad metadata");
    let good_id = seed_memory(&src_db, "metadata-shape", "good", "valid sibling");

    let mut v1: serde_json::Value = serde_json::from_str(&export_payload_at(&src_db)).unwrap();
    let bad_v1 = v1["memories"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|memory| memory["id"] == bad_id)
        .expect("bad v1 fixture row");
    bad_v1["metadata"] = serde_json::Value::Null;

    let mut v1_dst = TestEnv::fresh();
    let v1_db = v1_dst.db_path.clone();
    {
        let mut out = v1_dst.output();
        import_from_str(
            &v1.to_string(),
            &v1_db,
            &ImportArgs {
                allow_dangling: false,
                quarantine_unverified: false,
                trust_source: false,
                store_url: None,
                on_conflict: OnConflict::Version,
            },
            true,
            Some("ai:metadata-importer"),
            &mut out,
        )
        .unwrap();
    }
    let v1_report: serde_json::Value =
        serde_json::from_str(v1_dst.stdout_str().lines().last().unwrap()).unwrap();
    assert_eq!(v1_report["imported"], 1);
    assert_eq!(v1_report["errors"].as_array().unwrap().len(), 1);
    assert!(
        v1_report["errors"][0]
            .as_str()
            .is_some_and(|error| error.contains(&bad_id) && error.contains("metadata")),
        "malformed v1 metadata must be reported: {v1_report}"
    );
    let conn = db::open(&v1_db).unwrap();
    assert!(db::get(&conn, &bad_id).unwrap().is_none());
    assert!(db::get(&conn, &good_id).unwrap().is_some());

    let mut v2: serde_json::Value = serde_json::from_str(&export_full_payload_at(&src_db)).unwrap();
    let bad_v2 = v2["memories"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|memory| memory["id"] == bad_id)
        .expect("bad v2 fixture row");
    bad_v2["metadata"] = serde_json::Value::Null;

    let mut v2_dst = TestEnv::fresh();
    let v2_db = v2_dst.db_path.clone();
    {
        let mut out = v2_dst.output();
        import_from_str(
            &v2.to_string(),
            &v2_db,
            &ImportArgs {
                allow_dangling: false,
                quarantine_unverified: false,
                trust_source: false,
                store_url: None,
                on_conflict: OnConflict::Version,
            },
            true,
            Some("ai:metadata-importer"),
            &mut out,
        )
        .unwrap();
    }
    let v2_report: serde_json::Value = serde_json::from_str(v2_dst.stdout_str().trim()).unwrap();
    assert_eq!(v2_report["memories"], 1);
    assert_eq!(v2_report["invalid_skipped"], 1);
    assert!(
        v2_report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning.as_str().is_some_and(|warning| {
                warning.contains(&bad_id) && warning.contains("metadata")
            })),
        "malformed v2 metadata must be reported: {v2_report}"
    );
    let conn = db::open(&v2_db).unwrap();
    assert!(db::get(&conn, &bad_id).unwrap().is_none());
    assert!(db::get(&conn, &good_id).unwrap().is_some());
}

/// #3625/#2264 interaction pin: null (non-object) metadata stays REFUSED
/// under BOTH trust-source postures — `ensure_stamped` must not materialise
/// an object that smuggles the row past the shape refusal — and the valid
/// sibling still imports AND is left with a #3124 owner stamp.
#[test]
fn null_metadata_refused_under_both_trust_postures_and_sibling_stamped_3625() {
    for trust_source in [false, true] {
        let src = TestEnv::fresh();
        let src_db = src.db_path.clone();
        let bad_id = seed_memory(&src_db, "metadata-shape", "bad", "bad metadata");
        let good_id = seed_memory(&src_db, "metadata-shape", "good", "valid sibling");

        // v1
        let mut v1: serde_json::Value = serde_json::from_str(&export_payload_at(&src_db)).unwrap();
        v1["memories"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|memory| memory["id"] == bad_id)
            .expect("bad v1 row")["metadata"] = serde_json::Value::Null;
        let mut v1_dst = TestEnv::fresh();
        let v1_db = v1_dst.db_path.clone();
        {
            let mut out = v1_dst.output();
            import_from_str(
                &v1.to_string(),
                &v1_db,
                &ImportArgs {
                    allow_dangling: false,
                    quarantine_unverified: false,
                    trust_source,
                    store_url: None,
                    on_conflict: OnConflict::Version,
                },
                true,
                Some("ai:metadata-importer"),
                &mut out,
            )
            .unwrap();
        }
        let v1_conn = db::open(&v1_db).unwrap();
        assert!(
            db::get(&v1_conn, &bad_id).unwrap().is_none(),
            "v1 null metadata must be refused (trust_source={trust_source})"
        );
        let v1_good = db::get(&v1_conn, &good_id)
            .unwrap()
            .expect("v1 valid sibling imports");
        assert!(
            v1_good
                .metadata
                .get("agent_id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|author| !author.is_empty()),
            "v1 valid sibling must be stamped (trust_source={trust_source}): {}",
            v1_good.metadata
        );

        // v2
        let mut v2: serde_json::Value =
            serde_json::from_str(&export_full_payload_at(&src_db)).unwrap();
        v2["memories"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|memory| memory["id"] == bad_id)
            .expect("bad v2 row")["metadata"] = serde_json::Value::Null;
        let mut v2_dst = TestEnv::fresh();
        let v2_db = v2_dst.db_path.clone();
        {
            let mut out = v2_dst.output();
            import_from_str(
                &v2.to_string(),
                &v2_db,
                &ImportArgs {
                    allow_dangling: false,
                    quarantine_unverified: false,
                    trust_source,
                    store_url: None,
                    on_conflict: OnConflict::Version,
                },
                true,
                Some("ai:metadata-importer"),
                &mut out,
            )
            .unwrap();
        }
        let v2_conn = db::open(&v2_db).unwrap();
        assert!(
            db::get(&v2_conn, &bad_id).unwrap().is_none(),
            "v2 null metadata must be refused (trust_source={trust_source})"
        );
        let v2_good = db::get(&v2_conn, &good_id)
            .unwrap()
            .expect("v2 valid sibling imports");
        assert!(
            v2_good
                .metadata
                .get("agent_id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|author| !author.is_empty()),
            "v2 valid sibling must be stamped (trust_source={trust_source}): {}",
            v2_good.metadata
        );
    }
}

/// ★ #2210 — the v2 route validates the `spec_version` VALUE: a
/// spec_version-"3" payload must refuse loudly, and must NOT fall
/// through to the L1 path (which would silently drop the signed spine).
/// Fails on pre-#2210 code (only key PRESENCE was checked, so the value
/// was never validated and the envelope parsed permissively).
#[test]
fn v2_route_refuses_unsupported_spec_version_2210() {
    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    let payload = serde_json::json!({
        "spec_version": "3",
        "db_schema_version": 1,
        "memories": [],
        "links": [],
        "portability_complete": false,
        "conformance_level": "L1",
        "conformance_by_class": {},
        "count": 0
    })
    .to_string();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: false,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    let err = {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, false, Some("caller"), &mut out)
            .expect_err("a spec_version-3 payload must refuse")
    };
    assert!(err.to_string().contains("spec_version"), "got: {err}");
}

/// ★ #2210 — the v2 route's strict envelope parse refuses an unknown
/// top-level record class instead of silently dropping it. Fails on
/// pre-#2210 code (no `deny_unknown_fields` — the array vanished and the
/// import "succeeded").
#[test]
fn v2_route_refuses_unknown_record_class_2210() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let _ = seed_memory(&src_db, "ns", "t2210", "c2210");
    let mut payload: serde_json::Value =
        serde_json::from_str(&export_full_payload_at(&src_db)).unwrap();
    payload
        .as_object_mut()
        .unwrap()
        .insert("future_class".into(), serde_json::json!([{"sig": "x"}]));

    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: false,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    let err = {
        let mut out = dst.output();
        import_from_str(
            &payload.to_string(),
            &dst_db,
            &args,
            false,
            Some("caller"),
            &mut out,
        )
        .expect_err("an unknown top-level class must refuse")
    };
    assert!(err.to_string().contains("fail-closed"), "got: {err}");
    // ZERO rows landed.
    let conn = db::open(&dst_db).unwrap();
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0, "a refused v2 import applies zero rows");
}

/// ★ #2211 — the v2 route honours `ImportArgs` exactly like L1: a
/// spine-less v2 bundle's forged `agent_id` is RESTAMPED with the
/// caller's id by default. Fails on pre-#2211 code (the v2 route ignored
/// `ImportArgs` and preserved the forged identity verbatim).
#[test]
fn v2_route_restamps_agent_id_by_default_2211() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let id = seed_memory(&src_db, "ns", "v2-restamp", "v2-content");
    {
        let conn = db::open(&src_db).unwrap();
        conn.execute(
            "UPDATE memories SET metadata = json_set(metadata, '$.agent_id', 'forged-agent') WHERE id = ?1",
            rusqlite::params![id],
        )
        .unwrap();
    }
    let payload = export_full_payload_at(&src_db);
    assert!(
        payload.contains("spec_version"),
        "fixture: the payload routes to the v2 importer"
    );

    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: false,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = dst.output();
        import_from_str(
            &payload,
            &dst_db,
            &args,
            false,
            Some("caller-agent"),
            &mut out,
        )
        .unwrap();
    }
    let conn = db::open(&dst_db).unwrap();
    let mem = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(
        mem.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("caller-agent"),
        "the v2 route restamps by default, exactly like L1"
    );
    assert_eq!(
        mem.metadata
            .get("imported_from_agent_id")
            .and_then(|v| v.as_str()),
        Some("forged-agent"),
        "the original claim is preserved as provenance"
    );
}

#[test]
fn test_import_invalid_memory_skipped_with_error() {
    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    // Craft a payload with one valid + one invalid (empty title).
    let payload = serde_json::json!({
        "memories": [
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "tier": Tier::Mid.as_str(),
                "namespace": "ns",
                "title": "",  // invalid: empty title
                "content": "c",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {"agent_id": "x"}
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "tier": Tier::Mid.as_str(),
                "namespace": "ns",
                "title": "valid-row",
                "content": "c",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {"agent_id": "x"}
            }
        ],
        "links": [],
        "count": 2,
        "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(dst.stdout_str().trim()).unwrap();
    assert_eq!(v["imported"].as_u64().unwrap(), 1);
    let errs = v["errors"].as_array().unwrap();
    assert!(!errs.is_empty(), "expected at least one error");
}

#[test]
fn test_import_invalid_link_skipped() {
    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    // Seed two valid memories so the link-target exists, then attach
    // a syntactically-invalid link entry.
    let id1 = seed_memory(&dst_db, "ns", "a", "ca");
    let id2 = seed_memory(&dst_db, "ns", "b", "cb");
    let payload = serde_json::json!({
        "memories": [],
        "links": [
            { "source_id": id1, "target_id": id2, "relation": "" },
            { "source_id": id1, "target_id": id2, "relation": "supersedes" }
        ],
        "count": 0,
        "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(dst.stdout_str().trim()).unwrap();
    assert_eq!(v["imported"].as_u64().unwrap(), 0);
}

#[test]
fn test_import_roundtrip_export_import_preserves_data() {
    // #1780 — the idempotent re-import contract now lives behind the
    // EXPLICIT `--on-conflict merge` mode (the new `version` default
    // would auto-suffix the second import into `rt-title (2)`). This
    // test pins the merge-mode no-dupe behaviour: a double import of
    // the same payload still yields exactly one row.
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let _id = seed_memory(&src_db, "rt-ns", "rt-title", "rt-content");
    let payload = export_payload_at(&src_db);

    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Merge,
    };
    {
        let mut out = dst.output();
        // Import the same payload twice — merge mode is idempotent.
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let conn = db::open(&dst_db).unwrap();
    let all = db::export_all(&conn).unwrap();
    assert_eq!(all.len(), 1, "merge mode re-import must not duplicate");
    assert_eq!(all[0].title, "rt-title");
    assert_eq!(all[0].content, "rt-content");
    assert_eq!(all[0].namespace, "rt-ns");
}

/// Build a single-memory import payload colliding on `(title, ns)`
/// with a distinct content, used by the #1780 conflict-mode tests.
fn colliding_payload(id: &str, ns: &str, title: &str, content: &str) -> String {
    serde_json::json!({
        "memories": [
            {
                "id": id,
                "tier": Tier::Mid.as_str(),
                "namespace": ns,
                "title": title,
                "content": content,
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {"agent_id": "x"}
            }
        ],
        "links": [],
        "count": 1,
        "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string()
}

#[test]
fn test_import_default_version_suffixes_collision_preserves_both() {
    // #1780 — the new default `version` mode must NOT clobber a
    // distinct pre-existing same-title memory: it auto-suffixes the
    // incoming row to `title (2)` and BOTH rows persist.
    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    // Seed a distinct existing memory at (clash-title, clash-ns).
    let existing_id = seed_memory(&dst_db, "clash-ns", "clash-title", "ORIGINAL-content");
    let payload = colliding_payload(
        "99999999-9999-9999-9999-999999999999",
        "clash-ns",
        "clash-title",
        "INCOMING-content",
    );
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(dst.stdout_str().trim()).unwrap();
    assert_eq!(v["imported"].as_u64().unwrap(), 1, "incoming row imported");
    let conn = db::open(&dst_db).unwrap();
    // Assert via id / title lookups (NOT export_all, which filters
    // expired rows — the import fixture carries a past created_at).
    // Original is untouched — no clobber.
    let original = db::get(&conn, &existing_id).unwrap().unwrap();
    assert_eq!(original.title, "clash-title");
    assert_eq!(original.content, "ORIGINAL-content");
    // Incoming landed under the `(2)` suffix with its own content.
    let suffixed_id = db::find_by_title_namespace(&conn, "clash-title (2)", "clash-ns", None)
        .unwrap()
        .expect("a `clash-title (2)` suffixed sibling row must exist");
    let suffixed = db::get(&conn, &suffixed_id).unwrap().unwrap();
    assert_eq!(suffixed.content, "INCOMING-content");
    // Both rows are distinct + both present.
    assert_ne!(suffixed_id, existing_id);
}

#[test]
fn test_import_error_mode_reports_and_skips_without_clobber() {
    // #1780 — `--on-conflict error` refuses the colliding row with a
    // per-row error, leaves the existing memory UNTOUCHED, and the
    // import continues (here there is only one row, but the error is
    // collected per-row, not bubbled as an abort).
    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    let existing_id = seed_memory(&dst_db, "err-ns", "err-title", "KEEP-content");
    let payload = colliding_payload(
        "88888888-8888-8888-8888-888888888888",
        "err-ns",
        "err-title",
        "REJECTED-content",
    );
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Error,
    };
    {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(dst.stdout_str().trim()).unwrap();
    assert_eq!(v["imported"].as_u64().unwrap(), 0, "collision not imported");
    let errs = v["errors"].as_array().unwrap();
    assert!(!errs.is_empty(), "expected a per-row conflict error");
    assert!(
        errs[0].as_str().unwrap().contains("CONFLICT"),
        "error should be the typed CONFLICT diagnostic: {errs:?}"
    );
    // Existing row untouched, no suffixed sibling created.
    let conn = db::open(&dst_db).unwrap();
    let all = db::export_all(&conn).unwrap();
    assert_eq!(all.len(), 1, "error mode must not write a new row");
    let original = db::get(&conn, &existing_id).unwrap().unwrap();
    assert_eq!(original.content, "KEEP-content", "existing not clobbered");
}
