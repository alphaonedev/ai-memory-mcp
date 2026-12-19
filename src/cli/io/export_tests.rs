// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Export and v1 import tests for `cli::io`.

use super::types::*;
use super::*;
use crate::cli::test_utils::{TestEnv, seed_memory};

// ---------------- export ------------------------------------------

#[test]
fn test_export_empty_db() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Touch db path so db::open() materialises an empty schema
    let _ = seed_memory(&db, "ns-init", "init", "init");
    {
        let mut out = env.output();
        export(&db, &ExportArgs::default(), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert!(v["memories"].is_array());
    assert!(v["links"].is_array());
    assert!(v["count"].is_u64());
    assert!(v["exported_at"].is_string());
}

#[test]
fn test_export_with_memories_includes_links() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let id1 = seed_memory(&db, "ns", "a", "content-a");
    let id2 = seed_memory(&db, "ns", "b", "content-b");
    let conn = db::open(&db).unwrap();
    // v0.7.0 fix campaign R1-M2/M4 — relation must be in the
    // closed-set; pre-fix value `"relates"` was silently accepted.
    db::create_link(&conn, &id1, &id2, "related_to").unwrap();
    drop(conn);
    {
        let mut out = env.output();
        export(&db, &ExportArgs::default(), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let mems = v["memories"].as_array().unwrap();
    assert_eq!(mems.len(), 2);
    let links = v["links"].as_array().unwrap();
    assert_eq!(links.len(), 1);
}

#[test]
fn test_export_pretty_printed_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let _ = seed_memory(&db, "ns", "x", "y");
    {
        let mut out = env.output();
        export(&db, &ExportArgs::default(), &mut out).unwrap();
    }
    // Pretty-printed JSON has at least one newline + 2-space indent.
    let s = env.stdout_str();
    assert!(s.contains('\n'));
    assert!(s.contains("  \"memories\""));
}

// ---------------- import ------------------------------------------

pub(super) fn export_payload_at(db_path: &Path) -> String {
    let mut buf = Vec::<u8>::new();
    let mut errbuf = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut buf, &mut errbuf);
    export(db_path, &ExportArgs::default(), &mut out).unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn test_import_default_restamps_agent_id() {
    // Source: a payload whose memories carry agent_id="other-agent"
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let id = seed_memory(&src_db, "ns", "src-title", "src-content");
    {
        let conn = db::open(&src_db).unwrap();
        conn.execute(
            "UPDATE memories SET metadata = json_set(metadata, '$.agent_id', 'other-agent') WHERE id = ?1",
            rusqlite::params![id],
        )
        .unwrap();
    }
    let payload = export_payload_at(&src_db);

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
            true,
            Some("caller-agent"),
            &mut out,
        )
        .unwrap();
    }
    let conn = db::open(&dst_db).unwrap();
    let mem = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(
        mem.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("caller-agent")
    );
    assert_eq!(
        mem.metadata
            .get("imported_from_agent_id")
            .and_then(|v| v.as_str()),
        Some("other-agent")
    );
}

#[test]
fn test_v1_default_import_cannot_plant_agent_pubkey_2264() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let id = seed_memory(&src_db, "seed", "seed", "seed");
    let conn = db::open(&src_db).unwrap();
    let mut planted = db::get(&conn, &id).unwrap().unwrap();
    let planted_agent = "ai:planted-v1-key";
    planted.namespace = crate::models::AGENTS_NAMESPACE.to_string();
    planted.title = crate::models::agent_registration_title(planted_agent);
    planted.expires_at = Some("2099-01-01T00:00:00Z".into());
    planted.metadata = serde_json::json!({
        "agent_id": planted_agent,
        (crate::models::field_names::AGENT_PUBKEY): "attacker-controlled-key",
        (crate::models::field_names::ATTEST_LEVEL): "agent_attested",
        (crate::models::field_names::WRITE_SIGNATURE): "forged-signature"
    });
    planted.content = serde_json::json!({
        "agent_id": planted_agent,
        (crate::models::field_names::AGENT_PUBKEY): "attacker-controlled-key",
        (crate::models::field_names::PUBKEY_BOUND_AT): "2099-01-01T00:00:00Z",
        (crate::models::field_names::ATTEST_LEVEL): "agent_attested",
        (crate::models::field_names::WRITE_SIGNATURE): "forged-signature"
    })
    .to_string();
    let payload = serde_json::json!({"memories": [planted], "links": []}).to_string();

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
            true,
            Some("caller-agent"),
            &mut out,
        )
        .unwrap();
    }

    let conn = db::open(&dst_db).unwrap();
    assert_eq!(
        db::agent_pubkey(&conn, planted_agent).unwrap(),
        None,
        "untrusted v1 import must not seed the enrolled-key surface"
    );
    let imported = db::get(&conn, &id).unwrap().unwrap();
    assert!(
        imported
            .metadata
            .get(crate::models::field_names::AGENT_PUBKEY)
            .is_none()
    );
    assert!(
        imported
            .metadata
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_none()
    );
    assert_eq!(
        imported
            .metadata
            .get(crate::models::field_names::ATTEST_LEVEL)
            .and_then(serde_json::Value::as_str),
        Some(crate::identity::verify::AttestLevel::Claimed.as_str())
    );
    let mirrored: serde_json::Value =
        serde_json::from_str(&imported.content).expect("parse registration mirror");
    assert!(
        mirrored
            .get(crate::models::field_names::AGENT_PUBKEY)
            .is_none()
    );
    assert!(
        mirrored
            .get(crate::models::field_names::PUBKEY_BOUND_AT)
            .is_none()
    );
    assert!(
        mirrored
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_none()
    );
    assert_eq!(
        mirrored
            .get(crate::models::field_names::ATTEST_LEVEL)
            .and_then(serde_json::Value::as_str),
        Some(crate::identity::verify::AttestLevel::Claimed.as_str())
    );
}

#[test]
fn v1_trust_source_preserves_agent_id_but_never_bootstraps_key_3464() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let id = seed_memory(&src_db, "seed", "seed-posture", "seed");
    let conn = db::open(&src_db).unwrap();
    let mut registration = db::get(&conn, &id).unwrap().unwrap();
    let agent = "ai:v1-posture-agent";
    let wire_key = "operator-trusted-wire-key";
    registration.namespace = crate::models::AGENTS_NAMESPACE.to_string();
    registration.title = crate::models::agent_registration_title(agent);
    registration.expires_at = Some("2099-01-01T00:00:00Z".into());
    registration.metadata = serde_json::json!({
        "agent_id": agent,
        (crate::models::field_names::AGENT_PUBKEY): wire_key
    });
    let payload = serde_json::json!({"memories": [registration], "links": []}).to_string();

    let mut default_dst = TestEnv::fresh();
    let default_db = default_dst.db_path.clone();
    {
        let mut out = default_dst.output();
        import_from_str(
            &payload,
            &default_db,
            &ImportArgs {
                allow_dangling: false,
                quarantine_unverified: false,
                trust_source: false,
                store_url: None,
                on_conflict: OnConflict::Version,
            },
            true,
            Some(agent),
            &mut out,
        )
        .unwrap();
    }
    let conn = db::open(&default_db).unwrap();
    assert_eq!(db::agent_pubkey(&conn, agent).unwrap(), None);
    let default_row = db::get(&conn, &id).unwrap().unwrap();
    assert!(
        default_row
            .metadata
            .get(crate::models::field_names::AGENT_PUBKEY)
            .is_none()
    );

    let mut trusted_dst = TestEnv::fresh();
    let trusted_db = trusted_dst.db_path.clone();
    {
        let mut out = trusted_dst.output();
        import_from_str(
            &payload,
            &trusted_db,
            &ImportArgs {
                allow_dangling: false,
                quarantine_unverified: false,
                trust_source: true,
                store_url: None,
                on_conflict: OnConflict::Version,
            },
            true,
            Some(agent),
            &mut out,
        )
        .unwrap();
    }
    let conn = db::open(&trusted_db).unwrap();
    assert_eq!(
        db::agent_pubkey(&conn, agent).unwrap(),
        None,
        "--trust-source is not proof of target-agent key possession"
    );
    let trusted_row = db::get(&conn, &id).unwrap().unwrap();
    assert!(
        trusted_row
            .metadata
            .get(crate::models::field_names::AGENT_PUBKEY)
            .is_none(),
        "the flat key must not land even under explicit source trust"
    );
    let report: serde_json::Value =
        serde_json::from_str(trusted_dst.stdout_str().trim()).expect("JSON import report");
    assert_eq!(report["pubkey_bindings_stripped"], 1);
    assert!(
        report["errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|e| e
                .as_str()
                .is_some_and(|s| s.contains("agent_pubkey binding stripped"))))
    );
    assert_eq!(
        trusted_row
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(agent),
        "--trust-source still preserves the ordinary authorship claim"
    );
}

pub(super) fn v1_payload_3625(id: &str, metadata: serde_json::Value) -> String {
    serde_json::json!({
        "memories": [{
            "id": id, "tier": Tier::Mid.as_str(), "namespace": "ns-3625",
            "title": "t", "content": "c", "tags": [], "priority": 5,
            "confidence": 1.0, "source": "import", "access_count": 0,
            "created_at": "2026-01-01T00:00:00+00:00",
            "updated_at": "2026-01-01T00:00:00+00:00",
            "last_accessed_at": null, "expires_at": null,
            "metadata": metadata,
        }],
        "links": [], "count": 1, "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string()
}

pub(super) fn v1_import_read_3625(id: &str, metadata: serde_json::Value) -> models::Memory {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true, // the #3625 defect surfaces UNDER trust-source
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        import_from_str(
            &v1_payload_3625(id, metadata),
            &db,
            &args,
            false,
            Some("ai:caller"),
            &mut out,
        )
        .unwrap();
    }
    let conn = db::open(&db).unwrap();
    db::get(&conn, id).unwrap().unwrap()
}

#[test]
fn v1_import_trust_source_keeps_present_author_3625() {
    // (a) object WITH agent_id -> Kept (control; passes both sides).
    let m = v1_import_read_3625(
        "10000000-0000-0000-0000-000000000001",
        serde_json::json!({"agent_id": "src-author"}),
    );
    assert_eq!(
        m.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("src-author")
    );
}

#[test]
fn v1_import_stamps_authorless_even_under_trust_source_3625() {
    // (b) object WITHOUT agent_id -> Applied. RED pre-wire: trust-source left it unstamped.
    let m = v1_import_read_3625(
        "10000000-0000-0000-0000-000000000002",
        serde_json::json!({}),
    );
    assert_eq!(
        m.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("ai:caller"),
        "metadata={}",
        m.metadata
    );
}

#[test]
fn test_import_trust_source_preserves_agent_id() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let id = seed_memory(&src_db, "ns", "tt", "cc");
    {
        let conn = db::open(&src_db).unwrap();
        conn.execute(
            "UPDATE memories SET metadata = json_set(metadata, '$.agent_id', 'preserved-agent') WHERE id = ?1",
            rusqlite::params![id],
        )
        .unwrap();
    }
    let payload = export_payload_at(&src_db);

    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, false, Some("caller"), &mut out).unwrap();
    }
    let conn = db::open(&dst_db).unwrap();
    let mem = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(
        mem.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("preserved-agent")
    );
    assert!(dst.stderr_str().contains("trust-source"));
}

/// ★ #2208 re-audit N1 — the v1 wire-form (no `spec_version`) honours
/// the SAME forget covenant as the v2 route: a dest-forgotten id in a
/// v1-form payload is refused/skipped, and a dest-archived id is not
/// re-admitted live. Fails on pre-N1 code (stripping `spec_version`
/// was a downgrade bypass — `insert_with_conflict` performed no
/// tombstone/archive check, so the forgotten row resurrected under its
/// original id).
#[test]
fn v1_form_import_does_not_resurrect_dest_forgotten_or_archived_2208() {
    // Source carries two rows in DISTINCT namespaces so the dest can
    // forget one (namespace-filtered) and archive the other.
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let id_forget = seed_memory(&src_db, "ns-forget", "f-title", "f-content");
    let id_archive = seed_memory(&src_db, "ns-archive", "a-title", "a-content");
    let payload = export_payload_at(&src_db);
    assert!(
        !payload.contains("spec_version"),
        "fixture: the payload is the v1 wire form"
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
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    {
        let conn = db::open(&dst_db).unwrap();
        assert!(db::get(&conn, &id_forget).unwrap().is_some());
        // Dest operator forgets one row + archives the other.
        assert_eq!(
            db::forget(&conn, Some("ns-forget"), None, None, false).unwrap(),
            1,
            "dest forgot the row"
        );
        assert!(
            db::archive_memory(&conn, &id_archive, Some("test")).unwrap(),
            "dest archived the row"
        );
    }

    // Re-import the SAME v1-form payload: neither id may come back live.
    {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let conn = db::open(&dst_db).unwrap();
    assert!(
        db::get(&conn, &id_forget).unwrap().is_none(),
        "the dest-forgotten memory must NOT resurrect via the v1 wire form"
    );
    assert!(
        db::memory_is_tombstoned(&conn, &id_forget).unwrap(),
        "the tombstone survives"
    );
    assert!(
        db::get(&conn, &id_archive).unwrap().is_none(),
        "the dest-archived memory must NOT be re-admitted live"
    );
    assert!(
        db::memory_is_archived(&conn, &id_archive).unwrap(),
        "the archived row is untouched"
    );
    // The per-row skips are surfaced in the JSON errors array.
    let v: serde_json::Value =
        serde_json::from_str(dst.stdout_str().lines().last().unwrap()).unwrap();
    let errs = v["errors"].as_array().unwrap();
    assert!(
        errs.iter()
            .any(|e| e.as_str().unwrap_or_default().contains("tombstone")),
        "the tombstone skip is reported, got: {errs:?}"
    );
    assert!(
        errs.iter()
            .any(|e| e.as_str().unwrap_or_default().contains("archived")),
        "the archive skip is reported, got: {errs:?}"
    );
}

/// ★ #2569 — the DEFAULT `--on-conflict version` re-imports the corpus's
/// own export onto an EXISTING corpus idempotently (pre-fix every row was
/// `refused` with `UNIQUE constraint failed: memories.id`).
#[test]
fn v1_reimport_onto_existing_corpus_is_idempotent_2569() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let _ = seed_memory(&src_db, "ns", "a-title", "a-content");
    let _ = seed_memory(&src_db, "ns", "b-title", "b-content");
    let payload = export_payload_at(&src_db);

    let mut dst = TestEnv::fresh();
    let dst_db = dst.db_path.clone();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: false,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    // First import lands both rows.
    {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    // Re-import the SAME payload onto the now-existing corpus.
    let code = {
        let mut out = dst.output();
        import_from_str(&payload, &dst_db, &args, true, Some("caller"), &mut out).unwrap()
    };
    assert_eq!(
        code, 0,
        "#2569: an idempotent re-import exits 0, not incomplete"
    );

    let v: serde_json::Value =
        serde_json::from_str(dst.stdout_str().lines().last().unwrap()).unwrap();
    assert_eq!(v["imported"], 0, "nothing was newly written");
    assert_eq!(v["refused"], 0, "#2569: no UNIQUE-id refusal");
    assert_eq!(
        v["idempotent_skipped"], 2,
        "both already-present rows are no-ops"
    );
    assert_eq!(
        v["skipped_by_covenant"], 0,
        "neither row hit a covenant gate"
    );

    // No duplicates manufactured under suffixed titles.
    let conn = db::open(&dst_db).unwrap();
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2, "#2569: an idempotent re-import creates zero new rows");
}

/// ★ #2570 — an EDITED (still-live) row's in_place_edit snapshot must NOT
/// make the row's own backup covenant-skipped; the re-import is idempotent.
#[test]
fn v1_reimport_of_edited_corpus_is_idempotent_2570() {
    let src = TestEnv::fresh();
    let src_db = src.db_path.clone();
    let id = seed_memory(&src_db, "ns", "edit-me", "v1-content");
    let _ = seed_memory(&src_db, "ns", "stable", "stable-content");
    let payload1 = export_payload_at(&src_db);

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
        import_from_str(&payload1, &dst_db, &args, true, Some("caller"), &mut out).unwrap();
    }
    // Edit the row IN PLACE at the destination → #1725 in_place_edit snapshot.
    {
        let conn = db::open(&dst_db).unwrap();
        let (changed, _) = db::update(
            &conn,
            &id,
            None,
            Some("v2-content"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(changed, "the in-place edit landed");
        assert!(
            db::memory_is_archived(&conn, &id).unwrap(),
            "precondition: the edit created an in_place_edit snapshot",
        );
    }
    // Re-export the (edited) destination and re-import onto itself.
    let payload2 = export_payload_at(&dst_db);
    let code = {
        let mut out = dst.output();
        import_from_str(&payload2, &dst_db, &args, true, Some("caller"), &mut out).unwrap()
    };
    assert_eq!(
        code, 0,
        "#2570: the edited corpus re-imports its own backup cleanly"
    );

    let v: serde_json::Value =
        serde_json::from_str(dst.stdout_str().lines().last().unwrap()).unwrap();
    assert_eq!(
        v["skipped_by_covenant"], 0,
        "#2570: the edited-but-live row is NOT covenant-skipped as archived",
    );
    assert_eq!(
        v["idempotent_skipped"], 2,
        "both live rows are idempotent no-ops"
    );
    assert_eq!(v["refused"], 0);

    // The durable edited row survives (never clobbered).
    let conn = db::open(&dst_db).unwrap();
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().content,
        "v2-content",
        "#2878: the durable live row is never clobbered on re-import",
    );
}
