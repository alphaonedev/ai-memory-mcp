// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10178 / #10180 / #10181 / #10182 TOCTOU unit tests for
//! `memory_skill_promote_from_reflection`.

use serde_json::json as sjson;

use super::handle_skill_promote_for_caller_with_hooks;
use super::tests::{insert_observation, make_reflection, open_db};
use crate::export_reflection::sealed_recheck::{
    read_and_recheck_unsealed_default, read_and_recheck_unsealed_member,
};
use crate::export_reflection::{
    read_reflection_member_for_test, row_identity_mismatch_msg, row_version_mismatch_msg,
};

fn skill_table_counts(conn: &rusqlite::Connection) -> (i64, i64) {
    let skills: i64 = conn
        .query_row("SELECT COUNT(*) FROM skills", [], |r| r.get(0))
        .expect("count skills");
    let resources: i64 = conn
        .query_row("SELECT COUNT(*) FROM skill_resources", [], |r| r.get(0))
        .expect("count skill_resources");
    (skills, resources)
}

fn expected_sealed_msg(id: &str) -> String {
    format!(
        "SEALED_EXPORT_REFUSED: 1 row(s) of memories are sealed at rest (first id {id}); \
         no export format carries the at-rest envelope, so the export is refused and \
         nothing was written. Move an encrypted store with backup/restore (#10028)"
    )
}

/// #10178 / #10182 TOCTOU (mid-read inside `with_read_snapshot`): sealing
/// either the reflection or its `reflects_on` source inside the read step
/// MUST refuse with exact `SEALED_EXPORT_REFUSED` naming the sealed row and
/// write zero rows into `skills` / `skill_resources`.
#[test]
fn toctou_mid_read_seal_refuses_promote_with_zero_skill_rows_10178() {
    let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
    for seal_source in [false, true] {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, std::slice::from_ref(&obs_id), "ns");
        let victim_id = if seal_source {
            obs_id.clone()
        } else {
            refl_id.clone()
        };
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "toctou-mid-read",
            "skill_description": "Must refuse mid-read seal.",
        });
        let err = handle_skill_promote_for_caller_with_hooks(
            &conn,
            &params,
            None,
            "ai:test",
            None,
            &crate::identity::object_owner::MutationPrincipal::Unbound,
            |c, member_id, reflection_id, read_caller| {
                read_and_recheck_unsealed_member(
                    c,
                    member_id,
                    reflection_id,
                    read_caller,
                    |ic, mid, rid, rc| {
                        let mem = read_reflection_member_for_test(ic, mid, rid, rc)?;
                        if mid == victim_id {
                            ic.pragma_update(None, "query_only", false).unwrap();
                            ic.execute(
                                "UPDATE memories SET content = '', encrypted_envelope = ?1 \
                                 WHERE id = ?2",
                                rusqlite::params![vec![1_u8, 2, 3, 4], mid],
                            )
                            .unwrap();
                            ic.pragma_update(None, "query_only", true).unwrap();
                        }
                        Ok(mem)
                    },
                )
            },
            |_| Ok(()),
        )
        .expect_err("mid-read seal must refuse");
        assert!(
            err.downcast_ref::<crate::export_sealed::SealedExportRefused>()
                .is_some(),
            "must carry typed SealedExportRefused root: {err:#}"
        );
        assert_eq!(err.to_string(), expected_sealed_msg(&victim_id));
        assert_eq!(skill_table_counts(&conn), (0, 0));
    }
}

/// #10178 / #10182 TOCTOU (pre-commit between `with_read_snapshot` and
/// `BEGIN IMMEDIATE`): sealing either the reflection or its `reflects_on`
/// source AFTER the read snapshot completes and BEFORE `register_core`'s
/// exclusive write lock inserts MUST refuse with exact `SEALED_EXPORT_REFUSED`
/// and leave zero rows in `skills` / `skill_resources`.
#[test]
fn toctou_pre_commit_seal_refuses_promote_with_zero_skill_rows_10182() {
    let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
    for seal_source in [false, true] {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, std::slice::from_ref(&obs_id), "ns");
        let victim_id = if seal_source {
            obs_id.clone()
        } else {
            refl_id.clone()
        };
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "toctou-pre-commit",
            "skill_description": "Must refuse pre-commit seal.",
        });
        let err = handle_skill_promote_for_caller_with_hooks(
            &conn,
            &params,
            None,
            "ai:test",
            None,
            &crate::identity::object_owner::MutationPrincipal::Unbound,
            |c, member_id, reflection_id, read_caller| {
                read_and_recheck_unsealed_default(c, member_id, reflection_id, read_caller)
            },
            |c| {
                let changed = c.execute(
                    "UPDATE memories SET content = '', encrypted_envelope = ?1 WHERE id = ?2",
                    rusqlite::params![vec![9_u8, 8, 7, 6], &victim_id],
                )?;
                assert_eq!(changed, 1);
                Ok(())
            },
        )
        .expect_err("pre-commit seal must refuse");
        assert!(
            err.downcast_ref::<crate::export_sealed::SealedExportRefused>()
                .is_some(),
            "must carry typed SealedExportRefused root: {err:#}"
        );
        assert_eq!(err.to_string(), expected_sealed_msg(&victim_id));
        assert_eq!(skill_table_counts(&conn), (0, 0));
    }
}

/// #10178 / #10182 TOCTOU (newly linked sealed source before commit):
/// attaching a new `reflects_on` edge to a sealed source between the read
/// snapshot and `BEGIN IMMEDIATE` MUST refuse with exact
/// `SEALED_EXPORT_REFUSED` naming the newly-linked source and zero skill rows.
#[test]
fn toctou_pre_commit_newly_linked_sealed_source_refuses_10182() {
    let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
    let (conn, _dir) = open_db();
    let obs_id = insert_observation(&conn, "source-1", "ns");
    let extra_src = insert_observation(&conn, "source-2-sealed", "ns");
    conn.execute(
        "UPDATE memories SET content = '', encrypted_envelope = ?1 WHERE id = ?2",
        rusqlite::params![vec![4_u8, 5, 6], &extra_src],
    )
    .expect("seal extra source");
    let refl_id = make_reflection(&conn, &[obs_id], "ns");
    let params = sjson!({
        "reflection_id": refl_id,
        "skill_name": "toctou-new-edge",
        "skill_description": "Must refuse newly linked sealed source.",
    });
    let err = handle_skill_promote_for_caller_with_hooks(
        &conn,
        &params,
        None,
        "ai:test",
        None,
        &crate::identity::object_owner::MutationPrincipal::Unbound,
        |c, member_id, reflection_id, read_caller| {
            read_and_recheck_unsealed_default(c, member_id, reflection_id, read_caller)
        },
        |c| {
            c.execute(
                "INSERT INTO memory_links (source_id, target_id, relation, created_at, attest_level) \
                 VALUES (?1, ?2, 'reflects_on', ?3, 'unsigned')",
                rusqlite::params![&refl_id, &extra_src, chrono::Utc::now().to_rfc3339()],
            )?;
            Ok(())
        },
    )
    .expect_err("newly linked sealed source must refuse");
    assert!(
        err.downcast_ref::<crate::export_sealed::SealedExportRefused>()
            .is_some(),
        "must carry typed SealedExportRefused root: {err:#}"
    );
    assert_eq!(err.to_string(), expected_sealed_msg(&extra_src));
    assert_eq!(skill_table_counts(&conn), (0, 0));
}

/// #10180 / #10181 — reader returning wrong `memory.id` or pre-commit
/// content mutation MUST refuse with exact identity / version mismatch text
/// and leave zero skill rows.
#[test]
fn toctou_identity_and_version_mismatch_refuse_promote_10180_10181() {
    let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
    // Wrong id substituted by reader.
    {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, std::slice::from_ref(&obs_id), "ns");
        let other_id = make_reflection(&conn, &[obs_id], "ns-other");
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "wrong-id-skill",
            "skill_description": "Must refuse wrong id.",
        });
        let err = handle_skill_promote_for_caller_with_hooks(
            &conn,
            &params,
            None,
            "ai:test",
            None,
            &crate::identity::object_owner::MutationPrincipal::Unbound,
            |c, member_id, reflection_id, read_caller| {
                read_and_recheck_unsealed_member(
                    c,
                    member_id,
                    reflection_id,
                    read_caller,
                    |ic, _mid, rid, rc| read_reflection_member_for_test(ic, &other_id, rid, rc),
                )
            },
            |_| Ok(()),
        )
        .expect_err("wrong id must refuse");
        assert_eq!(
            err.to_string(),
            row_identity_mismatch_msg(&refl_id, &other_id)
        );
        assert_eq!(skill_table_counts(&conn), (0, 0));
    }

    // Pre-commit content mutation on reflection.
    {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, &[obs_id], "ns");
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "mutated-content-skill",
            "skill_description": "Must refuse pre-commit mutation.",
        });
        let err = handle_skill_promote_for_caller_with_hooks(
            &conn,
            &params,
            None,
            "ai:test",
            None,
            &crate::identity::object_owner::MutationPrincipal::Unbound,
            |c, member_id, reflection_id, read_caller| {
                read_and_recheck_unsealed_default(c, member_id, reflection_id, read_caller)
            },
            |c| {
                c.execute(
                    "UPDATE memories SET content = 'mutated-mid-flight' WHERE id = ?1",
                    rusqlite::params![&refl_id],
                )?;
                Ok(())
            },
        )
        .expect_err("pre-commit content mutation must refuse");
        assert_eq!(err.to_string(), row_version_mismatch_msg(&refl_id));
        assert_eq!(skill_table_counts(&conn), (0, 0));
    }
}

/// #10178 / #10182 (R2 Finding 1a) — pre-commit unsealed hide (`scope=private`
/// for another owner) or non-recall-visible lifecycle (`tombstoned` /
/// `quarantined`) WITHOUT bumping `updated_at`/`version` MUST refuse inside
/// `BEGIN IMMEDIATE` with typed `ReflectionNotFound(reflection_id)` and `(0, 0)`
/// skill/resource rows.
#[test]
fn toctou_pre_commit_unsealed_hide_or_lifecycle_change_refuses_not_found_10182() {
    let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
    enum HideMutation {
        ScopePrivateOtherOwner,
        TombstoneReflection,
        QuarantineSource,
    }
    for (label, kind) in [
        (
            "unsealed source hidden via private scope without version bump",
            HideMutation::ScopePrivateOtherOwner,
        ),
        (
            "unsealed reflection tombstoned without version bump",
            HideMutation::TombstoneReflection,
        ),
        (
            "unsealed source quarantined without version bump",
            HideMutation::QuarantineSource,
        ),
    ] {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, std::slice::from_ref(&obs_id), "ns");
        conn.execute(
            "UPDATE memories SET metadata = ?1 WHERE id IN (?2, ?3)",
            rusqlite::params![
                r#"{"agent_id":"ai:alice","scope":"collective"}"#,
                &obs_id,
                &refl_id,
            ],
        )
        .expect("seed collective metadata");
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "toctou-unsealed-hide",
            "skill_description": "Must refuse unsealed hide.",
        });
        let err = handle_skill_promote_for_caller_with_hooks(
            &conn,
            &params,
            None,
            "ai:bob",
            Some("ai:bob"),
            &crate::identity::object_owner::MutationPrincipal::Unbound,
            |c, member_id, reflection_id, read_caller| {
                read_and_recheck_unsealed_default(c, member_id, reflection_id, read_caller)
            },
            |c| {
                match kind {
                    HideMutation::ScopePrivateOtherOwner => {
                        c.execute(
                            "UPDATE memories SET metadata = ?1 WHERE id = ?2",
                            rusqlite::params![
                                r#"{"agent_id":"ai:alice","scope":"private"}"#,
                                &obs_id,
                            ],
                        )?;
                    }
                    HideMutation::TombstoneReflection => {
                        c.execute(
                            "UPDATE memories SET lifecycle_state = 'tombstoned' WHERE id = ?1",
                            rusqlite::params![&refl_id],
                        )?;
                    }
                    HideMutation::QuarantineSource => {
                        c.execute(
                            "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
                            rusqlite::params![&obs_id],
                        )?;
                    }
                }
                Ok(())
            },
        )
        .expect_err(label);
        assert!(
            err.downcast_ref::<crate::errors::ReflectionNotFound>()
                .is_some(),
            "{label}: must carry typed ReflectionNotFound root: {err:#}"
        );
        assert_eq!(
            err.to_string(),
            format!("reflection not found: {refl_id}"),
            "{label}"
        );
        assert_eq!(skill_table_counts(&conn), (0, 0), "{label}");
    }
}

/// #10178 / #10182 (R2 Finding 1b) — newly linking a hidden unsealed
/// `reflects_on` source before commit MUST refuse with typed
/// `ReflectionNotFound(reflection_id)` (byte-identical to a newly linked
/// hidden sealed source, zero oracle) and `(0, 0)` skill/resource rows.
#[test]
fn toctou_pre_commit_newly_linked_hidden_unsealed_source_matches_sealed_10182() {
    let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
    let mut messages = Vec::new();
    for seal_extra in [false, true] {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source-1", "ns");
        let hidden_src = insert_observation(&conn, "source-2-hidden", "ns");
        let refl_id = make_reflection(&conn, std::slice::from_ref(&obs_id), "ns");
        conn.execute(
            "UPDATE memories SET metadata = ?1 WHERE id IN (?2, ?3)",
            rusqlite::params![
                r#"{"agent_id":"ai:alice","scope":"collective"}"#,
                &obs_id,
                &refl_id,
            ],
        )
        .expect("seed collective metadata");
        conn.execute(
            "UPDATE memories SET metadata = ?1 WHERE id = ?2",
            rusqlite::params![r#"{"agent_id":"ai:alice","scope":"private"}"#, &hidden_src],
        )
        .expect("mark extra source private");
        if seal_extra {
            conn.execute(
                "UPDATE memories SET content = '', encrypted_envelope = ?1 WHERE id = ?2",
                rusqlite::params![vec![7_u8, 8, 9], &hidden_src],
            )
            .expect("seal hidden source");
        }
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "toctou-hidden-edge",
            "skill_description": "Must refuse newly linked hidden source.",
        });
        let err = handle_skill_promote_for_caller_with_hooks(
            &conn,
            &params,
            None,
            "ai:bob",
            Some("ai:bob"),
            &crate::identity::object_owner::MutationPrincipal::Unbound,
            |c, member_id, reflection_id, read_caller| {
                read_and_recheck_unsealed_default(c, member_id, reflection_id, read_caller)
            },
            |c| {
                c.execute(
                    "INSERT INTO memory_links (source_id, target_id, relation, created_at, attest_level) \
                     VALUES (?1, ?2, 'reflects_on', ?3, 'unsigned')",
                    rusqlite::params![&refl_id, &hidden_src, chrono::Utc::now().to_rfc3339()],
                )?;
                Ok(())
            },
        )
        .expect_err("newly linked hidden source must refuse");
        assert!(
            err.downcast_ref::<crate::errors::ReflectionNotFound>()
                .is_some(),
            "seal_extra={seal_extra}: must carry typed ReflectionNotFound root: {err:#}"
        );
        assert_eq!(err.to_string(), format!("reflection not found: {refl_id}"));
        assert_eq!(skill_table_counts(&conn), (0, 0));
        messages.push(err.to_string().replace(&refl_id, "<REFL_ID>"));
    }
    assert_eq!(
        messages[0], messages[1],
        "hidden unsealed and hidden sealed newly-linked sources must be byte-identical"
    );
}

/// #10178 / #10182 (R2 Finding 1c) — pre-commit in-place scope narrowing
/// (`collective` -> `private` for the owner, preserving `updated_at`/`version`
/// and staying readable by the owner) MUST refuse with exact
/// `row_version_mismatch_msg` (because `RowVersion` binds normalized
/// metadata) and leave `(0, 0)` skill/resource rows.
#[test]
fn toctou_pre_commit_scope_narrowing_without_version_bump_refuses_10182() {
    let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
    for narrow_source in [false, true] {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, std::slice::from_ref(&obs_id), "ns");
        conn.execute(
            "UPDATE memories SET metadata = ?1 WHERE id IN (?2, ?3)",
            rusqlite::params![
                r#"{"agent_id":"ai:alice","scope":"collective"}"#,
                &obs_id,
                &refl_id,
            ],
        )
        .expect("seed collective metadata");
        let victim_id = if narrow_source {
            obs_id.clone()
        } else {
            refl_id.clone()
        };
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "toctou-narrow-scope",
            "skill_description": "Must refuse in-place scope narrowing.",
        });
        let err = handle_skill_promote_for_caller_with_hooks(
            &conn,
            &params,
            None,
            "ai:alice",
            Some("ai:alice"),
            &crate::identity::object_owner::MutationPrincipal::Unbound,
            |c, member_id, reflection_id, read_caller| {
                read_and_recheck_unsealed_default(c, member_id, reflection_id, read_caller)
            },
            |c| {
                // In-place metadata narrowing WITHOUT bumping updated_at or version.
                c.execute(
                    "UPDATE memories SET metadata = ?1 WHERE id = ?2",
                    rusqlite::params![r#"{"agent_id":"ai:alice","scope":"private"}"#, &victim_id,],
                )?;
                Ok(())
            },
        )
        .expect_err("in-place scope narrowing must refuse");
        assert_eq!(err.to_string(), row_version_mismatch_msg(&victim_id));
        assert_eq!(skill_table_counts(&conn), (0, 0));
    }
}
