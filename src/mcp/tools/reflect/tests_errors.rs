// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `reflect::errors` and guarded write-admission (#3638).

use super::errors::REFLECT_ACTION;
use super::tests_support::{fresh_db, seed_observation};
use super::{handle_reflect, map_reflect_error_to_wire_string};
use crate::storage as db;
use serde_json::json;

// #3638: policy/corpus values are privileged even when the refusal is public.
#[test]
fn issue_3638_privileged_refusal_values_never_reach_wire() {
    for (cap, namespace) in [(0, "victim/private"), (918_273, "secret/policy")] {
        let err = db::ReflectError::DepthExceeded {
            attempted: 918_274,
            cap,
            namespace: namespace.into(),
        };
        assert!(err.to_string().contains(&cap.to_string()));
        assert_eq!(
            map_reflect_error_to_wire_string(err),
            "REFLECTION_DEPTH_EXCEEDED: reflection depth limit exceeded"
        );
    }
    assert_eq!(
        map_reflect_error_to_wire_string(db::ReflectError::DecorrelationRefused {
            distinct_attested_families: 918_271,
            attested_rows: 918_272,
            quorum_n: 918_273,
            namespace: "victim/private".into(),
        }),
        "REFLECTION_DECORRELATION_REFUSED: reflection decorrelation requirement not met"
    );
    assert_eq!(
        map_reflect_error_to_wire_string(db::ReflectError::HookVeto {
            reason: "private governance rule 918273".into(),
            code: 403,
        }),
        "REFLECTION_HOOK_VETO: reflection refused"
    );
    assert_eq!(
        map_reflect_error_to_wire_string(db::ReflectError::Database(
            "private governance rule 918273".into(),
        )),
        "REFLECTION_FAILED: reflection could not be completed"
    );
}

#[test]
fn issue_3638_operator_log_retains_private_depth_details() {
    // #4088: the `tracing` callsite-interest cache is process-global; a
    // sibling test with no subscriber can pin a callsite to `never` and this
    // capture then reads nothing (the #3426 mechanism). Run alone in a child.
    if crate::config::run_env_isolated_child_or_spawn(
        "mcp::reflect::tests_errors::issue_3638_operator_log_retains_private_depth_details",
    ) {
        return;
    }
    #[derive(Clone)]
    struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log mutex").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log(std::sync::Arc::default());
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let wire = map_reflect_error_to_wire_string(db::ReflectError::DepthExceeded {
            attempted: 918_274,
            cap: 918_273,
            namespace: "victim/private".into(),
        });
        assert_eq!(
            wire,
            "REFLECTION_DEPTH_EXCEEDED: reflection depth limit exceeded"
        );
    });
    let bytes = log.0.lock().expect("log mutex");
    let text = std::str::from_utf8(&bytes).expect("UTF-8 log");
    assert!(text.contains("918274"), "{text}");
    assert!(text.contains("918273"), "{text}");
    assert!(text.contains("victim/private"), "{text}");
}

// ─── map_reflect_error_to_wire_string — unreachable-from-handler arms ─

/// Test 6 — L319/327-329 (HookVeto arm): pin the wire-string
/// discipline for the `HookVeto` variant. The arm is structurally
/// unreachable from `handle_reflect` today (no MCP-side
/// `pre_reflect` hook is wired in), but the wire-shape it produces
/// is part of the stable string-prefix family
/// (`REFLECTION_DEPTH_EXCEEDED` / `REFLECTION_HOOK_VETO` /
/// `CALLER_DEPTH_MISMATCH`) that callers + audit emission depend
/// on. Exercising the mapper directly closes the coverage gap
/// without contorting `handle_reflect`'s production signature.
#[test]
fn issue_3638_map_reflect_error_hook_veto_redacted() {
    let err = db::ReflectError::HookVeto {
        reason: "operator denied".to_string(),
        code: 451,
    };
    let wire = map_reflect_error_to_wire_string(err);
    assert_eq!(wire, "REFLECTION_HOOK_VETO: reflection refused");
    assert!(
        wire.starts_with("REFLECTION_HOOK_VETO"),
        "HookVeto wire shape must lead with the stable slug"
    );
}

/// #3638 — `Database` details belong only in operator logs. Also
/// structurally unreachable from `handle_reflect` today (a SQL
/// fault inside the atomic reflect transaction implies a corrupt
/// DB the test harness can't fabricate cleanly); exercising the
/// mapper covers the production line.
#[test]
fn issue_3638_map_reflect_error_database_redacted() {
    let err = db::ReflectError::Database("disk I/O error: device busy".to_string());
    let wire = map_reflect_error_to_wire_string(err);
    assert_eq!(wire, "REFLECTION_FAILED: reflection could not be completed");
}

/// Test 8 — `Validation` arm passthrough through the helper. The
/// MCP layer surfaces substrate validation errors verbatim — pin
/// the no-reshape discipline.
#[test]
fn map_reflect_error_validation_passthrough() {
    let err = db::ReflectError::Validation("title cannot be empty".to_string());
    let wire = map_reflect_error_to_wire_string(err);
    assert_eq!(wire, "title cannot be empty");
}

/// Test 9 — `SourceNotFound` arm formatting. The MCP layer
/// prefixes the id with `"source memory not found: "`.
#[test]
fn map_reflect_error_source_not_found_format() {
    let err = db::ReflectError::SourceNotFound("11111111-2222".to_string());
    let wire = map_reflect_error_to_wire_string(err);
    assert_eq!(wire, "source memory not found: 11111111-2222");
}

/// Test 10 — `DepthExceeded` arm formatting. Stable error string
/// shape; Task 5/8 audit emission keys off this prefix.
#[test]
fn issue_3638_map_reflect_error_depth_exceeded_redacted() {
    let err = db::ReflectError::DepthExceeded {
        attempted: 6,
        cap: 5,
        namespace: "research".to_string(),
    };
    let wire = map_reflect_error_to_wire_string(err);
    assert_eq!(
        wire,
        "REFLECTION_DEPTH_EXCEEDED: reflection depth limit exceeded"
    );
    assert!(wire.starts_with("REFLECTION_DEPTH_EXCEEDED"));
}

/// #3638 — a reflection is a WRITE into the target namespace, and the
/// caller is admitted by the namespace standard's `write` level BEFORE
/// the substrate resolves that standard (an admin-context read of a
/// possibly PRIVATE row) to derive the depth cap. A tenant the standard
/// does not admit gets the governance refusal every write surface
/// renders — never `REFLECTION_DEPTH_EXCEEDED`, and no
/// `reflection.depth_exceeded` audit row is minted for the attempt — so
/// the cap's outcome is no longer a 1-bit oracle on a policy the tenant
/// cannot read. Allowed-path controls: the OWNER the standard admits
/// reflects into it, and a tenant reflecting into an ungoverned namespace
/// is byte-identical to before.
#[test]
fn write_admission_precedes_the_private_depth_cap_3638() {
    let _agent_id_env = crate::identity::agent_id_env_test_lock();
    let _mode = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let (conn, tmp) = fresh_db();
    let attacker = "ai:attacker-3638";
    let victim = "ai:victim-3638";
    let src = seed_observation(&conn, "attacker-3638/sources", "readable source");
    // The victim's PRIVATE standard: owner-only writes, a cap of 0 so the
    // pre-#3638 path would have refused the tenant on the cap.
    let std_id = seed_observation(&conn, "victim-3638/standards", "private standard");
    let std_meta = json!({
        "agent_id": victim,
        "scope": "private",
        "governance": {"write": "owner", "max_reflection_depth": 0},
    });
    conn.execute(
        "UPDATE memories SET metadata = json(?1) WHERE id = ?2",
        rusqlite::params![std_meta.to_string(), &std_id],
    )
    .unwrap();
    db::set_namespace_standard(&conn, "victim-3638/private", &std_id, None).unwrap();
    let audit_rows = |conn: &rusqlite::Connection| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = 'reflection.depth_exceeded'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0)
    };
    let before = audit_rows(&conn);
    // The tenant names the victim's namespace as the target.
    let err = handle_reflect(
        &conn,
        tmp.path(),
        &json!({
            "source_ids": [src.clone()],
            "title": "probe",
            "content": "probe",
            "namespace": "victim-3638/private",
            "agent_id": attacker,
        }),
        None,
        None,
        None,
        None,
    )
    .expect_err("#3638: a tenant the standard does not admit is refused");
    assert!(
        err.starts_with(&crate::governance::deny_message(
            REFLECT_ACTION,
            crate::governance::DenyGate::Governance,
            "",
        )),
        "#3638: refused at write admission, not at the cap: {err}"
    );
    assert!(
        !err.contains("REFLECTION_DEPTH_EXCEEDED"),
        "#3638: the cap's outcome must not be reachable by a tenant the standard refuses: {err}"
    );
    assert_eq!(
        audit_rows(&conn),
        before,
        "#3638: no depth-exceeded audit row for a write that was never admitted"
    );

    // Allowed path: the owner the standard admits reaches the cap — the
    // cap is HIS to observe (0 => depth 1 is refused there, as before).
    let owner_err = handle_reflect(
        &conn,
        tmp.path(),
        &json!({
            "source_ids": [src.clone()],
            "title": "owner probe",
            "content": "owner probe",
            "namespace": "victim-3638/private",
            "agent_id": victim,
        }),
        None,
        None,
        None,
        None,
    )
    .expect_err("cap 0 refuses depth 1 for the admitted owner");
    assert!(
        owner_err.starts_with("REFLECTION_DEPTH_EXCEEDED"),
        "#3638: the admitted owner is governed by the cap: {owner_err}"
    );
    // Allowed path: an ungoverned target is byte-identical to before.
    let ok = handle_reflect(
        &conn,
        tmp.path(),
        &json!({
            "source_ids": [src],
            "title": "free",
            "content": "free",
            "namespace": "attacker-3638/free",
            "agent_id": attacker,
        }),
        None,
        None,
        None,
        None,
    )
    .expect("#3638: an ungoverned namespace still admits the tenant");
    assert_eq!(ok["reflection_depth"].as_i64(), Some(1));
    crate::config::clear_permissions_mode_override_for_test();
}
