// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// -----------------------------------------------------------------
// #3402 — CLI store honours the namespace `auto_atomise` policy
//
// Pre-fix `run` called `db::insert` and stopped: the ACL half of a
// namespace standard WAS enforced on this surface while its
// post-insert half was silently dropped, so the SAME policy meant
// two different things depending on whether the operator used the
// CLI or MCP. These tests pin BOTH directions — the opted-OUT path
// must stay inert (no curator, no atoms, no output change) and the
// opted-IN path must produce byte-identical atoms and disposition
// tokens to the MCP twin.
// -----------------------------------------------------------------

use super::run_with_curator;
use super::tests_helpers::{
    atom_count, default_args, locked_env, over_threshold_body, seed_atomise_policy,
    two_atom_atomiser,
};
use crate::atomisation::Atomiser;
use crate::config;
use crate::db;
use crate::hooks::pre_store::auto_atomise as atomise_hook;
use crate::models::AutoAtomiseMode;
use std::path::Path;
use std::sync::Arc;

/// Store one memory through the CLI handler with an injected curator
/// and return the parsed `--json` envelope.
fn cli_store_json(
    db: &Path,
    env: &mut crate::cli::test_utils::TestEnv,
    ns: &str,
    title: &str,
    content: &str,
    atomiser: &Arc<Atomiser>,
) -> serde_json::Value {
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.namespace = Some(ns.to_string());
    args.title = title.to_string();
    args.content = content.to_string();
    {
        let mut out = env.output();
        run_with_curator(
            db,
            args,
            true,
            &cfg,
            Some("test-agent"),
            &mut out,
            Some(atomiser),
        )
        .expect("cli store must succeed");
    }
    serde_json::from_str(env.stdout_str().trim()).expect("cli store must emit JSON")
}

/// ALLOWED path, `synchronous` mode: the CLI now produces the atoms
/// the MCP twin has always produced for the same namespace standard.
#[test]
fn cli_store_atomises_on_a_synchronous_auto_atomise_namespace_3402() {
    let _lock = locked_env();
    let mut env = crate::cli::test_utils::TestEnv::fresh();
    let db = env.db_path.clone();
    {
        let conn = db::open(&db).unwrap();
        seed_atomise_policy(&conn, "sync-ns-3402", Some(AutoAtomiseMode::Synchronous));
    }
    let atomiser = two_atom_atomiser();
    let j = cli_store_json(
        &db,
        &mut env,
        "sync-ns-3402",
        "cli sync title",
        &over_threshold_body(),
        &atomiser,
    );
    let id = j["id"].as_str().expect("id").to_string();
    assert_eq!(j[atomise_hook::FIELD_ATOMISE_MODE], "synchronous");
    assert_eq!(
        j[atomise_hook::FIELD_ATOMISE_OUTCOME],
        atomise_hook::OUTCOME_ATOMISED
    );
    let conn = db::open(&db).unwrap();
    assert_eq!(
        atom_count(&conn, &id),
        2,
        "the CLI must land the curator's atoms, not silently drop the policy"
    );
}

/// ALLOWED path, `deferred` mode (what a bare `auto_atomise = true`
/// resolves to). A one-shot process has no daemon to defer to, so the
/// CLI runs the SAME bounded worker in-process and joins it — pre-fix
/// this namespace shape produced nothing at all on the CLI.
#[test]
fn cli_store_drains_deferred_auto_atomise_in_process_3402() {
    let _lock = locked_env();
    let mut env = crate::cli::test_utils::TestEnv::fresh();
    let db = env.db_path.clone();
    {
        let conn = db::open(&db).unwrap();
        seed_atomise_policy(&conn, "defer-ns-3402", None);
    }
    let atomiser = two_atom_atomiser();
    let j = cli_store_json(
        &db,
        &mut env,
        "defer-ns-3402",
        "cli deferred title",
        &over_threshold_body(),
        &atomiser,
    );
    let id = j["id"].as_str().expect("id").to_string();
    assert_eq!(j[atomise_hook::FIELD_ATOMISE_MODE], "deferred");
    assert_eq!(
        j[atomise_hook::FIELD_ATOMISE_OUTCOME],
        atomise_hook::OUTCOME_QUEUED
    );
    let conn = db::open(&db).unwrap();
    assert_eq!(
        atom_count(&conn, &id),
        2,
        "the join must await the in-process drain, not race the process exit"
    );
}

/// DENIED (opted-out) path: a namespace with no `auto_atomise`
/// standard stays exactly as inert as before — `off` /
/// `skipped_policy_disabled`, no atoms, and no new stderr line on the
/// human-readable output.
#[test]
fn cli_store_without_the_policy_stays_inert_3402() {
    let _lock = locked_env();
    let mut env = crate::cli::test_utils::TestEnv::fresh();
    let db = env.db_path.clone();
    let atomiser = two_atom_atomiser();
    let j = cli_store_json(
        &db,
        &mut env,
        "plain-ns-3402",
        "cli plain title",
        &over_threshold_body(),
        &atomiser,
    );
    let id = j["id"].as_str().expect("id").to_string();
    assert_eq!(j[atomise_hook::FIELD_ATOMISE_MODE], "off");
    assert_eq!(
        j[atomise_hook::FIELD_ATOMISE_OUTCOME],
        atomise_hook::OUTCOME_SKIPPED_POLICY_DISABLED
    );
    let conn = db::open(&db).unwrap();
    assert_eq!(
        atom_count(&conn, &id),
        0,
        "an opted-out namespace must never be atomised"
    );
}

/// The opted-out human-readable path emits NO `auto_atomise:` note,
/// so the pre-#3402 CLI output is byte-identical for every namespace
/// that never asked for atomisation.
#[test]
fn cli_store_text_output_is_unchanged_without_the_policy_3402() {
    let _lock = locked_env();
    let mut env = crate::cli::test_utils::TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let atomiser = two_atom_atomiser();
    {
        let mut out = env.output();
        run_with_curator(
            &db,
            default_args(),
            false,
            &cfg,
            Some("test-agent"),
            &mut out,
            Some(&atomiser),
        )
        .unwrap();
    }
    assert!(env.stdout_str().starts_with("stored: "));
    assert!(
        !env.stderr_str().contains("auto_atomise:"),
        "an opted-out namespace must not gain a new stderr line"
    );
}

/// The opted-in human-readable path DOES tell the operator what the
/// policy did — atomisation archives the source row, so a silent
/// `stored: <id>` would leave them hunting for it.
#[test]
fn cli_store_text_output_reports_the_atomise_outcome_3402() {
    let _lock = locked_env();
    let mut env = crate::cli::test_utils::TestEnv::fresh();
    let db = env.db_path.clone();
    {
        let conn = db::open(&db).unwrap();
        seed_atomise_policy(&conn, "note-ns-3402", Some(AutoAtomiseMode::Synchronous));
    }
    let cfg = config::AppConfig::default();
    let atomiser = two_atom_atomiser();
    let mut args = default_args();
    args.namespace = Some("note-ns-3402".to_string());
    args.content = over_threshold_body();
    {
        let mut out = env.output();
        run_with_curator(
            &db,
            args,
            false,
            &cfg,
            Some("test-agent"),
            &mut out,
            Some(&atomiser),
        )
        .unwrap();
    }
    let stderr = env.stderr_str().to_string();
    assert!(
        stderr.contains("auto_atomise: mode=synchronous")
            && stderr.contains(atomise_hook::OUTCOME_ATOMISED),
        "got: {stderr}"
    );
}
