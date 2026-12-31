// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::keys` (`state_word`, `action_word`, `outcome_word`,
//! `run` for `init --dry-run`, `init`, `init --json`, `status`, `status --json`,
//! and `prune --dry-run`). Uses fresh `TempDir` sandboxes with zero env mutation.

#![allow(clippy::useless_conversion)]
use super::{KeysAction, KeysArgs, action_word, outcome_word, run, state_word};
use crate::cli::CliOutput;
use crate::config::AppConfig;
use crate::keys::roles::{Action, MintOutcome, Need, Partial, Role, RoleId, RoleState};
use std::path::PathBuf;

fn sample_role(state: RoleState, need: Need, expires_in_days: Option<i64>) -> Role {
    Role {
        id: RoleId::Identity,
        purpose: "test purpose",
        need,
        why: "test why".to_string(),
        files: Vec::new(),
        state,
        detail: "detail".to_string(),
        expires_in_days,
        mint_command: None,
    }
}

fn run_with_buf(
    db: &std::path::Path,
    args: KeysArgs,
    json: bool,
    agent: Option<&str>,
) -> anyhow::Result<(String, String)> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let cfg = AppConfig::default();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    run(db, args, json, agent, &cfg, &mut out)?;
    Ok((
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    ))
}

#[test]
fn state_action_and_outcome_words_cover_all_variants() {
    assert_eq!(
        state_word(&sample_role(RoleState::Absent, Need::NotRequired, None)),
        "absent (not required)"
    );
    assert_eq!(
        state_word(&sample_role(RoleState::Absent, Need::Required, None)),
        "MISSING"
    );
    assert_eq!(
        state_word(&sample_role(RoleState::Complete, Need::Required, None)),
        "present"
    );
    assert_eq!(
        state_word(&sample_role(
            RoleState::Partial(Partial::Recoverable),
            Need::Required,
            None
        )),
        "PARTIAL (recoverable)"
    );
    assert_eq!(
        state_word(&sample_role(
            RoleState::Partial(Partial::LostPrivate),
            Need::Required,
            None
        )),
        "PARTIAL (private half LOST)"
    );
    assert_eq!(
        state_word(&sample_role(
            RoleState::Partial(Partial::Unreadable),
            Need::Required,
            None
        )),
        "PARTIAL (unreadable)"
    );
    assert_eq!(
        state_word(&sample_role(
            RoleState::OperatorSupplied,
            Need::Required,
            Some(30)
        )),
        format!(
            "{}, expires in 30 day(s)",
            crate::keys::roles::WORD_OPERATOR_SUPPLIED
        )
    );
    assert_eq!(
        state_word(&sample_role(RoleState::Complete, Need::Required, Some(-5))),
        "present, EXPIRED 5 day(s) ago"
    );

    assert!(!action_word(Action::Present).is_empty());
    assert!(!action_word(Action::NotRequired).is_empty());
    assert!(!action_word(Action::Mint).is_empty());
    assert!(!action_word(Action::Repair).is_empty());
    assert!(!action_word(Action::CannotMint).is_empty());
    assert!(!action_word(Action::Refuse).is_empty());
    assert!(!action_word(Action::OperatorSupplied).is_empty());

    assert!(!outcome_word(MintOutcome::Minted).is_empty());
    assert!(!outcome_word(MintOutcome::Repaired).is_empty());
    assert!(!outcome_word(MintOutcome::Present).is_empty());
    assert!(!outcome_word(MintOutcome::NotRequired).is_empty());
    assert!(!outcome_word(MintOutcome::CannotMint).is_empty());
    assert!(!outcome_word(MintOutcome::OperatorSupplied).is_empty());
}

#[test]
fn keys_init_status_and_json_roundtrip_in_sandbox() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let key_dir = dir.path().join("keys");
    let db_path = dir.path().join("store.db");
    let recovery_out = dir.path().join("recovery.priv");

    // status on absent key dir reports MISSING without writing.
    let (status_txt, _) = run_with_buf(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.clone()),
            store_url: None,
            action: KeysAction::Status,
        },
        false,
        Some("cov-agent"),
    )
    .expect("keys status");
    assert!(status_txt.contains("keys status:"));
    assert!(status_txt.contains("BACK UP"));
    assert!(status_txt.contains("DISTRIBUTE"));
    assert!(!key_dir.exists());

    // status --json emits valid structured JSON.
    let (status_json, _) = run_with_buf(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.clone()),
            store_url: None,
            action: KeysAction::Status,
        },
        true,
        Some("cov-agent"),
    )
    .expect("keys status --json");
    let parsed: serde_json::Value = serde_json::from_str(&status_json).expect("status json");
    assert_eq!(parsed["agent_id"], serde_json::json!("cov-agent"));

    // init --dry-run does not create key_dir.
    let (dry_txt, _) = run_with_buf(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.clone()),
            store_url: None,
            action: KeysAction::Init {
                host: None,
                dry_run: true,
                recovery_key_out: Some(recovery_out.clone()),
                with_operator: false,
            },
        },
        false,
        Some("cov-agent"),
    )
    .expect("keys init --dry-run");
    assert!(dry_txt.contains("keys init (dry run):"));
    assert!(!key_dir.exists());

    // real init --json creates key_dir and recovery key file.
    let (init_json, _) = run_with_buf(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.clone()),
            store_url: None,
            action: KeysAction::Init {
                host: None,
                dry_run: false,
                recovery_key_out: Some(recovery_out.clone()),
                with_operator: false,
            },
        },
        true,
        Some("cov-agent"),
    )
    .expect("keys init --json");
    let init_val: serde_json::Value = serde_json::from_str(&init_json).expect("init json");
    assert_eq!(init_val["dry_run"], serde_json::json!(false));
    assert!(init_val["plan"].is_array());
    assert!(init_val["roles"].is_array());
    assert!(key_dir.exists());

    // init again (idempotent text output).
    let (init_again, _) = run_with_buf(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.clone()),
            store_url: None,
            action: KeysAction::Init {
                host: None,
                dry_run: false,
                recovery_key_out: None,
                with_operator: false,
            },
        },
        false,
        Some("cov-agent"),
    )
    .expect("keys init idempotent");
    assert!(init_again.contains("keys init:"));

    // recover with missing key fails cleanly.
    let bad_recover = run_with_buf(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir),
            store_url: None,
            action: KeysAction::Recover {
                recovery_key: PathBuf::from(dir.path().join("nope.priv")),
                agent: Some("cov-agent".to_string()),
            },
        },
        false,
        Some("cov-agent"),
    );
    assert!(bad_recover.is_err());
}
