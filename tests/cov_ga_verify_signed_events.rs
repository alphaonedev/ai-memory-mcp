// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! GA per-module coverage uplift for `cli::verify_signed_events` (#10074 / #10105 / #10106).
//!
//! Exercises the in-process `run` and `dispatch` paths across:
//! - SQLite legacy cutoff mint lifecycle: `Minted`, `AnchorRepaired`, and `Err(refusal)`
//! - Agent-signed domain-object rows (valid 64-byte signature -> `agent_rows_note` text output)
//! - Agent-signed signature defects (missing / malformed signature -> text `FAIL` + `DEFECT` lines
//!   and JSON `agent_signature_defects` serialization)
//! - Postgres `dispatch` refusal when `--mint-legacy-cutoff` is false (`postgres_walk_refusal`)
//! - Postgres `dispatch` connect-error propagation when `--mint-legacy-cutoff` is true

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ai_memory::cli::CliOutput;
use ai_memory::cli::verify_signed_events::{
    VerifySignedEventsChainArgs, dispatch, postgres_walk_refusal, run,
};
use ai_memory::config::AppConfig;
use ai_memory::governance::daemon_signer;
use ai_memory::models::AttestLevel;
use ai_memory::signed_events::{SignedEvent, append_signed_event, payload_hash};
use ed25519_dalek::{SigningKey, VerifyingKey};

#[path = "common/home_sandbox.rs"]
mod home_sandbox;

const TEST_DAEMON_SEED: [u8; 32] = [0x5a; 32];

fn daemon_signing_key() -> SigningKey {
    SigningKey::from_bytes(&TEST_DAEMON_SEED)
}

/// Initialize the isolated forensic sink and daemon signing key once per test binary.
fn forensic_sink_dir() -> (&'static Path, VerifyingKey) {
    static SINK: OnceLock<tempfile::TempDir> = OnceLock::new();
    let dir = SINK.get_or_init(|| {
        let d = home_sandbox::per_test_dir("cov-vse-sink-");
        ai_memory::governance::audit::init(d.path(), Some(daemon_signing_key()))
            .expect("init isolated forensic sink");
        d
    });
    let vk = daemon_signer::verifying_key().expect("daemon verifying key installed");
    (dir.path(), vk)
}

fn open_temp_db(prefix: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = home_sandbox::per_test_dir(prefix);
    let path = dir.path().join("events.db");
    drop(ai_memory::db::open(&path).expect("open sqlite db"));
    (dir, path)
}

fn make_event(attest_level: &str, signature: Option<Vec<u8>>, payload: &[u8]) -> SignedEvent {
    SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: "ai:cov-vse".to_string(),
        event_type: ai_memory::signed_events::event_types::MEMORY_LINK_CREATED.to_string(),
        payload_hash: payload_hash(payload),
        signature,
        attest_level: attest_level.to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..SignedEvent::default()
    }
}

fn truncate_forensic_logs(sink_dir: &Path) {
    for entry in std::fs::read_dir(sink_dir).expect("read sink dir") {
        let path = entry.expect("dir entry").path();
        if path.is_file() {
            std::fs::write(&path, b"").expect("truncate forensic file");
        }
    }
}

#[test]
fn run_mint_legacy_cutoff_covers_minted_repaired_and_refused() {
    let (sink_dir, _vk) = forensic_sink_dir();
    let (_dir, path) = open_temp_db("cov-vse-mint-");

    // 1. Empty chain -> refusal (exit 1, message on stderr).
    let mint_args = VerifySignedEventsChainArgs {
        mint_legacy_cutoff: true,
        ..VerifySignedEventsChainArgs::default()
    };
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let code = run(&path, &mint_args, None, &mut out).expect("empty mint runs");
    assert_eq!(code, 1, "empty chain refuses mint");
    let err_str = String::from_utf8(err_buf).expect("utf-8 stderr");
    assert!(
        err_str.contains("legacy cutoff mint refused:"),
        "expected refusal on stderr, got: {err_str}"
    );

    // Seed one valid daemon-signed event so the chain is non-empty and clean.
    {
        let conn = ai_memory::db::open(&path).expect("open db");
        append_signed_event(
            &conn,
            &make_event(AttestLevel::DaemonSigned.as_str(), None, b"seed-event"),
        )
        .expect("append seed event");
    }

    // 2. First mint on populated chain -> Minted(seq) (exit 0, message on stdout).
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let code = run(&path, &mint_args, None, &mut out).expect("mint runs");
    assert_eq!(code, 0, "first mint succeeds");
    let out_str = String::from_utf8(out_buf).expect("utf-8 stdout");
    assert!(
        out_str.contains("minted the legacy cutoff row at sequence="),
        "expected minted message, got: {out_str}"
    );

    // 3. Second mint when both row and anchor exist -> refused (exit 1).
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let code = run(&path, &mint_args, None, &mut out).expect("second mint runs");
    assert_eq!(code, 1, "duplicate mint refuses");
    let err_str = String::from_utf8(err_buf).expect("utf-8 stderr");
    assert!(
        err_str.contains("legacy cutoff mint refused:"),
        "expected duplicate refusal, got: {err_str}"
    );

    // 4. Truncate the forensic sink so the off-table anchor is absent while the
    //    certified cutoff row remains committed -> AnchorRepaired(seq) (exit 0).
    truncate_forensic_logs(sink_dir);
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let code = run(&path, &mint_args, None, &mut out).expect("anchor repair runs");
    assert_eq!(code, 0, "anchor repair succeeds");
    let out_str = String::from_utf8(out_buf).expect("utf-8 stdout");
    assert!(
        out_str.contains("repaired the off-table anchor of the legacy cutoff row at sequence="),
        "expected anchor repaired message, got: {out_str}"
    );
}

#[test]
fn run_text_and_json_report_agent_signed_rows_and_signature_defects() {
    let (_sink_dir, vk) = forensic_sink_dir();
    let (_dir, path) = open_temp_db("cov-vse-agent-");

    {
        let conn = ai_memory::db::open(&path).expect("open db");
        // Valid 64-byte agent-signed domain object -> increments agent_signed_rows_not_verified.
        append_signed_event(
            &conn,
            &make_event(
                AttestLevel::SelfSigned.as_str(),
                Some(vec![0xAB; ed25519_dalek::SIGNATURE_LENGTH]),
                b"agent-valid-len",
            ),
        )
        .expect("append valid-len agent row");
        // Malformed agent signature -> chain holds, signature_failures + agent_signature_defects non-empty.
        append_signed_event(
            &conn,
            &make_event(
                AttestLevel::SelfSigned.as_str(),
                Some(vec![0x01, 0x02, 0x03]),
                b"agent-malformed-sig",
            ),
        )
        .expect("append malformed agent row");
    }

    // Text format: exercises holds-but-not-clean FAIL line, agent_rows_note, and DEFECT line.
    let text_args = VerifySignedEventsChainArgs {
        format: "text".to_string(),
        ..VerifySignedEventsChainArgs::default()
    };
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let code = run(&path, &text_args, Some(&vk), &mut out).expect("text verify runs");
    assert_eq!(code, 1, "malformed agent signature fails verify");
    let text = String::from_utf8(out_buf).expect("utf-8 stdout");
    assert!(
        text.contains("failed the signature check at sequence(s)"),
        "expected signature-failure summary, got: {text}"
    );
    assert!(
        text.contains("verify-signed-events-chain NOTE: 1 agent-signed row(s) NOT verified"),
        "expected agent_rows_note, got: {text}"
    );
    assert!(
        text.contains("verify-signed-events-chain DEFECT: sequence="),
        "expected DEFECT line, got: {text}"
    );

    // JSON format: exercises AgentSignatureDefectJson mapping.
    let json_args = VerifySignedEventsChainArgs {
        format: "json".to_string(),
        ..VerifySignedEventsChainArgs::default()
    };
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let code = run(&path, &json_args, Some(&vk), &mut out).expect("json verify runs");
    assert_eq!(code, 1, "json verify also returns exit 1");
    let parsed: serde_json::Value = serde_json::from_slice(&out_buf).expect("valid json report");
    assert_eq!(parsed["chain_holds"], serde_json::json!(true));
    assert_eq!(
        parsed["agent_signed_rows_not_verified"],
        serde_json::json!(1)
    );
    assert_eq!(parsed["fully_verified"], serde_json::json!(false));
    let defects = parsed["agent_signature_defects"]
        .as_array()
        .expect("agent_signature_defects array");
    assert_eq!(defects.len(), 1, "one agent signature defect: {parsed}");
    assert!(defects[0]["sequence"].as_i64().is_some());
    assert!(defects[0]["reason"].as_str().is_some());
}

#[tokio::test]
async fn dispatch_postgres_url_refuses_walk_and_propagates_mint_connect_error() {
    let (_dir, path) = open_temp_db("cov-vse-dispatch-");
    let cfg = AppConfig::default();
    let unreachable_pg = "postgres://nobody@127.0.0.1:1/nonexistent_cov_vse?sslmode=disable";

    // 1. Walk (mint_legacy_cutoff = false) against postgres:// URL -> postgres_walk_refusal error.
    let walk_args = VerifySignedEventsChainArgs {
        mint_legacy_cutoff: false,
        store_url: Some(unreachable_pg.to_string()),
        ..VerifySignedEventsChainArgs::default()
    };
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let err = dispatch(&path, &walk_args, &cfg, None, &mut out)
        .await
        .expect_err("postgres walk must refuse");
    let expected =
        postgres_walk_refusal(&ai_memory::url_display::store_url_display(unreachable_pg));
    assert!(
        err.to_string().contains(&expected),
        "expected postgres_walk_refusal, got: {err:#}"
    );

    // 2. Mint (mint_legacy_cutoff = true) against unreachable postgres:// URL -> connect error
    //    (with sal-postgres) or feature-disabled error (without sal-postgres).
    let mint_args = VerifySignedEventsChainArgs {
        mint_legacy_cutoff: true,
        store_url: Some(unreachable_pg.to_string()),
        ..VerifySignedEventsChainArgs::default()
    };
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let err = dispatch(&path, &mint_args, &cfg, None, &mut out)
        .await
        .expect_err("unreachable postgres mint must error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("connect postgres adapter for the legacy cutoff mint:")
            || msg.contains("--features sal-postgres"),
        "unexpected mint_postgres error: {msg}"
    );
}
