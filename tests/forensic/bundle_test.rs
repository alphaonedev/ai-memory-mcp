// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 L2-5 (issue #670) — acceptance tests for the forensic
//! evidence bundle CLI surface.
//!
//! Three load-bearing acceptance criteria from the issue:
//!
//! 1. Depth-2 chain bundle, verify → succeeds (build-then-verify
//!    round-trip on a real DB exercises the entire pipeline).
//! 2. Tampered file in bundle → reports the tampered file (the
//!    verifier names the offender, not just "FAIL").
//! 3. Bundle reproducible (byte-identical mod timestamp).
//!
//! All scratch lives in per-test `TempDir`s — never `/tmp` (project
//! hard rule). `AI_MEMORY_NO_CONFIG=1` is set on every spawned
//! subprocess per the standard CLI test convention.

#![allow(clippy::doc_markdown)]

use ai_memory::cli::CliOutput;
use ai_memory::db;
use ai_memory::forensic::bundle::{
    self, ExportForensicBundleArgs, VerifyForensicBundleArgs, pack_to_vec, read_ustar,
};
use ai_memory::models::{Memory, MemoryKind, Tier};
use assert_cmd::Command;
use chrono::Utc;
use rusqlite::params;
use tempfile::TempDir;

// ─────────────────────────────────────────────────────────────────────
// Fixture helpers
// ─────────────────────────────────────────────────────────────────────

/// Build the `ai-memory --db <path>` command with `AI_MEMORY_NO_CONFIG=1`.
fn ai_memory_cmd(db_path: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("ai-memory").unwrap();
    cmd.env("AI_MEMORY_NO_CONFIG", "1")
        .args(["--db", db_path.to_str().unwrap()]);
    cmd
}

/// Agent id of the operator key the CLI round-trip signs with.
const BUNDLE_SIGNER: &str = "bundle-test-operator";

/// `ai_memory_cmd` plus an isolated, provisioned operator key directory, so
/// the exported manifest is signed and the verifier can resolve its signer.
fn signing_cmd(db_path: &std::path::Path, key_dir: &std::path::Path) -> Command {
    let mut cmd = ai_memory_cmd(db_path);
    cmd.env("AI_MEMORY_KEY_DIR", key_dir);
    cmd
}

fn provision_key_dir(tmp: &TempDir, db_path: &std::path::Path) -> std::path::PathBuf {
    let key_dir = tmp.path().join("keys");
    crate::key_dir_sandbox::mkdir_0700(&key_dir);
    signing_cmd(db_path, &key_dir)
        .args(["identity", "generate", "--agent-id", BUNDLE_SIGNER])
        .assert()
        .success();
    key_dir
}

fn open_db(p: &std::path::Path) -> rusqlite::Connection {
    db::open(p).expect("db::open")
}

fn insert_memory(conn: &rusqlite::Connection, ns: &str, depth: i32, kind: MemoryKind) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let mem = Memory {
        id: id.clone(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("t-{depth}"),
        content: format!("c-{depth}"),
        reflection_depth: depth,
        created_at: now.clone(),
        updated_at: now,
        memory_kind: kind,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        ..Default::default()
    };
    db::insert(conn, &mem).expect("insert");
    id
}

fn link_unsigned(conn: &rusqlite::Connection, src: &str, tgt: &str) {
    conn.execute(
        "INSERT OR IGNORE INTO memory_links \
         (source_id, target_id, relation, created_at, attest_level) \
         VALUES (?1, ?2, 'reflects_on', ?3, 'unsigned')",
        params![src, tgt, Utc::now().to_rfc3339()],
    )
    .expect("link_unsigned");
}

// ─────────────────────────────────────────────────────────────────────
// Acceptance criterion #1 — depth-2 chain bundle verifies.
// ─────────────────────────────────────────────────────────────────────

#[test]
fn depth2_chain_bundle_verifies_via_cli() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("ai-memory.db");
    let conn = open_db(&db_path);

    // depth-2 chain: d2 -> d1 -> d0
    let d0 = insert_memory(&conn, "fb", 0, MemoryKind::Observation);
    let d1 = insert_memory(&conn, "fb", 1, MemoryKind::Reflection);
    let d2 = insert_memory(&conn, "fb", 2, MemoryKind::Reflection);
    link_unsigned(&conn, &d2, &d1);
    link_unsigned(&conn, &d1, &d0);
    drop(conn);

    // #8851: a green verify needs an attested manifest, so the round-trip
    // signs with a provisioned operator key.
    let key_dir = provision_key_dir(&tmp, &db_path);
    let bundle_path = tmp.path().join("bundle.tar");
    signing_cmd(&db_path, &key_dir)
        .args([
            "export-forensic-bundle",
            "--memory-id",
            &d2,
            "--include-reflections",
            "--output",
            bundle_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    assert!(bundle_path.exists(), "tarball must exist after export");

    let assert = signing_cmd(&db_path, &key_dir)
        .args(["verify-forensic-bundle", bundle_path.to_str().unwrap()])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(
        stdout.contains("verification OK"),
        "expected 'verification OK' in stdout, got: {stdout}"
    );
}

/// #9179 r1 code F12 — the offline auditor's green path. An auditor who
/// holds ONLY the signer's public key (no `.priv`, no daemon, a fresh
/// empty database) pins it by placing `<signer>.pub` in a directory named
/// by `AI_MEMORY_KEY_DIR`; the bundle then verifies green. Without the
/// pinned key the same bundle exits 2 with `manifest_signer_unknown`.
#[test]
fn offline_auditor_pins_signer_pub_for_green_9179() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("ai-memory.db");
    let conn = open_db(&db_path);
    let d0 = insert_memory(&conn, "fb", 0, MemoryKind::Observation);
    drop(conn);
    let key_dir = provision_key_dir(&tmp, &db_path);
    let bundle_path = tmp.path().join("bundle.tar");
    signing_cmd(&db_path, &key_dir)
        .args([
            "export-forensic-bundle",
            "--memory-id",
            &d0,
            "--output",
            bundle_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    let auditor = TempDir::new().unwrap();
    let auditor_db = auditor.path().join("auditor.db");
    let empty_keys = auditor.path().join("empty-keys");
    crate::key_dir_sandbox::mkdir_0700(&empty_keys);
    let unpinned = signing_cmd(&auditor_db, &empty_keys)
        .args(["verify-forensic-bundle", bundle_path.to_str().unwrap()])
        .assert()
        .code(2);
    let out = String::from_utf8_lossy(&unpinned.get_output().stdout).into_owned()
        + &String::from_utf8_lossy(&unpinned.get_output().stderr);
    assert!(
        out.contains(bundle::REASON_MANIFEST_SIGNER_UNKNOWN),
        "unpinned verify names the exact reason, got: {out}"
    );

    let pinned_keys = auditor.path().join("pinned-keys");
    crate::key_dir_sandbox::mkdir_0700(&pinned_keys);
    let pub_name = format!("{BUNDLE_SIGNER}.pub");
    std::fs::copy(key_dir.join(&pub_name), pinned_keys.join(&pub_name)).unwrap();
    assert!(
        std::fs::read_dir(&pinned_keys).unwrap().count() == 1,
        "the auditor dir holds the public key only"
    );
    let pinned = signing_cmd(&auditor_db, &pinned_keys)
        .args(["verify-forensic-bundle", bundle_path.to_str().unwrap()])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&pinned.get_output().stdout).into_owned();
    assert!(
        stdout.contains("verification OK"),
        "pinned public key verifies green, got: {stdout}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// Acceptance criterion #2 — tampered file is named in the report.
// ─────────────────────────────────────────────────────────────────────

#[test]
fn tampered_file_in_bundle_is_named_by_verifier() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("ai-memory.db");
    let conn = open_db(&db_path);

    let d0 = insert_memory(&conn, "fb-tamper", 0, MemoryKind::Observation);
    let d1 = insert_memory(&conn, "fb-tamper", 1, MemoryKind::Reflection);
    link_unsigned(&conn, &d1, &d0);
    drop(conn);

    let bundle_path = tmp.path().join("bundle.tar");
    ai_memory_cmd(&db_path)
        .args([
            "export-forensic-bundle",
            "--memory-id",
            &d1,
            "--include-reflections",
            "--output",
            bundle_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    // Tamper: rewrite a memory file body without re-signing the
    // manifest. Re-pack and overwrite the on-disk bundle.
    let bytes = std::fs::read(&bundle_path).expect("read");
    let mut files = read_ustar(&bytes).expect("parse");
    let target_path = files
        .keys()
        .find(|k| k.starts_with("memories/"))
        .expect("at least one memory entry")
        .clone();
    files.insert(target_path.clone(), b"tampered".to_vec());
    let repacked = pack_to_vec(&files).expect("repack");
    std::fs::write(&bundle_path, &repacked).expect("write tampered tar");

    let assert = ai_memory_cmd(&db_path)
        .args(["verify-forensic-bundle", bundle_path.to_str().unwrap()])
        .assert()
        .failure();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(
        stdout.contains("verification FAILED"),
        "expected verification FAILED line, got: {stdout}"
    );
    assert!(
        stdout.contains(&target_path),
        "verifier must name the tampered file path '{target_path}' \
         in its report; got stdout:\n{stdout}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// Acceptance criterion #3 — bundle reproducibility mod timestamp.
// ─────────────────────────────────────────────────────────────────────

#[test]
fn bundle_byte_identical_modulo_timestamp() {
    // Two builds against the same DB with the same pinned
    // `generated_at` must produce byte-identical archives. The
    // substrate-level `build_files` lets us pin the timestamp; the
    // CLI passes `None` (which fills in `Utc::now()` and is the only
    // legitimate source of non-determinism per the acceptance spec).
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("ai-memory.db");
    let conn = open_db(&db_path);

    let d0 = insert_memory(&conn, "fb-repro", 0, MemoryKind::Observation);
    let d1 = insert_memory(&conn, "fb-repro", 1, MemoryKind::Reflection);
    let d2 = insert_memory(&conn, "fb-repro", 2, MemoryKind::Reflection);
    link_unsigned(&conn, &d2, &d1);
    link_unsigned(&conn, &d1, &d0);

    let args = ExportForensicBundleArgs {
        memory_id: d2.clone(),
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let files_a = bundle::build_files(&conn, &args, Some("2026-01-01T00:00:00Z")).expect("build a");
    let files_b = bundle::build_files(&conn, &args, Some("2026-01-01T00:00:00Z")).expect("build b");
    let bytes_a = bundle::pack_to_vec(&files_a).expect("pack a");
    let bytes_b = bundle::pack_to_vec(&files_b).expect("pack b");

    assert_eq!(
        bytes_a, bytes_b,
        "byte-identical mod timestamp is the L2-5 acceptance criterion"
    );

    // Cross-check the "byte-identical mod timestamp" boundary: when
    // the only thing that differs between two builds is the pinned
    // `generated_at`, the divergence is bounded to exactly two files
    // — `manifest.json` and `verification.json` — and every other
    // entry is byte-identical. The embedded chain report inherits the
    // bundle's timestamp by design (so an auditor sees a single
    // "bundle-generated-at" instant rather than two clock readings
    // that drifted across the function-call boundary).
    let files_c = bundle::build_files(&conn, &args, Some("2026-06-06T06:06:06Z")).expect("build c");
    let allow_to_vary: std::collections::HashSet<&str> =
        ["manifest.json", "verification.json"].into_iter().collect();
    for (path, body) in &files_a {
        if allow_to_vary.contains(path.as_str()) {
            continue;
        }
        let other = files_c.get(path).expect("same file set");
        assert_eq!(
            other, body,
            "non-manifest file '{path}' diverged across pinned-timestamp rebuilds"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────
// In-process substrate exercise — drives `forensic::bundle` against
// `CliOutput<Vec<u8>>` to assert on the stdout shape directly.
// ─────────────────────────────────────────────────────────────────────

#[test]
fn run_verify_emits_structured_report_on_clean_bundle() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("ai-memory.db");
    let conn = open_db(&db_path);
    let d0 = insert_memory(&conn, "fb-rep", 0, MemoryKind::Observation);
    let d1 = insert_memory(&conn, "fb-rep", 1, MemoryKind::Reflection);
    link_unsigned(&conn, &d1, &d0);

    let bundle_path = tmp.path().join("bundle.tar");
    let args = ExportForensicBundleArgs {
        memory_id: d1.clone(),
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: Some(bundle_path.clone()),
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        bundle::run_export(&db_path, &args, &mut out).expect("export");
    }

    let verify_args = VerifyForensicBundleArgs {
        bundle_path: bundle_path.clone(),
    };
    let mut vstdout = Vec::<u8>::new();
    let mut vstderr = Vec::<u8>::new();
    let exit = {
        let mut out = CliOutput::from_std(&mut vstdout, &mut vstderr);
        bundle::run_verify(&verify_args, &mut out).expect("verify")
    };
    let s = String::from_utf8(vstdout).unwrap();
    assert!(
        s.contains("\"tampered_files\": []"),
        "integrity must still hold: {s}"
    );
    // #8851: the in-process export signs with whatever key the process key
    // directory holds (none on a clean runner), so the roll-up is pinned to
    // the observed attestation: green only when the signature verified,
    // otherwise exit 2 naming the exact reason. The deterministic unsigned
    // and signed cells run as child processes with an explicit key directory
    // (`tests/verify_false_green_8741.rs`, `depth2_chain_bundle_verifies_via_cli`).
    let report = bundle::verify(&bundle_path).expect("verify report");
    match bundle::failure_reason(&report) {
        None => {
            assert_eq!(report.signature_status, bundle::SignatureStatus::Verified);
            assert_eq!(exit, 0, "attested bundle exits 0: {s}");
            assert!(s.contains("\"ok\": true"), "expected ok=true in JSON: {s}");
        }
        Some(reason) => {
            assert_ne!(report.signature_status, bundle::SignatureStatus::Verified);
            assert_eq!(exit, 2, "unattested bundle exits 2: {s}");
            assert!(
                s.contains("\"ok\": false"),
                "expected ok=false in JSON: {s}"
            );
            assert!(
                s.contains(&format!("verification FAILED: {reason}")),
                "expected the {reason} reason: {s}"
            );
        }
    }
}

#[test]
fn transcripts_flag_includes_replay_union() {
    use ai_memory::transcripts::storage as ts;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("ai-memory.db");
    let conn = open_db(&db_path);

    let d0 = insert_memory(&conn, "fb-tx", 0, MemoryKind::Observation);
    let d1 = insert_memory(&conn, "fb-tx", 1, MemoryKind::Reflection);
    link_unsigned(&conn, &d1, &d0);

    let t = ts::store(&conn, "fb-tx", "hello world transcript", None).expect("store transcript");
    ts::link_transcript(&conn, &d0, &t.id, None, None).expect("link transcript");

    let bundle_path = tmp.path().join("bundle.tar");
    let args = ExportForensicBundleArgs {
        memory_id: d1.clone(),
        include_reflections: true,
        include_transcripts: true,
        include_atomisation_chain: true,
        output: Some(bundle_path.clone()),
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    bundle::run_export(&db_path, &args, &mut out).expect("export");

    let bytes = std::fs::read(&bundle_path).expect("read");
    let files = read_ustar(&bytes).expect("parse");
    let tx_meta_key = format!("transcripts/{}.json", t.id);
    let tx_content_key = format!("transcripts/{}.content", t.id);
    assert!(
        files.contains_key(&tx_meta_key),
        "transcript metadata must be bundled when --include-transcripts is set"
    );
    assert!(
        files.contains_key(&tx_content_key),
        "transcript content must be bundled when --include-transcripts is set"
    );
}

// ─────────────────────────────────────────────────────────────────────
// #9505 — an unreadable `signed_events` read on the export path is an
// error, never a chain report with "no events".
// ─────────────────────────────────────────────────────────────────────

/// Message of the injected `signed_events` read fault.
const SIGNED_EVENTS_FAULT_9505: &str = "injected #9505 signed_events read fault";
/// SQL name of the scalar function that injects the fault.
const SIGNED_EVENTS_FAULT_FN_9505: &str = "fault_9505";
/// `signed_events` reads the export makes with `include_atomisation_chain`
/// off: the bundle's own slice (step 4) and the embedded chain report
/// (`build_chain_report_at`, step 6).
const SIGNED_EVENTS_READS_9505: usize = 2;

/// The export reads `signed_events` twice: its own slice first, then the
/// chain report through `build_chain_report_at`. A dropped table fails the
/// first read, so the fault is stateful: a TEMP view shadows the table and a
/// deterministic scalar (evaluated once per statement) passes the first read
/// and fails every later one. The chain report must surface that failure as
/// the exact rusqlite error, and no bundle may be written.
#[test]
fn export_fails_when_chain_report_signed_events_read_fails_9505() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("ai-memory.db");
    let conn = open_db(&db_path);
    let d0 = insert_memory(&conn, "fb-9505", 0, MemoryKind::Observation);

    let reads = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&reads);
    conn.create_scalar_function(
        SIGNED_EVENTS_FAULT_FN_9505,
        0,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        move |_| -> rusqlite::Result<i64> {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(1)
            } else {
                Err(rusqlite::Error::UserFunctionError(
                    SIGNED_EVENTS_FAULT_9505.into(),
                ))
            }
        },
    )
    .unwrap();
    conn.execute_batch(&format!(
        "CREATE TEMP VIEW signed_events AS \
         SELECT * FROM main.signed_events WHERE {SIGNED_EVENTS_FAULT_FN_9505}() = 1"
    ))
    .unwrap();

    let bundle_path = tmp.path().join("bundle.tar");
    let args = ExportForensicBundleArgs {
        memory_id: d0,
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: false,
        output: Some(bundle_path.clone()),
    };
    let err = bundle::build(&conn, &args, &bundle_path, None)
        .expect_err("an unreadable signed_events read must fail the export");

    assert_eq!(err.to_string(), "build_chain_report for bundle");
    match err.downcast_ref::<rusqlite::Error>() {
        Some(rusqlite::Error::SqliteFailure(code, Some(msg))) => {
            assert_eq!(code.code, rusqlite::ErrorCode::Unknown, "{err:#}");
            assert_eq!(msg, SIGNED_EVENTS_FAULT_9505, "{err:#}");
        }
        other => panic!("expected the injected rusqlite failure, got {other:?} ({err:#})"),
    }
    assert_eq!(
        reads.load(Ordering::SeqCst),
        SIGNED_EVENTS_READS_9505,
        "the fault must hit the chain-report read, after the bundle's own slice"
    );
    assert!(
        !bundle_path.exists(),
        "no bundle may be written on a read fault"
    );
}
