// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Identity-posture unit tests for `ai-memory doctor` (#3521 / #3434).

use super::{
    DoctorArgs, Severity, identity_caller_signing_facts, identity_dir_mode_facts,
    identity_signing_facts, run,
};
use std::path::Path;

fn run_dir_mode(dir: &Path) -> (Vec<(String, String)>, Severity, Vec<String>) {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut notes = Vec::new();
    identity_dir_mode_facts(dir, &mut facts, &mut severity, &mut notes);
    (facts, severity, notes)
}

fn run_signing(dir: &Path) -> (Vec<(String, String)>, Severity, Vec<String>) {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut notes = Vec::new();
    identity_signing_facts(dir, &mut facts, &mut severity, &mut notes);
    (facts, severity, notes)
}

/// A group- or world-writable key directory is CRITICAL and the note
/// carries the remediation verbatim.
#[cfg(unix)]
#[test]
fn group_writable_key_dir_is_critical_and_names_the_fix() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("keys-3521");
    std::fs::create_dir(&dir).expect("mkdir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).expect("chmod");

    let (facts, severity, notes) = run_dir_mode(&dir);
    assert_eq!(
        severity,
        Severity::Critical,
        "a writable-by-others key store must be CRITICAL, not a warning"
    );
    assert!(
        notes.iter().any(|n| n.contains("chmod 0700")),
        "the note must carry the remediation; notes were: {notes:?}"
    );
    assert!(
        facts.iter().any(|(k, _)| k == "key_dir_mode"),
        "the mode must be reported as a fact; facts were: {facts:?}"
    );
}

/// A key directory that does not exist yet is NOT a fault — first boot
/// creates it `0700`.
#[test]
fn absent_key_dir_is_not_a_fault() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (facts, severity, notes) = run_dir_mode(&tmp.path().join("does-not-exist"));
    assert_eq!(severity, Severity::Info, "an absent key dir is not a fault");
    assert!(notes.is_empty(), "no remediation is due; notes: {notes:?}");
    assert!(
        facts
            .iter()
            .any(|(k, v)| k == "key_dir_mode" && v.contains("missing")),
        "facts must say the directory is missing: {facts:?}"
    );
}

/// `daemon.pub` with no `daemon.priv`: doctor must report that this
/// process can verify but can NEVER sign, and warn.
#[test]
fn public_key_without_private_key_reports_cannot_sign() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let label = crate::identity::keypair::DAEMON_KEYPAIR_LABEL;
    std::fs::write(tmp.path().join(format!("{label}.pub")), b"public-half\n")
        .expect("write daemon.pub");

    let (facts, severity, notes) = run_signing(tmp.path());
    assert_eq!(
        severity,
        Severity::Warning,
        "a can-never-sign identity must be surfaced, not silent"
    );
    assert!(
        notes.iter().any(|n| n.contains("can NEVER sign")),
        "the note must say signing is impossible; notes: {notes:?}"
    );
    assert!(
        facts
            .iter()
            .any(|(k, v)| k == "daemon_signing" && v.contains("cannot sign")),
        "the daemon_signing fact must say it cannot sign: {facts:?}"
    );
}

/// The both-halves-absent case is a clean first boot, not a fault.
#[test]
fn absent_identity_is_a_clean_first_boot() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (facts, severity, notes) = run_signing(tmp.path());
    assert_eq!(severity, Severity::Info, "first boot is not a fault");
    assert!(notes.is_empty(), "no remediation is due; notes: {notes:?}");
    assert!(
        facts
            .iter()
            .any(|(k, v)| k == "daemon_signing" && v.contains("first boot")),
        "facts must name the first-boot path: {facts:?}"
    );
}

#[test]
fn caller_without_key_is_unsigned_not_first_boot_3434() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut notes = Vec::new();
    identity_caller_signing_facts(
        Some("ai:grok-3411-3434-test-caller"),
        &mut facts,
        &mut severity,
        &mut notes,
        Some(tmp.path()),
    );
    assert!(
        facts
            .iter()
            .any(|(k, v)| k == "caller_agent_id" && v == "ai:grok-3411-3434-test-caller"),
        "must name the caller: {facts:?}"
    );
    assert!(
        facts.iter().any(|(k, v)| k == "signing"
            && v.contains("UNSIGNED")
            && v.contains("ai:grok-3411-3434-test-caller")),
        "signing must be UNSIGNED for the caller, not daemon first-boot: {facts:?}"
    );
    assert_eq!(severity, Severity::Warning);
    assert!(
        notes.iter().any(|n| n.contains("keygen")),
        "must name the repair verb: {notes:?}"
    );
}

#[test]
fn caller_priv_present_reports_ready_3434() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let caller = "ai:grok-3411-ready";
    std::fs::write(tmp.path().join(format!("{caller}.priv")), b"placeholder\n")
        .expect("write caller.priv");
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut notes = Vec::new();
    identity_caller_signing_facts(
        Some(caller),
        &mut facts,
        &mut severity,
        &mut notes,
        Some(tmp.path()),
    );
    assert!(
        facts
            .iter()
            .any(|(k, v)| k == "signing" && v == &format!("ready ({caller})")),
        "signing must be ready for the caller: {facts:?}"
    );
    assert_eq!(severity, Severity::Info);
}

#[test]
fn doctor_missing_file_in_existing_dir_is_not_created_3434() {
    let mut env = crate::cli::test_utils::TestEnv::fresh();
    let missing = env.db_path.parent().unwrap().join("no-such-doctor.db");
    assert!(!missing.exists());
    let mut out = env.output();
    let code = run(&missing, &DoctorArgs::default(), &mut out).unwrap();
    assert_eq!(code, 2, "a missing database is Critical");
    assert!(!missing.exists(), "doctor must not create a missing --db");
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        stdout.contains("refusing to create")
            || stdout.contains(crate::db::MISSING_DATABASE_REFUSAL),
        "report must name the read-only refusal: {stdout}"
    );
}
