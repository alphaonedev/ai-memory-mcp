// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

pub(super) use ed25519_dalek::SigningKey;
pub(super) use rand_core::OsRng;
pub(super) use tempfile::TempDir;

use super::*;

pub(super) fn test_lock() -> &'static std::sync::Mutex<()> {
    forensic_sink_test_lock()
}

pub(super) fn fresh_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub(super) fn fresh_init(dir: &Path, key: Option<SigningKey>) {
    shutdown();
    // Defensive cleanup: Windows-only test flake (#899) where
    // `record_then_verify_signed_chain` counted 5 records instead
    // of 3, suggesting cross-test forensic-file bleed into the
    // tempdir. Clearing the dir before init guarantees the test
    // body starts from a known-empty state regardless of which
    // sibling test ran prior or what global-sink state lingered.
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    init(dir, key).expect("forensic init");
}

/// Every forensic row in `dir`, in chain order.
pub(super) fn rows_3647(dir: &Path) -> Vec<ForensicDecision> {
    let mut rows = Vec::new();
    for file in list_forensic_files(dir).expect("list") {
        let body = std::fs::read_to_string(file).expect("read");
        for line in body.lines().filter(|l| !l.trim().is_empty()) {
            rows.push(serde_json::from_str(line).expect("row"));
        }
    }
    rows
}

pub(super) fn write_forensic_file(dir: &Path, date: &str, body: &str) -> PathBuf {
    let path = dir.join(format!(
        "{FORENSIC_FILE_PREFIX}{date}{FORENSIC_FILE_SUFFIX}"
    ));
    std::fs::write(&path, body).unwrap();
    path
}

pub(super) fn outage(path: &str, cause: &str) -> ForensicTailUnreadable {
    ForensicTailUnreadable {
        path: PathBuf::from(path),
        cause: cause.to_string(),
    }
}

pub(super) fn outage_rows(conn: &rusqlite::Connection) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
        [crate::signed_events::event_types::FORENSIC_SINK_UNAVAILABLE],
        |r| r.get(0),
    )
    .unwrap()
}

pub(super) fn cov_role_keypair() -> crate::identity::keypair::AgentKeypair {
    crate::identity::keypair::generate("ai:cov-role-signer").expect("generate role keypair")
}

/// Build a syntactically valid forensic row whose payload carries
/// `marker`, so the expected tail hash is identifiable.
pub(super) fn tail_row(marker: &str) -> ForensicDecision {
    ForensicDecision {
        ts: "2026-07-31T00:00:00.000Z".to_string(),
        actor: "ai:tail-2584".to_string(),
        decision: "allow".to_string(),
        kind: "bash".to_string(),
        rule_id: "R001".to_string(),
        payload: serde_json::json!({ "marker": marker }),
        prev_hash: CHAIN_HEAD_PREV_HASH.to_string(),
        sig: String::new(),
    }
}
