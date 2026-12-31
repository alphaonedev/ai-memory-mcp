// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn store(dir: &Path) -> ErasureStore {
    ErasureStore::open(dir, ErasureParams::new(4, 2).unwrap()).unwrap()
}

fn payload_of(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 13 + 3) % 256).unwrap())
        .collect()
}

#[test]
fn fsync_file_succeeds_on_freshly_written_file() {
    // #2230 — the per-file durability barrier must not error. On unix a
    // read-only handle can be fsync'd, so `fsync_file` opens the shard
    // read-only and calls `sync_all`. This pins the barrier directly.
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join(shard_file_name(0));
    std::fs::write(&p, b"durable shard bytes").unwrap();
    fsync_file(&p).expect("fsync_file must succeed on a freshly written file");
    // The bytes are intact after the barrier.
    assert_eq!(std::fs::read(&p).unwrap(), b"durable shard bytes");
}

#[test]
fn put_get_round_trip_and_remove() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    let p = payload_of(5000);
    s.put("row-1", &p, serde_json::json!({"archived_at": "t"}))
        .unwrap();
    assert!(s.contains("row-1"));
    let got = s.get("row-1").unwrap().unwrap();
    assert_eq!(got.payload, p);
    assert!(!got.was_degraded);
    assert_eq!(got.manifest.meta["archived_at"], "t");
    assert!(s.remove("row-1").unwrap());
    assert!(!s.contains("row-1"));
    assert!(s.get("row-1").unwrap().is_none());
    assert!(!s.remove("row-1").unwrap());
}

#[test]
fn shard_loss_within_budget_reconstructs_and_self_heals() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    let p = payload_of(3000);
    s.put("row-2", &p, serde_json::json!({})).unwrap();
    // Delete 2 shard files (= parity budget m).
    std::fs::remove_file(tmp.path().join("row-2").join("shard-000.bin")).unwrap();
    std::fs::remove_file(tmp.path().join("row-2").join("shard-004.bin")).unwrap();
    let got = s.get("row-2").unwrap().unwrap();
    assert_eq!(got.payload, p);
    assert!(got.was_degraded);
    // Self-heal restored the full bundle: the next read is clean.
    let again = s.get("row-2").unwrap().unwrap();
    assert_eq!(again.payload, p);
    assert!(
        !again.was_degraded,
        "self-heal must restore the loss budget"
    );
}

#[test]
fn loss_beyond_budget_fails_loud() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    s.put("row-3", &payload_of(1200), serde_json::json!({}))
        .unwrap();
    for f in ["shard-000.bin", "shard-001.bin", "shard-002.bin"] {
        std::fs::remove_file(tmp.path().join("row-3").join(f)).unwrap();
    }
    assert!(matches!(
        s.get("row-3").unwrap_err(),
        ErasureError::InsufficientShards { .. }
    ));
}

#[test]
fn on_disk_corruption_detected_and_healed_within_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    let p = payload_of(2222);
    s.put("row-4", &p, serde_json::json!({})).unwrap();
    // Flip bytes in one shard file (present-but-corrupt).
    let path = tmp.path().join("row-4").join("shard-001.bin");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[7] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    let got = s.get("row-4").unwrap().unwrap();
    assert_eq!(got.payload, p);
    assert!(got.was_degraded);
}

#[test]
fn hostile_ids_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    for bad in ["", "..", "a/b", "a\\b", ".hidden", "x\0y", &"z".repeat(200)] {
        assert!(
            s.put(bad, b"data", serde_json::json!({})).is_err(),
            "id {bad:?} must be refused"
        );
    }
}

#[test]
fn put_overwrites_previous_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    s.put("row-5", &payload_of(100), serde_json::json!({"v": 1}))
        .unwrap();
    let p2 = payload_of(9000);
    s.put("row-5", &p2, serde_json::json!({"v": 2})).unwrap();
    let got = s.get("row-5").unwrap().unwrap();
    assert_eq!(got.payload, p2);
    assert_eq!(got.manifest.meta["v"], 2);
}

#[test]
fn inventory_purge_journal_and_quarantine_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path());
    let p = payload_of(640);
    s.put("row-inv-a", &p, serde_json::json!({})).unwrap();
    s.put("row-inv-b", &p, serde_json::json!({})).unwrap();

    // Create a stale temp dir so reconcile_inventory reaps it on cold scan.
    let stale_tmp = tmp.path().join(format!("{TEMP_DIR_PREFIX}orphan"));
    std::fs::create_dir_all(&stale_tmp).unwrap();
    let (ids, reaped) = s.reconcile_inventory(3600, 0);
    assert_eq!(ids, vec!["row-inv-a".to_string(), "row-inv-b".to_string()]);
    assert_eq!(reaped, 1);

    // Second call hits fresh inventory cache (0 reaped).
    let (cached_ids, reaped_cached) = s.reconcile_inventory(3600, 0);
    assert_eq!(cached_ids, ids);
    assert_eq!(reaped_cached, 0);

    // Manifest age present for existing bundle, absent for missing/invalid.
    assert!(s.manifest_age_secs("row-inv-a").is_some());
    assert!(s.manifest_age_secs("row-missing").is_none());
    assert!(s.manifest_age_secs("../bad").is_none());

    // Empty journal_purge_intent is a no-op; valid ids create markers.
    s.journal_purge_intent(&[]).unwrap();
    s.journal_purge_intent(&["row-inv-a".to_string(), "row-gone".to_string()])
        .unwrap();
    assert!(s.is_purge_intended("row-inv-a"));
    assert!(!s.is_purge_intended("../bad"));
    assert!(s.purge_intent_age_secs("row-inv-a").is_some());
    assert!(s.purge_intent_age_secs("../bad").is_none());
    let mut listed = s.list_purge_intent_ids();
    listed.sort();
    assert_eq!(
        listed,
        vec!["row-gone".to_string(), "row-inv-a".to_string()]
    );

    // Compact removes only markers whose bundle AND DB row are gone.
    assert_eq!(s.compact_purge_journal(|id| id == "row-gone"), 1);
    assert!(!s.is_purge_intended("row-gone"));
    assert!(s.is_purge_intended("row-inv-a"));
    s.clear_purge_intent("row-inv-a");
    assert!(!s.is_purge_intended("row-inv-a"));

    // Quarantine + DR recovery roundtrip (including no-clobber guard).
    assert!(!s.quarantine("row-missing").unwrap());
    assert!(s.quarantine("row-inv-b").unwrap());
    assert!(!s.contains("row-inv-b"));
    assert_eq!(s.list_quarantined_ids(), vec!["row-inv-b".to_string()]);
    assert!(!s.recover_quarantined("row-missing").unwrap());
    assert!(s.recover_quarantined("row-inv-b").unwrap());
    assert!(s.contains("row-inv-b"));
    assert!(s.list_quarantined_ids().is_empty());

    // Re-quarantining over an existing quarantined dir replaces cleanly;
    // recovering when active bundle already exists returns false without clobbering.
    assert!(s.quarantine("row-inv-b").unwrap());
    s.put("row-inv-b", &payload_of(128), serde_json::json!({}))
        .unwrap();
    assert!(!s.recover_quarantined("row-inv-b").unwrap());
    assert!(s.quarantine("row-inv-b").unwrap());
}
