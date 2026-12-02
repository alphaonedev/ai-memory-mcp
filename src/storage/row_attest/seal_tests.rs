// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `storage::row_attest::seal` (#10087, #10083 M2 / #8950).
//!
//! Kept in `*_tests.rs` so test-fixture `std::fs::write` calls are excluded
//! from the `#8950` production raw-write census.

use super::*;

#[test]
fn seal_round_trips_and_parse_is_strict_10087() {
    let mut rec = SealRecord {
        high_water: 42,
        heads: BTreeMap::new(),
    };
    rec.heads.insert("memories".to_string(), 7);
    rec.heads.insert("leases".to_string(), 3);
    assert_eq!(SealRecord::parse(&rec.render()), Ok(rec.clone()));
    for (text, why) in [
        ("", "the header line is not the seal header"),
        (SEAL_HEADER, "no high_water line"),
        (
            "ai-memory row-attest seal v1\nhigh_water 1\nhigh_water 2",
            "unexpected line \"high_water 2\"",
        ),
        (
            "ai-memory row-attest seal v1\nhigh_water 1\nhead memories 1\nhead memories 2",
            "unexpected line \"head memories 2\"",
        ),
        (
            "ai-memory row-attest seal v1\nhigh_water 1\nextra",
            "unexpected line \"extra\"",
        ),
    ] {
        assert_eq!(SealRecord::parse(text), Err(why.to_string()), "{text:?}");
    }
}

#[test]
fn merged_never_moves_back_10087() {
    let mut low = SealRecord {
        high_water: 5,
        heads: BTreeMap::new(),
    };
    low.heads.insert("memories".to_string(), 9);
    let mut high = SealRecord {
        high_water: 8,
        heads: BTreeMap::new(),
    };
    high.heads.insert("memories".to_string(), 2);
    high.heads.insert("leases".to_string(), 4);
    let m = low.merged(&high);
    assert_eq!(m.high_water, 8);
    assert_eq!(m.heads.get("memories"), Some(&9));
    assert_eq!(m.heads.get("leases"), Some(&4));
}

#[cfg(unix)]
#[test]
fn replace_and_advance_refuse_planted_symlink_8950() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir_in(
        std::env::var_os("TMPDIR")
            .map_or_else(|| std::path::PathBuf::from("."), std::path::PathBuf::from),
    )
    .expect("tempdir");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"victim-untouched").expect("victim");

    let mut rec = SealRecord {
        high_water: 11,
        heads: BTreeMap::new(),
    };
    rec.heads.insert("memories".to_string(), 4);

    // 1. Symlink to existing victim at the seal path: replace must refuse
    //    with the exact #8950 symlink refusal and leave the victim intact.
    let seal_link = dir.path().join("seal-link");
    symlink(&victim, &seal_link).expect("plant seal symlink");
    let err = replace(&seal_link, &rec).expect_err("replace must refuse symlink");
    assert!(
        format!("{err:#}").contains(crate::storage::snapshot_file::SYMLINK_REFUSAL_TAIL),
        "expected #8950 symlink refusal, got: {err:#}"
    );
    assert_eq!(
        std::fs::read(&victim).expect("read victim"),
        b"victim-untouched"
    );

    // 2. Dangling symlink at the seal path: replace must refuse and never
    //    create the symlink target.
    let dangling_target = dir.path().join("never-created.txt");
    let dangling_link = dir.path().join("dangling-seal");
    symlink(&dangling_target, &dangling_link).expect("plant dangling symlink");
    let err = replace(&dangling_link, &rec).expect_err("replace must refuse dangling symlink");
    assert!(
        format!("{err:#}").contains(crate::storage::snapshot_file::SYMLINK_REFUSAL_TAIL),
        "expected #8950 symlink refusal, got: {err:#}"
    );
    assert!(!dangling_target.exists());

    // 3. Predictable PID sibling temp symlink (the old write_atomic attack):
    //    advance must stage in a private 0700 directory so the planted
    //    sibling symlink is ignored and the victim is untouched.
    let seal_ok = dir.path().join("seal-target");
    let pid_trap = dir
        .path()
        .join(format!(".seal-target.{}.tmp", std::process::id()));
    symlink(&victim, &pid_trap).expect("plant pid tmp symlink");
    advance(&seal_ok, &rec).expect("advance must ignore planted pid tmp symlink");
    assert_eq!(
        std::fs::read(&victim).expect("read victim after advance"),
        b"victim-untouched"
    );
    assert_eq!(read(&seal_ok), SealState::Sealed(rec));
}
