// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` (`PQC-P1-2`) — unit tests for reserved PQC key suffixes in
//! [`TrustAnchor::load_dir`].

use super::*;
use ed25519_dalek::SigningKey;

fn write_ed25519_pub(dir: &Path, name: &str, seed: u8) -> VerifyingKey {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let vk = sk.verifying_key();
    std::fs::write(dir.join(name), vk.to_bytes()).expect("write ed25519 pub");
    vk
}

fn private_0700_tempdir() -> tempfile::TempDir {
    let mut b = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        b.permissions(std::fs::Permissions::from_mode(0o700));
    }
    b.tempdir().expect("allocate private temp dir")
}

#[test]
fn load_dir_allows_reserved_pqc_key_suffixes_pqc_p1_2() {
    let dir = private_0700_tempdir();
    let vk = write_ed25519_pub(dir.path(), "ai:alice.pub", 7);

    // Stem-suffix PQC public keys (current + archived) + trailing-suffix forms + bare forms.
    let pqc_files: &[(&str, usize)] = &[
        ("ai:alice.mldsa65.pub", 1952),
        ("ai:alice.mldsa87.pub", 2592),
        ("ai:alice.mlkem768.pub", 1184),
        ("ai:alice.mlkem1024.pub", 1568),
        ("ai:alice.hybrid.pub", 1984),
        ("ai:alice.pqc.pub", 1952),
        ("ai:alice.mldsa65.pub.1750000000", 1952),
        ("ai:alice.mldsa87.pub.1750000000", 2592),
        ("ai:alice.hybrid.pub.1750000000-1", 1984),
        ("ai:alice.pub.mldsa65", 1952),
        ("ai:alice.pub.mldsa87", 2592),
        ("ai:alice.pub.mlkem768", 1184),
        ("ai:alice.pub.mlkem1024", 1568),
        ("ai:alice.pub.hybrid", 1984),
        ("ai:alice.pub.pqc", 1952),
        ("ai:alice.pub.mldsa65.1750000000", 1952),
        ("ai:alice.mldsa65", 1952),
    ];
    for (name, len) in pqc_files {
        std::fs::write(dir.path().join(name), vec![0xA5u8; *len]).expect("write pqc file");
    }

    match TrustAnchor::load_dir(dir.path()) {
        AnchorLoad::Anchored(anchor) => {
            assert!(
                anchor.holds_current_key("ai:alice", &vk),
                "Ed25519 anchor key must still load cleanly alongside reserved PQC keys"
            );
            assert_eq!(
                anchor.fingerprints().len(),
                1,
                "reserved PQC keys must be skipped, not inserted as Ed25519 signers"
            );
        }
        AnchorLoad::Unanchored(why) => {
            panic!("PQC-P1-2: reserved PQC key suffixes must not trip Unanchored, got: {why}")
        }
    }
}

#[test]
fn load_dir_still_refuses_malformed_and_unknown_suffixes_pqc_p1_2() {
    let malformed_cases: &[(&str, usize)] = &[
        ("ai:alice.unknown.pub", 64),
        ("ai:alice.pub.unknown", 64),
        ("ai:alice.mldsa65.pub.notdigits", 1952),
        ("ai:alice.pub.mldsa65.notdigits", 1952),
        ("ai:alice.pub.bad", 32),
    ];
    for (bad_name, len) in malformed_cases {
        let dir = private_0700_tempdir();
        write_ed25519_pub(dir.path(), "ai:alice.pub", 9);
        std::fs::write(dir.path().join(bad_name), vec![0x5Au8; *len]).expect("write bad file");
        assert!(
            matches!(
                TrustAnchor::load_dir(dir.path()),
                AnchorLoad::Unanchored(Unanchored::Malformed { .. })
            ),
            "malformed/unknown suffix {bad_name} must still fail closed with Unanchored::Malformed"
        );
    }

    // Directory with ONLY reserved PQC keys and zero Ed25519 keys must remain Unanchored::Empty.
    let pqc_only = private_0700_tempdir();
    std::fs::write(
        pqc_only.path().join("ai:alice.mldsa65.pub"),
        vec![0xA5u8; 1952],
    )
    .expect("write pqc only");
    assert!(
        matches!(
            TrustAnchor::load_dir(pqc_only.path()),
            AnchorLoad::Unanchored(Unanchored::Empty { .. })
        ),
        "PQC-only key dir with zero Ed25519 keys must stay Unanchored::Empty"
    );
}
