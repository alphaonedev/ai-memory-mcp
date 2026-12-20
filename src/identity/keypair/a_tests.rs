// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for keypair generation, persistence, rotation, and encoding.

use super::tests::tmp_dir;
use super::*;
use ed25519_dalek::{Signer, Verifier};

#[cfg(unix)]
#[test]
fn key_dir_owner_ok_accepts_self_or_root_3198() {
    assert!(
        key_dir_owner_ok(1000, 1000),
        "a directory this process owns must pass"
    );
    assert!(
        key_dir_owner_ok(0, 1000),
        "a root-owned directory is the OpenSSH secure_filename exception"
    );
    assert!(
        !key_dir_owner_ok(1001, 1000),
        "another uid must be refused even at 0755"
    );
}

#[test]
fn no_signing_identity_refusal_is_asi_hard_only() {
    assert!(no_signing_identity_refusal(false, "cause").is_none());
    let refusal = no_signing_identity_refusal(true, "cause").expect("asi-hard refuses");
    assert!(
        refusal.contains(crate::security_profile::ASI_HARD_REFUSAL_PREFIX)
            && refusal.contains("cause"),
        "got: {refusal}"
    );
}

/// v1.0.0 #3051 — the shared rung-miss predicate both keypair-resolution
/// ladders (MCP `load_active_keypair_for_mcp_in`, CLI
/// `cli::link::resolve_active_link_keypair`) branch on. It must classify
/// a genuinely absent key as silent, and EVERY other fault — notably the
/// S4-LOW1 mode refusal — as operator-visible, or a degraded-to-unsigned
/// write becomes indistinguishable from "no key configured".
#[test]
fn is_key_absent_error_only_swallows_a_missing_key_3051() {
    let dir = tmp_dir();

    // Absent key: expected rung-miss, silent.
    let absent = load("nobody", dir.path()).expect_err("no such key");
    assert!(
        is_key_absent_error(&absent),
        "a missing key must be classified absent; got: {absent:#}"
    );

    // Mode-refused `.priv` (S4-LOW1): a real fault, must NOT be swallowed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let kp = generate("alice").expect("generate");
        save(&kp, dir.path()).expect("save");
        let priv_path = dir.path().join(format!("alice{PRIV_SUFFIX}"));
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o644)).expect("widen mode");
        let refused = load("alice", dir.path()).expect_err("insecure mode");
        assert!(
            !is_key_absent_error(&refused),
            "a mode-refused .priv must stay operator-visible; got: {refused:#}"
        );
    }
}

#[test]
fn generate_yields_signing_keypair() {
    let kp = generate("alice").expect("generate");
    assert_eq!(kp.agent_id, "alice");
    assert!(
        kp.can_sign(),
        "freshly generated keypair must have private key"
    );
    // Public derives from private.
    let priv_pub = kp.private.as_ref().unwrap().verifying_key().to_bytes();
    assert_eq!(priv_pub, kp.public.to_bytes());
}

#[test]
fn generate_rejects_invalid_agent_id() {
    assert!(generate("has space").is_err());
    assert!(generate("has\0null").is_err());
}

#[test]
fn round_trip_save_then_load() {
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).expect("save");
    let loaded = load("alice", dir.path()).expect("load");
    assert_eq!(loaded.agent_id, "alice");
    assert_eq!(loaded.public.to_bytes(), kp.public.to_bytes());
    assert!(loaded.can_sign(), "private key should round-trip");
    // Sign with loaded key, verify with original public.
    let msg = b"hello world";
    let sig = loaded.private.as_ref().unwrap().sign(msg);
    assert!(kp.public.verify(msg, &sig).is_ok());
}

// ----- #1679 safe key rotation -----------------------------------

/// #1679 — rotation archives the OLD public key (the verification
/// anchor) before activating a new key, and copies NO private-key
/// material. Timestamp-agnostic: asserts on the path `rotate`
/// returns, never a literal timestamp.
#[test]
fn rotate_archives_old_pub_and_activates_new_key() {
    let dir = tmp_dir();
    let old = generate("alice").unwrap();
    save(&old, dir.path()).unwrap();
    let old_pub_bytes = old.public.to_bytes();

    let outcome = rotate("alice", dir.path()).expect("rotate");

    // Archived path exists and decodes to the OLD public key.
    assert!(outcome.archived_pub.exists(), "archived .pub must exist");
    let archived = fs::read(&outcome.archived_pub).unwrap();
    assert_eq!(
        archived.as_slice(),
        old_pub_bytes.as_slice(),
        "archived bytes must be the prior public key"
    );
    // Filename is a `<id>.pub.<ts>` sibling (no timestamp literal).
    let name = outcome.archived_pub.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("alice.pub."), "archive name = {name}");

    // The active key is NEW, loadable, and can sign.
    let active = load("alice", dir.path()).unwrap();
    assert_ne!(
        active.public.to_bytes(),
        old_pub_bytes,
        "rotated-in key must differ from the old key"
    );
    assert!(active.can_sign(), "rotated-in key must sign");

    // NO private-key material was archived (forward security).
    let stray_priv = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_str().is_some_and(|n| n.contains(".priv.")));
    assert!(!stray_priv, "rotation must NOT copy private-key material");

    // `list` ignores the archived file (not a spurious live key).
    let listed = list(dir.path()).unwrap();
    assert_eq!(listed.len(), 1, "only the live key is listed");
    assert_eq!(listed[0].agent_id, "alice");
}

#[cfg(unix)]
#[test]
fn rotate_archived_pub_is_world_readable_not_secret() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir();
    save(&generate("alice").unwrap(), dir.path()).unwrap();
    let outcome = rotate("alice", dir.path()).expect("rotate");
    let mode = fs::metadata(&outcome.archived_pub)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o644, "archived .pub is the non-secret 0644 anchor");
}

#[test]
fn rotate_refuses_when_no_existing_key() {
    let dir = tmp_dir();
    let err = rotate("ghost", dir.path()).expect_err("must refuse with no existing key");
    assert!(
        err.to_string().contains("no existing keypair"),
        "unexpected error: {err}"
    );
}

// ----- v0.9.0 G13 (#1828) rotate_with_succession -------------------

/// The closure sees `K_old` WITH its private key (it must sign the
/// succession) and the in-memory `K_new`; only after it succeeds do
/// the on-disk keys change (archive + overwrite, like `rotate`).
#[test]
fn rotate_with_succession_signs_before_destroying_old_key() {
    let dir = tmp_dir();
    let old = generate("alice").unwrap();
    save(&old, dir.path()).unwrap();
    let old_pub = old.public.to_bytes();

    let seen: std::cell::RefCell<Option<([u8; 32], [u8; 32], bool)>> =
        std::cell::RefCell::new(None);
    let outcome = rotate_with_succession("alice", dir.path(), |k_old, k_new| {
        // At closure time the DISK still holds the old keypair —
        // nothing has been archived or overwritten yet.
        let on_disk = load("alice", dir.path()).unwrap();
        assert_eq!(on_disk.public.to_bytes(), k_old.public.to_bytes());
        seen.replace(Some((
            k_old.public.to_bytes(),
            k_new.public.to_bytes(),
            k_old.can_sign(),
        )));
        Ok(())
    })
    .expect("rotate_with_succession");

    let (seen_old, seen_new, old_could_sign) = seen.into_inner().expect("closure ran");
    assert_eq!(seen_old, old_pub, "closure must see the retiring key");
    assert!(old_could_sign, "closure must be able to sign with K_old");

    // After: the active key IS the successor the closure saw.
    let active = load("alice", dir.path()).unwrap();
    assert_eq!(active.public.to_bytes(), seen_new);
    assert_ne!(active.public.to_bytes(), old_pub);
    assert!(outcome.archived_pub.exists(), "prior .pub archived");
    assert_eq!(
        fs::read(&outcome.archived_pub).unwrap().as_slice(),
        old_pub.as_slice(),
        "archived bytes must be the prior public key"
    );
}

/// A failed sign/persist leaves the on-disk identity UNTOUCHED —
/// the rotation simply did not happen (no archive, no overwrite).
#[test]
fn rotate_with_succession_persist_failure_leaves_keys_untouched() {
    let dir = tmp_dir();
    let old = generate("alice").unwrap();
    save(&old, dir.path()).unwrap();
    let old_pub = old.public.to_bytes();

    let err = rotate_with_succession("alice", dir.path(), |_k_old, _k_new| {
        anyhow::bail!("db is down")
    })
    .expect_err("closure failure must propagate");
    assert!(err.to_string().contains("db is down"), "got: {err}");

    // Disk unchanged: same key, no archived sibling.
    let active = load("alice", dir.path()).unwrap();
    assert_eq!(active.public.to_bytes(), old_pub, "old key must survive");
    let archived = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("alice.pub."))
        });
    assert!(!archived, "no archive sibling on a failed succession");
}

#[test]
fn rotate_with_succession_refuses_missing_and_public_only_keys() {
    let dir = tmp_dir();
    // No key at all.
    let err = rotate_with_succession("ghost", dir.path(), |_, _| Ok(()))
        .expect_err("must refuse with no existing key");
    assert!(!err.to_string().is_empty());
    // Public-only handle cannot sign the handoff — that is a
    // key-LOSS event, out of scope this train (recovery = v1.0).
    let kp = generate("alice").unwrap();
    save_public_only(&kp, dir.path()).unwrap();
    let err = rotate_with_succession("alice", dir.path(), |_, _| Ok(()))
        .expect_err("public-only key must refuse");
    assert!(
        err.to_string().contains("public-only"),
        "unexpected error: {err}"
    );
}

// #1514 — a SPIFFE-style slashed agent_id nests the key files under
// sub-directories of `dir`. `save` must create those parents (not just
// `dir`) or the write ENOENTs; `load` must then round-trip the nested
// files. Regression pin for the save/load asymmetry.
#[test]
fn round_trip_save_then_load_slashed_agent_id() {
    let dir = tmp_dir();
    let agent_id = "hive-1461/nyc3/hive-peer-nyc3-01";
    let kp = generate(agent_id).expect("generate slashed id");
    save(&kp, dir.path()).expect("save slashed id must create nested parents");

    // The files really do live nested under dir.
    let pub_path = dir.path().join(format!("{agent_id}.pub"));
    let priv_path = dir.path().join(format!("{agent_id}.priv"));
    assert!(pub_path.exists(), "nested .pub must exist at {pub_path:?}");
    assert!(
        priv_path.exists(),
        "nested .priv must exist at {priv_path:?}"
    );

    let loaded = load(agent_id, dir.path()).expect("load slashed id");
    assert_eq!(loaded.agent_id, agent_id);
    assert_eq!(loaded.public.to_bytes(), kp.public.to_bytes());
    assert!(loaded.can_sign(), "private key should round-trip");

    // Modes survive the nested write on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pub_mode = fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777;
        let priv_mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(pub_mode, 0o644, "nested public key must be 0644");
        assert_eq!(priv_mode, 0o600, "nested private key must be 0600");
    }
}

// #1514 — `save_public_only` must also create nested parents for a
// slashed agent_id (the allowlist-import path).
#[test]
fn save_public_only_slashed_agent_id_creates_nested_parent() {
    let dir = tmp_dir();
    let agent_id = "hive-1461/sfo2/hive-peer-sfo2-01";
    let kp = generate(agent_id).expect("generate");
    save_public_only(&kp, dir.path()).expect("save_public_only nested");

    let pub_path = dir.path().join(format!("{agent_id}.pub"));
    assert!(pub_path.exists(), "nested .pub must exist at {pub_path:?}");
    let loaded = load(agent_id, dir.path()).expect("load");
    assert!(!loaded.can_sign(), "public-only save must yield no private");
    assert_eq!(loaded.public.to_bytes(), kp.public.to_bytes());
}

#[test]
fn load_without_private_yields_public_only() {
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).expect("save");
    // Drop the private file.
    let priv_path = dir.path().join("alice.priv");
    fs::remove_file(&priv_path).expect("rm priv");
    let loaded = load("alice", dir.path()).expect("load");
    assert!(!loaded.can_sign(), "missing .priv must yield None private");
    assert_eq!(loaded.public.to_bytes(), kp.public.to_bytes());
}

#[cfg(unix)]
#[test]
fn save_writes_unix_mode_0600_and_0644() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).expect("save");

    let pub_meta = fs::metadata(dir.path().join("alice.pub")).unwrap();
    let priv_meta = fs::metadata(dir.path().join("alice.priv")).unwrap();

    // Mask off the file-type bits; we only care about the perm bits.
    let pub_mode = pub_meta.permissions().mode() & 0o777;
    let priv_mode = priv_meta.permissions().mode() & 0o777;
    assert_eq!(
        priv_mode, 0o600,
        "private key must be 0600, got {priv_mode:o}"
    );
    assert_eq!(pub_mode, 0o644, "public key must be 0644, got {pub_mode:o}");
}

#[test]
fn list_enumerates_saved_keypairs() {
    let dir = tmp_dir();
    let alice = generate("alice").unwrap();
    let bob = generate("bob").unwrap();
    save(&alice, dir.path()).unwrap();
    save(&bob, dir.path()).unwrap();

    let listed = list(dir.path()).expect("list");
    assert_eq!(listed.len(), 2);
    // Sorted by agent_id.
    assert_eq!(listed[0].agent_id, "alice");
    assert_eq!(listed[1].agent_id, "bob");
    // No private keys in list output.
    for kp in &listed {
        assert!(!kp.can_sign(), "list must not load private keys");
    }
    // Public bytes match.
    assert_eq!(listed[0].public.to_bytes(), alice.public.to_bytes());
    assert_eq!(listed[1].public.to_bytes(), bob.public.to_bytes());
}

#[test]
fn list_on_missing_dir_returns_empty() {
    let dir = tmp_dir();
    let nonexistent = dir.path().join("does-not-exist");
    let listed = list(&nonexistent).expect("list");
    assert!(listed.is_empty());
}

#[test]
fn list_skips_unrelated_files() {
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).unwrap();
    // Drop noise that should be skipped.
    fs::write(dir.path().join("README.txt"), b"ignore me").unwrap();
    fs::write(dir.path().join("not-a-key.pub"), b"too short").unwrap();

    let listed = list(dir.path()).expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].agent_id, "alice");
}

#[test]
fn load_rejects_truncated_public_key() {
    let dir = tmp_dir();
    fs::write(dir.path().join("alice.pub"), b"short").unwrap();
    let err = load("alice", dir.path()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("expected 32"), "got: {msg}");
}

#[test]
fn load_rejects_priv_pub_mismatch() {
    let dir = tmp_dir();
    let alice = generate("alice").unwrap();
    let bob = generate("alice").unwrap();
    save(&alice, dir.path()).unwrap();
    // Overwrite .priv with a different keypair's private bytes.
    fs::remove_file(dir.path().join("alice.priv")).unwrap();
    // Use save_public_only path effectively: write a .priv that
    // doesn't match alice's .pub.
    let bob_priv = bob.private.as_ref().unwrap().to_bytes();
    write_with_mode(&dir.path().join("alice.priv"), &bob_priv, 0o600).unwrap();
    let err = load("alice", dir.path()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("does not match"), "got: {msg}");
}

#[test]
fn export_pub_round_trips_through_base64() {
    let kp = generate("alice").unwrap();
    let b64 = kp.public_base64();
    let decoded = decode_public_base64(&b64).expect("decode");
    assert_eq!(decoded.to_bytes(), kp.public.to_bytes());
}

#[test]
fn decode_public_base64_accepts_padded_form() {
    let kp = generate("alice").unwrap();
    let padded = base64::engine::general_purpose::STANDARD.encode(kp.public.to_bytes());
    let decoded = decode_public_base64(&padded).expect("decode padded");
    assert_eq!(decoded.to_bytes(), kp.public.to_bytes());
    assert_eq!(
        canonical_public_base64(&padded).expect("canonicalize padded"),
        kp.public_base64()
    );
    assert!(
        canonical_history_contains(&kp.public_base64(), [&padded]).is_err(),
        "accepted wire aliases must never survive in persisted history"
    );
}

#[test]
fn url_safe_no_pad_32_byte_tail_set_is_exhaustive() {
    use std::collections::BTreeSet;

    let expected: BTreeSet<char> = "AEIMQUYcgkosw048".chars().collect();
    let mut observed = BTreeSet::new();
    for counter in 0_u32..10_000 {
        let mut seed = [0_u8; SECRET_KEY_LEN];
        seed[..4].copy_from_slice(&counter.to_le_bytes());
        let signing = SigningKey::from_bytes(&seed);
        let encoded = encode_public_base64(&signing.verifying_key());
        let tail = encoded.chars().last().expect("43-character encoding");
        assert!(expected.contains(&tail), "unexpected canonical tail {tail}");
        let decoded = URL_SAFE_NO_PAD.decode(&encoded).expect("base64 round trip");
        assert_eq!(URL_SAFE_NO_PAD.encode(decoded), encoded);
        observed.insert(tail);
        if observed == expected {
            break;
        }
    }
    assert_eq!(
        observed, expected,
        "all 16 canonical tail sextets are reachable"
    );
}

#[test]
fn read_raw_key_file_validates_length() {
    let dir = tmp_dir();
    let p = dir.path().join("short.bin");
    fs::write(&p, b"short").unwrap();
    let err = read_raw_key_file(&p).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("expected 32"), "got: {msg}");
}

#[test]
fn save_refuses_public_only_keypair() {
    let dir = tmp_dir();
    let kp = AgentKeypair {
        agent_id: "alice".to_string(),
        public: generate("alice").unwrap().public,
        private: None,
    };
    let err = save(&kp, dir.path()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("no private key to save"), "got: {msg}");
}

#[test]
fn save_public_only_writes_pub_only() {
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    let pub_only = AgentKeypair {
        agent_id: "alice".to_string(),
        public: kp.public,
        private: None,
    };
    save_public_only(&pub_only, dir.path()).expect("save_public_only");
    assert!(dir.path().join("alice.pub").exists());
    assert!(!dir.path().join("alice.priv").exists());
    let loaded = load("alice", dir.path()).expect("load");
    assert!(!loaded.can_sign());
}

#[test]
fn not_durable_key_messages_and_canonical_history_cover_branches() {
    let mut report = NotDurableReport::new();
    report.note(Durability::NotDurable(NotDurable::new(
        "public key",
        Path::new("k.pub"),
        Path::new("."),
        io::Error::other("sync err"),
    )));
    let warn = not_durable_key_warning(&report);
    let refusal = not_durable_key_refusal(&report);
    assert!(warn.contains("k.pub") && warn.contains("#10214"));
    assert!(refusal.contains("k.pub") && refusal.contains("#10214"));
    assert!(public_only_refusal(&EnsureOutcome::SkippedDisabled, true).is_none());
    let po = EnsureOutcome::PublicOnlyDegraded {
        pub_path: PathBuf::from("d.pub"),
        priv_path: PathBuf::from("d.priv"),
    };
    assert!(public_only_refusal(&po, false).is_none());
    assert!(public_only_refusal(&po, true).is_some_and(|s| s.contains("d.pub")));
    let kp = generate("hist").unwrap();
    let b64 = kp.public_base64();
    assert!(canonical_history_contains(&b64, [&b64]).unwrap());
    assert!(
        !canonical_history_contains(&generate("other").unwrap().public_base64(), [&b64]).unwrap()
    );
    assert!(decode_public_base64("YWJj").is_err());
}

#[test]
fn fs_ops_helpers_cover_paths_annotations_archive_and_chain_checks() {
    use super::fs_ops::{
        archive_public_key_at, archive_public_key_idempotent_at, enforce_key_path_chain_secure,
        find_existing_archived_public_key_at, key_file_dir, key_material_present,
        writing_public_key_context,
    };

    assert_eq!(
        key_file_dir(Path::new("daemon.pub")).unwrap(),
        PathBuf::from(".")
    );
    assert_eq!(
        key_file_dir(Path::new("/var/keys/daemon.pub")).unwrap(),
        PathBuf::from("/var/keys")
    );
    assert!(key_file_dir(Path::new("/")).is_err());

    let ctx = writing_public_key_context(Path::new("/nonexistent/a.pub"));
    assert!(ctx.contains("a.pub"));

    #[cfg(unix)]
    {
        use super::fs_ops::annotate_staging_error;
        let other = annotate_staging_error(
            &io::Error::new(io::ErrorKind::NotFound, "missing"),
            Path::new("d"),
            Path::new("d/k"),
        );
        assert_eq!(other.kind(), io::ErrorKind::NotFound);
        let perm = annotate_staging_error(
            &io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
            Path::new("d"),
            Path::new("d/k"),
        );
        assert_eq!(perm.kind(), io::ErrorKind::PermissionDenied);
        assert!(perm.to_string().contains("lsattr"));
    }

    let dir = tmp_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert!(!key_material_present("missing-agent", dir.path()));
    let kp = generate("km-agent").unwrap();
    save(&kp, dir.path()).unwrap();
    assert!(key_material_present("km-agent", dir.path()));

    // Archive idempotency: absent -> create -> match -> mismatch -> read error on dir.
    let bytes = kp.public.to_bytes();
    assert!(
        find_existing_archived_public_key_at(dir.path(), "arc", &bytes, 1_700_000_000)
            .unwrap()
            .is_none()
    );
    let created =
        archive_public_key_idempotent_at(dir.path(), "arc", &bytes, 1_700_000_000).unwrap();
    let again = archive_public_key_idempotent_at(dir.path(), "arc", &bytes, 1_700_000_000).unwrap();
    assert_eq!(created, again);
    let other_bytes = generate("arc-other").unwrap().public.to_bytes();
    assert!(
        find_existing_archived_public_key_at(dir.path(), "arc", &other_bytes, 1_700_000_000)
            .unwrap()
            .is_none()
    );
    let created2 =
        archive_public_key_idempotent_at(dir.path(), "arc", &other_bytes, 1_700_000_000).unwrap();
    assert_ne!(created, created2);

    // Non-NotFound read error & non-AlreadyExists archive error.
    let dir_blocker = dir.path().join(format!("blk{PUB_SUFFIX}.42"));
    fs::create_dir(&dir_blocker).unwrap();
    assert!(find_existing_archived_public_key_at(dir.path(), "blk", &bytes, 42).is_err());
    // File where directory should be hits ensure_parent error; overly long name hits non-AlreadyExists.
    let file_blocker = dir.path().join("not-a-dir");
    fs::write(&file_blocker, b"x").unwrap();
    assert!(archive_public_key_at(&file_blocker, "blk", &bytes, 42).is_err());
    let too_long = "a".repeat(300);
    assert!(archive_public_key_at(dir.path(), &too_long, &bytes, 42).is_err());

    // enforce_key_path_chain_secure when file is outside base.
    let other_dir = tmp_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(other_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    enforce_key_path_chain_secure(dir.path(), &other_dir.path().join("x.pub")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let open_dir = tmp_dir();
        fs::set_permissions(open_dir.path(), fs::Permissions::from_mode(0o775)).unwrap();
        let err = enforce_key_path_chain_secure(open_dir.path(), &open_dir.path().join("x.pub"))
            .unwrap_err();
        assert!(format!("{err:#}").contains("group- or world-writable"));
    }
}

#[test]
fn cov_m_repair_pub_degraded_and_load_ok() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "identity::keypair::a_tests::cov_m_repair_pub_degraded_and_load_ok",
    ) {
        return;
    }
    let (subscriber, _sink) = crate::test_support::error_debug_capture();
    tracing::subscriber::with_default(subscriber, || {
        let dir = tmp_dir();
        let _ = ensure_keypair_reported("rep", dir.path(), false).unwrap();
        fs::remove_file(dir.path().join(format!("rep{PUB_SUFFIX}"))).unwrap();
        let (rep, _) = ensure_keypair_reported("rep", dir.path(), false).unwrap();
        assert!(matches!(
            rep,
            EnsureOutcome::RepairedPublicFromPrivate { .. }
        ));
        fs::remove_file(dir.path().join(format!("rep{PRIV_SUFFIX}"))).unwrap();
        let (deg, _) = ensure_keypair_reported("rep", dir.path(), false).unwrap();
        assert!(matches!(deg, EnsureOutcome::PublicOnlyDegraded { .. }));
        assert!(ensure_keypair_reported("dis", dir.path(), true).is_ok());
        assert!(
            ensure_and_load_label_keypair_in(Err(anyhow::anyhow!("no dir")), "x", false)
                .unwrap()
                .0
                .is_none()
        );
        assert!(
            ensure_and_load_label_keypair_in(Ok(dir.path().to_path_buf()), "rep", false)
                .unwrap()
                .0
                .is_none()
        );
        assert!(
            ensure_and_load_label_keypair_in(Ok(dir.path().to_path_buf()), "lbl", false)
                .unwrap()
                .0
                .is_some()
        );
        assert!(
            ensure_and_load_daemon_keypair_at(dir.path(), false)
                .unwrap()
                .0
                .is_some()
        );
        let pub_only = tmp_dir();
        let _ = ensure_keypair_reported(DAEMON_KEYPAIR_LABEL, pub_only.path(), false).unwrap();
        fs::remove_file(
            pub_only
                .path()
                .join(format!("{DAEMON_KEYPAIR_LABEL}{PRIV_SUFFIX}")),
        )
        .unwrap();
        assert!(
            ensure_and_load_daemon_keypair_at(pub_only.path(), false)
                .unwrap()
                .0
                .is_none()
        );
        assert!(ensure_and_load_daemon_keypair_at(pub_only.path(), true).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let ro = tmp_dir();
            let _ = ensure_keypair_reported("ro", ro.path(), false).unwrap();
            fs::remove_file(ro.path().join(format!("ro{PUB_SUFFIX}"))).unwrap();
            fs::set_permissions(ro.path(), fs::Permissions::from_mode(0o500)).unwrap();
            let res = ensure_keypair_reported("ro", ro.path(), false);
            fs::set_permissions(ro.path(), fs::Permissions::from_mode(0o700)).unwrap();
            assert!(res.is_err());
        }
    });
}
