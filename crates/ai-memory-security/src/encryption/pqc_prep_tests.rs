// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` (`PQC-P1-4`) — unit tests for reserved envelope versions `0x06`/`0x07`,
//! version-gated `ScopeKeyRecord` deserialization without `deny_unknown_fields`,
//! and `rotate_recovery_key` (`keys rotate-recovery`) escrow re-wrap.

use x25519_dalek::{PublicKey, StaticSecret};

use super::escrow::{
    RotateRecoveryTarget, load_recovery_pubkey, mint_recovery_keypair, recover_private_from_escrow,
    rotate_recovery_key, write_escrow,
};
use super::scope::store::{
    AuditAction, FileScopeKeyStore, ReaderKek, SCOPE_KEY_RECORD_FORMAT, ScopeKeyStore as _,
    ScopeKeyStoreError, scope_key_store_error,
};
use super::{
    Envelope, HYBRID_RECORD_ENVELOPE_VERSION, HYBRID_SCOPE_ENVELOPE_VERSION,
    RESERVED_PQC_ENVELOPE_VERSIONS, RecordBinding, ReservedEnvelopeVersionError,
    get_or_create_keypair_in, is_reserved_pqc_envelope_version, open_content, open_content_bound,
    reserved_envelope_version_error, x25519_key_paths,
};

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
fn reserved_pqc_envelope_versions_0x06_0x07_fail_closed_typed_pqc_p1_4() {
    assert_eq!(HYBRID_RECORD_ENVELOPE_VERSION, 0x06);
    assert_eq!(super::ENVELOPE_V3_VERSION, 0x06);
    assert_eq!(HYBRID_SCOPE_ENVELOPE_VERSION, 0x07);
    assert_eq!(RESERVED_PQC_ENVELOPE_VERSIONS, [0x07]);
    assert!(!is_reserved_pqc_envelope_version(0x06));
    assert!(is_reserved_pqc_envelope_version(0x07));
    assert!(!is_reserved_pqc_envelope_version(0x05));
    assert!(!is_reserved_pqc_envelope_version(0x08));

    // 0x06 is now live Envelope v3: unbound `open_content` requires AAD binding
    // (`EnvelopeV3Error::BindingRequired`), and legacy `Envelope::from_bytes`
    // rejects non-0x02 versions fail-closed.
    let mut v3_buf = vec![super::ENVELOPE_V3_VERSION];
    v3_buf.extend_from_slice(&[0xABu8; 80]);
    let v3_open_err =
        open_content(&v3_buf, "ai:alice").expect_err("unbound open_content must refuse 0x06");
    assert_eq!(
        super::envelope_v3_error(&v3_open_err),
        Some(&super::EnvelopeV3Error::BindingRequired)
    );
    assert!(
        Envelope::from_bytes(&v3_buf).is_err(),
        "legacy 0x02 Envelope::from_bytes must refuse 0x06"
    );

    // 0x07 remains reserved for future PQC scope envelopes and fails closed typed.
    for version in RESERVED_PQC_ENVELOPE_VERSIONS {
        let mut buf = vec![version];
        buf.extend_from_slice(&[0xABu8; 80]);

        let env_err = Envelope::from_bytes(&buf).expect_err("Envelope::from_bytes must refuse");
        assert_eq!(
            reserved_envelope_version_error(&env_err),
            Some(&ReservedEnvelopeVersionError { version })
        );
        assert!(format!("{env_err:#}").contains("unknown envelope version"));
        assert!(format!("{env_err:#}").contains("hybrid PQC"));

        let open_err = open_content(&buf, "ai:alice").expect_err("open_content must refuse");
        assert_eq!(
            reserved_envelope_version_error(&open_err),
            Some(&ReservedEnvelopeVersionError { version })
        );

        let bound_err = open_content_bound(&buf, "ai:alice", RecordBinding::new("m1", "ns"))
            .expect_err("open_content_bound must refuse");
        assert_eq!(
            reserved_envelope_version_error(&bound_err),
            Some(&ReservedEnvelopeVersionError { version })
        );
    }
}

#[test]
fn scope_key_record_version_gated_allows_additive_v1_fields_and_refuses_v2_pqc_p1_4() {
    let dir = private_0700_tempdir();
    let rec_priv = dir.path().join("offnode-recovery.priv");
    let _rec_pub = mint_recovery_keypair(dir.path(), &rec_priv).expect("mint recovery");
    let reader_kp = get_or_create_keypair_in("ai:reader-v1", dir.path()).expect("reader kp");
    let store = FileScopeKeyStore::open(dir.path().to_path_buf(), "ai:reader-v1").expect("open");
    let minted = store
        .mint("team/pqc", &[ReaderKek::from_keypair(&reader_kp)])
        .expect("mint")
        .record()
        .clone();
    let record_path = store.record_path("team/pqc", 1);

    // 1. Inject forward-compatible additive PQC fields on format: 1 record + stanzas.
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record_path).expect("read record"))
            .expect("parse record json");
    json["kem_suite"] = serde_json::json!("x25519-mlkem768");
    json["recipients"][0]["pq_wrapped"] = serde_json::json!("future-stanza");
    json["escrow"]["pq_wrapped"] = serde_json::json!("future-escrow");
    std::fs::write(
        &record_path,
        serde_json::to_vec_pretty(&json).expect("serialize"),
    )
    .expect("write augmented format-1 record");

    let reopened = FileScopeKeyStore::open(dir.path().to_path_buf(), "ai:reader-v1")
        .expect("reopen with additive v1 fields");
    let loaded = reopened
        .load_epoch("team/pqc", 1)
        .expect("format-1 record with additive fields must load")
        .expect("epoch 1 exists");
    assert_eq!(loaded.format, SCOPE_KEY_RECORD_FORMAT);
    assert_eq!(loaded.key_id, minted.key_id);
    let _unwrapped = loaded
        .unwrap_for(&reader_kp)
        .expect("classical stanza still unwraps cleanly");

    // 2. Bump format -> 2 (reserved hybrid PQC format) with extra fields:
    //    must fail closed with exact version-gated refusal (never "unknown field").
    json["format"] = serde_json::json!(2);
    std::fs::write(
        &record_path,
        serde_json::to_vec_pretty(&json).expect("serialize v2"),
    )
    .expect("write format-2 record");
    let reopened_v2 = FileScopeKeyStore::open(dir.path().to_path_buf(), "ai:reader-v1")
        .expect("open keeps corrupt slot");
    let err = reopened_v2
        .load_epoch("team/pqc", 1)
        .expect_err("format 2 must fail closed");
    let store_err = scope_key_store_error(&err).expect("typed ScopeKeyStoreError");
    assert!(
        matches!(store_err, ScopeKeyStoreError::RecordCorrupt { detail, .. }
            if detail.contains("unsupported record format 2") && detail.contains("hybrid PQC")),
        "expected version-gated hybrid PQC refusal, got: {store_err:?}"
    );
}

#[test]
fn rotate_recovery_key_rewraps_agent_and_scope_escrows_and_fails_closed_pqc_p1_4() {
    let dir = private_0700_tempdir();
    let offnode = private_0700_tempdir();
    let old_rec_priv = offnode.path().join("recovery-v1.priv");
    let new_rec_priv = offnode.path().join("recovery-v2.priv");
    let old_pub = mint_recovery_keypair(dir.path(), &old_rec_priv).expect("mint old recovery");

    // Enroll two agent keypairs (one flat, one slashed) + escrows.
    let kp_alice = get_or_create_keypair_in("ai:alice", dir.path()).expect("alice kp");
    let kp_slash = get_or_create_keypair_in("team/bob", dir.path()).expect("bob kp");
    let _ = write_escrow(&kp_alice, dir.path(), &old_pub).expect("escrow alice");
    let _ = write_escrow(&kp_slash, dir.path(), &old_pub).expect("escrow bob");

    // Mint + supersede a scope-key namespace (2 epochs) so both epochs are escrowed.
    let store = FileScopeKeyStore::open(dir.path().to_path_buf(), "ai:alice").expect("open store");
    let _ep1 = store
        .mint("org/secret", &[ReaderKek::from_keypair(&kp_alice)])
        .expect("mint ep1");
    let _ep2 = store
        .supersede("org/secret", &[ReaderKek::from_keypair(&kp_alice)])
        .expect("supersede ep2");

    // Wrong old recovery key MUST fail closed before writing anything.
    let wrong_priv = offnode.path().join("wrong.priv");
    {
        let wrong_secret = StaticSecret::random_from_rng(rand_core::OsRng);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        use std::io::Write as _;
        opts.open(&wrong_priv)
            .expect("open wrong")
            .write_all(&wrong_secret.to_bytes())
            .expect("write wrong");
    }
    let err = rotate_recovery_key(
        dir.path(),
        &wrong_priv,
        &RotateRecoveryTarget::MintTo(new_rec_priv.clone()),
        "ai:alice",
        false,
    )
    .expect_err("wrong old recovery key must fail closed");
    assert!(format!("{err:#}").contains("does not match enrolled"));
    assert!(
        !new_rec_priv.exists(),
        "failed rotation must not write new private key"
    );

    // Dry-run validates all escrows and writes ZERO files.
    let dry = rotate_recovery_key(
        dir.path(),
        &old_rec_priv,
        &RotateRecoveryTarget::MintTo(new_rec_priv.clone()),
        "ai:alice",
        true,
    )
    .expect("dry-run rotate");
    assert!(dry.dry_run);
    assert_eq!(dry.rewrapped_agents.len(), 2);
    assert_eq!(dry.rewrapped_scope_records.len(), 2);
    assert!(!new_rec_priv.exists());

    // Real rotation re-wraps both agent escrows + both scope-key epochs + archives old pub.
    let report = rotate_recovery_key(
        dir.path(),
        &old_rec_priv,
        &RotateRecoveryTarget::MintTo(new_rec_priv.clone()),
        "ai:alice",
        false,
    )
    .expect("rotate recovery key");
    assert!(!report.dry_run);
    assert_eq!(report.rewrapped_agents.len(), 2);
    assert_eq!(report.rewrapped_scope_records.len(), 2);
    assert!(
        report
            .archived_old_pub_path
            .as_ref()
            .is_some_and(|p| p.is_file()),
        "retired recovery.x25519.pub must be archived"
    );
    assert!(new_rec_priv.is_file());

    let old_secret = super::escrow::load_recovery_secret(&old_rec_priv).expect("load old");
    let new_secret = super::escrow::load_recovery_secret(&new_rec_priv).expect("load new");
    let enrolled_now = load_recovery_pubkey(dir.path())
        .expect("read enrolled")
        .expect("present");
    assert_eq!(
        enrolled_now.as_bytes(),
        PublicKey::from(&new_secret).as_bytes()
    );

    // Delete alice's live priv key and prove ONLY the new recovery key recovers it.
    let (_, alice_priv_path) = x25519_key_paths("ai:alice", dir.path());
    std::fs::remove_file(&alice_priv_path).expect("simulate lost priv");
    assert!(
        recover_private_from_escrow("ai:alice", dir.path(), &old_secret).is_err(),
        "retired recovery key must no longer unwrap rotated escrow"
    );
    let recovered = recover_private_from_escrow("ai:alice", dir.path(), &new_secret)
        .expect("new recovery key unwraps rotated escrow");
    assert_eq!(recovered.agent_id, "ai:alice");

    // Scope-key store reopens cleanly, audit log contains RotateRecovery, both epochs
    // recover ONLY under new_secret, and subsequent supersede succeeds cleanly!
    let reopened =
        FileScopeKeyStore::open(dir.path().to_path_buf(), "ai:alice").expect("reopen scope store");
    let audit = reopened.audit_log("org/secret").expect("audit log");
    assert!(
        audit
            .iter()
            .any(|e| e.action == AuditAction::RotateRecovery),
        "audit log must record RotateRecovery"
    );
    for epoch in [1u32, 2u32] {
        let rec = reopened
            .load_epoch("org/secret", epoch)
            .expect("load epoch")
            .expect("epoch present");
        assert!(rec.recover_with(&old_secret).is_err());
        let _k = rec
            .recover_with(&new_secret)
            .expect("new recovery key unwraps scope record");
    }
    let ep3 = reopened
        .supersede("org/secret", &[ReaderKek::from_keypair(&kp_alice)])
        .expect("supersede must work seamlessly after rotate-recovery");
    assert_eq!(ep3.epoch, 3);
}

#[cfg(unix)]
#[test]
fn rotate_recovery_dry_run_is_strictly_readonly_and_refuses_dangling_symlink_b2() {
    use crate::encryption::scope::store::SCOPE_KEY_SUBDIR;
    use std::collections::BTreeSet;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn list_tree(root: &std::path::Path) -> BTreeSet<std::path::PathBuf> {
        let mut out = BTreeSet::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read_dir") {
                let entry = entry.expect("dir entry");
                let path = entry.path();
                let rel = path.strip_prefix(root).expect("strip").to_path_buf();
                out.insert(rel);
                if entry.file_type().expect("ft").is_dir() {
                    stack.push(path);
                }
            }
        }
        out
    }

    let dir = private_0700_tempdir();
    let offnode = private_0700_tempdir();
    let old_priv = offnode.path().join("old.priv");
    let new_priv = offnode.path().join("new.priv");
    let old_pub = mint_recovery_keypair(dir.path(), &old_priv).expect("mint");
    let kp = get_or_create_keypair_in("ai:dry", dir.path()).expect("gen");
    let _ = write_escrow(&kp, dir.path(), &old_pub).expect("escrow");

    let store = FileScopeKeyStore::open(dir.path().to_path_buf(), "ai:dry").expect("open");
    let _ = store
        .mint("org/ro", &[ReaderKek::from_keypair(&kp)])
        .expect("mint");
    drop(store);

    // Remove scope-keys/.lock and make scope-keys/ 0o500 read-only so any write
    // or `.lock` recreation would either create a file or fail with EACCES.
    let scope_dir = dir.path().join(SCOPE_KEY_SUBDIR);
    let lock_file = scope_dir.join(".lock");
    if lock_file.exists() {
        std::fs::remove_file(&lock_file).expect("remove lock");
    }
    let before = list_tree(dir.path());
    std::fs::set_permissions(&scope_dir, std::fs::Permissions::from_mode(0o500))
        .expect("chmod 0500 scope-keys");

    let dry_res = rotate_recovery_key(
        dir.path(),
        &old_priv,
        &RotateRecoveryTarget::MintTo(new_priv.clone()),
        "ai:dry",
        true,
    );
    // Always restore 0o700 so TempDir cleanup succeeds even if an assertion fails.
    std::fs::set_permissions(&scope_dir, std::fs::Permissions::from_mode(0o700))
        .expect("restore 0700 scope-keys");

    let dry =
        dry_res.expect("dry-run must succeed on read-only scope-keys/ without creating .lock");
    assert!(dry.dry_run);
    assert_eq!(dry.rewrapped_agents, vec!["ai:dry".to_string()]);
    assert_eq!(dry.rewrapped_scope_records, vec![("org/ro".to_string(), 1)]);
    assert!(
        std::fs::symlink_metadata(&lock_file).is_err(),
        "dry-run must NEVER create scope-keys/.lock"
    );
    assert_eq!(
        list_tree(dir.path()),
        before,
        "dry-run must leave key_dir tree byte-for-byte unchanged"
    );

    // Dangling symlink at --new-recovery-key-out MUST be rejected during --dry-run.
    let dangling = offnode.path().join("dangling.priv");
    symlink(offnode.path().join("nonexistent-target"), &dangling).expect("create dangling symlink");
    let err = rotate_recovery_key(
        dir.path(),
        &old_priv,
        &RotateRecoveryTarget::MintTo(dangling),
        "ai:dry",
        true,
    )
    .expect_err("dry-run must refuse dangling symlink output path");
    assert!(format!("{err:#}").contains("already exists"));
}

#[cfg(unix)]
#[test]
fn rotate_recovery_rejects_symlinks_fifos_and_preserves_archive_and_staged_cleanup_b3() {
    use std::ffi::CString;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn make_fifo(path: &std::path::Path) {
        let cpath = CString::new(path.to_str().expect("utf8 path")).expect("cstring");
        #[allow(unsafe_code)]
        // SAFETY: cpath is a valid NUL-terminated path passed to POSIX mkfifo.
        let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed for {}", path.display());
    }

    let dir = private_0700_tempdir();
    let offnode = private_0700_tempdir();
    let old_priv = offnode.path().join("old.priv");
    let new_priv = offnode.path().join("new.priv");
    let old_pub = mint_recovery_keypair(dir.path(), &old_priv).expect("mint");
    let kp = get_or_create_keypair_in("ai:real", dir.path()).expect("gen");
    let (real_escrow, _) = write_escrow(&kp, dir.path(), &old_pub).expect("escrow");

    // 1. FIFO as --old-recovery-key MUST fail closed immediately (no hang!).
    let old_fifo = offnode.path().join("old.fifo");
    make_fifo(&old_fifo);
    assert!(
        rotate_recovery_key(
            dir.path(),
            &old_fifo,
            &RotateRecoveryTarget::MintTo(new_priv.clone()),
            "ai:real",
            true,
        )
        .is_err(),
        "FIFO --old-recovery-key must fail closed without blocking"
    );

    // 2. Symlink as --old-recovery-key MUST fail closed (O_NOFOLLOW).
    let old_link = offnode.path().join("old.link");
    symlink(&old_priv, &old_link).expect("symlink old");
    assert!(
        rotate_recovery_key(
            dir.path(),
            &old_link,
            &RotateRecoveryTarget::MintTo(new_priv.clone()),
            "ai:real",
            true,
        )
        .is_err(),
        "symlink --old-recovery-key must fail closed"
    );

    // 3. FIFO as --new-recovery-pub MUST fail closed immediately.
    let pub_fifo = offnode.path().join("new.pub.fifo");
    make_fifo(&pub_fifo);
    assert!(
        rotate_recovery_key(
            dir.path(),
            &old_priv,
            &RotateRecoveryTarget::ExistingPubFile(pub_fifo),
            "ai:real",
            true,
        )
        .is_err(),
        "FIFO --new-recovery-pub must fail closed"
    );

    // 4. Symlink escrow file in key_dir MUST fail closed (not silently skipped).
    let sym_escrow = dir.path().join("ai:symlinked.x25519.escrow");
    symlink(&real_escrow, &sym_escrow).expect("symlink escrow");
    assert!(
        rotate_recovery_key(
            dir.path(),
            &old_priv,
            &RotateRecoveryTarget::MintTo(new_priv.clone()),
            "ai:real",
            true,
        )
        .is_err(),
        "symlink escrow file must fail closed"
    );
    std::fs::remove_file(&sym_escrow).expect("remove sym escrow");

    // 5. FIFO escrow file in key_dir MUST fail closed without hanging.
    let fifo_escrow = dir.path().join("ai:fifoed.x25519.escrow");
    make_fifo(&fifo_escrow);
    assert!(
        rotate_recovery_key(
            dir.path(),
            &old_priv,
            &RotateRecoveryTarget::MintTo(new_priv.clone()),
            "ai:real",
            true,
        )
        .is_err(),
        "FIFO escrow file must fail closed"
    );
    std::fs::remove_file(&fifo_escrow).expect("remove fifo escrow");

    // 6. Existing --new-recovery-key-out leaves ZERO staged files in offnode dir.
    let existing_out = offnode.path().join("already.priv");
    std::fs::write(&existing_out, b"keep-me").expect("seed existing");
    std::fs::set_permissions(&existing_out, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        rotate_recovery_key(
            dir.path(),
            &old_priv,
            &RotateRecoveryTarget::MintTo(existing_out.clone()),
            "ai:real",
            false,
        )
        .is_err(),
        "existing --new-recovery-key-out must fail closed"
    );
    assert_eq!(
        std::fs::read(&existing_out).expect("read existing"),
        b"keep-me",
        "existing destination must remain untouched"
    );
    for entry in std::fs::read_dir(offnode.path()).expect("read offnode") {
        let name = entry.expect("entry").file_name();
        assert!(
            !name.to_string_lossy().contains(".stage."),
            "zero leftover staged files on AlreadyExists: {name:?}"
        );
    }

    // 7. Archive collision handling: pre-occupy recovery.x25519.pub.<ts> around now
    //    and confirm archive picks a free `-suffix` without clobbering pre-existing files.
    let now_ts = chrono::Utc::now().timestamp();
    let mut pre_occupied = Vec::new();
    for delta in -1..=2 {
        let p = dir
            .path()
            .join(format!("recovery.x25519.pub.{}", now_ts + delta));
        std::fs::write(&p, b"do-not-overwrite").expect("seed archive collision");
        pre_occupied.push(p);
    }
    let report = rotate_recovery_key(
        dir.path(),
        &old_priv,
        &RotateRecoveryTarget::MintTo(new_priv),
        "ai:real",
        false,
    )
    .expect("rotation must pick collision-free archive suffix");
    let archived = report.archived_old_pub_path.expect("archived path");
    assert!(
        archived.to_string_lossy().contains("-1"),
        "archive must fall back to -1 suffix on collision, got {}",
        archived.display()
    );
    assert_eq!(
        std::fs::read(&archived).expect("read archived"),
        old_pub.as_bytes()
    );
    for p in &pre_occupied {
        assert_eq!(
            std::fs::read(p).expect("read pre-occupied"),
            b"do-not-overwrite",
            "pre-existing archive {} must never be overwritten",
            p.display()
        );
    }
}
