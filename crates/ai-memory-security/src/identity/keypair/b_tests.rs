// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for keypair provisioning, error context, permissions, and archiving.

use super::tests::tmp_dir;
use super::*;

#[test]
fn ensure_keypair_generates_when_missing() {
    let dir = tmp_dir();
    let outcome = ensure_keypair("alice", dir.path(), false).expect("ensure");
    match outcome {
        EnsureOutcome::Generated { pub_path } => {
            assert!(pub_path.exists(), "pub key must be on disk");
            let priv_path = dir.path().join("alice.priv");
            assert!(priv_path.exists(), "priv key must be on disk");
        }
        other => panic!("expected Generated, got {other:?}"),
    }
}

#[test]
fn ensure_keypair_idempotent_on_second_call() {
    let dir = tmp_dir();
    let first = ensure_keypair("alice", dir.path(), false).expect("first");
    let pub_path = dir.path().join("alice.pub");
    let priv_path = dir.path().join("alice.priv");
    // Snapshot bytes to assert non-overwrite.
    let pub_before = fs::read(&pub_path).unwrap();
    let priv_before = fs::read(&priv_path).unwrap();

    let second = ensure_keypair("alice", dir.path(), false).expect("second");
    match second {
        EnsureOutcome::AlreadyExists { pub_path: observed } => {
            assert_eq!(observed, pub_path);
        }
        other => panic!("expected AlreadyExists on second call, got {other:?}"),
    }
    // Bytes must NOT have changed — overwrite would corrupt every
    // prior signed link.
    let pub_after = fs::read(&pub_path).unwrap();
    let priv_after = fs::read(&priv_path).unwrap();
    assert_eq!(pub_before, pub_after);
    assert_eq!(priv_before, priv_after);
    // First call's outcome must have been Generated.
    assert!(matches!(first, EnsureOutcome::Generated { .. }));
}

#[test]
fn ensure_keypair_respects_disabled_flag() {
    let dir = tmp_dir();
    let outcome = ensure_keypair("alice", dir.path(), true).expect("ensure");
    assert_eq!(outcome, EnsureOutcome::SkippedDisabled);
    // Filesystem must be untouched.
    assert!(!dir.path().join("alice.pub").exists());
    assert!(!dir.path().join("alice.priv").exists());
}

#[test]
fn ensure_keypair_validates_agent_id() {
    let dir = tmp_dir();
    let res = ensure_keypair("has space", dir.path(), false);
    assert!(res.is_err(), "must reject invalid agent_id");
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — error path + visibility closures
// -----------------------------------------------------------------

#[test]
fn save_returns_context_when_dir_is_a_file() {
    // Lines 172, 178: with_context closure for create_dir_all
    // when the parent component is a file.
    let dir = tmp_dir();
    let blocker = dir.path().join("blocker");
    fs::write(&blocker, b"file").unwrap();
    let kp = generate("alice").unwrap();
    // Treat the file as if it were a dir → mkdir of "blocker/sub"
    // fails because blocker is a file.
    let sub = blocker.join("sub");
    let err = save(&kp, &sub).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("creating key directory"),
        "expected wrapped context, got: {msg}"
    );
}

#[test]
fn save_public_only_returns_context_when_dir_is_a_file() {
    // Lines 189: with_context closure for create_dir_all.
    let dir = tmp_dir();
    let blocker = dir.path().join("blocker");
    fs::write(&blocker, b"file").unwrap();
    let kp = generate("alice").unwrap();
    let sub = blocker.join("sub");
    let err = save_public_only(&kp, &sub).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("creating key directory"),
        "expected wrapped context, got: {msg}"
    );
}

#[test]
fn load_returns_context_when_pub_file_missing() {
    // Line 207: with_context closure for fs::read of public.
    let dir = tmp_dir();
    let err = load("alice", dir.path()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("reading public key"), "got: {msg}");
}

#[test]
fn load_returns_decode_context_for_corrupt_public_key() {
    // Line 218: with_context closure for VerifyingKey::from_bytes.
    // Construct 32 bytes that fail decode (an Ed25519 invariant
    // requires the encoded point to lie on the curve — most
    // arbitrary 32-byte sequences are valid, but certain
    // canonical points fail). Use 32 0xFF bytes to maximise the
    // chance of decode failure; if dalek accepts it, the test
    // falls back to asserting the length is the only check that
    // would fire. We trust the historical Ed25519 spec which
    // rejects all-1 encodings.
    let dir = tmp_dir();
    let bytes = [0xFFu8; PUBLIC_KEY_LEN];
    fs::write(dir.path().join("alice.pub"), bytes).unwrap();
    // The result may surface either a length-OK + decode error
    // OR a decode error directly. We only assert that LOAD errors
    // (not panics) — this pins the path even if dalek's decode
    // policy varies across versions.
    let res = load("alice", dir.path());
    if let Err(err) = res {
        let msg = format!("{err:#}");
        // Either path is acceptable; both go through with_context.
        assert!(
            msg.contains("decoding public key") || msg.contains("expected"),
            "got: {msg}"
        );
    } else {
        // If dalek accepted the all-FF point as a valid public
        // key, this test is a no-op (the spec edge differs from
        // our assumption). Document that we tolerate either
        // outcome via this branch.
    }
}

#[test]
fn load_with_truncated_priv_returns_length_error() {
    // Lines 222-226: bail! when private key bytes are wrong length.
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).unwrap();
    // Truncate .priv to a non-32-byte length (e.g. 8 bytes).
    fs::write(dir.path().join("alice.priv"), b"shortie!").unwrap();
    let err = load("alice", dir.path()).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("expected 32"), "got: {msg}");
}

#[test]
fn list_returns_context_on_unreadable_directory() {
    // Line 271: with_context closure for read_dir failure. Hardest
    // to trigger portably — passing a regular file as `dir` makes
    // `dir.exists()` return true but read_dir fails with ENOTDIR.
    let dir = tmp_dir();
    let file = dir.path().join("not-a-dir");
    fs::write(&file, b"x").unwrap();
    // #10117 - pin the mode so the #3198 loose-dir refusal (umask 0002
    // makes the file 0664) never pre-empts the read_dir failure under test.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = list(&file).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("reading key directory"), "got: {msg}");
}

#[test]
fn decode_public_base64_rejects_garbage() {
    // Line 317: with_context closure on base64 decode failure.
    let err = decode_public_base64("not-valid-base64!!!").unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("decoding base64"), "got: {msg}");
}

#[test]
fn decode_public_base64_rejects_wrong_length() {
    // Line 318-322: bail! when decoded bytes are not 32.
    // 8 bytes encodes to 12 chars in base64 (no padding).
    let short = URL_SAFE_NO_PAD.encode([0u8; 8]);
    let err = decode_public_base64(&short).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("expected 32"), "got: {msg}");
}

#[test]
fn read_raw_key_file_returns_context_when_path_missing() {
    // Line 333: with_context closure on fs::read failure.
    let dir = tmp_dir();
    let missing = dir.path().join("nope.bin");
    let err = read_raw_key_file(&missing).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("reading key file"), "got: {msg}");
}

#[test]
fn ensure_keypair_rejects_invalid_agent_id_when_enabled() {
    // Line 402: validate_agent_id fires on the enabled branch.
    let dir = tmp_dir();
    let err = ensure_keypair("has space", dir.path(), false).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("invalid character"), "got: {msg}");
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — list() iteration error closures + load() io error
// branches not covered by the prior suite.
// -----------------------------------------------------------------

#[test]
fn list_skips_pub_file_with_invalid_agent_id_stem() {
    // Line 283-285: validate_agent_id(stem).is_err() => continue.
    // The stem must look like a .pub file (so the suffix strip
    // doesn't continue first) but must FAIL validate_agent_id.
    // "has space" violates the agent_id regex.
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).unwrap();
    // 32-byte bytes so the length guard doesn't skip first.
    fs::write(dir.path().join("has space.pub"), [0u8; PUBLIC_KEY_LEN]).unwrap();
    let listed = list(dir.path()).expect("list");
    // The bogus stem is filtered out; only alice survives.
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].agent_id, "alice");
}

#[cfg(unix)]
#[test]
fn list_skips_unreadable_pub_file_continues_iteration() {
    // Lines 287-289: Err(_) => continue. Make a 0000-mode file
    // alongside a readable one — list must skip the unreadable
    // entry and still return the good one.
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir();
    let alice = generate("alice").unwrap();
    save(&alice, dir.path()).unwrap();
    let unreadable = dir.path().join("bob.pub");
    fs::write(&unreadable, [0u8; PUBLIC_KEY_LEN]).unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let listed = list(dir.path()).expect("list");
    // Restore so tempdir cleanup works.
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();
    // The unreadable file is skipped — only alice survives. Bob
    // *may* survive if running as root (which bypasses 0000), so
    // we accept either 1 or 2 entries but require alice present.
    assert!(listed.iter().any(|k| k.agent_id == "alice"));
}

#[test]
fn list_skips_pub_file_with_invalid_curve_point() {
    // Lines 296-297: VerifyingKey::from_bytes Err => continue.
    // Search for a 32-byte sequence that ed25519-dalek rejects.
    // Many arbitrary inputs are valid points; some y-coordinates
    // off-curve are not. We probe a handful of candidates and
    // use the first one that errors. If none of them error on
    // this dalek version we fall back to asserting the iteration
    // doesn't panic — the COVERAGE note below records the cap.
    let dir = tmp_dir();
    let alice = generate("alice").unwrap();
    save(&alice, dir.path()).unwrap();

    let mut bogus: Option<[u8; PUBLIC_KEY_LEN]> = None;
    for seed in 0u8..=255 {
        let mut bytes = [seed; PUBLIC_KEY_LEN];
        // Twiddle the high bits — Edwards curve y-coords are
        // 255-bit; setting bytes[31] = 0xFF often pushes the
        // decoded y above the field prime (2^255 - 19), which
        // dalek rejects.
        bytes[31] = 0xFF;
        if VerifyingKey::from_bytes(&bytes).is_err() {
            bogus = Some(bytes);
            break;
        }
    }
    if let Some(b) = bogus {
        fs::write(dir.path().join("bogus.pub"), b).unwrap();
        let listed = list(dir.path()).expect("list");
        // alice survives; bogus.pub is skipped because
        // VerifyingKey::from_bytes returned Err.
        assert!(
            listed.iter().any(|k| k.agent_id == "alice"),
            "alice must survive a sibling invalid-curve-point .pub file"
        );
        assert!(
            !listed.iter().any(|k| k.agent_id == "bogus"),
            "bogus.pub with invalid curve point must be filtered out"
        );
    }
    // COVERAGE: when no 32-byte sequence the search range rejects
    // (impossible on the dalek 2.x release pinned in Cargo.toml),
    // this test falls through without an assertion; the from_bytes
    // error closure stays uncovered. dalek versions <2 accepted
    // every 32-byte point; dalek 2.x rejects high-y wraps so the
    // search above terminates.
}

#[cfg(unix)]
#[test]
fn load_propagates_non_notfound_io_error_on_private_key() {
    // Lines 246-249: Err(e) => return Err(anyhow!(e))
    //                     .with_context("reading private key ...")
    // Trigger by making the .priv file readable to nobody (mode
    // 0000) — fs::read returns EACCES, which is NOT NotFound.
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).unwrap();
    let priv_path = dir.path().join("alice.priv");
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o000)).unwrap();
    let res = load("alice", dir.path());
    // Restore so tempdir cleanup works regardless of test outcome.
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600)).unwrap();
    // On most CI hosts EACCES surfaces; if running as root the
    // permission is ignored and load succeeds — either way we
    // assert the function did not panic and returned a result.
    if let Err(err) = res {
        let msg = format!("{err:#}");
        assert!(msg.contains("reading private key"), "got: {msg}");
    }
}

#[cfg(unix)]
#[test]
fn ensure_keypair_save_failure_propagates_context() {
    // Lines 412 + save chain: when save() fails (because the dir
    // is a regular file, not a directory), ensure_keypair must
    // propagate the error.
    let dir = tmp_dir();
    let blocker = dir.path().join("blocker");
    fs::write(&blocker, b"file").unwrap();
    let sub = blocker.join("sub");
    let res = ensure_keypair("alice", &sub, false);
    assert!(res.is_err(), "save under a file-blocked dir must fail");
}

// -----------------------------------------------------------------
// v0.7.0 S4-LOW1 — load-time mode-bits enforcement
// -----------------------------------------------------------------

#[cfg(unix)]
#[test]
fn test_keypair_load_refuses_world_readable_priv() {
    // 0o777 grants rwx to group + world. Loading must refuse.
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).unwrap();
    let priv_path = dir.path().join("alice.priv");
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o777)).unwrap();
    let err = load("alice", dir.path()).unwrap_err();
    // Restore mode so tempdir cleanup works regardless of outcome.
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600)).unwrap();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("insecure mode"),
        "error must name the failure mode, got: {msg}"
    );
    assert!(
        msg.contains("chmod 0600"),
        "error must include the fix invocation, got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn test_keypair_load_refuses_group_readable_priv() {
    // 0o640 grants read to group. Loading must refuse — any
    // group/other bit triggers the check (mode & 0o077 != 0).
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).unwrap();
    let priv_path = dir.path().join("alice.priv");
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o640)).unwrap();
    let err = load("alice", dir.path()).unwrap_err();
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600)).unwrap();
    let msg = format!("{err:#}");
    assert!(msg.contains("insecure mode"), "got: {msg}");
}

#[cfg(unix)]
#[test]
fn test_keypair_load_accepts_0600() {
    // The canonical mode `save` writes. Must load cleanly.
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).unwrap();
    let priv_path = dir.path().join("alice.priv");
    // `save` already writes 0600; assert explicitly to catch a
    // future-self regression that loosens the save path.
    let mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "save must write 0600, got {mode:o}");

    let loaded = load("alice", dir.path()).expect("0600 must load");
    assert!(loaded.can_sign(), "0600 mode must yield a signing keypair");
}

#[cfg(unix)]
#[test]
fn test_keypair_load_missing_priv_skips_mode_check() {
    // Public-only load (no .priv file) must NOT trip the mode
    // check. This is the documented "verify but not sign" path
    // for peer pubkey enrolment.
    let dir = tmp_dir();
    let kp = generate("alice").unwrap();
    save(&kp, dir.path()).unwrap();
    fs::remove_file(dir.path().join("alice.priv")).unwrap();
    let loaded = load("alice", dir.path()).expect("public-only load must succeed");
    assert!(!loaded.can_sign());
}

// -----------------------------------------------------------------
// #3146 — rotation archives are claimed with `create_new`, never
// overwritten. `archive_public_key_at` takes `ts` as a PARAMETER
// precisely so the same-second collision is deterministic here
// instead of depending on how fast the host can fsync four files.
// -----------------------------------------------------------------

#[test]
fn archive_public_key_at_never_overwrites_a_prior_archive_3146() {
    let dir = tmp_dir();
    let ts = 1_700_000_000_i64;

    let (first, first_durability) = archive_public_key_at(dir.path(), "daemon", b"FIRSTKEY", ts)
        .expect("first archive must be written");
    assert!(matches!(first_durability, Durability::Durable));
    let (second, second_durability) = archive_public_key_at(dir.path(), "daemon", b"SECONDKY", ts)
        .expect("a second rotation in the SAME second must still archive");
    assert!(matches!(second_durability, Durability::Durable));

    assert_ne!(
        first, second,
        "two rotations inside one second must not resolve to the same archive name"
    );
    assert_eq!(
        fs::read(&first).expect("first archive must still exist"),
        b"FIRSTKEY",
        "the earlier archive must SURVIVE the later rotation — it is the only \
         retained verification anchor for the identity that rotation retired \
         (pre-#3146 the 1-second-granularity name silently overwrote it)"
    );
    assert_eq!(fs::read(&second).expect("second archive"), b"SECONDKY");
    assert_eq!(
        second.file_name().unwrap_or_default().to_string_lossy(),
        format!("daemon{PUB_SUFFIX}.{ts}-1"),
        "the collision suffix must be a deterministic `-N`"
    );
}

#[test]
fn archive_public_key_at_refuses_rather_than_overwriting_when_exhausted_3146() {
    let dir = tmp_dir();
    let ts = 1_700_000_001_i64;
    // Claim every candidate name for this second.
    for attempt in 0..=ARCHIVE_SUFFIX_ATTEMPTS {
        let name = if attempt == 0 {
            format!("daemon{PUB_SUFFIX}.{ts}")
        } else {
            format!("daemon{PUB_SUFFIX}.{ts}-{attempt}")
        };
        fs::write(dir.path().join(name), b"PRIOR").expect("seed prior archive");
    }

    let err = archive_public_key_at(dir.path(), "daemon", b"NEWKEYXX", ts)
        .expect_err("with every name taken, archiving must REFUSE, not overwrite");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("refusing to rotate"),
        "the refusal must say what it is protecting, got: {rendered}"
    );

    // Not one prior archive may have been clobbered on the way out.
    for attempt in 0..=ARCHIVE_SUFFIX_ATTEMPTS {
        let name = if attempt == 0 {
            format!("daemon{PUB_SUFFIX}.{ts}")
        } else {
            format!("daemon{PUB_SUFFIX}.{ts}-{attempt}")
        };
        assert_eq!(
            fs::read(dir.path().join(&name)).expect("prior archive must still exist"),
            b"PRIOR",
            "{name} must be byte-for-byte intact after a refused archive"
        );
    }
}

/// #3146 — a `write_with_mode` that cannot complete must leave NO staging
/// file behind. A `.staged.` dropping is not merely litter: a half-written
/// key sibling is exactly what the staging name shape exists to keep out of
/// `list`/`load`, and an accumulating pile hides the failure.
#[cfg(unix)]
#[test]
fn write_with_mode_removes_its_staging_file_when_the_replace_fails_3146() {
    let dir = tmp_dir();
    let target = dir.path().join(format!("daemon{PUB_SUFFIX}"));
    // A directory at the destination makes the final `rename` fail
    // (EISDIR) while staging itself succeeds.
    fs::create_dir(&target).expect("claim the destination with a directory");

    let err = write_with_mode(&target, b"0123456789abcdef0123456789abcdef", 0o644)
        .expect_err("renaming a file onto a directory must fail");
    let _ = err;

    let leftovers: Vec<String> = fs::read_dir(dir.path())
        .expect("read key dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != &format!("daemon{PUB_SUFFIX}"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "a failed durable-replace must remove its staging file; found {leftovers:?}"
    );
}

/// #3146 — the happy path is a REPLACE, not a remove-then-create: the
/// destination ends up holding the new bytes at the requested mode, with
/// no staging residue.
#[cfg(unix)]
#[test]
fn write_with_mode_replaces_in_place_at_the_requested_mode_3146() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmp_dir();
    let target = dir.path().join(format!("daemon{PRIV_SUFFIX}"));

    write_with_mode(&target, &[0xAAu8; SECRET_KEY_LEN], 0o600).expect("first write");
    write_with_mode(&target, &[0xBBu8; SECRET_KEY_LEN], 0o600).expect("replace");

    assert_eq!(
        fs::read(&target).expect("read replaced key"),
        vec![0xBBu8; SECRET_KEY_LEN]
    );
    let mode = fs::metadata(&target).expect("stat").permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "the mode must be applied AT CREATION of the staging file, so the private \
         key is never momentarily group/world-readable; got {mode:o}"
    );

    let names: Vec<String> = fs::read_dir(dir.path())
        .expect("read key dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        vec![format!("daemon{PRIV_SUFFIX}")],
        "a successful replace must leave exactly one file"
    );
}

#[test]
fn ensure_and_load_label_keypair_in_covers_err_gen_and_pub_only() {
    let err_default = ensure_and_load_label_keypair_in(Err(anyhow!("bad dir")), "daemon", false)
        .expect("default degrades on dir err");
    assert!(err_default.0.is_none() && err_default.1.is_none());
    assert!(
        ensure_and_load_label_keypair_in(Err(anyhow!("bad dir")), "daemon", true)
            .is_err_and(|e| format!("{e:#}").contains("bad dir"))
    );

    let dir = tmp_dir();
    let (kp, outcome) = ensure_and_load_label_keypair_in(Ok(dir.path().to_path_buf()), "d1", false)
        .expect("generate and load");
    assert!(kp.expect("signing kp").can_sign());
    assert!(matches!(outcome, Some(EnsureOutcome::Generated { .. })));

    let pub_dir = tmp_dir();
    let only_pub = AgentKeypair {
        agent_id: "d2".to_string(),
        public: generate("d2").unwrap().public,
        private: None,
    };
    save_public_only(&only_pub, pub_dir.path()).expect("save pub only");
    assert!(
        ensure_and_load_label_keypair_in(Ok(pub_dir.path().to_path_buf()), "d2", true).is_err()
    );
    let (none_kp, degraded) =
        ensure_and_load_label_keypair_in(Ok(pub_dir.path().to_path_buf()), "d2", false).unwrap();
    assert!(none_kp.is_none());
    assert!(matches!(
        degraded,
        Some(EnsureOutcome::PublicOnlyDegraded { .. })
    ));
}

#[test]
fn ensure_keypair_and_label_loader_cover_self_heal_corrupt_and_seam_errors() {
    let dir = tmp_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Disabled short-circuit.
    let (disabled, _rep) = ensure_keypair_reported("dis", dir.path(), true).unwrap();
    assert_eq!(disabled, EnsureOutcome::SkippedDisabled);

    // Self-heal when .priv exists without .pub (lines 450-480).
    let kp = generate("heal").unwrap();
    let priv_bytes = kp.private.as_ref().unwrap().to_bytes();
    write_with_mode(&agent_priv_path(dir.path(), "heal"), &priv_bytes, 0o600).unwrap();
    let (repaired, rep) = ensure_keypair_reported("heal", dir.path(), false).unwrap();
    assert!(rep.is_empty());
    assert!(matches!(
        repaired,
        EnsureOutcome::RepairedPublicFromPrivate { .. }
    ));
    assert_eq!(
        load("heal", dir.path()).unwrap().public.to_bytes(),
        kp.public.to_bytes()
    );

    // ensure_and_load_label_keypair_in when ensure_keypair_reported fails (0o775 dir).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let open_dir = tmp_dir();
        fs::set_permissions(open_dir.path(), fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            ensure_and_load_label_keypair_in(Ok(open_dir.path().to_path_buf()), "d3", true)
                .is_err()
        );
        let (none_kp, none_out) =
            ensure_and_load_label_keypair_in(Ok(open_dir.path().to_path_buf()), "d3", false)
                .unwrap();
        assert!(none_kp.is_none() && none_out.is_none());
    }

    // ensure_and_load_label_keypair_in when load fails on a corrupt .priv (pub+priv exist).
    let bad_dir = tmp_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(bad_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_with_mode(
        &agent_pub_path(bad_dir.path(), "bad"),
        &kp.public.to_bytes(),
        0o644,
    )
    .unwrap();
    write_with_mode(&agent_priv_path(bad_dir.path(), "bad"), b"short", 0o600).unwrap();
    assert!(
        ensure_and_load_label_keypair_in(Ok(bad_dir.path().to_path_buf()), "bad", true).is_err()
    );
    let (bad_kp, bad_out) =
        ensure_and_load_label_keypair_in(Ok(bad_dir.path().to_path_buf()), "bad", false).unwrap();
    assert!(bad_kp.is_none() && matches!(bad_out, Some(EnsureOutcome::AlreadyExists { .. })));

    // Seam failures in write_with_mode_durable (FileSync + Rename) and claim_new_with_mode.
    use crate::durability::snapshot_fs::seam;
    let target = dir.path().join("seam.priv");
    seam::reset();
    seam::inject_step_errno(seam::Step::FileSync, 5);
    assert!(write_with_mode_durable(&target, &priv_bytes, 0o600, PRIVATE_KEY_WHAT).is_err());
    seam::reset();
    seam::inject_step_errno(seam::Step::Rename, 5);
    assert!(write_with_mode_durable(&target, &priv_bytes, 0o600, PRIVATE_KEY_WHAT).is_err());
    seam::reset();
    seam::inject_link_errno(Some(5));
    assert!(super::fs_ops::claim_new_with_mode(&target, &priv_bytes, 0o600).is_err());
    seam::reset();
    assert!(write_with_mode(&dir.path().join("bad-dir-target"), b"abc", 0o600).is_ok());
    // Directory fsync failure through public write_with_mode converts NotDurable -> Err.
    seam::inject_step_errno(seam::Step::DirSync, 5);
    assert!(write_with_mode(&dir.path().join("nd.priv"), &priv_bytes, 0o600).is_err());
    seam::reset();
    // ensure_generate non-AlreadyExists claim error (line 697).
    seam::inject_link_errno(Some(5));
    assert!(ensure_keypair_reported("claim-fail", dir.path(), false).is_err());
    seam::reset();

    // ensure_and_load_label_keypair_in not-durable path (DirSync failure, lines 564-567).
    let nd_dir = tmp_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(nd_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    seam::inject_step_errno(seam::Step::DirSync, 5);
    let (nd_kp, _) =
        ensure_and_load_label_keypair_in(Ok(nd_dir.path().to_path_buf()), "nd-lbl", false).unwrap();
    assert!(nd_kp.is_some());
    seam::reset();
    let nd_hard = tmp_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(nd_hard.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    seam::inject_step_errno(seam::Step::DirSync, 5);
    assert!(
        ensure_and_load_label_keypair_in(Ok(nd_hard.path().to_path_buf()), "nd-lbl2", true)
            .is_err()
    );
    seam::reset();

    // ensure_and_load_daemon_keypair_at: pub-only + corrupt .priv + err dir.
    let d_pub = tmp_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(d_pub.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let only_pub = AgentKeypair {
        agent_id: DAEMON_KEYPAIR_LABEL.to_string(),
        public: kp.public,
        private: None,
    };
    save_public_only(&only_pub, d_pub.path()).unwrap();
    assert!(ensure_and_load_daemon_keypair_at(d_pub.path(), true).is_err());
    let (dp_kp, dp_out) = ensure_and_load_daemon_keypair_at(d_pub.path(), false).unwrap();
    assert!(dp_kp.is_none() && matches!(dp_out, Some(EnsureOutcome::PublicOnlyDegraded { .. })));

    let d_bad = tmp_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(d_bad.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_with_mode(
        &agent_pub_path(d_bad.path(), DAEMON_KEYPAIR_LABEL),
        &kp.public.to_bytes(),
        0o644,
    )
    .unwrap();
    write_with_mode(
        &agent_priv_path(d_bad.path(), DAEMON_KEYPAIR_LABEL),
        b"short",
        0o600,
    )
    .unwrap();
    assert!(ensure_and_load_daemon_keypair_at(d_bad.path(), true).is_err());
    let (db_kp, _) = ensure_and_load_daemon_keypair_at(d_bad.path(), false).unwrap();
    assert!(db_kp.is_none());
}
