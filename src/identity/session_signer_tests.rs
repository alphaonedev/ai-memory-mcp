// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`super`] (`#9926`, `#10012`, `#10083` M2 stdio MCP session signer).
//!
//! Split into a sibling `*_tests.rs` file so the `#8950` raw-write census
//! counts only production sites in `src/identity/session_signer.rs`.

use super::*;

/// Per-session key isolation: the signer covers exactly its own agent.
/// No stdio funnel reaches `covers` with a foreign agent (the identity
/// layer refuses the mismatch first), so this guard is pinned here.
#[test]
fn signer_covers_only_its_session_agent_9926() {
    let signer = SessionSigner {
        agent_id: "agent-a-9926".to_string(),
        keypair: crate::identity::keypair::generate("agent-a-9926").expect("keypair"),
    };
    assert!(signer.covers("agent-a-9926"));
    for other in [
        "agent-b-9926",
        "agent-a-9926x",
        "agent-a-992",
        "",
        "AGENT-A-9926",
    ] {
        assert!(!signer.covers(other), "signer must not cover {other:?}");
    }
}

#[test]
fn open_refusal_maps_each_kind_9926() {
    let rows: [(std::io::Error, &str); 3] = [
        (
            std::io::Error::from(std::io::ErrorKind::NotFound),
            REFUSE_MISSING,
        ),
        (
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            REFUSE_OPEN,
        ),
        (
            std::io::Error::from_raw_os_error(libc::ELOOP),
            REFUSE_SYMLINK,
        ),
    ];
    for (error, expected) in rows {
        assert_eq!(open_refusal(&error), expected);
    }
}

#[test]
fn read_session_key_refuses_wrong_lengths_9926() {
    let dir = tempfile::tempdir_in(
        std::env::var_os("TMPDIR")
            .map_or_else(|| std::path::PathBuf::from("."), std::path::PathBuf::from),
    )
    .expect("tempdir");
    for len in [0usize, 1, 31, 33, 64, 4096] {
        let path = dir.path().join(format!("k{len}"));
        std::fs::write(&path, vec![7u8; len]).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert_eq!(
            read_session_key(&path).err(),
            Some(REFUSE_LENGTH),
            "len {len}"
        );
    }
    let ok = dir.path().join("k32");
    std::fs::write(&ok, [7u8; 32]).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&ok, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    assert!(read_session_key(&ok).is_ok());
    assert_eq!(read_session_key(dir.path()).err(), Some(REFUSE_NOT_REGULAR));
}

const SIDE_SESSION_AGENT_10012: &str = "agent-side-session-10012";
const SIDE_OTHER_AGENT_10012: &str = "agent-side-other-10012";

/// The decision a side-row signer test row expects (#10012).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SideExpect {
    NoSession,
    SessionKey,
    NotCoveredPermissive,
    Refused,
}

/// #10012: the full truth table of the side-row signer decision over
/// (signer installed?, side row's agent, strict mode). The expected column
/// is written by hand; the refusal is the exact text.
#[test]
fn side_row_decision_truth_table_10012() {
    const ROWS: [(bool, &str, bool, SideExpect); 8] = [
        (
            false,
            SIDE_SESSION_AGENT_10012,
            false,
            SideExpect::NoSession,
        ),
        (false, SIDE_SESSION_AGENT_10012, true, SideExpect::NoSession),
        (false, SIDE_OTHER_AGENT_10012, false, SideExpect::NoSession),
        (false, SIDE_OTHER_AGENT_10012, true, SideExpect::NoSession),
        (
            true,
            SIDE_SESSION_AGENT_10012,
            false,
            SideExpect::SessionKey,
        ),
        (true, SIDE_SESSION_AGENT_10012, true, SideExpect::SessionKey),
        (
            true,
            SIDE_OTHER_AGENT_10012,
            false,
            SideExpect::NotCoveredPermissive,
        ),
        (true, SIDE_OTHER_AGENT_10012, true, SideExpect::Refused),
    ];
    let kp = crate::identity::keypair::generate(SIDE_SESSION_AGENT_10012).expect("keypair");
    let signer = SessionSigner {
        agent_id: SIDE_SESSION_AGENT_10012.to_string(),
        keypair: kp.clone(),
    };
    let session_public = encode_public_base64(&kp.public);
    for (installed, agent, strict, expected) in ROWS {
        let what = format!("installed={installed} agent={agent} strict={strict}");
        let got = side_row_decision(installed.then_some(&signer), agent, strict);
        let observed = match got {
            Ok(SideRowSigner::NoSession) => SideExpect::NoSession,
            Ok(SideRowSigner::Session(used)) => {
                assert_eq!(
                    encode_public_base64(&used.public),
                    session_public,
                    "{what}: signs with the session key"
                );
                SideExpect::SessionKey
            }
            Ok(SideRowSigner::NotCoveredPermissive) => SideExpect::NotCoveredPermissive,
            Err(text) => {
                assert_eq!(text, SIDE_ROW_STRICT_REFUSAL, "{what}: exact refusal");
                SideExpect::Refused
            }
        };
        assert_eq!(observed, expected, "{what}");
    }
}

const OPEN_ARM_AGENT_10012: &str = "agent-open-arm-10012";

/// #10012: a connection opened AFTER the signer is installed (the
/// governance and backfill connections of the stdio server, any later
/// `db::open`) is armed by `storage::connection::open` itself, so a
/// session-agent row written through it is stored sealed. Runs alone in a
/// child process because the signer is process-wide.
#[test]
fn every_later_db_open_seals_session_rows_10012() {
    use base64::Engine as _;
    if crate::test_support::run_env_isolated_child_or_spawn(
        "identity::session_signer::tests::every_later_db_open_seals_session_rows_10012",
    ) {
        return;
    }
    // Security LOW-1: the child never sees the operator's home.
    let home = std::path::PathBuf::from(std::env::var_os("HOME").expect("child HOME"));
    let config = std::path::PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").expect("child XDG"));
    let sandbox_root = std::env::temp_dir()
        .parent()
        .map(std::path::Path::to_path_buf)
        .expect("child TMPDIR has a sandbox parent");
    assert!(
        home == sandbox_root.join("home") && config == home.join(".config"),
        "child HOME {home:?} / XDG_CONFIG_HOME {config:?} are not the isolated per-run dir"
    );
    let kp = crate::identity::keypair::generate(OPEN_ARM_AGENT_10012).expect("keypair");
    // #10171: provision the agent's public key in the child's isolated
    // out-of-database trust anchor (empty key dir is now refused fail-closed).
    let anchor_dir =
        crate::identity::keypair::resolved_default_key_dir_path().expect("child key dir");
    crate::identity::keypair::save(&kp, &anchor_dir).expect("anchor keypair");
    // Registered and bound before the signer exists, as the stdio boot
    // requires (REFUSE_UNBOUND); the write goes through a LATER open.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("open-arm-10012.db");
    {
        let boot = crate::db::open(&path).expect("boot open");
        crate::db::register_agent(&boot, OPEN_ARM_AGENT_10012, "nhi", &[]).expect("register");
        crate::db::bind_agent_pubkey_with_keypair(&boot, OPEN_ARM_AGENT_10012, &kp).expect("bind");
    }
    assert_eq!(
        install_for_lib_test(OPEN_ARM_AGENT_10012, kp.clone()),
        OPEN_ARM_AGENT_10012
    );
    let conn = crate::db::open(&path).expect("open after install");
    let now = crate::identity::attest::now_attestable_rfc3339();
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "open-arm-10012".to_string(),
        title: "open arm 10012".to_string(),
        content: "written through a later connection".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({ crate::META_KEY_AGENT_ID: OPEN_ARM_AGENT_10012 }),
        ..Memory::default()
    };
    let id = crate::db::insert(&conn, &mem).expect("insert");
    let row = crate::db::get(&conn, &id).expect("read").expect("row");
    assert_eq!(
        row.metadata[crate::models::field_names::ATTEST_LEVEL].as_str(),
        Some("agent_attested"),
        "attest_level of a row written through a later db::open"
    );
    let stored = row.metadata[crate::models::field_names::WRITE_SIGNATURE]
        .as_str()
        .expect("write_signature");
    let stored = base64::engine::general_purpose::STANDARD
        .decode(stored)
        .expect("base64 signature");
    let expected = crate::identity::attest::sign_memory_write(&kp, &row, OPEN_ARM_AGENT_10012)
        .expect("re-sign stored row");
    assert_eq!(stored, expected, "signature over the stored row");
}

const SEAL_ROT_AGENT_10111: &str = "ai:seal-rot-10111";
const SEAL_OTHER_AGENT_10111: &str = "ai:seal-other-10111";
const SEAL_UNKNOWN_AGENT_10111: &str = "ai:seal-unknown-10111";

fn sealed_memory_10111(
    owner: &str,
    signer: &AgentKeypair,
    created_at: &str,
    updated_at: &str,
) -> Memory {
    let mut mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "seal-rot-10111".to_string(),
        title: "seal rotation 10111".to_string(),
        content: "body for write-seal verification under retired key".to_string(),
        created_at: created_at.to_string(),
        updated_at: updated_at.to_string(),
        metadata: serde_json::json!({
            crate::META_KEY_AGENT_ID: owner,
            crate::models::field_names::ATTEST_LEVEL:
                crate::identity::verify::AttestLevel::AgentAttested.as_str(),
        }),
        ..Memory::default()
    };
    let sig =
        crate::identity::attest::sign_memory_write(signer, &mem, owner).expect("sign test memory");
    crate::identity::attest::persist_write_signature(&mut mem, &sig);
    mem
}

/// #10111: `verify_row_seal_with` verifies seals made under a retired key
/// within its anchored validity window after rotation, accepts lawful
/// post-rotation re-seals under the new key (where `created_at` stays old
/// and `updated_at` is in the new key's window), and reports the exact
/// named [`SealDefect`] for out-of-range retired/pre-activation keys,
/// missing/unanchored keys, cross-agent keys, bad timestamps, malformed
/// signatures, and unanchored trust anchors — never falling back to the
/// current key or any database key.
#[test]
fn stored_seal_verifies_retired_key_and_rejects_out_of_range_and_unanchored_10111() {
    use crate::storage::row_attest::anchor::{AnchorLoad, TrustAnchor, Unanchored};
    use crate::storage::row_attest::key_id_of;

    const T_ROT: i64 = 1_750_000_000;
    let ts_before = crate::identity::attest::canonical_created_at_stamp(
        chrono::DateTime::from_timestamp(T_ROT - 60, 0).expect("ts_before"),
    );
    let ts_exact = crate::identity::attest::canonical_created_at_stamp(
        chrono::DateTime::from_timestamp(T_ROT, 0).expect("ts_exact"),
    );
    let ts_after = crate::identity::attest::canonical_created_at_stamp(
        chrono::DateTime::from_timestamp(T_ROT + 60, 0).expect("ts_after"),
    );
    let ts_before = ts_before.as_str();
    let ts_exact = ts_exact.as_str();
    let ts_after = ts_after.as_str();

    let k_old = crate::identity::keypair::generate(SEAL_ROT_AGENT_10111).expect("k_old");
    let k_new = crate::identity::keypair::generate(SEAL_ROT_AGENT_10111).expect("k_new");
    let k_other = crate::identity::keypair::generate(SEAL_OTHER_AGENT_10111).expect("k_other");
    let k_unanchored =
        crate::identity::keypair::generate(SEAL_ROT_AGENT_10111).expect("k_unanchored");

    let id_old = key_id_of(&k_old.public);
    let id_new = key_id_of(&k_new.public);
    let id_other = key_id_of(&k_other.public);

    let anchor = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test-anchor-10111",
        &[
            (SEAL_ROT_AGENT_10111, k_old.public, None, Some(T_ROT)),
            (SEAL_ROT_AGENT_10111, k_new.public, Some(T_ROT), None),
            (SEAL_OTHER_AGENT_10111, k_other.public, None, None),
        ],
    ));

    // 1. Pre-rotation seal under retired K_old verifies after rotation.
    let pre = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_old, ts_before, ts_before);
    assert_eq!(
        verify_row_seal_with(&pre, &anchor),
        StoredSealCheck::Verified {
            key_id: id_old.clone(),
        },
        "retired K_old inside [None, T_ROT] must verify"
    );

    // 2. Exact retirement boundary timestamp is inclusive (matches anchor::key_for).
    let boundary = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_old, ts_exact, ts_exact);
    assert_eq!(
        verify_row_seal_with(&boundary, &anchor),
        StoredSealCheck::Verified {
            key_id: id_old.clone(),
        },
        "retired K_old at exact retirement second must verify"
    );

    // 3. Retired K_old dated AFTER retirement is named OutOfRange defect.
    let post_retired = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_old, ts_after, ts_after);
    let expected_oor = SealDefect::OutOfRange {
        key_id: id_old.clone(),
        valid_from: None,
        valid_to: Some(T_ROT),
    };
    assert_eq!(
        verify_row_seal_with(&post_retired, &anchor),
        StoredSealCheck::Defect(expected_oor.clone()),
        "K_old seal dated after retirement must be exact OutOfRange defect"
    );
    assert_eq!(
        expected_oor.to_string(),
        format!(
            "write seal key_id {id_old} used outside its anchored validity (from None to Some({T_ROT}))"
        )
    );

    // 4. Tampering updated_at backward never lets a post-retirement K_old seal pass.
    let backdated_upd = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_old, ts_after, ts_before);
    assert_eq!(
        verify_row_seal_with(&backdated_upd, &anchor),
        StoredSealCheck::Defect(expected_oor),
        "tampered updated_at < created_at must never bypass retirement bound"
    );

    // 5. Post-rotation non-signed-column update (updated_at > T_ROT, seal still K_old).
    let non_signed_upd = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_old, ts_before, ts_after);
    assert_eq!(
        verify_row_seal_with(&non_signed_upd, &anchor),
        StoredSealCheck::Verified {
            key_id: id_old.clone(),
        },
        "non-signed update after rotation preserves K_old seal validity"
    );

    // 6. Post-rotation new row under K_new verifies.
    let fresh_new = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_new, ts_after, ts_after);
    assert_eq!(
        verify_row_seal_with(&fresh_new, &anchor),
        StoredSealCheck::Verified {
            key_id: id_new.clone(),
        },
        "current K_new inside [T_ROT, None] must verify"
    );

    // 7. Lawful post-rotation re-seal of a pre-rotation row (`created_at < T_ROT`):
    // verified regardless of unsigned `updated_at` (#10170 / #10174 — lower bound
    // `valid_from` is not enforced until reseal instant is inside `SignableWrite`).
    let resealed_new = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_new, ts_before, ts_after);
    assert_eq!(
        verify_row_seal_with(&resealed_new, &anchor),
        StoredSealCheck::Verified {
            key_id: id_new.clone(),
        },
        "post-rotation K_new re-seal preserving created_at must verify"
    );
    let mut resealed_same_upd = resealed_new;
    resealed_same_upd.updated_at = ts_before.to_string();
    assert_eq!(
        verify_row_seal_with(&resealed_same_upd, &anchor),
        StoredSealCheck::Verified { key_id: id_new },
        "verdict must not depend on unsigned updated_at (#10170)"
    );

    // 9. Retired key removed from anchor (only K_new present): named UnknownKey, no fallback.
    let current_only = AnchorLoad::Anchored(TrustAnchor::for_test(
        "current-only-10111",
        &[(SEAL_ROT_AGENT_10111, k_new.public, Some(T_ROT), None)],
    ));
    assert_eq!(
        verify_row_seal_with(&pre, &current_only),
        StoredSealCheck::Defect(SealDefect::UnknownKey {
            agent_id: SEAL_ROT_AGENT_10111.to_string(),
        }),
        "missing retired key in anchor must be UnknownKey, never fallback to K_new"
    );

    // 10. Key not in anchor at all -> UnknownKey.
    let rogue = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_unanchored, ts_before, ts_before);
    assert_eq!(
        verify_row_seal_with(&rogue, &anchor),
        StoredSealCheck::Defect(SealDefect::UnknownKey {
            agent_id: SEAL_ROT_AGENT_10111.to_string(),
        }),
        "unanchored signing key must be UnknownKey"
    );

    // 11. Owner with no keys in anchor -> UnknownAgent.
    let unknown_owner = sealed_memory_10111(
        SEAL_UNKNOWN_AGENT_10111,
        &k_unanchored,
        ts_before,
        ts_before,
    );
    assert_eq!(
        verify_row_seal_with(&unknown_owner, &anchor),
        StoredSealCheck::Defect(SealDefect::UnknownAgent {
            agent_id: SEAL_UNKNOWN_AGENT_10111.to_string(),
        }),
        "agent with no keys in anchor must be UnknownAgent"
    );

    // 12. Row claiming SEAL_ROT_AGENT_10111 but signed by SEAL_OTHER_AGENT_10111 -> OtherAgent.
    let cross_agent = sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_other, ts_before, ts_before);
    assert_eq!(
        verify_row_seal_with(&cross_agent, &anchor),
        StoredSealCheck::Defect(SealDefect::OtherAgent {
            key_id: id_other,
            agent_id: SEAL_ROT_AGENT_10111.to_string(),
            anchored_agent: SEAL_OTHER_AGENT_10111.to_string(),
        }),
        "signature from another anchored agent's key must be OtherAgent"
    );

    // 13. Malformed write timestamp -> BadTime.
    // Build `bad_created` directly with `sign_write` because `sign_memory_write`
    // refuses non-canonical timestamps at signing time (#3422).
    let mut bad_created = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "seal-rot-10111".to_string(),
        title: "seal rotation 10111".to_string(),
        content: "body for write-seal verification under retired key".to_string(),
        created_at: "not-a-ts".to_string(),
        updated_at: ts_before.to_string(),
        metadata: serde_json::json!({
            crate::META_KEY_AGENT_ID: SEAL_ROT_AGENT_10111,
            crate::models::field_names::ATTEST_LEVEL:
                crate::identity::verify::AttestLevel::AgentAttested.as_str(),
        }),
        ..Memory::default()
    };
    let bad_hash = crate::identity::attest::content_sha256(&bad_created.content);
    let bad_write = crate::identity::sign::SignableWrite {
        agent_id: SEAL_ROT_AGENT_10111,
        namespace: &bad_created.namespace,
        title: &bad_created.title,
        kind: bad_created.memory_kind.as_str(),
        created_at: &bad_created.created_at,
        content_sha256: &bad_hash,
    };
    let bad_sig = crate::identity::sign::sign_write(&k_old, &bad_write).expect("raw sign_write");
    crate::identity::attest::persist_write_signature(&mut bad_created, &bad_sig);
    assert_eq!(
        verify_row_seal_with(&bad_created, &anchor),
        StoredSealCheck::Defect(SealDefect::BadTime {
            key_id: id_old,
            timestamp: "not-a-ts".to_string(),
        }),
        "malformed signed created_at must be BadTime"
    );

    // 14. Unanchored trust anchor -> Unanchored defect (never falls back to DB).
    let unanchored_why = Unanchored::Missing {
        path: std::path::PathBuf::from("/nonexistent-anchor-10111"),
    };
    assert_eq!(
        verify_row_seal_with(&pre, &AnchorLoad::Unanchored(unanchored_why.clone())),
        StoredSealCheck::Defect(SealDefect::Unanchored(unanchored_why)),
        "unanchored load must be Unanchored defect"
    );

    // 15. Malformed / truncated / missing write_signature under agent_attested -> MalformedSignature.
    let mut bad_sig = pre.clone();
    bad_sig.metadata["write_signature"] = serde_json::json!("not-64-bytes");
    assert_eq!(
        verify_row_seal_with(&bad_sig, &anchor),
        StoredSealCheck::Defect(SealDefect::MalformedSignature)
    );
    let mut missing_sig = pre.clone();
    missing_sig
        .metadata
        .as_object_mut()
        .expect("obj")
        .remove("write_signature");
    assert_eq!(
        verify_row_seal_with(&missing_sig, &anchor),
        StoredSealCheck::Defect(SealDefect::MalformedSignature)
    );

    // 16. Claimed / ownerless rows -> Unsealed, and all SealDefect Display arms are pinned.
    let mut claimed = pre.clone();
    claimed.metadata["attest_level"] = serde_json::json!("claimed");
    assert_eq!(
        verify_row_seal_with(&claimed, &anchor),
        StoredSealCheck::Unsealed
    );
    let mut ownerless = pre;
    ownerless
        .metadata
        .as_object_mut()
        .expect("obj")
        .remove(crate::META_KEY_AGENT_ID);
    assert_eq!(
        verify_row_seal_with(&ownerless, &anchor),
        StoredSealCheck::Unsealed
    );
    assert!(
        SealDefect::Unanchored(Unanchored::Missing {
            path: std::path::PathBuf::from("/missing-10111"),
        })
        .to_string()
        .starts_with("write seal unanchored:")
    );
    assert_eq!(
        SealDefect::MalformedSignature.to_string(),
        "write seal signature is missing or malformed"
    );
    assert_eq!(
        SealDefect::UnknownAgent {
            agent_id: SEAL_UNKNOWN_AGENT_10111.to_string(),
        }
        .to_string(),
        format!(
            "write seal names agent {SEAL_UNKNOWN_AGENT_10111} with no key in the trust anchor"
        )
    );
    assert_eq!(
        SealDefect::UnknownKey {
            agent_id: SEAL_ROT_AGENT_10111.to_string(),
        }
        .to_string(),
        format!(
            "write seal for agent {SEAL_ROT_AGENT_10111} does not match any key in the trust anchor"
        )
    );
    assert_eq!(
        SealDefect::OtherAgent {
            key_id: "kid".to_string(),
            agent_id: SEAL_ROT_AGENT_10111.to_string(),
            anchored_agent: SEAL_OTHER_AGENT_10111.to_string(),
        }
        .to_string(),
        format!(
            "write seal key_id kid is anchored to agent {SEAL_OTHER_AGENT_10111}, not {SEAL_ROT_AGENT_10111}"
        )
    );
    assert_eq!(
        SealDefect::BadTime {
            key_id: "kid".to_string(),
            timestamp: "not-a-ts".to_string(),
        }
        .to_string(),
        "write seal key_id kid has invalid write timestamp \"not-a-ts\""
    );
}

/// #10170 / #10174 (F1 = S3): changing ONLY the unsigned `updated_at`
/// column must NEVER change the seal verdict for the same seal bytes.
#[test]
fn unsigned_updated_at_never_changes_seal_verdict_10170() {
    use crate::storage::row_attest::anchor::{AnchorLoad, TrustAnchor};
    use crate::storage::row_attest::key_id_of;

    const T_ROT: i64 = 1_750_000_000;
    let ts_before = crate::identity::attest::canonical_created_at_stamp(
        chrono::DateTime::from_timestamp(T_ROT - 60, 0).expect("ts_before"),
    );
    let ts_after = crate::identity::attest::canonical_created_at_stamp(
        chrono::DateTime::from_timestamp(T_ROT + 60, 0).expect("ts_after"),
    );

    let k_old = crate::identity::keypair::generate(SEAL_ROT_AGENT_10111).expect("k_old");
    let k_new = crate::identity::keypair::generate(SEAL_ROT_AGENT_10111).expect("k_new");
    let id_new = key_id_of(&k_new.public);

    let anchor = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test-anchor-10170",
        &[
            (SEAL_ROT_AGENT_10111, k_old.public, None, Some(T_ROT)),
            (SEAL_ROT_AGENT_10111, k_new.public, Some(T_ROT), None),
        ],
    ));

    let row_with_post_upd =
        sealed_memory_10111(SEAL_ROT_AGENT_10111, &k_new, &ts_before, &ts_after);
    let mut row_with_pre_upd = row_with_post_upd.clone();
    row_with_pre_upd.updated_at = ts_before;
    let mut row_with_bad_upd = row_with_post_upd.clone();
    row_with_bad_upd.updated_at = "not-a-timestamp".to_string();

    let v_post = verify_row_seal_with(&row_with_post_upd, &anchor);
    let v_pre = verify_row_seal_with(&row_with_pre_upd, &anchor);
    let v_bad = verify_row_seal_with(&row_with_bad_upd, &anchor);
    assert_eq!(
        v_post,
        StoredSealCheck::Verified { key_id: id_new },
        "post-rotation K_new reseal must verify"
    );
    assert_eq!(
        v_pre, v_post,
        "F1/S3: changing unsigned updated_at must not change seal verdict"
    );
    assert_eq!(
        v_bad, v_post,
        "F1/S3: unsigned updated_at must not trigger BadTime"
    );
}
