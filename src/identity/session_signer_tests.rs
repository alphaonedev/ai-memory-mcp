// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`super`] (`#9926` stdio MCP session signer).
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
