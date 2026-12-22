// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::identity::hub_cache::tests` and
//! `ai_memory::identity::hub_delegation::tests` (#10749 Phase 3c):
//! tests referencing `wake_hub::*`.

use ai_memory::identity::hub_cache::daemon_producer_entry;
use ai_memory::identity::hub_delegation::{DelegationWire, sign_hub_delegation};
use ai_memory::models::wake_hub_allowlist::DAEMON_KEY_DIR_AUTHORITY;
use ai_memory::wake_hub::delegation_verifier::RootBindAuthority;
use ed25519_dalek::SigningKey;

const NB: &str = "2026-09-03T11:00:00Z";
const NA: &str = "2026-09-03T13:00:00Z";

fn key_dir_with_daemon_key() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = ai_memory::identity::test_key_dir::private_tempdir();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let kp =
        ai_memory::identity::keypair::generate(ai_memory::identity::keypair::DAEMON_KEYPAIR_LABEL)
            .expect("generate");
    ai_memory::identity::keypair::save(&kp, dir.path()).expect("save");
    dir
}

#[test]
fn the_producer_row_binds_the_reserved_name_to_the_daemon_public_key_3469() {
    let dir = key_dir_with_daemon_key();
    let expected = ai_memory::identity::keypair::load_public(
        ai_memory::identity::keypair::DAEMON_KEYPAIR_LABEL,
        dir.path(),
    )
    .expect("load public");
    let now = chrono::Utc::now().to_rfc3339();

    let row = daemon_producer_entry(dir.path(), &now).expect("derive the producer row");
    assert_eq!(
        row.agent_id,
        ai_memory::identity::sentinels::WAKE_HUB_PRODUCER
    );
    assert_eq!(
        row.pubkey_b64,
        ai_memory::identity::keypair::encode_public_base64(&expected)
    );
    assert_eq!(row.bind_authority, DAEMON_KEY_DIR_AUTHORITY);
    assert_eq!(
        row.bound_at,
        ai_memory::identity::keypair::public_key_bound_at(
            ai_memory::identity::keypair::DAEMON_KEYPAIR_LABEL,
            dir.path()
        )
        .expect("the staged key has a bind instant")
        .to_rfc3339()
    );
    assert!(
        chrono::DateTime::parse_from_rfc3339(&row.bound_at).expect("RFC3339 bound_at")
            <= chrono::DateTime::parse_from_rfc3339(&now).expect("RFC3339 now"),
        "bound_at must never be later than the snapshot instant, or the hub refuses \
         the whole file"
    );
    assert_eq!(row.revoked_keys, Vec::<String>::new());
    let authority = RootBindAuthority::from_column(&row.bind_authority);
    assert!(authority.may_delegate_for(&row.agent_id));
    assert!(!authority.may_delegate_for("ai:alice"));
    assert!(
        !authority.may_delegate(),
        "the row must not claim a proven authority it does not have"
    );
}

fn wire() -> DelegationWire {
    let root = SigningKey::from_bytes(&[3u8; 32]);
    let delegate = SigningKey::from_bytes(&[4u8; 32]);
    let key = delegate.verifying_key().to_bytes();
    let mut wire = DelegationWire {
        principal: "agent-a".into(),
        scope: ai_memory::models::sentinels::A2A_HUB_SCOPE.into(),
        delegate_key_id: key,
        hub_id: "ai-memory-wake-hub".into(),
        not_before: NB.into(),
        not_after: NA.into(),
        signature: [0u8; 64],
    };
    wire.signature = sign_hub_delegation(&root, &wire.as_delegation()).expect("sign");
    wire
}

#[test]
fn the_wire_form_roundtrips_and_is_bounded() {
    let wire = wire();
    let bytes = wire.encode().expect("encode");
    assert!(
        bytes.len() <= ai_memory::wake_hub::limits::MAX_DELEGATION_WIRE_BYTES,
        "encoded delegation must fit the wire bound"
    );
    assert_eq!(DelegationWire::decode(&bytes).expect("decode"), wire);
}
