// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use crate::models::Memory;

// ---- #1464 per-write CONTENT attestation (apply_inbound_write_attestation) ----

use crate::identity::{attest, keypair};
use base64::Engine as _;

/// A relayed memory authored by `author`, with the identity-bearing
/// `SignableWrite` fields populated so a real per-write signature can be
/// minted + verified.
pub(super) fn wsig_mem(author: &str) -> Memory {
    Memory {
        id: "m-1464-wsig".to_string(),
        namespace: "team/alpha".to_string(),
        title: "kubernetes deployment guide".to_string(),
        content: "scale the deployment to three replicas".to_string(),
        created_at: "2026-06-01T12:00:00+00:00".to_string(),
        metadata: serde_json::json!({ "agent_id": author }),
        ..Memory::default()
    }
}

pub(super) fn pk_b64(kp: &keypair::AgentKeypair) -> String {
    base64::engine::general_purpose::STANDARD.encode(kp.public.to_bytes())
}

pub(super) fn legacy_attestation_resolution(
    pubkey_b64: Option<&str>,
) -> Option<crate::storage::AttestationPubkeyAt> {
    Some(crate::storage::AttestationPubkeyAt {
        candidate_pubkeys_b64: pubkey_b64.into_iter().map(str::to_string).collect(),
        revoked_pubkeys_b64: Vec::new(),
        history_exists: false,
    })
}

pub(super) fn put_write_sig(mem: &mut Memory, sig: &[u8]) {
    let b64 = base64::engine::general_purpose::STANDARD.encode(sig);
    mem.metadata.as_object_mut().unwrap().insert(
        crate::models::field_names::WRITE_SIGNATURE.to_string(),
        serde_json::json!(b64),
    );
}

pub(super) fn signed_registration(
    author: &str,
    kp: &keypair::AgentKeypair,
    carried_binding: bool,
) -> Memory {
    let mut mirror = serde_json::json!({ "agent_id": author });
    if carried_binding {
        let obj = mirror.as_object_mut().expect("registration object");
        obj.insert(
            crate::models::field_names::AGENT_PUBKEY.to_string(),
            serde_json::Value::String(kp.public_base64()),
        );
        obj.insert(
            crate::models::field_names::PUBKEY_BOUND_AT.to_string(),
            serde_json::Value::String("2026-06-01T11:00:00+00:00".to_string()),
        );
    }
    let mut mem = Memory {
        id: format!(
            "registration-{}",
            if carried_binding { "key" } else { "clean" }
        ),
        namespace: crate::models::AGENTS_NAMESPACE.to_string(),
        title: crate::models::agent_registration_title(author),
        content: serde_json::to_string(&mirror).expect("registration mirror"),
        created_at: "2026-06-01T12:00:00+00:00".to_string(),
        metadata: mirror,
        ..Memory::default()
    };
    let signature = attest::sign_memory_write(kp, &mem, author).expect("sign registration");
    put_write_sig(&mut mem, &signature);
    mem
}
