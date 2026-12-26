// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

mod attribution_tests;
mod cap_and_control_cov_tests;
mod helpers;

use super::attestation::*;
use crate::federation::peer_attestation::PeerAttestationConfig;
use crate::identity::{attest, keypair};
use crate::models::Memory;
use helpers::{
    legacy_attestation_resolution, pk_b64, put_write_sig, signed_registration, wsig_mem,
};

#[test]
fn fast_old_key_signature_is_rechecked_across_rotation_skew_3464() {
    let dir = tempfile::tempdir().expect("temp db dir");
    let conn = crate::db::open(&dir.path().join("snapshot.db")).expect("migrate db");
    let author = "ai:snapshot-author-3464";
    crate::db::register_agent(&conn, author, "ai:test", &[]).expect("register author");
    let old = keypair::generate("snapshot-old").expect("old key");
    crate::db::bind_agent_pubkey_with_keypair(&conn, author, &old).expect("bind old key");
    let old_bound = crate::db::agent_pubkey_versions(&conn, author)
        .expect("old history")
        .pop()
        .expect("old version")
        .bound_at;
    let old_bound = chrono::DateTime::parse_from_rfc3339(&old_bound)
        .expect("old bound")
        .with_timezone(&chrono::Utc);
    let rotation_at = attest::canonical_created_at_stamp(old_bound + chrono::Duration::seconds(1));
    let signed_at = attest::canonical_created_at_stamp(old_bound + chrono::Duration::seconds(2));
    let mut mem = Memory {
        id: "snapshot-row-3464".to_string(),
        namespace: "team/snapshot".to_string(),
        title: "snapshot row".to_string(),
        content: "signed payload".to_string(),
        created_at: signed_at.clone(),
        metadata: serde_json::json!({"agent_id": author}),
        ..Memory::default()
    };
    let signature = attest::sign_memory_write(&old, &mem, author).expect("sign under K0");
    put_write_sig(&mut mem, &signature);

    let next = keypair::generate("snapshot-next").expect("next key");
    conn.execute(
        "UPDATE agent_pubkey_history SET superseded_at = ?2
         WHERE agent_id = ?1 AND superseded_at IS NULL",
        rusqlite::params![author, &rotation_at],
    )
    .expect("close old history");
    conn.execute(
        "INSERT INTO agent_pubkey_history
            (agent_id, version, pubkey_b64, bind_authority, proof_nonce,
             bound_at, superseded_at)
         VALUES (?1, 2, ?2, 'lineage_succession', NULL, ?3, NULL)",
        rusqlite::params![author, next.public_base64(), &rotation_at],
    )
    .expect("model concurrent accepted rotation");
    let authoritative = crate::db::agent_pubkey_for_attestation_at(&conn, author, &signed_at)
        .expect("post-rotation lookup")
        .candidate_pubkeys_b64;
    assert_eq!(
        authoritative,
        [old.public_base64(), next.public_base64()],
        "both skew-eligible keys are candidates; cryptography disambiguates"
    );
    assert!(
        apply_inbound_write_attestation(
            &mut mem,
            author,
            author,
            Some(author),
            Some(&crate::storage::AttestationPubkeyAt {
                candidate_pubkeys_b64: authoritative,
                revoked_pubkeys_b64: Vec::new(),
                history_exists: true,
            }),
            false,
        )
        .is_ok(),
        "an old-key write accepted before rotation remains verifiable when its clock is fast"
    );
    assert_eq!(
        mem.metadata[crate::models::field_names::ATTEST_LEVEL],
        "agent_attested"
    );
}

/// A valid presented per-write signature, verified against the author's
/// enrolled key, upgrades a HONORED third-party relayed claim from
/// `claimed` to `agent_attested`. (The signature is inserted into
/// `metadata` AFTER signing — proving `SignableWrite`'s exclusion of
/// `metadata` keeps the signature stable as the key is added.)
#[test]
fn write_attestation_valid_sig_upgrades_to_agent_attested_1464() {
    let author = "ai:curator";
    let kp = keypair::generate(author).unwrap();
    let mut mem = wsig_mem(author);
    let sig = attest::sign_memory_write(&kp, &mem, author).unwrap();
    put_write_sig(&mut mem, &sig);
    apply_inbound_write_attestation(
        &mut mem,
        author,
        "ai:relay",
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        false,
    )
    .expect("valid sig must verify");
    assert_eq!(mem.metadata["attest_level"], "agent_attested");
}

/// #3422 (data-integrity, HIGH) — a row AUTHORED ON A POSTGRES NODE must
/// still re-verify at the receiver after the authoring node's own
/// `TIMESTAMPTZ` round-trip.
///
/// The author signs, stores, and later RE-EMITS the row it read back out of
/// storage; the receiver re-derives the `SignableWrite` envelope from that
/// relayed payload. SQLite returns `created_at` from a `TEXT` column
/// verbatim, but postgres re-renders it from `TIMESTAMPTZ`
/// (microseconds, `to_rfc3339()`), so a `…Z`-attested row leaves the
/// authoring node with DIFFERENT `created_at` bytes than were signed and
/// every receiver reads the author's genuine signature as FORGED — SKIPPING
/// the row (silent loss). The canonical rendering the write funnels now
/// enforce is a postgres FIXPOINT, so the same relay survives it.
#[test]
fn pg_authored_row_reverifies_after_the_timestamptz_round_trip_3422() {
    /// The postgres readback, verbatim: `TIMESTAMPTZ` keeps microseconds and
    /// `store/postgres.rs` renders every `created_at` via `to_rfc3339()`.
    fn postgres_round_trip(created_at: &str) -> String {
        let dt = chrono::DateTime::parse_from_rfc3339(created_at).expect("pg parses");
        crate::storage::truncate_to_microseconds(dt.with_timezone(&chrono::Utc)).to_rfc3339()
    }

    let author = "ai:pg-author";
    let kp = keypair::generate(author).unwrap();

    // (a) PRE-#3422 shape: attested with `…Z`. The signature is minted
    //     through the encoder directly, since `sign_memory_write` now
    //     REFUSES this stamp.
    let mut mem = wsig_mem(author);
    mem.created_at = "2026-06-01T12:00:00Z".to_string();
    let content_hash = attest::content_sha256(&mem.content);
    let legacy_sig = crate::identity::sign::sign_write(
        &kp,
        &crate::identity::sign::SignableWrite {
            agent_id: author,
            namespace: &mem.namespace,
            title: &mem.title,
            kind: mem.memory_kind.as_str(),
            created_at: &mem.created_at,
            content_sha256: &content_hash,
        },
    )
    .expect("mint the legacy signature");
    let mut relayed = mem.clone();
    relayed.created_at = postgres_round_trip(&mem.created_at);
    assert_ne!(relayed.created_at, mem.created_at, "pg re-renders `…Z`");
    put_write_sig(&mut relayed, &legacy_sig);
    assert!(
        apply_inbound_write_attestation(
            &mut relayed,
            author,
            "ai:relay",
            Some(author),
            legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
            false,
        )
        .is_err(),
        "#3422: a `…Z`-attested pg-authored row is unverifiable at the receiver \
         (the row is SKIPPED — the loss this control prevents)"
    );

    // (b) POST-#3422: the canonical rendering the funnels enforce is a
    //     postgres fixpoint, so the relayed row re-verifies and upgrades.
    let mut mem = wsig_mem(author);
    mem.created_at = crate::identity::attest::now_attestable_rfc3339();
    let sig = attest::sign_memory_write(&kp, &mem, author).expect("canonical row signs");
    let mut relayed = mem.clone();
    relayed.created_at = postgres_round_trip(&mem.created_at);
    assert_eq!(
        relayed.created_at, mem.created_at,
        "the canonical form is a postgres fixpoint"
    );
    put_write_sig(&mut relayed, &sig);
    apply_inbound_write_attestation(
        &mut relayed,
        author,
        "ai:relay",
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        true,
    )
    .expect("#3422: a canonical pg-authored row must re-verify at the receiver");
    assert_eq!(relayed.metadata["attest_level"], "agent_attested");
}

/// A forged/tampered presented signature is rejected unconditionally
/// (even under the permissive default).
#[test]
fn write_attestation_forged_sig_rejected_1464() {
    let author = "ai:curator";
    let kp = keypair::generate(author).unwrap();
    let mut mem = wsig_mem(author);
    let mut sig = attest::sign_memory_write(&kp, &mem, author).unwrap();
    sig[0] ^= 0xFF; // flip a byte
    put_write_sig(&mut mem, &sig);
    let err = apply_inbound_write_attestation(
        &mut mem,
        author,
        "ai:relay",
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        false,
    );
    assert!(err.is_err(), "forged signature must be rejected");
}

/// An unsigned relayed write keeps `attest_level=claimed` under the
/// permissive default — and a peer-asserted `agent_attested` in the
/// inbound metadata is overridden to `claimed` (a peer cannot self-assert
/// attestation).
#[test]
fn write_attestation_unsigned_stays_claimed_permissive_1464() {
    let author = "ai:curator";
    let kp = keypair::generate(author).unwrap();
    let mut mem = wsig_mem(author);
    // Peer lies: claims agent_attested with no signature.
    mem.metadata.as_object_mut().unwrap().insert(
        "attest_level".to_string(),
        serde_json::json!("agent_attested"),
    );
    apply_inbound_write_attestation(
        &mut mem,
        author,
        "ai:relay",
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        false,
    )
    .expect("unsigned permissive must pass");
    assert_eq!(mem.metadata["attest_level"], "claimed");
}

// ---- #2715 (CB-11 / B-4) per-write attestation on the federation PULL
//      paths (serve catch-up puller + sync-daemon), via
//      `attest_inbound_pull_memory` — the read-direction sibling gate ----

/// Serialize the `AI_MEMORY_KEY_DIR` mutation these tests need (the pull
/// gate resolves the author key from the on-disk enrolled key store) with
/// every other key-dir test in the process.
struct KeyDirEnvGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev: Option<std::ffi::OsString>,
}
#[allow(unsafe_code)]
impl KeyDirEnvGuard {
    fn set(dir: &std::path::Path) -> Self {
        let lock = keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = std::env::var_os(keypair::KEY_DIR_ENV);
        // SAFETY: single-threaded test mutation, serialized by the lock held
        // for this guard's lifetime.
        unsafe { std::env::set_var(keypair::KEY_DIR_ENV, dir) };
        Self { _lock: lock, prev }
    }
}
#[allow(unsafe_code)]
impl Drop for KeyDirEnvGuard {
    fn drop(&mut self) {
        unsafe {
            match self.prev.take() {
                Some(v) => std::env::set_var(keypair::KEY_DIR_ENV, v),
                None => std::env::remove_var(keypair::KEY_DIR_ENV),
            }
        }
    }
}

#[test]
fn historical_registry_miss_never_falls_back_to_current_keydir_3464() {
    let dir = crate::identity::test_key_dir::private_tempdir();
    let author = "history-gap-author";
    let kp = keypair::generate(author).expect("gen");
    keypair::save(&kp, dir.path()).expect("enroll keydir key");
    let _guard = KeyDirEnvGuard::set(dir.path());

    let history_miss = historical_author_key_or_warn(
        Ok::<_, &str>(crate::storage::AttestationPubkeyAt {
            candidate_pubkeys_b64: Vec::new(),
            revoked_pubkeys_b64: Vec::new(),
            history_exists: true,
        }),
        author,
    );
    assert!(
        history_miss
            .as_ref()
            .is_some_and(|keys| keys.candidate_pubkeys_b64.is_empty()),
        "a history gap remains authoritative and carries no fallback candidate"
    );

    let legacy = historical_author_key_or_warn(
        Ok::<_, &str>(crate::storage::AttestationPubkeyAt {
            candidate_pubkeys_b64: Vec::new(),
            revoked_pubkeys_b64: Vec::new(),
            history_exists: false,
        }),
        author,
    );
    assert_eq!(
        legacy
            .as_ref()
            .and_then(|keys| keys.candidate_pubkeys_b64.first())
            .map(String::as_str),
        Some(kp.public_base64().as_str()),
        "the key-dir fallback remains available only to a zero-history identity"
    );
}

/// A VALID presented `write_signature`, verified against the author's
/// locally-enrolled key, upgrades a pulled row to `agent_attested` and is
/// applied. (The key source is the on-disk store, resolved by the gate
/// itself — not passed in, unlike the push-side tests above.)
#[test]
fn pull_attestation_valid_sig_upgrades_and_applies_2715() {
    let dir = crate::identity::test_key_dir::private_tempdir();
    let author = "alice";
    let kp = keypair::generate(author).expect("gen");
    keypair::save(&kp, dir.path()).expect("enroll alice");
    let _g = KeyDirEnvGuard::set(dir.path());

    let mut mem = wsig_mem(author);
    let sig = attest::sign_memory_write(&kp, &mem, author).expect("sign");
    put_write_sig(&mut mem, &sig);
    let author_key = resolve_author_bound_key(None, author);

    let zero = PeerAttestationConfig::default();
    assert!(
        attest_inbound_pull_memory(
            &mut mem,
            "peer-pull-2715",
            &zero,
            legacy_attestation_resolution(author_key.as_deref()).as_ref(),
        ),
        "a validly-signed pulled row must be applied"
    );
    assert_eq!(
        mem.metadata["attest_level"], "agent_attested",
        "a verified write_signature upgrades the pulled row to agent_attested"
    );
}

#[test]
fn pull_and_catchup_strip_registration_key_before_attestation_3464() {
    let author = "ai:registration-author";
    let kp = keypair::generate(author).expect("keypair");
    let mut mem = signed_registration(author, &kp, true);
    let zero = PeerAttestationConfig::default();
    assert!(
        sanitize_and_attest_inbound_pull_memory(
            &mut mem,
            author,
            &zero,
            legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        ),
        "the stale signature is removed before verification, so pull safely downgrades"
    );
    assert!(
        mem.metadata
            .get(crate::models::field_names::AGENT_PUBKEY)
            .is_none()
    );
    let content: serde_json::Value =
        serde_json::from_str(&mem.content).expect("stripped registration mirror");
    assert!(
        content
            .get(crate::models::field_names::AGENT_PUBKEY)
            .is_none()
    );
    assert_eq!(content[crate::models::field_names::ATTEST_LEVEL], "claimed");
    assert!(
        mem.metadata
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_none(),
        "sanitization must remove the now-stale signature"
    );
    assert_eq!(
        mem.metadata[crate::models::field_names::ATTEST_LEVEL],
        "claimed"
    );
}

#[test]
fn pull_unsigned_and_malformed_rows_skip_history_resolution_3464() {
    let author = "ai:history-dos-3464";
    let mut unsigned = wsig_mem(author);
    unsigned.created_at = "attacker-controlled-not-rfc3339".to_string();
    sanitize_inbound_pull_memory(&mut unsigned).expect("clean unsigned");
    assert!(
        crate::identity::attest::presented_attestation_author_needing_bound_key(&unsigned, None,)
            .is_none(),
        "an unsigned row must not parse its timestamp through key history"
    );
    let zero = PeerAttestationConfig::default();
    assert!(
        attest_inbound_pull_memory(&mut unsigned, author, &zero, None),
        "the self-authored unsigned federation row keeps its established claimed disposition"
    );

    let mut malformed = wsig_mem(author);
    malformed.created_at = "attacker-controlled-not-rfc3339".to_string();
    malformed
        .metadata
        .as_object_mut()
        .expect("metadata")
        .insert(
            crate::models::field_names::WRITE_SIGNATURE.to_string(),
            serde_json::Value::String("not base64!!!".to_string()),
        );
    sanitize_inbound_pull_memory(&mut malformed).expect("clean malformed");
    assert!(
        crate::identity::attest::presented_attestation_author_needing_bound_key(&malformed, None,)
            .is_none(),
        "a malformed signature must be refused without a history/timestamp lookup"
    );
    assert!(
        !attest_inbound_pull_memory(&mut malformed, "peer-pull-3464", &zero, None),
        "a presented malformed signature is refused per row, never downgraded"
    );
}

#[test]
fn http_push_strips_registration_key_before_attestation_3464() {
    let author = "ai:registration-author-push";
    let kp = keypair::generate(author).expect("keypair");
    let mut mem = signed_registration(author, &kp, true);
    strip_federated_pubkey_binding_or_warn(&mut mem);
    let result = apply_inbound_write_attestation(
        &mut mem,
        author,
        "ai:relay",
        Some(author),
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref(),
        false,
    );
    assert!(
        result.is_ok(),
        "HTTP push may accept only after stripping and honest downgrade"
    );
    assert!(!row_is_agent_attested(&mem));
    assert!(
        mem.metadata
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_none()
    );
    let content: serde_json::Value =
        serde_json::from_str(&mem.content).expect("stripped registration mirror");
    assert_eq!(content[crate::models::field_names::ATTEST_LEVEL], "claimed");
}

#[test]
fn clean_signed_registration_still_attests_after_sanitization_3464() {
    let author = "ai:registration-author-clean";
    let kp = keypair::generate(author).expect("keypair");
    let mut mem = signed_registration(author, &kp, false);
    let zero = PeerAttestationConfig::default();
    assert!(sanitize_and_attest_inbound_pull_memory(
        &mut mem,
        "peer-pull-3464",
        &zero,
        legacy_attestation_resolution(Some(&pk_b64(&kp))).as_ref()
    ));
    assert!(row_is_agent_attested(&mem));
}

/// THE SECURITY CORE: a FORGED presented signature (present but not
/// verifiable against the author's enrolled key) is REFUSED on the pull
/// path — the forgery a peer could previously smuggle through the catch-up
/// door that `/sync/push` would have rejected (#2715 B-4). No `.is_ok()`
/// masking — the gate returns `false` on the explicit `Err`.
#[test]
fn pull_attestation_forged_sig_refused_2715() {
    let dir = crate::identity::test_key_dir::private_tempdir();
    let author = "alice";
    let kp = keypair::generate(author).expect("gen");
    keypair::save(&kp, dir.path()).expect("enroll alice");
    let _g = KeyDirEnvGuard::set(dir.path());

    let mut mem = wsig_mem(author);
    let mut sig = attest::sign_memory_write(&kp, &mem, author).expect("sign");
    sig[0] ^= 0xFF; // forge
    put_write_sig(&mut mem, &sig);
    let author_key = resolve_author_bound_key(None, author);

    let zero = PeerAttestationConfig::default();
    assert!(
        !attest_inbound_pull_memory(
            &mut mem,
            "peer-pull-2715",
            &zero,
            legacy_attestation_resolution(author_key.as_deref()).as_ref(),
        ),
        "a forged write_signature on the pull path must be REFUSED (skip the row)"
    );
}

/// An UNSIGNED pulled row is accept-and-FLAGGED: it lands `claimed`
/// (DEGRADE, never corrupt — the pull direction has no attested relayer to
/// hold accountable), and is applied. A peer-asserted `agent_attested` is
/// overridden to `claimed` (a peer cannot self-assert attestation).
#[test]
fn pull_attestation_unsigned_lands_claimed_2715() {
    let dir = crate::identity::test_key_dir::private_tempdir();
    let author = "alice";
    let kp = keypair::generate(author).expect("gen");
    keypair::save(&kp, dir.path()).expect("enroll alice");
    let _g = KeyDirEnvGuard::set(dir.path());

    let mut mem = wsig_mem(author);
    // Peer lies: claims agent_attested with no signature.
    mem.metadata.as_object_mut().unwrap().insert(
        "attest_level".to_string(),
        serde_json::json!("agent_attested"),
    );
    let author_key = resolve_author_bound_key(None, author);

    let zero = PeerAttestationConfig::default();
    // Third-party unsigned row is refused under strict require_write_sig=true (#10830 SEC-P0-3).
    assert!(
        !attest_inbound_pull_memory_with_policy(
            &mut mem,
            "peer-relay-2715",
            &zero,
            legacy_attestation_resolution(author_key.as_deref()).as_ref(),
            true,
        ),
        "SEC-P0-3: unsigned third-party pulled row must be refused when require_write_sig=true"
    );
    // Under permissive opt-out (require_write_sig=false), it lands claimed and overrides self-assertion.
    assert!(
        attest_inbound_pull_memory_with_policy(
            &mut mem,
            "peer-relay-2715",
            &zero,
            legacy_attestation_resolution(author_key.as_deref()).as_ref(),
            false,
        ),
        "an unsigned pulled row under require_write_sig=false is accepted (flagged claimed)"
    );
    assert_eq!(
        mem.metadata["attest_level"], "claimed",
        "unsigned pulled row must be flagged claimed, overriding the peer's self-assertion"
    );
}

/// #10646 G-04 — an author-less pulled row (`metadata.agent_id` absent) is
/// refused fail-closed under `require_write_sig = true` (default v1.0.0
/// posture), and accepted only under `require_write_sig = false` (staged
/// rollout, where the caller then applies `maybe_quarantine_unattributed`).
#[test]
fn pull_attestation_no_author_applies_unchanged_2715() {
    let mut mem = Memory {
        id: "m-2715-no-author".to_string(),
        namespace: "team/alpha".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        created_at: "2026-06-01T12:00:00+00:00".to_string(),
        metadata: serde_json::json!({}),
        ..Memory::default()
    };
    let zero = PeerAttestationConfig::default();
    assert!(
        !attest_inbound_pull_memory_with_policy(&mut mem, "peer-pull-2715", &zero, None, true),
        "#10646 G-04: author-less pulled row must be refused when require_write_sig=true"
    );
    assert!(
        attest_inbound_pull_memory_with_policy(&mut mem, "peer-pull-2715", &zero, None, false),
        "staged rollout (require_write_sig=false) accepts author-less row for quarantine gate"
    );
}

/// Wave-2 B4 + #10646 G-04 — omitting `agent_id` cannot self-assert
/// `agent_attested`: refused under `require_write_sig = true`, and
/// downgraded to `claimed` under `require_write_sig = false`.
#[test]
fn pull_attestation_no_author_strips_self_asserted_agent_attested_b4() {
    let mut mem = Memory {
        id: "m-b4-no-author-attest".to_string(),
        namespace: "team/alpha".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        created_at: "2026-06-01T12:00:00+00:00".to_string(),
        metadata: serde_json::json!({ "attest_level": "agent_attested" }),
        ..Memory::default()
    };
    let zero = PeerAttestationConfig::default();
    assert!(
        !attest_inbound_pull_memory_with_policy(&mut mem, "peer-pull-b4", &zero, None, true),
        "#10646 G-04: author-less row refused under strict write-sig"
    );
    assert!(
        attest_inbound_pull_memory_with_policy(&mut mem, "peer-pull-b4", &zero, None, false),
        "staged rollout applies author-less row"
    );
    assert_eq!(
        mem.metadata["attest_level"], "claimed",
        "author-less inbound must not land agent_attested"
    );
}

/// Wave-2 B4 — author-less pull still receive-redacts. A credential under
/// a `*_b64` key (sk-/ghp_/AKIA/PEM/Bearer) is screened; JWT / clean b64
/// survive. Omitting agent_id must not skip `redact_inbound_before_attestation`.
#[test]
fn pull_attestation_no_author_receive_redacts_credential_under_b64_b4() {
    crate::secret_screen::set_screen_mode(crate::secret_screen::SecretScreenMode::Redact);
    let sk = "sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56";
    let ghp = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let akia = "AKIAIOSFODNN7EXAMPLE";
    let bearer = "Bearer 7f3a9c2e1b8d4f6a0c5e9b2d7a1f4c8e3b";
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEbody+AAAA\n-----END RSA PRIVATE KEY-----";
    let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhaTp0ZXN0IiwiaWF0IjoxNzAwMDAwMDAwfQ.aGVsbG8td29ybGQtc2lnbmF0dXJl";
    let sig = "MEUCIQDk3l2bQm9xY7vN4pR8sT1uW0zA6cF5gH7jK9lM2nO3pQ==";
    let mut mem = Memory {
        id: "m-b4-no-author-secret".to_string(),
        namespace: "team/alpha".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        created_at: "2026-06-01T12:00:00+00:00".to_string(),
        metadata: serde_json::json!({
            "attestation_b64": jwt,
            "host_signature_b64": sig,
            "api_key_b64": sk,
            "github_b64": ghp,
            "aws_b64": akia,
            "bearer_b64": bearer,
            "pem_b64": pem,
        }),
        ..Memory::default()
    };
    let zero = PeerAttestationConfig::default();
    assert!(
        attest_inbound_pull_memory_with_policy(&mut mem, "peer-pull-b4", &zero, None, false),
        "staged rollout author-less credential row is redacted before apply"
    );
    assert_eq!(
        mem.metadata
            .get("attestation_b64")
            .and_then(serde_json::Value::as_str),
        Some(jwt),
        "JWT string leaf must survive receive"
    );
    assert_eq!(
        mem.metadata
            .get("host_signature_b64")
            .and_then(serde_json::Value::as_str),
        Some(sig),
        "bare-base64 signature must survive receive"
    );
    let leaked = mem.metadata.to_string();
    assert!(!leaked.contains(sk), "sk- under *_b64 must not persist");
    assert!(!leaked.contains(ghp), "ghp_ under *_b64 must not persist");
    assert!(!leaked.contains(akia), "AKIA under *_b64 must not persist");
    assert!(
        !leaked.contains("7f3a9c2e1b8d4f6a0c5e9b2d7a1f4c8e3b"),
        "Bearer token under *_b64 must not persist"
    );
    assert!(
        !leaked.contains("MIIEbody"),
        "PEM under *_b64 must not persist"
    );
    assert!(
        leaked.contains(crate::secret_screen::REDACTION_PLACEHOLDER),
        "credential-shaped *_b64 string must be redacted; got {leaked}"
    );
}

/// #2966 — serializes the two tests that observe the process-global
/// `ai_memory_fed_quarantined_unattributed_total` counter so their exact
/// delta assertions cannot race each other's increments (the only two
/// callers of `maybe_quarantine_unattributed` in the lib test binary).
static QUARANTINE_METRIC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn route_in_quarantines_only_unattributed_and_only_when_enabled() {
    use crate::models::LifecycleState;
    let _guard = QUARANTINE_METRIC_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    // Knob OFF (permissive): a claimed (unattributed) row stays Open.
    let mut claimed = wsig_mem("ai:curator");
    claimed
        .metadata
        .as_object_mut()
        .unwrap()
        .insert("attest_level".to_string(), serde_json::json!("claimed"));
    maybe_quarantine_unattributed(&mut claimed, false);
    assert_eq!(claimed.lifecycle_state, LifecycleState::Open);

    // Knob ON + claimed → quarantined.
    maybe_quarantine_unattributed(&mut claimed, true);
    assert_eq!(claimed.lifecycle_state, LifecycleState::Quarantined);
    assert!(!row_is_agent_attested(&claimed));

    // Knob ON but agent_attested → NOT quarantined (provenance present).
    let mut attested = wsig_mem("ai:curator");
    attested.metadata.as_object_mut().unwrap().insert(
        "attest_level".to_string(),
        serde_json::json!("agent_attested"),
    );
    assert!(row_is_agent_attested(&attested));
    maybe_quarantine_unattributed(&mut attested, true);
    assert_eq!(attested.lifecycle_state, LifecycleState::Open);
}

/// #2966 (L6 5-agent vote `4d3ea1c5`) — the route-IN quarantine must be
/// OBSERVABLE, not a silent hide (#2444). Assert the Prometheus counter
/// `ai_memory_fed_quarantined_unattributed_total` increments once per row
/// actually quarantined, and does NOT move on the byte-identical no-op
/// paths (knob OFF, or knob ON but the row is agent-attested).
#[test]
fn quarantine_increments_counter_only_on_actual_quarantine_2966() {
    use crate::models::LifecycleState;
    let _guard = QUARANTINE_METRIC_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let base = crate::metrics::fed_quarantined_unattributed_count();

    // Knob OFF: byte-identical no-op — row stays Open, counter unmoved.
    let mut off = wsig_mem("ai:curator");
    off.metadata
        .as_object_mut()
        .unwrap()
        .insert("attest_level".to_string(), serde_json::json!("claimed"));
    maybe_quarantine_unattributed(&mut off, false);
    assert_eq!(off.lifecycle_state, LifecycleState::Open);
    assert_eq!(
        crate::metrics::fed_quarantined_unattributed_count(),
        base,
        "knob OFF must not touch the quarantine counter"
    );

    // Knob ON + unattributed → quarantined AND counter += 1.
    let mut claimed = wsig_mem("ai:curator");
    claimed
        .metadata
        .as_object_mut()
        .unwrap()
        .insert("attest_level".to_string(), serde_json::json!("claimed"));
    maybe_quarantine_unattributed(&mut claimed, true);
    assert_eq!(claimed.lifecycle_state, LifecycleState::Quarantined);
    assert_eq!(
        crate::metrics::fed_quarantined_unattributed_count(),
        base + 1,
        "an actual quarantine must increment the counter exactly once"
    );

    // Knob ON but agent_attested → NOT quarantined, counter unmoved.
    let mut attested = wsig_mem("ai:curator");
    attested.metadata.as_object_mut().unwrap().insert(
        "attest_level".to_string(),
        serde_json::json!("agent_attested"),
    );
    maybe_quarantine_unattributed(&mut attested, true);
    assert_eq!(attested.lifecycle_state, LifecycleState::Open);
    assert_eq!(
        crate::metrics::fed_quarantined_unattributed_count(),
        base + 1,
        "an agent-attested row must not increment the counter"
    );
}
