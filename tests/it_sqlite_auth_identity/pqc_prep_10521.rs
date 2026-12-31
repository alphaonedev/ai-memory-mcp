// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` (`PQC-P1-1..4`) — SQLite integration tests for:
//! - `PQC-P1-1`: `agent_pubkey_history` & `agent_pubkey_challenges` `suite_id` +
//!   suite-aware `pubkey_b64` `CHECK` constraints (fresh AND upgraded legacy DBs).
//! - `PQC-P1-3`: `signed_events.suite_id` & `agent_lineage.suite_id` persistence
//!   + fail-closed rejection on unsupported `suite_id != 0`.
//! - `PQC-P1-4`: CLI `ai-memory keys rotate-recovery` (`--dry-run`, real run,
//!   JSON output, fail-closed on missing target flags).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use rusqlite::params;

fn ed25519_pubkey_b64(seed: u8) -> String {
    URL_SAFE_NO_PAD.encode([seed; 32])
}

fn mldsa65_pubkey_b64(seed: u8) -> String {
    URL_SAFE_NO_PAD.encode(vec![seed; 1952])
}

fn hybrid_pubkey_b64(seed: u8) -> String {
    URL_SAFE_NO_PAD.encode(vec![seed; 1984])
}

#[test]
fn sqlite_pubkey_history_and_challenges_suite_aware_check_pqc_p1_1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("pqc_p1_1.db");
    let conn = ai_memory::db::open(&db_path).expect("open fresh db");

    let ed_pk = ed25519_pubkey_b64(1);
    let mldsa_pk = mldsa65_pubkey_b64(2);
    let hybrid_pk = hybrid_pubkey_b64(3);
    let future_pk = URL_SAFE_NO_PAD.encode(vec![4u8; 2592]);

    assert_eq!(ed_pk.len(), 43);
    assert_eq!(mldsa_pk.len(), 2603);
    assert_eq!(hybrid_pk.len(), 2646);

    // Valid suite-aware inserts across suites 0, 1, 2, and future suite 3.
    for (ver, suite_id, pk) in [
        (1i64, 0i32, ed_pk.as_str()),
        (2, 1, mldsa_pk.as_str()),
        (3, 2, hybrid_pk.as_str()),
        (4, 3, future_pk.as_str()),
    ] {
        conn.execute(
            "INSERT INTO agent_pubkey_history
                (agent_id, version, suite_id, pubkey_b64, bind_authority, bound_at, superseded_at)
             VALUES ('ai:pqc-agent', ?1, ?2, ?3, 'possession_proof', '2026-12-25T00:00:00Z',
                     CASE WHEN ?1 < 4 THEN '2026-12-25T00:01:00Z' ELSE NULL END)",
            params![ver, suite_id, pk],
        )
        .unwrap_or_else(|e| panic!("valid suite_id={suite_id} insert failed: {e}"));
    }

    let versions =
        ai_memory::storage::agent_pubkey_versions(&conn, "ai:pqc-agent").expect("read versions");
    assert_eq!(versions.len(), 4);
    assert_eq!(versions[0].suite_id, 0);
    assert_eq!(versions[1].suite_id, 1);
    assert_eq!(versions[2].suite_id, 2);
    assert_eq!(versions[3].suite_id, 3);

    // Invalid combinations MUST fail the CHECK constraint fail-closed.
    let bad_hybrid_trailing = format!("{}B", &hybrid_pk[..hybrid_pk.len() - 1]);
    let bad_cases: &[(i32, &str, &str)] = &[
        (0, &mldsa_pk, "suite 0 must reject 2603-char ML-DSA-65 key"),
        (1, &ed_pk, "suite 1 must reject 43-char Ed25519 key"),
        (2, &ed_pk, "suite 2 must reject 43-char Ed25519 key"),
        (
            2,
            &bad_hybrid_trailing,
            "suite 2 must reject non-canonical trailing bit",
        ),
        (-1, &ed_pk, "negative suite_id must fail CHECK"),
        (
            0,
            "bad+char/not_url_safe_at_all_43_chars_longA",
            "non-base64url chars must fail",
        ),
    ];
    for (idx, (suite_id, pk, label)) in bad_cases.iter().enumerate() {
        let ver = 100 + i64::try_from(idx).expect("idx fits i64");
        let res = conn.execute(
            "INSERT INTO agent_pubkey_history
                (agent_id, version, suite_id, pubkey_b64, bind_authority, bound_at, superseded_at)
             VALUES ('ai:pqc-bad', ?1, ?2, ?3, 'possession_proof', '2026-12-25T00:00:00Z',
                     '2026-12-25T00:01:00Z')",
            params![ver, suite_id, pk],
        );
        assert!(res.is_err(), "{label}");
    }

    // Same suite-aware CHECK holds on agent_pubkey_challenges.
    conn.execute(
        "INSERT INTO agent_pubkey_challenges
            (challenge_id, agent_id, suite_id, pubkey_b64, nonce, issued_at, expires_at, issuer_daemon_id)
         VALUES ('c-mldsa', 'ai:pqc-agent', 1, ?1, 'nonce-mldsa', '2026-12-25T00:00:00Z',
                 '2026-12-25T01:00:00Z', 'daemon-1')",
        params![mldsa_pk],
    )
    .expect("ML-DSA-65 challenge accepted");
    assert!(
        conn.execute(
            "INSERT INTO agent_pubkey_challenges
                (challenge_id, agent_id, suite_id, pubkey_b64, nonce, issued_at, expires_at, issuer_daemon_id)
             VALUES ('c-bad', 'ai:pqc-agent', 0, ?1, 'nonce-bad', '2026-12-25T00:00:00Z',
                     '2026-12-25T01:00:00Z', 'daemon-1')",
            params![mldsa_pk],
        )
        .is_err(),
        "suite 0 challenge must still reject ML-DSA-65 pubkey"
    );
}

#[test]
fn sqlite_legacy_v97_table_upgrades_in_place_preserving_rows_pqc_p1_1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("legacy_v97.db");
    let ed_pk = ed25519_pubkey_b64(7);
    let mldsa_pk = mldsa65_pubkey_b64(8);

    // 1. Open normally, then replace agent_pubkey_history with the legacy
    //    pre-PQC strict 43-char table (without suite_id) containing 1 row.
    {
        let conn = ai_memory::db::open(&db_path).expect("seed db");
        conn.execute_batch(
            "DROP TABLE agent_pubkey_history;
             CREATE TABLE agent_pubkey_history (
                 agent_id       TEXT    NOT NULL,
                 version        INTEGER NOT NULL,
                 pubkey_b64     TEXT    NOT NULL CHECK (
                     length(pubkey_b64) = 43 AND pubkey_b64 NOT GLOB '*[^A-Za-z0-9_-]*'
                 ),
                 bind_authority TEXT    NOT NULL,
                 proof_nonce    TEXT,
                 bound_at       TEXT    NOT NULL,
                 superseded_at  TEXT,
                 revoked_at     TEXT,
                 compromised_from TEXT,
                 PRIMARY KEY (agent_id, version)
             );",
        )
        .expect("install legacy pre-PQC table");
        conn.execute(
            "INSERT INTO agent_pubkey_history
                (agent_id, version, pubkey_b64, bind_authority, bound_at, superseded_at)
             VALUES ('ai:legacy', 1, ?1, 'possession_proof', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z')",
            params![ed_pk],
        )
        .expect("insert legacy ed25519 row");
    }

    // 2. Reopen via db::open — post-ladder PQC upgrade rebuilds in-place!
    let conn = ai_memory::db::open(&db_path).expect("reopen upgraded db");
    let preserved =
        ai_memory::storage::agent_pubkey_versions(&conn, "ai:legacy").expect("read preserved");
    assert_eq!(preserved.len(), 1);
    assert_eq!(preserved[0].pubkey_b64, ed_pk);
    assert_eq!(preserved[0].suite_id, 0);

    // Now inserting an ML-DSA-65 key (suite_id=1) succeeds on the upgraded DB.
    conn.execute(
        "INSERT INTO agent_pubkey_history
            (agent_id, version, suite_id, pubkey_b64, bind_authority, bound_at, superseded_at)
         VALUES ('ai:legacy', 2, 1, ?1, 'lineage_succession', '2026-12-25T00:00:00Z', NULL)",
        params![mldsa_pk],
    )
    .expect("upgraded legacy table accepts ML-DSA-65 pubkey");
}

#[test]
fn sqlite_signed_events_suite_id_tamper_fails_verify_chain_pqc_p1_3() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("se_suite.db");
    let conn = ai_memory::db::open(&db_path).expect("open db");

    let sk = SigningKey::from_bytes(&[61u8; 32]);
    let vk = sk.verifying_key();
    let ph = ai_memory::signed_events::payload_hash(b"op-payload");
    let sig = sk.sign(&ph).to_bytes().to_vec();

    let ev = ai_memory::signed_events::SignedEvent {
        id: "ev-pqc-1".to_string(),
        agent_id: "operator".to_string(),
        event_type: "governance.rule_upsert".to_string(),
        payload_hash: ph,
        signature: Some(sig),
        attest_level: "operator_signed".to_string(),
        timestamp: "2026-12-25T00:00:00Z".to_string(),
        key_id: Some(ai_memory::identity::row_attest_anchor::key_id_of(&vk)),
        suite_id: 0,
        ..ai_memory::signed_events::SignedEvent::default()
    };
    ai_memory::signed_events::append_signed_event(&conn, &ev).expect("append");

    let ring = ai_memory::signed_events::AuditKeyRing::from_primaries(None, None, Some(&vk));
    let clean = ai_memory::signed_events::verify_chain_with_keyring(&conn, None, &ring)
        .expect("verify clean");
    assert!(clean.chain_holds());
    assert_eq!(clean.signature_failures, Vec::<i64>::new());

    // Tamper suite_id -> 1 (unsupported PQC suite): verifier MUST fail closed!
    conn.execute(
        "UPDATE signed_events SET suite_id = 1 WHERE id = 'ev-pqc-1'",
        [],
    )
    .expect("tamper suite_id");
    let tampered = ai_memory::signed_events::verify_chain_with_keyring(&conn, None, &ring)
        .expect("verify tampered");
    assert_eq!(tampered.signature_failures, vec![1]);
}

#[test]
fn cli_keys_rotate_recovery_dry_run_and_execute_pqc_p1_4() {
    use ai_memory::cli::CliOutput;
    use ai_memory::cli::keys::{KeysAction, KeysArgs};

    fn private_0700_tempdir() -> tempfile::TempDir {
        let mut b = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            b.permissions(std::fs::Permissions::from_mode(0o700));
        }
        b.tempdir().expect("allocate private temp dir")
    }

    let key_dir = private_0700_tempdir();
    let offnode = private_0700_tempdir();
    let old_priv = offnode.path().join("old-rec.priv");
    let new_priv = offnode.path().join("new-rec.priv");
    let db_path = offnode.path().join("dummy.db");
    let mut cfg = ai_memory::config::AppConfig::default();
    cfg.encryption.get_or_insert_with(Default::default).at_rest = Some(true);

    // Provision recovery key + at-rest key + escrow via `keys init`.
    let mut init_out = Vec::new();
    let mut init_err = Vec::new();
    let mut init_io = CliOutput {
        stdout: &mut init_out,
        stderr: &mut init_err,
    };
    ai_memory::cli::keys::run(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.path().to_path_buf()),
            store_url: None,
            action: KeysAction::Init {
                host: Some("127.0.0.1".to_string()),
                dry_run: false,
                recovery_key_out: Some(old_priv.clone()),
                with_operator: false,
            },
        },
        true,
        Some("ai:cli-rot"),
        &cfg,
        &mut init_io,
    )
    .expect("cli keys init");

    // Dry run via CLI handler.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    ai_memory::cli::keys::run(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.path().to_path_buf()),
            store_url: None,
            action: KeysAction::RotateRecovery {
                old_recovery_key: old_priv.clone(),
                new_recovery_key_out: Some(new_priv.clone()),
                new_recovery_pub: None,
                dry_run: true,
            },
        },
        true,
        Some("ai:cli-rot"),
        &cfg,
        &mut out,
    )
    .expect("cli dry-run rotate-recovery");
    let dry_json: serde_json::Value = serde_json::from_slice(&stdout).expect("parse dry-run json");
    assert_eq!(dry_json["dry_run"], true);
    assert!(!new_priv.exists());

    // Real run via CLI handler.
    stdout.clear();
    stderr.clear();
    let mut out2 = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    ai_memory::cli::keys::run(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.path().to_path_buf()),
            store_url: None,
            action: KeysAction::RotateRecovery {
                old_recovery_key: old_priv.clone(),
                new_recovery_key_out: Some(new_priv.clone()),
                new_recovery_pub: None,
                dry_run: false,
            },
        },
        true,
        Some("ai:cli-rot"),
        &cfg,
        &mut out2,
    )
    .expect("cli real rotate-recovery");
    let real_json: serde_json::Value = serde_json::from_slice(&stdout).expect("parse real json");
    assert_eq!(real_json["dry_run"], false);
    assert!(new_priv.is_file());

    // Missing both target flags fails closed.
    let mut out3 = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = ai_memory::cli::keys::run(
        &db_path,
        KeysArgs {
            key_dir: Some(key_dir.path().to_path_buf()),
            store_url: None,
            action: KeysAction::RotateRecovery {
                old_recovery_key: new_priv,
                new_recovery_key_out: None,
                new_recovery_pub: None,
                dry_run: false,
            },
        },
        false,
        Some("ai:cli-rot"),
        &cfg,
        &mut out3,
    )
    .expect_err("missing target must refuse");
    assert!(format!("{err:#}").contains("--new-recovery-key-out"));
}

#[test]
fn sqlite_lineage_rejects_tampered_suite_id_and_roundtrips_read_lineage_since_b1() {
    use ai_memory::identity::lineage::{
        CustodyClass, InboundLineageOutcome, LineageReason, LineageRecord, WireLineageRecord,
        ZERO_PREV_HASH, pubkey_b64,
    };
    use ai_memory::storage as db;
    use ed25519_dalek::{Signer as _, SigningKey};

    let mut tmp_builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        tmp_builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let tmp = tmp_builder.tempdir().expect("allocate private temp dir");
    let db_path = tmp.path().join("pqc_b1_lineage.db");
    let conn = db::open(&db_path).expect("open sqlite db");

    let sk = SigningKey::from_bytes(&[93u8; 32]);
    let vk = sk.verifying_key();
    let pk = pubkey_b64(&vk);
    let agent_id = "ai:sqlite-b1-lin";

    // Register agent in `_agents` and bind `sk` as its local trust anchor.
    let reg = ai_memory::models::Memory {
        id: "reg-b1-lin".to_string(),
        namespace: ai_memory::models::AGENTS_NAMESPACE.to_string(),
        title: ai_memory::models::agent_registration_title(agent_id),
        content: "{}".to_string(),
        metadata: serde_json::json!({}),
        created_at: "2026-12-25T00:00:00Z".to_string(),
        updated_at: "2026-12-25T00:00:00Z".to_string(),
        ..ai_memory::models::Memory::default()
    };
    db::insert(&conn, &reg).expect("register agent");
    db::bind_agent_pubkey_with_signing_key(&conn, agent_id, &sk).expect("bind agent pubkey");

    // 1. Inbound WireLineageRecord with tampered suite_id = 1 MUST be rejected (zero rows persisted).
    let tampered = LineageRecord {
        agent_id: agent_id.to_string(),
        epoch: 0,
        reason: LineageReason::Genesis,
        predecessor_pubkey_b64: pk.clone(),
        successor_pubkey_b64: pk.clone(),
        recovery_pubkey_b64: None,
        not_before: "2026-12-25T00:00:00Z".to_string(),
        prev_record_hash: ZERO_PREV_HASH.to_vec(),
        custody_class: CustodyClass::SoftwareFile,
        suspected_compromise_from_seq: None,
        guardian_set_id: None,
        recovery_threshold: None,
        suite_id: 1,
    };
    let tampered_sig = sk
        .sign(&tampered.signing_input().expect("tampered input"))
        .to_bytes()
        .to_vec();
    let tampered_wire = WireLineageRecord::from_record(
        &tampered,
        &tampered_sig,
        Some("2026-12-25T00:00:01Z".to_string()),
    );
    let outcome = db::apply_inbound_lineage_record(&conn, &tampered_wire)
        .expect("inbound apply returns typed outcome");
    assert!(
        matches!(outcome, InboundLineageOutcome::Rejected(ref msg) if msg.contains("unsupported algorithm suite 1")),
        "inbound lineage with suite_id=1 must be Rejected for unsupported suite, got {outcome:?}"
    );
    assert_eq!(
        db::read_lineage_since(&conn, None, 100).expect("read empty"),
        Vec::<WireLineageRecord>::new(),
        "rejected tampered suite_id must not persist any row"
    );

    // 2. Valid suite_id = 0 genesis lands cleanly, and `read_lineage_since` reads actual suite_id.
    let valid = LineageRecord {
        suite_id: 0,
        ..tampered
    };
    let valid_sig = sk
        .sign(&valid.signing_input().expect("valid input"))
        .to_bytes()
        .to_vec();
    let valid_wire = WireLineageRecord::from_record(
        &valid,
        &valid_sig,
        Some("2026-12-25T00:00:02Z".to_string()),
    );
    let applied = db::apply_inbound_lineage_record(&conn, &valid_wire).expect("apply valid");
    assert_eq!(applied, InboundLineageOutcome::Applied);

    let listed0 = db::read_lineage_since(&conn, None, 100).expect("read_lineage_since suite 0");
    assert_eq!(listed0.first().map(|w| w.suite_id), Some(0));

    // Update stored suite_id -> 2 directly in DB to prove read_lineage_since selects the real column
    // rather than hardcoding 0.
    conn.execute(
        "UPDATE agent_lineage SET suite_id = 2 WHERE agent_id = ?1 AND epoch = 0",
        rusqlite::params![agent_id],
    )
    .expect("set stored suite_id = 2");
    let listed2 = db::read_lineage_since(&conn, None, 100).expect("read_lineage_since suite 2");
    assert_eq!(listed2.first().map(|w| w.suite_id), Some(2));
}

#[test]
fn capabilities_advertises_active_tls_profile_and_config_parses_tls_section_10521() {
    let cfg: ai_memory::config::AppConfig =
        toml::from_str("schema_version = 2\n[tls]\nprofile = \"cnsa2\"\n")
            .expect("parse [tls] section");
    assert_eq!(
        cfg.tls.as_ref().and_then(|t| t.profile.as_deref()),
        Some("cnsa2")
    );
    let unknown = ai_memory::config::unknown_keys::find_unknown_keys(
        &toml::from_str("schema_version = 2\n[tls]\nprofile = \"interop\"\n").expect("toml"),
    );
    assert!(
        unknown.is_empty(),
        "[tls].profile must be accepted: {unknown:?}"
    );

    let tier = ai_memory::config::FeatureTier::Keyword.config();
    let caps_v2 = tier.capabilities();
    let tls_info = caps_v2
        .tls_profile
        .as_ref()
        .expect("Capabilities must advertise tls_profile");
    assert_eq!(tls_info.provider, "aws-lc-rs");
    assert_ne!(tls_info.profile, "");
    assert_ne!(tls_info.preferred_kx_group, "");

    let caps_v3 = caps_v2.to_v3(
        "summary".to_string(),
        "desc".to_string(),
        Vec::new(),
        None,
        None,
    );
    assert_eq!(caps_v3.tls_profile, caps_v2.tls_profile);
}

#[tokio::test]
async fn mtls_cnsa2_config_loader_requires_sha384_pins_and_accepts_valid_sha384_10521() {
    use ai_memory::tls::{
        CertPin, TlsProfile, load_mtls_rustls_config_with_profile, load_rustls_config_with_profile,
        rustls_pki_pem_iter_certs,
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate test cert");
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    let cert_pem = certified.cert.pem();
    std::fs::write(&cert_path, &cert_pem).expect("write cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write key");

    // Non-mTLS cnsa2 server config loads cleanly.
    let _ = load_rustls_config_with_profile(&cert_path, &key_path, TlsProfile::Cnsa2)
        .await
        .expect("cnsa2 non-mTLS server config");

    let cert_der = rustls_pki_pem_iter_certs(cert_pem.as_bytes()).expect("der")[0].clone();
    let CertPin::Sha256(fp256) = CertPin::sha256_of_der(cert_der.as_ref()) else {
        unreachable!()
    };
    let CertPin::Sha384(fp384) = CertPin::sha384_of_der(cert_der.as_ref()) else {
        unreachable!()
    };
    let hex256 = fp256.iter().fold(String::with_capacity(64), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    let hex384 = fp384.iter().fold(String::with_capacity(96), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    });

    // SHA-256-only allowlist MUST fail closed under cnsa2!
    let sha256_allow = dir.path().join("allow-sha256.txt");
    std::fs::write(&sha256_allow, format!("sha256:{hex256}\n")).expect("write sha256 allowlist");
    let err = load_mtls_rustls_config_with_profile(
        &cert_path,
        &key_path,
        &sha256_allow,
        TlsProfile::Cnsa2,
    )
    .await
    .expect_err("cnsa2 mTLS loader must reject sha256-only allowlist");
    assert!(
        format!("{err:#}").contains("requires SHA-384"),
        "expected SHA-384 refusal, got: {err:#}"
    );

    // Same SHA-256 allowlist loads under interop.
    let _ = load_mtls_rustls_config_with_profile(
        &cert_path,
        &key_path,
        &sha256_allow,
        TlsProfile::Interop,
    )
    .await
    .expect("interop accepts sha256 allowlist");

    // SHA-384 allowlist loads cleanly under cnsa2.
    let sha384_allow = dir.path().join("allow-sha384.txt");
    std::fs::write(&sha384_allow, format!("sha384:{hex384}\n")).expect("write sha384 allowlist");
    let _ = load_mtls_rustls_config_with_profile(
        &cert_path,
        &key_path,
        &sha384_allow,
        TlsProfile::Cnsa2,
    )
    .await
    .expect("cnsa2 accepts sha384 allowlist");
}

#[test]
fn envelope_v3_reseal_and_crypto_erase_end_to_end_10521() {
    use ai_memory::encryption::keystore::{FileKemKeyStore, KemKeyStore as _};
    use ai_memory::encryption::{
        ENVELOPE_V3_VERSION, EnvelopeV3Binding, EnvelopeV3Error, encrypt,
        envelope_is_crypto_erasable, envelope_v3_error, open_content, open_content_v3_in,
        reseal_v2_to_v3,
    };
    use x25519_dalek::{PublicKey, StaticSecret};

    let mut b = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        b.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = b.tempdir().expect("private key dir");
    let agent = "ai:it-pqc-v3";
    let mem_id = "mem-it-pqc-001";

    let x25519_secret = StaticSecret::random_from_rng(rand_core::OsRng);
    let x25519_public = PublicKey::from(&x25519_secret);
    let v2_bytes = encrypt("v2 secret upgraded to ML-KEM-1024", &x25519_public)
        .expect("encrypt v2")
        .to_bytes();

    // Provision ML-KEM-1024 keypair through the KemKeyStore trait and upgrade v2 -> v3.
    let store = FileKemKeyStore::new(dir.path());
    let mlkem_kp = store.get_or_create_keypair(agent).expect("mlkem keypair");
    assert!(store.public_key(agent).expect("pub").is_some());

    let binding = EnvelopeV3Binding::new(agent, mem_id);
    let v3_bytes = reseal_v2_to_v3(&v2_bytes, &x25519_secret, &mlkem_kp.public, binding)
        .expect("reseal v2 -> v3");
    assert_eq!(v3_bytes[0], ENVELOPE_V3_VERSION);
    assert!(envelope_is_crypto_erasable(&v3_bytes));

    let plain = open_content_v3_in(&v3_bytes, agent, mem_id, dir.path()).expect("open v3");
    assert_eq!(plain, "v2 secret upgraded to ML-KEM-1024");

    // Unbound `open_content` fails closed with BindingRequired.
    let unbound_err = open_content(&v3_bytes, agent).expect_err("unbound open must refuse 0x06");
    assert_eq!(
        envelope_v3_error(&unbound_err),
        Some(&EnvelopeV3Error::BindingRequired)
    );
    // Wrong memory_id AAD fails closed with AuthenticationFailed.
    let aad_err = open_content_v3_in(&v3_bytes, agent, "mem-wrong", dir.path())
        .expect_err("wrong memory_id must fail closed");
    assert_eq!(
        envelope_v3_error(&aad_err),
        Some(&EnvelopeV3Error::AuthenticationFailed)
    );
}
