// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::capability`.

#![allow(clippy::ptr_arg)]
use super::*;
use crate::cli::test_utils::TestEnv;
use crate::config::AppConfig;

fn key_dir(env: &TestEnv) -> PathBuf {
    env.db_path
        .parent()
        .expect("db path has a parent")
        .join("caps-keys")
}

fn args(key_dir: PathBuf, action: CapabilityAction) -> CapabilityArgs {
    CapabilityArgs {
        key_dir: Some(key_dir),
        action,
    }
}

fn seed_issuer(dir: &PathBuf, issuer: &str) {
    let kp = keypair::generate(issuer).expect("generate issuer keypair");
    keypair::save(&kp, dir).expect("save issuer keypair");
}

fn mint_flags(expires_at: Option<i64>) -> CaveatFlags {
    CaveatFlags {
        namespace_prefix: Some("team".to_string()),
        op_ceiling: Some("write".to_string()),
        expires_at,
        ..CaveatFlags::default()
    }
}

fn run_expect_token(env: &mut TestEnv, a: CapabilityArgs) -> String {
    let outcome = {
        let mut out = env.output();
        run(a, false, &AppConfig::default(), &mut out)
    };
    outcome.expect("command runs");
    let token = env.stdout_str().trim().to_string();
    assert!(
        token.starts_with("cap1:"),
        "the minted token must carry the cap1: prefix ({} bytes printed)",
        token.len()
    );
    token
}

#[test]
fn init_creates_owner_custody_is_idempotent_and_owner_can_mint() {
    // R9 (#1960) zero-config owner mint: init establishes the owner
    // keypair + caproot, is idempotent, and the owner can immediately
    // mint an attenuated token with NO [capabilities.issuers] config.
    let mut env = TestEnv::fresh();
    let dir = key_dir(&env);
    {
        let mut out = env.output();
        run(
            args(dir.clone(), CapabilityAction::Init),
            true,
            &AppConfig::default(),
            &mut out,
        )
        .expect("init ok");
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["issuer"].as_str(), Some(OWNER_ISSUER));
    assert_eq!(v["created_keypair"].as_bool(), Some(true));
    assert_eq!(v["created_root_secret"].as_bool(), Some(true));
    assert_eq!(v["already_initialized"].as_bool(), Some(false));
    assert!(dir.join("owner.priv").exists(), "owner.priv written");
    assert!(dir.join("owner.pub").exists(), "owner.pub written");
    assert!(dir.join("owner.caproot").exists(), "owner.caproot written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(dir.join("owner.caproot"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m, 0o600, "caproot must be 0600");
    }

    // Second init is a pure no-op (idempotent).
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            args(dir.clone(), CapabilityAction::Init),
            true,
            &AppConfig::default(),
            &mut out,
        )
        .expect("re-init ok");
    }
    let v2: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v2["created_keypair"].as_bool(), Some(false));
    assert_eq!(v2["created_root_secret"].as_bool(), Some(false));
    assert_eq!(v2["already_initialized"].as_bool(), Some(true));

    // The owner can mint an attenuated token straight away (zero config).
    env.stdout.clear();
    env.stderr.clear();
    let token = run_expect_token(
        &mut env,
        args(
            dir,
            CapabilityAction::Mint {
                issuer: OWNER_ISSUER.to_string(),
                caveats: CaveatFlags {
                    op_ceiling: Some("read".to_string()),
                    expires_at: Some(9_999_999_999),
                    ..CaveatFlags::default()
                },
            },
        ),
    );
    assert!(token.starts_with("cap1:"));
}

#[test]
fn keygen_writes_0600_and_refuses_overwrite() {
    let mut env = TestEnv::fresh();
    let dir = key_dir(&env);
    {
        let mut out = env.output();
        run(
            args(
                dir.clone(),
                CapabilityAction::Keygen {
                    issuer: "ai:iss".into(),
                },
            ),
            false,
            &AppConfig::default(),
            &mut out,
        )
        .expect("keygen ok");
    }
    let path = dir.join("ai:iss.caproot");
    assert!(path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "caproot must be 0600");
    }
    // second keygen refuses (rotation = delete then keygen)
    let mut out = env.output();
    let err = run(
        args(
            dir,
            CapabilityAction::Keygen {
                issuer: "ai:iss".into(),
            },
        ),
        false,
        &AppConfig::default(),
        &mut out,
    )
    .unwrap_err();
    assert!(err.to_string().contains("root secret"), "got: {err:#}");
}

#[test]
fn mint_rejects_unbounded_expiry() {
    let mut env = TestEnv::fresh();
    let dir = key_dir(&env);
    seed_issuer(&dir, "ai:iss");
    {
        let mut out = env.output();
        run(
            args(
                dir.clone(),
                CapabilityAction::Keygen {
                    issuer: "ai:iss".into(),
                },
            ),
            false,
            &AppConfig::default(),
            &mut out,
        )
        .unwrap();
    }
    let mut out = env.output();
    let err = run(
        args(
            dir,
            CapabilityAction::Mint {
                issuer: "ai:iss".into(),
                caveats: mint_flags(None), // no expiry ⇒ lint fires
            },
        ),
        false,
        &AppConfig::default(),
        &mut out,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("unbounded"),
        "mandatory-expiry lint must fire: {err:#}"
    );
}

#[test]
fn mint_attenuate_inspect_round_trip() {
    let mut env = TestEnv::fresh();
    let dir = key_dir(&env);
    seed_issuer(&dir, "ai:iss");
    {
        let mut out = env.output();
        run(
            args(
                dir.clone(),
                CapabilityAction::Keygen {
                    issuer: "ai:iss".into(),
                },
            ),
            false,
            &AppConfig::default(),
            &mut out,
        )
        .unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    let token = run_expect_token(
        &mut env,
        args(
            dir.clone(),
            CapabilityAction::Mint {
                issuer: "ai:iss".into(),
                caveats: mint_flags(Some(9_999_999_999)),
            },
        ),
    );
    // attenuate: narrow to read
    env.stdout.clear();
    env.stderr.clear();
    let narrowed = run_expect_token(
        &mut env,
        args(
            dir.clone(),
            CapabilityAction::Attenuate {
                token: token.clone(),
                caveats: CaveatFlags {
                    op_ceiling: Some("read".to_string()),
                    ..CaveatFlags::default()
                },
            },
        ),
    );
    assert!(token != narrowed, "attenuation must change the wire form");
    // inspect
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            args(dir, CapabilityAction::Inspect { token: narrowed }),
            true,
            &AppConfig::default(),
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["issuer"].as_str().unwrap(), "ai:iss");
    assert_eq!(v["ext_caveats"].as_array().unwrap().len(), 1);
    assert!(v["has_expiry"].as_bool().unwrap());
}

#[test]
fn attenuate_requires_a_caveat_and_valid_op_ceiling() {
    let mut env = TestEnv::fresh();
    let mut out = env.output();
    let err = run(
        args(
            PathBuf::from("/nonexistent"),
            CapabilityAction::Attenuate {
                token: "cap1:zzz".into(),
                caveats: CaveatFlags::default(),
            },
        ),
        false,
        &AppConfig::default(),
        &mut out,
    )
    .unwrap_err();
    assert!(err.to_string().contains("at least one caveat"), "{err:#}");

    let flags = CaveatFlags {
        op_ceiling: Some("supreme".to_string()),
        ..CaveatFlags::default()
    };
    let err2 = flags.to_caveats(0).unwrap_err();
    assert!(err2.to_string().contains("op-ceiling"), "{err2:#}");
    let both = CaveatFlags {
        expires_at: Some(1),
        expires_in_secs: Some(1),
        ..CaveatFlags::default()
    };
    let err3 = both.to_caveats(0).unwrap_err();
    assert!(err3.to_string().contains("not both"), "{err3:#}");
}

#[test]
fn inspect_rejects_garbage_token() {
    let mut env = TestEnv::fresh();
    let mut out = env.output();
    let err = run(
        args(
            PathBuf::from("/nonexistent"),
            CapabilityAction::Inspect {
                token: "not-a-token".into(),
            },
        ),
        false,
        &AppConfig::default(),
        &mut out,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("invalid capability token"),
        "{err:#}"
    );
}

#[test]
fn verify_rejects_unknown_issuer_and_json_reports_code() {
    // Default AppConfig ⇒ empty issuer allowlist ⇒ UnknownIssuer.
    let mut env = TestEnv::fresh();
    let dir = key_dir(&env);
    seed_issuer(&dir, "ai:iss");
    {
        let mut out = env.output();
        run(
            args(
                dir.clone(),
                CapabilityAction::Keygen {
                    issuer: "ai:iss".into(),
                },
            ),
            false,
            &AppConfig::default(),
            &mut out,
        )
        .unwrap();
    }
    env.stdout.clear();
    env.stderr.clear();
    let token = run_expect_token(
        &mut env,
        args(
            dir,
            CapabilityAction::Mint {
                issuer: "ai:iss".into(),
                caveats: mint_flags(Some(9_999_999_999)),
            },
        ),
    );
    env.stdout.clear();
    env.stderr.clear();
    let outcome = {
        let mut out = env.output();
        run(
            CapabilityArgs {
                key_dir: None,
                action: CapabilityAction::Verify {
                    token,
                    action: "Store".into(),
                    namespace: "team/x".into(),
                    agent: "ai:someone".into(),
                    now: Some(1),
                },
            },
            true,
            &AppConfig::default(),
            &mut out,
        )
    };
    assert!(outcome.is_err(), "unlisted issuer must reject");
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["verified"].as_bool(), Some(false));
    assert_eq!(v["code"].as_str(), Some("unknown_issuer"));
}

#[test]
fn caveat_flags_cover_action_agent_not_before_and_relative_expiry() {
    let flags = CaveatFlags {
        action: Some("Store".to_string()),
        agent: Some("ai:bob".to_string()),
        not_before: Some(1_000),
        expires_in_secs: Some(300),
        ..CaveatFlags::default()
    };
    let caveats = flags.to_caveats(2_000).expect("valid caveat flags");
    assert_eq!(caveats.len(), 4);
    assert!(
        caveats
            .iter()
            .any(|c| matches!(c, Caveat::Action(a) if a == "Store"))
    );
    assert!(
        caveats
            .iter()
            .any(|c| matches!(c, Caveat::Agent(a) if a == "ai:bob"))
    );
    assert!(
        caveats
            .iter()
            .any(|c| matches!(c, Caveat::NotBefore(1_000)))
    );
    assert!(
        caveats
            .iter()
            .any(|c| matches!(c, Caveat::ExpiresAt(2_300)))
    );
}

#[test]
fn resolve_key_dir_none_uses_isolated_default() {
    let _key_lock = crate::identity::keypair::key_dir_env_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _env = TestEnv::fresh();
    let dir = resolve_key_dir(None).expect("isolated default key dir");
    assert!(!dir.as_os_str().is_empty());
}

#[test]
fn token_summary_detects_expiry_in_ext_caveats_only() {
    let env = TestEnv::fresh();
    let dir = key_dir(&env);
    seed_issuer(&dir, "ai:ext");
    write_root_secret(&dir, "ai:ext").expect("caproot");
    let kp = keypair::load("ai:ext", &dir).expect("load kp");
    let private = kp.private.expect("private key");
    let secret = read_root_secret(&dir, "ai:ext").expect("read secret");
    assert!(
        mint_with_secret(
            &private,
            &secret,
            "ai:ext",
            "root-no-exp",
            vec![Caveat::OpCeiling(OpLevel::Read)],
        )
        .is_err(),
        "SEC-P2-3: mint_with_secret without Caveat::ExpiresAt must fail closed"
    );
    let mut root = mint_with_secret(
        &private,
        &secret,
        "ai:ext",
        "root-with-exp",
        vec![
            Caveat::OpCeiling(OpLevel::Read),
            Caveat::ExpiresAt(9_999_999_999),
        ],
    )
    .expect("mint root with expiry");
    // Simulate a legacy root without ExpiresAt in root_caveats for summary inspection.
    root.root_caveats
        .retain(|c| !matches!(c, Caveat::ExpiresAt(_)));
    assert!(!caveats_have_expiry(&root.root_caveats));
    let narrowed = attenuate(&root, Caveat::ExpiresAt(9_999_999_999)).expect("attenuate expiry");
    let summary = token_summary(&narrowed).expect("summary");
    assert_eq!(summary["has_expiry"].as_bool(), Some(true));
}

#[test]
fn init_text_output_first_and_idempotent_reinit() {
    let mut env = TestEnv::fresh();
    let dir = key_dir(&env);
    {
        let mut out = env.output();
        run(
            args(dir.clone(), CapabilityAction::Init),
            false,
            &AppConfig::default(),
            &mut out,
        )
        .expect("first text init");
    }
    let first = env.stdout_str();
    assert!(first.contains("owner capability key initialized in"));
    assert!(first.contains("mint attenuated tokens with:"));

    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            args(dir, CapabilityAction::Init),
            false,
            &AppConfig::default(),
            &mut out,
        )
        .expect("second text init");
    }
    assert!(env.stdout_str().contains("already initialized"));
}

#[test]
fn keygen_mint_attenuate_inspect_json_and_text_modes() {
    let mut env = TestEnv::fresh();
    let dir = key_dir(&env);
    seed_issuer(&dir, "ai:fmt");
    {
        let mut out = env.output();
        run(
            args(
                dir.clone(),
                CapabilityAction::Keygen {
                    issuer: "ai:fmt".into(),
                },
            ),
            true,
            &AppConfig::default(),
            &mut out,
        )
        .expect("keygen json");
    }
    let kg: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(kg["issuer"].as_str(), Some("ai:fmt"));
    assert!(
        kg["root_secret_path"]
            .as_str()
            .unwrap()
            .contains("ai:fmt.caproot")
    );

    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            args(
                dir.clone(),
                CapabilityAction::Mint {
                    issuer: "ai:fmt".into(),
                    caveats: mint_flags(Some(9_999_999_999)),
                },
            ),
            true,
            &AppConfig::default(),
            &mut out,
        )
        .expect("mint json");
    }
    let minted: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let wire = minted["token"].as_str().unwrap().to_string();
    assert!(wire.starts_with("cap1:"));
    assert_eq!(minted["summary"]["issuer"].as_str(), Some("ai:fmt"));

    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            args(
                dir.clone(),
                CapabilityAction::Attenuate {
                    token: wire,
                    caveats: CaveatFlags {
                        op_ceiling: Some("read".to_string()),
                        ..CaveatFlags::default()
                    },
                },
            ),
            true,
            &AppConfig::default(),
            &mut out,
        )
        .expect("attenuate json");
    }
    let att: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let narrowed = att["token"].as_str().unwrap().to_string();
    assert_eq!(att["summary"]["ext_caveats"].as_array().unwrap().len(), 1);

    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            args(dir, CapabilityAction::Inspect { token: narrowed }),
            false,
            &AppConfig::default(),
            &mut out,
        )
        .expect("inspect pretty text");
    }
    let pretty = env.stdout_str();
    assert!(pretty.contains('\n') && pretty.contains("\"issuer\": \"ai:fmt\""));
}

#[test]
fn mint_errors_on_missing_and_pubkey_only_issuer() {
    let mut env = TestEnv::fresh();
    let dir = key_dir(&env);
    {
        let mut out = env.output();
        let err = run(
            args(
                dir.clone(),
                CapabilityAction::Mint {
                    issuer: "ai:missing".into(),
                    caveats: mint_flags(Some(9_999_999_999)),
                },
            ),
            false,
            &AppConfig::default(),
            &mut out,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("loading issuer keypair"),
            "{err:#}"
        );
    }

    seed_issuer(&dir, "ai:pubonly");
    std::fs::remove_file(dir.join("ai:pubonly.priv")).expect("remove priv key");
    let mut out = env.output();
    let err = run(
        args(
            dir,
            CapabilityAction::Mint {
                issuer: "ai:pubonly".into(),
                caveats: mint_flags(Some(9_999_999_999)),
            },
        ),
        false,
        &AppConfig::default(),
        &mut out,
    )
    .unwrap_err();
    assert!(err.to_string().contains("has no private key"), "{err:#}");
}

#[test]
fn verify_succeeds_in_json_and_text_and_rejects_in_text() {
    struct Cleanup {
        dir: PathBuf,
        issuer: String,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for ext in ["priv", "pub", "caproot"] {
                let _ = std::fs::remove_file(self.dir.join(format!("{}.{ext}", self.issuer)));
            }
        }
    }

    let _key_lock = crate::identity::keypair::key_dir_env_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut env = TestEnv::fresh();
    let dir = resolve_key_dir(None).expect("isolated default key dir");
    let issuer = format!("ai:covr4-{}", uuid::Uuid::new_v4());
    let _cleanup = Cleanup {
        dir: dir.clone(),
        issuer: issuer.clone(),
    };
    seed_issuer(&dir, &issuer);
    write_root_secret(&dir, &issuer).expect("caproot");
    let token = run_expect_token(
        &mut env,
        args(
            dir,
            CapabilityAction::Mint {
                issuer: issuer.clone(),
                caveats: mint_flags(Some(9_999_999_999)),
            },
        ),
    );

    let mut issuers = std::collections::BTreeMap::new();
    issuers.insert(
        issuer.clone(),
        crate::config::CapabilityIssuerEntry {
            max_op: "write".to_string(),
            namespace_prefix: Some("team".to_string()),
        },
    );
    let cfg = AppConfig {
        capabilities: Some(crate::config::CapabilitiesConfig {
            enabled: Some(true),
            issuers,
        }),
        ..AppConfig::default()
    };

    // Verify Ok (JSON).
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            CapabilityArgs {
                key_dir: None,
                action: CapabilityAction::Verify {
                    token: token.clone(),
                    action: "Store".into(),
                    namespace: "team/x".into(),
                    agent: "ai:someone".into(),
                    now: Some(1_000),
                },
            },
            true,
            &cfg,
            &mut out,
        )
        .expect("verify json ok");
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["verified"].as_bool(), Some(true));
    assert_eq!(v["issuer"].as_str(), Some(issuer.as_str()));
    assert_eq!(v["op_level"].as_str(), Some("write"));

    // Verify Ok (text).
    env.stdout.clear();
    env.stderr.clear();
    {
        let mut out = env.output();
        run(
            CapabilityArgs {
                key_dir: None,
                action: CapabilityAction::Verify {
                    token: token.clone(),
                    action: "Store".into(),
                    namespace: "team/x".into(),
                    agent: "ai:someone".into(),
                    now: Some(1_000),
                },
            },
            false,
            &cfg,
            &mut out,
        )
        .expect("verify text ok");
    }
    assert!(env.stdout_str().contains("verified: issuer="));

    // Verify Err (text).
    env.stdout.clear();
    env.stderr.clear();
    let outcome = {
        let mut out = env.output();
        run(
            CapabilityArgs {
                key_dir: None,
                action: CapabilityAction::Verify {
                    token,
                    action: "Store".into(),
                    namespace: "team/x".into(),
                    agent: "ai:someone".into(),
                    now: Some(1_000),
                },
            },
            false,
            &AppConfig::default(),
            &mut out,
        )
    };
    let err = outcome.expect_err("unknown issuer must be rejected");
    assert!(
        err.to_string().contains("unknown") || env.stderr_str().contains("unknown_issuer"),
        "expected unknown_issuer rejection, err={err:#}, stderr={}",
        env.stderr_str()
    );
    assert!(env.stderr_str().contains("reject:"));
}
