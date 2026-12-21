// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::capability`.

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
