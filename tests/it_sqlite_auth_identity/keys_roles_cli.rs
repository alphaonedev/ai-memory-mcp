// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::keys::roles::tests` (#10749 Phase 3c):
//! test calling `cli::capability::init_owner`.

use std::path::Path;

use ai_memory::config::AppConfig;
use ai_memory::config::shape::{DeploymentSection, DeploymentShape};
use ai_memory::keys::roles::{
    Action, MintOutcome, Partial, PlanOptions, Posture, RoleId, RoleState, execute, observe, plan,
};

fn agent(tag: &str) -> String {
    format!("ai:posture-3717-{tag}-{}", uuid::Uuid::new_v4().simple())
}

fn sandbox() -> tempfile::TempDir {
    let t = tempfile::tempdir_in(std::env::temp_dir()).expect("tempdir under TMPDIR");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::create_dir_all(t.path().join("off-node")).unwrap();
    t
}

fn config_for(shape: DeploymentShape, at_rest: bool) -> AppConfig {
    AppConfig {
        deployment: Some(DeploymentSection { shape: Some(shape) }),
        encryption: Some(ai_memory::config::EncryptionSection {
            at_rest: Some(at_rest),
        }),
        ..AppConfig::default()
    }
}

fn opts(dir: &Path) -> PlanOptions {
    PlanOptions {
        recovery_key_out: Some(dir.join("off-node").join("recovery.key")),
        host: Some("10.1.2.3".into()),
    }
}

fn singleton(dir: &Path, agent: &str, cfg: &AppConfig) -> Posture {
    observe(dir, agent, DeploymentShape::Singleton, cfg).unwrap()
}

fn mint_complete(dir: &Path, agent: &str) -> (AppConfig, Posture) {
    let cfg = config_for(DeploymentShape::Singleton, true);
    let before = singleton(dir, agent, &cfg);
    let p = plan(&before, &opts(dir));
    assert!(!p.is_refused(), "{p:?}");
    let outcomes = execute(&before, &p, &opts(dir)).unwrap();
    for o in &outcomes {
        assert!(
            matches!(o.outcome, MintOutcome::Minted | MintOutcome::NotRequired),
            "{o:?}"
        );
    }
    ai_memory::encryption::evict_cached_keypair(agent);
    let after = singleton(dir, agent, &cfg);
    assert!(
        after.missing_required().is_empty(),
        "{:?}",
        after.missing_required()
    );
    (cfg, after)
}

#[test]
fn f1_owner_priv_half_state_is_never_overwritten_3717() {
    if crate::session_signer_sqlite::run_isolated_child_or_spawn(
        "keys_roles_cli::f1_owner_priv_half_state_is_never_overwritten_3717",
    ) {
        return;
    }
    let tmp = sandbox();
    let agent = agent("f1");
    let (cfg, _) = mint_complete(tmp.path(), &agent);
    let owner_priv = std::fs::read(tmp.path().join("owner.priv")).unwrap();
    let owner_pub = std::fs::read(tmp.path().join("owner.pub")).unwrap();
    std::fs::remove_file(tmp.path().join("owner.pub")).unwrap();
    let p = singleton(tmp.path(), &agent, &cfg);
    assert_eq!(
        p.role(RoleId::CapabilityOwner).state,
        RoleState::Partial(Partial::Recoverable)
    );
    let pl = plan(&p, &PlanOptions::default());
    assert_eq!(pl.step(RoleId::CapabilityOwner).action, Action::Repair);
    execute(&p, &pl, &PlanOptions::default()).unwrap();
    assert_eq!(
        std::fs::read(tmp.path().join("owner.priv")).unwrap(),
        owner_priv,
        "F1: owner.priv untouched"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("owner.pub")).unwrap(),
        owner_pub,
        "F1: owner.pub re-derived from the surviving private half"
    );
    std::fs::remove_file(tmp.path().join("owner.pub")).unwrap();
    ai_memory::cli::capability::init_owner_for_test(tmp.path()).unwrap();
    assert_eq!(
        std::fs::read(tmp.path().join("owner.priv")).unwrap(),
        owner_priv
    );
    assert_eq!(
        std::fs::read(tmp.path().join("owner.pub")).unwrap(),
        owner_pub
    );
    std::fs::remove_file(tmp.path().join("owner.priv")).unwrap();
    let err = ai_memory::cli::capability::init_owner_for_test(tmp.path())
        .expect_err("public-only owner refused");
    assert!(
        format!("{err:#}").contains("without its private half"),
        "{err:#}"
    );
    assert!(!tmp.path().join("owner.priv").exists(), "nothing minted");
}
