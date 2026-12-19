// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! The key-role table (#3717): every role, its files, its typed state, and
//! the ONE plan that decides what `keys init` does about it.
//!
//! Roles, in plan order (the recovery anchor first because the at-rest
//! escrow is wrapped under it):
//!
//! | Role               | Files                                             | Mint                        |
//! |--------------------|---------------------------------------------------|-----------------------------|
//! | `recovery-anchor`  | `recovery.x25519.pub`                             | `--recovery-key-out <file>` |
//! | `identity`         | `<agent>.priv` / `.pub`                           | `ensure_keypair`            |
//! | `daemon-signer`    | `daemon.priv` / `.pub`                            | `ensure_keypair`            |
//! | `at-rest-wrap`     | `<agent>.x25519.priv` / `.escrow` / `.pub`        | mint + escrow, atomically   |
//! | `tls`              | `tls/local-ca.{key,pem}` + `tls/server.{key,pem}` | `ensure_local_tls`          |
//! | `capability-owner` | `owner.priv` / `owner.caproot` / `owner.pub`      | `init_owner`                |
//!
//! [`observe`] reads NO key material (existence, kind and mode; the TLS
//! leaf's expiry from the public certificate). [`plan`] is pure. Only
//! [`execute`] writes, and only what the plan says.

mod execute;
mod observe;
mod plan;
mod types;

pub(crate) use self::execute::execute_reported;
pub use self::execute::{
    DEFAULT_TLS_HOST, MintOutcome, Outcome, execute, loose_text, refusal_text,
};
pub use self::observe::{
    FIELD_KEY_DIR_MODE, FIELD_RECOVERY_ENROLLED, WORD_OPERATOR_SUPPLIED, observe,
};
pub use self::plan::{Action, Plan, PlanOptions, Step, plan};
pub use self::types::{Custody, KeyFile, Need, Partial, Posture, Role, RoleId, RoleState};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::config::shape::{DeploymentSection, DeploymentShape};
    use crate::encryption::escrow;
    use std::collections::BTreeMap;
    use std::path::Path;

    /// A per-test agent id: the at-rest keypair cache is process-wide and
    /// keyed by agent id, so two tests sharing one id would see each
    /// other's cached key instead of their own sandbox's disk.
    fn agent(tag: &str) -> String {
        format!("ai:posture-3717-{tag}-{}", uuid::Uuid::new_v4().simple())
    }

    fn sandbox() -> tempfile::TempDir {
        let t = tempfile::tempdir().expect("tempdir under TMPDIR");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::create_dir_all(t.path().join("off-node")).unwrap();
        t
    }

    fn config_for(shape: DeploymentShape, at_rest: bool) -> AppConfig {
        let mut cfg = AppConfig::default();
        cfg.deployment = Some(DeploymentSection { shape: Some(shape) });
        cfg.encryption = Some(crate::config::EncryptionSection {
            at_rest: Some(at_rest),
        });
        cfg
    }

    /// Every regular file under `dir` with its bytes.
    fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                let name = format!("{prefix}{}", e.file_name().to_string_lossy());
                if e.file_type().unwrap().is_dir() {
                    walk(&e.path(), &format!("{name}/"), out);
                } else {
                    out.insert(name, std::fs::read(e.path()).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(dir, "", &mut out);
        out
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

    /// Mint a complete singleton posture (every role incl. at-rest + owner).
    /// The caller holds the crate env lock.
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
        crate::encryption::evict_cached_keypair(agent);
        let after = singleton(dir, agent, &cfg);
        assert!(
            after.missing_required().is_empty(),
            "{:?}",
            after.missing_required()
        );
        (cfg, after)
    }

    #[test]
    fn empty_singleton_dir_mints_every_role_once_and_partitions_by_custody_3717() {
        let tmp = sandbox();
        let agent = agent("mint");
        let _env = crate::test_support::env_lock();
        let (cfg, after) = mint_complete(tmp.path(), &agent);
        let files = snapshot(tmp.path());
        let mut expected: Vec<String> = [
            format!("{agent}.priv"),
            format!("{agent}.pub"),
            format!("{agent}.x25519.escrow"),
            format!("{agent}.x25519.priv"),
            format!("{agent}.x25519.pub"),
        ]
        .into_iter()
        .chain(
            [
                "daemon.priv",
                "daemon.pub",
                "off-node/recovery.key",
                "owner.caproot",
                "owner.priv",
                "owner.pub",
                "recovery.x25519.pub",
                "tls/local-ca.key",
                "tls/local-ca.pem",
                "tls/server.key",
                "tls/server.pem",
            ]
            .map(String::from),
        )
        .collect();
        expected.sort();
        assert_eq!(files.keys().cloned().collect::<Vec<_>>(), expected);
        assert!(after.loose_files().is_empty(), "{:?}", after.loose_files());
        let rel = |paths: Vec<&Path>| {
            let mut v: Vec<String> = paths
                .iter()
                .map(|p| p.strip_prefix(tmp.path()).unwrap().display().to_string())
                .collect();
            v.sort();
            v
        };
        let back_up = rel(after.back_up());
        let distribute = rel(after.distribute());
        assert!(
            back_up.iter().all(|f| f.ends_with(".priv")
                || f.ends_with(".key")
                || f.ends_with(".caproot")
                || f.ends_with(".escrow")),
            "{back_up:?}"
        );
        assert!(
            distribute
                .iter()
                .all(|f| f.ends_with(".pub") || f.ends_with(".pem")),
            "{distribute:?}"
        );
        let mut union = back_up.clone();
        union.extend(distribute.iter().cloned());
        union.sort();
        let mut on_disk: Vec<String> = files.keys().cloned().collect();
        on_disk.retain(|f| f != "off-node/recovery.key");
        assert_eq!(union, on_disk, "every key-dir file is in exactly one list");
        // Second run: same plan shape, nothing written, bytes untouched.
        let p = plan(&after, &PlanOptions::default());
        assert!(
            p.steps
                .iter()
                .all(|s| matches!(s.action, Action::Present | Action::NotRequired)),
            "{p:?}"
        );
        let again = execute(&after, &p, &PlanOptions::default()).unwrap();
        assert!(
            again
                .iter()
                .all(|o| matches!(o.outcome, MintOutcome::Present | MintOutcome::NotRequired)),
            "{again:?}"
        );
        assert_eq!(snapshot(tmp.path()), files, "idempotent: byte-identical");
        assert!(
            singleton(tmp.path(), &agent, &cfg)
                .missing_required()
                .is_empty()
        );
    }

    /// The dry run and the real run consume the SAME plan: the plan is a
    /// pure function of the posture, and planning writes nothing. Without
    /// `--recovery-key-out` the anchor and the at-rest key CANNOT be minted
    /// (the escrow is mandatory) and the plan says so instead of minting.
    #[test]
    fn dry_run_and_real_run_share_one_plan_3717() {
        let tmp = sandbox();
        let agent = agent("plan");
        let _env = crate::test_support::env_lock();
        let cfg = config_for(DeploymentShape::Singleton, true);
        let before = singleton(tmp.path(), &agent, &cfg);
        let p1 = plan(&before, &opts(tmp.path()));
        let p2 = plan(&before, &opts(tmp.path()));
        assert_eq!(p1, p2);
        assert!(
            p1.steps.iter().all(|s| s.action == Action::Mint),
            "everything absent mints: {p1:?}"
        );
        assert_eq!(snapshot(tmp.path()).len(), 0, "planning writes nothing");
        let p3 = plan(&before, &PlanOptions::default());
        assert_eq!(p3.step(RoleId::RecoveryAnchor).action, Action::CannotMint);
        assert_eq!(p3.step(RoleId::AtRestWrap).action, Action::CannotMint);
        assert!(
            p3.step(RoleId::AtRestWrap)
                .reason
                .contains("--recovery-key-out")
        );
        let outcomes = execute(&before, &p3, &PlanOptions::default()).unwrap();
        assert!(
            outcomes
                .iter()
                .filter(|o| matches!(o.role, RoleId::RecoveryAnchor | RoleId::AtRestWrap))
                .all(|o| o.outcome == MintOutcome::CannotMint)
        );
        assert!(
            !tmp.path().join(format!("{agent}.x25519.priv")).exists(),
            "no at-rest key without an escrow"
        );
        assert!(
            tmp.path().join("daemon.priv").exists(),
            "the mintable roles minted"
        );
    }

    /// The loss-property table: for every role, losing a DERIVABLE file is
    /// repaired from the surviving private half (private bytes untouched),
    /// and losing the PRIVATE half refuses the whole run before any write.
    #[test]
    fn loss_property_table_over_every_role_3717() {
        let _env = crate::test_support::env_lock();
        let agent = agent("table");
        let a = agent.as_str();
        // (role, derivable file(s) to delete, private file(s) to delete)
        let table: [(RoleId, Vec<String>, Vec<String>); 5] = [
            (
                RoleId::Identity,
                vec![format!("{a}.pub")],
                vec![format!("{a}.priv")],
            ),
            (
                RoleId::DaemonSigner,
                vec!["daemon.pub".into()],
                vec!["daemon.priv".into()],
            ),
            (
                RoleId::AtRestWrap,
                vec![format!("{a}.x25519.pub"), format!("{a}.x25519.escrow")],
                vec![format!("{a}.x25519.priv")],
            ),
            (
                RoleId::Tls,
                vec!["tls/server.key".into(), "tls/server.pem".into()],
                vec!["tls/local-ca.key".into()],
            ),
            (
                RoleId::CapabilityOwner,
                vec!["owner.pub".into(), "owner.caproot".into()],
                vec!["owner.priv".into()],
            ),
        ];
        for (role, derivable, private) in &table {
            // Recoverable: delete the derivable files.
            let tmp = sandbox();
            let (cfg, _) = mint_complete(tmp.path(), a);
            let complete = snapshot(tmp.path());
            for f in derivable {
                std::fs::remove_file(tmp.path().join(f)).unwrap();
            }
            let p = singleton(tmp.path(), a, &cfg);
            assert_eq!(
                p.role(*role).state,
                RoleState::Partial(Partial::Recoverable),
                "{role:?}: {}",
                p.role(*role).detail
            );
            let plan_r = plan(&p, &PlanOptions::default());
            assert_eq!(plan_r.step(*role).action, Action::Repair, "{role:?}");
            assert!(
                plan_r
                    .steps
                    .iter()
                    .filter(|s| s.role != *role)
                    .all(|s| matches!(s.action, Action::Present | Action::NotRequired)),
                "{role:?}: only the damaged role acts: {plan_r:?}"
            );
            let outcomes = execute(&p, &plan_r, &PlanOptions::default()).unwrap();
            let o = outcomes.iter().find(|o| o.role == *role).unwrap();
            assert_eq!(o.outcome, MintOutcome::Repaired, "{role:?}: {o:?}");
            let repaired = snapshot(tmp.path());
            for f in private {
                assert_eq!(
                    repaired[f], complete[f],
                    "{role:?}: {f} untouched by the repair"
                );
            }
            crate::encryption::evict_cached_keypair(a);
            let after = singleton(tmp.path(), a, &cfg);
            assert_eq!(after.role(*role).state, RoleState::Complete, "{role:?}");
            // A re-derived public key is byte-identical (a function of its
            // private half); a re-issued leaf, a fresh caproot and a
            // re-wrapped escrow are legitimately new bytes.
            for f in derivable.iter().filter(|f| f.ends_with(".pub")) {
                assert_eq!(repaired[f], complete[f], "{role:?}: {f} re-derived");
            }

            // LostPrivate: delete the private file(s) from a complete set.
            let tmp = sandbox();
            let (cfg, _) = mint_complete(tmp.path(), a);
            for f in private {
                std::fs::remove_file(tmp.path().join(f)).unwrap();
            }
            let before = snapshot(tmp.path());
            let p = singleton(tmp.path(), a, &cfg);
            assert_eq!(
                p.role(*role).state,
                RoleState::Partial(Partial::LostPrivate),
                "{role:?}: {}",
                p.role(*role).detail
            );
            let plan_l = plan(&p, &opts(tmp.path()));
            assert_eq!(plan_l.step(*role).action, Action::Refuse, "{role:?}");
            assert!(plan_l.is_refused());
            let err = execute(&p, &plan_l, &opts(tmp.path())).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains("refusing before any write"),
                "{role:?}: {text}"
            );
            assert!(text.contains(role.label()), "{role:?}: {text}");
            assert_eq!(
                snapshot(tmp.path()),
                before,
                "{role:?}: nothing written on refusal"
            );
            crate::encryption::evict_cached_keypair(a);
        }
    }

    /// F1 — `owner.priv` present, `owner.pub` absent (the half-state the
    /// rejected cut's `init_owner … unwrap_or(false)` minted OVER): the
    /// private half is never overwritten; the public half is re-derived.
    /// The mirror half-state (`owner.pub` without `owner.priv`) is refused,
    /// not re-minted, by the primitive itself.
    #[test]
    fn f1_owner_priv_half_state_is_never_overwritten_3717() {
        let tmp = sandbox();
        let agent = agent("f1");
        let _env = crate::test_support::env_lock();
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
        crate::cli::capability::init_owner(tmp.path()).unwrap();
        assert_eq!(
            std::fs::read(tmp.path().join("owner.priv")).unwrap(),
            owner_priv
        );
        assert_eq!(
            std::fs::read(tmp.path().join("owner.pub")).unwrap(),
            owner_pub
        );
        std::fs::remove_file(tmp.path().join("owner.priv")).unwrap();
        let err = crate::cli::capability::init_owner(tmp.path())
            .err()
            .expect("public-only owner refused");
        assert!(
            format!("{err:#}").contains("without its private half"),
            "{err:#}"
        );
        assert!(!tmp.path().join("owner.priv").exists(), "nothing minted");
    }

    /// F2 — `<agent>.x25519.priv` lost, `.pub` (and the escrow) present:
    /// refused before any write; the `.pub` is untouched; the remedy names
    /// `keys recover`.
    #[test]
    fn f2_lost_x25519_priv_refuses_and_leaves_pub_untouched_3717() {
        let tmp = sandbox();
        let agent = agent("f2");
        let _env = crate::test_support::env_lock();
        let (cfg, _) = mint_complete(tmp.path(), &agent);
        std::fs::remove_file(tmp.path().join(format!("{agent}.x25519.priv"))).unwrap();
        let before = snapshot(tmp.path());
        let p = singleton(tmp.path(), &agent, &cfg);
        let pl = plan(&p, &PlanOptions::default());
        // The DISK evidence first (the defect was an overwrite), the typing after.
        let res = execute(&p, &pl, &PlanOptions::default());
        assert_eq!(
            snapshot(tmp.path()),
            before,
            "F2: nothing written, .pub untouched"
        );
        let err = res.err().expect("F2: a lost private half refuses");
        assert!(format!("{err:#}").contains("at-rest-wrap"), "{err:#}");
        let role = p.role(RoleId::AtRestWrap);
        assert_eq!(role.state, RoleState::Partial(Partial::LostPrivate));
        assert!(
            role.detail.contains(escrow::REMEDY_RECOVER),
            "{}",
            role.detail
        );
        assert_eq!(pl.step(RoleId::AtRestWrap).action, Action::Refuse);
    }

    /// F4 — singleton TLS with `local-ca.key` offline (cert present): the
    /// CA is never rewritten and nothing is written at all; with only the
    /// LEAF missing the CA files are byte-identical after the repair.
    #[test]
    fn f4_existing_local_tls_ca_is_never_rewritten_when_its_key_is_offline_3717() {
        let tmp = sandbox();
        let agent = agent("f4");
        let _env = crate::test_support::env_lock();
        let (cfg, _) = mint_complete(tmp.path(), &agent);
        let ca_pem = std::fs::read(tmp.path().join("tls/local-ca.pem")).unwrap();
        std::fs::remove_file(tmp.path().join("tls/local-ca.key")).unwrap();
        let before = snapshot(tmp.path());
        let p = singleton(tmp.path(), &agent, &cfg);
        let pl = plan(&p, &opts(tmp.path()));
        // The DISK evidence first (the defect was a rewritten CA), the typing after.
        let res = execute(&p, &pl, &opts(tmp.path()));
        assert_eq!(
            std::fs::read(tmp.path().join("tls/local-ca.pem")).unwrap(),
            ca_pem,
            "F4: the CA certificate every client trusts is never rewritten"
        );
        assert_eq!(snapshot(tmp.path()), before, "F4: nothing written");
        let err = res.err().expect("F4: an offline CA key refuses");
        assert!(format!("{err:#}").contains("local-ca.key"), "{err:#}");
        assert_eq!(
            p.role(RoleId::Tls).state,
            RoleState::Partial(Partial::LostPrivate)
        );
        assert_eq!(pl.step(RoleId::Tls).action, Action::Refuse);
        // Leaf-only loss: the CA survives the re-issue byte for byte.
        let tmp = sandbox();
        let agent = self::agent("f4-leaf");
        let (cfg, _) = mint_complete(tmp.path(), &agent);
        let ca_key = std::fs::read(tmp.path().join("tls/local-ca.key")).unwrap();
        let ca_pem = std::fs::read(tmp.path().join("tls/local-ca.pem")).unwrap();
        std::fs::remove_file(tmp.path().join("tls/server.pem")).unwrap();
        let p = singleton(tmp.path(), &agent, &cfg);
        assert_eq!(
            p.role(RoleId::Tls).state,
            RoleState::Partial(Partial::Recoverable)
        );
        let pl = plan(&p, &PlanOptions::default());
        assert_eq!(pl.step(RoleId::Tls).action, Action::Repair);
        let outcomes = execute(&p, &pl, &PlanOptions::default()).unwrap();
        assert_eq!(
            outcomes
                .iter()
                .find(|o| o.role == RoleId::Tls)
                .unwrap()
                .outcome,
            MintOutcome::Repaired
        );
        assert_eq!(
            std::fs::read(tmp.path().join("tls/local-ca.key")).unwrap(),
            ca_key
        );
        assert_eq!(
            std::fs::read(tmp.path().join("tls/local-ca.pem")).unwrap(),
            ca_pem
        );
        assert!(tmp.path().join("tls/server.pem").exists());
    }

    /// A fleet shape: the at-rest key IS required, TLS cannot be minted here
    /// (enterprise PKI) and present TLS material is operator-supplied and
    /// never touched; a loose private file is reported with its chmod fix
    /// and refuses the run.
    #[test]
    fn production_requires_at_rest_never_touches_tls_and_refuses_loose_modes_3717() {
        let tmp = sandbox();
        let agent = agent("prod");
        let _env = crate::test_support::env_lock();
        let cfg = config_for(DeploymentShape::Production, true);
        let before = observe(tmp.path(), &agent, DeploymentShape::Production, &cfg).unwrap();
        let at_rest = before.role(RoleId::AtRestWrap);
        assert_eq!(at_rest.need, Need::Required, "{}", at_rest.why);
        assert!(
            at_rest.why.contains("pending recovery escrow"),
            "{}",
            at_rest.why
        );
        let tls = before.role(RoleId::Tls);
        assert!(tls.mint_command.is_none());
        assert!(
            tls.why
                .contains(crate::transit_encryption::REMEDY_ENTERPRISE_PKI),
            "{}",
            tls.why
        );
        let pl = plan(&before, &opts(tmp.path()));
        assert_eq!(pl.step(RoleId::Tls).action, Action::CannotMint);
        assert_eq!(pl.step(RoleId::AtRestWrap).action, Action::Mint);
        let outcomes = execute(&before, &pl, &opts(tmp.path())).unwrap();
        let of = |id: RoleId| outcomes.iter().find(|o| o.role == id).unwrap().outcome;
        assert_eq!(of(RoleId::AtRestWrap), MintOutcome::Minted);
        assert_eq!(of(RoleId::Tls), MintOutcome::CannotMint);
        assert!(tmp.path().join(format!("{agent}.x25519.escrow")).exists());
        assert!(
            !tmp.path().join("tls").exists(),
            "nothing minted for tls on a fleet shape"
        );
        crate::encryption::evict_cached_keypair(&agent);
        // Operator material under a fleet shape is never touched (a real
        // leaf, minted elsewhere, stands in for the operator's PKI cert).
        let elsewhere = sandbox();
        crate::tls_bootstrap::ensure_local_tls(elsewhere.path(), "127.0.0.1").unwrap();
        std::fs::create_dir_all(tmp.path().join("tls")).unwrap();
        std::fs::copy(
            elsewhere.path().join("tls/server.pem"),
            tmp.path().join("tls/server.pem"),
        )
        .unwrap();
        let p = observe(tmp.path(), &agent, DeploymentShape::Production, &cfg).unwrap();
        assert_eq!(p.role(RoleId::Tls).state, RoleState::OperatorSupplied);
        let pl = plan(&p, &PlanOptions::default());
        assert_eq!(pl.step(RoleId::Tls).action, Action::OperatorSupplied);
        let snap = snapshot(tmp.path());
        execute(&p, &pl, &PlanOptions::default()).unwrap();
        assert_eq!(snapshot(tmp.path()), snap);
        std::fs::remove_dir_all(tmp.path().join("tls")).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let priv_path = tmp.path().join(format!("{agent}.priv"));
            std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let p = observe(tmp.path(), &agent, DeploymentShape::Production, &cfg).unwrap();
            assert_eq!(
                p.role(RoleId::Identity).state,
                RoleState::Partial(Partial::Unreadable)
            );
            assert!(p.role(RoleId::Identity).detail.contains("chmod 0600"));
            let loose: Vec<&Path> = p.loose_files().iter().map(|f| f.path.as_path()).collect();
            assert_eq!(loose, vec![priv_path.as_path()]);
            let pl = plan(&p, &PlanOptions::default());
            assert_eq!(pl.step(RoleId::Identity).action, Action::Refuse);
            let err = execute(&p, &pl, &PlanOptions::default()).unwrap_err();
            assert!(format!("{err:#}").contains("chmod 0600"), "{err:#}");
            std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                observe(tmp.path(), &agent, DeploymentShape::Production, &cfg)
                    .unwrap()
                    .loose_files()
                    .is_empty()
            );
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
            let p = observe(tmp.path(), &agent, DeploymentShape::Production, &cfg).unwrap();
            assert!(p.key_dir_is_loose());
            assert!(loose_text(&p).unwrap().contains("chmod 0700"));
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    /// A key minted on the seal path BEFORE any recovery key was enrolled
    /// is reported as recoverable-partial with the enrolment remedy, and
    /// its escrow is backfilled once one is (the private bytes untouched).
    #[test]
    fn escrow_backfill_after_late_recovery_enrolment_3717() {
        let tmp = sandbox();
        let agent = agent("late");
        let _env = crate::test_support::env_lock();
        let cfg = config_for(DeploymentShape::Singleton, true);
        crate::encryption::get_or_create_keypair_in(&agent, tmp.path()).unwrap();
        crate::encryption::evict_cached_keypair(&agent);
        let p = singleton(tmp.path(), &agent, &cfg);
        let r = p.role(RoleId::AtRestWrap);
        assert_eq!(r.state, RoleState::Partial(Partial::Recoverable));
        assert!(r.detail.contains("--recovery-key-out"), "{}", r.detail);
        let pl = plan(&p, &PlanOptions::default());
        assert_eq!(pl.step(RoleId::AtRestWrap).action, Action::CannotMint);
        let pl = plan(&p, &opts(tmp.path()));
        assert_eq!(pl.step(RoleId::RecoveryAnchor).action, Action::Mint);
        assert_eq!(pl.step(RoleId::AtRestWrap).action, Action::Repair);
        let priv_path = tmp.path().join(format!("{agent}.x25519.priv"));
        let priv_bytes = std::fs::read(&priv_path).unwrap();
        execute(&p, &pl, &opts(tmp.path())).unwrap();
        assert!(escrow::escrow_present(&agent, tmp.path()));
        assert_eq!(std::fs::read(&priv_path).unwrap(), priv_bytes);
        crate::encryption::evict_cached_keypair(&agent);
        let after = singleton(tmp.path(), &agent, &cfg);
        assert_eq!(after.role(RoleId::AtRestWrap).state, RoleState::Complete);
    }
}
