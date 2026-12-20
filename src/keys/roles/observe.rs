// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Read-only key-role posture observation (#3717): reads no key material.

use super::types::{Custody, KeyFile, Need, Partial, Posture, Role, RoleId, RoleState};
use crate::config::AppConfig;
use crate::config::shape::{AtRestPolicy, DeploymentShape};
use crate::encryption::escrow;
use anyhow::Result;
use std::path::Path;

const RAW_KEY_LEN: u64 = 32;
const KEYS_INIT: &str = "ai-memory keys init";
/// JSON / doctor fact key: whether a recovery key is enrolled.
pub const FIELD_RECOVERY_ENROLLED: &str = "recovery_enrolled";
/// JSON / doctor fact key: the key directory's mode.
pub const FIELD_KEY_DIR_MODE: &str = "key_dir_mode";
/// The output word for operator-supplied material.
pub const WORD_OPERATOR_SUPPLIED: &str = "operator-supplied";
const SINGLETON_TLS_WHY: &str = "the singleton shape mints a local CA and server certificate";

/// The at-rest need under `shape` + config + env — the same predicate the
/// seal path uses (`encryption_enabled`) plus the shape's floor.
fn at_rest_needed(config: &AppConfig, shape: DeploymentShape) -> (Need, String) {
    let policy = shape.derive().at_rest.value();
    if policy != AtRestPolicy::Off {
        return (
            Need::Required,
            format!(
                "{} derives at-rest policy `{}`",
                shape.config_line(),
                policy.as_str()
            ),
        );
    }
    let flag = config.encryption.as_ref().and_then(|e| e.at_rest);
    if crate::encryption::encryption_enabled(flag) {
        return (
            Need::Required,
            format!(
                "at-rest encryption is enabled ([encryption].at_rest or {})",
                crate::encryption::ENV_ENCRYPT_AT_REST
            ),
        );
    }
    (
        Need::NotRequired,
        format!(
            "{} derives at-rest policy `off` and at-rest encryption is not enabled",
            shape.config_line()
        ),
    )
}

fn capabilities_needed(config: &AppConfig) -> (Need, String) {
    let enabled = crate::governance::capability::capabilities_env_override().unwrap_or_else(|| {
        config
            .capabilities
            .as_ref()
            .and_then(|c| c.enabled)
            .unwrap_or(crate::governance::capability::DEFAULT_CAPABILITIES_ENABLED)
    });
    if enabled {
        (
            Need::Required,
            format!(
                "capability tokens are enabled ([capabilities].enabled / {})",
                crate::governance::capability::ENV_CAPABILITIES
            ),
        )
    } else {
        (
            Need::NotRequired,
            "capability tokens are disabled".to_string(),
        )
    }
}

/// State of a private/public pair (`priv`, then the derivable files).
/// `derivable` are the files a surviving private half regenerates.
fn pair_state(private: &KeyFile, derivable: &[&KeyFile]) -> (RoleState, String) {
    let all = std::iter::once(private).chain(derivable.iter().copied());
    if let Some(bad) = all.clone().find(|f| f.unreadable()) {
        return (
            RoleState::Partial(Partial::Unreadable),
            unreadable_detail(bad),
        );
    }
    let derivable_missing: Vec<&KeyFile> =
        derivable.iter().copied().filter(|f| !f.present).collect();
    let any_present = all.clone().any(|f| f.present);
    if !any_present {
        return (RoleState::Absent, "absent".to_string());
    }
    if private.present {
        if derivable_missing.is_empty() {
            return (RoleState::Complete, "present".to_string());
        }
        let names: Vec<String> = derivable_missing
            .iter()
            .map(|f| f.path.display().to_string())
            .collect();
        return (
            RoleState::Partial(Partial::Recoverable),
            format!(
                "{} present, {} missing — repaired from the private half by `keys init`",
                private.path.display(),
                names.join(", ")
            ),
        );
    }
    (
        RoleState::Partial(Partial::LostPrivate),
        format!(
            "{} is MISSING while {} exists — the private half cannot be derived and is \
             deliberately NOT regenerated (that would mint a different key); restore it from \
             backup, or remove the surviving files to accept a fresh key",
            private.path.display(),
            all.filter(|f| f.present)
                .map(|f| f.path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    )
}

fn unreadable_detail(f: &KeyFile) -> String {
    if !f.regular {
        format!(
            "{} is not a regular file (a symlink or directory) — remove it or restore the real file",
            f.path.display()
        )
    } else if f.size_ok == Some(false) {
        format!(
            "{} has the wrong size for a raw key — restore it from backup",
            f.path.display()
        )
    } else {
        format!(
            "{} is mode {:04o}; fix: {}",
            f.path.display(),
            f.mode.unwrap_or_default(),
            f.chmod_fix()
        )
    }
}

/// Observe the posture of `dir` for `agent_id` under the declared `shape`.
/// Read-only. Reads no key material.
///
/// # Errors
/// The TLS leaf exists but cannot be parsed (a corrupt artefact is an
/// error, never "absent").
pub fn observe(
    dir: &Path,
    agent_id: &str,
    shape: DeploymentShape,
    config: &AppConfig,
) -> Result<Posture> {
    use crate::identity::keypair::{DAEMON_KEYPAIR_LABEL, agent_priv_path, agent_pub_path};
    let mut roles = Vec::with_capacity(RoleId::ALL.len());
    let (at_rest_need, at_rest_why) = at_rest_needed(config, shape);

    // recovery-anchor
    let recovery_file = KeyFile::observe(
        escrow::recovery_pub_path(dir),
        Custody::Public,
        Some(RAW_KEY_LEN),
    );
    let recovery_enrolled = recovery_file.present && !recovery_file.unreadable();
    let (state, detail) = if recovery_file.unreadable() {
        (
            RoleState::Partial(Partial::Unreadable),
            unreadable_detail(&recovery_file),
        )
    } else if recovery_file.present {
        (RoleState::Complete, "present".to_string())
    } else {
        (
            RoleState::Absent,
            format!(
                "no deployment recovery key is enrolled, so no at-rest escrow can be written; \
                 mint one: {}",
                escrow::REMEDY_ENROLL_RECOVERY_KEY
            ),
        )
    };
    roles.push(Role {
        id: RoleId::RecoveryAnchor,
        purpose: "the deployment recovery public key every at-rest escrow is wrapped under \
                  (its private half lives OFF-NODE with the operator)",
        need: at_rest_need,
        why: at_rest_why.clone(),
        files: vec![recovery_file],
        state,
        detail,
        expires_in_days: None,
        mint_command: Some(escrow::REMEDY_ENROLL_RECOVERY_KEY.to_string()),
    });

    // identity + daemon-signer
    for (id, label, purpose, why, mint) in [
        (
            RoleId::Identity,
            agent_id,
            "signs this node's links, attestations and audit rows as the resolved agent id",
            format!("every installation signs as `{agent_id}`"),
            format!("ai-memory identity generate --agent-id {agent_id}"),
        ),
        (
            RoleId::DaemonSigner,
            DAEMON_KEYPAIR_LABEL,
            "signs the daemon's own ledger rows (the reserved `daemon` label)",
            "every daemon writes a signed ledger".to_string(),
            KEYS_INIT.to_string(),
        ),
    ] {
        let private = KeyFile::observe(
            agent_priv_path(dir, label),
            Custody::Private,
            Some(RAW_KEY_LEN),
        );
        let public = KeyFile::observe(
            agent_pub_path(dir, label),
            Custody::Public,
            Some(RAW_KEY_LEN),
        );
        let (state, detail) = pair_state(&private, &[&public]);
        roles.push(Role {
            id,
            purpose,
            need: Need::Always,
            why,
            files: vec![private, public],
            state,
            detail,
            expires_in_days: None,
            mint_command: Some(mint),
        });
    }

    // at-rest-wrap
    let (x_pub, x_priv) = crate::encryption::x25519_key_paths(agent_id, dir);
    let private = KeyFile::observe(x_priv, Custody::Private, Some(RAW_KEY_LEN));
    let escrow_file = KeyFile::observe(escrow::escrow_path(agent_id, dir), Custody::Escrow, None);
    let public = KeyFile::observe(x_pub, Custody::Public, Some(RAW_KEY_LEN));
    let (state, mut detail) = pair_state(&private, &[&escrow_file, &public]);
    if state == RoleState::Partial(Partial::LostPrivate) {
        detail = if escrow_file.present {
            format!(
                "{} is MISSING but its escrow {} exists — restore it: {}",
                private.path.display(),
                escrow_file.path.display(),
                escrow::REMEDY_RECOVER
            )
        } else {
            format!(
                "{} is MISSING and no escrow exists — every row sealed under it is unreadable \
                 until it is restored from backup; nothing here can regenerate it",
                private.path.display()
            )
        };
    } else if state == RoleState::Partial(Partial::Recoverable)
        && !escrow_file.present
        && !recovery_enrolled
    {
        detail = format!(
            "{} present, {} missing and no recovery key is enrolled to wrap it under — enroll \
             one first: {}",
            private.path.display(),
            escrow_file.path.display(),
            escrow::REMEDY_ENROLL_RECOVERY_KEY
        );
    }
    roles.push(Role {
        id: RoleId::AtRestWrap,
        purpose: "wraps the per-record data keys that seal memory content at rest (X25519), \
                  escrowed under the recovery key",
        need: at_rest_need,
        why: at_rest_why,
        files: vec![private, escrow_file, public],
        state,
        detail,
        expires_in_days: None,
        mint_command: Some(KEYS_INIT.to_string()),
    });

    // tls
    let tls_dir = dir.join(crate::tls_bootstrap::TLS_SUBDIR);
    let leaf = crate::tls_bootstrap::leaf_status(dir)?;
    let fleet = shape != DeploymentShape::Singleton;
    let ca_key = KeyFile::observe(
        tls_dir.join(crate::tls_bootstrap::LOCAL_CA_KEY_FILE),
        Custody::Private,
        None,
    );
    let ca_cert = KeyFile::observe(
        tls_dir.join(crate::tls_bootstrap::LOCAL_CA_CERT_FILE),
        Custody::Public,
        None,
    );
    let leaf_key = KeyFile::observe(
        tls_dir.join(crate::tls_bootstrap::SERVER_KEY_FILE),
        Custody::Private,
        None,
    );
    let leaf_cert = KeyFile::observe(
        tls_dir.join(crate::tls_bootstrap::SERVER_CERT_FILE),
        Custody::Public,
        None,
    );
    let files = [&ca_key, &ca_cert, &leaf_key, &leaf_cert];
    let any_present = files.iter().any(|f| f.present);
    let (state, detail, why, mint) = if fleet {
        let why = format!(
            "{} takes enterprise PKI: {}",
            shape.config_line(),
            crate::transit_encryption::REMEDY_ENTERPRISE_PKI
        );
        if any_present {
            (
                RoleState::OperatorSupplied,
                "present; operator material under a fleet shape is never touched here".to_string(),
                why,
                None,
            )
        } else {
            (RoleState::Absent, "absent".to_string(), why, None)
        }
    } else if let Some(bad) = files.iter().find(|f| f.unreadable()) {
        (
            RoleState::Partial(Partial::Unreadable),
            unreadable_detail(bad),
            SINGLETON_TLS_WHY.to_string(),
            Some(KEYS_INIT.to_string()),
        )
    } else if !any_present {
        (
            RoleState::Absent,
            "absent".to_string(),
            SINGLETON_TLS_WHY.to_string(),
            Some(KEYS_INIT.to_string()),
        )
    } else if ca_key.present && ca_cert.present {
        if leaf_key.present && leaf_cert.present {
            (
                RoleState::Complete,
                "present".to_string(),
                SINGLETON_TLS_WHY.to_string(),
                Some(KEYS_INIT.to_string()),
            )
        } else {
            (
                RoleState::Partial(Partial::Recoverable),
                format!(
                    "the local CA is present and the server certificate is not — re-issued \
                     from the CA by `keys init` (the CA is never rewritten)"
                ),
                SINGLETON_TLS_WHY.to_string(),
                Some(KEYS_INIT.to_string()),
            )
        }
    } else if ca_cert.present {
        (
            RoleState::Partial(Partial::LostPrivate),
            format!(
                "{} is MISSING while {} exists — the CA every bundled client trusts cannot be \
                 re-issued without its key and is deliberately NOT regenerated; restore the key \
                 from backup, or remove the whole {} directory to accept a fresh CA",
                ca_key.path.display(),
                ca_cert.path.display(),
                tls_dir.display()
            ),
            SINGLETON_TLS_WHY.to_string(),
            Some(KEYS_INIT.to_string()),
        )
    } else {
        (
            RoleState::Partial(Partial::Unreadable),
            format!(
                "{} exists without {} — the CA certificate cannot be re-issued here; restore it \
                 from backup, or remove the whole {} directory to accept a fresh CA",
                ca_key.path.display(),
                ca_cert.path.display(),
                tls_dir.display()
            ),
            SINGLETON_TLS_WHY.to_string(),
            Some(KEYS_INIT.to_string()),
        )
    };
    roles.push(Role {
        id: RoleId::Tls,
        purpose: "the listener's certificate and key (#3705: every hop is TLS)",
        need: Need::Always,
        why,
        files: vec![ca_key, ca_cert, leaf_key, leaf_cert],
        state,
        detail,
        expires_in_days: leaf.days_remaining,
        mint_command: mint,
    });

    // capability-owner
    let (need, why) = capabilities_needed(config);
    let owner = crate::governance::capability::OWNER_ISSUER;
    let private = KeyFile::observe(
        agent_priv_path(dir, owner),
        Custody::Private,
        Some(RAW_KEY_LEN),
    );
    let caproot = KeyFile::observe(
        crate::governance::capability::caproot_path(dir, owner)?,
        Custody::Private,
        Some(crate::governance::capability::ROOT_SECRET_LEN as u64),
    );
    let public = KeyFile::observe(
        agent_pub_path(dir, owner),
        Custody::Public,
        Some(RAW_KEY_LEN),
    );
    let (state, mut detail) = pair_state(&private, &[&caproot, &public]);
    if state == RoleState::Partial(Partial::Recoverable) && !caproot.present {
        detail.push_str(
            " (a fresh owner.caproot invalidates every outstanding owner-issued token — the \
             documented rotation)",
        );
    }
    roles.push(Role {
        id: RoleId::CapabilityOwner,
        purpose: "mints and attributes capability tokens (the reserved `owner` issuer)",
        need,
        why,
        files: vec![private, caproot, public],
        state,
        detail,
        expires_in_days: None,
        mint_command: Some("ai-memory capability init".to_string()),
    });

    #[cfg(unix)]
    let key_dir_mode = {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(dir)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
    };
    #[cfg(not(unix))]
    let key_dir_mode = None;

    Ok(Posture {
        key_dir: dir.to_path_buf(),
        key_dir_mode,
        agent_id: agent_id.to_string(),
        shape: shape.as_str().to_string(),
        recovery_enrolled,
        roles,
    })
}
