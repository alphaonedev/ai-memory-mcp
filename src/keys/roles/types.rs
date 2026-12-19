// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared key-role posture types and read-only file metadata observation (#3717).

use std::path::{Path, PathBuf};

/// Who may hold a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Custody {
    /// Secret material: mode `0o600`, back up, never distribute.
    Private,
    /// Public material: mode `0o644`, safe to distribute.
    Public,
    /// The at-rest key wrapped under the recovery key: mode `0o600`, back
    /// up together with the private material (it is useless without the
    /// off-node recovery key and harmless to lose while the `.priv` lives).
    Escrow,
}

impl Custody {
    /// Whether this custody class belongs on the BACK UP list.
    #[must_use]
    pub fn is_backed_up(self) -> bool {
        matches!(self, Self::Private | Self::Escrow)
    }

    /// The mode a file of this custody must carry.
    #[must_use]
    pub fn expected_mode(self) -> u32 {
        match self {
            Self::Private | Self::Escrow => 0o600,
            Self::Public => 0o644,
        }
    }
}

/// One file of a role, as observed (never read).
#[derive(Clone, Debug, serde::Serialize)]
pub struct KeyFile {
    pub path: PathBuf,
    pub custody: Custody,
    pub present: bool,
    /// `mode & 0o777` on unix when present.
    pub mode: Option<u32>,
    /// Present AND a regular file (not a symlink, not a directory).
    pub regular: bool,
    /// Present AND the size a raw key of this kind must have, when the
    /// kind has a fixed size (`None` = no size rule for this file).
    pub size_ok: Option<bool>,
}

impl KeyFile {
    pub(super) fn observe(path: PathBuf, custody: Custody, expected_len: Option<u64>) -> Self {
        let meta = std::fs::symlink_metadata(&path).ok();
        let present = meta.is_some();
        let regular = meta.as_ref().is_some_and(std::fs::Metadata::is_file);
        #[cfg(unix)]
        let mode = meta.as_ref().map(|m| {
            use std::os::unix::fs::PermissionsExt as _;
            m.permissions().mode() & 0o777
        });
        #[cfg(not(unix))]
        let mode = None;
        let size_ok = match (expected_len, meta.as_ref()) {
            (Some(n), Some(m)) => Some(m.len() == n),
            _ => None,
        };
        Self {
            path,
            custody,
            present,
            mode,
            regular,
            size_ok,
        }
    }

    /// A present PRIVATE / ESCROW file readable by group or others, or a
    /// present file of any custody writable by them.
    #[must_use]
    pub fn mode_is_loose(&self) -> bool {
        let Some(mode) = self.mode else {
            return false;
        };
        match self.custody {
            Custody::Private | Custody::Escrow => mode & 0o077 != 0,
            Custody::Public => mode & 0o022 != 0,
        }
    }

    /// Present but not usable as a key file: not a regular file, a wrong
    /// size, or (private) a loose mode.
    #[must_use]
    pub fn unreadable(&self) -> bool {
        self.present && (!self.regular || self.size_ok == Some(false) || self.mode_is_loose())
    }

    /// `chmod` line for a loose file.
    #[must_use]
    pub fn chmod_fix(&self) -> String {
        format!(
            "chmod {:04o} {}",
            self.custody.expected_mode(),
            self.path.display()
        )
    }
}

/// Whether a role is needed under the observed configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Need {
    /// Every installation needs it.
    Always,
    /// Needed under this configuration / shape.
    Required,
    /// Not needed under this configuration.
    NotRequired,
}

/// The roles, in plan order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoleId {
    RecoveryAnchor,
    Identity,
    DaemonSigner,
    AtRestWrap,
    Tls,
    CapabilityOwner,
}

impl RoleId {
    /// Every role, in plan order.
    pub const ALL: [Self; 6] = [
        Self::RecoveryAnchor,
        Self::Identity,
        Self::DaemonSigner,
        Self::AtRestWrap,
        Self::Tls,
        Self::CapabilityOwner,
    ];

    /// Stable kebab-case label (output, JSON, doctor facts).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::RecoveryAnchor => "recovery-anchor",
            Self::Identity => "identity",
            Self::DaemonSigner => "daemon-signer",
            Self::AtRestWrap => "at-rest-wrap",
            Self::Tls => "tls",
            Self::CapabilityOwner => "capability-owner",
        }
    }
}

/// Why a role is only partly on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Partial {
    /// The private half survives; everything missing derives from it.
    /// Repaired in place, never re-minted.
    Recoverable,
    /// The private half is gone. Nothing here can regenerate it without
    /// minting a DIFFERENT key; refused until the operator restores it (or,
    /// for the at-rest key, recovers it from its escrow).
    LostPrivate,
    /// A file is present but unusable (wrong size, not a regular file, a
    /// loose mode). Refused with the fix named.
    Unreadable,
}

/// The typed state of a role on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "partial")]
pub enum RoleState {
    /// No file of the role exists.
    Absent,
    /// Every file of the role exists and is usable.
    Complete,
    /// Some files exist.
    Partial(Partial),
    /// Material this installation must never touch (a fleet shape's TLS).
    OperatorSupplied,
}

/// One role as observed.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Role {
    pub id: RoleId,
    pub purpose: &'static str,
    pub need: Need,
    /// Why the role has this `need` under this configuration.
    pub why: String,
    pub files: Vec<KeyFile>,
    pub state: RoleState,
    /// What is missing / wrong, and the remedy, in plain language.
    pub detail: String,
    /// The TLS leaf's days to expiry (negative = expired).
    pub expires_in_days: Option<i64>,
    /// The command that mints this role, when this installation can.
    pub mint_command: Option<String>,
}

/// The observed posture of a key directory for one agent.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Posture {
    pub key_dir: PathBuf,
    /// `mode & 0o777` of the key directory on unix.
    pub key_dir_mode: Option<u32>,
    pub agent_id: String,
    pub shape: String,
    /// A deployment recovery key is enrolled (escrows can be written).
    pub recovery_enrolled: bool,
    pub roles: Vec<Role>,
}

impl Posture {
    /// Every present file on the BACK UP list (private + escrow), by path.
    #[must_use]
    pub fn back_up(&self) -> Vec<&Path> {
        self.files_where(|f| f.custody.is_backed_up())
    }

    /// Every present PUBLIC file, by path.
    #[must_use]
    pub fn distribute(&self) -> Vec<&Path> {
        self.files_where(|f| f.custody == Custody::Public)
    }

    fn files_where(&self, pred: impl Fn(&KeyFile) -> bool) -> Vec<&Path> {
        self.roles
            .iter()
            .flat_map(|r| r.files.iter())
            .filter(|f| f.present && pred(f))
            .map(|f| f.path.as_path())
            .collect()
    }

    /// The role by id (every role is always listed).
    #[must_use]
    pub fn role(&self, id: RoleId) -> &Role {
        self.roles
            .iter()
            .find(|r| r.id == id)
            .expect("every RoleId is observed")
    }

    /// Required roles that are not complete.
    #[must_use]
    pub fn missing_required(&self) -> Vec<&Role> {
        self.roles
            .iter()
            .filter(|r| {
                r.need != Need::NotRequired
                    && !matches!(r.state, RoleState::Complete | RoleState::OperatorSupplied)
            })
            .collect()
    }

    /// Every present file whose mode is loose.
    #[must_use]
    pub fn loose_files(&self) -> Vec<&KeyFile> {
        self.roles
            .iter()
            .flat_map(|r| r.files.iter())
            .filter(|f| f.mode_is_loose())
            .collect()
    }

    /// `true` when the key directory itself admits group or others.
    #[must_use]
    pub fn key_dir_is_loose(&self) -> bool {
        self.key_dir_mode.is_some_and(|m| m & 0o077 != 0)
    }
}
