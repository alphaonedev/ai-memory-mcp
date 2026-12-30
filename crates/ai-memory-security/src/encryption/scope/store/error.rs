// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed refusals and shared error helpers for the scope-key store.

use anyhow::anyhow;
use std::path::Path;

use crate::encryption::escrow;
use crate::encryption::scope::ISSUE_TAG;

/// Detail prefix of a scope-key file that cannot be opened or read
/// (R15: one constant, not a repeated literal).
const UNREADABLE_DETAIL: &str = "unreadable";

/// Typed refusals of the scope-key store. Every one fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopeKeyStoreError {
    /// No deployment recovery key is enrolled, so a scope key cannot be
    /// escrowed and is not minted.
    EscrowUnavailable {
        /// Namespace whose mint was refused.
        namespace: String,
    },
    /// Mint or supersede was asked for with no reader.
    NoRecipients {
        /// Namespace concerned.
        namespace: String,
    },
    /// Removing this stanza would leave the key with no reader.
    LastRecipient {
        /// Namespace concerned.
        namespace: String,
        /// Epoch concerned.
        epoch: u32,
    },
    /// The caller's KEK holds no stanza for this key.
    NotAReader {
        /// Namespace concerned.
        namespace: String,
        /// Epoch concerned.
        epoch: u32,
        /// Fingerprint of the caller's KEK.
        kek_fingerprint: String,
    },
    /// The store has no record for this key.
    UnknownKey {
        /// Namespace concerned.
        namespace: String,
        /// Key named by the caller.
        key: String,
    },
    /// A record exists for this epoch with a different key id: two keys were
    /// minted for one generation (divergence), so neither is trusted here.
    KeyIdMismatch {
        /// Namespace concerned.
        namespace: String,
        /// Epoch concerned.
        epoch: u32,
    },
    /// An unwrapped stanza names another key or namespace, or does not match
    /// the record's key-check commitment.
    StanzaBindingMismatch {
        /// Namespace concerned.
        namespace: String,
        /// Epoch concerned.
        epoch: u32,
    },
    /// The recovery secret is not the key the escrow stanza was sealed to.
    RecoveryKeyMismatch {
        /// Namespace concerned.
        namespace: String,
        /// Epoch concerned.
        epoch: u32,
    },
    /// A record file is unreadable, malformed, inconsistent or insecure.
    RecordCorrupt {
        /// The file concerned.
        path: String,
        /// What is wrong.
        detail: String,
    },
    /// The namespace is too long for the stanza length prefix.
    NamespaceTooLong,
    /// The epoch counter would overflow.
    EpochExhausted {
        /// Namespace concerned.
        namespace: String,
    },
    /// The D4 partial-result signal: this node's ledger for the namespace is
    /// older than the head the caller requires (a head a peer advertised), so
    /// rows sealed under keys it may not hold yet stay sealed until a refresh
    /// (`/keys/scope` pull, E2) catches up. Never flattened to "not a reader".
    SealedForeign {
        /// Namespace concerned.
        namespace: String,
        /// Ledger head of the local cache.
        cached_head: u64,
        /// Ledger head the caller required.
        required_head: u64,
    },
    /// The audit log does not chain: a missing, reordered or edited entry, a
    /// previous-epoch pointer that is not the head, or records that disagree
    /// with the log.
    AuditChainMismatch {
        /// Namespace concerned.
        namespace: String,
        /// What is wrong.
        detail: String,
    },
    /// Supersede found a recovery key other than the one the current epoch is
    /// escrowed to; the escrow chain is not forked silently.
    RecoveryKeyChanged {
        /// Namespace concerned.
        namespace: String,
        /// Escrow fingerprint of the current epoch.
        previous: String,
        /// Fingerprint of the enrolled recovery key.
        current: String,
    },
}

impl ScopeKeyStoreError {
    /// Stable class name for logs and metrics.
    pub const CLASS: &'static str = "scope_key_store_refused";
}

impl std::fmt::Display for ScopeKeyStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EscrowUnavailable { namespace } => write!(
                f,
                "{ISSUE_TAG}: no recovery key is enrolled, so a scope key for namespace \
                 {namespace:?} cannot be escrowed and is not minted (run `{}`)",
                escrow::REMEDY_ENROLL_RECOVERY_KEY
            ),
            Self::NoRecipients { namespace } => write!(
                f,
                "{ISSUE_TAG}: a scope key for namespace {namespace:?} needs at least one reader"
            ),
            Self::LastRecipient { namespace, epoch } => write!(
                f,
                "{ISSUE_TAG}: refusing to remove the last reader of namespace {namespace:?} \
                 epoch {epoch}"
            ),
            Self::NotAReader {
                namespace,
                epoch,
                kek_fingerprint,
            } => write!(
                f,
                "{ISSUE_TAG}: KEK {kek_fingerprint} is not a reader of namespace {namespace:?} \
                 epoch {epoch}; the row stays sealed"
            ),
            Self::UnknownKey { namespace, key } => write!(
                f,
                "{ISSUE_TAG}: no scope key {key} is known for namespace {namespace:?}; the row \
                 stays sealed"
            ),
            Self::KeyIdMismatch { namespace, epoch } => write!(
                f,
                "{ISSUE_TAG}: namespace {namespace:?} epoch {epoch} is held under a different \
                 key id (two keys minted for one generation); refusing both"
            ),
            Self::StanzaBindingMismatch { namespace, epoch } => write!(
                f,
                "{ISSUE_TAG}: a stanza of namespace {namespace:?} epoch {epoch} does not match \
                 its record; refusing it"
            ),
            Self::RecoveryKeyMismatch { namespace, epoch } => write!(
                f,
                "{ISSUE_TAG}: the recovery key is not the one namespace {namespace:?} epoch \
                 {epoch} was escrowed to"
            ),
            Self::RecordCorrupt { path, detail } => {
                write!(f, "{ISSUE_TAG}: scope-key record {path} refused: {detail}")
            }
            Self::NamespaceTooLong => {
                write!(f, "{ISSUE_TAG}: namespace too long for a scope-key stanza")
            }
            Self::EpochExhausted { namespace } => write!(
                f,
                "{ISSUE_TAG}: namespace {namespace:?} has exhausted its epoch counter"
            ),
            Self::SealedForeign {
                namespace,
                cached_head,
                required_head,
            } => write!(
                f,
                "{ISSUE_TAG}: namespace {namespace:?} scope-key ledger is at head {cached_head}, \
                 {required_head} is required; rows under newer keys stay sealed until the \
                 ledger is refreshed"
            ),
            Self::AuditChainMismatch { namespace, detail } => write!(
                f,
                "{ISSUE_TAG}: scope-key audit log of namespace {namespace:?} refused: {detail}"
            ),
            Self::RecoveryKeyChanged {
                namespace,
                previous,
                current,
            } => write!(
                f,
                "{ISSUE_TAG}: namespace {namespace:?} is escrowed to recovery key {previous}, the \
                 enrolled recovery key is {current}; refusing to fork the escrow chain"
            ),
        }
    }
}

impl std::error::Error for ScopeKeyStoreError {}

/// Downcast an error chain to [`ScopeKeyStoreError`].
#[must_use]
pub fn scope_key_store_error(err: &anyhow::Error) -> Option<&ScopeKeyStoreError> {
    err.downcast_ref::<ScopeKeyStoreError>()
}

pub(super) fn refuse(err: ScopeKeyStoreError) -> anyhow::Error {
    anyhow::Error::new(err)
}

/// The typed refusal for a key the store does not hold.
pub(crate) fn unknown_scope_key(
    namespace: &str,
    key: crate::encryption::scope::ScopeKeyRef,
) -> anyhow::Error {
    refuse(ScopeKeyStoreError::UnknownKey {
        namespace: namespace.to_string(),
        key: key.to_string(),
    })
}

pub(super) fn corrupt(path: &Path, detail: impl Into<String>) -> ScopeKeyStoreError {
    ScopeKeyStoreError::RecordCorrupt {
        path: path.display().to_string(),
        detail: detail.into(),
    }
}

/// The [`ScopeKeyStoreError::RecordCorrupt`] detail of an I/O read failure.
pub(super) fn unreadable_detail(error: &std::io::Error) -> String {
    format!("{UNREADABLE_DETAIL}: {error}")
}

pub(super) fn poisoned() -> anyhow::Error {
    anyhow!("{ISSUE_TAG}: the scope-key cache lock is poisoned; refusing to answer from it")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_key_store_error_display_downcast_and_helpers_cov() {
        let all = [
            ScopeKeyStoreError::EscrowUnavailable {
                namespace: "ns/a".into(),
            },
            ScopeKeyStoreError::NoRecipients {
                namespace: "ns/a".into(),
            },
            ScopeKeyStoreError::LastRecipient {
                namespace: "ns/a".into(),
                epoch: 1,
            },
            ScopeKeyStoreError::NotAReader {
                namespace: "ns/a".into(),
                epoch: 2,
                kek_fingerprint: "fp1".into(),
            },
            ScopeKeyStoreError::UnknownKey {
                namespace: "ns/a".into(),
                key: "k1".into(),
            },
            ScopeKeyStoreError::KeyIdMismatch {
                namespace: "ns/a".into(),
                epoch: 3,
            },
            ScopeKeyStoreError::StanzaBindingMismatch {
                namespace: "ns/a".into(),
                epoch: 4,
            },
            ScopeKeyStoreError::RecoveryKeyMismatch {
                namespace: "ns/a".into(),
                epoch: 5,
            },
            corrupt(Path::new("/nonexistent/rec.json"), "bad json"),
            ScopeKeyStoreError::NamespaceTooLong,
            ScopeKeyStoreError::EpochExhausted {
                namespace: "ns/a".into(),
            },
            ScopeKeyStoreError::SealedForeign {
                namespace: "ns/a".into(),
                cached_head: 1,
                required_head: 5,
            },
            ScopeKeyStoreError::AuditChainMismatch {
                namespace: "ns/a".into(),
                detail: "gap".into(),
            },
            ScopeKeyStoreError::RecoveryKeyChanged {
                namespace: "ns/a".into(),
                previous: "old".into(),
                current: "new".into(),
            },
        ];
        assert_eq!(ScopeKeyStoreError::CLASS, "scope_key_store_refused");
        for err in &all {
            assert!(err.to_string().contains(ISSUE_TAG));
            let wrapped = refuse(err.clone());
            assert_eq!(scope_key_store_error(&wrapped), Some(err));
        }
        assert!(scope_key_store_error(&anyhow!("unrelated")).is_none());
        let uk = unknown_scope_key(
            "ns/z",
            crate::encryption::scope::ScopeKeyRef {
                key_id: crate::encryption::scope::ScopeKeyId::random(),
                epoch: 7,
            },
        );
        assert!(matches!(
            scope_key_store_error(&uk),
            Some(ScopeKeyStoreError::UnknownKey { .. })
        ));
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        assert!(unreadable_detail(&io_err).starts_with(UNREADABLE_DETAIL));
        assert!(poisoned().to_string().contains("poisoned"));
    }
}
