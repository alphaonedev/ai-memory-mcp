// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed substrate-layer error envelope (issue #962).
//!
//! Before this module, `src/storage/` returned `anyhow::Result<T>` and
//! emitted `anyhow::bail!("memory not found: …")` etc. Handlers downcast
//! to error strings (`msg.contains("ambiguous ID prefix")`) and lost
//! typed information at every layer transition. This module captures
//! the substrate's refusal categories as discriminable variants so the
//! HTTP / MCP / CLI surfaces can pattern-match instead of string-match.
//!
//! Wire shape is preserved: `StorageError` is wrapped via
//! `anyhow::Error::new(StorageError::…)` so the existing
//! `anyhow::Result<T>` return type stays unchanged, and the handler
//! layer's `MemoryError::from(anyhow::Error)` impl downcasts to map each
//! variant to the right HTTP status. This is the same pattern used by
//! [`super::GovernanceRefusal`], [`super::ConflictError`], and
//! [`super::VersionConflict`].

//! Re-exports [`LinkEnd`], [`StorageError`], [`LINK_CYCLE_ERR_PREFIX`], and
//! [`LINK_PERMISSION_DENIED_ERR_PREFIX`] from `crate::store::sal_types::storage_error`
//! so existing `crate::storage::*` / `crate::db::*` callers compile unchanged.

pub use crate::store::sal_types::storage_error::{
    LINK_CYCLE_ERR_PREFIX, LINK_FORWARD_TIMESTAMP_ERR_PREFIX, LINK_PERMISSION_DENIED_ERR_PREFIX,
    LinkEnd, StorageError,
};

// Note: `anyhow::Error::from<E: StdError>` already covers `StorageError`
// via the blanket impl, so an explicit `From<StorageError> for
// anyhow::Error` would conflict. Substrate code wraps via the explicit
// `anyhow::Error::new(StorageError::…)` constructor for clarity at the
// call sites, but `?` + `Into` also work transparently.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_memory_not_found_bare() {
        let e = StorageError::MemoryNotFound {
            id: "abc123".into(),
            role: None,
        };
        assert_eq!(e.to_string(), "memory not found: abc123");
    }

    #[test]
    fn display_memory_not_found_source() {
        let e = StorageError::MemoryNotFound {
            id: "src1".into(),
            role: Some(LinkEnd::Source),
        };
        assert_eq!(e.to_string(), "source memory not found: src1");
    }

    #[test]
    fn display_memory_not_found_target() {
        let e = StorageError::MemoryNotFound {
            id: "tgt1".into(),
            role: Some(LinkEnd::Target),
        };
        assert_eq!(e.to_string(), "target memory not found: tgt1");
    }

    #[test]
    fn display_pending_action_not_found() {
        let e = StorageError::PendingActionNotFound {
            pending_id: "pa-7".into(),
        };
        assert_eq!(e.to_string(), "pending action not found: pa-7");
    }

    #[test]
    fn display_ambiguous_id_prefix_preserves_legacy_format() {
        let e = StorageError::AmbiguousIdPrefix {
            prefix: "ab".into(),
            candidates: vec!["abc1".into(), "abc2".into()],
        };
        // The legacy bail! format `"ambiguous ID prefix 'X': N matches\n<ids>"`
        // is preserved so existing `.to_string().contains("ambiguous ID prefix")`
        // call sites continue to match through the typed envelope.
        assert_eq!(
            e.to_string(),
            "ambiguous ID prefix 'ab': 2 matches\nabc1\nabc2",
        );
    }

    #[test]
    fn display_invalid_argument_passes_reason_through() {
        let e = StorageError::InvalidArgument {
            reason: "max_depth must be >= 1".into(),
        };
        assert_eq!(e.to_string(), "max_depth must be >= 1");
    }

    #[test]
    fn display_pending_action_state_invalid() {
        let e = StorageError::PendingActionStateInvalid {
            pending_id: "pa-9".into(),
            status: "rejected".into(),
        };
        assert_eq!(
            e.to_string(),
            "cannot execute non-approved action (status=rejected)",
        );
    }

    #[test]
    fn display_link_permission_denied_starts_with_canonical_prefix() {
        let e = StorageError::LinkPermissionDenied {
            reason: "rule R042 fired".into(),
        };
        let s = e.to_string();
        assert!(
            s.starts_with(LINK_PERMISSION_DENIED_ERR_PREFIX),
            "expected canonical prefix, got: {s}",
        );
        assert_eq!(
            s,
            format!("{LINK_PERMISSION_DENIED_ERR_PREFIX}: rule R042 fired")
        );
    }

    #[test]
    fn display_link_reflection_cycle_starts_with_canonical_prefix() {
        let e = StorageError::LinkReflectionCycle {
            source_id: "a".into(),
            target_id: "b".into(),
        };
        let s = e.to_string();
        assert!(
            s.starts_with(LINK_CYCLE_ERR_PREFIX),
            "expected canonical prefix, got: {s}",
        );
        assert!(s.contains("a --reflects_on--> b"));
    }

    #[test]
    fn display_approver_laundering_includes_all_fields() {
        let e = StorageError::ApproverLaundering {
            pending_id: "pa-1".into(),
            claimed: "agent-x".into(),
            requester: "agent-y".into(),
        };
        let s = e.to_string();
        assert!(s.contains("'agent-x'"));
        assert!(s.contains("'agent-y'"));
        assert!(s.contains("pending_id=pa-1"));
    }

    #[test]
    fn display_unique_conflict_passes_reason_through() {
        let e = StorageError::UniqueConflict {
            reason: "title 'X' already exists".into(),
        };
        assert_eq!(e.to_string(), "title 'X' already exists");
    }

    #[test]
    fn display_archive_restore_collision_format() {
        let e = StorageError::ArchiveRestoreCollision { id: "m1".into() };
        assert_eq!(
            e.to_string(),
            "cannot restore: memory m1 already exists in active table (would overwrite)",
        );
    }

    #[test]
    fn display_archive_supersede_failed_format() {
        let e = StorageError::ArchiveSupersedeFailed {
            archived_id: "arch-7".into(),
        };
        assert_eq!(e.to_string(), "supersede archive failed for arch-7");
    }

    #[test]
    fn display_sqlcipher_missing_passphrase_format() {
        let e = StorageError::SqlcipherMissingPassphrase;
        assert!(e.to_string().contains("AI_MEMORY_DB_PASSPHRASE"));
        assert!(e.to_string().contains("--db-passphrase-file"));
    }

    #[test]
    fn anyhow_from_storage_error_roundtrip_preserves_downcast() {
        // Wrap via the same constructor substrate code uses
        // (anyhow's blanket `From<E: StdError>` impl is what materially
        // moves the value into the chain; we test that downcast still
        // recovers the typed variant on the other side).
        let e: anyhow::Error = anyhow::Error::new(StorageError::MemoryNotFound {
            id: "id1".into(),
            role: None,
        });
        let recovered = e
            .downcast_ref::<StorageError>()
            .expect("typed error must survive anyhow round-trip");
        assert!(matches!(recovered, StorageError::MemoryNotFound { .. }));
    }
}
