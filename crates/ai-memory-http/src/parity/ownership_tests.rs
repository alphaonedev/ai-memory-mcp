// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `handlers::parity::ownership`.

use super::ownership::owner_gate_refusal_body;
use super::*;

#[cfg(test)]
mod require_caller_owns_memory_tests {
    use super::*;
    use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};
    use serde_json::json;

    const SITE: crate::identity::owner_stamp::MutationSite =
        crate::identity::owner_stamp::MutationSite::sqlite(
            crate::identity::owner_stamp::funnel::UPDATE,
        );

    pub(super) fn mem_with(metadata: serde_json::Value) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: "test-id".to_string(),
            tier: Tier::Long,
            namespace: "test-ns".to_string(),
            title: "test".to_string(),
            content: "test".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: "2026-05-20T00:00:00Z".to_string(),
            updated_at: "2026-05-20T00:00:00Z".to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        }
    }

    #[test]
    fn owner_passes() {
        let mem = mem_with(json!({"agent_id": "alice"}));
        assert!(require_caller_owns_memory(&mem, "alice", false, SITE).is_none());
    }

    #[test]
    fn non_owner_blocked() {
        let mem = mem_with(json!({"agent_id": "alice"}));
        assert!(require_caller_owns_memory(&mem, "bob", false, SITE).is_some());
    }

    /// #3426 / #3339 — a row the caller cannot READ (another agent's
    /// `private` row, the absent-scope default) is refused with the read
    /// path's own `404`, never a `403` that confirms the id exists.
    #[test]
    fn invisible_cross_owner_row_masks_as_not_found_3426() {
        let mem = mem_with(json!({"agent_id": "alice"}));
        let resp = require_caller_owns_memory(&mem, "bob", false, SITE).expect("refused");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// #3426 — a row the caller CAN read (`collective`) but does not own is
    /// refused `403`: masking a readable row as missing would be a lie.
    #[test]
    fn visible_cross_owner_row_refuses_forbidden_3426() {
        let mem = mem_with(json!({"agent_id": "alice", "scope": "collective"}));
        let resp = require_caller_owns_memory(&mem, "bob", false, SITE).expect("refused");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// #3426 — the shared constructor cannot name an owner: it has no owner
    /// parameter, and the body it builds carries exactly the closed set of
    /// keys `{error, code, caller, <ids>}`.
    #[test]
    fn owner_gate_refusal_body_is_closed_vocabulary_3426() {
        let body = owner_gate_refusal_body(
            crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
            Some("bob"),
            RefusedResource::Memory("m-1"),
        );
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["caller", "code", "error", "id"]);
        assert_eq!(body["code"], crate::errors::error_codes::NOT_OWNER);

        let body = owner_gate_refusal_body(
            crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER,
            None,
            RefusedResource::Link {
                source_id: "s",
                target_id: "t",
            },
        );
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["code", "error", "source_id", "target_id"]);
        assert!(body.get("owner").is_none());
    }

    /// #3124 rule (e) census — the pre-#3124 pin: an unstamped row the
    /// caller can READ passes the HTTP gate. It is the `warn` (default)
    /// posture; the `refuse` twin below is the single cross-backend
    /// policy's other half. PR 9390: the row is `collective` because an
    /// unstamped `private` row is hidden from bob (cell below).
    #[test]
    fn legacy_unowned_passes() {
        use crate::identity::owner_stamp::UnstampedMutationMode::Warn;
        let mem = mem_with(json!({"scope": "collective"}));
        assert!(require_caller_owns_memory_with_mode(&mem, "bob", false, SITE, Warn).is_none());
        let mem = mem_with(json!({"agent_id": "", "scope": "collective"}));
        assert!(require_caller_owns_memory_with_mode(&mem, "bob", false, SITE, Warn).is_none());
    }

    /// PR 9390 (security M1) — an UNSTAMPED row gets the same visibility
    /// verdict as a stamped one, BEFORE the #3124 posture: a private
    /// unstamped row (missing scope is private) answers bob the read
    /// path's 404 in both postures, byte-equal to a hidden stamped row,
    /// never an admission and never the 403 that confirms the id.
    #[tokio::test]
    async fn unstamped_private_row_is_hidden_before_the_posture_9390() {
        use crate::identity::owner_stamp::UnstampedMutationMode::{Refuse, Warn};
        let hidden_body = axum::body::to_bytes(hidden_row_refusal().into_body(), 4096)
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default();
        for meta in [
            json!({}),
            json!({"scope": "private"}),
            json!({"agent_id": "", "scope": "private"}),
            json!({"agent_id": null}),
        ] {
            for mode in [Warn, Refuse] {
                let mem = mem_with(meta.clone());
                let resp = require_caller_owns_memory_with_mode(&mem, "bob", false, SITE, mode)
                    .unwrap_or_else(|| panic!("{meta} {mode:?}: hidden row admitted"));
                assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{meta} {mode:?}");
                let body = axum::body::to_bytes(resp.into_body(), 4096)
                    .await
                    .map(|b| b.to_vec())
                    .unwrap_or_default();
                assert_eq!(body, hidden_body, "{meta} {mode:?}: one hidden-row body");
            }
        }
        // The daemon reads every row and stays admitted.
        let mem = mem_with(json!({"scope": "private"}));
        assert!(require_caller_owns_memory_with_mode(&mem, "daemon", false, SITE, Warn).is_none());
    }

    #[test]
    fn legacy_unowned_refused_under_refuse_3124() {
        use crate::identity::owner_stamp::UnstampedMutationMode::Refuse;
        for meta in [
            json!({}),
            json!({"agent_id": ""}),
            json!({"agent_id": null}),
        ] {
            let mem = mem_with(meta);
            assert!(
                require_caller_owns_memory_with_mode(&mem, "bob", false, SITE, Refuse).is_some()
            );
        }
        // The daemon pass-through is pre-existing and posture-independent.
        let mem = mem_with(json!({}));
        assert!(
            require_caller_owns_memory_with_mode(&mem, "daemon", false, SITE, Refuse).is_none()
        );
    }

    #[test]
    fn malformed_owner_refused_in_both_postures_3124() {
        use crate::identity::owner_stamp::UnstampedMutationMode::{Refuse, Warn};
        let mem = mem_with(json!({"agent_id": 42}));
        for mode in [Warn, Refuse] {
            assert!(require_caller_owns_memory_with_mode(&mem, "42", false, SITE, mode).is_some());
        }
    }

    #[test]
    fn daemon_passes() {
        let mem = mem_with(json!({"agent_id": "alice"}));
        assert!(require_caller_owns_memory(&mem, "daemon", false, SITE).is_none());
    }

    #[test]
    fn inbox_target_passes_when_allowed() {
        let mem = mem_with(json!({
            "agent_id": "alice",
            "target_agent_id": "bob",
        }));
        // allow_inbox = true (DELETE case): bob is the inbox target,
        // permitted to consume the message.
        assert!(require_caller_owns_memory(&mem, "bob", true, SITE).is_none());
    }

    #[test]
    fn inbox_target_blocked_when_disallowed() {
        let mem = mem_with(json!({
            "agent_id": "alice",
            "target_agent_id": "bob",
        }));
        // allow_inbox = false (UPDATE/PROMOTE case): bob may NOT
        // mutate alice's row even though he's the inbox target.
        assert!(require_caller_owns_memory(&mem, "bob", false, SITE).is_some());
    }

    #[test]
    fn inbox_target_mismatch_blocked() {
        let mem = mem_with(json!({
            "agent_id": "alice",
            "target_agent_id": "carol",
        }));
        // bob is neither owner nor inbox target.
        assert!(require_caller_owns_memory(&mem, "bob", true, SITE).is_some());
    }
}

#[cfg(test)]
mod not_visible_refusal_tests_8994 {
    use super::*;
    use serde_json::json;

    const SITE: crate::identity::owner_stamp::MutationSite =
        crate::identity::owner_stamp::MutationSite::sqlite(
            crate::identity::owner_stamp::funnel::UNLINK,
        );
    const OWNER: &str = "ai:alice";
    const STRANGER: &str = "ai:mallory";

    fn mem(id: &str, owner: &str, scope: &str) -> Memory {
        let mut m = super::require_caller_owns_memory_tests::mem_with(json!({
            "agent_id": owner,
            "scope": scope,
        }));
        m.id = id.to_string();
        m
    }

    async fn body_of(resp: axum::response::Response) -> (StatusCode, Vec<u8>) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default();
        (status, bytes)
    }

    #[test]
    fn visibility_follows_the_canonical_read_predicate() {
        let private = mem("p", OWNER, "private");
        let collective = mem("c", OWNER, "collective");
        assert_eq!(RowVisibility::of(&private, OWNER), RowVisibility::Visible);
        assert_eq!(
            RowVisibility::of(&private, STRANGER),
            RowVisibility::NotVisible
        );
        assert_eq!(
            RowVisibility::of(&collective, STRANGER),
            RowVisibility::Visible
        );
        assert_eq!(
            RowVisibility::of(&private, crate::identity::sentinels::DAEMON_PRINCIPAL),
            RowVisibility::Visible
        );
        assert_eq!(
            RowVisibility::from_scoped_lookup(true),
            RowVisibility::Visible
        );
        assert_eq!(
            RowVisibility::from_scoped_lookup(false),
            RowVisibility::NotVisible
        );
    }

    #[tokio::test]
    async fn not_visible_refusal_bodies_are_exact() {
        let (s, b) = body_of(not_visible_refusal(RefusedResource::SourceMemory("x1"))).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        assert_eq!(
            v,
            json!({"error": crate::errors::msg::SOURCE_MEMORY_NOT_FOUND, "source_id": "x1"})
        );
        let (s, b) = body_of(not_visible_refusal(RefusedResource::LineageRoot("r1"))).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        assert_eq!(
            v,
            json!({"error": crate::errors::msg::SOURCE_MEMORY_NOT_FOUND, "id": "r1"})
        );
        for resource in [
            RefusedResource::Memory("m1"),
            RefusedResource::Link {
                source_id: "a",
                target_id: "b",
            },
        ] {
            let (s, b) = body_of(not_visible_refusal(resource)).await;
            assert_eq!(s, StatusCode::NOT_FOUND);
            let (hs, hb) = body_of(hidden_row_refusal()).await;
            assert_eq!((s, b), (hs, hb), "one hidden-row shape for {resource:?}");
        }
    }

    /// The private pair and the decoy pair are byte-identical for a
    /// stranger; a visible pair the stranger does not own keeps 403.
    #[tokio::test]
    async fn unlink_gate_private_pair_equals_decoy_pair() {
        let src = mem("s", OWNER, "private");
        let tgt = mem("t", OWNER, "private");
        let private = unlink_gate(
            None,
            Some((&tgt, RowVisibility::of(&tgt, STRANGER))),
            "s",
            "t",
            STRANGER,
            SITE,
        );
        let decoy = unlink_gate(None, None, "s", "t", STRANGER, SITE);
        let (ps, pb) =
            body_of(private.unwrap_or_else(|| (StatusCode::OK, "").into_response())).await;
        let (ds, db) = body_of(decoy.unwrap_or_else(|| (StatusCode::OK, "").into_response())).await;
        assert_eq!(ps, StatusCode::NOT_FOUND);
        assert_eq!((ps, pb), (ds, db));

        let csrc = mem("s", OWNER, "collective");
        let refused = unlink_gate(Some(&csrc), None, "s", "t", STRANGER, SITE);
        let (rs, _) =
            body_of(refused.unwrap_or_else(|| (StatusCode::OK, "").into_response())).await;
        assert_eq!(rs, StatusCode::FORBIDDEN, "visible but not owned keeps 403");

        assert!(
            unlink_gate(
                Some(&src),
                Some((&tgt, RowVisibility::Visible)),
                "s",
                "t",
                OWNER,
                SITE
            )
            .is_none()
        );
        assert!(
            unlink_gate(
                None,
                None,
                "s",
                "t",
                crate::identity::sentinels::DAEMON_PRINCIPAL,
                SITE
            )
            .is_none()
        );
    }

    /// PR 9390 (code L3) — a source the caller cannot see answers like
    /// `(None, None)` even when the caller owns (and sees) the target:
    /// the target owner deleting the edge would be a 200-versus-404
    /// existence oracle on the hidden source.
    #[tokio::test]
    async fn unlink_gate_hidden_source_owned_target_equals_decoy_9390() {
        let decoy = unlink_gate(None, None, "s", "t", STRANGER, SITE);
        let (ds, db) = body_of(decoy.unwrap_or_else(|| (StatusCode::OK, "").into_response())).await;
        assert_eq!(ds, StatusCode::NOT_FOUND);
        for scope in ["private", "collective"] {
            let tgt = mem("t", STRANGER, scope);
            let hidden_source = unlink_gate(
                None,
                Some((&tgt, RowVisibility::of(&tgt, STRANGER))),
                "s",
                "t",
                STRANGER,
                SITE,
            );
            let (hs, hb) =
                body_of(hidden_source.unwrap_or_else(|| (StatusCode::OK, "").into_response()))
                    .await;
            assert_eq!(
                (hs, hb),
                (ds, db.clone()),
                "{scope} owned target, hidden source answers like the decoy pair"
            );
        }
    }

    /// PR 9390 M1 — a refusal on a row the caller cannot read renders as
    /// not-found for EVERY reason (the PostgreSQL #1628 unstamped reasons
    /// included), byte-equal to the owner-reason refusal.
    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn not_visible_refusal_hides_every_reason_9390() {
        use crate::store::StoreError;
        let deny = |reason: &str| StoreError::PermissionDenied {
            action: "update".into(),
            target: "row-9390".into(),
            reason: reason.into(),
        };
        let (ws, wb) = body_of(crate::handlers::store_err_to_response_for(
            deny(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY),
            RowVisibility::NotVisible,
        ))
        .await;
        assert_eq!(ws, StatusCode::NOT_FOUND);
        for reason in [
            "memory has no agent_id stamp; tenant writes refused (use admin path)",
            "memory has no agent_id stamp; tenant deletes refused (use admin path)",
            "memory has no agent_id stamp; tenant archives refused (use admin path)",
            "any other refusal reason",
        ] {
            let (s, b) = body_of(crate::handlers::store_err_to_response_for(
                deny(reason),
                RowVisibility::NotVisible,
            ))
            .await;
            assert_eq!((s, b), (ws, wb.clone()), "{reason}");
            // A visible row keeps its 403: the refusal is about ownership.
            let (vs, _) = body_of(crate::handlers::store_err_to_response_for(
                deny(reason),
                RowVisibility::Visible,
            ))
            .await;
            assert_eq!(vs, StatusCode::FORBIDDEN, "{reason}");
        }
    }
}
