// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Cohesive v1.1.0 update helpers split out of [`super::update`] to keep
//! `update.rs` under the QUAL-10 module-size ceiling and share review-due,
//! corroboration, and quota-byte preparation across PostgreSQL and SQLite.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use crate::models::{Memory, Tier, UpdateMemory};

/// `#10817` — validate top-level `body.review_due_at` and inline
/// `body.metadata.review_due_at` before backend dispatch so both PG and SQLite
/// reject malformed timestamps with HTTP 400.
pub(super) fn validate_review_due_update(
    body: &UpdateMemory,
) -> Result<Option<Option<String>>, Response> {
    let validated: Option<Option<String>> = match body.review_due_at.as_deref() {
        None => None,
        Some(raw) if raw.trim().is_empty() => Some(None),
        Some(raw) => match crate::models::review_due::validate_review_due_at(raw) {
            Ok(canon) => Some(Some(canon)),
            Err(e) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response());
            }
        },
    };
    if validated.is_none()
        && let Some(ref meta) = body.metadata
    {
        match crate::models::review_due::read_review_due_at_strict(meta) {
            Ok(Some(inline_due)) => {
                if let Err(e) = crate::models::review_due::validate_review_due_at(inline_due) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": e.to_string()})),
                    )
                        .into_response());
                }
            }
            Ok(None) => {}
            Err(e) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response());
            }
        }
    }
    Ok(validated)
}

/// `#10817` — merge a validated `review_due_at` patch (or canonicalize an
/// inline `metadata.review_due_at`) onto the target metadata object.
pub(super) fn apply_review_due_metadata(
    meta_slot: &mut Option<Value>,
    existing_meta: Option<&Value>,
    validated_review_due_at: Option<Option<&str>>,
) {
    if let Some(due_action) = validated_review_due_at {
        let mut target_meta = meta_slot
            .take()
            .unwrap_or_else(|| existing_meta.cloned().unwrap_or_else(|| json!({})));
        match due_action {
            Some(canon) => {
                if let Some(obj) = target_meta.as_object_mut() {
                    obj.insert(
                        crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                        Value::String(canon.to_string()),
                    );
                }
            }
            None => {
                if let Some(obj) = target_meta.as_object_mut() {
                    obj.remove(crate::models::review_due::META_REVIEW_DUE_AT);
                }
                crate::models::review_due::clear_review_notified(&mut target_meta);
            }
        }
        *meta_slot = Some(target_meta);
    } else if let Some(meta) = meta_slot.as_mut()
        && let Ok(Some(inline_due)) = crate::models::review_due::read_review_due_at_strict(meta)
        && let Ok(canon) = crate::models::review_due::validate_review_due_at(inline_due)
        && let Some(obj) = meta.as_object_mut()
    {
        obj.insert(
            crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
            Value::String(canon),
        );
    }
}

/// `#10646` `G-03b` + `#10830` (`STD2-NHI-P0-1`) — enforce non-operator update
/// caps, preserve corroboration on metadata-only patches, and reset
/// corroboration to `Asserted` on any title/content/`valid_until` mutation.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors corroboration policy inputs shared across PG and SQLite update paths"
)]
pub(super) fn apply_update_corroboration(
    existing: Option<&Memory>,
    patch_title: Option<&str>,
    patch_content: Option<&str>,
    patch_valid_until: Option<&str>,
    tier: &mut Option<Tier>,
    priority: &mut Option<i32>,
    confidence: &mut Option<f64>,
    metadata: &mut Option<Value>,
    is_operator: bool,
) {
    let (substantive_change, eff_sha, next_ver) = match existing {
        Some(ex) => {
            let eff_title = patch_title.unwrap_or(ex.title.as_str());
            let eff_content = patch_content.unwrap_or(ex.content.as_str());
            let cur_vu_canon = crate::validate::canonical_valid_time_opt(ex.valid_until.as_deref());
            let patch_vu_canon = crate::validate::canonical_valid_time_opt(patch_valid_until);
            let eff_valid_until = patch_vu_canon.as_deref().or(cur_vu_canon.as_deref());
            let changed = eff_title != ex.title
                || eff_content != ex.content
                || (patch_vu_canon.is_some() && patch_vu_canon != cur_vu_canon);
            let sha = crate::corroboration::corroboration_content_sha256(
                eff_title,
                eff_content,
                ex.valid_from.as_deref(),
                eff_valid_until,
            );
            (changed, Some(sha), Some(ex.version.saturating_add(1)))
        }
        None => (false, None, None),
    };
    let _ = crate::corroboration::apply_update_corroboration_policy_with_mutation(
        existing.map(|m| &m.metadata),
        tier,
        priority,
        confidence,
        metadata,
        is_operator,
        crate::corroboration::active_corroboration_config(),
        substantive_change,
        eff_sha,
        next_ver,
    );
}

/// FBL-12 (`#2378`) — compute `(owner, effective_namespace, old_bytes, new_bytes)`
/// for in-place storage-growth quota charging; returns `None` for unowned rows.
pub(super) fn compute_update_quota_inputs(
    existing: &Memory,
    patch_namespace: Option<&str>,
    patch_title: Option<&str>,
    patch_content: Option<&str>,
    new_meta: &Value,
) -> Option<(String, String, i64, i64)> {
    let owner = existing
        .metadata
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if owner.is_empty() {
        return None;
    }
    let eff_ns = patch_namespace
        .unwrap_or(existing.namespace.as_str())
        .to_string();
    let new_title = patch_title.unwrap_or(existing.title.as_str());
    let new_content = patch_content.unwrap_or(existing.content.as_str());
    let new_bytes =
        crate::quotas::coordination_payload_bytes(&[new_title, new_content], &[new_meta]);
    let old_bytes = crate::quotas::coordination_payload_bytes(
        &[&existing.title, &existing.content],
        &[&existing.metadata],
    );
    Some((owner, eff_ns, old_bytes, new_bytes))
}

/// Build the SAL [`crate::store::UpdatePatch`] from the HTTP [`UpdateMemory`] body.
#[cfg(feature = "sal")]
pub(super) fn build_pg_update_patch(body: &UpdateMemory) -> crate::store::UpdatePatch {
    crate::store::UpdatePatch {
        title: body.title.clone(),
        content: body.content.clone(),
        tier: body.tier.clone(),
        namespace: body.namespace.clone(),
        tags: body.tags.clone(),
        priority: body.priority,
        confidence: body.confidence,
        metadata: body.metadata.clone(),
        source_uri: body.source_uri.clone(),
        valid_until: body.valid_until.clone(),
        expires_at: body.expires_at.clone(),
        lifecycle_state: body
            .lifecycle_state
            .as_deref()
            .and_then(crate::models::LifecycleState::from_str),
        authority_origin: body.authority_origin,
        authority_origin_operator_verified: None,
        falsifiers: body.falsifiers.clone(),
    }
}
