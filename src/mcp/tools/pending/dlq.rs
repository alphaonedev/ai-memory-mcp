// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Caller-ownership-filtered DLQ listing helper for
//! `handle_subscription_dlq_list_for`.

use crate::models::field_names;
use serde_json::{Value, json};

/// Wrapper around the JSON response payload produced by
/// [`list_dlq_for_caller`].
///
/// Keeps the helper from adding a new legacy JSON-value string-error signature
/// (QUAL-6) while keeping caller-facing errors as `String` propagated via `?`.
pub(super) struct DlqListPayload(pub(super) Value);

/// List subscription DLQ rows visible to `caller`, enforcing the #1118
/// caller-ownership gate and the #7366 failed-lookup visibility rule.
pub(super) fn list_dlq_for_caller(
    conn: &rusqlite::Connection,
    subscription_id: Option<&str>,
    limit: usize,
    caller: &str,
    admin_ids: &[String],
) -> Result<DlqListPayload, String> {
    // v0.7.0 #1118 (SR-1 #6, HIGH) — caller-ownership gate.
    //
    // Two attack shapes the gate closes:
    // 1. Targeted: an attacker who knows a victim's subscription_id
    //    (logs, prior cross-talk) replays the DLQ payload bodies,
    //    which carry the same memory snippets the subscriber would
    //    have received.
    // 2. Untargeted full-tenant scan: with `subscription_id=None`,
    //    pre-#1118 list_dlq returned every tenant's DLQ rows.
    //
    // Fix:
    //   - When `subscription_id` is `Some`: look up the owner; if it
    //     does not match the caller, return the not-found envelope.
    //   - When `subscription_id` is `None`: filter the returned rows
    //     to only those whose subscription owner == caller. This
    //     preserves the per-tenant operator inventory use-case while
    //     refusing to leak cross-tenant payloads.
    let rows_all = crate::subscriptions::list_dlq(conn, subscription_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("list_dlq", e))?;
    let mut rows: Vec<_> = if subscription_id
        .is_some_and(crate::subscriptions::scan_failure::is_scan_failure_sub_id)
    {
        // v1.0.0 #7366: failed-lookup records belong to no subscription, so
        // the owner gate cannot apply; they are attributed to the writer.
        rows_all
            .into_iter()
            .filter(|r| {
                crate::subscriptions::scan_failure::scan_failure_visible(r, caller, admin_ids)
            })
            .collect()
    } else if let Some(sid) = subscription_id {
        let owner = crate::subscriptions::get_owner(conn, sid)
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err("get_owner", e))?;
        if owner.as_deref() != Some(caller) {
            // Identical wire shape to "no DLQ entries since the
            // subscription rolled over". Cannot distinguish from
            // not-found.
            return Ok(DlqListPayload(json!({
                "count": 0,
                (field_names::SUBSCRIPTION_ID): subscription_id,
                "limit": limit,
                "entries": Vec::<Value>::new(),
            })));
        }
        rows_all
    } else {
        // Filter cross-tenant rows by resolving each row's
        // subscription owner. Owners that don't match the caller are
        // dropped. We cache the per-id ownership lookup so we don't
        // re-query the same subscription_id repeatedly on a
        // multi-event sub.
        let mut owners: std::collections::HashMap<String, Option<String>> =
            std::collections::HashMap::new();
        let mut out = Vec::with_capacity(rows_all.len());
        for row in rows_all {
            if crate::subscriptions::scan_failure::scan_failure_visible(&row, caller, admin_ids) {
                // v1.0.0 #7366: a failed-lookup record, shown to its writer.
                out.push(row);
                continue;
            }
            let sid = row.subscription_id.clone();
            let owner = match owners.get(&sid) {
                Some(o) => o.clone(),
                None => {
                    let o = crate::subscriptions::get_owner(conn, &sid)
                        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("get_owner", e))?;
                    owners.insert(sid.clone(), o.clone());
                    o
                }
            };
            if owner.as_deref() == Some(caller) {
                out.push(row);
            }
        }
        out
    };

    if rows.len() > limit {
        rows.truncate(limit);
    }
    Ok(DlqListPayload(json!({
        "count": rows.len(),
        (field_names::SUBSCRIPTION_ID): subscription_id,
        "limit": limit,
        "entries": rows,
    })))
}
