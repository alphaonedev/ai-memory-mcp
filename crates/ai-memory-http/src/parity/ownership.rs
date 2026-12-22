// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Ownership, visibility, and unlink refusal helpers for HTTP parity handlers.

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::models::Memory;

/// #954 — DRY helper for the caller-vs-row-owner ownership gate that
/// guards mutating handlers (update, promote, delete, archive, restore,
/// link create / delete).
///
/// Returns `None` when the caller is permitted to mutate the row;
/// returns `Some(403 Forbidden response)` when ownership fails —
/// caller short-circuits with `return` on the `Some` branch.
///
/// The decision is the ONE mutation predicate
/// ([`crate::identity::owner_stamp::metadata_admits_mutation`], #3124) plus
/// the pre-existing sqlite `daemon` pass-through:
/// - an UNSTAMPED row (missing / null / `""` `agent_id`) is admitted with a
///   WARN + counter under `AI_MEMORY_UNSTAMPED_MUTATION=warn` (the default —
///   the pre-#3124 legacy-unowned carve-out) and refused under `refuse`;
/// - a MALFORMED (non-string) `agent_id` is never matched or admitted;
/// - `caller == "daemon"` → daemon-origin path exempt; the audit
///   chain captures the daemon-origin write via signed_events.
/// - `allow_inbox && metadata.target_agent_id == caller` on a row that is
///   not unstamped → the sender-stamped inbox carve-out from the DELETE
///   handler. Only the recipient of an inbox message may delete it; passing
///   `allow_inbox = false` disables this carve-out for handlers
///   (update / promote) where the inbox target should NOT be able
///   to mutate someone else's row.
///
/// **Wire shape on rejection (#3426, folding #3339).** Two leak-resistant
/// refusals, chosen by whether the caller may READ the row at all — the
/// same two answers the postgres branch already gave, because its
/// handlers fetch through a visibility-scoped SAL `get`:
/// - not readable by the caller (another agent's `private` row — the
///   default, since a row with no `metadata.scope` key is private) →
///   [`hidden_row_refusal`]: `404 {"error": "not found"}`, byte-identical
///   to the read path's answer, so the write path is no longer an
///   existence oracle;
/// - readable but not owned (a `collective` row, a subtree-scoped row in
///   the caller's subtree, or an unstamped row under
///   `AI_MEMORY_UNSTAMPED_MUTATION=refuse`) → [`owner_gate_refusal`]:
///   `403 {"error": "caller does not own this memory", "code": "NOT_OWNER",
///   "caller": "<caller>", "id": "<id>"}`. An unstamped refusal additionally
///   carries `"reason"` naming the `reown` remedy (additive, #3124).
///
/// Neither body names the owning agent id. Pre-#3426 the refusal carried
/// an `"owner"` field, disclosing WHO holds a row to a caller that is not
/// entitled to it; the owner is now emitted only to the server-side
/// [`crate::handlers::AUTHZ_TRACE_TARGET`] warn line.
#[must_use]
pub fn require_caller_owns_memory(
    mem: &Memory,
    caller: &str,
    allow_inbox: bool,
    site: crate::identity::owner_stamp::MutationSite,
) -> Option<axum::response::Response> {
    require_caller_owns_memory_with_mode(
        mem,
        caller,
        allow_inbox,
        site,
        crate::identity::owner_stamp::mode(),
    )
}

/// [`require_caller_owns_memory`] under an explicit unstamped-row posture —
/// the seam unit tests use to pin both postures without touching the
/// process environment.
#[must_use]
pub(crate) fn require_caller_owns_memory_with_mode(
    mem: &Memory,
    caller: &str,
    allow_inbox: bool,
    site: crate::identity::owner_stamp::MutationSite,
    mode: crate::identity::owner_stamp::UnstampedMutationMode,
) -> Option<axum::response::Response> {
    use crate::identity::owner_stamp::{OwnerStamp, REASON_UNSTAMPED_REFUSED};
    if caller == crate::identity::sentinels::DAEMON_PRINCIPAL {
        return None;
    }
    // PR 9390 M1 — the visibility verdict comes FIRST for an unstamped row:
    // the #3124 `warn` posture admits an unstamped row for any caller, so
    // pre-fix a row the caller cannot read was written (PUT / DELETE /
    // promote) and answered 2xx where an absent id answered 404. A hidden
    // row now answers exactly like an absent one and nothing is written; a
    // VISIBLE unstamped row still meets the #3124 gate below unchanged.
    if OwnerStamp::of(&mem.metadata).is_unstamped()
        && !crate::visibility::is_readable_on_query(mem, Some(caller), Some(&mem.namespace))
    {
        return Some(hidden_row_refusal());
    }
    if crate::identity::owner_stamp::metadata_admits_mutation_with_mode(
        &mem.metadata,
        &mem.id,
        caller,
        allow_inbox,
        site,
        mode,
    ) {
        return None;
    }
    let stamp = OwnerStamp::of(&mem.metadata);
    let owner = stamp.owner_for_display();
    // #3426 — the owner id stays SERVER-SIDE. Operators keep the full
    // `caller != owner` attribution in this structured AUTHZ trace line;
    // the refused caller gets a body that names neither.
    tracing::warn!(
        target: crate::handlers::AUTHZ_TRACE_TARGET,
        "ownership-gate refusal: caller {caller} != owner {owner} (id={})",
        mem.id
    );
    // #3426 / #3339 — hide-on-write for a row the caller cannot READ.
    // Pre-fix the sqlite branch answered `403 + owner` for a private row
    // owned by someone else while `GET` answered `404`, so the write path
    // was an existence AND identity oracle for rows the caller may not
    // see. The postgres branch already masked these (its handlers fetch
    // through a visibility-scoped `store.get`, which yields `NotFound` →
    // 404), so this converges sqlite ONTO the standing postgres contract
    // rather than inventing a third behaviour. Denial-preserving: a row
    // refused before is still refused, only less informatively. The
    // predicate is the canonical read funnel (#3348/#3549) with the row's
    // own namespace named, exactly as the kg handlers consult it.
    if !crate::visibility::is_readable_on_query(mem, Some(caller), Some(&mem.namespace)) {
        return Some(hidden_row_refusal());
    }
    let resource = RefusedResource::Memory(&mem.id);
    if stamp.is_unstamped() {
        // #3124 — the unstamped-row refusal keeps its additive `reason`
        // naming the `reown` remedy. There is no owner to leak here.
        return Some(owner_gate_refusal_with_reason(
            crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
            Some(caller),
            resource,
            REASON_UNSTAMPED_REFUSED,
        ));
    }
    Some(owner_gate_refusal(
        crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
        Some(caller),
        resource,
    ))
}

/// #3426 — which id(s) an [`owner_gate_refusal`] echoes back, as a closed
/// set rather than caller-supplied key strings (rust-1.98 API-09 /
/// ERRORS-09).
///
/// The gate sites differ only in what the refused row is CALLED on the
/// wire — `id` for a memory the caller addressed directly, `source_id` for
/// the source row of a graph edge, `source_id` + `target_id` for a link
/// the caller asked to sever — and a closed enum keeps a future site from
/// inventing a key (`"owner"` included) by passing a literal. Every value
/// here was SUPPLIED by the refused caller, so echoing it discloses nothing
/// it did not already know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusedResource<'a> {
    /// The memory the caller addressed directly, echoed as `id`.
    Memory(&'a str),
    /// The source row of a link / graph traversal, echoed as `source_id`.
    SourceMemory(&'a str),
    /// Both endpoints of a link the caller asked to sever, echoed as
    /// `source_id` + `target_id`.
    Link {
        /// The edge's source memory id.
        source_id: &'a str,
        /// The edge's target memory id.
        target_id: &'a str,
    },
    /// #3407 — the namespace whose governance standard the caller asked to
    /// bind or clear, echoed as `namespace`.
    Namespace(&'a str),
    /// #3407 — the webhook subscription the caller asked to remove, echoed
    /// as `id` (the same key the success envelope uses).
    Subscription(&'a str),
    /// #8994 — the root row of a lineage walk, echoed as `id` (the key the
    /// lineage success envelope uses).
    LineageRoot(&'a str),
}

impl RefusedResource<'_> {
    /// Insert this resource's id field(s) into a refusal body.
    fn write_into(self, body: &mut serde_json::Map<String, serde_json::Value>) {
        match self {
            Self::Memory(id) => {
                body.insert("id".to_string(), json!(id));
            }
            Self::SourceMemory(source_id) => {
                body.insert("source_id".to_string(), json!(source_id));
            }
            Self::Link {
                source_id,
                target_id,
            } => {
                body.insert("source_id".to_string(), json!(source_id));
                body.insert("target_id".to_string(), json!(target_id));
            }
            Self::Namespace(namespace) => {
                body.insert("namespace".to_string(), json!(namespace));
            }
            Self::Subscription(id) | Self::LineageRoot(id) => {
                body.insert("id".to_string(), json!(id));
            }
        }
    }
}

/// #3426 — the single leak-resistant wire shape for EVERY cross-owner
/// authorization refusal on the HTTP surface.
///
/// The owning agent id is deliberately **not a parameter**: a refusal
/// built through this constructor is structurally incapable of naming the
/// owner, so a future gate cannot reintroduce the disclosure by copying a
/// neighbouring `json!` literal. The owner belongs in the server-side
/// [`crate::handlers::AUTHZ_TRACE_TARGET`] warn line at the call site, never on the
/// wire.
///
/// `caller` is `Option` because the postgres branch reaches this refusal
/// through `postgres_gate::store_err_to_response`, which maps a bare
/// [`crate::store::StoreError`] and has no caller principal in scope;
/// omitting the field is strictly less disclosure, never more.
///
/// **Wire shape.** `403 Forbidden` with body
/// `{"error": "<error>", "code": "NOT_OWNER", "caller": "<caller>", ...ids}`,
/// where the id key(s) come from [`RefusedResource`] and `"caller"` is
/// present only when known. `code` is the closed-vocabulary
/// [`crate::errors::error_codes::NOT_OWNER`] slug on every site; `error`
/// is the per-gate SSOT message (`errors::msg::CALLER_DOES_NOT_OWN_MEMORY`
/// / `CALLER_NOT_SOURCE_MEMORY_OWNER` / `CALLER_NOT_LINK_ENDPOINT_OWNER`),
/// byte-identical on both backends because it is the same const the SAL
/// adapters put in `StoreError::PermissionDenied.reason`.
#[must_use]
pub fn owner_gate_refusal(
    error: &str,
    caller: Option<&str>,
    resource: RefusedResource<'_>,
) -> axum::response::Response {
    let body = owner_gate_refusal_body(error, caller, resource);
    (StatusCode::FORBIDDEN, Json(serde_json::Value::Object(body))).into_response()
}

/// [`owner_gate_refusal`] with an additive `"reason"` field — the #3124
/// unstamped-row remedy. Still takes no owner parameter.
#[must_use]
pub fn owner_gate_refusal_with_reason(
    error: &str,
    caller: Option<&str>,
    resource: RefusedResource<'_>,
    reason: &str,
) -> axum::response::Response {
    let mut body = owner_gate_refusal_body(error, caller, resource);
    body.insert("reason".to_string(), json!(reason));
    (StatusCode::FORBIDDEN, Json(serde_json::Value::Object(body))).into_response()
}

pub(super) fn owner_gate_refusal_body(
    error: &str,
    caller: Option<&str>,
    resource: RefusedResource<'_>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut body = serde_json::Map::new();
    body.insert("error".to_string(), json!(error));
    body.insert(
        "code".to_string(),
        json!(crate::errors::error_codes::NOT_OWNER),
    );
    if let Some(caller) = caller {
        body.insert("caller".to_string(), json!(caller));
    }
    resource.write_into(&mut body);
    body
}

/// #3426 / #3339 — the hide-on-write refusal for a row the caller is not
/// entitled to READ, byte-identical to the `404` body the read path and
/// the postgres branch already return, so a non-owner cannot tell
/// "exists but not yours" from "does not exist".
#[must_use]
pub fn hidden_row_refusal() -> axum::response::Response {
    (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
}

/// #8994 — whether the caller may READ a row an id-addressed route found.
///
/// A route that finds a row the caller cannot read must answer exactly as
/// it answers for an id that names no row at all; otherwise the answer is
/// an existence oracle for private rows. The verdict is the canonical read
/// funnel (#3348/#3549) with the row's own namespace named, the same
/// predicate [`require_caller_owns_memory_with_mode`] consults. The daemon
/// principal reads everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowVisibility {
    /// The caller may read the row; an ownership refusal stays `403`.
    Visible,
    /// The caller may not read the row (or no row exists): the route
    /// answers its own not-found shape via [`not_visible_refusal`].
    NotVisible,
}

impl RowVisibility {
    /// The read-funnel verdict for `mem` as seen by `caller`.
    #[must_use]
    pub fn of(mem: &Memory, caller: &str) -> Self {
        if caller == crate::identity::sentinels::DAEMON_PRINCIPAL
            || crate::visibility::is_readable_on_query(mem, Some(caller), Some(&mem.namespace))
        {
            Self::Visible
        } else {
            Self::NotVisible
        }
    }

    /// The verdict from a visibility-scoped lookup (the postgres
    /// `store.get` with the caller's context): a row it returned is
    /// visible, a row it did not return is not.
    #[must_use]
    pub fn from_scoped_lookup(found: bool) -> Self {
        if found {
            Self::Visible
        } else {
            Self::NotVisible
        }
    }
}

/// #8994 — the ONE not-found answer per refused resource, used for a row
/// that does not exist AND for a row the caller cannot read, on both
/// backends, so the two cases are byte-identical on the wire.
///
/// - [`RefusedResource::SourceMemory`]: `404 {"error": SOURCE_MEMORY_NOT_FOUND, "source_id"}`
/// - [`RefusedResource::LineageRoot`]: `404 {"error": SOURCE_MEMORY_NOT_FOUND, "id"}`
/// - every other resource: [`hidden_row_refusal`] (`404 {"error": "not found"}`)
///
/// Every echoed id was supplied by the caller, so it discloses nothing.
#[must_use]
pub fn not_visible_refusal(resource: RefusedResource<'_>) -> axum::response::Response {
    match resource {
        RefusedResource::SourceMemory(_) | RefusedResource::LineageRoot(_) => {
            let mut body = serde_json::Map::new();
            body.insert(
                "error".to_string(),
                json!(crate::errors::msg::SOURCE_MEMORY_NOT_FOUND),
            );
            resource.write_into(&mut body);
            (StatusCode::NOT_FOUND, Json(serde_json::Value::Object(body))).into_response()
        }
        RefusedResource::Memory(_)
        | RefusedResource::Link { .. }
        | RefusedResource::Namespace(_)
        | RefusedResource::Subscription(_) => hidden_row_refusal(),
    }
}

/// #8994 / #9043 — the one unlink gate both backends of `DELETE
/// /api/v1/links` consult.
///
/// `source` is the source row **only when the caller can read it** (`None`
/// for a source that is absent OR not visible). `target` is the target row
/// when one was found, with its [`RowVisibility`]; a visibility-scoped
/// lookup (postgres) only ever hands in visible targets. The ownership
/// predicate sees the target row whatever its visibility, so hiding a row
/// never widens an admission.
///
/// - daemon: admitted (`None`);
/// - neither endpoint visible: [`not_visible_refusal`] for the link, so a
///   private pair answers like a decoy pair and nothing is written;
/// - the source visible: the canonical `unlink_admitted` predicate;
/// - the source absent or not visible: the same [`not_visible_refusal`]
///   whatever the target (PR 9390 L3: pre-fix the owner of the target was
///   admitted, so it could remove a link from another agent's hidden source
///   and learn the source exists);
/// - otherwise `403 NOT_OWNER` with [`crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER`].
#[must_use]
pub fn unlink_gate(
    source: Option<&Memory>,
    target: Option<(&Memory, RowVisibility)>,
    source_id: &str,
    target_id: &str,
    caller: &str,
    site: crate::identity::owner_stamp::MutationSite,
) -> Option<axum::response::Response> {
    use crate::identity::owner_stamp::{LinkEndpoint, UnlinkVerdict, unlink_verdict};
    if caller == crate::identity::sentinels::DAEMON_PRINCIPAL {
        return None;
    }
    let resource = RefusedResource::Link {
        source_id,
        target_id,
    };
    let Some(src) = source else {
        return Some(not_visible_refusal(resource));
    };
    let admitted = unlink_verdict(
        LinkEndpoint::of(&src.metadata),
        target.map_or(LinkEndpoint::Absent, |(t, _)| LinkEndpoint::of(&t.metadata)),
        source_id,
        caller,
        site,
    ) == UnlinkVerdict::Admit;
    if admitted {
        return None;
    }
    tracing::warn!(
        target: crate::handlers::AUTHZ_TRACE_TARGET,
        "DELETE /api/v1/links 403: caller {caller} owns neither endpoint \
         (source_id={source_id}, target_id={target_id})"
    );
    Some(owner_gate_refusal(
        crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER,
        Some(caller),
        resource,
    ))
}
