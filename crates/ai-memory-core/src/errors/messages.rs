// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#[allow(dead_code)]
pub mod msg {
    // ---- sanitized 500 body (issue #851 canonical envelope) -----------------
    pub const INTERNAL_SERVER_ERROR: &str = "internal server error";

    // ---- not-found family ----------------------------------------------------
    pub const MEMORY_NOT_FOUND: &str = "memory not found";
    pub const NOT_FOUND_IN_ARCHIVE: &str = "not found in archive";
    pub const SKILL_NOT_FOUND: &str = "skill not found";
    pub const SOURCE_MEMORY_NOT_FOUND: &str = "source memory not found";
    pub const PENDING_ACTION_NOT_FOUND_OR_DECIDED: &str =
        "pending action not found or already decided";

    // ---- quota -----------------------------------------------------------------
    /// Sanitized 500 body when the quota substrate read/charge itself fails
    /// (distinct from a `QUOTA_EXCEEDED` 429). #1788 hoisted this to a const
    /// after the bulk + consolidate charge sites pushed it past 3 production
    /// occurrences (the pm-v3.1 hardcoded-literal ratchet).
    pub const QUOTA_CHECK_FAILED: &str = "quota check failed";

    // ---- skills jail caller text (issue #3762) ----------------------------------
    /// #3762 — which skills jail a caller-facing message talks about.
    ///
    /// The skills IMPORT jail (read side, `AI_MEMORY_SKILLS_IMPORT_ROOT`) and
    /// the skills EXPORT jail (write side, `AI_MEMORY_SKILLS_EXPORT_ROOT`)
    /// render caller-facing refusals from the ONE renderer
    /// ([`skills_root_label`]) so the MCP tool surface and the HTTP surface
    /// say the same thing. A configured ABSOLUTE path is operator detail: it
    /// goes to the operator log at the refusal site, never into the returned
    /// text (the #3713 "std::fs resolved path crossing to a caller" shape).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SkillsJail {
        Export,
        Import,
    }

    /// #3762 — the closed-vocabulary label for a skills jail root.
    ///
    /// Returns a stable `'static` label (`"skills-export root"` /
    /// `"skills-import root"`), never the configured absolute path. Shared by
    /// the MCP tools (`src/mcp/tools/skill_export.rs`,
    /// `src/mcp/tools/skill_register.rs`); the HTTP handlers
    /// (`src/handlers/skills.rs`) forward the same text, so both surfaces
    /// stay byte-identical.
    #[must_use]
    pub const fn skills_root_label(jail: SkillsJail) -> &'static str {
        match jail {
            SkillsJail::Export => "skills-export root",
            SkillsJail::Import => "skills-import root",
        }
    }

    /// #3762 — stable caller-facing word for a filesystem failure class
    /// inside a skills jail.
    ///
    /// A `std::io::Error`'s `Display` carries the OS message for the
    /// operator's absolute path, so it must never be interpolated into
    /// caller-facing text. Render the class instead; the refusal site logs
    /// the full error plus the absolute path for the operator. Keyed by
    /// [`std::io::ErrorKind`] so the text is stable across platforms and OS
    /// versions.
    #[must_use]
    pub fn skills_io_kind(kind: std::io::ErrorKind) -> &'static str {
        if kind == std::io::ErrorKind::NotFound {
            "not found"
        } else if kind == std::io::ErrorKind::PermissionDenied {
            "permission denied"
        } else if kind == std::io::ErrorKind::AlreadyExists {
            "already exists"
        } else {
            "input/output error"
        }
    }

    // ---- governance ------------------------------------------------------------
    pub const GOVERNANCE_REQUIRES_APPROVAL: &str = "governance requires approval";
    pub const GOVERNANCE_CHECK_FAILED: &str = "governance check failed";
    pub const CONSENSUS_NOT_REACHED: &str = "consensus threshold not yet reached";
    pub const DECISION_WRITE_FAILED: &str = "decision write failed";
    /// #1787 — the requester of a Human-gated pending action may not approve
    /// it themselves (enforced only under the multi-tenant opt-in).
    pub const SELF_APPROVAL_REFUSED: &str =
        "self-approval refused: the requester cannot approve their own Human-gated pending action";
    /// #3394 — `remember='forever'` cannot be honoured durably (process-local
    /// `SYNTHETIC_RULES` only; durable store is #3580). Shared by MCP
    /// `memory_pending_approve`/`reject` and HTTP `POST /api/v1/approvals/{id}`.
    pub const REMEMBER_FOREVER_UNHONOURABLE: &str = "remember='forever' cannot be honoured durably (process-local only; durable store is #3580). Use remember='session' for this process, or omit remember";
    /// #3030 — warning emitted on get-standard responses when the bound
    /// standard memory was deleted and writes are owner-floored.
    pub const NAMESPACE_STANDARD_SEVERED_WARNING: &str = "namespace standard was severed (standard memory deleted); writes are owner-floored until re-bound or cleared";

    // ---- ownership / identity ---------------------------------------------------
    pub const CALLER_NOT_SOURCE_MEMORY_OWNER: &str = "caller does not own this source memory";
    pub const CALLER_NOT_NAMESPACE_STANDARD_OWNER: &str =
        "caller does not own this namespace standard";
    pub const AGENT_ID_BODY_MISMATCH: &str =
        "agent_id body parameter does not match authenticated caller";
    pub const AGENT_ID_QUERY_MISMATCH: &str =
        "agent_id query parameter does not match authenticated caller";
    pub const INVALID_OR_MISSING_SIGNATURE: &str = "invalid or missing X-AI-Memory-Signature";
    /// v1.0.0 #3464 — the ONE refusal string every proof-of-possession bind
    /// failure returns. Deliberately opaque and shared across every failure
    /// mode (unknown / expired / consumed nonce, tuple mismatch, invalid
    /// signature, or an anchored identity requiring a signed-lineage
    /// transition): the wire must not report WHICH check failed, or it becomes
    /// an oracle for challenge or identity state.
    pub const BIND_PROOF_REFUSED: &str = "pubkey bind refused: binding authorization failed";

    /// Stable detail for a bind attempted before the target identity exists.
    #[must_use]
    pub fn pubkey_bind_agent_not_registered(agent_id: impl std::fmt::Display) -> String {
        format!("cannot bind pubkey: agent '{agent_id}' is not registered (register it first)")
    }

    /// v1.0.0 #3535 — the ONE refusal text for `ai-memory agents
    /// bind-api-key` when the supplied token's digest is already enrolled to a
    /// DIFFERENT agent, shared by the sqlite arm and the SAL (`--store-url`)
    /// arm so the two writers cannot describe the same refusal differently.
    ///
    /// It names the agent the operator ASKED for and never the incumbent: the
    /// digest is the primary key of `agent_api_keys`, so reporting who else
    /// holds it would turn a paste error into a lookup of whose credential a
    /// token is.
    #[must_use]
    pub fn api_key_digest_bound_to_another_agent(agent_id: impl std::fmt::Display) -> String {
        format!(
            "cannot bind api-key for agent '{agent_id}': that token is already enrolled to a \
             different agent, and nothing was changed. Re-pointing a live bearer credential at \
             another principal is never an enrolment — mint a fresh token for this agent, or \
             revoke the existing binding first."
        )
    }

    /// Stable internal context for a proof or lineage refusal. Public HTTP
    /// surfaces replace this detail with [`BIND_PROOF_REFUSED`].
    #[must_use]
    pub fn pubkey_bind_refused(error: impl std::fmt::Display) -> String {
        format!("refusing to bind: {error}")
    }
    /// #1786 — MCP mutation owner-gate refusal (delete / update / promote /
    /// link). The single SSOT so the gate message is one named const across all
    /// four MCP mutation handlers (the HTTP twin lives in
    /// `handlers::parity::require_caller_owns_memory`).
    pub const CALLER_DOES_NOT_OWN_MEMORY: &str = "caller does not own this memory";
    /// #8771 / #8772 / #8774 / #8775 / #8557 / #8790 — the ONE owner-gate
    /// refusal for a mutation of a stored non-memory object (skill lineage,
    /// routine, agent roster entry, entity alias set, action DAG edge) by a
    /// resolved caller that is not its recorded owner. Raised only by
    /// `identity::object_owner::authorize_owner_mutation_on`;
    /// names neither the caller nor the owner (the #3407 precedent).
    pub const CALLER_DOES_NOT_OWN_OBJECT: &str = "caller does not own this object";
    /// #3193 / #7596 - the archive-verb refusal reason for a live row with
    /// no `agent_id` stamp. The one SSOT both SAL adapters
    /// (`archive_by_ids`) refuse with; refusing leaves the row live.
    pub const REASON_UNSTAMPED_TENANT_ARCHIVE: &str =
        "memory has no agent_id stamp; tenant archives refused (use admin path)";
    /// #939 / #3426 — the symmetric link-DELETE owner-gate refusal (either
    /// endpoint's owner may sever an edge; a caller owning neither is
    /// refused). Hoisted from the two `DELETE /api/v1/links` branches so the
    /// wire string is one named const, byte-identical on both backends.
    pub const CALLER_NOT_LINK_ENDPOINT_OWNER: &str =
        "caller does not own either endpoint of this link";
    /// #3407 — the namespace-standard owner-gate refusal (SET and CLEAR, both
    /// backends, MCP and HTTP). Names NEITHER the caller NOR the recorded
    /// owner: the pre-#3407 text interpolated `(caller=…, owner=…)` /
    /// `(owner: …)`, which handed a refused caller the owning agent id — the
    /// identity oracle #3426 closed for memories and left open here. The
    /// owner belongs in the `AUTHZ_TRACE_TARGET` warn line at the gate.
    pub const CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD: &str =
        "caller does not own this namespace standard";
    /// #3407 / #2542 — the declared-parent graft refusal; same rule, distinct
    /// text so the two SET-path refusals stay operator-actionable.
    pub const CALLER_DOES_NOT_OWN_PARENT_NAMESPACE_STANDARD: &str =
        "caller does not own this declared parent namespace standard";
    /// #3407 — `DELETE /api/v1/subscriptions` on a row another agent
    /// created. Both backends answer with this const inside the
    /// `handlers::parity::owner_gate_refusal` shape (403 `NOT_OWNER`); the
    /// sqlite arm used to answer `200 {"removed": false}` for the same act.
    pub const CALLER_DOES_NOT_OWN_SUBSCRIPTION: &str = "caller does not own this subscription";
    /// #3775 — the `error` text beside `error_codes::IDENTITY_REQUIRED` on the
    /// anonymous-subscribe refusal (403), byte-identical on both backends.
    pub const SUBSCRIBE_REQUIRES_IDENTITY: &str =
        "subscribe requires an asserted caller identity: set the X-Agent-Id header";

    // ---- validation -------------------------------------------------------------
    pub const FORGET_FILTER_REQUIRED: &str =
        "at least one of namespace, pattern, or tier is required";
    /// #1849 (CWE-862) — an admin bulk `memory_forget` with the namespace
    /// OMITTED would span a namespace carrying a non-`Any` `delete` governance
    /// level, bypassing the per-namespace / per-memory delete gate. Refuse the
    /// cross-namespace forget and direct the operator at the gated path.
    pub const FORGET_GOVERNED_NAMESPACE_REQUIRES_SCOPED_DELETE: &str = "bulk forget without a namespace would touch a delete-governed namespace; \
         scope the forget to that namespace or use per-memory delete so governance applies";
    pub const MAX_DEPTH_MIN: &str = "max_depth must be >= 1";
    pub const VERIFY_LINK_ARGS_REQUIRED: &str = "verify_link requires either source_id or link_id";
    /// MCP `memory_verify` / HTTP `POST /api/v1/memory_verify` — caller
    /// supplied neither the composite `link_id` nor a source+target pair.
    pub const MEMORY_VERIFY_ARGS_REQUIRED: &str = "link_id or source_id+target_id is required";
    /// MCP/HTTP/CLI `memory_export_reflection` — `format` was not md/json.
    pub fn unsupported_export_format(other: &str) -> String {
        format!("unsupported export format '{other}' (expected 'md' or 'json')")
    }
    pub const ENTITY_ID_EMPTY: &str = "entity_id cannot be empty";
    pub const MEMORY_ID_EMPTY: &str = "memory_id cannot be empty";

    // ---- "<field> is required" family --------------------------------------------
    pub const ID_REQUIRED: &str = "id is required";
    pub const CONTENT_REQUIRED: &str = "content is required";
    pub const TITLE_REQUIRED: &str = "title is required";
    /// #9018 — consolidate with no caller summary and no LLM wired. One
    /// text for MCP and HTTP, so neither transport writes a placeholder.
    pub const CONSOLIDATE_SUMMARY_REQUIRED: &str =
        "summary is required (or use smart/autonomous tier for auto-summarization)";
    /// #9018 — prefix of the consolidate refusal when the LLM summary fails
    /// (transport error, timeout, truncated, empty or malformed reply).
    pub const CONSOLIDATE_LLM_SUMMARY_FAILED: &str = "LLM summarization failed";
    pub const MEMORY_ID_REQUIRED: &str = "memory_id is required";
    pub const NAMESPACE_REQUIRED: &str = "namespace is required";
    pub const SOURCE_ID_REQUIRED: &str = "source_id is required";
    pub const TARGET_ID_REQUIRED: &str = "target_id is required";
    pub const QUERY_REQUIRED: &str = "query is required";
    pub const CONTEXT_REQUIRED: &str = "context is required";

    // ---- shared sqlx/rusqlite context label (postgres adapter + schema-init) -----
    pub const READ_SCHEMA_VERSION: &str = "read schema_version";

    // ---- templated shapes ----------------------------------------------------
    /// `"invalid {field}: {e}"` — the canonical invalid-parameter prose.
    #[must_use]
    pub fn invalid(field: &str, e: impl std::fmt::Display) -> String {
        format!("invalid {field}: {e}")
    }

    /// `"error: {e}"` — the canonical CLI stderr error line.
    #[must_use]
    pub fn error_line(e: impl std::fmt::Display) -> String {
        format!("error: {e}")
    }

    /// `"memory not found: {id}"`.
    #[must_use]
    pub fn memory_not_found(id: impl std::fmt::Display) -> String {
        format!("{MEMORY_NOT_FOUND}: {id}")
    }

    /// `"skill not found: {skill_id}"`.
    #[must_use]
    pub fn skill_not_found(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_NOT_FOUND}: {skill_id}")
    }

    /// v1.0.0 #8834 — the prefix of every skill verify-on-read failure.
    pub const SKILL_INTEGRITY_FAILED: &str = "skill integrity check failed";

    /// v1.0.0 #8834 — the fixed skill-level verify-on-read text the HTTP read
    /// routes render for a resource-level failure (no stored path echoed).
    #[must_use]
    pub fn skill_integrity_failed(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: skill {skill_id}")
    }

    /// `memory_skill_resource` / `GET /skill/{id}/resource` with no path.
    pub const SKILL_RESOURCE_PATH_REQUIRED: &str = "memory_skill_resource requires 'resource_path'";

    /// The prefix of [`skill_resource_not_found`].
    pub const SKILL_RESOURCE_NOT_FOUND: &str = "resource not found";

    /// `"resource not found: skill_id={skill_id} path={path}"`.
    #[must_use]
    pub fn skill_resource_not_found(
        skill_id: impl std::fmt::Display,
        path: impl std::fmt::Display,
    ) -> String {
        format!("{SKILL_RESOURCE_NOT_FOUND}: skill_id={skill_id} path={path}")
    }

    /// `"resource '{path}' has no inline content (reference-only)"`.
    #[must_use]
    pub fn skill_resource_reference_only(path: impl std::fmt::Display) -> String {
        format!("resource '{path}' has no inline content (reference-only)")
    }

    /// v1.0.0 #8834 — the recomputed skill digest differs from the stored one.
    #[must_use]
    pub fn skill_digest_mismatch(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: digest mismatch for skill {skill_id}")
    }

    /// v1.0.0 #8834 — a resource's content hashes to a different digest.
    #[must_use]
    pub fn skill_resource_digest_mismatch(
        path: impl std::fmt::Display,
        skill_id: impl std::fmt::Display,
    ) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: resource '{path}' digest mismatch for skill {skill_id}")
    }

    /// v1.0.0 #8834 — a resource carries inline content but no stored digest.
    #[must_use]
    pub fn skill_resource_digest_missing(
        path: impl std::fmt::Display,
        skill_id: impl std::fmt::Display,
    ) -> String {
        format!(
            "{SKILL_INTEGRITY_FAILED}: resource '{path}' has no stored digest for skill {skill_id}"
        )
    }

    /// v1.0.0 #8834 — the stored signature does not verify over the digest.
    #[must_use]
    pub fn skill_signature_invalid(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: signature invalid for skill {skill_id}")
    }

    /// v1.0.0 #8834 — a signed skill whose signer has no enrolled public key.
    #[must_use]
    pub fn skill_signer_key_unavailable(skill_id: impl std::fmt::Display) -> String {
        format!("{SKILL_INTEGRITY_FAILED}: signer public key unavailable for skill {skill_id}")
    }

    /// v1.0.0 #8834 — a row names a signing agent but carries no signature
    /// (a stripped signature or a self-asserted signer, never a signed row).
    #[must_use]
    pub fn skill_signature_missing(skill_id: impl std::fmt::Display) -> String {
        format!(
            "{SKILL_INTEGRITY_FAILED}: signing agent named without a signature for skill {skill_id}"
        )
    }

    /// v1.0.0 #8832 — `memory_skill_register` refuses caller-supplied metadata
    /// that carries a key in the substrate-reserved `_` namespace other than
    /// the top-level scope binding (any other substrate-stamped state, or a
    /// binding nested below the top level). The key itself is not echoed: it
    /// is caller input.
    pub const SKILL_RESERVED_METADATA_KEY: &str = "memory_skill_register refused: metadata carries a reserved key (keys beginning with '_' are stamped by the substrate, never supplied by the caller; only a top-level '_visibility' binding exported for the registering principal is accepted)";

    /// v1.0.0 #8832 — the top-level `_visibility` binding is not exactly the
    /// shape `memory_skill_promote_from_reflection` stamps.
    pub const SKILL_VISIBILITY_BINDING_MALFORMED: &str = "memory_skill_register refused: metadata '_visibility' must be exactly {\"scope\": <private|team|unit|org|collective>, \"agent_id\": <registering principal>} with no other key";

    /// v1.0.0 #8832 — the `_visibility` binding names a principal other than
    /// the registering one. Names the remedy (drop the binding and register
    /// the skill as your own, whose digest then differs from the exported
    /// one); never echoes either principal.
    pub const SKILL_VISIBILITY_BINDING_FOREIGN: &str = "memory_skill_register refused: metadata '_visibility' is bound to a different principal; remove the '_visibility' binding and register the skill as your own (its digest then differs from the exported digest), or register it as the principal that promoted it";

    /// v1.0.0 #8832 (B-9) — the binding scope is not a canonical scope token
    /// (an unknown, differently-cased or legacy-broad token).
    pub const SKILL_VISIBILITY_SCOPE_INVALID: &str = "memory_skill_register refused: metadata '_visibility' scope must be exactly one of private, team, unit, org, collective; unknown and legacy scope tokens are not accepted";

    /// v1.0.0 #8832 (B-9) — the binding scope is one the registering
    /// principal itself is not a member of in the skill's namespace.
    pub const SKILL_VISIBILITY_SCOPE_NOT_MEMBER: &str = "memory_skill_register refused: metadata '_visibility' scope is one the registering principal is not a member of in this namespace; bind a scope you can read, or remove the binding";

    /// v1.0.0 #8832 (B-10) — a binding needs a resolved principal: an
    /// anonymous, host-default or reserved identity cannot own one.
    pub const SKILL_VISIBILITY_PRINCIPAL_UNRESOLVED: &str = "memory_skill_register refused: metadata '_visibility' requires an authenticated agent identity (an anonymous, host-default or reserved identity cannot own a binding); register as your own agent id, or remove the binding";

    /// v1.0.0 #8832 (B-12) — a bound register may not supersede a current
    /// skill of the same namespace and name that is not bound to the same
    /// principal (it would hide that skill from its readers).
    pub const SKILL_VISIBILITY_SHADOWS_EXISTING: &str = "memory_skill_register refused: a current skill with this namespace and name is not bound to the registering principal, and a '_visibility' binding may not supersede it; register under another name, or remove the binding";

    /// `"already decided: status={status}"` — the refusal an approve surface
    /// returns for a pending action that is no longer `pending`. #4025: one
    /// builder for the approve surface and the federated approve-then-effect
    /// unit on both backends.
    #[must_use]
    pub fn pending_already_decided(status: impl std::fmt::Display) -> String {
        format!("already decided: status={status}")
    }

    /// `"pending action not found: {pending_id}"`.
    #[must_use]
    pub fn pending_action_not_found(pending_id: impl std::fmt::Display) -> String {
        format!("pending action not found: {pending_id}")
    }

    /// `"not found: {id}"` — the CLI stderr not-found line.
    #[must_use]
    pub fn not_found(id: impl std::fmt::Display) -> String {
        format!("not found: {id}")
    }

    /// `"approve rejected: {reason}"`.
    #[must_use]
    pub fn approve_rejected(reason: impl std::fmt::Display) -> String {
        format!("approve rejected: {reason}")
    }

    /// v1.0.0 #3388 — `"reject refused: {reason}"`.
    ///
    /// The CALLER was refused, not the pending action: the row is untouched
    /// and still `pending`. Deliberately distinct from
    /// [`approve_rejected`] and from the operational
    /// "pending action not found or already decided" text, so an operator can
    /// tell an eligibility refusal from a no-op.
    #[must_use]
    pub fn reject_refused(reason: impl std::fmt::Display) -> String {
        format!("reject refused: {reason}")
    }

    /// `"older_than_days must be non-negative (got {days})"`.
    #[must_use]
    pub fn older_than_days_negative(days: impl std::fmt::Display) -> String {
        format!("older_than_days must be non-negative (got {days})")
    }

    /// `"signature verify failed: {e}"`.
    #[must_use]
    pub fn signature_verify_failed(e: impl std::fmt::Display) -> String {
        format!("signature verify failed: {e}")
    }

    /// Prefix shared by every stored-blob decode failure (`"zstd decompress "`).
    /// #8834 — the HTTP skill read routes classify the family by this prefix
    /// and never echo the rest (a resource variant names a stored path).
    pub const ZSTD_DECOMPRESS_PREFIX: &str = "zstd decompress ";

    /// `"zstd decompress body: {e}"`.
    #[must_use]
    pub fn zstd_decompress_body(e: impl std::fmt::Display) -> String {
        format!("{ZSTD_DECOMPRESS_PREFIX}body: {e}")
    }

    /// #9174 R2 — the caller text of a stored skill body that does not
    /// decode; the decoder message goes to the operator log only.
    pub const SKILL_BODY_UNDECODABLE: &str = "zstd decompress body: stored blob does not decode";

    /// #9174 R2 — the caller text of a stored skill resource that does not
    /// decode; the decoder message and the stored resource path go to the
    /// operator log only.
    pub const SKILL_RESOURCE_UNDECODABLE: &str =
        "zstd decompress resource: stored blob does not decode";

    /// `"zstd decompress resource '{path}': {e}"`.
    #[must_use]
    pub fn zstd_decompress_resource(path: &str, e: impl std::fmt::Display) -> String {
        format!("{ZSTD_DECOMPRESS_PREFIX}resource '{path}': {e}")
    }

    /// `"network: {e}"`.
    #[must_use]
    pub fn network(e: impl std::fmt::Display) -> String {
        format!("network: {e}")
    }

    /// `"unsubscribe: {e}"`.
    #[must_use]
    pub fn unsubscribe(e: impl std::fmt::Display) -> String {
        format!("unsubscribe: {e}")
    }

    /// `"notify: {e}"` — CLI notify identity/write refusal (#3433).
    #[must_use]
    pub fn notify(e: impl std::fmt::Display) -> String {
        format!("notify: {e}")
    }

    /// `"subscribe: {e}"` — CLI subscribe identity/registration refusal (#3433).
    #[must_use]
    pub fn subscribe(e: impl std::fmt::Display) -> String {
        format!("subscribe: {e}")
    }

    /// `"list-subscriptions: {e}"` — CLI list-subscriptions owner-gate (#3433).
    #[must_use]
    pub fn list_subscriptions(e: impl std::fmt::Display) -> String {
        format!("list-subscriptions: {e}")
    }

    /// `"inbox: {e}"` — CLI inbox owner-gate (#3433).
    #[must_use]
    pub fn inbox(e: impl std::fmt::Display) -> String {
        format!("inbox: {e}")
    }

    /// `"opening {path}"` — fs-open `.with_context` label (#1558 batch 6).
    #[must_use]
    pub fn opening(path: impl std::fmt::Display) -> String {
        format!("opening {path}")
    }

    /// `"reading {path}"` — fs-read `.with_context` label (#1558 batch 6).
    #[must_use]
    pub fn reading(path: impl std::fmt::Display) -> String {
        format!("reading {path}")
    }

    /// `"writing {path}"` — fs-write `.with_context` label (#1558 batch 6).
    #[must_use]
    pub fn writing(path: impl std::fmt::Display) -> String {
        format!("writing {path}")
    }
}
