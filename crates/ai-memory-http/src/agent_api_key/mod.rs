// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 [#3474] — the ADMIN HTTP enrolment surface for per-agent api-keys.
//!
//! # Why this exists
//!
//! [#3418] made the enrolled `sha256(token) -> agent_id` registry LIVE (a
//! revoked key stops authenticating within the refresh window instead of at
//! the next restart) and gave the CLI a `--store-url` so a postgres data tier
//! is addressable. What it deliberately did NOT ship was the network surface:
//! a route that MINTS a bearer credential is its own security design — who may
//! call it, how the raw token is transported and never logged, how it is
//! audited, rate-limited and approval-gated — and folding it into the refresh
//! fix would have put two independently-reviewable controls in one diff.
//!
//! Without it a fleet controller with no shell on the data tier cannot enrol a
//! dynamically-minted agent at all, so `advisory` (self-asserted `X-Agent-Id`)
//! stays the only workable posture — exactly what `enforce` exists to refuse.
//!
//! # The surface
//!
//! * `POST /api/v1/agents/{id}/api-key` — MINT a fresh token server-side, or
//!   BIND an operator-supplied one. The minted token is returned EXACTLY ONCE,
//!   in the response body, and never again.
//! * `POST /api/v1/agents/{id}/api-key/revoke` — REVOKE every key bound to the
//!   agent.
//!
//! Both take effect through the [#3418] live registry with no daemon restart:
//! the durable write lands first, the in-process snapshot is then moved in the
//! SAFE direction (a revoke NARROWS it before anything else can fail, a bind
//! WIDENS it only after the durable row exists), and a full authoritative
//! re-read follows through
//! [`crate::handlers::identity_binding::refresh_agent_keys`], whose
//! keep-last-known degrade rule applies unchanged. Every registry change is an
//! atomic transform that also supersedes any refresh whose store read began
//! before it, so a stale read can never re-arm a revoked key (#4066).
//!
//! # The controls, and what each one is actually for
//!
//! **Caller authorization** is [`crate::handlers::admin_role::require_admin`]
//! — the canonical gate every other admin route uses. No new role, no ad-hoc
//! check. It resolves the caller from `X-Agent-Id`, requires the name to be on
//! the operator's admin allowlist AND the deployment to have request
//! authentication configured (or the explicit [#1570] header-trust opt-in),
//! and — under the `enforce` identity posture — requires the admin id to be
//! KEY-ATTESTED itself ([#2044]). A non-admin gets the SAME generic
//! `403 {"error":"admin role required"}` whether or not the target agent
//! exists, so this route is not an agent-enumeration oracle. The principal the
//! handler acts on and audits is the gate's RETURN VALUE, never a
//! request-supplied field.
//!
//! **Supplied-token strength.** The BIND form takes a token the operator
//! already holds, so the route must not accept one weaker than the token it
//! would have MINTED: a one-byte string used to become a live bearer
//! credential for the named agent. [`MIN_SUPPLIED_TOKEN_BYTES`] is the bar,
//! [`SUPPLIED_TOKEN_FLOOR_BYTES`] the floor it may never be lowered past, and
//! the refusal echoes nothing of the candidate and audits no digest.
//!
//! **Registered targets only ([#3535]).** The mint/bind form REFUSES a target
//! that is not on the `_agents` roster, with [`TARGET_NOT_REGISTERED`]. A key
//! bound to an id nothing registered is a credential for a principal that does
//! not exist: `enforce` would bind an `X-Agent-Id` to it while
//! `is_registered_agent` — the SAME predicate the governance `registered`
//! level and every approver-eligibility gate consult, and the one
//! `bind_agent_pubkey` has always required — says there is no such agent. Two
//! identity subsystems disagreeing about who exists is the defect; a typo'd
//! `{id}` minting a live bearer secret is how it arrives. This is a NETWORK-
//! surface rule, exactly like [`MIN_SUPPLIED_TOKEN_BYTES`]: `ai-memory agents
//! bind-api-key` is a shell on the data tier, where the operator can already
//! write the table directly, and it stays the deliberate bootstrap/recovery
//! path. The refusal is reachable only after `require_admin` admits, and the
//! caller it admits can read the whole roster with `GET /api/v1/agents`, so it
//! is no oracle beyond what the gate already grants. It is actionable in one
//! call by the same principal: `POST /api/v1/agents` registers the target,
//! then this route enrols its key. REVOKE is deliberately NOT gated this way.
//!
//! **One digest, one agent ([#3535]).** The bind form REFUSES a token whose
//! digest is already enrolled to a DIFFERENT agent, with
//! [`TOKEN_ALREADY_BOUND`] and nothing changed. `agent_api_keys` is keyed by
//! `sha256(token)`, and the pre-#3535 upsert overwrote the row's `agent_id`,
//! so re-binding another principal's token silently MOVED the binding: one
//! live credential stopped authenticating as A and started authenticating as
//! B, with no signal to either and nothing on the chain saying so. Re-binding
//! the SAME `(agent, digest)` pair stays an idempotent success — a retried
//! enrolment is not an error — and is a true no-op, so the recorded
//! enrolment instant survives. The refusal names no incumbent: the caller
//! supplied a token, and a refusal must not tell them which other principal
//! it speaks for.
//!
//! **No-log token transport.** The raw token is read from the request body as
//! raw [`axum::body::Bytes`] and parsed HERE, so no extractor rejection can
//! render any part of the body into an error string; a parse failure answers
//! with the fixed [`BODY_PARSE_REFUSAL`]. [`MintApiKeyBody`]'s `Debug` prints
//! `<redacted>` for the token, so a `{body:?}` added later cannot leak it. The
//! response carries `Cache-Control: no-store`. Only `sha256(token)` is ever
//! persisted (the [#2044] contract) and only its
//! [`FINGERPRINT_HEX_LEN`]-character prefix is ever audited or logged. The
//! router's `TraceLayer` records method + matched route template only
//! (`crate::http_diagnostic_span`, #3649) — never the URI, never bodies,
//! never headers — so there is no request-logging middleware to exclude this
//! route from; the redaction here is by construction, not by policy.
//!
//! **Confidential transport.** A mint hands a bearer secret to the wire, so it
//! is refused unless the daemon's own bind posture is confidential — loopback
//! or in-process TLS, recorded once at boot by
//! [`mark_credential_transport_confidential`]. The default is `false`
//! (fail-closed): a router built outside `bootstrap_serve` has made no such
//! promise. This closes precisely the hole the [#2032] M2 bind guard leaves
//! open — `AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK=1` acknowledges cleartext
//! off-host serving, which is survivable for content and NOT survivable for
//! minting credentials. REVOKE is deliberately NOT gated on it: refusing a
//! revocation is strictly worse than performing one over a channel an operator
//! already accepted.
//!
//! **Rate limit.** [`MINT_RATE_LIMIT_PER_WINDOW`] mints per
//! [`MINT_RATE_LIMIT_WINDOW_SECS`] per admitted caller, in a BOUNDED table
//! ([`RATE_LIMIT_MAX_TRACKED_CALLERS`]) that refuses rather than admits when
//! it is full of live windows — a limiter that fails OPEN under memory
//! pressure is not a limiter. The window is FIXED, not sliding, so a caller
//! straddling a boundary can issue up to 2N — twenty mints — across two
//! adjacent seconds ([#3535]); that is a burst-shaping property, not a bypass
//! of the cap, and the fixed window is what keeps the table bounded and each
//! decision auditable from one `(window_start, count)` pair. A sliding window
//! is deliberately NOT used.
//!
//! **Approval gate.** Revoking ANOTHER principal's key, or the LAST enrolled
//! key on the deployment, queues a `pending_actions` row instead of acting;
//! it is applied only when a DIFFERENT registered approver approves it through
//! [`crate::db::approve_with_approver_type`] /
//! [`crate::store::MemoryStoreGovernance::governance_approve_with_consensus`] — the same
//! self-approval and registered-approver refusals every other approval funnel
//! enforces. Revoking your OWN key stays immediate: a principal that believes
//! its credential is compromised must never be told to find a second operator
//! first. The last-key case is gated because an empty registry makes the
//! identity gate INERT in every mode (the [#1985] unsatisfiable-default rule),
//! so "revoke one agent" and "disarm the fleet's identity binding" are the
//! same keystroke unless someone else looks.
//!
//! **A queued MINT's token goes to the APPROVER, not the requester
//! ([#3535]).** When the identity namespace's policy parks a mint, the 202
//! carries a `pending_id` and NO token — there is none yet. A token cannot be
//! produced at queue time and delivered later without persisting it in raw
//! form, which is the one thing this surface never does, so the mint is
//! DEFERRED to the apply step: the approver's own `{"approve_pending_id":
//! …}` request is what mints, and the `200` it receives is the ONLY place
//! that token ever appears. The requester must therefore obtain it from the
//! approver out of band, or (the usual shape) the approver hands it to the
//! agent directly. The queued BIND form has no such wrinkle — its payload
//! already carries the digest of a token the operator holds. Documented on
//! the route rows and in the admin guide so an operator does not go looking
//! for a token in the 202.
//!
//! **Last-key atomicity ([#3529]).** The last-key rule is ENFORCED in the
//! store, not by the pre-check that shapes the 202. [`revoke_requires_approval`]
//! reads a snapshot; two concurrent self-revokes by the last two key-holders
//! each saw the other's key, each concluded they were not the last, and both
//! applied — emptying the registry with no second approver. The revoke now
//! goes through [`crate::storage::revoke_agent_api_key_unless_last`] (and its
//! postgres twin), which counts and deletes inside ONE transaction, so at most
//! one of them can win; the loser is parked for approval instead of refused,
//! because that is the answer it would have got a millisecond later. The
//! approval APPLIER re-checks the same way, and refuses when an approval that
//! was granted for "revoke that agent's key" would now be the thing that
//! empties the registry — the queued row records
//! [`FIELD_EMPTIES_REGISTRY`], so an approver is only ever held to what they
//! were actually told.
//!
//! **Governance.** The namespace policy for the identity namespace is
//! consulted READ-ONLY ([`crate::store::MemoryStoreGovernance::resolve_governance_policy`]
//! / [`crate::db::resolve_governance_policy`]) rather than through the
//! queue-on-Pending `enforce_governance` funnel, because that funnel writes a
//! `pending_actions` row whose `action_type` dispatches into
//! `execute_pending_action`'s MEMORY arms — a row this surface's payload can
//! never be executed by. Consulting the resolved level and queueing our OWN
//! row keeps ONE applier (this module) for ONE payload shape. A `Deny`-class
//! level refuses; an `Approve` level routes into the same pending flow the
//! two-person rule uses.
//!
//! **Audit.** Every outcome — allow, refuse, queue, approve — appends to the
//! signed forensic chain via [`crate::governance::audit::record_decision`],
//! the same spine `bind_agent_pubkey` and the admin-role gate use. The rows
//! carry the actor, the target agent, the key FINGERPRINT and the outcome.
//! They never carry the token.
//!

mod handlers;
mod store;
mod types;

pub use handlers::{mint_agent_api_key, revoke_agent_api_key};
pub(crate) use store::load_enrolled;
pub use types::{
    API_KEY_APPROVAL_ENDPOINT, APPROVAL_SIGNATURE_HINT, APPROVAL_SUBJECT_LENGTH_SEPARATOR,
    APPROVAL_SUBJECT_SEPARATOR, BODY_PARSE_REFUSAL, EFFECTIVE_IMMEDIATELY, FIELD_BINDINGS_REMOVED,
    FIELD_EFFECTIVE, FIELD_EMPTIES_REGISTRY, FIELD_KEY_FINGERPRINT, FIELD_MIN_TOKEN_BYTES,
    FIELD_REASON, FIELD_TOKEN_SHA256, FINGERPRINT_HEX_LEN, IDENTITY_NAMESPACE,
    MIN_SUPPLIED_TOKEN_BYTES, MINT_ENDPOINT, MINT_RATE_LIMIT_PER_WINDOW,
    MINT_RATE_LIMIT_WINDOW_SECS, MintApiKeyBody, MintRateLimiter, OP_BIND, OP_MINT, OP_REVOKE,
    PENDING_PAYLOAD_KIND, RATE_LIMIT_MAX_TRACKED_CALLERS, RATE_LIMITED, REASON_ANOTHER_PRINCIPAL,
    REASON_LAST_ENROLLED_KEY, REASON_NAMESPACE_POLICY, REVOKE_ENDPOINT,
    REVOKE_WOULD_EMPTY_REGISTRY, RevokeApiKeyBody, SUPPLIED_TOKEN_FLOOR_BYTES,
    TARGET_NOT_REGISTERED, TOKEN_ALREADY_BOUND, TOKEN_SHOWN_ONCE_NOTE, TOKEN_TOO_SHORT,
    TRANSPORT_REFUSAL, approval_subject, credential_transport_confidential, key_fingerprint,
    level_requires_approval, mark_credential_transport_confidential, revoke_requires_approval,
    revoke_would_empty_registry, supplied_token_meets_minimum,
};

#[cfg(test)]
mod tests;
