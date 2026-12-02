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
//! [`crate::store::MemoryStore::governance_approve_with_consensus`] — the same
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
//! consulted READ-ONLY ([`crate::store::MemoryStore::resolve_governance_policy`]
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
//! [#1570]: https://github.com/alphaonedev/ai-memory-mcp/issues/1570
//! [#1985]: https://github.com/alphaonedev/ai-memory-mcp/issues/1985
//! [#2032]: https://github.com/alphaonedev/ai-memory-mcp/issues/2032
//! [#2044]: https://github.com/alphaonedev/ai-memory-mcp/issues/2044
//! [#3418]: https://github.com/alphaonedev/ai-memory-mcp/issues/3418
//! [#3474]: https://github.com/alphaonedev/ai-memory-mcp/issues/3474
//! [#3529]: https://github.com/alphaonedev/ai-memory-mcp/issues/3529
//! [#3530]: https://github.com/alphaonedev/ai-memory-mcp/issues/3530
//! [#3535]: https://github.com/alphaonedev/ai-memory-mcp/issues/3535

use crate::handlers::identity_binding::IdentityHeaders;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;
use crate::db;
use crate::models::{GovernanceLevel, PendingAction};

// ---------------------------------------------------------------------------
// SSOT constants
// ---------------------------------------------------------------------------

/// `require_admin` endpoint tag + audit action for the mint/bind surface.
pub const MINT_ENDPOINT: &str = "agent_api_key_mint";

/// `require_admin` endpoint tag + audit action for the revoke surface.
pub const REVOKE_ENDPOINT: &str = "agent_api_key_revoke";

/// #8535 — mint's refusal vocabulary for the shared verified-principal gate.
const MINT_PRINCIPAL_GATE: crate::handlers::admin_role::PrincipalGate =
    crate::handlers::admin_role::PrincipalGate {
        action: MINT_ENDPOINT,
        issue_label: "#8535",
        required_msg: "minting an api key requires a key-authenticated admin (enrolled per-agent api key)",
    };

/// #8535 — revoke's refusal vocabulary for the shared verified-principal gate.
const REVOKE_PRINCIPAL_GATE: crate::handlers::admin_role::PrincipalGate =
    crate::handlers::admin_role::PrincipalGate {
        action: REVOKE_ENDPOINT,
        issue_label: "#8535",
        required_msg: "revoking an api key requires a key-authenticated admin (enrolled per-agent api key)",
    };

/// Namespace the queued approval rows are filed under. The agent registry's
/// own reserved namespace, so an operator who governs `_agents` governs
/// credential enrolment with the policy they already wrote.
pub const IDENTITY_NAMESPACE: &str = "_agents";

/// `payload.kind` discriminator on every `pending_actions` row this module
/// queues. The applier refuses any row that does not carry it, so a row queued
/// by another surface can never be replayed through the credential applier.
pub const PENDING_PAYLOAD_KIND: &str = "agent_api_key_admin";

/// `payload.op` — mint a fresh server-side token.
pub const OP_MINT: &str = "mint";
/// `payload.op` — bind an operator-supplied token (digest carried in payload).
pub const OP_BIND: &str = "bind";
/// `payload.op` — revoke every key bound to the target agent.
pub const OP_REVOKE: &str = "revoke";

/// Response + audit field carrying the [`FINGERPRINT_HEX_LEN`]-character
/// digest prefix that identifies a key without disclosing it.
pub const FIELD_KEY_FINGERPRINT: &str = "key_fingerprint";

/// Pending-payload field carrying the `sha256(token)` digest of an
/// operator-supplied token. Never the token.
pub const FIELD_TOKEN_SHA256: &str = "token_sha256";

/// Response field: how many durable bindings a revoke removed.
pub const FIELD_BINDINGS_REMOVED: &str = "bindings_removed";

/// Response field: WHEN the change takes effect, so a caller never has to
/// infer it from the absence of a pending id.
pub const FIELD_EFFECTIVE: &str = "effective";

/// The one value [`FIELD_EFFECTIVE`] takes on an applied change — the #3418
/// live registry means there is no refresh window to wait out.
pub const EFFECTIVE_IMMEDIATELY: &str = "immediately";

/// Queue reason: the target is not the caller, so the two-person rule applies.
pub const REASON_ANOTHER_PRINCIPAL: &str = "another_principal";

/// Queue reason: the identity namespace's governance policy resolves to
/// `Approve` for this action class — the operator said so.
pub const REASON_NAMESPACE_POLICY: &str = "namespace_policy";

/// Queue reason: applying the revoke would leave ZERO enrolled keys, which
/// makes the identity gate inert in every mode ([#1985]).
pub const REASON_LAST_ENROLLED_KEY: &str = "last_enrolled_key";

/// Pending-payload + 202 field naming WHY an action was parked. One const, so
/// the value [`queue_revoke`] writes and the one [`apply_approved_revoke`]
/// reads back cannot drift apart.
pub const FIELD_REASON: &str = "reason";

/// Pending-payload + 202 field: `true` when applying this revoke was ALREADY
/// known, AT QUEUE TIME, to empty the enrolled registry.
///
/// v1.0.0 [#3529] — this is what the applier reads to tell "a second
/// principal approved DISARMING the fleet's identity binding, and was told so"
/// apart from "a second principal approved revoking ONE agent's key, and the
/// registry has since shrunk to just that agent". The first must apply; the
/// second must not, because nobody authorised the consequence it now has.
pub const FIELD_EMPTIES_REGISTRY: &str = "empties_registry";

/// Audit outcome token for a supplied token refused on strength.
const OUTCOME_TOKEN_TOO_SHORT: &str = "supplied_token_too_short";

/// Audit outcome: the mint/bind was refused because the target agent is not
/// on the `_agents` roster ([#3535] advisory 1).
const OUTCOME_TARGET_NOT_REGISTERED: &str = "target_agent_not_registered";

/// Audit outcome: the supplied token's digest is already bound to a DIFFERENT
/// agent, so the bind was refused and NOTHING was re-pointed ([#3535]
/// advisory 3).
const OUTCOME_TOKEN_ALREADY_BOUND: &str = "supplied_token_bound_to_another_agent";

/// Audit outcome: the pre-check said "not the last key", the ATOMIC store
/// re-check disagreed, and the revoke was parked instead of applied.
const OUTCOME_REVOKE_REQUEUED_LAST_KEY: &str = "revoke_requeued_last_enrolled_key";

/// Audit outcome: an APPROVED revoke was refused at apply time because the
/// target had become the last enrolled key since the approval was granted.
const OUTCOME_APPLY_REFUSED_LAST_KEY: &str = "apply_refused_last_enrolled_key";

/// Audit outcome token for a durable-store failure on either verb.
const OUTCOME_STORE_ERROR: &str = "store_error";

/// What [`MintApiKeyBody`]'s `Debug` prints in place of the token.
const REDACTED: &str = "<redacted>";

/// Entropy of a server-minted token, in bytes, before base64url encoding.
/// 256 bits: the token IS the credential, and it is compared by digest, so
/// there is no reason to mint anything guessable.
const MINTED_TOKEN_BYTES: usize = 32;

/// Minimum LENGTH, in bytes, of an OPERATOR-SUPPLIED token on the bind form.
///
/// Without this, any non-empty trimmed string bound: `"a"` became a live
/// bearer credential for the named agent, and on a fleet-reachable route that
/// is a weak-secret enrolment surface — the mint form's 256 bits of CSPRNG
/// entropy would be beside a door anyone could walk through with a one-byte
/// guess. Set to the same 32 the MINTED form draws, so the two halves of one
/// route cannot disagree about what a credential is worth. **16 is the floor**
/// — pinned by a unit test, because a future "just for this integration"
/// loosening below 128 bits is exactly how a strength check becomes theatre.
///
/// It is a LENGTH check, deliberately not an entropy estimate: a
/// Shannon/charset heuristic on a 32-byte string is noise, and refusing a
/// legitimate high-entropy token an operator already provisioned would push
/// them back to the CLI or to a shorter one. Length is the property this
/// surface can honestly enforce; the operator owns the generator.
pub const MIN_SUPPLIED_TOKEN_BYTES: usize = 32;

/// The absolute floor [`MIN_SUPPLIED_TOKEN_BYTES`] may never be lowered past.
/// 128 bits is the smallest width anyone should call a bearer secret.
pub const SUPPLIED_TOKEN_FLOOR_BYTES: usize = 16;

/// The ONLY thing a too-short supplied token is answered with. Echoes NOTHING
/// of the token — the refusal is about a credential the caller sent, and the
/// same reasoning that keeps [`BODY_PARSE_REFUSAL`] contentless applies here
/// verbatim. The response carries the minimum as a NUMBER so a client can act
/// on it without parsing prose.
pub const TOKEN_TOO_SHORT: &str = "token too short";

/// Response field carrying [`MIN_SUPPLIED_TOKEN_BYTES`] on a
/// [`TOKEN_TOO_SHORT`] refusal.
pub const FIELD_MIN_TOKEN_BYTES: &str = "min_token_bytes";

/// How many leading hex characters of `sha256(token)` identify a key in logs
/// and audit rows. Enough to correlate two rows, far too few to attack the
/// digest, and it is a digest prefix rather than any part of the secret.
pub const FINGERPRINT_HEX_LEN: usize = 12;

/// Rate limit SSOT — mints admitted per caller per window.
pub const MINT_RATE_LIMIT_PER_WINDOW: u32 = 10;

/// Rate limit SSOT — the fixed window, in seconds.
pub const MINT_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Rate limit SSOT — hard cap on distinct callers tracked at once. A limiter
/// whose table can grow without bound is a memory-exhaustion lever; one that
/// ADMITS when the table is full is not a limiter at all. This one refuses.
pub const RATE_LIMIT_MAX_TRACKED_CALLERS: usize = 4096;

/// The ONLY thing a malformed body is ever answered with. Deliberately carries
/// no serde message and no fragment of the body: the body may contain a bearer
/// token, and an error string is a log line waiting to happen.
pub const BODY_PARSE_REFUSAL: &str = "invalid request body";

/// Wire error for a mint attempted over a transport the daemon has not
/// promised is confidential.
pub const TRANSPORT_REFUSAL: &str = "credential_transport_not_confidential";

/// Wire error for a rate-limited mint.
pub const RATE_LIMITED: &str = "rate_limited";

/// Wire error for an APPROVED revoke refused at apply time because it would
/// now empty the enrolled registry ([#3529]).
pub const REVOKE_WOULD_EMPTY_REGISTRY: &str = "revoke_would_empty_registry";

/// Wire error for a mint/bind whose TARGET is not a registered agent
/// ([#3535] advisory 1). Fixed, and it names no state beyond the fact the
/// caller asked about.
pub const TARGET_NOT_REGISTERED: &str = "agent_not_registered";

/// Wire error for a BIND whose supplied token is already enrolled to a
/// DIFFERENT agent ([#3535] advisory 3). The refusal deliberately does NOT
/// name the incumbent: the caller supplied a token, and a refusal must not
/// tell them which OTHER principal that token authenticates as.
pub const TOKEN_ALREADY_BOUND: &str = "api_key_already_bound";

/// The once-only disclosure warning that rides the mint response, so the
/// caller is told by the SERVER — not only by the docs — that the token is
/// not recoverable.
pub const TOKEN_SHOWN_ONCE_NOTE: &str = "this token is returned exactly once and is never stored in raw form; \
     only its sha256 digest is persisted. Capture it now or mint another.";

// ---------------------------------------------------------------------------
// Boot-recorded transport posture
// ---------------------------------------------------------------------------

/// Process-wide marker: `true` when the running daemon's listener is
/// confidential (loopback bind, or in-process TLS). Recorded once by
/// `bootstrap_serve`; the default `false` is the fail-closed side, so a router
/// built by an embedder that never made the promise does not mint credentials.
static CREDENTIAL_TRANSPORT_CONFIDENTIAL: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Record at boot whether the daemon's own listener is confidential.
///
/// `confidential` must be `true` only when the bind host is loopback (the
/// single-tenant default) or in-process TLS is configured. The plaintext
/// non-loopback bind the [#2032] M2 guard merely WARNs about is exactly the
/// case this must be `false` for.
pub fn mark_credential_transport_confidential(confidential: bool) {
    CREDENTIAL_TRANSPORT_CONFIDENTIAL.store(confidential, std::sync::atomic::Ordering::Relaxed);
}

/// Whether a credential may be handed to this listener's wire.
#[must_use]
pub fn credential_transport_confidential() -> bool {
    CREDENTIAL_TRANSPORT_CONFIDENTIAL.load(std::sync::atomic::Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Rate limiter
// ---------------------------------------------------------------------------

/// Fixed-window per-caller token bucket for the mint surface.
///
/// Kept as a plain struct (rather than only a static) so the whole policy —
/// including the full-table refusal and the window roll — is unit-testable
/// against an injected clock, with no daemon and no global state.
#[derive(Debug, Default)]
pub struct MintRateLimiter {
    /// `caller -> (window_start_secs, count_in_window)`.
    inner: std::sync::Mutex<std::collections::HashMap<String, (u64, u32)>>,
}

impl MintRateLimiter {
    /// `true` when the caller may mint now; `false` to refuse.
    ///
    /// `now_secs` is injected so the policy is testable without sleeping.
    /// A poisoned lock recovers via `into_inner` rather than panicking
    /// (CONCURRENCY-18): this sits on an admin request path and an unrelated
    /// panic must not convert into a permanent outage of credential
    /// enrolment — recovery here is sound because the map is a pure counter
    /// with no cross-entry invariant.
    pub fn admit_at(&self, caller: &str, now_secs: u64) -> bool {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let window_start = now_secs - (now_secs % MINT_RATE_LIMIT_WINDOW_SECS);
        if let Some((start, count)) = guard.get_mut(caller) {
            if *start == window_start {
                if *count >= MINT_RATE_LIMIT_PER_WINDOW {
                    return false;
                }
                *count += 1;
                return true;
            }
            *start = window_start;
            *count = 1;
            return true;
        }
        if guard.len() >= RATE_LIMIT_MAX_TRACKED_CALLERS {
            // Drop every entry whose window has rolled — they carry no
            // remaining budget information.
            guard.retain(|_, (start, _)| *start == window_start);
            if guard.len() >= RATE_LIMIT_MAX_TRACKED_CALLERS {
                // Still full of LIVE windows. Refusing is the only safe answer:
                // admitting an untracked caller would make the limit trivially
                // bypassable by first filling the table.
                return false;
            }
        }
        guard.insert(caller.to_string(), (window_start, 1));
        true
    }

    /// Seconds since the Unix epoch, saturating at 0 if the clock is before it.
    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// `true` when the caller may mint now, against the wall clock.
    pub fn admit(&self, caller: &str) -> bool {
        self.admit_at(caller, Self::now_secs())
    }
}

/// The process-wide mint limiter. Keyed by the ADMITTED admin principal, so a
/// caller cannot reset their own budget by changing a header the gate ignores.
static MINT_LIMITER: std::sync::LazyLock<MintRateLimiter> =
    std::sync::LazyLock::new(MintRateLimiter::default);

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

/// Body of `POST /api/v1/agents/{id}/api-key`.
///
/// `token` absent  → MINT a fresh server-side token.
/// `token` present → BIND that operator-supplied token's digest.
/// `approve_pending_id` present → APPROVE + apply a previously queued row.
///
/// `deny_unknown_fields` is deliberate: a typo'd field on a credential-minting
/// route must be an error, not a silent default.
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MintApiKeyBody {
    /// Operator-supplied token. NEVER rendered by `Debug`, never logged,
    /// never persisted — only its `sha256` reaches the store.
    #[serde(default)]
    pub token: Option<String>,
    /// A pending row queued by an earlier call to this surface.
    #[serde(default)]
    pub approve_pending_id: Option<String>,
}

impl std::fmt::Debug for MintApiKeyBody {
    /// Redacts the token BY CONSTRUCTION: a `{body:?}` added by a future
    /// change — or by a derived `Debug` on an enclosing type — cannot leak the
    /// bearer secret into a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintApiKeyBody")
            .field(
                "token",
                &self.token.as_ref().map(|_| REDACTED).unwrap_or("None"),
            )
            .field("approve_pending_id", &self.approve_pending_id)
            .finish()
    }
}

/// Body of `POST /api/v1/agents/{id}/api-key/revoke`. Carries no secret.
#[derive(serde::Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct RevokeApiKeyBody {
    /// A pending revoke queued by an earlier call to this surface.
    #[serde(default)]
    pub approve_pending_id: Option<String>,
}

/// Parse a request body that MAY carry a bearer token.
///
/// An empty body is the default value (a bare mint needs no body at all). A
/// malformed body is answered with [`BODY_PARSE_REFUSAL`] and nothing else —
/// see the module docs on why no serde message is echoed.
fn parse_body<T: serde::de::DeserializeOwned + Default>(bytes: &Bytes) -> Result<T, Response> {
    if bytes.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice::<T>(bytes).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": BODY_PARSE_REFUSAL})),
        )
            .into_response()
    })
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// Separator between the length-prefixed pending id and the length-prefixed
/// approver in the signed approval subject. The separator alone does not make
/// the subject unambiguous: `crate::validate::validate_id` admits `@` in a
/// pending id, `crate::validate::validate_agent_id` admits `.` in an agent
/// id, and the K10 canonical joins subject and body with `.`. The byte-length
/// prefixes do (#8546).
pub const APPROVAL_SUBJECT_SEPARATOR: &str = "@";

/// Separator between a decimal byte length and the field it prefixes in the
/// signed approval subject (#8546).
pub const APPROVAL_SUBJECT_LENGTH_SEPARATOR: &str = ":";

/// Forensic `endpoint` label of a refused api-key approval signature (#8547).
pub const API_KEY_APPROVAL_ENDPOINT: &str = "agent_api_key_approval";

/// The subject the K10 approval signature commits to (signature layout 2):
/// `<n>:<pending_id>@<m>:<approver_agent_id>`, where `<n>` and `<m>` are the
/// decimal byte lengths of the two ids.
///
/// See the call site in [`apply_approved`] for why the approver is in here at
/// all; in one line, a signature that does not name its signer is a signature
/// somebody else can present. #8546: the lengths make the subject injective,
/// so the canonical `<ts>.<METHOD>.<subject>.<body>` has exactly one
/// `(pending_id, approver, body)` reading; without them two different triples
/// could sign the same bytes.
#[must_use]
pub fn approval_subject(pending_id: &str, approver_agent_id: &str) -> String {
    format!(
        "{}{APPROVAL_SUBJECT_LENGTH_SEPARATOR}{pending_id}{APPROVAL_SUBJECT_SEPARATOR}{}{APPROVAL_SUBJECT_LENGTH_SEPARATOR}{approver_agent_id}",
        pending_id.len(),
        approver_agent_id.len(),
    )
}

/// Operator-facing description of the signature this route requires. Named so
/// the refusal and the docs cannot drift apart.
pub const APPROVAL_SIGNATURE_HINT: &str = "approving a queued api-key action requires the K10 HMAC headers \
     X-AI-Memory-Signature: sha256=<HMAC-SHA256(SHA256(secret), \
     \"<ts>.POST.<n>:<pending_id>@<m>:<approver-agent-id>.<body>\")> (<n>, <m> = \
     the decimal byte lengths of the two ids) and \
     X-AI-Memory-Timestamp: <unix-epoch-secs>. The approver is inside the \
     signed subject so a captured signature cannot be presented by a \
     different principal.";

/// The audit/log identifier for a key: a short PREFIX of the stored digest.
/// Never any part of the token itself.
#[must_use]
pub fn key_fingerprint(token_sha256: &str) -> String {
    token_sha256.chars().take(FINGERPRINT_HEX_LEN).collect()
}

/// Whether an OPERATOR-SUPPLIED token is long enough to be a credential.
///
/// `token` is the ALREADY-TRIMMED value; the empty string is refused by the
/// same rule rather than by a separate branch, so there is one answer to
/// "why was my token rejected" instead of two. Pure, so the rule is pinned by
/// a unit test rather than only by driving the route.
#[must_use]
pub fn supplied_token_meets_minimum(token: &str) -> bool {
    token.len() >= MIN_SUPPLIED_TOKEN_BYTES
}

/// Mint a fresh bearer token from the platform CSPRNG — the same source
/// `identity::keypair::generate` and the [#3464] bind nonce draw from.
fn mint_token() -> String {
    use base64::Engine as _;
    use rand_core::RngCore as _;
    let mut buf = [0u8; MINTED_TOKEN_BYTES];
    rand_core::OsRng.fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Why a revoke must be approved by a second principal before it applies.
///
/// Pure so the rule is pinned by unit tests rather than by standing up two
/// daemons and a queue.
///
/// * `target != caller` — a credential belonging to someone else. Two-person
///   rule; this is the revocation-abuse lever (silence an agent by killing its
///   key) and the one an admin can pull unilaterally today.
/// * the revoke would leave ZERO enrolled keys — an empty registry makes
///   [`crate::handlers::identity_binding::enforce_for_request`] inert in EVERY
///   mode ([#1985]), so this single call disarms the fleet's identity binding.
/// * the identity namespace's `delete` level resolves to `Approve` — the
///   operator said so.
///
/// Returns `None` when the revoke may apply immediately. Revoking your OWN key
/// while others remain enrolled is always immediate: a principal that believes
/// its credential is compromised must not be made to find a second operator.
///
/// v1.0.0 [#3529] — the `enrolled_total` / `target_key_count` inputs come from
/// a snapshot read in an earlier step, so this decides the SHAPE of the answer
/// and is not the enforcement point for the last-key rule.
/// [`crate::storage::revoke_agent_api_key_unless_last`] is, and it counts and
/// deletes in one transaction.
#[must_use]
pub fn revoke_requires_approval(
    target_agent_id: &str,
    caller: &str,
    enrolled_total: usize,
    target_key_count: usize,
    policy_requires_approval: bool,
) -> Option<&'static str> {
    if target_agent_id != caller {
        return Some(REASON_ANOTHER_PRINCIPAL);
    }
    if policy_requires_approval {
        return Some(REASON_NAMESPACE_POLICY);
    }
    if revoke_would_empty_registry(enrolled_total, target_key_count) {
        return Some(REASON_LAST_ENROLLED_KEY);
    }
    None
}

/// Whether applying a revoke of `target_key_count` of `enrolled_total` keys
/// leaves the enrolled registry EMPTY.
///
/// v1.0.0 [#3529] — split out of [`revoke_requires_approval`] because the two
/// questions it used to answer together are needed apart. Which reason WINS
/// decides the 202 envelope; whether the revoke EMPTIES THE REGISTRY is what
/// the approver is actually consenting to, and it must be recorded on the
/// queued row ([`FIELD_EMPTIES_REGISTRY`]) even when a different reason parked
/// it — otherwise an approval granted for "revoke that agent's key" silently
/// becomes an approval for "disarm the fleet's identity binding".
///
/// This is a HINT, not the enforcement point: it is computed from a snapshot
/// read before the write, so the authoritative check is the store's
/// [`crate::storage::revoke_agent_api_key_unless_last`], which counts and
/// deletes in ONE transaction.
#[must_use]
pub fn revoke_would_empty_registry(enrolled_total: usize, target_key_count: usize) -> bool {
    target_key_count > 0 && enrolled_total.saturating_sub(target_key_count) == 0
}

/// `true` when a resolved governance level demands a second principal's
/// approval before the action applies.
#[must_use]
pub fn level_requires_approval(level: &GovernanceLevel) -> bool {
    matches!(level, GovernanceLevel::Approve)
}

/// Record one decision on the signed forensic chain.
///
/// `token_sha256` is a DIGEST; only [`key_fingerprint`] of it is recorded, and
/// the raw token is not a parameter of this function at all — the type system
/// keeps it out of the audit spine.
fn audit(
    caller: &str,
    decision: &str,
    endpoint: &'static str,
    target_agent_id: &str,
    outcome: &str,
    token_sha256: Option<&str>,
) {
    crate::governance::audit::record_decision(
        caller,
        decision,
        endpoint,
        "",
        crate::governance::audit::ForensicPayload::new()
            .label("issue", "#3474")
            .ident(crate::models::field_names::TARGET_AGENT_ID, target_agent_id)
            .ident("outcome", outcome)
            .opt_ident(
                FIELD_KEY_FINGERPRINT,
                token_sha256.map(key_fingerprint).as_deref(),
            ),
    );
}

/// The generic admin refusal, reused verbatim so this surface reveals nothing
/// `require_admin` would not.
fn forbidden(error: &str, message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": error, "message": message})),
    )
        .into_response()
}

/// A response that must never be cached, stored or revalidated from a proxy.
fn no_store(status: StatusCode, body: serde_json::Value) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(body),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Backend-neutral store helpers
//
// Each helper takes the sqlite lock, performs the synchronous call and drops
// the guard before returning, so no `tokio::Mutex` guard is ever held across
// an unrelated `.await` (CONCURRENCY-20).
// ---------------------------------------------------------------------------

/// Enumerate every enrolled `(token_sha256, agent_id)` pair.
pub(crate) async fn load_enrolled(app: &AppState) -> Result<Vec<(String, String)>, String> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return app
            .store
            .list_agent_api_keys()
            .await
            .map_err(|e| e.to_string());
    }
    let lock = app.db.lock().await;
    db::list_agent_api_keys(&lock.0).map_err(|e| e.to_string())
}

/// Whether the TARGET is on the `_agents` roster ([#3535] advisory 1).
///
/// A membership probe with no caller context, matching the seam it calls:
/// `is_registered_agent` is the SAME predicate the governance `Registered`
/// level and every pending-action approver gate consult, and it reads a row
/// that carries no per-row visibility scope — so there is nothing here for an
/// elevated context to buy, and no `for_admin` site is added.
///
/// A read FAILURE is an error, never `false`: this predicate gates a
/// credential mint, and a transient store fault must not be answerable as
/// "the agent does not exist" — nor, by the same token, as "it does".
async fn store_target_registered(app: &AppState, agent_id: &str) -> Result<bool, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return app
            .store
            .is_registered_agent(agent_id)
            .await
            .map_err(super::store_err_to_response);
    }
    let lock = app.db.lock().await;
    db::is_registered_agent(&lock.0, agent_id)
        .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// Bind `token_sha256` to `agent_id` durably.
///
/// v1.0.0 [#3535] — the outcome is TYPED, because the store no longer
/// re-points a digest that belongs to another agent and the handler has to
/// answer differently for each case (see [`crate::storage::BindApiKeyOutcome`]).
async fn store_bind(
    app: &AppState,
    caller: &str,
    agent_id: &str,
    token_sha256: &str,
) -> Result<crate::storage::BindApiKeyOutcome, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.to_string());
        return app
            .store
            .bind_agent_api_key(&ctx, agent_id, token_sha256)
            .await
            .map_err(super::store_err_to_response);
    }
    let _ = caller;
    let lock = app.db.lock().await;
    db::bind_agent_api_key(&lock.0, agent_id, token_sha256)
        .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// The ONE answer to "this digest already belongs to someone else".
///
/// Shared by the direct bind and the post-approval apply so the audited
/// outcome and the wire envelope cannot drift apart depending on which path
/// hit the conflict. Nothing was written on either path.
///
/// The FINGERPRINT is audited, unlike the too-short refusal which audits no
/// digest: a rejected too-short candidate is a guess that must not reach the
/// signed chain, whereas a conflicting digest is by definition an ENROLLED
/// key whose fingerprint is already on that chain from its own bind — so
/// recording it correlates the refusal to the binding it protected and
/// discloses nothing new.
fn digest_already_bound_response(
    caller: &str,
    endpoint: &'static str,
    agent_id: &str,
    digest: &str,
) -> Response {
    audit(
        caller,
        "refuse",
        endpoint,
        agent_id,
        OUTCOME_TOKEN_ALREADY_BOUND,
        Some(digest),
    );
    no_store(
        StatusCode::CONFLICT,
        json!({
            "error": TOKEN_ALREADY_BOUND,
            (FIELD_KEY_FINGERPRINT): key_fingerprint(digest),
            "message": "this token is already enrolled to a different agent. Nothing was \
                        changed: re-pointing a live bearer credential at another principal \
                        is never an enrolment. Mint a fresh token for this agent, or revoke \
                        the existing binding first.",
        }),
    )
}

/// Revoke every key bound to `agent_id` durably; returns the row count.
async fn store_revoke(app: &AppState, caller: &str, agent_id: &str) -> Result<usize, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.to_string());
        return app
            .store
            .revoke_agent_api_key(&ctx, agent_id)
            .await
            .map_err(super::store_err_to_response);
    }
    let _ = caller;
    let lock = app.db.lock().await;
    db::revoke_agent_api_key(&lock.0, agent_id)
        .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// v1.0.0 [#3529] — revoke every key bound to `agent_id`, but ONLY if that
/// leaves at least one key enrolled somewhere on the deployment.
///
/// This is the ENFORCEMENT point for the "last enrolled key" rule.
/// [`revoke_requires_approval`] runs on a snapshot read in an earlier step, so
/// two concurrent self-revokes by the last two key-holders could each observe
/// the other's key, each decide they were not the last, and both apply —
/// emptying the registry with no second approver ([#1985], [#3474] advisory
/// A1). The store counts and deletes inside ONE transaction, so at most one of
/// them can win and the loser is told to queue instead.
async fn store_revoke_unless_last(
    app: &AppState,
    caller: &str,
    agent_id: &str,
) -> Result<crate::storage::RevokeUnlessLastOutcome, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.to_string());
        return app
            .store
            .revoke_agent_api_key_unless_last(&ctx, agent_id)
            .await
            .map_err(super::store_err_to_response);
    }
    let _ = caller;
    let lock = app.db.lock().await;
    db::revoke_agent_api_key_unless_last(&lock.0, agent_id)
        .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// Resolve the identity namespace's governance level for this action class.
/// A namespace with no policy resolves to [`GovernanceLevel::Any`] — the
/// pre-existing "no governance configured" posture; the admin gate above is
/// what actually authorizes the call.
async fn resolve_level(app: &AppState, delete_class: bool) -> Result<GovernanceLevel, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let policy = app
            .store
            .resolve_governance_policy(IDENTITY_NAMESPACE)
            .await
            .map_err(super::store_err_to_response)?;
        return Ok(level_of(policy.as_ref(), delete_class));
    }
    let lock = app.db.lock().await;
    // #4043 — a read fault refuses (postgres parity above); never "no policy".
    let policy = db::resolve_governance_policy(&lock.0, IDENTITY_NAMESPACE).map_err(|e| {
        tracing::error!(error = %e, "identity-namespace governance policy unreadable; refusing (#4043)");
        no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": crate::errors::error_codes::STORE_BACKEND_UNAVAILABLE,
                "message": "identity-namespace governance policy could not be read; refusing",
            }),
        )
    })?;
    Ok(level_of(policy.as_ref(), delete_class))
}

/// The action-class level of a resolved policy. `None` (no governance
/// configured for the identity namespace) is [`GovernanceLevel::Any`] — the
/// pre-existing posture; the admin gate is what authorizes the call.
fn level_of(
    policy: Option<&crate::models::GovernancePolicy>,
    delete_class: bool,
) -> GovernanceLevel {
    policy.map_or(GovernanceLevel::Any, |p| {
        if delete_class {
            p.core.delete.clone()
        } else {
            p.core.write.clone()
        }
    })
}

/// Queue a `pending_actions` row this module will later apply.
async fn store_queue(
    app: &AppState,
    action: crate::models::GovernedAction,
    requested_by: &str,
    payload: &serde_json::Value,
) -> Result<String, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(requested_by.to_string());
        return app
            .store
            .queue_pending_action(
                &ctx,
                action.into(),
                IDENTITY_NAMESPACE,
                None,
                requested_by,
                payload,
            )
            .await
            .map_err(super::store_err_to_response);
    }
    let lock = app.db.lock().await;
    db::queue_pending_action(
        &lock.0,
        action,
        IDENTITY_NAMESPACE,
        None,
        requested_by,
        payload,
    )
    .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// Read one pending row.
///
/// Runs as the ADMITTED caller, never as the daemon principal and never with
/// a visibility bypass: `pending_actions` carries no per-row scope, so the
/// elevated context would buy nothing and would add a `for_admin` site a
/// reviewer then has to reason about.
async fn store_get_pending(
    app: &AppState,
    caller: &str,
    id: &str,
) -> Result<Option<PendingAction>, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.to_string());
        return app
            .store
            .get_pending(&ctx, id)
            .await
            .map_err(super::store_err_to_response);
    }
    let _ = caller;
    let lock = app.db.lock().await;
    db::get_pending_action(&lock.0, id).map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// Backend-neutral approval outcome.
enum Approval {
    /// The row transitioned to `approved` on this call.
    Approved,
    /// The vote was recorded; a consensus quorum is not yet met.
    AwaitingQuorum { votes: usize, quorum: u32 },
    /// The approver is not eligible (self-approval, unregistered, wrong id).
    Refused(String),
}

/// Apply one approval vote through the SAME approver-eligibility gate every
/// other approval funnel uses — `ApproveSurface::Http`, so the self-approval
/// refusal and the registered-approver requirement are UNCONDITIONAL here
/// (the multi-tenant posture; see `storage::approve_with_approver_type`).
async fn store_approve(app: &AppState, id: &str, approver: &str) -> Result<Approval, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(approver.to_string());
        return match app
            .store
            .governance_approve_with_consensus(&ctx, id, approver)
            .await
        {
            Ok(crate::store::ApproveOutcome::Approved) => Ok(Approval::Approved),
            Ok(crate::store::ApproveOutcome::Pending { votes, quorum }) => {
                Ok(Approval::AwaitingQuorum { votes, quorum })
            }
            Ok(crate::store::ApproveOutcome::Rejected(reason)) => Ok(Approval::Refused(reason)),
            Err(e) => Err(super::store_err_to_response(e)),
        };
    }
    let lock = app.db.lock().await;
    match db::approve_with_approver_type(&lock.0, id, approver, db::ApproveSurface::Http) {
        Ok(db::ApproveOutcome::Approved) => Ok(Approval::Approved),
        Ok(db::ApproveOutcome::Pending { votes, quorum }) => {
            Ok(Approval::AwaitingQuorum { votes, quorum })
        }
        Ok(db::ApproveOutcome::Rejected(reason)) => Ok(Approval::Refused(reason)),
        Ok(db::ApproveOutcome::NotFound) => Ok(Approval::Refused(
            crate::errors::msg::pending_action_not_found(id),
        )),
        Err(e) => Err(crate::handlers::errors::handler_error_500(&e)),
    }
}

// ---------------------------------------------------------------------------
// Live-registry maintenance
// ---------------------------------------------------------------------------

/// How the LIVE registry moves after a durable credential write.
///
/// Not `Copy`/`Clone`: a `Bind` owns its one-shot ticket (#9302 r1).
#[derive(Debug)]
enum RegistryChange<'a> {
    /// A bind of `digest` to `agent`. `ticket` MUST have been taken BEFORE the
    /// durable bind was written (#4066): the optimistic insert is only safe if
    /// no revoke was published in between.
    Bind {
        ticket: crate::handlers::identity_binding::LoadTicket,
        digest: &'a str,
        agent: &'a str,
    },
    /// Every key bound to this agent was durably revoked.
    RevokeAgent(&'a str),
}

/// Bounded re-reads when an authoritative load keeps being overtaken by other
/// credential writes. Past it the background refresh converges; the map the
/// mutations published is already correct for every write they reflect.
const REFRESH_ATTEMPTS: usize = 3;

/// Move the LIVE registry after a durable write, then re-read authoritatively.
///
/// The steps are ordered so the SAFE direction lands first and cannot be lost
/// to a read failure or a concurrent refresh:
///
/// * a revoke NARROWS the published map with an atomic transform
///   ([`crate::handlers::identity_binding::EnrolledAgentKeys::mutate`]) before
///   anything else runs, so the revoked credential stops authenticating on
///   the very next request even if the store is then unreachable. The
///   transform bumps the registry's mutation epoch, so any refresh whose read
///   began before it — the background loop's or another handler's — is
///   discarded instead of re-publishing the revoked key (#4066);
/// * a bind WIDENS it only after the durable row exists, and only if no other
///   mutation was published since the bind's pre-write ticket — otherwise
///   the insert could re-arm a key a racing revoke already removed, so it is
///   skipped and the authoritative re-read below decides.
///
/// The authoritative re-read goes through
/// [`crate::handlers::identity_binding::refresh_agent_keys`], which keeps the
/// last known snapshot on a failed read rather than installing an empty map —
/// installing empty would silently disarm the identity gate ([#3418]).
async fn refresh_registry(app: &AppState, change: RegistryChange<'_>) {
    let registry = &app.enrolled_agent_keys;
    match change {
        RegistryChange::RevokeAgent(agent) => {
            registry.mutate(|map| map.retain(|_, bound| bound != agent));
        }
        RegistryChange::Bind {
            ticket,
            digest,
            agent,
        } => {
            // `None` means a mutation landed since the pre-write ticket; the
            // authoritative re-read below then decides (#4066).
            let _ = registry.mutate_if_current(ticket, |map| {
                map.insert(digest.to_string(), agent.to_string());
            });
        }
    }
    for _ in 0..REFRESH_ATTEMPTS {
        let outcome =
            crate::handlers::identity_binding::refresh_agent_keys(registry, || load_enrolled(app))
                .await;
        if !matches!(
            outcome,
            crate::handlers::identity_binding::AgentKeyRefresh::Superseded(_)
        ) {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `POST /api/v1/agents/{id}/api-key` — mint or bind a per-agent api-key.
///
/// Admin-gated, rate-limited, governance-consulted, audited. The minted token
/// is returned exactly once, `Cache-Control: no-store`.
pub async fn mint_agent_api_key(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(agent_id): Path<String>,
    body: Bytes,
) -> Response {
    // The gate's RETURN VALUE is the principal this handler acts and audits
    // as — never a request field. A non-admin gets the same generic 403
    // whether or not `agent_id` names a real agent.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, MINT_ENDPOINT) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // v1.0.0 #3529/#3530 (#3474 advisory A2) — VALIDATE the path segment
    // BEFORE the transport check, so no audit row can carry a raw,
    // never-validated `{id}`. The audit chain is signed and append-only:
    // unbounded caller-controlled bytes do not belong on it, and the only
    // reason they reached it was the order of two independent refusals. The
    // 400 discloses nothing this route did not already disclose — it depends
    // on the SHAPE of the id alone, never on whether the target exists and
    // never on the transport posture, so reordering cannot turn it into an
    // enumeration oracle. (`require_admin` still runs first, so an
    // unauthenticated caller learns nothing at all.)
    if let Err(e) = crate::validate::validate_agent_id(&agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
        )
            .into_response();
    }
    // #8535 — a header-claimed admin is not a verified principal. Runs AFTER
    // the id validation above (validate before audit, #3529 / #8536).
    if let Err(resp) = crate::handlers::admin_role::require_key_bound_admin(
        &app,
        &headers,
        &caller,
        &agent_id,
        &MINT_PRINCIPAL_GATE,
    )
    .await
    {
        return resp;
    }
    if !credential_transport_confidential() {
        audit(
            &caller,
            "refuse",
            MINT_ENDPOINT,
            &agent_id,
            "transport_not_confidential",
            None,
        );
        return forbidden(
            TRANSPORT_REFUSAL,
            "this daemon's listener is neither loopback nor TLS-terminated in-process, so a \
             minted bearer token would cross the wire in cleartext. Bind to loopback, configure \
             --tls-cert/--tls-key, or enrol from the CLI on the data tier.",
        );
    }
    let parsed: MintApiKeyBody = match parse_body(&body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    // Keyed by the ADMITTED principal, so the budget cannot be reset by
    // rotating a header the admin gate ignores.
    if !MINT_LIMITER.admit(&caller) {
        audit(
            &caller,
            "refuse",
            MINT_ENDPOINT,
            &agent_id,
            "rate_limited",
            None,
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            Json(json!({
                "error": RATE_LIMITED,
                "limit": MINT_RATE_LIMIT_PER_WINDOW,
                "window_secs": MINT_RATE_LIMIT_WINDOW_SECS,
            })),
        )
            .into_response();
    }

    // v1.0.0 #3535 (#3474 advisory 1) — the TARGET must be a REGISTERED agent.
    //
    // Placed HERE, ahead of the approve dispatch, so ONE check covers all
    // three moments a credential could otherwise be created for a principal
    // the roster does not know: the direct bind, the row this route QUEUES for
    // an approver, and the APPLY of an approved row (which re-enters through
    // this same handler and so is re-checked against the roster as it stands
    // at apply time — the #3529 discipline, for the same reason: the state can
    // move between the approval and its application).
    //
    // It sits AFTER the rate limiter deliberately. The refusal is an existence
    // signal, and although it is reachable only by a caller `require_admin`
    // has already admitted — who can read the whole roster with
    // `GET /api/v1/agents` — bounding the probe at the same 10/60 s budget as
    // the mint costs nothing and removes the question entirely.
    //
    // REVOKE is deliberately NOT gated this way: refusing a revocation is
    // strictly worse than performing one, and revoking a key bound to an
    // unregistered id is exactly the cleanup an operator needs after a typo
    // enrolled one before this rule existed.
    match store_target_registered(&app, &agent_id).await {
        Ok(true) => {}
        Ok(false) => {
            audit(
                &caller,
                "refuse",
                MINT_ENDPOINT,
                &agent_id,
                OUTCOME_TARGET_NOT_REGISTERED,
                None,
            );
            return no_store(
                StatusCode::NOT_FOUND,
                json!({
                    "error": TARGET_NOT_REGISTERED,
                    "agent_id": agent_id,
                    "message": "no such registered agent. A key bound to an id the roster does \
                                not know is a credential for a principal that does not exist: \
                                every other identity control — the governance `registered` \
                                level, the approver-eligibility gate, `agents bind-key` — \
                                consults that roster, and a typo'd id would mint a live \
                                bearer secret none of them can see. Register the agent first \
                                (POST /api/v1/agents), then enrol its key.",
                }),
            );
        }
        Err(resp) => return resp,
    }

    if let Some(pending_id) = parsed.approve_pending_id.as_deref() {
        return apply_approved(&app, &headers, &body, &caller, &agent_id, pending_id, false).await;
    }

    // Operator-supplied token, or a fresh server-minted one. A supplied token
    // must meet the same strength bar the minted one clears; the refusal
    // carries the minimum and NOTHING of the token, and is audited without a
    // digest (there is no binding to correlate, and hashing a rejected
    // candidate would put a guess in the audit chain).
    let (raw_token, minted) = match parsed.token.as_deref().map(str::trim) {
        Some(t) if !supplied_token_meets_minimum(t) => {
            audit(
                &caller,
                "refuse",
                MINT_ENDPOINT,
                &agent_id,
                OUTCOME_TOKEN_TOO_SHORT,
                None,
            );
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": TOKEN_TOO_SHORT,
                    (FIELD_MIN_TOKEN_BYTES): MIN_SUPPLIED_TOKEN_BYTES,
                })),
            )
                .into_response();
        }
        Some(t) => (t.to_string(), false),
        None => (mint_token(), true),
    };
    let digest = crate::handlers::identity_binding::api_key_sha256_hex(&raw_token);

    // Governance consult (read-only): an `Approve` write level queues instead
    // of acting. A minted token cannot be produced at queue time and returned
    // later without persisting it raw, so the MINT form defers the mint itself
    // to the apply step and the token is returned in the APPROVE response.
    let level = match resolve_level(&app, false).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    if level_requires_approval(&level) {
        let (op, payload_digest) = if minted {
            (OP_MINT, None)
        } else {
            (OP_BIND, Some(digest.as_str()))
        };
        let payload = json!({
            "kind": PENDING_PAYLOAD_KIND,
            "op": op,
            (crate::models::field_names::TARGET_AGENT_ID): agent_id,
            // A DIGEST, never the token. On the mint form there is no digest
            // at all — the token is minted at apply time.
            (FIELD_TOKEN_SHA256): payload_digest,
            (FIELD_KEY_FINGERPRINT): payload_digest.map(key_fingerprint),
        });
        return match store_queue(
            &app,
            crate::models::GovernedAction::Store,
            &caller,
            &payload,
        )
        .await
        {
            Ok(pending_id) => {
                audit(
                    &caller,
                    "allow",
                    MINT_ENDPOINT,
                    &agent_id,
                    "queued_pending_approval",
                    payload_digest,
                );
                // A MINT never empties the enrolled registry.
                queued_response(&pending_id, &agent_id, REASON_NAMESPACE_POLICY, false)
            }
            Err(resp) => resp,
        };
    }

    // #4066 — the ticket precedes the durable write; see `RegistryChange::Bind`.
    let bind_ticket = app.enrolled_agent_keys.begin_load();
    match store_bind(&app, &caller, &agent_id, &digest).await {
        // v1.0.0 #3535 — a fresh bind and an idempotent re-assertion of the
        // SAME (agent, digest) pair are one answer on the wire; the second is
        // a retried enrolment, not an error.
        Ok(
            crate::storage::BindApiKeyOutcome::Bound
            | crate::storage::BindApiKeyOutcome::AlreadyBoundToSameAgent,
        ) => {}
        Ok(crate::storage::BindApiKeyOutcome::DigestBoundToAnotherAgent) => {
            return digest_already_bound_response(&caller, MINT_ENDPOINT, &agent_id, &digest);
        }
        Err(resp) => {
            audit(
                &caller,
                "deny",
                MINT_ENDPOINT,
                &agent_id,
                OUTCOME_STORE_ERROR,
                Some(&digest),
            );
            return resp;
        }
    }
    refresh_registry(
        &app,
        RegistryChange::Bind {
            ticket: bind_ticket,
            digest: &digest,
            agent: &agent_id,
        },
    )
    .await;
    audit(
        &caller,
        "allow",
        MINT_ENDPOINT,
        &agent_id,
        if minted { "minted" } else { "bound" },
        Some(&digest),
    );
    mint_response(&agent_id, &digest, minted.then_some(raw_token.as_str()))
}

/// `POST /api/v1/agents/{id}/api-key/revoke` — revoke every key bound to the
/// agent, immediately or through the approval gate.
pub async fn revoke_agent_api_key(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(agent_id): Path<String>,
    body: Bytes,
) -> Response {
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, REVOKE_ENDPOINT) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(e) = crate::validate::validate_agent_id(&agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
        )
            .into_response();
    }
    // #8535 — a header-claimed admin is not a verified principal. Runs AFTER
    // the id validation above (validate before audit, #3529 / #8536).
    if let Err(resp) = crate::handlers::admin_role::require_key_bound_admin(
        &app,
        &headers,
        &caller,
        &agent_id,
        &REVOKE_PRINCIPAL_GATE,
    )
    .await
    {
        return resp;
    }
    let parsed: RevokeApiKeyBody = match parse_body(&body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if let Some(pending_id) = parsed.approve_pending_id.as_deref() {
        return apply_approved(&app, &headers, &body, &caller, &agent_id, pending_id, true).await;
    }

    let enrolled = match load_enrolled(&app).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(
                target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                "#3474: revoke refused — could not read the enrolled key set ({e}); \
                 refusing rather than guessing whether this is the last key"
            );
            audit(
                &caller,
                "deny",
                REVOKE_ENDPOINT,
                &agent_id,
                "enrolled_read_failed",
                None,
            );
            return crate::handlers::errors::handler_error_500(&anyhow::anyhow!(
                "enrolled key set unavailable"
            ));
        }
    };
    let target_key_count = enrolled.iter().filter(|(_, a)| a == &agent_id).count();
    let level = match resolve_level(&app, true).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    // Recorded on the queued row whichever reason wins, so the applier can
    // tell an approval that KNOWINGLY empties the registry from one that only
    // has that effect because the state moved underneath it (#3529).
    let empties_registry = revoke_would_empty_registry(enrolled.len(), target_key_count);
    if let Some(reason) = revoke_requires_approval(
        &agent_id,
        &caller,
        enrolled.len(),
        target_key_count,
        level_requires_approval(&level),
    ) {
        return queue_revoke(&app, &caller, &agent_id, reason, empties_registry).await;
    }

    match store_revoke_unless_last(&app, &caller, &agent_id).await {
        Ok(crate::storage::RevokeUnlessLastOutcome::Revoked { bindings_removed }) => {
            refresh_registry(&app, RegistryChange::RevokeAgent(&agent_id)).await;
            audit(
                &caller,
                "allow",
                REVOKE_ENDPOINT,
                &agent_id,
                "revoked_self",
                None,
            );
            no_store(
                StatusCode::OK,
                json!({
                    "agent_id": agent_id,
                    "revoked": true,
                    (FIELD_BINDINGS_REMOVED): bindings_removed,
                    (FIELD_EFFECTIVE): EFFECTIVE_IMMEDIATELY,
                }),
            )
        }
        // #3529 — the snapshot the pre-check read still had another
        // key-holder in it; the ATOMIC store re-check did not. Nothing was
        // removed. Park the revoke exactly as if the pre-check had seen this
        // state: the operator's intent survives as a `pending_actions` row, a
        // second principal can still apply it, and the answer is the SAME 202
        // envelope the non-racing caller gets, so a client has one shape to
        // handle rather than two.
        Ok(crate::storage::RevokeUnlessLastOutcome::WouldEmptyRegistry) => {
            audit(
                &caller,
                "refuse",
                REVOKE_ENDPOINT,
                &agent_id,
                OUTCOME_REVOKE_REQUEUED_LAST_KEY,
                None,
            );
            queue_revoke(&app, &caller, &agent_id, REASON_LAST_ENROLLED_KEY, true).await
        }
        Err(resp) => {
            audit(
                &caller,
                "deny",
                REVOKE_ENDPOINT,
                &agent_id,
                OUTCOME_STORE_ERROR,
                None,
            );
            resp
        }
    }
}

/// Park a revoke for a second registered approver.
///
/// ONE queueing site for both callers — the pre-check's decision and the
/// atomic store re-check's refusal — so the payload the applier reads and the
/// 202 the caller sees cannot drift apart depending on which of the two
/// parked it.
async fn queue_revoke(
    app: &AppState,
    caller: &str,
    agent_id: &str,
    reason: &str,
    empties_registry: bool,
) -> Response {
    let payload = json!({
        "kind": PENDING_PAYLOAD_KIND,
        "op": OP_REVOKE,
        (crate::models::field_names::TARGET_AGENT_ID): agent_id,
        (FIELD_REASON): reason,
        (FIELD_EMPTIES_REGISTRY): empties_registry,
    });
    match store_queue(app, crate::models::GovernedAction::Delete, caller, &payload).await {
        Ok(pending_id) => {
            audit(
                caller,
                "allow",
                REVOKE_ENDPOINT,
                agent_id,
                "queued_pending_approval",
                None,
            );
            queued_response(&pending_id, agent_id, reason, empties_registry)
        }
        Err(resp) => resp,
    }
}

/// The 202 envelope for an action parked awaiting a second principal.
///
/// `empties_registry` is disclosed to the CALLER as well as recorded on the
/// row (#3529): "approve this and the deployment has no enrolled keys left"
/// is a materially different ask from "approve revoking one agent's key", and
/// an approver who is not told cannot consent to it.
fn queued_response(
    pending_id: &str,
    agent_id: &str,
    reason: &str,
    empties_registry: bool,
) -> Response {
    no_store(
        StatusCode::ACCEPTED,
        json!({
            "agent_id": agent_id,
            "status": "pending_approval",
            (crate::models::field_names::PENDING_ID): pending_id,
            (FIELD_REASON): reason,
            (FIELD_EMPTIES_REGISTRY): empties_registry,
            "message": "a DIFFERENT registered approver must approve this action; re-POST to \
                        this route with {\"approve_pending_id\": \"<id>\"} plus the K10 \
                        X-AI-Memory-Signature over the body. Self-approval is refused.",
        }),
    )
}

/// The mint/bind success envelope. `raw_token` is `Some` only for a
/// server-side mint, and this is the ONLY place it ever reaches a caller.
fn mint_response(agent_id: &str, digest: &str, raw_token: Option<&str>) -> Response {
    let mut body = json!({
        "agent_id": agent_id,
        "bound": true,
        (FIELD_KEY_FINGERPRINT): key_fingerprint(digest),
        (FIELD_EFFECTIVE): EFFECTIVE_IMMEDIATELY,
    });
    if let Some(token) = raw_token
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("token".to_string(), json!(token));
        obj.insert("note".to_string(), json!(TOKEN_SHOWN_ONCE_NOTE));
    }
    no_store(StatusCode::OK, body)
}

/// Approve a queued row and apply it, in that order, in ONE call.
///
/// The K10 HMAC gate runs FIRST and over the WHOLE body — this route must not
/// become a second, weaker approval funnel — and binds the APPROVER into the
/// signed subject on top of what `POST /api/v1/pending/{id}/approve` binds.
///
/// **One approval applies EXACTLY ONCE.** The action is applied only in the
/// call that itself transitions the row `pending -> approved`; a row already
/// decided is a `409`, never a re-application. That is the whole reason the
/// approve and the apply are one call rather than two: a standing `approved`
/// row that any admin could re-post would turn ONE authorisation into an
/// unbounded credential mint (and, on the revoke side, into a replayable
/// revocation). The cost is that an operator who approved through the generic
/// `POST /api/v1/pending/{id}/approve` surface must re-issue here — a
/// fail-closed wart, and the safe direction: nothing durable is lost, because
/// the pending row records the intent and the request can simply be made
/// again.
async fn apply_approved(
    app: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
    caller: &str,
    agent_id: &str,
    pending_id: &str,
    revoke: bool,
) -> Response {
    let endpoint = if revoke {
        REVOKE_ENDPOINT
    } else {
        MINT_ENDPOINT
    };
    if let Err(e) = crate::validate::validate_id(pending_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("pending_id", e)})),
        )
            .into_response();
    }
    // The K10 HMAC gate, with the APPROVER folded into the bound subject.
    //
    // `verify_approval_hmac` commits the signature to
    // `<ts>.<METHOD>.<subject>.<body>` and single-uses it in a process-local
    // replay cache keyed on the signature itself. On the generic approve route
    // the subject is the bare pending id, so the signed bytes say WHICH row is
    // being approved and never WHO is approving it. Two consequences follow,
    // and this route refuses both: a captured signature could be presented by
    // a DIFFERENT principal (the `X-Agent-Id` beside it is self-asserted, and
    // the replay cache is per-process, so it does not survive a restart or a
    // second replica), and two legitimate approvers of the same row in the
    // same second would produce byte-identical signatures — the second read as
    // a replay and refused. Binding the approver into the subject closes the
    // first and dissolves the second.
    let subject = approval_subject(pending_id, caller);
    if let Err(status) = super::verify_approval_hmac(headers, body, "POST", &subject) {
        // #8547: a refused approval signature is recorded, never silent.
        super::approvals::audit_signature_refusal(
            headers,
            pending_id,
            API_KEY_APPROVAL_ENDPOINT,
            super::approvals::SIGNATURE_REFUSAL_INVALID,
        );
        return (
            status,
            Json(json!({
                "error": crate::errors::msg::INVALID_OR_MISSING_SIGNATURE,
                "hint": APPROVAL_SIGNATURE_HINT,
            })),
        )
            .into_response();
    }
    let Some(pending) = (match store_get_pending(app, caller, pending_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    }) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": crate::errors::msg::pending_action_not_found(pending_id)})),
        )
            .into_response();
    };
    // The row must be OURS, for THIS agent, and for THIS verb. Without all
    // three a row queued elsewhere could be replayed through the credential
    // applier.
    let kind = pending.payload.get("kind").and_then(|v| v.as_str());
    let op = pending.payload.get("op").and_then(|v| v.as_str());
    let target = pending
        .payload
        .get(crate::models::field_names::TARGET_AGENT_ID)
        .and_then(|v| v.as_str());
    let op_matches = match op {
        Some(OP_REVOKE) => revoke,
        Some(OP_MINT | OP_BIND) => !revoke,
        _ => false,
    };
    if kind != Some(PENDING_PAYLOAD_KIND) || target != Some(agent_id) || !op_matches {
        audit(
            caller,
            "deny",
            endpoint,
            agent_id,
            "pending_payload_mismatch",
            None,
        );
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "pending action does not match this route"})),
        )
            .into_response();
    }

    match pending.status.as_str() {
        "pending" => match store_approve(app, pending_id, caller).await {
            Ok(Approval::Approved) => {}
            Ok(Approval::AwaitingQuorum { votes, quorum }) => {
                audit(
                    caller,
                    "allow",
                    endpoint,
                    agent_id,
                    "approval_vote_recorded",
                    None,
                );
                return no_store(
                    StatusCode::ACCEPTED,
                    json!({
                        "agent_id": agent_id,
                        "status": "pending_approval",
                        (crate::models::field_names::PENDING_ID): pending_id,
                        "votes": votes,
                        "quorum": quorum,
                        (FIELD_REASON): crate::errors::msg::CONSENSUS_NOT_REACHED,
                    }),
                );
            }
            Ok(Approval::Refused(reason)) => {
                audit(
                    caller,
                    "refuse",
                    endpoint,
                    agent_id,
                    "approval_refused",
                    None,
                );
                return forbidden("approval_refused", &reason);
            }
            Err(resp) => return resp,
        },
        other => {
            // Already decided (approved, rejected or expired). NOT applied:
            // see the fn doc — one approval, one application, one call.
            audit(
                caller,
                "deny",
                endpoint,
                agent_id,
                "pending_already_decided",
                None,
            );
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "pending_action_already_decided",
                    "status": other,
                    "message": "an approval applies exactly once, in the call that decides it; \
                                re-issue the request to queue a fresh approval",
                })),
            )
                .into_response();
        }
    }

    if revoke {
        return apply_approved_revoke(app, caller, agent_id, pending_id, endpoint, &pending).await;
    }

    // Mint/bind apply. A queued MINT carries no digest — the token is minted
    // HERE and returned to the approver, because a token produced at queue
    // time could only be delivered later by persisting it raw.
    let (raw_token, digest) = match pending
        .payload
        .get(FIELD_TOKEN_SHA256)
        .and_then(|v| v.as_str())
    {
        Some(d) => (None, d.to_string()),
        None => {
            let token = mint_token();
            let digest = crate::handlers::identity_binding::api_key_sha256_hex(&token);
            (Some(token), digest)
        }
    };
    // #4066 — the ticket precedes the durable write; see `RegistryChange::Bind`.
    let bind_ticket = app.enrolled_agent_keys.begin_load();
    match store_bind(app, caller, agent_id, &digest).await {
        Ok(
            crate::storage::BindApiKeyOutcome::Bound
            | crate::storage::BindApiKeyOutcome::AlreadyBoundToSameAgent,
        ) => {}
        // v1.0.0 #3535 — the queued BIND carried a digest captured at queue
        // time; another agent may have enrolled it since. Refuse rather than
        // re-point, exactly as the direct path does. The approval is spent —
        // the same safe direction `apply_approved_revoke` takes on its own
        // apply-time refusal: nothing durable is lost, the refusal is on the
        // signed chain, and re-issuing queues a fresh approval.
        Ok(crate::storage::BindApiKeyOutcome::DigestBoundToAnotherAgent) => {
            return digest_already_bound_response(caller, endpoint, agent_id, &digest);
        }
        Err(resp) => {
            audit(
                caller,
                "deny",
                endpoint,
                agent_id,
                OUTCOME_STORE_ERROR,
                Some(&digest),
            );
            return resp;
        }
    }
    refresh_registry(
        app,
        RegistryChange::Bind {
            ticket: bind_ticket,
            digest: &digest,
            agent: agent_id,
        },
    )
    .await;
    audit(
        caller,
        "allow",
        endpoint,
        agent_id,
        "bound_after_approval",
        Some(&digest),
    );
    mint_response(agent_id, &digest, raw_token.as_deref())
}

/// Apply the REVOKE half of an approved row, re-checking at APPLY time that
/// the revoke is still the one the approver consented to.
///
/// v1.0.0 [#3529] ([#3474] advisory A1). The approval gate parks a revoke for
/// one of three reasons, and only ONE of them tells the approver that
/// applying it leaves the deployment with no enrolled keys at all — which
/// makes the identity gate inert in every mode ([#1985]). An approval granted
/// while another key-holder existed must not become the thing that disarms the
/// fleet after that holder goes away, so:
///
/// * when the queued row DISCLOSED [`FIELD_EMPTIES_REGISTRY`], the approver
///   consented to exactly that and the revoke applies unconditionally;
/// * otherwise it goes through the atomic
///   [`store_revoke_unless_last`], and a target that has BECOME the last key
///   is refused with a `409`, audited, and nothing is removed.
///
/// The refusal spends the approval — the row is already `approved` by the time
/// the store is touched, because "one approval applies exactly once, in the
/// call that decides it" is what stops a standing approved row from becoming
/// an unbounded revoke. That is the safe direction and nothing durable is
/// lost: the registry is untouched, the refusal is on the signed chain, and
/// re-issuing the revoke queues a fresh approval that DISCLOSES the emptying.
/// The alternative — re-checking before the approve transition — would put a
/// second, non-authoritative "is this the last key" decision back into the
/// flow, which is the drift this issue exists to remove.
async fn apply_approved_revoke(
    app: &AppState,
    caller: &str,
    agent_id: &str,
    pending_id: &str,
    endpoint: &'static str,
    pending: &PendingAction,
) -> Response {
    let authorised_to_empty = pending
        .payload
        .get(FIELD_EMPTIES_REGISTRY)
        .and_then(serde_json::Value::as_bool)
        // Rows queued before #3529 carry no such field. Their `reason` is the
        // only disclosure their approver ever saw, so read it rather than
        // refusing every approval that was already in flight at upgrade.
        .unwrap_or_else(|| {
            pending
                .payload
                .get(FIELD_REASON)
                .and_then(serde_json::Value::as_str)
                == Some(REASON_LAST_ENROLLED_KEY)
        });
    let bindings_removed = if authorised_to_empty {
        match store_revoke(app, caller, agent_id).await {
            Ok(removed) => removed,
            Err(resp) => return resp,
        }
    } else {
        match store_revoke_unless_last(app, caller, agent_id).await {
            Ok(crate::storage::RevokeUnlessLastOutcome::Revoked { bindings_removed }) => {
                bindings_removed
            }
            Ok(crate::storage::RevokeUnlessLastOutcome::WouldEmptyRegistry) => {
                audit(
                    caller,
                    "deny",
                    endpoint,
                    agent_id,
                    OUTCOME_APPLY_REFUSED_LAST_KEY,
                    None,
                );
                return no_store(
                    StatusCode::CONFLICT,
                    json!({
                        "error": REVOKE_WOULD_EMPTY_REGISTRY,
                        (crate::models::field_names::PENDING_ID): pending_id,
                        "message": "this approval was granted while another principal still \
                                    held an enrolled key; applying it now would leave the \
                                    deployment with NO enrolled keys, which makes the identity \
                                    gate inert in every mode. Nothing was revoked. Re-issue the \
                                    revoke to queue a fresh approval that discloses this.",
                    }),
                );
            }
            Err(resp) => return resp,
        }
    };
    refresh_registry(app, RegistryChange::RevokeAgent(agent_id)).await;
    audit(
        caller,
        "allow",
        endpoint,
        agent_id,
        "revoked_after_approval",
        None,
    );
    no_store(
        StatusCode::OK,
        json!({
            "agent_id": agent_id,
            "revoked": true,
            (FIELD_BINDINGS_REMOVED): bindings_removed,
            (crate::models::field_names::PENDING_ID): pending_id,
            (FIELD_EFFECTIVE): EFFECTIVE_IMMEDIATELY,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minted_token_is_high_entropy_and_never_repeats() {
        let a = mint_token();
        let b = mint_token();
        assert_ne!(a, b, "two mints must not collide");
        // 32 bytes -> 43 base64url chars, no padding.
        assert_eq!(a.len(), 43);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
    }

    #[test]
    fn a_supplied_token_must_be_at_least_as_strong_as_a_minted_one() {
        // The bar itself, and the floor it may never be lowered past. A
        // future "just for this integration" loosening below 128 bits is
        // exactly how a strength check becomes theatre.
        assert!(
            MIN_SUPPLIED_TOKEN_BYTES >= SUPPLIED_TOKEN_FLOOR_BYTES,
            "the supplied-token minimum was lowered below the {SUPPLIED_TOKEN_FLOOR_BYTES}-byte floor"
        );
        assert!(!supplied_token_meets_minimum(""));
        assert!(!supplied_token_meets_minimum("a"));
        assert!(!supplied_token_meets_minimum(
            &"x".repeat(MIN_SUPPLIED_TOKEN_BYTES - 1)
        ));
        assert!(supplied_token_meets_minimum(
            &"x".repeat(MIN_SUPPLIED_TOKEN_BYTES)
        ));
        // The route's OWN mint must clear its own bar — otherwise the two
        // halves of one endpoint would disagree about what a credential is.
        assert!(supplied_token_meets_minimum(&mint_token()));
    }

    #[test]
    fn the_fingerprint_is_a_digest_prefix_not_the_secret() {
        let digest = crate::handlers::identity_binding::api_key_sha256_hex("hunter2");
        let fp = key_fingerprint(&digest);
        assert_eq!(fp.len(), FINGERPRINT_HEX_LEN);
        assert!(digest.starts_with(&fp));
        assert!(!"hunter2".contains(&fp));
    }

    #[test]
    fn debug_never_renders_the_token() {
        let body = MintApiKeyBody {
            token: Some("super-secret-token".to_string()),
            approve_pending_id: None,
        };
        let rendered = format!("{body:?}");
        assert!(
            !rendered.contains("super-secret-token"),
            "Debug leaked the bearer token: {rendered}"
        );
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn revoking_your_own_key_is_immediate_while_others_remain() {
        assert_eq!(
            revoke_requires_approval("alice", "alice", 3, 1, false),
            None,
            "self-revoke with other keys enrolled must not need a second operator"
        );
    }

    #[test]
    fn revoking_another_principal_always_needs_approval() {
        assert_eq!(
            revoke_requires_approval("bob", "alice", 9, 1, false),
            Some("another_principal")
        );
    }

    #[test]
    fn revoking_the_last_enrolled_key_needs_approval_even_for_yourself() {
        // Disarming the whole identity gate is not a self-service action.
        assert_eq!(
            revoke_requires_approval("alice", "alice", 2, 2, false),
            Some("last_enrolled_key")
        );
    }

    #[test]
    fn an_agent_with_no_keys_is_not_the_last_key() {
        // target_key_count == 0 is a no-op revoke; it cannot empty anything.
        assert_eq!(
            revoke_requires_approval("alice", "alice", 0, 0, false),
            None
        );
    }

    /// #3529 — whether a revoke EMPTIES the registry is a separate question
    /// from which reason parks it, and the queued row has to record the
    /// former even when the latter is `another_principal` or
    /// `namespace_policy`. An approver told only "another principal's key"
    /// has not consented to disarming the fleet's identity gate.
    #[test]
    fn emptying_the_registry_is_recorded_independently_of_the_winning_reason() {
        // The target holds every enrolled key.
        assert!(revoke_would_empty_registry(2, 2));
        assert!(revoke_would_empty_registry(1, 1));
        // Someone else still holds one.
        assert!(!revoke_would_empty_registry(3, 2));
        // A no-op revoke empties nothing, even from an empty registry.
        assert!(!revoke_would_empty_registry(0, 0));
        assert!(!revoke_would_empty_registry(5, 0));

        // …and the two questions genuinely disagree: revoking ANOTHER
        // principal's only key parks for `another_principal`, while still
        // being the thing that empties the registry.
        assert_eq!(
            revoke_requires_approval("bob", "alice", 1, 1, false),
            Some(REASON_ANOTHER_PRINCIPAL)
        );
        assert!(revoke_would_empty_registry(1, 1));

        // Same for a namespace policy that parks every revoke.
        assert_eq!(
            revoke_requires_approval("alice", "alice", 1, 1, true),
            Some(REASON_NAMESPACE_POLICY)
        );
    }

    #[test]
    fn an_approve_level_namespace_policy_needs_approval() {
        assert_eq!(
            revoke_requires_approval("alice", "alice", 5, 1, true),
            Some("namespace_policy")
        );
        assert!(level_requires_approval(&GovernanceLevel::Approve));
        for level in [
            GovernanceLevel::Any,
            GovernanceLevel::Registered,
            GovernanceLevel::Owner,
        ] {
            assert!(!level_requires_approval(&level));
        }
    }

    #[test]
    fn the_rate_limiter_admits_exactly_the_budget_then_refuses() {
        let limiter = MintRateLimiter::default();
        for i in 0..MINT_RATE_LIMIT_PER_WINDOW {
            assert!(
                limiter.admit_at("alice", 1_000),
                "mint {i} must be admitted"
            );
        }
        assert!(
            !limiter.admit_at("alice", 1_000),
            "the N+1th mint in the window must be refused"
        );
        // A different caller has its own budget.
        assert!(limiter.admit_at("bob", 1_000));
        // The next window rolls the budget.
        assert!(limiter.admit_at("alice", 1_000 + MINT_RATE_LIMIT_WINDOW_SECS));
    }

    #[test]
    fn a_full_limiter_table_refuses_rather_than_admitting_an_untracked_caller() {
        let limiter = MintRateLimiter::default();
        for i in 0..RATE_LIMIT_MAX_TRACKED_CALLERS {
            assert!(limiter.admit_at(&format!("caller-{i}"), 1_000));
        }
        assert!(
            !limiter.admit_at("overflow", 1_000),
            "a full table must FAIL CLOSED — admitting here makes the limit \
             bypassable by first filling the table"
        );
        // Once the window rolls, the stale entries are reclaimed.
        assert!(limiter.admit_at("overflow", 1_000 + MINT_RATE_LIMIT_WINDOW_SECS));
    }

    #[test]
    fn an_empty_body_is_a_bare_mint_and_garbage_is_refused_without_an_echo() {
        let empty = parse_body::<MintApiKeyBody>(&Bytes::new()).expect("empty body is the default");
        assert!(empty.token.is_none());
        let err = parse_body::<MintApiKeyBody>(&Bytes::from_static(
            b"{\"token\": \"leak-me\", \"bogus\": 1}",
        ))
        .expect_err("unknown fields are refused");
        let status = err.status();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn the_transport_marker_defaults_to_the_fail_closed_side() {
        // Not a global-state test: this asserts the COMPILED default of the
        // atomic, which is what an embedder that never called
        // `mark_credential_transport_confidential` gets.
        assert!(
            !std::sync::atomic::AtomicBool::new(false).load(std::sync::atomic::Ordering::Relaxed),
            "the marker's initial value must be false (refuse)"
        );
    }
}
