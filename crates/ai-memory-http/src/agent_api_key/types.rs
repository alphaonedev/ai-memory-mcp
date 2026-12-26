// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

//! [#1985]: https://github.com/alphaonedev/ai-memory-mcp/issues/1985
//! [#2032]: https://github.com/alphaonedev/ai-memory-mcp/issues/2032
//! [#2044]: https://github.com/alphaonedev/ai-memory-mcp/issues/2044
//! [#3418]: https://github.com/alphaonedev/ai-memory-mcp/issues/3418
//! [#3474]: https://github.com/alphaonedev/ai-memory-mcp/issues/3474
//! [#3529]: https://github.com/alphaonedev/ai-memory-mcp/issues/3529
//! [#3530]: https://github.com/alphaonedev/ai-memory-mcp/issues/3530
//! [#3535]: https://github.com/alphaonedev/ai-memory-mcp/issues/3535

use axum::Json;
use axum::body::Bytes;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::models::GovernanceLevel;

// ---------------------------------------------------------------------------
// SSOT constants
// ---------------------------------------------------------------------------

/// `require_admin` endpoint tag + audit action for the mint/bind surface.
pub const MINT_ENDPOINT: &str = "agent_api_key_mint";

/// `require_admin` endpoint tag + audit action for the revoke surface.
pub const REVOKE_ENDPOINT: &str = "agent_api_key_revoke";

/// #8535 — mint's refusal vocabulary for the shared verified-principal gate.
pub(super) const MINT_PRINCIPAL_GATE: crate::handlers::admin_role::PrincipalGate =
    crate::handlers::admin_role::PrincipalGate {
        action: MINT_ENDPOINT,
        issue_label: "#8535",
        required_msg: "minting an api key requires a key-authenticated admin (enrolled per-agent api key)",
    };

/// #8535 — revoke's refusal vocabulary for the shared verified-principal gate.
pub(super) const REVOKE_PRINCIPAL_GATE: crate::handlers::admin_role::PrincipalGate =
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
pub(super) const OUTCOME_TOKEN_TOO_SHORT: &str = "supplied_token_too_short";

/// Audit outcome: the mint/bind was refused because the target agent is not
/// on the `_agents` roster ([#3535] advisory 1).
pub(super) const OUTCOME_TARGET_NOT_REGISTERED: &str = "target_agent_not_registered";

/// Audit outcome: the supplied token's digest is already bound to a DIFFERENT
/// agent, so the bind was refused and NOTHING was re-pointed ([#3535]
/// advisory 3).
pub(super) const OUTCOME_TOKEN_ALREADY_BOUND: &str = "supplied_token_bound_to_another_agent";

/// Audit outcome: the pre-check said "not the last key", the ATOMIC store
/// re-check disagreed, and the revoke was parked instead of applied.
pub(super) const OUTCOME_REVOKE_REQUEUED_LAST_KEY: &str = "revoke_requeued_last_enrolled_key";

/// Audit outcome: an APPROVED revoke was refused at apply time because the
/// target had become the last enrolled key since the approval was granted.
pub(super) const OUTCOME_APPLY_REFUSED_LAST_KEY: &str = "apply_refused_last_enrolled_key";

/// Audit outcome token for a durable-store failure on either verb.
pub(super) const OUTCOME_STORE_ERROR: &str = "store_error";

/// What [`MintApiKeyBody`]'s `Debug` prints in place of the token.
pub(super) const REDACTED: &str = "<redacted>";

/// Entropy of a server-minted token, in bytes, before base64url encoding.
/// 256 bits: the token IS the credential, and it is compared by digest, so
/// there is no reason to mint anything guessable.
pub(super) const MINTED_TOKEN_BYTES: usize = 32;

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
pub(super) static CREDENTIAL_TRANSPORT_CONFIDENTIAL: std::sync::atomic::AtomicBool =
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
pub(super) static MINT_LIMITER: std::sync::LazyLock<MintRateLimiter> =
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
pub(super) fn parse_body<T: serde::de::DeserializeOwned + Default>(
    bytes: &Bytes,
) -> Result<T, Response> {
    if bytes.is_empty() {
        return Ok(T::default());
    }
    Json::<T>::from_bytes(bytes).map(|Json(v)| v).map_err(|_| {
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
pub(super) fn mint_token() -> String {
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
pub(super) fn audit(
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
pub(super) fn forbidden(error: &str, message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": error, "message": message})),
    )
        .into_response()
}

/// A response that must never be cached, stored or revalidated from a proxy.
pub(super) fn no_store(status: StatusCode, body: serde_json::Value) -> Response {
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
