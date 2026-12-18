// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Result, bail};

use crate::models::{VALID_AGENT_TYPES, VALID_SCOPES};

use super::{
    MAX_AGENT_ID_LEN, MAX_AGENT_PUBKEY_B64_LEN, MAX_TAG_LEN, MAX_TAGS_COUNT, is_clean_string,
};

/// Reserved internal agent identifiers (issue #977).
///
/// Each of these names is used as a `CallerContext` principal by an
/// internal admin/system path that constructs the context DIRECTLY via
/// [`crate::store::CallerContext::for_admin`] — bypassing
/// [`validate_agent_id`] by design. The downstream cross-tenant
/// ownership gates carve out these literal strings as the "internal
/// path is exempt" signal (e.g. `caller == "daemon"` in
/// `src/handlers/parity.rs::require_caller_owns_memory`,
/// `src/handlers/links.rs`, `src/handlers/kg.rs`,
/// `src/handlers/hook_subscribers.rs`, `src/mcp/tools/namespace.rs`).
///
/// Without this guard, a wire caller setting `X-Agent-Id: daemon` (or
/// any of the other reserved names) — or the same via the MCP-tool
/// `agent_id` input field, or the HTTP body `agent_id` field — would
/// reach `CallerContext.principal == "daemon"` and bypass every cross-
/// tenant ownership gate. The list below MUST stay in sync with the
/// production sites that construct `CallerContext::for_admin(...)` with
/// literal-string principals; adding a new internal sentinel requires
/// adding the matching reserved-name entry here.
///
/// Sites that legitimately use these as internal callers (each calls
/// `CallerContext::for_admin(...)` directly and never traverses this
/// validator):
///
/// - `"daemon"` → `src/handlers/admin.rs` (single `for_admin` site at
///   `register_agent`; this list previously cited three line numbers
///   that drifted — sites are now grep-able via
///   `sentinels::DAEMON_PRINCIPAL`)
/// - `"subscription-dispatch"` → `src/handlers/subscriptions.rs::dispatch_approval_requested`
/// - `"ai:http-internal"` → `src/handlers/{http,power,hook_subscribers}.rs`
/// - `"ai:migrate"` → `src/migrate.rs`
/// - `"federation-catchup"` → `src/federation/receive.rs`
/// - `"export-internal"` → `src/store/postgres.rs::export_*`
/// - `"governance-internal"` → `src/store/postgres.rs::governance_*`
/// - `"embedding-backfill"` → `src/daemon_runtime.rs` serve-boot
///   embedding-backfill sweep (#1579 A4)
/// - `"wake-hub-producer"` → `src/wake_sink/*` (#3469): the identity a
///   SUBSTRATE-originated wake frame is stamped with on the wake-hub
///   plane. Reserved so a wire caller cannot register the name and
///   forge a substrate-originated wake.
/// - `"a2a-hub"` and its `/...` scoped forms → the hub delegation's
///   authority domain (#3578), never a wire caller principal.
/// - `"ai:curator"` → the background passes' writer id (#8443): rows a pass
///   formed are substrate content, so a wire caller must not claim it.
/// - `"system"` → `src/handlers/hook_subscribers.rs` (stamped on
///   legacy-rewrite rows; also matched as the unowned-marker sentinel
///   in cross-tenant gates, so wire spoofing it would let the caller
///   silently claim ownership of legacy-unowned rows).
pub const RESERVED_AGENT_IDS: &[&str] = &[
    crate::identity::sentinels::DAEMON_PRINCIPAL,
    crate::identity::sentinels::SYSTEM_PRINCIPAL,
    crate::identity::sentinels::FEDERATION_CATCHUP,
    crate::identity::sentinels::SUBSCRIPTION_DISPATCH,
    crate::identity::sentinels::AI_HTTP_INTERNAL,
    crate::identity::sentinels::AI_MIGRATE,
    crate::identity::sentinels::EXPORT_INTERNAL,
    crate::identity::sentinels::GOVERNANCE_INTERNAL,
    crate::identity::sentinels::EMBEDDING_BACKFILL,
    crate::identity::sentinels::WAKE_HUB_PRODUCER,
    // #8443 (sec S1): the writer id every background pass (curator,
    // compaction, reflection, persona, autonomy) writes under. A wire caller
    // that could claim it would have its rows read as the substrate's own
    // (owner content) by those passes.
    crate::identity::sentinels::AI_CURATOR,
    crate::identity::hub_delegation::A2A_HUB_SCOPE,
    // #8443 (sec M4): the content-principal words `owner` / `unknown` /
    // `mixed` are NOT reserved agent ids. An agent named `owner` stays a valid
    // writer; the grounding seam (`ContentPrincipal::from_agent_id_or_unknown`)
    // records such an author as `unknown`, never as the role it spells.
];

/// Shape-only validation for an agent identifier — the pre-#977
/// behaviour, separated so internal callers that legitimately need to
/// load/generate keypairs with reserved-sentinel labels (e.g. the
/// daemon's own self-signing keypair under
/// [`crate::identity::keypair::DAEMON_KEYPAIR_LABEL`]) can opt into
/// the looser check.
///
/// Allowed characters: alphanumeric plus `_`, `-`, `:`, `@`, `.`, `/`.
/// Length: 1..=128 bytes. Rejects whitespace, null bytes, control
/// chars, and shell metacharacters.
///
/// New callers SHOULD prefer [`validate_agent_id`] (the wire-side
/// function that ALSO rejects [`RESERVED_AGENT_IDS`]). Use this
/// shape-only entry point ONLY for internal paths that operate on
/// hardcoded-literal sentinels (the daemon's keypair load + the
/// internal admin `CallerContext::for_admin(...)` construction sites);
/// every wire entry point (HTTP `X-Agent-Id` header, HTTP body
/// `agent_id`, MCP-tool `agent_id` input, CLI `--as-agent`) MUST go
/// through [`validate_agent_id`] instead.
pub fn validate_agent_id_shape(agent_id: &str) -> Result<()> {
    if agent_id.is_empty() {
        bail!("agent_id cannot be empty");
    }
    if agent_id.len() > MAX_AGENT_ID_LEN {
        bail!("agent_id exceeds max length of {MAX_AGENT_ID_LEN} bytes");
    }
    for c in agent_id.chars() {
        if !is_agent_id_char(c) {
            bail!("agent_id contains invalid character '{c}' (allowed: alphanumeric, _-:@./)");
        }
    }
    // #1251 (security-medium, 2026-05-25) — block path-traversal
    // sequences in identity strings that downstream callers consume as
    // filename fragments (e.g. `<keydir>/<agent_id>.pub` in
    // `crate::identity::keypair::load`). The pre-#1251 shape check
    // permitted `.` and `/` separately, so an `observed_by` (or any
    // wire-supplied agent_id) of `../../../etc/secret` resolved to a
    // path OUTSIDE the keydir; a federated peer that could place a
    // 32-byte valid Ed25519 pubkey anywhere on the receiver host could
    // forge a `signed` attest-level. The reject mirrors the same
    // discipline `validate_id` already enforces for memory IDs
    // (`src/validate.rs::validate_id`, #1051).
    //
    // SPIFFE URIs (`spiffe://example.org/ns/prod`) are explicitly
    // preserved: they contain a `//` (empty segment) after the scheme,
    // but no `..`. The `..` ban is the load-bearing protection — empty
    // segments are tolerated because `Path::join("<keydir>", "spiffe:")`
    // and `Path::join(..., "")` both stay inside the keydir. The
    // leading-`/` ban prevents `agent_id = "/etc/passwd"` from making
    // `PathBuf::join` abandon the keydir entirely.
    if agent_id.contains("..") {
        bail!("agent_id may not contain '..' (path-traversal guard)");
    }
    if agent_id.starts_with('/') {
        bail!("agent_id may not start with '/' (path-traversal guard)");
    }
    Ok(())
}

/// The one agent-id alphabet: ASCII alphanumeric plus `_-:@./`.
///
/// Single source of truth for [`validate_agent_id_shape`] and for the K9
/// agent-pattern matcher (`crate::governance::agent_match`, #8760), which
/// classifies a rule's `agent_pattern` against this alphabet plus `*`.
#[must_use]
pub(crate) const fn is_agent_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '@' | '.' | '/')
}

/// Validate an agent identifier (NHI-hardened) for wire-side use.
///
/// Calls [`validate_agent_id_shape`] for the shape check, then rejects
/// the [`RESERVED_AGENT_IDS`] reserved-name set (issue #977), including
/// `a2a-hub/...` scoped forms (#3578), so wire
/// callers cannot spoof an internal `CallerContext` principal. Internal
/// callers constructing `CallerContext::for_admin` directly do not
/// traverse this validator and remain unaffected; internal keypair
/// load/generate uses [`validate_agent_id_shape`] (shape-only) so the
/// daemon's `"daemon"`-labelled self-signing keypair still loads.
///
/// This is the function every WIRE entry point MUST call:
/// - HTTP `X-Agent-Id` header / body `agent_id` field
///   ([`crate::identity::resolve_http_agent_id`])
/// - MCP-tool `agent_id` input (validated at each tool's entry point)
/// - HTTP admin endpoints
/// - CLI `--as-agent` / `identity generate`
pub fn validate_agent_id(agent_id: &str) -> Result<()> {
    validate_agent_id_shape(agent_id)?;
    // #977 — block wire callers from spoofing the internal sentinels
    // that downstream gates carve out as the "internal path is exempt"
    // signal. Internal `CallerContext::for_admin(...)` constructions +
    // the daemon's own keypair load (via `validate_agent_id_shape`)
    // skip this reserved-name reject by design.
    let hub_scoped_form = agent_id
        .strip_prefix(crate::identity::hub_delegation::A2A_HUB_SCOPE)
        .is_some_and(|suffix| suffix.starts_with('/'));
    if RESERVED_AGENT_IDS.contains(&agent_id) || hub_scoped_form {
        bail!(
            "agent_id '{agent_id}' is reserved for internal use and cannot be supplied by wire \
             callers"
        );
    }
    Ok(())
}

/// The ONE writer-id check for a reflection, shared by the sqlite and postgres
/// reflect paths (issue #8443, code C-1). The substrate curator writes its
/// reflections under the reserved [`crate::identity::sentinels::AI_CURATOR`]
/// id, so an `internal` write (an admin / substrate context: sqlite's
/// unscoped `caller == None`, postgres' `ctx.bypass_visibility`) naming
/// exactly that id is shape-checked only. Every other write, and every
/// non-internal write naming it, runs the full wire [`validate_agent_id`]
/// and is refused (fail closed).
///
/// # Errors
///
/// Returns the [`validate_agent_id`] error (or the shape error) unchanged.
pub fn validate_reflect_writer(agent_id: &str, internal: bool) -> Result<()> {
    if internal && agent_id == crate::identity::sentinels::AI_CURATOR {
        validate_agent_id_shape(agent_id)
    } else {
        validate_agent_id(agent_id)
    }
}

/// Fixed refusal text for an invalid notify recipient (#4338). It never
/// carries the offending value: a recipient id is wire input, so echoing it
/// would reflect arbitrary bytes into logs and responses.
pub const NOTIFY_TARGET_REFUSAL: &str =
    "target_agent_id is not a valid agent id (1-128 bytes of alphanumeric or _-:@./, not reserved)";

/// Typed refusal for a notify recipient that fails [`validate_agent_id`].
/// Its `Display` is the fixed [`NOTIFY_TARGET_REFUSAL`] text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidNotifyTarget;

impl std::fmt::Display for InvalidNotifyTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(NOTIFY_TARGET_REFUSAL)
    }
}

impl std::error::Error for InvalidNotifyTarget {}

/// The ONE validator for a notify `target_agent_id`, shared by every notify
/// funnel on both backends (MCP, HTTP, sqlite and postgres `MemoryStore::notify`)
/// so a recipient the sqlite path refuses is refused identically on postgres
/// (#4338). Fails closed and must run BEFORE any quota charge or write.
///
/// # Errors
///
/// [`InvalidNotifyTarget`] when `target` is empty, longer than the agent-id
/// bound, outside the agent-id charset, or a reserved internal id. The error
/// never contains `target`.
pub fn validate_notify_target(target: &str) -> std::result::Result<(), InvalidNotifyTarget> {
    validate_agent_id(target).map_err(|_| InvalidNotifyTarget)
}

/// Validate a wire-supplied base64-encoded Ed25519 agent public key
/// (#626 Layer-3, Task 1.3).
///
/// This is the WIRE entry-point guard for the `agent_pubkey` field on
/// agent-registration and key-rotation requests. It bounds the input
/// length (DoS guard on the base64 decode) and then confirms the value
/// decodes to a well-formed 32-byte Ed25519 public key — i.e. a valid
/// Edwards-curve point — by delegating to
/// [`crate::identity::keypair::decode_public_base64`] (which accepts
/// URL-safe-no-pad **or** standard-padded base64, the two flavors an
/// operator might paste).
///
/// Validating here means a malformed key is rejected at the boundary —
/// before it is bound into registration metadata where the attestation
/// gate would later load it and fail opaquely on every signed write.
///
/// # Errors
///
/// - empty input
/// - input longer than [`MAX_AGENT_PUBKEY_B64_LEN`]
/// - input that does not decode to a 32-byte valid Ed25519 public key
pub fn validate_agent_pubkey_b64(pubkey_b64: &str) -> Result<()> {
    let trimmed = pubkey_b64.trim();
    if trimmed.is_empty() {
        bail!("agent_pubkey cannot be empty");
    }
    if pubkey_b64.len() > MAX_AGENT_PUBKEY_B64_LEN {
        bail!("agent_pubkey exceeds max length of {MAX_AGENT_PUBKEY_B64_LEN} bytes");
    }
    // Delegate the decode + curve-point check to the single audited
    // decoder so the wire validator and `identity import` agree on what
    // "a valid pubkey" means. Map the error to a stable wire message.
    crate::identity::keypair::decode_public_base64(trimmed)
        .map_err(|e| anyhow::anyhow!("agent_pubkey is not a valid Ed25519 public key: {e:#}"))?;
    Ok(())
}

/// Validate a visibility scope against the closed `VALID_SCOPES` set
/// (Task 1.5). Enforced on write paths that accept an explicit `scope`
/// parameter. Memories with no `scope` metadata are treated as `private`
/// by the query layer without needing explicit validation here.
pub fn validate_scope(scope: &str) -> Result<()> {
    if scope.is_empty() {
        bail!("scope cannot be empty");
    }
    if !VALID_SCOPES.contains(&scope) {
        bail!(
            "invalid scope '{}' — must be one of: {}",
            scope,
            VALID_SCOPES.join(", ")
        );
    }
    Ok(())
}

/// #2633 — validate an INLINE `metadata.scope` on a CALLER-ORIGIN write.
///
/// [`validate_scope`] only ever guarded the surfaces that take an explicit
/// top-level `scope` PARAMETER (`handlers::create`, `mcp::tools::store`,
/// `cli::store`). A caller who instead wrote the key straight into
/// `metadata` bypassed it entirely — and pre-#2633 an unrecognised token
/// made the row world-readable on every non-SQL read path
/// (`crate::visibility::is_visible_to_caller`), so a one-character typo was
/// a disclosure. The read path now degrades an unrecognised token to the
/// owner-keyed default; this refuses it at INGRESS so the writer finds out
/// at write time instead of silently getting a row nobody else can see.
///
/// **Accepted set** = [`VALID_SCOPES`] ∪ [`crate::visibility::LEGACY_BROAD_SCOPES`].
/// The legacy token must be accepted here because the substrate ITSELF
/// stamps `scope: "shared"` on the `_standard:<ns>` governance-policy
/// placeholder rows (`crate::handlers::hook_subscribers` first-write +
/// ownership-restamp; `crate::mcp::tools::namespace` set-standard restamp),
/// and some of those writes route through a caller-origin funnel.
///
/// **Deliberately NOT wired into [`validate_metadata`] / [`validate_memory`].**
/// Those two are on the federation-receive, import, reflect and consolidate
/// funnels, where a REFUSAL diverges replicas — the #1821 secret-screen
/// lesson (caller-origin refuses; federation/recovery degrades). An inbound
/// peer row with a typo'd scope is stored verbatim and simply reads as
/// private locally: DEGRADE, never diverge.
///
/// A non-string `scope` value is left alone: it cannot be a valid token, it
/// parses to `None` on every read path (owner-keyed private, fail-closed),
/// and refusing it would reject legitimately-shaped metadata whose `scope`
/// key means something else to the caller.
///
/// # Errors
///
/// Returns an error naming the offending token and the valid set.
pub fn validate_metadata_scope(metadata: &serde_json::Value) -> Result<()> {
    let Some(scope) = metadata
        .get(crate::META_KEY_SCOPE)
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(());
    };
    if VALID_SCOPES.contains(&scope) || crate::visibility::is_legacy_broad_scope(scope) {
        return Ok(());
    }
    bail!(
        "invalid metadata.scope '{}' — must be one of: {}",
        scope,
        VALID_SCOPES.join(", ")
    );
}

/// Validate a [`GovernancePolicy`] (Task 1.8). Closed-set tag checks are
/// already handled by serde on deserialization; this adds semantic bounds:
/// consensus quorum must be ≥ 1, Agent references must pass
/// `validate_agent_id`, and the policy as a whole must not use
/// `GovernanceLevel::Approve` without a meaningful approver.
pub fn validate_governance_policy(policy: &crate::models::GovernancePolicy) -> Result<()> {
    use crate::models::{ApproverType, GovernanceLevel};
    // #880 — `policy.core.approver` lives on the `core` sub-struct after
    // the GovernancePolicy decomposition (PR-3). Same for `write`,
    // `promote`, `delete`. Wire format is unchanged via
    // `#[serde(flatten)]`; only Rust call sites move.
    match &policy.core.approver {
        ApproverType::Human => {}
        ApproverType::Agent(id) => {
            validate_agent_id(id)?;
        }
        ApproverType::Consensus(n) => {
            if *n == 0 {
                bail!("governance.approver.consensus quorum must be >= 1");
            }
        }
    }
    // `Approve` level is meaningless without a configured approver. The
    // `Human` default is always valid, but a `Consensus(0)` or bad-id agent
    // would have been caught above.
    let uses_approve = matches!(policy.core.write, GovernanceLevel::Approve)
        || matches!(policy.core.promote, GovernanceLevel::Approve)
        || matches!(policy.core.delete, GovernanceLevel::Approve);
    if uses_approve
        && let ApproverType::Consensus(n) = &policy.core.approver
        && *n == 0
    {
        bail!("governance uses 'approve' level but approver consensus is 0");
    }
    Ok(())
}

/// Maximum length for an `agent_type` string.
const MAX_AGENT_TYPE_LEN: usize = 64;

/// Validate an agent type. Accepts any value matching one of these forms
/// (red-team #235 — the original closed whitelist blocked future agents):
///
/// - **Anything in [`VALID_AGENT_TYPES`]** — the curated short-list including
///   `human`, `system`, and known AI model identifiers
/// - **Any `ai:<name>` form** — `^ai:[A-Za-z0-9_.-]{1,60}$`. Lets operators
///   register `ai:claude-opus-4.8`, `ai:gpt-5`, `ai:gemini-2.5`, etc. without
///   waiting for a code release
///
/// Strict format guard: alphanumeric + `_-:.` only, max 64 bytes total.
/// This keeps the value safe for SQL storage, JSON serialization, and
/// shell display while removing the closed-list hard stop.
pub fn validate_agent_type(agent_type: &str) -> Result<()> {
    if agent_type.is_empty() {
        bail!("agent_type cannot be empty");
    }
    if agent_type.len() > MAX_AGENT_TYPE_LEN {
        bail!("agent_type exceeds max length of {MAX_AGENT_TYPE_LEN} bytes");
    }
    // Curated set always wins.
    if VALID_AGENT_TYPES.contains(&agent_type) {
        return Ok(());
    }
    // Open `ai:<name>` namespace for forward compatibility with future models.
    if let Some(name) = agent_type.strip_prefix("ai:") {
        if name.is_empty() {
            bail!("agent_type 'ai:' must include a name (e.g. 'ai:claude-opus-4.7')");
        }
        if name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Ok(());
        }
        bail!(
            "agent_type '{agent_type}' contains invalid characters in the ai: name \
             part (allowed: alphanumeric, _-.)"
        );
    }
    let valid = VALID_AGENT_TYPES.join(", ");
    bail!("invalid agent_type '{agent_type}' — must be one of: {valid} (or any ai:<name> form)");
}

/// Validate a list of capability strings. Shares `validate_tags` rules
/// (non-empty, <=128 bytes each, clean chars, <=50 entries).
pub fn validate_capabilities(caps: &[String]) -> Result<()> {
    validate_tags(caps)
}

pub fn validate_tags(tags: &[String]) -> Result<()> {
    validate_tags_bounded(tags, MAX_TAGS_COUNT)
}

/// [`validate_tags`] against an explicit count cap — the authored-input cap
/// for requests, [`MAX_REPLICATED_TAGS`] for a full replicated row (#4032).
pub(super) fn validate_tags_bounded(tags: &[String], max_count: usize) -> Result<()> {
    if tags.len() > max_count {
        bail!("too many tags (max {max_count})");
    }
    for tag in tags {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            bail!("tags cannot contain empty strings");
        }
        if trimmed.len() > MAX_TAG_LEN {
            let preview: String = trimmed.chars().take(20).collect();
            bail!("tag '{preview}...' exceeds max length of {MAX_TAG_LEN} bytes");
        }
        if !is_clean_string(trimmed) {
            bail!("tag contains invalid characters");
        }
        // v0.8.1 #1844 (CWE-312 / gap G29 OPTION C) — per-tag caller-origin
        // credential screen, exactly mirroring `validate_content`. Tags are
        // stored cleartext + FTS-indexed + federated + forensic-exported.
        // Refuses ONLY under refuse mode; redact/off return Ok (masked at the
        // storage funnel). Free text — same disposition as title/content.
        crate::secret_screen::screen_for_caller(trimmed).map_err(|r| anyhow::anyhow!("{r}"))?;
    }
    Ok(())
}

/// Fixed refusal text for an invalid signal recipient (#4408). It never
/// carries the offending value: a recipient id is wire input, so echoing it
/// would reflect arbitrary bytes into logs, audit records and responses.
pub const SIGNAL_RECIPIENT_REFUSAL: &str =
    "to_agent is not a valid agent id (1-128 bytes of alphanumeric or _-:@./, not reserved)";

/// Typed refusal for a signal recipient that fails [`validate_agent_id`].
/// Its `Display` is the fixed [`SIGNAL_RECIPIENT_REFUSAL`] text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidSignalRecipient;

impl std::fmt::Display for InvalidSignalRecipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(SIGNAL_RECIPIENT_REFUSAL)
    }
}

impl std::error::Error for InvalidSignalRecipient {}

/// The ONE validator for a signal `to_agent`, shared by every `signal_send`
/// funnel on both backends (MCP, HTTP, sqlite and postgres
/// `MemoryStore::signal_send`) (#4408). An absent recipient (`None`) is a
/// namespace broadcast and passes; a PRESENT recipient (including the empty
/// or blank string) must satisfy the agent-id registration contract. Fails
/// closed and must run BEFORE any quota charge, signature, write or audit.
///
/// # Errors
///
/// [`InvalidSignalRecipient`] when a present `to_agent` is empty, blank,
/// longer than the agent-id bound, outside the agent-id charset, or a
/// reserved internal id. The error never contains the value.
pub fn validate_signal_recipient(
    to_agent: Option<&str>,
) -> std::result::Result<(), InvalidSignalRecipient> {
    match to_agent {
        None => Ok(()),
        // ERRORS-15 exception: the underlying error is dropped on purpose because
        // `validate_agent_id`'s messages (e.g. the reserved-id one) contain the value.
        Some(id) => validate_agent_id(id).map_err(|_| InvalidSignalRecipient),
    }
}
