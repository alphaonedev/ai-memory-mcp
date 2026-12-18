// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_reflect` handler.

use crate::db;
use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::mcp::param_guard;
use crate::mcp::param_names;
use crate::models::field_names;
use crate::models::{GovernedAction, Tier};
use serde_json::{Value, json};
use std::path::Path;

/// The governed action name a reflect write reports on the wire (the
/// `action` field of a pending envelope, the `<action> denied by …` refusal).
const REFLECT_ACTION: &str = "reflect";
/// #3638 — the operator-log site name for a failed write-admission consult
/// (the `mcp_foreign_err` funnel names the site ONCE per file).
const REFLECT_ADMISSION_SITE: &str = "reflect_admission";

/// v0.7.0 recursive-learning Task 4/8 (issue #655) — handler for the
/// `memory_reflect` MCP tool.
///
/// Wraps [`db::reflect`] (the atomic substrate primitive) with MCP-shape
/// arg parsing, agent_id resolution, embedding generation (best effort),
/// and the post-write subscription dispatch. Returns the JSON envelope
/// `{id, reflection_depth, reflects_on, namespace}` documented in the
/// tool's input schema.
///
/// Errors are returned as plain strings (MCP convention). Substrate
/// errors are matched in arm-priority order so Task 5/8 can plug in the
/// `signed_events` audit emission against the `DepthExceeded` variant
/// without touching the happy-path code.

/// v0.7.0 #1338 — map a substrate-level [`db::ReflectError`] into the
/// stable wire-shaped error string the MCP handler returns.
///
/// Extracted from the inline `match db::reflect_with_hooks(...)` arm
/// inside [`handle_reflect`] so each branch is independently
/// reachable from unit tests — the `HookVeto` and `Database` variants
/// in particular cannot be triggered by an end-to-end `handle_reflect`
/// call today (no MCP-side `pre_reflect` hook is installed, and
/// `Database` requires a SQL fault the test harness can't easily
/// inject) but the wire-string discipline they enforce must still
/// stay pinned by the test suite.
///
/// #3638 confidentiality contract: policy and corpus diagnostics are for
/// operator logs only. Stable refusal prefixes remain public, but values
/// read through internal governance authority must never enter the wire text.
/// Validation describes caller input; source-not-found names a requested ID.
/// Hook and database failures can wrap private governance details, so they
/// receive fixed messages too. The typed error and its Display stay intact
/// for internal diagnostics and audit consumers.
pub(crate) fn map_reflect_error_to_wire_string(err: db::ReflectError) -> String {
    tracing::warn!(target: crate::storage::reflect::REFLECT_TRACE_TARGET, error = %err, "reflection refused");
    match err {
        db::ReflectError::Validation(m) => m,
        db::ReflectError::SourceNotFound(id) => format!("source memory not found: {id}"),
        db::ReflectError::DepthExceeded { .. } => {
            "REFLECTION_DEPTH_EXCEEDED: reflection depth limit exceeded".into()
        }
        db::ReflectError::HookVeto { .. } => "REFLECTION_HOOK_VETO: reflection refused".into(),
        db::ReflectError::DecorrelationRefused { .. } => {
            "REFLECTION_DECORRELATION_REFUSED: reflection decorrelation requirement not met".into()
        }
        db::ReflectError::Database(_) => {
            "REFLECTION_FAILED: reflection could not be completed".into()
        }
    }
}

/// v0.7.1 #1665 — desugar the top-level `entity_id` convenience param
/// into the canonical `metadata.entity_id` key.
///
/// Precedence is **metadata-wins**: when `metadata.entity_id` is already
/// present and non-blank it is left untouched, and a differing top-level
/// alias is logged at warn-level (shadowed). A blank / whitespace-only
/// `top_level` is treated as absent (mirrors the trim+non-empty filter the
/// write-time extractor applies in `crate::storage::extract_mentioned_entity_id`
/// and the runtime resolver in `crate::hooks::post_reflect::auto_persona::resolve_entity_id`).
///
/// Called by BOTH reflect parsers ([`parse_reflect_input`] for the SAL/HTTP
/// path and [`handle_reflect`] for the stdio path) before the
/// [`db::ReflectInput`] is built, so the binding rides through identically
/// on every backend AND through the L1-8 pending → execute round-trip (the
/// payload serialises the already-desugared `input.metadata`).
fn fold_entity_id_into_metadata(metadata: &mut Value, top_level: Option<&str>) {
    let Some(alias) = top_level.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let existing = metadata
        .get(field_names::ENTITY_ID)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match existing {
        Some(present) => {
            if present != alias {
                tracing::warn!(
                    target: crate::storage::reflect::REFLECT_TRACE_TARGET,
                    "top-level entity_id alias shadowed by metadata.entity_id (using metadata)"
                );
            }
        }
        None => {
            if !metadata.is_object() {
                *metadata = serde_json::json!({});
            }
            metadata[field_names::ENTITY_ID] = Value::String(alias.to_string());
        }
    }
}

/// Parse a `memory_reflect` request `Value` into a [`db::ReflectInput`]
/// plus the optional caller-asserted `depth` (#1325). Shared by the
/// sqlite MCP path ([`handle_reflect`]) and the postgres SAL HTTP path
/// ([`crate::handlers::route_1111::handle_reflect_http`]) so the wire
/// argument contract lives in exactly one place.
///
/// # Errors
/// Returns a wire-ready error string when a required field is missing
/// or malformed (`source_ids`, `title`, `content`, `tier`, `depth`).
// Only the postgres SAL HTTP branch (sal-gated) calls this in a non-test
// build; the unit tests below exercise it in every feature set.
/// #3171 / #3423 — resolve the OWNER stamped into a reflection's
/// `metadata.agent_id`, i.e. the principal every later owner gate compares
/// against. THE one rule, shared by both reflect parsers
/// ([`parse_reflect_input`], the postgres path) and
/// ([`handle_reflect_caller`], the sqlite path) so the two backends can never
/// attribute the same request differently.
///
/// - `authenticated_caller` is a TRANSPORT-authenticated principal, not a wire
///   field: on HTTP it is the `X-Agent-Id` identity resolved through
///   `handlers::parity::resolve_caller_agent_id` (validated, and under an
///   enrolled posture bound by the `identity_binding` IDOR gate, with any body
///   `agent_id` only a refinement that must MATCH). When `Some`, it IS the
///   owner.
///
///   It deliberately BYPASSES the #3171 `resolve_governance_subject` binding.
///   That binding exists to stop a SELF-ASSERTED wire value from overriding the
///   process identity (`AI_MEMORY_AGENT_ID`) on the MCP/CLI surfaces, where the
///   process IS the principal. On HTTP the process is the SERVER and the
///   principal is per-request, so putting an authenticated tenant through the
///   wire binding would judge them against the daemon's own env id and refuse
///   every legitimate reflect on a daemon that sets one.
///
/// - `None` is every pre-#3423 caller, byte-for-byte: the #3171 binding runs
///   exactly as before, so an MCP/CLI wire `agent_id` that disagrees with the
///   enforced caller is still refused and the single-operator default is
///   unchanged.
///
/// # Errors
/// An `agent_id` validation failure, or the #3171 mismatch refusal.
fn resolve_reflect_owner(
    explicit_agent_id: Option<&str>,
    mcp_client: Option<&str>,
    authenticated_caller: Option<&str>,
) -> Result<String, String> {
    match authenticated_caller {
        // Re-validated so an authenticated id still cannot be a reserved
        // sentinel (#977) or a malformed string.
        Some(c) => {
            crate::validate::validate_agent_id(c).map_err(|e| e.to_string())?;
            Ok(c.to_string())
        }
        None => {
            crate::identity::resolve_governance_subject(explicit_agent_id, mcp_client, "reflect")
                .map_err(|e| e.to_string())
        }
    }
}

/// #3390 — the type-strict OPTIONAL fields of a reflect request, parsed once
/// for both entry points ([`parse_reflect_input`] behind [`handle_reflect`],
/// and the caller-bound [`handle_reflect_caller`]).
struct ReflectOptionals {
    tier: Tier,
    namespace: Option<String>,
    priority: i32,
    confidence: f64,
    tags: Vec<String>,
}

/// #3390 — TYPE-STRICT and RANGE-STRICT optionals: an ABSENT key still takes
/// its default, but a PRESENT wrong-typed value is REFUSED (the discipline the
/// sibling tools apply through `param_guard`), and a correctly-typed value
/// outside its documented domain is refused too. Pre-fix every optional was
/// read with `.as_T().unwrap_or(default)` — `tier: 123` became "mid",
/// `priority: "high"` became 5, `tags: "notarray"` became `[]`,
/// `confidence: "hi"` became 1.0 — and a `priority` that fit an i64 but not
/// an i32 (3_000_000_000) was silently written as 5: the caller asked for one
/// thing, the system stored another, and said nothing.
///
/// # Errors
/// The field-naming refusal for a present wrong-typed or out-of-range value.
fn parse_reflect_optionals(params: &Value) -> Result<ReflectOptionals, String> {
    let tier_str = param_guard::optional_str(params, "tier")?.unwrap_or(Tier::Mid.as_str());
    let tier =
        Tier::from_str(tier_str).ok_or_else(|| crate::errors::msg::invalid("tier", tier_str))?;
    let namespace = param_guard::optional_str(params, "namespace")?.map(str::to_string);
    // The documented domain is 1..=10 (`validate::validate_priority`); an
    // integer outside it — including one that does not fit an i32 — is refused
    // with that domain, never defaulted.
    let priority = match param_guard::optional_i64(params, "priority")? {
        None => 5,
        Some(raw) => {
            let p = i32::try_from(raw)
                .map_err(|_| format!("priority must be between 1 and 10 (got {raw})"))?;
            crate::validate::validate_priority(p).map_err(|e| e.to_string())?;
            p
        }
    };
    let confidence = match params.get(param_names::CONFIDENCE) {
        None | Some(Value::Null) => 1.0,
        Some(v) => v.as_f64().ok_or("confidence must be a number")?,
    };
    let tags: Vec<String> = match params.get("tags") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => v
            .as_array()
            .ok_or("tags must be an array of strings")?
            .iter()
            .map(|t| {
                t.as_str()
                    .map(String::from)
                    .ok_or("tags must be an array of strings")
            })
            .collect::<Result<_, _>>()?,
    };
    Ok(ReflectOptionals {
        tier,
        namespace,
        priority,
        confidence,
        tags,
    })
}

#[cfg_attr(not(feature = "sal"), allow(dead_code))]
/// `authenticated_caller` is the #3423 transport-authenticated principal —
/// `None` for every wire/MCP caller. See [`resolve_reflect_owner`].
pub(crate) fn parse_reflect_input(
    params: &Value,
    mcp_client: Option<&str>,
    authenticated_caller: Option<&str>,
) -> Result<(db::ReflectInput, Option<i64>), String> {
    let source_ids_arr = params[param_names::SOURCE_IDS]
        .as_array()
        .ok_or("source_ids is required (array of memory IDs)")?;
    if source_ids_arr.is_empty() {
        return Err("source_ids cannot be empty".to_string());
    }
    let mut source_ids: Vec<String> = Vec::with_capacity(source_ids_arr.len());
    for (i, v) in source_ids_arr.iter().enumerate() {
        match v.as_str() {
            Some(s) => source_ids.push(s.to_string()),
            None => return Err(format!("source_ids[{i}] must be a string")),
        }
    }
    let title = params["title"]
        .as_str()
        .ok_or(crate::errors::msg::TITLE_REQUIRED)?
        .to_string();
    let content = params["content"]
        .as_str()
        .ok_or(crate::errors::msg::CONTENT_REQUIRED)?
        .to_string();
    // #3390 — the optionals are parsed ONCE, in `parse_reflect_optionals`,
    // for both entry points (one concept, one definition).
    let ReflectOptionals {
        tier,
        namespace,
        priority,
        confidence,
        tags,
    } = parse_reflect_optionals(params)?;
    let mut metadata = if params["metadata"].is_object() {
        params["metadata"].clone()
    } else {
        serde_json::json!({})
    };
    // #8443 (arXiv 2610.38209): `content_principal` is server-stamped; a
    // caller-supplied value is dropped on this ingress.
    crate::role_grounding::strip_content_principal(&mut metadata);
    let caller_depth: Option<i64> = params
        .get(param_names::DEPTH)
        .and_then(serde_json::Value::as_i64);
    if let Some(d) = caller_depth {
        if d < 0 {
            return Err(format!(
                "CALLER_DEPTH_MISMATCH: depth must be a non-negative integer (got depth={d})"
            ));
        }
    }
    let explicit_agent_id = params["agent_id"].as_str().or_else(|| {
        metadata
            .get(param_names::AGENT_ID)
            .and_then(serde_json::Value::as_str)
    });
    let agent_id = resolve_reflect_owner(explicit_agent_id, mcp_client, authenticated_caller)?;
    // v0.7.1 #1665 — desugar the top-level `entity_id` convenience param
    // into `metadata.entity_id` before building the input, so the binding
    // is identical across both reflect parsers and the L1-8 round-trip.
    fold_entity_id_into_metadata(&mut metadata, params[param_names::ENTITY_ID].as_str());
    let input = db::ReflectInput {
        source_ids,
        title,
        content,
        namespace,
        tier,
        tags,
        priority,
        confidence,
        // Vendor-neutral substrate default (#1175) — role-categorical,
        // not vendor; NHI identity lives in `metadata.agent_id`.
        source: crate::validate::DEFAULT_NHI_SOURCE.to_string(),
        agent_id,
        metadata,
    };
    Ok((input, caller_depth))
}

/// #4089 — store an already-computed reflection embedding (vector +
/// its space fingerprint) on the committed reflection row and in the
/// vector index. Shared by the precomputed (HTTP) and inline (MCP) arms
/// so the write shape cannot drift between them.
fn persist_reflection_embedding(
    conn: &rusqlite::Connection,
    vector_index: Option<&dyn VectorSearchIndex>,
    outcome_id: &str,
    embedding: Vec<f32>,
    space: &str,
) {
    if let Err(e) = db::set_embedding(conn, outcome_id, &embedding, space) {
        tracing::warn!(
            "failed to store embedding for reflection {}: {}",
            outcome_id,
            e
        );
    }
    if let Some(idx) = vector_index {
        idx.insert(outcome_id.to_string(), embedding);
    }
}

pub fn handle_reflect(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    mcp_client: Option<&str>,
    // Issue #815 — when `Some`, every `reflects_on` edge written by
    // this reflect call is signed with this keypair. When `None`
    // (operator hasn't generated a daemon keypair, or the caller is
    // a test harness without one) the edges land unsigned, matching
    // the pre-#815 behaviour. Same signature shape as `handle_link`
    // and `handle_persona_generate` use for the H2 link-signing
    // surface so the dispatcher in `mcp::mod` can pass through the
    // shared `active_keypair` argument verbatim.
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<Value, String> {
    handle_reflect_caller(
        conn,
        db_path,
        params,
        embedder,
        vector_index,
        mcp_client,
        active_keypair,
        None,
        None,
    )
}

/// #3423 — [`handle_reflect`] for a surface that has ALREADY AUTHENTICATED its
/// caller, mirroring the shipped `handle_recall` / `handle_recall_caller` split.
///
/// `authenticated_caller` is a TRANSPORT-authenticated principal, not a wire
/// field: on HTTP it is the `X-Agent-Id` identity resolved through
/// `handlers::parity::resolve_caller_agent_id` (validated, and under an
/// enrolled posture bound by the `identity_binding` IDOR gate, with any body
/// `agent_id` only a refinement that must MATCH). When it is `Some`, it IS the
/// reflection's owner.
///
/// Why it BYPASSES the #3171 `resolve_governance_subject` binding rather than
/// feeding it: that binding exists to stop a SELF-ASSERTED wire value from
/// overriding the process identity (`AI_MEMORY_AGENT_ID`) on the MCP/CLI
/// surfaces, where the process IS the principal. On HTTP the process is the
/// SERVER and the principal is per-request, so routing an authenticated tenant
/// through the wire binding would judge them against the daemon's own env id
/// and refuse every legitimate reflect on a daemon that sets one. The postgres
/// branch of `POST /api/v1/memory_reflect` has always overridden the parsed id
/// with the header caller for exactly this reason (#2857); this entry point
/// gives the sqlite branch the same semantics instead of leaving it to fall
/// through to `resolve_agent_id`'s `host:<hostname>` default — which is what
/// #3423 reported: a 200 with an id the caller then could not GET, because the
/// row was owned by the daemon host principal.
///
/// `None` preserves every existing caller byte-for-byte: the #3171 binding runs
/// exactly as before.
///
/// # Errors
/// Propagates every [`handle_reflect`] refusal, plus an `agent_id` validation
/// failure when `authenticated_caller` is not a valid wire agent id.
#[allow(clippy::too_many_arguments)]
pub fn handle_reflect_caller(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    mcp_client: Option<&str>,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    authenticated_caller: Option<&str>,
    // #4089 — `(vector, space)` precomputed on the blocking pool BEFORE any
    // lock was taken (the HTTP surface; title + content are required params
    // so the text is known pre-write). When the HTTP surface attempted the
    // precompute it passes `embedder: None` alongside, so a FAILED
    // precompute (`None` here) is NOT retried inline under the locks — the
    // reflection commits vectorless exactly as an inline failure would.
    // `None` with an embedder preserves every existing caller byte-for-byte:
    // the MCP dispatch embeds inline (it already runs inside
    // `spawn_blocking`).
    precomputed_embedding: Option<(Vec<f32>, String)>,
) -> Result<Value, String> {
    // ─── Argument parsing ───────────────────────────────────────────
    let source_ids_arr = params[param_names::SOURCE_IDS]
        .as_array()
        .ok_or("source_ids is required (array of memory IDs)")?;
    if source_ids_arr.is_empty() {
        return Err("source_ids cannot be empty".to_string());
    }
    let mut source_ids: Vec<String> = Vec::with_capacity(source_ids_arr.len());
    for (i, v) in source_ids_arr.iter().enumerate() {
        match v.as_str() {
            Some(s) => source_ids.push(s.to_string()),
            None => return Err(format!("source_ids[{i}] must be a string")),
        }
    }
    let title = params["title"]
        .as_str()
        .ok_or(crate::errors::msg::TITLE_REQUIRED)?
        .to_string();
    let content = params["content"]
        .as_str()
        .ok_or(crate::errors::msg::CONTENT_REQUIRED)?
        .to_string();
    // #3390 — the optionals are parsed ONCE, in `parse_reflect_optionals`,
    // for both entry points (one concept, one definition).
    let ReflectOptionals {
        tier,
        namespace,
        priority,
        confidence,
        tags,
    } = parse_reflect_optionals(params)?;
    let mut metadata = if params["metadata"].is_object() {
        params["metadata"].clone()
    } else {
        serde_json::json!({})
    };
    // #8443 (arXiv 2610.38209): `content_principal` is server-stamped; a
    // caller-supplied value is dropped on this ingress.
    crate::role_grounding::strip_content_principal(&mut metadata);

    // v0.7.0 #1325 — caller-asserted depth cap. When the caller passes
    // `depth: N`, the substrate-computed depth (max(source depths) + 1)
    // MUST equal `N` or the call is refused with the stable error slug
    // `CALLER_DEPTH_MISMATCH`. This honors the docstring example
    // (`{"source_ids": […], "depth": 1}`) without silently accepting
    // the field. Omission preserves backward-compat: the substrate
    // computes depth as before.
    //
    // The pre-#1325 path silently dropped the field, leaving operators
    // who set it convinced the substrate honored their cap when it
    // didn't. The fix surfaces a typed refusal slug that fits the
    // existing `REFLECTION_DEPTH_EXCEEDED` / `REFLECTION_HOOK_VETO`
    // family of stable string-prefix errors.
    let caller_depth: Option<i64> = params
        .get(param_names::DEPTH)
        .and_then(serde_json::Value::as_i64);
    if let Some(d) = caller_depth {
        if d < 0 {
            return Err(format!(
                "CALLER_DEPTH_MISMATCH: depth must be a non-negative integer (got depth={d})"
            ));
        }
    }

    // NHI: resolve agent_id via the same precedence chain memory_store
    // uses, so the reflection memory's `metadata.agent_id` is consistent
    // with regular stores.
    let explicit_agent_id = params["agent_id"].as_str().or_else(|| {
        metadata
            .get(param_names::AGENT_ID)
            .and_then(serde_json::Value::as_str)
    });
    let agent_id = resolve_reflect_owner(explicit_agent_id, mcp_client, authenticated_caller)?;

    // v0.7.1 #1665 — desugar the top-level `entity_id` convenience param
    // into `metadata.entity_id` before building the input, so the binding
    // is identical across both reflect parsers and the L1-8 round-trip.
    fold_entity_id_into_metadata(&mut metadata, params[param_names::ENTITY_ID].as_str());

    let mut input = db::ReflectInput {
        source_ids,
        title: title.clone(),
        content: content.clone(),
        namespace,
        tier,
        tags,
        priority,
        confidence,
        // v0.7.x (issue #1175): vendor-neutral substrate default.
        // The pre-#1175 hardcode of `"claude"` was a heterogeneous-NHI
        // monoculture defect (forensic queries on `source = 'claude'`
        // silently missed every reflection minted by a non-Anthropic
        // NHI). Vendor identification continues to live in
        // `metadata.agent_id` via the `ai:<client>@<host>:pid-<pid>`
        // resolution ladder — `source` is now the role-categorical
        // value `"nhi"` for every AI NHI write regardless of vendor.
        source: crate::validate::DEFAULT_NHI_SOURCE.to_string(),
        agent_id,
        metadata,
    };

    // #3014 — the reflection is a memory-creating TENANT write; cross the
    // attestation posture like `store`. `memory_reflect` presents no caller
    // signature, so under global-strict attestation it is REFUSED here
    // (fail-closed, BEFORE the approval-queue branch below — no pending row is
    // queued and no provenance-less durable row lands). The INTERNAL curator
    // reflection pass runs through the SAL trait (`MemoryStore::reflect`,
    // for_admin/bypass_visibility) and never reaches this MCP handler, so it
    // is exempt.
    //
    // The permissive-path `attest_level="claimed"` STAMP is directed at a
    // THROWAWAY object, NOT `input.metadata`, so it does NOT ride into the
    // pending-approval `pending_actions` payload (the #1176 caller-intent /
    // lossless-capture invariant: the queued payload.metadata must be exactly
    // what the caller supplied). The durable `attest_level` is stamped at the
    // shared reflect WRITE funnel (`db::reflect_with_hooks`) instead, so BOTH
    // a directly-created reflection AND an approve→execute one land it. Any
    // caller-supplied `attest_level` is scrubbed first — it is a
    // substrate-stamped system key, never caller-authoritative (a caller
    // cannot forge `agent_attested` onto an unsigned reflection).
    if let Some(obj) = input.metadata.as_object_mut() {
        obj.remove(crate::models::field_names::ATTEST_LEVEL);
    }
    // #9926 — a reflection of the stdio session agent is sealed (signed and
    // verified) at the reflect write funnel, so it is not an unsigned write
    // and the strict unsigned-surface refusal does not apply to it; a seal
    // failure there refuses the reflection.
    if !crate::identity::session_signer::covers(&input.agent_id) {
        let mut attest_sink = serde_json::Value::Object(serde_json::Map::new());
        crate::identity::attest::gate_unsigned_surface_attestation(&mut attest_sink)
            .map_err(|e| e.to_string())?;
    }

    // ─── #1325: caller-asserted depth mismatch refusal ──────────────
    // When the caller passed `depth: N`, verify it matches the
    // substrate-computed value `max(src depths) + 1` BEFORE the write.
    // Mirrors the same source-load pattern the L1-8 gate (below) uses.
    // Mismatch returns `CALLER_DEPTH_MISMATCH` so callers can detect
    // wire/intent drift without combing through the post-write
    // `reflection_depth` field.
    if let Some(caller_d) = caller_depth {
        let max_src_depth = input
            .source_ids
            .iter()
            .filter_map(|id| db::get(conn, id).ok().flatten())
            .map(|m| m.reflection_depth)
            .max()
            .unwrap_or(0);
        let computed = i64::from(max_src_depth.saturating_add(1));
        if caller_d != computed {
            return Err(format!(
                "CALLER_DEPTH_MISMATCH: caller asserted depth={caller_d} but \
                 substrate computed reflection_depth={computed} from sources \
                 (max(source_depths)+1). Omit the `depth` field to defer to the \
                 substrate, or pass the matching value."
            ));
        }
    }

    // ─── L1-8: require_approval_above_depth gate ────────────────────
    // Evaluated BEFORE the substrate write so we can intercept deep
    // reflections and queue a pending_actions row without writing a
    // partial reflection.  The gate fires only when the resolved
    // namespace chain carries a non-None `require_approval_above_depth`
    // threshold AND the proposed depth exceeds it.
    //
    // Implementation note: computing `new_depth` here mirrors step 3 of
    // `db::reflect_with_hooks` — we load the source memories to find the
    // max existing depth, add 1, then compare against the threshold.
    // This is intentionally a thin MCP-layer pre-check; the substrate
    // still enforces `max_reflection_depth` independently on the write
    // path, so the two gates compose: approval-above-depth fires first,
    // the substrate depth-cap fires second on the actual write.
    {
        let target_namespace = input.namespace.clone().or_else(|| {
            // Mirror the substrate default: first source's namespace.
            input
                .source_ids
                .first()
                .and_then(|id| db::get(conn, id).ok().flatten())
                .map(|m| m.namespace)
        });

        if let Some(ref ns) = target_namespace {
            // Compute proposed depth: max(source depths) + 1 — used by BOTH
            // gates below (the #3638 write admission queues the same
            // pending shape the L1-8 gate does).
            let max_src_depth = input
                .source_ids
                .iter()
                .filter_map(|id| db::get(conn, id).ok().flatten())
                .map(|m| m.reflection_depth)
                .max()
                .unwrap_or(0);
            #[allow(clippy::cast_sign_loss)]
            let new_depth_u32: u32 = max_src_depth.max(0).saturating_add(1) as u32;
            // Serialise enough of the input to reconstruct the call when
            // the approver resolves a pending row.
            //
            // v0.7.x (issue #1176): `metadata` MUST be included —
            // `execute_reflect_from_payload` (`src/storage/mod.rs`, fn
            // `execute_reflect_from_payload`) reads `payload["metadata"]`
            // to rebuild the `ReflectInput.metadata` field, which the
            // substrate then merges with the canonical `agent_id` +
            // `reflection_metadata` blob. The pre-#1176 payload omitted
            // `metadata` entirely, so an L1-8-gated reflection bound via
            // `metadata.entity_id` (or any other caller-supplied key)
            // silently lost the binding on the pending → execute
            // round-trip — sibling defect to #1172, surfaced by the Block 1
            // QC audit.
            let payload = json!({
                (field_names::SOURCE_IDS): input.source_ids,
                "title": input.title,
                "content": input.content,
                "namespace": ns,
                "tier": input.tier.as_str(),
                "tags": input.tags,
                "priority": input.priority,
                (field_names::CONFIDENCE): input.confidence,
                "agent_id": input.agent_id,
                "metadata": input.metadata,
                (field_names::PROPOSED_DEPTH): new_depth_u32,
            });

            // ─── #3638: write admission BEFORE any policy-derived limit ──
            // A reflection is a WRITE into `ns`, and the caller must be
            // admitted to write there — the same `policy.core.write` gate
            // every `memory_store` crosses (`db::enforce_governance`,
            // `GovernedAction::Reflect`) — BEFORE the substrate resolves the
            // namespace's standard (an admin-context read of a possibly
            // PRIVATE standard) to derive the depth cap or the approval
            // threshold. Pre-#3638 a tenant could name ANY namespace as the
            // target and have its private policy resolved and enforced
            // against them, so the outcome of the depth cap was a 1-bit
            // oracle on a standard the tenant could not read. Now a tenant
            // the standard does not admit is refused HERE, with the
            // governance refusal every write surface renders, and never
            // reaches the cap. `Pending` queues the same payload the L1-8
            // gate queues, so an approved reflect replays through
            // `execute_reflect_from_payload` unchanged.
            match db::enforce_governance(
                conn,
                GovernedAction::Reflect,
                ns,
                &input.agent_id,
                None,
                None,
                &payload,
                None,
            )
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err(REFLECT_ADMISSION_SITE, e))?
            {
                crate::models::GovernanceDecision::Allow => {}
                crate::models::GovernanceDecision::Deny(refusal) => {
                    tracing::warn!(
                        target: crate::storage::reflect::REFLECT_TRACE_TARGET,
                        namespace = %ns,
                        agent_id = %input.agent_id,
                        "reflection refused: caller not admitted to write into the target namespace: {}",
                        refusal.reason
                    );
                    return Err(crate::governance::deny_message(
                        REFLECT_ACTION,
                        crate::governance::DenyGate::Governance,
                        &refusal.reason,
                    ));
                }
                crate::models::GovernanceDecision::Pending(pending_id) => {
                    crate::subscriptions::dispatch_approval_requested(conn, &pending_id, db_path);
                    return Ok(json!({
                        "status": "pending",
                        (field_names::PENDING_ID): pending_id,
                        "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                        "action": REFLECT_ACTION,
                        "namespace": ns,
                    }));
                }
            }

            // L1-8: read the approval threshold directly from the
            // namespace's governance metadata blob — avoids adding a
            // new field to the GovernancePolicy struct (which would
            // require updating every GovernancePolicy { … } literal).
            // #4043 — an unreadable threshold refuses the reflection; it is never
            // "no approval required".
            if let Some(threshold) =
                db::resolve_require_approval_above_depth(conn, ns).map_err(|e| {
                    crate::mcp::error_text::mcp_foreign_err(
                        crate::storage::GOVERNANCE_POLICY_UNREADABLE,
                        e,
                    )
                })?
            {
                if new_depth_u32 > threshold {
                    let pending_id = db::queue_pending_action(
                        conn,
                        GovernedAction::Reflect,
                        ns,
                        None,
                        &input.agent_id,
                        &payload,
                    )
                    .map_err(|e| {
                        map_reflect_error_to_wire_string(db::ReflectError::Database(e.to_string()))
                    })?;
                    crate::subscriptions::dispatch_approval_requested(conn, &pending_id, db_path);
                    tracing::info!(
                        target: crate::storage::reflect::REFLECT_TRACE_TARGET,
                        namespace = %ns,
                        proposed_depth = new_depth_u32,
                        require_approval_above_depth = threshold,
                        "reflection requires approval"
                    );
                    return Ok(json!({
                        "status": "pending",
                        (field_names::PENDING_ID): pending_id,
                        "reason": "governance requires approval for reflections above depth threshold",
                        "action": REFLECT_ACTION,
                        "namespace": ns,
                        (field_names::PROPOSED_DEPTH): new_depth_u32,
                    }));
                }
            }
        }
    }

    // ─── Substrate write ────────────────────────────────────────────
    // Error mapping is deliberate: `DepthExceeded` is left as a distinct
    // string shape so Task 5/8 can match on the prefix when wiring the
    // `signed_events` audit emission (and so the HTTP layer can map it
    // back to the typed `MemoryError::ReflectionDepthExceeded` variant).
    //
    // v0.7.0 QW-1 — when the resolved namespace policy opts into
    // `auto_export_reflections_to_filesystem`, install the
    // `post_reflect` hook that deferred-spawns the markdown disk
    // write. The hook is a Box<dyn Fn> spawning std::thread::spawn,
    // so the response path stays as fast as the unhooked write.
    let hooks = {
        let target_ns = input.namespace.clone().or_else(|| {
            input
                .source_ids
                .first()
                .and_then(|id| db::get(conn, id).ok().flatten())
                .map(|m| m.namespace)
        });
        let auto_export = target_ns
            .as_deref()
            // #4043 — optional feature knob: an unreadable policy leaves it OFF.
            .map(|ns| db::resolve_governance_policy_for_optional_feature(conn, ns))
            .map(|p| p.effective_auto_export_reflections_to_filesystem())
            .unwrap_or(false);
        let mut h = if auto_export {
            crate::hooks::post_reflect::build_post_reflect_hook(
                db_path.to_path_buf(),
                crate::hooks::post_reflect::AutoExportConfig::default_for_home(),
            )
        } else {
            db::ReflectHooks::empty()
        };
        // Issue #815 — `build_post_reflect_hook` leaves `active_keypair`
        // None because signing is the handler's concern, not the
        // auto-export hook's. Plug the dispatcher-supplied keypair in
        // so the `create_link_signed` call inside
        // `storage::reflect_with_hooks` reaches the signed path.
        h.active_keypair = active_keypair;
        h
    };
    // #3282 — the SOURCE READ is a READ, so it must be scoped by the
    // read-visibility caller (`resolve_read_visibility_caller` — the same
    // resolver recall/list/search/get and the #2988 recall ledger use),
    // NOT the write-ladder governance subject `input.agent_id`. The prior
    // #3176 / #3237-item-4 wiring bound this READ to the WRITE subject,
    // which mis-gated it: in the default single-operator config
    // (`AI_MEMORY_AGENT_ID` unset) the write subject resolves to a
    // synthesized `ai:<client>@<host>:pid-<pid>` principal, so a source
    // written by ANY other principal (CLI, HTTP, curator, federation, a
    // second MCP client) folded to `SourceNotFound` even though
    // recall/list/search/get on the same session apply no filter and SHOW
    // it — a read gated as if it were a write (the #3282 default-config
    // regression). `resolve_read_visibility_caller()` is `None` when
    // `AI_MEMORY_AGENT_ID` is unset (trust-all read, byte-identical to
    // every other read surface) and `Some(enforced)` under the
    // multi-tenant opt-in, where it gates each source through
    // `is_visible_to_caller` exactly like the recall path — so a tenant
    // still cannot pull another agent's private source into a reflection.
    // The WRITE owner stays `input.agent_id` (bound above via
    // `resolve_governance_subject`): writes remain on the write ladder.
    let read_caller = crate::identity::resolve_read_visibility_caller();
    let outcome =
        match db::reflect_with_hooks_for_caller(conn, &input, &hooks, read_caller.as_deref()) {
            Ok(o) => o,
            Err(e) => return Err(map_reflect_error_to_wire_string(e)),
        };

    // ─── Best-effort post-write side effects ────────────────────────
    // Generate + persist an embedding for the new reflection memory so
    // semantic recall can find it. Failure is logged, not fatal — the
    // memory is already committed.
    //
    // #4089 (rust-1.98 CONCURRENCY-22) — when the HTTP surface precomputed
    // the embedding on the blocking pool before any lock was taken, store
    // it directly (no worker, no lock held across a forward pass). The MCP
    // dispatch keeps the inline path: it already runs inside
    // `spawn_blocking`.
    if let Some((embedding, space)) = precomputed_embedding {
        persist_reflection_embedding(conn, vector_index, &outcome.id, embedding, &space);
    } else if let Some(emb) = embedder {
        let text = crate::embeddings::embedding_document(title, content);
        match emb.embed(&text) {
            Ok(embedding) => {
                let space = emb.space_fingerprint();
                persist_reflection_embedding(conn, vector_index, &outcome.id, embedding, &space);
            }
            Err(e) => {
                tracing::warn!(
                    "failed to generate embedding for reflection {}: {}",
                    &outcome.id,
                    e
                );
            }
        }
    }

    // Fire the standard `memory_store` webhook event so downstream
    // subscribers see the new memory the same way they would a direct
    // store. Task 6/8 will layer `pre_reflect` / `post_reflect` hook
    // events on top of this baseline.
    crate::subscriptions::dispatch_event(
        conn,
        crate::mcp::tool_schema::tool_names::MEMORY_STORE,
        &outcome.id,
        &outcome.namespace,
        Some(&input.agent_id),
        db_path,
    );

    Ok(json!({
        "id": outcome.id,
        (field_names::REFLECTION_DEPTH): outcome.reflection_depth,
        (crate::models::link::REL_REFLECTS_ON): outcome.reflects_on,
        "namespace": outcome.namespace,
    }))
}

// --- D1.5 (#986): per-tool McpTool impl for memory_reflect ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_reflect`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ReflectRequest {
    /// Sources reflected on; one reflects_on link per id.
    pub source_ids: Vec<String>,

    /// Reflection title.
    pub title: String,

    /// Reflection content.
    pub content: String,

    /// Target namespace. Defaults to first source's namespace.
    #[serde(default)]
    pub namespace: Option<String>,

    #[serde(default)]
    pub tier: Option<String>,

    #[serde(default)]
    pub tags: Vec<String>,

    #[serde(default)]
    pub priority: Option<i64>,

    #[serde(default)]
    pub confidence: Option<f64>,

    /// Reflection writer NHI; default synthesized.
    #[serde(default)]
    pub agent_id: Option<String>,

    /// Merged with system reflection_metadata; caller keys win. The
    /// `entity_id` key here binds the reflection to an entity (drives
    /// auto-persona cadence); set it directly or via the top-level
    /// `entity_id` convenience param below (#1665).
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,

    /// v0.7.1 #1665 — entity this reflection is about. Convenience alias
    /// for `metadata.entity_id`: it sets that key when you have not. If
    /// both are supplied and differ, `metadata.entity_id` wins (a warn is
    /// logged); a blank/whitespace value is ignored. A `[entity:X]` title
    /// marker remains the lower-precedence fallback. Reflection-kind only;
    /// drives auto-persona cadence (the generator counts reflections whose
    /// denormalised `mentioned_entity_id` equals this).
    #[serde(default)]
    pub entity_id: Option<String>,

    /// v0.7.0 #1325 — caller-asserted reflection depth (cap-style).
    /// When set, MUST equal max(source_depths)+1 or the call is
    /// refused with `CALLER_DEPTH_MISMATCH`. Omit to defer to the
    /// substrate-computed value (backward-compatible).
    #[serde(default)]
    pub depth: Option<i64>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_reflect`.
#[allow(dead_code)]
pub struct ReflectTool;

impl McpTool for ReflectTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_REFLECT
    }
    fn description() -> &'static str {
        "Persist a reflection memory plus reflects_on provenance links to each source."
    }
    fn docs() -> &'static str {
        "Task 4/8 (#655): substrate-native recursive-learning primitive. reflection_depth = max(source_depths)+1; gated by namespace governance.max_reflection_depth (Task 2/8) — refusal returns REFLECTION_DEPTH_EXCEEDED. New memory + N reflects_on links land in one atomic txn."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ReflectRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_reflect`.
    //! Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn reflect_parity_986() {
        let derived = derived_props_for::<ReflectRequest>();
        assert_property_set_parity("memory_reflect", &derived);
        assert_descriptions_match("memory_reflect", &derived);
    }

    #[test]
    fn reflect_tool_metadata_986() {
        assert_eq!(ReflectTool::name(), "memory_reflect");
        assert_eq!(ReflectTool::family(), "power");
    }
}

#[cfg(test)]
mod tests {
    //! Coverage C-2 — focused tests for `handle_reflect`.
    //!
    //! Areas covered:
    //! - argument parsing edge cases (empty array, non-string entry)
    //! - error mapping: SourceNotFound, Validation, DepthExceeded
    //! - happy path with mock embedder (post-write embedding store)
    //! - happy path without embedder (no-op for embedding side effect)

    use super::*;

    // #3638: policy/corpus values are privileged even when the refusal is public.
    #[test]
    fn issue_3638_privileged_refusal_values_never_reach_wire() {
        for (cap, namespace) in [(0, "victim/private"), (918_273, "secret/policy")] {
            let err = db::ReflectError::DepthExceeded {
                attempted: 918_274,
                cap,
                namespace: namespace.into(),
            };
            assert!(err.to_string().contains(&cap.to_string()));
            assert_eq!(
                map_reflect_error_to_wire_string(err),
                "REFLECTION_DEPTH_EXCEEDED: reflection depth limit exceeded"
            );
        }
        assert_eq!(
            map_reflect_error_to_wire_string(db::ReflectError::DecorrelationRefused {
                distinct_attested_families: 918_271,
                attested_rows: 918_272,
                quorum_n: 918_273,
                namespace: "victim/private".into(),
            }),
            "REFLECTION_DECORRELATION_REFUSED: reflection decorrelation requirement not met"
        );
        assert_eq!(
            map_reflect_error_to_wire_string(db::ReflectError::HookVeto {
                reason: "private governance rule 918273".into(),
                code: 403,
            }),
            "REFLECTION_HOOK_VETO: reflection refused"
        );
        assert_eq!(
            map_reflect_error_to_wire_string(db::ReflectError::Database(
                "private governance rule 918273".into(),
            )),
            "REFLECTION_FAILED: reflection could not be completed"
        );
    }

    #[test]
    fn issue_3638_operator_log_retains_private_depth_details() {
        // #4088: the `tracing` callsite-interest cache is process-global; a
        // sibling test with no subscriber can pin a callsite to `never` and this
        // capture then reads nothing (the #3426 mechanism). Run alone in a child.
        if crate::config::run_env_isolated_child_or_spawn(
            "mcp::reflect::tests::issue_3638_operator_log_retains_private_depth_details",
        ) {
            return;
        }
        #[derive(Clone)]
        struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("log mutex").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log(std::sync::Arc::default());
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let wire = map_reflect_error_to_wire_string(db::ReflectError::DepthExceeded {
                attempted: 918_274,
                cap: 918_273,
                namespace: "victim/private".into(),
            });
            assert_eq!(
                wire,
                "REFLECTION_DEPTH_EXCEEDED: reflection depth limit exceeded"
            );
        });
        let bytes = log.0.lock().expect("log mutex");
        let text = std::str::from_utf8(&bytes).expect("UTF-8 log");
        assert!(text.contains("918274"), "{text}");
        assert!(text.contains("918273"), "{text}");
        assert!(text.contains("victim/private"), "{text}");
    }

    // ── #3423 — the shared reflection-OWNER rule ────────────────────────
    //
    // `resolve_reflect_owner` is now the ONE site both backends reach
    // (`parse_reflect_input` on the postgres path, `handle_reflect_caller` on
    // the sqlite path), so these pin the rule itself rather than one backend's
    // rendition of it.

    #[test]
    fn reflect_owner_is_the_authenticated_caller_3423() {
        // ALLOWED — a transport-authenticated principal IS the owner, and it
        // WINS over a divergent wire value rather than being refused by the
        // #3171 binding (the HTTP surface has already checked that the body is
        // only a refinement that agrees).
        let owner = resolve_reflect_owner(None, None, Some("ai:alice")).expect("authenticated");
        assert_eq!(owner, "ai:alice");
        let owner =
            resolve_reflect_owner(Some("ai:alice"), None, Some("ai:alice")).expect("agreeing");
        assert_eq!(owner, "ai:alice");
    }

    #[test]
    fn reflect_owner_still_validates_an_authenticated_caller_3423() {
        // DENIED — "authenticated" does not mean "unchecked": a reserved
        // sentinel (#977) or a malformed principal is still refused, so a
        // transport bug cannot mint a row owned by an internal identity.
        let err = resolve_reflect_owner(None, None, Some("daemon"))
            .expect_err("a reserved sentinel must refuse");
        assert!(err.contains("agent_id"), "got: {err}");
        let err = resolve_reflect_owner(None, None, Some("has spaces"))
            .expect_err("a malformed principal must refuse");
        assert!(err.contains("agent_id"), "got: {err}");
    }

    // The `None`-caller half of the owner rule (the #3171 env binding: a forged
    // wire id is refused, a matching one and the ambient default resolve to the
    // enforced caller) installs `AI_MEMORY_AGENT_ID`, which the #3475 arm of
    // `scripts/check-test-env-lock.sh` forbids inside the lib test binary (the
    // READERS on sibling threads do not take the lock). It lives in its own
    // process instead: `tests/reflect_owner_env_binding_3423.rs`.

    #[test]
    fn parse_reflect_input_threads_the_authenticated_caller_3423() {
        // The postgres path's parser: the authenticated principal reaches
        // `ReflectInput.agent_id`, which is what the row is owned by. Pre-#3423
        // the HTTP handler had to OVERRIDE this field after the fact, and only
        // did so on the postgres branch — which is exactly how the two backends
        // came to attribute the same request differently.
        let params = json!({
            "source_ids": ["a"],
            "title": "t",
            "content": "c",
        });
        let (input, _) =
            super::parse_reflect_input(&params, None, Some("ai:alice")).expect("parse ok");
        assert_eq!(input.agent_id, "ai:alice");
    }

    /// #3423 — the shipped parser gained a third `authenticated_caller`
    /// argument (always `None` off the HTTP surface). This 2-arg shim keeps the
    /// pre-existing coverage below byte-identical instead of threading a
    /// meaningless `None` through fourteen call sites.
    fn parse_reflect_input_t(
        params: &Value,
        mcp_client: Option<&str>,
    ) -> Result<(db::ReflectInput, Option<i64>), String> {
        super::parse_reflect_input(params, mcp_client, None)
    }
    use crate::embeddings::test_support::MockEmbedder;
    use crate::models::{Memory, MemoryKind};
    use crate::storage as db;
    use serde_json::json;

    // ── #1549 parse_reflect_input coverage ──────────────────────────
    #[test]
    fn parse_reflect_input_happy_path() {
        let params = json!({
            "source_ids": ["a", "b"],
            "title": "t",
            "content": "c",
            "namespace": "ns",
            "tier": "long",
            "priority": 7,
            "confidence": 0.5,
            "tags": ["x", "y"],
            "agent_id": "ai:tester@host",
        });
        let (input, caller_depth) = parse_reflect_input_t(&params, None).expect("parse ok");
        assert_eq!(input.source_ids, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(input.title, "t");
        assert_eq!(input.content, "c");
        assert_eq!(input.namespace.as_deref(), Some("ns"));
        assert_eq!(input.tier, Tier::Long);
        assert_eq!(input.priority, 7);
        assert!((input.confidence - 0.5).abs() < f64::EPSILON);
        assert_eq!(input.tags, vec!["x".to_string(), "y".to_string()]);
        assert_eq!(input.agent_id, "ai:tester@host");
        assert_eq!(caller_depth, None);
    }

    #[test]
    fn parse_reflect_input_defaults_when_optional_fields_absent() {
        let params = json!({ "source_ids": ["a"], "title": "t", "content": "c" });
        let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
        // tier defaults to Mid; priority 5; confidence 1.0; namespace None.
        assert_eq!(input.tier, Tier::Mid);
        assert_eq!(input.priority, 5);
        assert!((input.confidence - 1.0).abs() < f64::EPSILON);
        assert!(input.namespace.is_none());
        assert!(input.tags.is_empty());
    }

    #[test]
    fn parse_reflect_input_missing_source_ids_errors() {
        let err =
            parse_reflect_input_t(&json!({ "title": "t", "content": "c" }), None).unwrap_err();
        assert!(err.contains("source_ids is required"), "got: {err}");
    }

    #[test]
    fn parse_reflect_input_empty_source_ids_errors() {
        let err = parse_reflect_input_t(
            &json!({ "source_ids": [], "title": "t", "content": "c" }),
            None,
        )
        .unwrap_err();
        assert!(err.contains("source_ids cannot be empty"), "got: {err}");
    }

    #[test]
    fn parse_reflect_input_non_string_source_errors() {
        let err = parse_reflect_input_t(
            &json!({ "source_ids": [1], "title": "t", "content": "c" }),
            None,
        )
        .unwrap_err();
        assert!(err.contains("must be a string"), "got: {err}");
    }

    #[test]
    fn parse_reflect_input_missing_title_errors() {
        let err = parse_reflect_input_t(&json!({ "source_ids": ["a"], "content": "c" }), None)
            .unwrap_err();
        assert!(err.contains("title is required"), "got: {err}");
    }

    #[test]
    fn parse_reflect_input_negative_depth_is_caller_depth_mismatch() {
        let err = parse_reflect_input_t(
            &json!({ "source_ids": ["a"], "title": "t", "content": "c", "depth": -1 }),
            None,
        )
        .unwrap_err();
        assert!(err.contains("CALLER_DEPTH_MISMATCH"), "got: {err}");
    }

    #[test]
    fn parse_reflect_input_returns_caller_depth_when_present() {
        let (_, caller_depth) = parse_reflect_input_t(
            &json!({ "source_ids": ["a"], "title": "t", "content": "c", "depth": 3 }),
            None,
        )
        .expect("parse ok");
        assert_eq!(caller_depth, Some(3));
    }

    fn fresh_db() -> (
        rusqlite::Connection,
        crate::test_tmp_retain::SidecarTempFile,
    ) {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = db::open(tmp.path()).expect("db::open");
        (conn, tmp)
    }

    fn seed_observation(conn: &rusqlite::Connection, ns: &str, title: &str) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: format!("body for {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            // #3176 / Fable #3237 item 4 — MCP reflect now scopes source
            // reads. `collective` is world-readable so fixtures do not
            // depend on the MCP caller resolving to `ai:test`.
            metadata: json!({"agent_id": "ai:test", "scope": "collective"}),
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        };
        db::insert(conn, &mem).expect("insert")
    }

    // ── v0.7.1 #1665 — top-level entity_id desugar coverage ─────────
    #[test]
    fn fold_entity_id_absent_is_noop() {
        let mut md = json!({"agent_id": "ai:x"});
        fold_entity_id_into_metadata(&mut md, None);
        assert!(md.get(crate::models::field_names::ENTITY_ID).is_none());
    }

    #[test]
    fn fold_entity_id_blank_is_noop() {
        let mut md = json!({});
        fold_entity_id_into_metadata(&mut md, Some("   "));
        assert!(md.get(crate::models::field_names::ENTITY_ID).is_none());
    }

    #[test]
    fn fold_entity_id_inserts_trimmed_when_absent() {
        let mut md = json!({});
        fold_entity_id_into_metadata(&mut md, Some("  acme  "));
        assert_eq!(md[crate::models::field_names::ENTITY_ID], json!("acme"));
    }

    #[test]
    fn fold_entity_id_metadata_wins_on_conflict() {
        let mut md = json!({"entity_id": "real"});
        fold_entity_id_into_metadata(&mut md, Some("alias"));
        assert_eq!(md[crate::models::field_names::ENTITY_ID], json!("real"));
    }

    #[test]
    fn fold_entity_id_replaces_non_object_metadata() {
        let mut md = json!(null);
        fold_entity_id_into_metadata(&mut md, Some("acme"));
        assert_eq!(md[crate::models::field_names::ENTITY_ID], json!("acme"));
    }

    // #1665 audit follow-up — the common shape: a caller-set
    // metadata.entity_id with NO top-level param must be left intact (the
    // None early-return must not blank an existing binding).
    #[test]
    fn fold_entity_id_none_preserves_existing_metadata() {
        let mut md = json!({"entity_id": "real", "agent_id": "ai:x"});
        fold_entity_id_into_metadata(&mut md, None);
        assert_eq!(md[crate::models::field_names::ENTITY_ID], json!("real"));
        assert_eq!(md["agent_id"], json!("ai:x"));
    }

    // #1665 audit follow-up — a non-string top-level entity_id (number /
    // bool / object) yields `as_str() == None` in both parsers, so it is
    // ignored rather than coerced.
    #[test]
    fn parse_reflect_input_non_string_entity_id_ignored() {
        let params = json!({
            "source_ids": ["a"], "title": "t", "content": "c",
            "entity_id": 42,
        });
        let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
        assert!(
            input
                .metadata
                .get(crate::models::field_names::ENTITY_ID)
                .is_none()
        );
    }

    #[test]
    fn parse_reflect_input_top_level_entity_id_binds_metadata() {
        let params = json!({
            "source_ids": ["a"], "title": "t", "content": "c",
            "entity_id": "ent-1",
        });
        let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
        assert_eq!(
            input.metadata[crate::models::field_names::ENTITY_ID],
            json!("ent-1")
        );
    }

    #[test]
    fn parse_reflect_input_nested_metadata_entity_id_wins() {
        let params = json!({
            "source_ids": ["a"], "title": "t", "content": "c",
            "entity_id": "alias",
            "metadata": {"entity_id": "real"},
        });
        let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
        assert_eq!(
            input.metadata[crate::models::field_names::ENTITY_ID],
            json!("real")
        );
    }

    #[test]
    fn parse_reflect_input_blank_entity_id_ignored() {
        let params = json!({
            "source_ids": ["a"], "title": "t", "content": "c",
            "entity_id": "   ",
        });
        let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
        assert!(
            input
                .metadata
                .get(crate::models::field_names::ENTITY_ID)
                .is_none()
        );
    }

    // Integration: top-level entity_id flows through handle_reflect (stdio
    // parser) into the denormalised `mentioned_entity_id` column that
    // `count_entity_reflections` reads for auto-persona cadence — proving
    // the param → metadata → extractor → indexed-column chain end-to-end.
    #[test]
    fn handle_reflect_top_level_entity_id_populates_mentioned_column() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "team/alpha", "seed");
        let out = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src], "title": "refl", "content": "body",
                "namespace": "team/alpha", "entity_id": "  ent-42  ",
            }),
            None,
            None,
            None,
            None,
        )
        .expect("reflect ok");
        let id = out["id"].as_str().expect("id");
        let mem = db::get(&conn, id).expect("get").expect("exists");
        assert_eq!(
            mem.metadata[crate::models::field_names::ENTITY_ID],
            json!("ent-42"),
            "stored metadata.entity_id must be the trimmed top-level value"
        );
        let mentioned: Option<String> = conn
            .query_row(
                "SELECT mentioned_entity_id FROM memories WHERE id = ?1",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .expect("query mentioned_entity_id");
        assert_eq!(
            mentioned.as_deref(),
            Some("ent-42"),
            "denormalised mentioned_entity_id must match for cadence counting"
        );
    }

    // Backward-compat: omitting entity_id leaves metadata untouched.
    #[test]
    fn parse_reflect_input_omitted_entity_id_no_key() {
        let params = json!({ "source_ids": ["a"], "title": "t", "content": "c" });
        let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
        assert!(
            input
                .metadata
                .get(crate::models::field_names::ENTITY_ID)
                .is_none()
        );
    }

    // Validation: source_ids missing.
    /// #3390 — type-strict optionals: a PRESENT wrong-typed value is refused
    /// (naming the field), while a well-typed request with every optional
    /// set still succeeds. Table-driven so a future optional joins the table
    /// rather than inheriting `unwrap_or(default)`. ONE parser
    /// (`parse_reflect_optionals`) serves both entry points — `handle_reflect`
    /// via `parse_reflect_input`, and the caller-bound `handle_reflect_caller`
    /// — so the table drives one definition through two doors.
    #[test]
    fn reflect_refuses_wrong_typed_optionals_3390() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "ns-3390", "source for the reflect optionals");
        let base = json!({ "source_ids": [src.clone()], "title": "t", "content": "c" });
        let table = [
            ("tier", json!(123), "expected a non-empty string"),
            ("namespace", json!(7), "expected a non-empty string"),
            ("priority", json!("high"), "must be an integer"),
            // Wrong RANGE, correctly typed: outside the documented 1..=10
            // domain, and an i64 that does not fit an i32 (pre-fix: silently 5).
            ("priority", json!(0), "priority must be between 1 and 10"),
            (
                "priority",
                json!(3_000_000_000_i64),
                "priority must be between 1 and 10",
            ),
            ("tags", json!("notarray"), "tags must be an array"),
            ("tags", json!(["ok", 5]), "tags must be an array"),
            ("confidence", json!("hi"), "confidence must be a number"),
        ];
        for (key, bad, want) in &table {
            let mut p = base.clone();
            p[*key] = bad.clone();
            let err = handle_reflect(&conn, tmp.path(), &p, None, None, None, None)
                .expect_err("#3390: a present wrong-typed optional must be refused");
            assert!(
                err.contains(want),
                "#3390 {key}={bad}: expected refusal naming the type, got: {err}"
            );
        }
        // The caller-bound twin carries the same parser block: same table.
        for (key, bad, want) in &table {
            let mut p = base.clone();
            p[*key] = bad.clone();
            let err =
                handle_reflect_caller(&conn, tmp.path(), &p, None, None, None, None, None, None)
                    .expect_err(
                        "#3390: handle_reflect_caller refuses the same wrong-typed optional",
                    );
            assert!(err.contains(want), "#3390 (caller) {key}={bad}: got: {err}");
        }
        // CONTROL — absent optionals default, and well-typed optionals succeed.
        handle_reflect(&conn, tmp.path(), &base, None, None, None, None)
            .expect("#3390: absent optionals still default");
        let full = json!({
            "source_ids": [src], "title": "t2", "content": "c2",
            "tier": "long", "namespace": "ns-3390", "priority": 8,
            "tags": ["a", "b"], "confidence": 0.9
        });
        let out = handle_reflect(&conn, tmp.path(), &full, None, None, None, None)
            .expect("#3390: well-typed optionals succeed");
        assert!(out.get("id").is_some(), "a reflection was written: {out}");
    }

    #[test]
    fn missing_source_ids_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"title": "t", "content": "c"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("source_ids"), "got: {err}");
    }

    // Validation: empty source_ids.
    #[test]
    fn empty_source_ids_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": [], "title": "t", "content": "c"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("empty"), "got: {err}");
    }

    // Validation: non-string source_id entry.
    #[test]
    fn non_string_source_id_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": ["ok", 42], "title": "t", "content": "c"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("must be a string"), "got: {err}");
    }

    // Validation: missing title.
    #[test]
    fn missing_title_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": ["x"], "content": "c"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("title"), "got: {err}");
    }

    // Validation: missing content.
    #[test]
    fn missing_content_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": ["x"], "title": "t"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("content"), "got: {err}");
    }

    // Validation: invalid tier.
    #[test]
    fn invalid_tier_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({"source_ids": ["x"], "title": "t", "content": "c", "tier": "bogus"}),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("invalid tier"), "got: {err}");
    }

    // SourceNotFound: source id not in DB.
    #[test]
    fn source_not_found_errors() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": ["11111111-2222-3333-4444-555555555555"],
                "title": "t",
                "content": "c",
            }),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .unwrap_err();
        assert!(err.contains("source memory not found"), "got: {err}");
    }

    // Happy path without embedder — substrate write succeeds.
    #[test]
    fn happy_path_without_embedder() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-ns", "obs");
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "reflection",
                "content": "I see the observation",
            }),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .expect("ok");
        assert!(resp["id"].is_string());
        assert_eq!(resp["reflection_depth"].as_i64(), Some(1));
        assert_eq!(resp["namespace"].as_str(), Some("rfl-ns"));
    }

    // Happy path with embedder — embedding stored on the reflection memory.
    #[test]
    fn happy_path_with_embedder_stores_embedding() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-emb", "obs");
        let emb = MockEmbedder::new_local().unwrap();
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "t",
                "content": "c",
            }),
            Some(&emb),
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .expect("ok");
        let new_id = resp["id"].as_str().unwrap();
        // Embedding column populated on the new reflection.
        let has_emb: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE id = ?1 AND embedding IS NOT NULL",
                rusqlite::params![new_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(has_emb, 1, "embedding must be set");
    }

    // Approval-gate path: governance threshold triggers the K10 pending queue.
    #[test]
    fn approval_gate_above_depth_queues_pending() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-gate", "obs");
        // Seed a namespace_meta row + standard memory with governance
        // setting `max_reflection_depth: 5` (compiled default) and
        // `require_approval_above_depth: 0` so a depth=1 reflection
        // immediately falls above the threshold.
        let std_mem_id = seed_observation(&conn, "rfl-gate", "std");
        // Manually patch metadata.governance with require_approval_above_depth=0
        // v0.7.0 #1036 (Agent-3 #7) — test fixture seed. Non-version-
        // bumping by design: test isolates a single namespace-standard
        // row; no caller observes the pre-update version. Pinned by
        // `tests/non_version_bumping_sites_1036.rs`.
        let gov_metadata = json!({
            "governance": {
                "write": "any",
                "require_approval_above_depth": 0,
            },
        });
        conn.execute(
            "UPDATE memories SET metadata = json(?1) WHERE id = ?2",
            rusqlite::params![gov_metadata.to_string(), &std_mem_id],
        )
        .unwrap();
        db::set_namespace_standard(&conn, "rfl-gate", &std_mem_id, None).unwrap();
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "t",
                "content": "c",
                "namespace": "rfl-gate",
            }),
            None,
            None,
            None,
            None, // active_keypair — #815 regression coverage uses the dedicated mcp/mod.rs test
        )
        .expect("ok");
        // Approval gate fires before substrate write.
        assert_eq!(resp["status"].as_str(), Some("pending"));
        assert!(resp["pending_id"].is_string());
    }

    // ─── #1338 coverage closure — pre-existing error-path branches ─────
    //
    // The Per-Module Coverage Threshold gate flagged `mcp/tools/reflect.rs`
    // at 92.47% < 95% on PR #1338 because the following 13 lines of
    // production code were never exercised by the existing test suite:
    //
    //   L284-286  auto_export = true → build_post_reflect_hook
    //   L301      Validation pattern arm  (via map_reflect_error_to_wire_string)
    //   L319/327-329  HookVeto pattern arm (via map_reflect_error_to_wire_string)
    //   L341-343  db::set_embedding failure tracing
    //   L348      vector_index.insert on embedding success
    //   L351-354  embedder.embed failure tracing
    //
    // The HookVeto + Database arms are structurally unreachable from
    // `handle_reflect` today (no MCP-side `pre_reflect` hook is wired
    // in, and a SQL fault inside `reflect_with_hooks` would imply a
    // corrupt DB the integration harness can't easily fabricate); the
    // wire-string discipline they pin is exercised through the
    // refactored `map_reflect_error_to_wire_string` helper directly.

    use crate::embeddings::test_support::FailingEmbedder;
    use crate::hnsw::VectorIndex;
    use crate::models::{
        ApproverType, CorePolicy, ExportPolicy, GovernanceLevel, GovernancePolicy,
    };

    /// Seed a namespace governance standard whose policy opts into
    /// `auto_export_reflections_to_filesystem`. Mirrors the helper
    /// used inside `hooks/post_reflect/auto_export.rs::tests` so the
    /// shape of the standard row stays consistent across crates.
    fn enable_auto_export_on_namespace(conn: &rusqlite::Connection, ns: &str) {
        let policy = GovernancePolicy {
            core: CorePolicy {
                write: GovernanceLevel::Any,
                promote: GovernanceLevel::Any,
                delete: GovernanceLevel::Owner,
                approver: ApproverType::Human,
                inherit: true,
                max_reflection_depth: None,
                required_scope: None,
            },
            export: ExportPolicy {
                auto_export_reflections_to_filesystem: Some(true),
            },
            ..Default::default()
        };
        let gov_metadata = json!({
            "agent_id": "ai:test",
            "governance": serde_json::to_value(&policy).unwrap(),
        });
        let std_mem_id = seed_observation(conn, ns, "__standard__");
        conn.execute(
            "UPDATE memories SET metadata = json(?1) WHERE id = ?2",
            rusqlite::params![gov_metadata.to_string(), &std_mem_id],
        )
        .unwrap();
        db::set_namespace_standard(conn, ns, &std_mem_id, None).unwrap();
    }

    /// Test 1 — L284-286: the `auto_export = true` branch fires
    /// `build_post_reflect_hook`. We seed a namespace-standard with
    /// `auto_export_reflections_to_filesystem: Some(true)` so the
    /// resolver inside `handle_reflect` picks the hooked code path
    /// instead of `ReflectHooks::empty()`. Closes coverage on the
    /// three lines of the `if auto_export { ... }` branch body.
    #[test]
    fn auto_export_branch_builds_post_reflect_hook() {
        let (conn, tmp) = fresh_db();
        enable_auto_export_on_namespace(&conn, "rfl-auto-export");
        let src = seed_observation(&conn, "rfl-auto-export", "obs");
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "reflection that fires auto-export hook",
                "content": "body",
                "namespace": "rfl-auto-export",
            }),
            None,
            None,
            None,
            None,
        )
        .expect("auto-export branch must not change reflect success semantics");
        // The handler returns the canonical success envelope regardless
        // of which hook bundle was chosen — auto-export is a Notify-class
        // side-effect, the disk write happens on a detached worker
        // thread (see hooks/post_reflect/auto_export.rs:127).
        assert!(resp["id"].is_string(), "got: {resp}");
        assert_eq!(resp["reflection_depth"].as_i64(), Some(1));
        assert_eq!(resp["namespace"].as_str(), Some("rfl-auto-export"));
    }

    /// Test 2 — L301 (`Validation` arm via helper): substrate-side
    /// validation rejects a source id that contains characters outside
    /// the SPIFFE-style allowlist. The MCP layer's `.as_str()` parse
    /// accepts the string; `db::reflect_with_hooks` then runs
    /// `validate_id` on each source id and returns
    /// `ReflectError::Validation`. The wire-string surfaced is the
    /// substrate's raw reason — no MCP-layer reshape.
    #[test]
    fn substrate_validation_error_propagates_raw_reason() {
        let (conn, tmp) = fresh_db();
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                // Space character — passes MCP `.as_str()` parse but
                // tripwires substrate validate_id's `[A-Za-z0-9_:.@-]`
                // charset gate.
                "source_ids": ["bad id with spaces"],
                "title": "t",
                "content": "c",
            }),
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
        // Substrate's validate_id error text surfaces verbatim — it
        // contains "path-traversal guard" or "characters outside the
        // allowed set" depending on which gate trips first. Either way
        // the source-id prefix the substrate adds (`source_ids[0]:`)
        // appears in the message.
        assert!(
            err.contains("source_ids[0]"),
            "substrate Validation error must surface verbatim with index prefix; got: {err}"
        );
    }

    /// Test 3 — L348: when an embedder succeeds AND a vector index is
    /// supplied, the post-write side-effect inserts into the index.
    /// Pinned so a future refactor can't drop the `idx.insert(...)`
    /// arm without surfacing a behaviour regression.
    #[test]
    fn embedder_success_populates_vector_index() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-vec", "obs");
        let emb = MockEmbedder::new_local().unwrap();
        let idx = VectorIndex::empty();
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "vec-indexed",
                "content": "the in-memory hnsw index sees this",
            }),
            Some(&emb),
            Some(&idx),
            None,
            None,
        )
        .expect("ok");
        let new_id = resp["id"].as_str().unwrap();
        // The new reflection memory must be queryable via the index
        // (cosine-similar to its own embedding ⇒ trivially the top
        // hit). Confirms `idx.insert(...)` ran on the success arm.
        let probe = emb
            .embed("vec-indexed the in-memory hnsw index sees this")
            .unwrap();
        let hits = idx.search(&probe, 1);
        assert_eq!(
            hits.len(),
            1,
            "vector index must have indexed the reflection"
        );
        assert_eq!(hits[0].id, new_id, "top hit must be the new reflection id");
    }

    /// Test 4 — L341-343: `db::set_embedding` failure path is a warn-
    /// log, not fatal. We force the failure by pre-seeding a memory in
    /// the same namespace that has an established embedding dim of
    /// 768 (the nomic mock); the reflection's MiniLM mock produces a
    /// 384-dim vector, so `set_embedding` returns
    /// `EmbeddingDimMismatch` and the handler logs+continues. The
    /// reflection itself still commits successfully.
    #[test]
    fn set_embedding_failure_logs_warn_and_still_returns_ok() {
        let (conn, tmp) = fresh_db();
        // Seed an observation, then attach a 768-dim embedding so the
        // namespace's established dim locks at 768. The reflection
        // we mint immediately after this point will be embedded with
        // the 384-dim MiniLM mock, tripwiring the dim invariant
        // inside set_embedding.
        let src = seed_observation(&conn, "rfl-emb-fail", "obs");
        let stable_seed_embedding: Vec<f32> = (0..768).map(|i| (i as f32) * 0.001).collect();
        db::set_embedding(
            &conn,
            &src,
            &stable_seed_embedding,
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .expect("seed 768-dim embedding");
        let emb = MockEmbedder::new_local().unwrap(); // 384-dim
        // Handle_reflect must succeed end-to-end; the substrate write
        // is independent of the embedding-store side-effect.
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "embedding store will fail",
                "content": "but the reflection still commits",
                "namespace": "rfl-emb-fail",
            }),
            Some(&emb),
            None,
            None,
            None,
        )
        .expect("substrate write succeeds; set_embedding failure is logged not propagated");
        let new_id = resp["id"].as_str().unwrap();
        // The reflection row exists; the embedding column is NULL
        // because set_embedding's dim-invariant check rejected the
        // 384-dim vector before the UPDATE ran.
        let has_emb: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE id = ?1 AND embedding IS NOT NULL",
                rusqlite::params![new_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(
            has_emb, 0,
            "embedding column must be NULL — set_embedding refused the dim-mismatched vector"
        );
    }

    /// Test 5 — L351-354: `embedder.embed` failure path is a warn-log,
    /// not fatal. `FailingEmbedder` always returns `Err`; the handler
    /// must still return the canonical success envelope because the
    /// substrate write already committed before the embedder ran.
    #[test]
    fn embedder_generation_failure_logs_warn_and_still_returns_ok() {
        let (conn, tmp) = fresh_db();
        let src = seed_observation(&conn, "rfl-emb-gen-fail", "obs");
        let emb = FailingEmbedder;
        let resp = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "embedder will refuse",
                "content": "the reflection still commits",
            }),
            Some(&emb),
            None,
            None,
            None,
        )
        .expect("substrate write succeeds; embedder failure is logged not propagated");
        let new_id = resp["id"].as_str().unwrap();
        // Embedding column is NULL — emb.embed returned Err before
        // set_embedding could run.
        let has_emb: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE id = ?1 AND embedding IS NOT NULL",
                rusqlite::params![new_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(has_emb, 0, "embedder.embed Err arm must skip set_embedding");
    }

    // ─── map_reflect_error_to_wire_string — unreachable-from-handler arms ─

    /// Test 6 — L319/327-329 (HookVeto arm): pin the wire-string
    /// discipline for the `HookVeto` variant. The arm is structurally
    /// unreachable from `handle_reflect` today (no MCP-side
    /// `pre_reflect` hook is wired in), but the wire-shape it produces
    /// is part of the stable string-prefix family
    /// (`REFLECTION_DEPTH_EXCEEDED` / `REFLECTION_HOOK_VETO` /
    /// `CALLER_DEPTH_MISMATCH`) that callers + audit emission depend
    /// on. Exercising the mapper directly closes the coverage gap
    /// without contorting `handle_reflect`'s production signature.
    #[test]
    fn issue_3638_map_reflect_error_hook_veto_redacted() {
        let err = db::ReflectError::HookVeto {
            reason: "operator denied".to_string(),
            code: 451,
        };
        let wire = map_reflect_error_to_wire_string(err);
        assert_eq!(wire, "REFLECTION_HOOK_VETO: reflection refused");
        assert!(
            wire.starts_with("REFLECTION_HOOK_VETO"),
            "HookVeto wire shape must lead with the stable slug"
        );
    }

    /// #3638 — `Database` details belong only in operator logs. Also
    /// structurally unreachable from `handle_reflect` today (a SQL
    /// fault inside the atomic reflect transaction implies a corrupt
    /// DB the test harness can't fabricate cleanly); exercising the
    /// mapper covers the production line.
    #[test]
    fn issue_3638_map_reflect_error_database_redacted() {
        let err = db::ReflectError::Database("disk I/O error: device busy".to_string());
        let wire = map_reflect_error_to_wire_string(err);
        assert_eq!(wire, "REFLECTION_FAILED: reflection could not be completed");
    }

    /// Test 8 — `Validation` arm passthrough through the helper. The
    /// MCP layer surfaces substrate validation errors verbatim — pin
    /// the no-reshape discipline.
    #[test]
    fn map_reflect_error_validation_passthrough() {
        let err = db::ReflectError::Validation("title cannot be empty".to_string());
        let wire = map_reflect_error_to_wire_string(err);
        assert_eq!(wire, "title cannot be empty");
    }

    /// Test 9 — `SourceNotFound` arm formatting. The MCP layer
    /// prefixes the id with `"source memory not found: "`.
    #[test]
    fn map_reflect_error_source_not_found_format() {
        let err = db::ReflectError::SourceNotFound("11111111-2222".to_string());
        let wire = map_reflect_error_to_wire_string(err);
        assert_eq!(wire, "source memory not found: 11111111-2222");
    }

    /// Test 10 — `DepthExceeded` arm formatting. Stable error string
    /// shape; Task 5/8 audit emission keys off this prefix.
    #[test]
    fn issue_3638_map_reflect_error_depth_exceeded_redacted() {
        let err = db::ReflectError::DepthExceeded {
            attempted: 6,
            cap: 5,
            namespace: "research".to_string(),
        };
        let wire = map_reflect_error_to_wire_string(err);
        assert_eq!(
            wire,
            "REFLECTION_DEPTH_EXCEEDED: reflection depth limit exceeded"
        );
        assert!(wire.starts_with("REFLECTION_DEPTH_EXCEEDED"));
    }

    /// #3638 — a reflection is a WRITE into the target namespace, and the
    /// caller is admitted by the namespace standard's `write` level BEFORE
    /// the substrate resolves that standard (an admin-context read of a
    /// possibly PRIVATE row) to derive the depth cap. A tenant the standard
    /// does not admit gets the governance refusal every write surface
    /// renders — never `REFLECTION_DEPTH_EXCEEDED`, and no
    /// `reflection.depth_exceeded` audit row is minted for the attempt — so
    /// the cap's outcome is no longer a 1-bit oracle on a policy the tenant
    /// cannot read. Allowed-path controls: the OWNER the standard admits
    /// reflects into it, and a tenant reflecting into an ungoverned namespace
    /// is byte-identical to before.
    #[test]
    fn write_admission_precedes_the_private_depth_cap_3638() {
        let _agent_id_env = crate::identity::agent_id_env_test_lock();
        let _mode = crate::config::lock_permissions_mode_for_test();
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Enforce,
        );
        let (conn, tmp) = fresh_db();
        let attacker = "ai:attacker-3638";
        let victim = "ai:victim-3638";
        let src = seed_observation(&conn, "attacker-3638/sources", "readable source");
        // The victim's PRIVATE standard: owner-only writes, a cap of 0 so the
        // pre-#3638 path would have refused the tenant on the cap.
        let std_id = seed_observation(&conn, "victim-3638/standards", "private standard");
        let std_meta = json!({
            "agent_id": victim,
            "scope": "private",
            "governance": {"write": "owner", "max_reflection_depth": 0},
        });
        conn.execute(
            "UPDATE memories SET metadata = json(?1) WHERE id = ?2",
            rusqlite::params![std_meta.to_string(), &std_id],
        )
        .unwrap();
        db::set_namespace_standard(&conn, "victim-3638/private", &std_id, None).unwrap();
        let audit_rows = |conn: &rusqlite::Connection| -> i64 {
            conn.query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = 'reflection.depth_exceeded'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0)
        };
        let before = audit_rows(&conn);
        // The tenant names the victim's namespace as the target.
        let err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src.clone()],
                "title": "probe",
                "content": "probe",
                "namespace": "victim-3638/private",
                "agent_id": attacker,
            }),
            None,
            None,
            None,
            None,
        )
        .expect_err("#3638: a tenant the standard does not admit is refused");
        assert!(
            err.starts_with(&crate::governance::deny_message(
                REFLECT_ACTION,
                crate::governance::DenyGate::Governance,
                "",
            )),
            "#3638: refused at write admission, not at the cap: {err}"
        );
        assert!(
            !err.contains("REFLECTION_DEPTH_EXCEEDED"),
            "#3638: the cap's outcome must not be reachable by a tenant the standard refuses: {err}"
        );
        assert_eq!(
            audit_rows(&conn),
            before,
            "#3638: no depth-exceeded audit row for a write that was never admitted"
        );

        // Allowed path: the owner the standard admits reaches the cap — the
        // cap is HIS to observe (0 => depth 1 is refused there, as before).
        let owner_err = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src.clone()],
                "title": "owner probe",
                "content": "owner probe",
                "namespace": "victim-3638/private",
                "agent_id": victim,
            }),
            None,
            None,
            None,
            None,
        )
        .expect_err("cap 0 refuses depth 1 for the admitted owner");
        assert!(
            owner_err.starts_with("REFLECTION_DEPTH_EXCEEDED"),
            "#3638: the admitted owner is governed by the cap: {owner_err}"
        );
        // Allowed path: an ungoverned target is byte-identical to before.
        let ok = handle_reflect(
            &conn,
            tmp.path(),
            &json!({
                "source_ids": [src],
                "title": "free",
                "content": "free",
                "namespace": "attacker-3638/free",
                "agent_id": attacker,
            }),
            None,
            None,
            None,
            None,
        )
        .expect("#3638: an ungoverned namespace still admits the tenant");
        assert_eq!(ok["reflection_depth"].as_i64(), Some(1));
        crate::config::clear_permissions_mode_override_for_test();
    }
}
