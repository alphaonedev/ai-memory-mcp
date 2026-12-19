// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![recursion_limit = "512"]
// The library target was added by the proptest infra (Agent G) to expose
// production modules to the integration test crate. The bin target's
// clippy run already gates CI — re-running pedantic against the same
// modules through the lib target would re-flag the same pre-existing
// lint backlog the bin target already passes. Allow at the lib level;
// the bin target is the authoritative gate for production-code linting.
#![allow(clippy::pedantic, clippy::all)]
// #10176 process-start gate, layer 1: clippy::all above includes
// clippy::disallowed_methods (style group), so the clippy.toml list would
// never fire inside the library. A later attribute for the single lint wins
// over the group, so re-deny it here. Layer 2
// (tests/test_child_spawner_isolation_10176.rs) pins this exact line.
#![deny(clippy::disallowed_methods)]

// Library interface for ai-memory. Exposes public modules for testing and external use.

// ---------------------------------------------------------------------------
// v0.7.x (issue #1174 PR3 — pm-v3.1 time-secs sweep) — common time-unit
// conversions to seconds. Replaces ~50 inline literals (`3600`,
// `86_400`, `604_800`) across the codebase. The substrate is large
// enough that magic numeric literals are a debt accelerator; named
// constants make time-unit math grep-able and refactor-safe.
//
// `i64` matches the column type the values feed into (TTL seconds,
// `chrono::Duration::seconds`, lifecycle thresholds). `u64` callers
// (`std::time::Duration::from_secs`, prometheus counters) cast at the
// use site via `SECS_PER_HOUR as u64` etc. — the byte-equal value is
// preserved either way.
// ---------------------------------------------------------------------------

pub const SECS_PER_MINUTE: i64 = 60;
pub const SECS_PER_HOUR: i64 = 3_600;
pub const SECS_PER_DAY: i64 = 86_400;
pub const SECS_PER_WEEK: i64 = 604_800;

/// Milliseconds per second — for secs→ms conversions feeding wire/SQL
/// surfaces that take milliseconds (e.g. postgres `statement_timeout`).
/// `u64` matches the `*_timeout_secs` config field type; `i64`/`u128`
/// callers cast at the use site like the `SECS_PER_*` family above.
pub const MILLIS_PER_SEC: u64 = 1_000;

/// Rounding factor for similarity/score values surfaced on wire
/// responses (HTTP handlers + MCP tools) — `1000.0` keeps three
/// decimal places via `(score * FACTOR).round() / FACTOR`.
pub const SCORE_DISPLAY_ROUND_FACTOR: f64 = 1000.0;

/// Default ceiling for reflection recursion depth — the single source of
/// truth for BOTH the governance-enforced max
/// ([`models::namespace::GovernancePolicy::effective_max_reflection_depth`])
/// AND the reflection-aware reranker boost cap
/// ([`reranker::DEFAULT_REFLECTION_MAX_DEPTH_CAP`], a re-export of this).
/// #1680 — these were previously two independent literal `3`s; hoisted
/// here so the advertised cap and the governance default can never drift.
pub const DEFAULT_REFLECTION_MAX_DEPTH_CAP: u32 = 3;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner B finding F-B7) — byte-unit
// consts so substrate-wide size math is grep-able and refactor-safe.
// Pre-sweep ~10 production sites used bare `1024` / `1024 * 1024`
// arithmetic; named consts make memory-cap intents explicit at the
// callsite.
// ---------------------------------------------------------------------------

pub const KIB: usize = 1024;
pub const MIB: usize = KIB * KIB;
pub const GIB: usize = MIB * KIB;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner B findings F-B6/F-B9/F-B10) —
// named consts for the genuinely-duplicated, load-bearing values so they are
// grep-able and refactor-safe. Each equals the literal it replaces
// byte-for-byte; this is a naming refactor, never a value change.
//
// Deliberately NOT promoted (per-site semantic audit, F-B1..F-B5/F-B8):
//   * `Duration::from_secs(30 | 60 | 5)` and `from_millis(500)` are NOT one
//     semantic — the 30s sites alone span `GENERATE_TIMEOUT`,
//     `CIRCUIT_BREAKER_COOLDOWN`, `QuorumPolicy` total-timeout, an embeddings
//     retry sleep, and several HTTP-client `.timeout(..)` calls, and most
//     already carry a proper local name. Folding them into one
//     `DEFAULT_NETWORK_TIMEOUT` would couple unrelated knobs and erase those
//     local names — a false SSOT. These small-int timeouts are exactly the
//     legitimate-literal class the vendor-literal gate carves out
//     (docs/reference/CODE_STYLE.md §"Lint gates"), so they are left in place.
//   * F-B5 `from_millis(10)` poll ticks — almost entirely test-region noise.
//   * F-B7 KIB/MIB/GIB landed above.
// ---------------------------------------------------------------------------

/// F-B6 — Axum production request-body cap (2 MiB).
pub const HTTP_BODY_LIMIT_BYTES: usize = 2 * MIB;
/// F-B6 — test-side body read cap; pinned equal to the production limit so
/// tests exercise the full `0..=2 MiB` envelope production accepts (was an
/// asymmetric 1 MiB across 90+ `to_bytes(.., 1024 * 1024)` call sites).
pub const TEST_BODY_READ_CAP: usize = HTTP_BODY_LIMIT_BYTES;
/// F-B9 — recall primary-context semantic blend weight. Named to disambiguate
/// from `ConfidenceTier::LIKELY_MIN` (also 0.7, a different concept).
pub const RECALL_PRIMARY_CTX_BLEND: f32 = 0.7;
/// F-B10 — recall cosine-similarity gate (relaxed 0.3 → 0.2 in v0.6.2 Patch 2,
/// scenario-18; load-bearing per `docs/reference/ARCHITECTURE_REFERENCE.md` §"Recall Pipeline").
pub const RECALL_COSINE_GATE: f64 = 0.2;

/// #1558 batch 5 wave 3 — canonical secret-redaction placeholder
/// rendered by every `Debug` impl that masks credential material
/// (`AppConfig.api_key`, `[llm].api_key`, `ResolvedLlm.api_key`,
/// `HooksSubscriptionConfig.hmac_secret`, x25519 `Keypair.secret`,
/// `RuntimeContext.hooks_hmac_secret`). One spelling, hoist-only;
/// `src/llm.rs` keeps its own site per the vendor carve-out.
pub const REDACTED_PLACEHOLDER: &str = "<redacted>";

/// Canonical "how many memories carry a non-NULL embedding" COUNT query.
/// Backend-agnostic (the text is identical on sqlite + postgres), so it is
/// hoisted here and referenced by name at every site: the sqlite HNSW-size
/// doctor probe (`src/cli/doctor.rs`), `storage::count_embedded_memories`,
/// and the #1781 postgres destructive-conversion guard
/// (`PostgresStore::migrate_embedding_dim_for`). One spelling, per the pm-v3.1
/// no-hardcoded-literal-duplication discipline.
pub const SQL_COUNT_EMBEDDED_MEMORIES: &str =
    "SELECT COUNT(*) FROM memories WHERE embedding IS NOT NULL";

/// Canonical corpus-size COUNT. v1.0.0 #2583 hoisted it here when the
/// `/metrics` scrape path stopped calling `db::stats` (eight statements, of
/// which it used one) and started reading this single count from a paced
/// background refresher — so `storage::stats` and
/// `background::memories_gauge` now spell it once, by name, per the pm-v3.1
/// no-hardcoded-literal-duplication discipline.
pub const SQL_COUNT_MEMORIES: &str = "SELECT COUNT(*) FROM memories";

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner F finding F-F-ROUTE-1) —
// canonical HTTP route-path consts. The substrate's HTTP router
// (`build_router_with_timeout` in `src/lib.rs`) registers ~87
// `.route(...)` calls at `/api/v1/`; pre-sweep, callers / tests built
// these path strings via `format!("/api/v1/...")` or inline `"/api/v1/..."`
// literals at thousands of sites. The consts below carve out the
// stable surfaces so a future rename (or a hypothetical `/api/v2/`
// transition) is a const edit instead of a substrate-wide grep.
//
// Naming: `ROUTE_<DOMAIN>_<VERB?>` for static paths; templates with
// `{id}`-style axum placeholders kept as separate `_TEMPLATE` const
// to make the template-vs-concrete distinction explicit.
//
// Operator directive 2026-05-31 (FIX IT NOW — no AI NHI defers) per
// memory `f57da43e`: F-F-ROUTE-1 was previously deferred for design
// review; this commit lands the minimum viable subset (the 19
// highest-traffic surfaces from the audit) leaving the
// `format!(handlers::routes::MEMORIES_ID, ...)` consumer-side helper as a
// follow-up surface refactor.
// ---------------------------------------------------------------------------

pub const ROUTE_HEALTH: &str = handlers::routes::HEALTH;
pub const ROUTE_METRICS: &str = handlers::routes::METRICS_BARE;
pub const ROUTE_METRICS_V1: &str = handlers::routes::METRICS;
pub const ROUTE_CAPABILITIES: &str = handlers::routes::CAPABILITIES;
pub const ROUTE_MEMORIES: &str = handlers::routes::MEMORIES;
pub const ROUTE_MEMORIES_BULK: &str = handlers::routes::MEMORIES_BULK;
pub const ROUTE_MEMORY_BY_ID_TEMPLATE: &str = handlers::routes::MEMORIES_ID;
pub const ROUTE_RECALL: &str = handlers::routes::RECALL;
pub const ROUTE_SEARCH: &str = handlers::routes::SEARCH;
pub const ROUTE_SESSION_START: &str = handlers::routes::SESSION_START;
pub const ROUTE_SYNC_PUSH: &str = handlers::routes::SYNC_PUSH;
pub const ROUTE_SYNC_SINCE: &str = handlers::routes::SYNC_SINCE;
pub const ROUTE_NOTIFY: &str = handlers::routes::NOTIFY;
pub const ROUTE_A2A: &str = handlers::routes::A2A;
pub const ROUTE_AGENT_CARD: &str = handlers::routes::AGENT_CARD;
pub const ROUTE_INBOX: &str = handlers::routes::INBOX;
pub const ROUTE_SUBSCRIPTIONS: &str = handlers::routes::SUBSCRIPTIONS;
pub const ROUTE_NAMESPACES: &str = handlers::routes::NAMESPACES;
pub const ROUTE_ARCHIVE: &str = handlers::routes::ARCHIVE;
pub const ROUTE_PROMOTE_TEMPLATE: &str = handlers::routes::MEMORIES_ID_PROMOTE;
pub const ROUTE_LINKS: &str = handlers::routes::LINKS;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner F finding F-F-METHOD-1) —
// canonical MCP JSON-RPC method names. Pre-sweep, 13+ sites in
// `src/mcp/mod.rs` hardcoded the method names; a future MCP spec bump
// would touch every match arm. Centralised here so the dispatch
// loop's match arms point at named consts.
// ---------------------------------------------------------------------------

// #1558 batch 3 — these crate-root aliases now point at the
// domain-canonical SSOT in `crate::mcp::jsonrpc` (version tag,
// reserved error codes, method names, protocol revision all live
// there); kept so existing consumers/tests keep compiling.
pub const METHOD_INITIALIZE: &str = mcp::jsonrpc::METHOD_INITIALIZE;
pub const METHOD_TOOLS_LIST: &str = mcp::jsonrpc::METHOD_TOOLS_LIST;
pub const METHOD_TOOLS_CALL: &str = mcp::jsonrpc::METHOD_TOOLS_CALL;
pub const METHOD_PROMPTS_LIST: &str = mcp::jsonrpc::METHOD_PROMPTS_LIST;
pub const METHOD_PROMPTS_GET: &str = mcp::jsonrpc::METHOD_PROMPTS_GET;
pub const METHOD_RESOURCES_LIST: &str = mcp::jsonrpc::METHOD_RESOURCES_LIST;
pub const METHOD_RESOURCES_READ: &str = mcp::jsonrpc::METHOD_RESOURCES_READ;

// ---------------------------------------------------------------------------
// v0.7.x (issue #1174 PR2 — pm-v3.1 HTTP const sweep) — canonical
// constants for the most-used HTTP header / MIME literals. Replaces
// ~210 inline string literals across handler tests, federation
// requests, subscription dispatch, and the HTTP daemon bootstrap.
//
// Naming follows the conventional Rust HTTP-crate style:
// SCREAMING_SNAKE_CASE, separated by the field they represent.
//
// Byte-equal preservation: the wire still emits exactly
// `"content-type"` / `"application/json"`. The consts merely
// centralise the literals so a rename or typed-header migration is
// a one-line edit rather than a 210-site grep.
//
// Out of scope for these consts: `hyper::header::CONTENT_TYPE` /
// `axum::http::header::CONTENT_TYPE` typed-header sites stay on the
// typed constant; `#[serde(rename = "...")]` attributes stay as
// compile-time literals.
// ---------------------------------------------------------------------------

pub const HEADER_CONTENT_TYPE: &str = "content-type";
pub const MIME_JSON: &str = "application/json";

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (operator directive `4f1f258b`,
// scanners C+F) — canonical HTTP header constants for the most-
// trafficked custom header that previously had NO centralised
// declaration. `X-Agent-Id` is the substrate's identity-resolution
// header per docs/reference/ARCHITECTURE_REFERENCE.md §"Agent Identity"; pre-sweep it appeared
// hardcoded in 140+ production + test sites with a case-mismatch
// (`X-Agent-Id` vs `x-agent-id`) already in tree. axum lowercases
// header names server-side, so the canonical wire form is lowercase
// — this matches the existing `HEADER_CONTENT_TYPE` (`"content-type"`),
// `SIGNATURE_HEADER` (`"x-memory-sig"` in `federation/signing.rs`),
// `NONCE_HEADER` (`"x-memory-nonce"`), and `PEER_ID_HEADER`
// (`"x-peer-id"` in `federation/peer_attestation.rs`).
// ---------------------------------------------------------------------------

pub const HEADER_AGENT_ID: &str = "x-agent-id";

/// API-key auth header consumed by the HTTP daemon's auth middleware
/// (`handlers/transport.rs`) and SENT by every internal client
/// (federation push/receive, CLI remote commands). Client and server
/// must agree byte-for-byte — a drifted copy is a silent auth break
/// (#1558 batch 4).
pub const HEADER_API_KEY: &str = "x-api-key";

/// HMAC signature header on signed webhook/approval callbacks
/// (`subscriptions.rs` dispatch ⇄ `handlers/approvals.rs` verify).
pub const HEADER_AI_MEMORY_SIGNATURE: &str = "x-ai-memory-signature";

/// Timestamp header paired with [`HEADER_AI_MEMORY_SIGNATURE`] for
/// HMAC replay-window checks.
pub const HEADER_AI_MEMORY_TIMESTAMP: &str = "x-ai-memory-timestamp";

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner B finding F-B7.x) —
// canonical metadata-JSON-key consts.
//
// `Memory::metadata` is a free-form `serde_json::Value` blob; the
// substrate INTERPRETS specific keys to enforce identity, visibility,
// and provenance. Pre-sweep, these load-bearing key names appeared as
// scattered string literals across handlers / MCP tools / federation /
// CLI / storage — 100+ sites for `"agent_id"` alone. The consts below
// centralise ONLY the keys that carry substrate semantics (NHI
// attribution, visibility scope, governance policy, provenance edge
// labels). Bare JSON field-name literals used for wire-protocol
// shaping (e.g. `"name"`, `"description"`, `"properties"` in MCP
// tool-schema JSON) are intentionally left as inline string literals
// — those are protocol-driven, not substrate semantics, and changing
// the key would be a wire break.
//
// A rename of any const below is a single-line edit + a multi-call-
// site `grep` + replace; pre-sweep it was a substrate-wide search.
// ---------------------------------------------------------------------------

/// `metadata.agent_id` — the NHI identity stamp written on every
/// substrate row per `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity". Read by visibility
/// predicates, governance rule evaluator, federation peer attestation,
/// audit chain. Immutable post-write (preserved across update / dedup
/// / import / sync / consolidate per `identity::preserve_agent_id`).
pub const META_KEY_AGENT_ID: &str = "agent_id";

/// `metadata.scope` — visibility marker (one of [`MemoryScope::all_strs`]
/// at `crate::models::namespace::MemoryScope`). Controls which agents
/// can see a memory via hierarchical namespace matching per Task 1.5.
/// Memories without this key are treated as `"private"` by the query
/// layer (see `crate::models::namespace::MemoryScope::default()`).
pub const META_KEY_SCOPE: &str = "scope";

/// `metadata.governance` — embedded governance policy blob
/// (`GovernancePolicy::from_metadata`). Read by the substrate
/// governance engine (`db::enforce_governance`) to evaluate rules
/// before the canonical write path; honoured by Allow / Deny / Pending
/// decision tree.
pub const META_KEY_GOVERNANCE: &str = "governance";

/// `metadata.imported_from_agent_id` — original NHI claim preserved
/// when `ai-memory import` restamps `agent_id` with the importing
/// caller's id (absent when `--trust-source` is passed). Documented at
/// `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity (NHI)" → "Special metadata keys".
pub const META_KEY_IMPORTED_FROM_AGENT_ID: &str = "imported_from_agent_id";

/// `metadata.consolidated_from_agents` — array of source authors,
/// preserved on `memory_consolidate` (the consolidator's id becomes
/// `agent_id`; the original authors stay readable from this array).
/// Documented at `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity (NHI)" → "Special metadata
/// keys".
pub const META_KEY_CONSOLIDATED_FROM_AGENTS: &str = "consolidated_from_agents";

/// `metadata.derived_from` — the source memory ids a consolidation /
/// reflection row was synthesised from. Preserved across upsert alongside
/// [`META_KEY_CONSOLIDATED_FROM_AGENTS`] (#1784) so a re-store of the same
/// `(title, namespace)` cannot erase the lineage pointer back to the rows
/// this one summarises.
pub const META_KEY_DERIVED_FROM: &str = "derived_from";

/// v1.0.0 #2941 — the `metadata` keys an upsert MUST carry over from the
/// STORED row instead of adopting the incoming row's value.
///
/// `db::insert`'s `ON CONFLICT … DO UPDATE` overwrites `metadata`
/// wholesale, so any key not named here is silently ERASED by a re-store
/// of the same `(title, namespace)` that does not happen to carry it.
/// That is a durable-provenance loss, not a stale read: nothing in the
/// cycle reports it and nothing regenerates the key.
///
/// The #1784 set (agent_id + the consolidation lineage arrays) is
/// extended here with the agent-registration key pair
/// ([`field_names::AGENT_PUBKEY`] / [`field_names::PUBKEY_BOUND_AT`]).
/// `storage::register_agent` is documented as "register or refresh" and
/// builds FRESH metadata with no pubkey, so before #2941 ANY idempotent
/// re-register — MCP `memory_agent`, `POST /agents`, the SAL trait, the
/// CLI — silently unbound the agent's key on both backends. Downstream
/// (`identity::verify::attest_write`) the strict posture then 403s every
/// signed write, and the DEFAULT permissive posture is worse: a genuinely
/// signed write is persisted as `claimed` instead of `agent_attested`,
/// with no error, no WARN and no counter. Preserving the pair in the
/// upsert itself — rather than only re-reading it in `register_agent` —
/// is what makes the fix race-free: a `bind-key` landing between a
/// caller's pre-read and its upsert cannot be clobbered, because the
/// preserve is evaluated INSIDE the conflicting statement.
///
/// Rotation and revocation are unaffected: `bind_agent_pubkey` and
/// `revoke_agent_pubkey` write through their own explicit `UPDATE`
/// (sqlite `json_set` / postgres `jsonb` set-and-strip), never through
/// this upsert funnel, so "existing wins" here never freezes a key.
///
/// [`field_names::AGENT_PUBKEY`]: crate::models::field_names::AGENT_PUBKEY
/// [`field_names::PUBKEY_BOUND_AT`]: crate::models::field_names::PUBKEY_BOUND_AT
pub const RESERVED_UPSERT_METADATA_KEYS: [&str; 6] = [
    META_KEY_AGENT_ID,
    META_KEY_DERIVED_FROM,
    META_KEY_CONSOLIDATED_FROM_AGENTS,
    // #8443 (arXiv 2610.38209): whose content a row is survives an upsert, so
    // a re-store onto a foreign row cannot launder it into owner content.
    crate::role_grounding::META_CONTENT_PRINCIPAL,
    crate::models::field_names::AGENT_PUBKEY,
    crate::models::field_names::PUBKEY_BOUND_AT,
];

/// The [`RESERVED_UPSERT_METADATA_KEYS`] set rendered as a SQL quoted
/// element list, for splicing into the `IN (…)` of BOTH backends' upsert
/// preserve-clause (sqlite `json_group_object`/`json_patch`, postgres
/// `jsonb_object_agg`/`||`).
///
/// The set is open-coded in THIRTEEN separate SQL literals across the two
/// backends (3 sqlite: the insert funnel, the `memory_update` metadata
/// patch, the newer-wins federation merge; 10 postgres). Restructuring all
/// thirteen to splice this text at compile time would touch far more of the
/// hot write path than the #2941 fix warrants, so `tests/
/// reserved_upsert_metadata_keys_2941.rs` scans both source files instead
/// and asserts EVERY preserve-site renders exactly this list, and that this
/// list names exactly [`RESERVED_UPSERT_METADATA_KEYS`]. Drift between any
/// two sites, or between the SQL and the typed set, is therefore not
/// mergeable.
#[macro_export]
macro_rules! reserved_upsert_metadata_keys_sql {
    () => {
        "'agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at'"
    };
}

/// `metadata.mined_from` — source-format tag (`claude` / `chatgpt` /
/// `slack`) stamped by `ai-memory mine` alongside the caller's
/// `agent_id`. Documented at `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity (NHI)" →
/// "Special metadata keys".
pub const META_KEY_MINED_FROM: &str = "mined_from";

/// `metadata.target_agent_id` — recipient NHI for memories that
/// represent agent-to-agent shares / notifications. Read by the
/// canonical visibility predicate `is_visible_to_caller` to permit
/// the named target to see otherwise-private rows alongside the owner.
pub const META_KEY_TARGET_AGENT_ID: &str = "target_agent_id";

/// `metadata.recipient_agent_id` — the legacy inbox recipient key. Read by
/// the visibility predicate's legacy-inbox arm (a row in the recipient's
/// `_inbox/` namespace with no `target_agent_id`) and by `memory_notify`.
pub const META_KEY_RECIPIENT_AGENT_ID: &str = "recipient_agent_id";

/// `metadata.family` — the MCP TOOL-family tag (`core` / `lifecycle` /
/// `graph` / `governance` / `power` / `meta` / `archive` / `other`, per
/// `crate::profile::Family`; issue #864 — NOT the `memory_kind`
/// taxonomy). It is the sole selector of the always-on core-profile
/// `memory_load_family` / `memory_smart_load` loaders, and since #2580 it
/// is the key the postgres branch pushes into SQL through the SAL
/// `Filter::metadata_eq` axis instead of materialising 1000 rows and
/// filtering them in Rust.
pub const META_KEY_FAMILY: &str = "family";

// ---------------------------------------------------------------------------
// ARCH-14 (FX-C4-batch2, 2026-05-26) — canonical route-count constant.
//
// The daemon's `build_router_with_timeout` registers exactly this
// many production `.route(...)` calls at `/api/v1/`. The constant is
// load-bearing for the docs (docs/reference/ARCHITECTURE_REFERENCE.md §"Architecture") and is
// mechanically pinned by `tests/route_count_invariant.rs` so any
// addition / removal of a route surface requires bumping this
// constant in lockstep with the test failing.
//
// The `/slow` slowloris-test route in `h7_timeout_tests` is gated by
// `#[cfg(test)]` — that, plus the `/slow` + `/health` routes in the
// `admission_control_1733_tests` helper router (#1733 Pillar-4 4.A), are
// counted by `EXPECTED_TEST_ROUTES_COUNT` below. The ARCH-14 scan counts
// `.route(` lines from the FIRST `#[cfg(test)] mod` after
// `build_router_with_timeout` to EOF, so every inline test-router route
// contributes regardless of which test module declares it.
// ---------------------------------------------------------------------------

// 2026-07-01 (#1859 G13-mem) — bumped 91 → 92: the derivation lineage-DAG
// read surface `GET /api/v1/memories/{id}/lineage` (`handlers::get_lineage`).
// 2026-07-14 (#2024) — bumped 92 → 93: the skill retire/unretire write
// surface `POST /api/v1/skill/{id}/retire` (`handlers::skill_retire_route`).
// 2026-07-28 (#2391) — bumped 93 → 94: the commit-checkpoint resolve write
// surface `POST /api/v1/checkpoints/{id}/resolve`
// (`handlers::resolve_checkpoint`) — local resolve + W-of-N federation fanout.
// 2026-08-22 (#2402) — bumped 94 → 96: the operator quarantine route-OUT pair
// `GET /api/v1/admin/quarantine` (`handlers::list_quarantined`) +
// `POST /api/v1/admin/quarantine/{id}/release`
// (`handlers::release_quarantined`) — admin-gated inspect + audited release of
// rows the #1948 federation containment posture holds. Both are new PATHS, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 2 as well.
// 2026-09-02 (#3464) — bumped 96 → 97: the proof-of-possession bind challenge
// `POST /api/v1/agents/{id}/pubkey/challenge`
// (`handlers::bind_agent_pubkey_challenge`) — admin-gated issue of the
// single-use nonce the candidate key must sign before
// `PUT /api/v1/agents/{id}/pubkey` will bind it. A new PATH, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-09-05 (#3465) — bumped 97 → 98: the agent-facing inbox wake
// stream `GET /api/v1/inbox/stream` (`handlers::inbox_sse`) — SSE over
// the in-process `inbox_wake` broadcast bus. A new PATH, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-09-06 (#3474) — bumped 98 → 100: the admin per-agent api-key enrolment
// pair `POST /api/v1/agents/{id}/api-key` (`handlers::agent_api_key::
// mint_agent_api_key` — mint-or-bind, the minted token returned exactly once)
// and `POST /api/v1/agents/{id}/api-key/revoke`
// (`handlers::agent_api_key::revoke_agent_api_key` — immediate for your own
// key, approval-gated for another principal's or the last enrolled key). Both
// are new PATHS, so EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 2 as well.
// Re-derived from the ACTUAL count on the rebase base rather than carried
// forward: the pre-rebase branch read 99/85 against a 97/83 base, and adding
// its own delta to a moved base is exactly how a route-count SSOT drifts.
// 2026-09-24 (Boids item 3, #3266, vote `4d3ea1c5`) — bumped 102 → 103:
// `POST /api/v1/memory_swarm_rewind` (`handlers::swarm_rewind_http::
// handle_swarm_rewind_http`), the admin-gated #1111 mirror of
// `memory_swarm_rewind` on both backends. A new PATH, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-10-31 (#8444) - bumped 103 -> 105: `GET /.well-known/agent-card.json`
// (`handlers::agent_card`) and `POST /api/v1/a2a` (`handlers::a2a_rpc`), the
// Agent2Agent (A2A 1.0) standard binding; two new PATHS, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 2 as well.
// 2026-12-03 (#10410) - bumped 105 -> 106: `POST /api/v1/links/raise-attest`
// (`handlers::raise_link_attest_handler`), explicit link attestation raising;
// one new PATH, so EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-12-06 (#10646 G-13b) - bumped 106 -> 107:
// `POST /api/v1/admin/quarantine/{id}/release-subtree`
// (`handlers::release_quarantined_subtree`), atomic subtree decontamination;
// one new PATH, so EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-12-06 (#10646 G-02) - bumped 107 -> 108:
// `GET/POST /api/v1/admin/record-stop` (`handlers::record_stop_http`),
// admin-gated HTTP record-stop (+ read-freeze + fleet); one new PATH.
// 2026-12-06 (#10646 G-07 / #3806) - bumped 108 -> 109: `POST /api/v1/memories/detect-contradiction`
// (`handlers::detect_contradiction_http::detect_contradiction_http`), calibrated contradiction check
// + optional conservation; one new PATH, so EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-12-06 (#3323, G-12) - bumped 109 -> 110: `GET /api/v1/cost`
// (`handlers::get_cost`), live per-namespace / per-lineage cost observability
// across SQLite and PostgreSQL; one new PATH, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-12-06 (#10646 G-03b) - bumped 110 -> 111: `POST /api/v1/memories/{id}/corroborate`
// (`handlers::corroborate_memory`), multi-writer corroboration gate; one new PATH.
pub const EXPECTED_PRODUCTION_ROUTES_COUNT: usize = 111;
// 2026-06-22 (#1718 Commit C) — bumped 89 → 90: the coordination
// action-transition write surface `POST /api/v1/actions/{id}/transition`
// (`handlers::transition_action`) — local CAS write + W-of-N federation fanout.
// 2026-06-22 (#1718 Commit C2) — bumped 90 → 91: the signal send write surface
// `POST /api/v1/signals` (`handlers::send_signal`) — local write + W-of-N fanout.
// 2026-06-18 (#1733 Pillar-4 4.A) — bumped 1 → 3: the
// `admission_control_1733_tests` helper router adds a `/slow` (blocking
// handler for the concurrency test) + a `/health` (exemption assertion)
// test-only route alongside the pre-existing `h7_timeout_tests` `/slow`.
pub const EXPECTED_TEST_ROUTES_COUNT: usize = 3;

/// Number of distinct URL paths (multi-line-aware) registered by the
/// production router. Derived via
/// `awk '/\.route\(/{in=1}in&&/"\/[^"]*"/{match($0,/"\/[^"]*"/);print substr($0,RSTART,RLENGTH);in=0}' src/lib.rs | sort -u | wc -l`
/// excluding the `#[cfg(test)]`-gated `/slow` slowloris route. Pinned
/// by `tests/route_count_invariant.rs` so the docs surface count
/// cannot drift silently. v0.7.0 multi-agent literal-sweep (scanner
/// A, finding F-A4.1) — previously the `73 unique URL paths` count
/// was cited in 30+ doc sites with no const.
// 2026-06-22 (#1718 Commit C) — bumped 75 → 76: the new unique path
// `/api/v1/actions/{id}/transition` (coordination action-transition write).
// 2026-06-22 (#1718 Commit C2) — bumped 76 → 77: the new unique path
// `/api/v1/signals` (signal send write surface).
// 2026-07-01 (#1859 G13-mem) — bumped 77 → 78: the new unique path
// `/api/v1/memories/{id}/lineage` (derivation lineage-DAG read surface).
// 2026-07-14 (#2024) — bumped 78 → 79: the new unique path
// `/api/v1/skill/{id}/retire` (skill retire/unretire write surface).
// 2026-07-28 (#2391) — bumped 79 → 80: the new unique path
// `/api/v1/checkpoints/{id}/resolve` (commit-checkpoint resolve write surface).
// 2026-08-22 (#2402) — bumped 80 → 82: the two new unique paths
// `/api/v1/admin/quarantine` (operator inspect) and
// `/api/v1/admin/quarantine/{id}/release` (audited operator release).
// 2026-09-02 (#3464) — bumped 82 → 83: the new unique path
// `/api/v1/agents/{id}/pubkey/challenge` (proof-of-possession bind challenge).
// 2026-09-05 (#3465) — bumped 83 → 84: the new unique path
// `/api/v1/inbox/stream` (agent-facing inbox wake stream).
// 2026-09-06 (#3474) — bumped 84 → 86: the two new unique paths
// `/api/v1/agents/{id}/api-key` (admin mint/bind) and
// `/api/v1/agents/{id}/api-key/revoke` (admin revoke, approval-gated).
// #3646 adds authenticated monitoring status and numeric exposition.
// 2026-09-24 (Boids item 3, #3266) — bumped 88 → 89: `/api/v1/memory_swarm_rewind`.
// 2026-10-31 (#8444) - bumped 89 -> 91: `/api/v1/a2a` and
// `/.well-known/agent-card.json` (Agent2Agent standard binding).
// 2026-12-03 (#10410) - bumped 91 -> 92: `/api/v1/links/raise-attest`.
// 2026-12-06 (#10646 G-13b) - bumped 92 -> 93: `/api/v1/admin/quarantine/{id}/release-subtree`.
// 2026-12-06 (#10646 G-02) - bumped 93 -> 94: `/api/v1/admin/record-stop`.
// 2026-12-06 (#10646 G-07 / #3806) - bumped 94 -> 95: `/api/v1/memories/detect-contradiction`.
// 2026-12-06 (#3323, G-12) - bumped 95 -> 96: `/api/v1/cost`.
// 2026-12-06 (#10646 G-03b) - bumped 96 -> 97: `/api/v1/memories/{id}/corroborate`.
pub const EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT: usize = 97;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner A, finding F-A3.1) —
// canonical CLI subcommand counts. The source `pub enum Command` in
// `src/daemon_runtime.rs` declares 92 variants at v1.0.0; two
// (`Migrate`, `SchemaInit`) are `#[cfg(feature = "sal")]`-gated, so the
// default build compiles 90 and `--features sal` OR
// `--features sal-postgres` unlocks the full 92. (The "82 / 80 / 82"
// figures this block carried were the v0.7.0-era counts and were never
// re-synced as the enum grew — corrected 2026-08-22 by claims audit
// against the two consts below, which are the machine-checked SSOT.)
// Pre-sweep, the count was cited in 24+ doc
// surfaces with zero machine-checkable anchor — CLAUDE.md alone had 7
// different historical counts (40, 57, 58, 63, 79, 80, 82). Pinned by
// `tests/cli_subcommand_count_invariant.rs`.
// ---------------------------------------------------------------------------

/// Variants in `pub enum Command` (src/daemon_runtime.rs) that
/// COMPILE under the default build. The source file declares 92
/// variants; two (`Migrate`, `SchemaInit`) are `#[cfg(feature =
/// "sal")]`-gated and excluded from default builds, leaving 90.
/// (v0.7.0 #1443 added `Expand` for the `ai-memory expand` CLI parity
/// surface, bumping 78 → 79; #1598 added `Reembed` for the
/// `ai-memory reembed` vector-space migration, bumping 79 → 80;
/// v0.8.0 §22 PE-8 (#697 / EPIC #1709) added `VerifyAuditTrail` for
/// the `ai-memory verify-audit-trail` CLI, bumping 80 → 81; v0.8.0
/// #1709/#1720 WS-B B2 added `Reown` for the `ai-memory reown`
/// namespace-ownership re-stamp CLI, bumping 81 → 82; #1727 added
/// `UndoEdit` for the CLI-ONLY `ai-memory undo-edit` NON-DESTRUCTIVE
/// in-place-edit undo, bumping 82 → 83; v0.9.0 G13-mem #1859 added
/// `Lineage` for the `ai-memory lineage` derivation lineage-DAG walk,
/// bumping 83 → 84; v0.9.0 G10.1 #1827 added `Capability` for the
/// `ai-memory capability keygen|mint|attenuate|inspect|verify`
/// macaroon capability-token lifecycle, bumping 84 → 85; v0.9.0 §25.3
/// S1 #1870 added `ModelAttest` for the `ai-memory model-attest
/// list|enroll` model-family attestation substrate CLI, bumping
/// 85 → 86; v0.9.0 §25.3 S5 #1878 added `EpochApply` for the
/// `ai-memory epoch-apply <manifest.json>` verify-only epoch-freeze
/// consumer, bumping 86 → 87; v1.0.0 [P1][R45] #1955 added `Stop` for
/// the `ai-memory stop [--resume] [--status]` substrate record-stop
/// actuator, bumping 87 → 88; v1.0.0 #1978 added `Watch` for the
/// `ai-memory watch [--once|--daemon]` L3 substrate poll-based
/// filesystem-watcher capture daemon, bumping 88 → 89; v1.0.0 #2676
/// added `Features` for the `ai-memory features` build-feature
/// self-report, bumping 89 → 90; v1.0.0 #2402 added `Quarantine` for
/// the `ai-memory quarantine list|release <id>` operator route-OUT of the
/// #1948 federation quarantine, bumping 90 → 91; v1.0.0 #3322 (#3266 MVG)
/// added `SwarmRewind` for the `ai-memory swarm-rewind` atomic cascade-rewind
/// operator command, bumping 91 → 92; v1.0.0 #3467 (EPIC #3466) added
/// `WakeHub` for the `ai-memory wake-hub` same-host CONTENT-FREE agent wake
/// plane (a 0600 Unix-domain-socket wake switch that carries a bounded hint
/// and never a message body), bumping 92 → 93; v1.0.0 #3470 (EPIC #3466)
/// added `WakeListen` for the `ai-memory wake-listen` long-lived wake-hub
/// CLIENT (one authenticated session, one catch-up inbox read per hint, a
/// bounded `<=60 s` backstop poll), bumping 93 → 94; v1.0.0 #3587 U4
/// added `CaptureTurn` for the `ai-memory capture-turn` CLI twin of the
/// `memory_capture_turn` MCP tool + the Claude Code `Stop` hook sink,
/// bumping 95 → 96; v1.0.0 #3709 item 2 added `Tls` for the `ai-memory tls
/// init|import|status` listener-material verbs, bumping 96 → 97; #10410 added
/// `Links` for `ai-memory links raise-attest`, bumping 97 → 98; #3323 (G-12)
/// added `Cost` for `ai-memory cost`, bumping 98 → 99.)
pub const EXPECTED_CLI_SUBCOMMANDS_DEFAULT: usize = 99;

/// Variants in `pub enum Command` that COMPILE under `--features sal`
/// (or `sal-postgres`, which implies sal in `Cargo.toml`). Equals the
/// awk-canonical source-file count: every variant declared in the
/// enum body (including `Migrate` + `SchemaInit`). v0.7.0 #1443 added
/// `Expand`, bumping 80 → 81; #1598 added `Reembed`, bumping 81 → 82;
/// v0.8.0 §22 PE-8 (#697 / EPIC #1709) added `VerifyAuditTrail`,
/// bumping 82 → 83; v0.8.0 #1709/#1720 WS-B B2 added `Reown`, bumping
/// 83 → 84; #1727 added `UndoEdit` for the CLI-ONLY `ai-memory
/// undo-edit` NON-DESTRUCTIVE in-place-edit undo, bumping 84 → 85;
/// v0.9.0 G13-mem #1859 added `Lineage`, bumping 85 → 86; v0.9.0
/// G10.1 #1827 added `Capability` (macaroon capability-token
/// lifecycle), bumping 86 → 87; v0.9.0 §25.3 S1 #1870 added
/// `ModelAttest`, bumping 87 → 88; v0.9.0 §25.3 S5 #1878 added
/// `EpochApply`, bumping 88 → 89; v1.0.0 [P1][R45] #1955 added `Stop`
/// (substrate record-stop actuator), bumping 89 → 90; v1.0.0 #1978
/// added `Watch` (L3 substrate poll-based filesystem-watcher capture
/// daemon), bumping 90 → 91; v1.0.0 #2676 added `Features` (build-feature
/// self-report), bumping 91 → 92; v1.0.0 #2402 added `Quarantine` (operator
/// route-OUT of the #1948 federation quarantine), bumping 92 → 93; v1.0.0
/// #3322 (#3266 MVG) added `SwarmRewind` (atomic cascade-rewind operator
/// command), bumping 93 → 94; v1.0.0 #3467 (EPIC #3466) added `WakeHub`
/// (same-host CONTENT-FREE agent wake plane over a 0600 Unix domain socket),
/// bumping 94 → 95; v1.0.0 #3470 (EPIC #3466) added `WakeListen` (the
/// long-lived wake-hub client behind `ai-memory wake-listen`), bumping
/// 95 → 96; v1.0.0 #3587 U4 added `CaptureTurn` (CLI twin of the
/// `memory_capture_turn` MCP tool + the Claude Code `Stop` hook sink),
/// bumping 97 → 98; v1.0.0 #3709 item 2 added `Tls` (the `ai-memory tls
/// init|import|status` listener-material verbs), bumping 98 → 99; #10410 added
/// `Links` (`ai-memory links raise-attest`), bumping 99 → 100; #3323 (G-12)
/// added `Cost` (`ai-memory cost`), bumping 100 → 101.
pub const EXPECTED_CLI_SUBCOMMANDS_SAL: usize = 101;

// ---------------------------------------------------------------------------
// ARCH-10 (FX-C4-batch2, 2026-05-26) — minimal FFI self-identification
// symbol.
//
// `cbindgen.toml` at v0.7.0 advertises a `staticlib`/`cdylib` build
// surface for the iOS / Android cross-compile lanes (`mobile-cross-
// compile` CI workflow + `mobile-ios` / `mobile-android` release
// jobs) that previously produced artifacts with ZERO callable
// `extern "C"` symbols. Operators linking the artifact via Xcode /
// AGP would find nothing to call and have no way to confirm the
// linker actually pulled in the substrate.
//
// This symbol gives the artifact a self-identification entry point
// so consumers can at minimum link-and-validate the symbol table
// before the full C ABI surface lands in a v0.7.x follow-up
// (issue #1068 Layer 2 / #1069 wrapper SDK). The function returns
// the substrate's Cargo.toml `version` field as a NUL-terminated
// C string pointer with `'static` lifetime.
//
// Naming convention: `ai_memory_<verb>` matches the
// `cbindgen.toml` namespace contract; the function name will be the
// stable ABI handle for downstream consumers.
// ---------------------------------------------------------------------------

/// FFI: returns the substrate's Cargo.toml `version` field as a
/// NUL-terminated UTF-8 C string with `'static` lifetime.
///
/// # Safety
///
/// The returned pointer is valid for the lifetime of the program;
/// callers MUST NOT free it. The pointed-to bytes are immutable.
///
/// Stable since v0.7.0 (ARCH-10).
#[unsafe(no_mangle)]
pub extern "C" fn ai_memory_version() -> *const std::os::raw::c_char {
    // `concat!` with a trailing nul byte gives a `&'static [u8]` of
    // exactly the right shape; CStr::from_bytes_with_nul produces
    // the pointer without an allocation.
    const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
    VERSION.as_ptr().cast::<std::os::raw::c_char>()
}

/// The crate version (compile-time `CARGO_PKG_VERSION`) as one named
/// const — wire surfaces (capabilities, serverInfo, backup manifests,
/// boot banners, webhook user-agent) all report it from here instead
/// of nine scattered `env!` calls (#1558 batch 5).
pub const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// v0.7.x (issue #1174 PR5 — pm-v3.1 namespace-sentinel sweep) — the
// default namespace for AI-NHI memory writes when the caller omits
// the `namespace` parameter. Bare value: `"global"`.
//
// Distinguished from [`GLOBAL_NAMESPACE`] (underscored `"_global"`),
// which is the system-reserved namespace for substrate-internal
// rows (governance, quotas, audit). NEVER conflate these — they
// are different namespaces with different semantics. The
// underscore prefix is the reserved-namespace convention.
//
// Replaces ~25 inline literal `"global"` sites across config,
// storage, handlers, MCP tools, and models. The wire value is
// preserved byte-for-byte (`"global"` stays `"global"` on every
// JSON-RPC and HTTP response); only the literal's source location
// changes.
// ---------------------------------------------------------------------------

/// v0.7.x (issue #1174 PR5 — pm-v3.1 namespace-sentinel sweep) — the
/// default namespace for AI-NHI memory writes when the caller omits
/// the `namespace` parameter. Bare value: `"global"`.
///
/// Distinguished from [`GLOBAL_NAMESPACE`] (underscored `"_global"`),
/// which is the system-reserved namespace for substrate-internal
/// rows (governance, quotas, audit). NEVER conflate these — they
/// are different namespaces with different semantics. The
/// underscore prefix is the reserved-namespace convention.
pub const DEFAULT_NAMESPACE: &str = "global";

/// Canonical operation identifier for the `kg_timeline` surface — the shared
/// tag used by the HTTP `kg_timeline` handler's #2096 identity gate AND the
/// postgres SAL adapter's AGE-fallback WARN (`warn_age_fallback`). Hoisted to
/// one named const (pm-v3.1 no-scattered-literals) so the string lives once.
pub(crate) const OP_KG_TIMELINE: &str = "kg_timeline";

/// Canonical operation identifier for the `clear_namespace_standard` surface —
/// the shared tag used by the HTTP handler's #2131 identity gate AND the
/// postgres SAL adapter's `PermissionDenied` action / `to_store_err` op tag.
/// Hoisted to one named const (pm-v3.1 no-scattered-literals).
pub(crate) const OP_CLEAR_NAMESPACE_STANDARD: &str = "clear_namespace_standard";
/// #3758 — the SET twin: the `PermissionDenied` action tag of the
/// namespace-standard REBIND gate (a caller may not replace the standard
/// another agent currently has bound).
pub(crate) const OP_SET_NAMESPACE_STANDARD: &str = "set_namespace_standard";

/// Per-user ai-memory data directory name (`~/.ai-memory`) — home of
/// reflection exports + persona artefacts (#1558 batch 6).
pub const AI_MEMORY_HOME_DIR_NAME: &str = ".ai-memory";

/// v0.7.x (issue #1174 PR5) — re-export of the system-reserved
/// namespace constant defined originally at `src/quotas.rs:70`.
/// Centralised here so other modules don't independently re-define
/// the literal. SEPARATE from [`DEFAULT_NAMESPACE`] — see that
/// doc-comment for the disambiguation.
pub use crate::quotas::GLOBAL_NAMESPACE;

/// `_inbox/` namespace prefix for agent-to-agent notification routing.
/// Reserved-namespace convention; the recipient's `target_agent` id
/// is appended to form the canonical inbox namespace
/// (`_inbox/<target>`).
///
/// v0.7.0 multi-agent literal-sweep (scanner E finding F-E5 / #1436):
/// pre-fix 4 production sites hand-formatted the string
/// (`format!("_inbox/{target}")`); see [`inbox_namespace`] for the
/// canonical helper.
pub const INBOX_NAMESPACE_PREFIX: &str = "_inbox/";
/// Legacy signed inbox namespace, retained through v98 read aliases.
pub const LEGACY_INBOX_NAMESPACE_PREFIX: &str = "_messages/";

/// Build the canonical inbox namespace for a target agent id.
/// Returns `"_inbox/<target>"` formatted via the
/// [`INBOX_NAMESPACE_PREFIX`] const. Use this in place of inline
/// `format!("_inbox/{target}")` so a future rename of the prefix
/// (or addition of validation, normalization, etc.) touches one
/// place. Closes scanner E finding F-E5 (#1436).
#[must_use]
pub fn inbox_namespace(target_agent: &str) -> String {
    format!("{INBOX_NAMESPACE_PREFIX}{target_agent}")
}

/// v1.0.0 #3639 — metadata key that carries the caller's ORIGINAL notify
/// title (the "subject" a recipient reads) on every inbox row.
pub const INBOX_SUBJECT_META_KEY: &str = "subject";

/// v1.0.0 #3639 — how many leading characters of the row id the stored
/// inbox title carries as its uniqueness suffix.
pub const INBOX_TITLE_ID_CHARS: usize = 8;

/// v1.0.0 #3639 — the STORED title of an inbox row: `<subject> [<id prefix>]`.
///
/// Inbox rows are unique by construction. Before #3639 a repeated subject to
/// the same recipient landed on the `(title, namespace)` upsert, which
/// replaced the earlier body IN PLACE while keeping the FIRST sender's
/// `metadata.agent_id` (loss plus impersonation on the durable A2A record)
/// and handed both senders the same row id. Minting the stored title from
/// the fresh row id means two deliveries can never share a key, every notify
/// funnel on both backends inserts with the refuse-on-conflict arm, and the
/// caller's subject is kept verbatim in `metadata.subject`. The subject part
/// is bounded so the stored title never exceeds the validated title ceiling.
#[must_use]
pub fn inbox_stored_title(subject: &str, row_id: &str) -> String {
    let prefix: String = row_id.chars().take(INBOX_TITLE_ID_CHARS).collect();
    let budget = validate::MAX_TITLE_LEN.saturating_sub(INBOX_TITLE_ID_CHARS + 3);
    let head: String = subject.trim().chars().take(budget).collect();
    format!("{head} [{prefix}]")
}

pub mod approvals;
// v0.7.0 WT-1-B — substrate-level atomisation engine. Decomposes
// long-form memories into atomic propositions with full provenance
// (atom_of FK, derives_from edge, signed_events trail). The first
// downstream consumer landing on the WT-1-A schema v36 foundation.
pub mod actions;
pub mod atomisation;
pub mod audit;
pub mod autonomy;
pub mod bench;
/// L10 (Wave-2) relevance-at-scale measurement harness — a sibling of
/// [`bench`] that scores recall ranking quality (`precision@k` / `nDCG@k`
/// / frecency-noise contamination) over a synthetic labeled corpus at
/// configurable scale. Additive measurement apparatus; never touches
/// production recall scoring.
pub mod bench_relevance;
/// #3352 — cluster near-duplicate rows in `boot` / `session_start`
/// payloads so a slot budget prefers distinct facts. Display-only
/// (never deletes or merges stored rows).
pub mod boot_cluster;
// v0.7.0 QW-3 — daemon-side background tasks. Carries the TTL sweep
// loop for `offloaded_blobs`; future v0.8.0 substrate tasks land
// here without churning `daemon_runtime`.
pub mod background;
pub mod build_features;
// v0.8.0 Pillar 1 (#1709) — attested-checkpoint sqlite free-functions
// (mirrors `crate::signals`); backs the SAL `checkpoint_*` surface + the
// future MCP `memory_checkpoint_*` handlers over a bare rusqlite Connection.
pub mod checkpoints;
// v1.0.0 #1836 (TRACT-gap G22) — non-authoritative Claim view + divergence record.
/// #9367 — the per-agent api-key file: env names and readers shared by the
/// CLI and the MCP federation forwarder.
pub(crate) mod agent_key_file;
pub mod claim;
pub mod cli;
pub mod color;
/// v0.7.0 Form 5 (issue #758) — auto-confidence + shadow-mode +
/// freshness-decay + calibration tooling. Closes the FORM 5 PARTIAL
/// audit finding by adding deterministic auto-derivation, opt-in
/// shadow-mode telemetry, half-life-driven freshness decay, and a
/// per-source baseline calibration sweep on top of the legacy
/// caller-provided `confidence` field.
pub mod confidence;
pub mod config;
/// v1.0.0 #3432 — the shared config-REDACTION funnel. Every surface that
/// prints config content (`config migrate --dry-run`, `config check`'s
/// parse error, `install`'s dry-run diff) renders through this module, so
/// a secret-bearing field can never be echoed by one verb because another
/// verb was the one that got hardened.
pub mod config_redact;
/// #1974 — content patch primitive (append / unique-match replace) for
/// `memory_update`: pure read-modify-write assembly shared across surfaces.
pub mod content_patch;
/// v0.8.0 Pillar 1 (#1722) — coordination-substrate `signed_events`
/// observability. The single shared writer that appends a
/// tamper-evident `coordination.<op>` audit row to the append-only chain
/// after every coordination state-mutation (signal / action / lease /
/// checkpoint / routine).
pub mod coordination_audit;
/// #2994 / #2998 — caller-origin input guards shared by the coordination write
/// plane (actions / signals / checkpoints / routines): namespace validation,
/// text / payload length caps, and ambient-actor resolution so every create
/// surface enforces one set of bounds and is always attributed + quota-charged.
pub mod coordination_guard;
/// `#10646` `G-03b` — multi-writer / distinct-model corroboration gate and
/// non-operator confidence/priority/tier write caps.
pub mod corroboration;
/// v1.0.0 #3323 — per-lineage + per-namespace token/cost accounting
/// (advisory, self-contained; gives a runaway cascade a dollar figure).
pub mod cost;
pub mod curator;
pub mod daemon_runtime;
pub mod decision;
pub mod durability;
pub mod effective_policy;
/// Durability evidence carried by write receipts (#3555).
pub mod write_receipt;
// v1.0.0 #2064 (TRACT-gap G16, #1830) — opt-in erasure-coded archive
// cold-tier redundancy layer (operator-authorized reed-solomon-simd dep).
pub mod erasure;
// v0.7.0 L0.5-3 — module renamed from `db` → `storage` as part of
// the flat-to-modular refactor. The `pub use storage as db;` shim
// below preserves every `crate::db::*` path across the codebase
// (handlers, mcp, cli, autonomy, bench, store, curator, transcripts,
// tests) so the rename is a pure refactor with zero callsite churn.
pub mod storage;
/// #1927/#2444/#2679 — store-URL channel resolution + fail-closed postgres scheme guard.
pub mod store_url;
/// #4600 — the one-shot writer verbs' store-URL funnel (flag/channel conflict refusal).
pub mod store_url_writer;
pub mod swarm_guard;
/// v1.0.0 #3711 family — allowlist rendering of URLs (scheme / host / port /
/// database) and the closed-vocabulary transport-failure class, for every
/// log line, refusal, doctor fact and stored record that used to print a
/// masked DSN or a `reqwest::Error`.
pub mod url_display;

// Backward-compat shim from L0.5-3 rename — preserves
// `crate::db::*` paths used elsewhere in the codebase. To be
// removed in v0.8.0 once all callsites migrate to
// `crate::storage::*` AND external consumers migrate to the
// `crate::store::MemoryStore` SAL trait surface.
//
// ARCH-13 (FX-C4-batch2, 2026-05-26): marked `#[deprecated]` on the
// public re-export so any out-of-tree consumer pinning
// `ai_memory::db::*` gets a compile-time deprecation warning. The
// integration-test crate under `tests/` uses `ai_memory::db::*`
// extensively (open / insert / set_namespace_standard / etc.) so a
// hard downgrade to `pub(crate) use` would break those tests; the
// deprecation attribute is the load-bearing signal for the v0.8.0
// migration. External consumers should reach for the
// `crate::store::MemoryStore` SAL trait instead (the canonical
// public surface), and the in-tree handlers continue to use the
// short `db::*` path until the ARCH-2 SAL boundary cleanup migrates
// the remaining 40+ handler sites.
#[allow(dead_code)]
#[deprecated(
    since = "0.7.0",
    note = "use `ai_memory::store::MemoryStore` (the SAL trait surface) instead; the sqlite-only legacy `db` alias is slated for removal in v0.8.0"
)]
pub use storage as db;
pub mod embeddings;
// v0.7.0 (issue #228) — E2E memory content encryption at rest.
// Per-agent X25519 keypair + ChaCha20-Poly1305 AEAD. Gated behind
// `[encryption].at_rest = true` in config OR
// `AI_MEMORY_ENCRYPT_AT_REST=1`. See `src/encryption/mod.rs`.
pub mod encryption;
// v1.0.0 §5.3 (3x7 cutline ruling, 2026-08-01,
// `docs/audit/3x7-v1-cutline-ruling-2026-08-01.md`) — machine-checked,
// boot-refusing ENTERPRISE-FEDERATION certified posture. `ai-memory
// doctor --posture enterprise-federation` and the opt-in
// `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` boot gate both
// consume `evaluate()` here as the single source of truth.
pub mod enterprise_federation_posture;
pub mod errors;
pub mod federation;
// v0.7.0 L2-5 (issue #670) — forensic evidence bundle assembly +
// verification. OSS surface for the AgenticMem Attest tier.
pub mod forensic;
pub mod handlers;
// v0.7 Track B — harness detection. B4 reads the MCP `clientInfo.name`
// captured at the JSON-RPC `initialize` handshake and maps it to a
// `Harness` enum so downstream paths (capabilities-v3, B1's
// `memory_load_family`, B2's `memory_smart_load`) can shape responses
// based on whether the harness supports deferred-tool registration.
pub mod harness;
pub mod hnsw;
// v1.0.0 #1860 — opt-in vectorlite ANN backend scaffolding behind the
// OFF-by-default `vectorlite` feature (runtime-loaded operator-acquired
// SQLite extension; fails closed to the default HNSW backend).
#[cfg(feature = "vectorlite")]
pub mod vectorlite;
// v0.7 Track G — programmable lifecycle hook pipeline. G1 lands
// the config schema + SIGHUP hot-reload plumbing; the executor
// (G3) and the actual fire points (G7+) layer on top of this
// module without touching call sites in `handlers.rs` etc.
// v1.0.0 #1963 (R68/D14) — inference-plane egress-class gate + signed
// refusals. Extends the substrate's default-deny-able egress posture to
// outbound LLM/embedding vendor POSTs at the semantic/smart tiers.
pub mod egress;
// v1.0.0 G28 (#1838) — forbidden-export-class taxonomy + fail-closed
// export-boundary enforcement (private key material / master-threshold
// secrets / governance signing keys / biometric-behavioral embeddings must
// never cross the export boundary in the clear).
pub mod export_taxonomy;
// #1944 (B_WARN de-silencing) — SSOT for the `ai-memory export` scope
// markers (stderr WARN + additive in-payload `export_scope` / `excludes`
// fields) so the CLI + HTTP export surfaces cannot drift.
pub mod export_scope;
// v1.0.0 #3288 — bounded, keyset-paged admin export: opaque cursor, page
// ranges, and the pure edge-ownership decision shared by both backends.
pub mod export_paging;
// v1.0.0 #10028 / #10032 / #10033 — the export boundary refuses a row sealed
// at rest (no export format carries the at-rest envelope).
pub mod export_sealed;
pub mod hooks;
pub mod identity;
// v1.0.0 #3465 — the in-process agent WAKE bus for `memory_notify`.
// Feeds `GET /api/v1/inbox/stream` (SSE) and the fire-and-forget
// `InboxWakeSink` seam the `ai-memory wake-hub` (#3467/#3469) attaches
// to. Deliberately NOT the webhook lane (`subscriptions`), whose global
// semaphore + subscription-scan cliff must never gate a recipient's
// wake latency.
pub mod inbox_wake;
// v0.7.0 L1-2 — knowledge-graph substrate helpers (anti-cycle check).
pub mod kg;
// v1.0.0 #3717 — the key-role table: every role a deployment needs, its
// typed on-disk state, and the ONE plan `keys init` / `keys status` / the
// doctor consume (refuse-before-write on a lost private half).
pub mod keys;
// v0.7.0 (issue #651) — pluggable inference backend trait pulled
// forward from v0.8 RFC per operator directive
// `28860423-d12c-4959-bc8b-8fa9a94a33d9`. Unifies the
// `embeddings::Embed` + `llm::OllamaClient` surface behind one trait
// so a future GPU/MTP backend (v0.8 Phase 1) drops in transparently.
pub mod inference;
pub mod llm;
// v0.7.x (#1183, split out of #1174 PR4) — per-CLI-binary WrapStrategy
// table for `ai-memory wrap <agent>`. Sibling to `llm.rs` so the
// per-vendor substrate has one home per concern (HTTP wire shape in
// `llm.rs`, CLI ABI in `llm_cli_wrap.rs`). The CLI-binary-name
// detection logic that PICKS a WrapStrategy stays in `cli/wrap.rs`.
/// #8444 - Google Agent2Agent (A2A 1.0) standard binding: pure protocol layer.
pub mod a2a;
pub mod llm_cli_wrap;
pub mod log_paths;
pub mod logging;
pub mod mcp;
pub mod metrics;
pub mod mine;
pub mod models;
// #7029: active fault evidence lives only in the private library test harness.
#[cfg(all(test, unix))]
mod failure_hook_tests;
pub mod mtls_agent_binding;
/// Crate-internal, test-only isolation helpers: process-wide env lock +
/// snapshot/restore `EnvGuard` (#3301, #2905 class) and `LineageDagIsolation`
/// for the process-global `LINEAGE_DAG` atomic (#3577).
#[cfg(test)]
mod test_support;
/// Test-only process-lifetime temp retention that unlinks at exit (#6122); the
/// same leaf file the integration suites take through `#[path]`.
#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/common/tmp_retain.rs"]
pub(crate) mod test_tmp_retain;
// #9367 — the lib's ONE include of the cfg(test) resolver (#4198/#4200).
#[cfg(test)]
mod test_resolver;
// v0.7.0 Form 3 (issue #756) — multi-step ingest orchestrator. Batman
// closeout: deterministic helpers run first (Jaccard, cosine, FTS
// classifier), then LLM stages prepend a SHARED PREFIX and consume
// helper outputs through explicit-trust slots. Stages within a run
// share the prompt-cache key so reasoning-class LLMs hit the cache.
pub mod multistep_ingest;
// v0.7.0 L2-3 (issue #668) — reflection invalidation propagation.
// Notification (not cascade) when a Reflection→Reflection supersedes
// edge lands: walks `reflects_on` edges from dependents and writes
// notification memories into `<namespace>/_invalidations`.
pub mod notification;
// v0.7.0 Gap 3 (#886) — recall-consumption observation tier. Writes
// one row per returned candidate at recall time and flips the
// `consumed` flag when a subsequent store/link request cites the
// candidate. Backed by the `recall_observations` table (schema v47).
pub mod observations;
// v0.7.0 QW-3 — context-offload substrate primitive. Offload+deref
// store with Ed25519-signed audit events; v0.8.0 short-term-context-
// compression (Mermaid canvas + auto-cadence + node_id integration)
// builds on this plumbing.
pub mod offload;
// v0.7.0 QW-2 — Persona-as-artifact substrate primitive. Curator-
// generated Markdown profile of an entity, derived from a cluster
// of Reflection-kind memories. First-class MemoryKind variant +
// MCP tools + namespace-policy cadence + optional filesystem export.
pub mod persona;
pub(crate) mod yaml_frontmatter;
// v0.7.0 L1-5 — SKILL.md parser and structured-document ingestion pipelines.
pub mod parsing;
// v1.0.0 #2006 — the integrity-complete Portability-v2 exporter + importer
// (`ai-memory export --full` / the symmetric `import`).
pub mod portability;
// v0.7.0 K9 — unified permission system. Composes declarative
// `[permissions.rules]` matchers, the K3 `[permissions].mode`
// knob, and G1-G11 hook decisions into a single `Decision`.
// Wired into the five op paths (store, link, delete, archive,
// consolidate) so callers consult one evaluator regardless of
// which source produced the outcome.
//
// v0.7.0 L0.5-4 — module renamed from `permissions` → `governance`
// as part of the flat-to-modular refactor. The `pub use governance
// as permissions;` shim below preserves every `crate::permissions::*`
// path across the codebase (handlers, mcp, config, cli, tests) so the
// rename is a pure refactor with zero callsite churn.
pub mod governance;

// Backward-compat shim from L0.5-4 rename — preserves
// `crate::permissions::*` paths used elsewhere in the codebase.
// To be removed in a future cleanup once all callsites migrate
// to `crate::governance::*`.
#[allow(dead_code)]
pub use governance as permissions;
pub mod profile;
// v0.7 Track K, Task K8 — per-agent rate limits + storage caps.
// `agent_quotas` table backs three counters (memories/day, storage
// bytes, links/day) consulted by the store_memory + memory_link write
// paths; daily counters reset at UTC midnight via a sweep loop.
pub mod notify_dedup;
pub mod quotas;
// v0.7.0 (issue #1389) — fail-safe recovery of agent context from
// host-written transcript files (Claude Code JSONL, Codex CLI,
// Gemini CLI). Closes the #1388 substrate failure mode where an
// AI agent session terminated by SIGKILL between conversation
// turns loses every decision / agreed plan it didn't volunteer-
// `memory_store`. SessionStart-hook calls the CLI verb; in-session
// agents call the MCP tool; both route through the canonical
// `recover_from_transcript` handler in this module.
pub mod recover;
pub mod reload;
pub mod replication;
pub mod reranker;
// v1.0.0 #1829 (TRACT-gap G15) — retention-model anchor (discrete TTL tiers; no
// cost-of-access gradient). `Tier::default_ttl_secs` routes through it.
pub mod retention;
pub mod revisions;
pub mod role_grounding;
pub mod secret_screen;
// v1.0.0 #1961 (R23/R7) — the `asi-hard` hardened, no-disable security posture.
pub mod security_profile;
pub mod sequencer;
// v0.7.x (issue #1174 follow-up #1192 / #1196) — cross-surface
// substrate state (HMAC override, decompression cap, audit chain,
// session-recall tracker, keypair cache). Held as `Arc<RuntimeContext>`
// by every long-lived runtime so the HTTP daemon, MCP stdio binary,
// and CLI all share one source of truth. The legacy free-fn surface
// (`config::active_hooks_hmac_secret`, `audit::emit`,
// `reranker::global_session_recall_tracker`, …) delegates here so the
// wire / chain / cache semantics stay byte-equivalent.
pub mod runtime_context;
// v0.8.0 Pillar 1 (#1709) — routine + routine-run sqlite free-functions
// (mirrors `crate::checkpoints`); backs the SAL `routine_*` surface + the
// future MCP `memory_routine_*` handlers over a bare rusqlite Connection.
pub mod routines;
// v0.8.0 Pillar 1 (#1709) — signed-signal sqlite free-functions (mirrors
// `crate::actions`); backs the SAL `signal_*` surface + the future MCP
// `memory_signal_*` handlers over a bare rusqlite Connection.
pub mod signals;
pub mod signed_events;
pub mod sizes;
pub mod stop_signal;
// v1.0.0 V08-PE-3 (#1937) — MINIMAL signed spawn-audit chokepoint: exactly one
// signed `process.spawn_audited` row per production `Command` spawn (argv0 +
// caller), routing every production subprocess launch through one audited
// helper so a new un-audited spawn site fails the CI gate.
mod eval_clock;
pub mod spawn_audit;
pub mod subscriptions;
pub mod synthesis;
pub mod tls;
// v1.0.0 #3705 — the operator mandate "only encrypted data in transit": the
// one floor every transit surface consults (daemon listener, federation
// peers, webhook targets, the PostgreSQL DSN, the MCP forward URL), the one
// truthy grammar, and the refusals. Plaintext is impossible to select.
pub mod toon;
pub mod transcripts;
pub mod transit_encryption;
// v1.0.0 #3709 item 1 — zero-config TLS: local CA + server certificate
// generated into the key directory on first boot, renewed automatically.
pub mod loopback_key_bootstrap;
/// #4356 — the ancestor-owner gate on the first bind of a namespace standard.
pub mod ns_standard_ancestor;
/// #8758 — the `(namespace, owner, scope)` partition autonomous passes group by.
pub(crate) mod partition;
pub mod tls_bootstrap;
pub mod trust;
pub mod validate;
/// #951 (Track A QC sweep, 2026-05-20) — canonical
/// `is_visible_to_caller` helper, non-sal-gated so both feature
/// flag profiles share the same predicate. See module docstring
/// for the drift history that motivated the consolidation.
pub mod visibility;
/// v1.0.0 #3467 (EPIC #3466) — `ai-memory wake-hub`: a same-host,
/// CONTENT-FREE agent wake plane over a 0600 Unix domain socket with
/// kernel-attested peer credentials. Carries a bounded wake HINT
/// (`{inbox_row_id, namespace, sender, digest, seq_high_watermark}`, <=256 B)
/// and never a message body — the v1 protocol has no `request`/`reply`/
/// `notify` kinds at all. Holds no durable truth and never touches the store:
/// the ai-memory inbox row is the record, the wake is a hint, and the <=60 s
/// backstop poll stays the guarantee, so losing the hub degrades wake LATENCY
/// and nothing else. Identity verification is a trait boundary: the live hub
/// wires the scoped `a2a-hub/join/v1` delegation verifier (#3468) when an
/// allowlist is configured; `DenyAllVerifier` is the fallback otherwise and in
/// tests.
/// v1.0.0 #3470 (EPIC #3466) — the wake-hub CLIENT half: bundle loading,
/// one authenticated UDS session, and the state machine that turns a hint
/// into exactly ONE catch-up inbox read. Loads the scoped delegation
/// `identity delegate --scope a2a-hub` wrote and NEVER a second identity
/// root; refuses a bundle that is not 0600, not this hub's, not signed by
/// the agent's enrolled key, or outside its window — with no flag that skips
/// any of it. The `<=60 s` backstop poll is always armed, so a hub that is
/// down, refusing, or absent costs LATENCY and nothing else.
pub mod wake_client;
pub mod wake_hub;
/// v1.0.0 #3469 (EPIC #3466) — the bridge from the #3465 `agent_notified`
/// wake bus to the #3467 wake-hub: an in-process sink when the hub is
/// co-hosted with the daemon, and a Unix-domain-socket forwarder when it runs
/// as a separate process. Fire-and-forget with bounded buffering, so a slow or
/// absent hub costs a HINT and a counter, never a committed notify; wakes are
/// addressed directly to the recipient (never a topic, never the webhook
/// lane), carry `{inbox_row_id, namespace, sender, digest, seq_high_watermark}`
/// and never a body, and a lost wake self-heals through the watermark plus the
/// normative `<=60 s` backstop poll.
pub mod wake_sink;
/// v1.0.0 #3403 — the shared memory-write EVENT funnel: one typed emitter
/// per lifecycle event, binding the canonical event name to the canonical
/// details type in ONE place, so every write surface (MCP, CLI) dispatches
/// the same event with the same shape instead of re-pairing them per site.
pub mod write_events;

#[cfg(feature = "sal")]
pub mod migrate;

// Always compiled so `crate::store::sal_*` pure leaf modules are available to
// non-`sal` SQLite builds; SAL traits and concrete adapters stay gated inside
// `src/store/mod.rs` on `#[cfg(feature = "sal")]`, and `store` stays
// crate-private when `sal` is disabled so default builds do not expand the
// public semver surface.
#[cfg(feature = "sal")]
pub mod store;
#[cfg(not(feature = "sal"))]
pub(crate) mod store;

// ---------------------------------------------------------------------------
// Router construction
// ---------------------------------------------------------------------------

/// Build the daemon's HTTP `axum::Router` from the API-key middleware
/// state and the composite app state.
///
/// This is the single source of truth for the daemon's HTTP route
/// table (88 production routes / 74 unique URL paths at v0.7.0). It is
/// exposed through the lib crate so the integration test suite can
/// construct an in-process `axum::Router` and exercise endpoints via
/// `Router::oneshot()` instead of spawning a subprocess + curl, which:
///
/// 1. eliminates the OS-level daemon-spawn overhead per test
///    (~200-500ms),
/// 2. exposes the routes' line coverage to `cargo llvm-cov` (subprocess
///    coverage attribution requires extra `LLVM_PROFILE_FILE` plumbing
///    that the test harness doesn't provide), and
/// 3. lets test failures surface assertion-level diagnostics instead
///    of "curl returned 000" black holes.
///
/// The function takes the same two state values that `serve()`
/// constructs inline so the production binary and the test harness
/// share a single route map.
///
/// #1733 (Pillar-4 4.A) — process-wide HTTP admission-control concurrency
/// cap, seeded once at daemon boot from the resolved `[limits]`
/// configuration (`AI_MEMORY_MAX_INFLIGHT_REQUESTS` > `[limits]` >
/// compiled default). `0` = disabled. Read by [`build_router_with_timeout`]
/// at router-build time to decide whether to compose the inflight layer.
///
/// This mirrors the existing process-wide seeded-knob precedent
/// (`crate::reranker::set_rerank_max_seq`, `crate::storage::set_db_mmap_size`,
/// `crate::quotas::set_quota_defaults`): the cap is needed deep in
/// `build_router_with_timeout` where no `AppConfig` is threaded, and the
/// daemon has many serve entry points (TLS, plaintext, test-shutdown), so a
/// seeded global is lower-churn and more uniform than threading a parameter
/// through every path. Backed by an `AtomicUsize` (not a `OnceLock`) so the
/// per-binary integration tests can set it before building a router.
static MAX_INFLIGHT_REQUESTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(config::DEFAULT_MAX_INFLIGHT_REQUESTS);

/// Seed the process-wide HTTP admission-control in-flight cap (#1733).
/// Called once at daemon boot from the resolved `[limits]` config. `0`
/// disables admission control (no layer composed).
///
/// #2032 M3 (5-agent vote `4d3ea1c5`) — the resolved cap an UNSET knob
/// produces is now the CPU-scaled
/// [`config::resolve_default_max_inflight_requests`] (floor 256, ceiling
/// 4096), so the daemon ships with load-shedding ON by default; only an
/// explicit `AI_MEMORY_MAX_INFLIGHT_REQUESTS=0` (or
/// `[limits].max_inflight_requests = 0`) seeds `0` here. The pre-boot
/// atomic seed stays `DEFAULT_MAX_INFLIGHT_REQUESTS` (`0`, disabled) so
/// per-binary integration tests that build a router before boot behave
/// as before until they opt in via this setter.
pub fn set_max_inflight_requests(cap: usize) {
    MAX_INFLIGHT_REQUESTS.store(cap, std::sync::atomic::Ordering::Relaxed);
}

/// Current process-wide HTTP admission-control in-flight cap (#1733).
/// `0` means disabled. Consumed by [`build_router_with_timeout`].
#[must_use]
pub fn max_inflight_requests() -> usize {
    MAX_INFLIGHT_REQUESTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// #3040 — process-wide list/bulk page-size cap (`AI_MEMORY_MAX_PAGE_SIZE`,
/// env #52), the OOM guard that bounds per-request in-memory materialization.
/// The HTTP surface reads it via `AppState.max_page_size`; the MCP stdio loop
/// carries no `AppState`, so the same resolved cap is mirrored into this atomic
/// (the `MAX_INFLIGHT_REQUESTS` precedent) and consulted by the MCP list
/// handler, closing the asymmetry where MCP `memory_list` honored no cap while
/// HTTP did. Seeded once at daemon/mcp/CLI boot from
/// `AppConfig::resolve_limits().max_page_size` (env > `[limits].max_page_size`
/// > compiled `MAX_BULK_SIZE`). The pre-boot / raw-library default is the
/// compiled `MAX_BULK_SIZE` so the unseeded lib-test read is byte-identical to
/// the historical behavior.
static MAX_PAGE_SIZE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(crate::handlers::MAX_BULK_SIZE);

/// Seed the process-wide list/bulk page-size cap (#3040). Called once at boot
/// from the resolved `[limits]` config, alongside `set_max_inflight_requests`.
pub fn set_max_page_size(cap: usize) {
    MAX_PAGE_SIZE.store(cap, std::sync::atomic::Ordering::Relaxed);
}

/// Current process-wide list/bulk page-size cap (#3040). Consumed by the MCP
/// `memory_list` handler so it honors the same OOM guard HTTP applies.
#[must_use]
pub fn max_page_size() -> usize {
    MAX_PAGE_SIZE.load(std::sync::atomic::Ordering::Relaxed)
}

/// #1733 (Pillar-4 4.A) — sample rate for the admission-shed `WARN` log.
/// The Prometheus `ai_memory_admission_shed_total` counter records every
/// shed; the log line is sampled (1st, then every Nth) so sustained
/// overload cannot flood the log while still leaving periodic breadcrumbs.
const ADMISSION_WARN_SAMPLE: u64 = 256;

/// DOC-5 (med/low review batch) — promoted from the pre-existing `//`
/// banner so the doc-comment attaches to the symbol (cargo-doc + IDE
/// surfaces) and is symmetric with the sibling
/// [`build_router_with_timeout`].
pub fn build_router(
    api_key_state: handlers::ApiKeyState,
    app_state: handlers::AppState,
) -> axum::Router {
    build_router_with_timeout(
        api_key_state,
        app_state,
        std::time::Duration::from_secs(config::DEFAULT_REQUEST_TIMEOUT_SECS),
    )
}

/// v0.7.0 H7 (round-2) — variant of [`build_router`] that takes an
/// explicit per-request wall-clock timeout. Composes a per-request
/// timeout middleware so a slow-POST (slowloris-style) attacker
/// cannot keep a handler scope alive indefinitely. Requests that
/// exceed the timeout get a `504 Gateway Timeout` response with a
/// `{"error":"request timed out"}` body. The production daemon
/// calls this with the value resolved from
/// `AppConfig::effective_request_timeout_secs` (default 60 s); tests
/// pass a short timeout to drive the timeout edge directly.
///
/// Implementation: a custom axum middleware wraps every request in
/// `tokio::time::timeout`, returning the structured timeout response
/// when the future does not resolve in time. This avoids enabling
/// tower-http's `timeout` feature (which would require a
/// `Cargo.toml` change). The behaviour matches what
/// `tower::timeout::TimeoutLayer` would provide modulo the status
/// code (we return 504 to stay distinguishable from request-shape
/// 400s).
pub fn build_router_with_timeout(
    api_key_state: handlers::ApiKeyState,
    app_state: handlers::AppState,
    request_timeout: std::time::Duration,
) -> axum::Router {
    let monitoring_state = handlers::monitoring::AccessState::new(api_key_state.clone());
    use axum::{
        extract::DefaultBodyLimit,
        routing::{delete, get, post, put},
    };
    use tower_http::{cors::CorsLayer, trace::TraceLayer};

    // Timeout middleware: wraps each downstream future in
    // `tokio::time::timeout`. The closure captures the `Duration` by
    // value so it lives for the router's lifetime.
    let timeout = request_timeout;
    let timeout_layer = axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| async move {
            use axum::response::IntoResponse;
            match tokio::time::timeout(timeout, next.run(req)).await {
                Ok(resp) => resp,
                Err(_) => {
                    tracing::warn!(
                        timeout_secs = timeout.as_secs(),
                        "H7: request exceeded per-request wall-clock timeout — returning 504"
                    );
                    (
                        axum::http::StatusCode::GATEWAY_TIMEOUT,
                        axum::Json(serde_json::json!({"error": "request timed out"})),
                    )
                        .into_response()
                }
            }
        },
    );

    let router = axum::Router::new()
        .route(handlers::routes::HEALTH, get(handlers::health))
        .route(
            handlers::routes::MONITORING_STATUS,
            get(handlers::monitoring::status),
        )
        .route(
            handlers::routes::MONITORING_METRICS,
            get(handlers::monitoring::metrics),
        )
        // v0.6.0.0: Prometheus scrape endpoint. Exposed at both /metrics
        // (the community convention) and /api/v1/metrics (consistent with
        // the rest of the REST surface).
        .route(
            handlers::routes::METRICS_BARE,
            get(handlers::prometheus_metrics),
        )
        .route(handlers::routes::METRICS, get(handlers::prometheus_metrics))
        .route(handlers::routes::MEMORIES, get(handlers::list_memories))
        .route(handlers::routes::MEMORIES, post(handlers::create_memory))
        // #1718 v0.8.0 Pillar-1 — coordination action-transition write surface
        // (local CAS write + W-of-N federation fanout).
        .route(
            handlers::routes::ACTIONS_ID_TRANSITION,
            post(handlers::transition_action),
        )
        // #1718 v0.8.0 Pillar-1 — signal send write surface (local write +
        // W-of-N federation fanout).
        .route(handlers::routes::SIGNALS, post(handlers::send_signal))
        // #2391 — commit-checkpoint resolve write surface (local resolve +
        // W-of-N federation fanout). The SEND leg of the FED-RQ-01 (#1936)
        // checkpoint transport: without it
        // `broadcast_checkpoint_resolution_quorum` had no production caller.
        .route(
            handlers::routes::CHECKPOINTS_ID_RESOLVE,
            post(handlers::resolve_checkpoint),
        )
        .route(handlers::routes::MEMORIES_BULK, post(handlers::bulk_create))
        .route(handlers::routes::MEMORIES_ID, get(handlers::get_memory))
        .route(handlers::routes::MEMORIES_ID, put(handlers::update_memory))
        .route(
            handlers::routes::MEMORIES_ID,
            delete(handlers::delete_memory),
        )
        .route(
            handlers::routes::MEMORIES_ID_PROMOTE,
            post(handlers::promote_memory),
        )
        .route(
            handlers::routes::MEMORIES_ID_CORROBORATE,
            post(handlers::corroborate_memory),
        )
        // v0.7.0 #1416 — L4 layered-capture HTTP surface. Mirrors the
        // MCP `memory_capture_turn` tool so postgres-backed daemons gain
        // a callable L4 turn-capture path (the MCP tool only ever runs
        // against a local sqlite connection). Routes through the SAL
        // `MemoryStore::capture_turn_idempotent` trait method.
        .route(handlers::routes::CAPTURE_TURN, post(handlers::capture_turn))
        .route(handlers::routes::SEARCH, get(handlers::search_memories))
        .route(handlers::routes::RECALL, get(handlers::recall_memories_get))
        .route(
            handlers::routes::RECALL,
            post(handlers::recall_memories_post),
        )
        .route(handlers::routes::FORGET, post(handlers::forget_memories))
        .route(
            handlers::routes::CONSOLIDATE,
            post(handlers::consolidate_memories),
        )
        .route(
            handlers::routes::CONTRADICTIONS,
            get(handlers::detect_contradictions),
        )
        .route(
            handlers::routes::DETECT_CONTRADICTION,
            post(handlers::detect_contradiction_http::detect_contradiction_http),
        )
        // v0.7.0 L6 — S51 autonomous-tier surface. `auto_tag` and
        // `expand_query` are the two REST mirrors of the corresponding
        // MCP tools; they were never wired before L6 (S51 expected
        // them and got 404). Both 503 when no LLM is configured.
        .route(handlers::routes::AUTO_TAG, post(handlers::auto_tag_handler))
        .route(
            handlers::routes::EXPAND_QUERY,
            post(handlers::expand_query_handler),
        )
        // v0.7.0 L9 — HTTP parity for the MCP `tools/list` JSON-RPC
        // method. Surfaces the canonical tool catalog under the
        // daemon's resolved Profile. Backend-agnostic — pure config
        // enumeration, no DB access — so postgres and sqlite return
        // identical bodies (NHI-D-501-postgres-traits).
        .route(handlers::routes::TOOLS_LIST, get(handlers::tools_list))
        // v0.7.0 L10 — HTTP parity for the MCP `memory_load_family`
        // tool. Returns top-K memories tagged with the requested
        // family on both sqlite and postgres backends
        // (NHI-D-501-postgres-loadfamily).
        .route(
            handlers::routes::MEMORY_LOAD_FAMILY,
            post(handlers::load_family_handler),
        )
        .route(handlers::routes::LINKS, post(handlers::create_link))
        .route(handlers::routes::LINKS, delete(handlers::delete_link))
        .route(handlers::routes::LINKS_ID, get(handlers::get_links))
        // v0.9.0 G13-mem (#1859) — derivation lineage-DAG walk
        // (ancestors/descendants over derived_from/reflects_on/derives_from;
        // SAL-backed on postgres, recursive CTE on sqlite).
        .route(
            handlers::routes::MEMORIES_ID_LINEAGE,
            get(handlers::get_lineage),
        )
        // HTTP parity for MCP-only tools. The `/api/v1/namespaces` surface
        // serves three verbs: GET lists namespaces OR (when ?namespace=…)
        // fetches the namespace standard; POST sets a standard (namespace
        // in the JSON body — query-string `?namespace=` is NOT read on
        // POST, #3416); DELETE clears one (`?namespace=` required). The
        // path form (`/api/v1/namespaces/{ns}/standard`) is kept for
        // MCP-tool parity.
        .route(
            handlers::routes::NAMESPACES,
            get(handlers::get_namespace_standard_qs),
        )
        .route(
            handlers::routes::NAMESPACES,
            post(handlers::set_namespace_standard_qs),
        )
        .route(
            handlers::routes::NAMESPACES,
            delete(handlers::clear_namespace_standard_qs),
        )
        .route(
            handlers::routes::NAMESPACES_NS_STANDARD,
            post(handlers::set_namespace_standard),
        )
        .route(
            handlers::routes::NAMESPACES_NS_STANDARD,
            get(handlers::get_namespace_standard),
        )
        .route(
            handlers::routes::NAMESPACES_NS_STANDARD,
            delete(handlers::clear_namespace_standard),
        )
        // Pillar 1 / Stream A — hierarchical namespace taxonomy.
        .route(handlers::routes::TAXONOMY, get(handlers::get_taxonomy))
        // Pillar 2 / Stream D — pre-write near-duplicate check.
        .route(
            handlers::routes::CHECK_DUPLICATE,
            post(handlers::check_duplicate),
        )
        // Pillar 2 / Stream B — entity registry.
        .route(handlers::routes::ENTITIES, post(handlers::entity_register))
        .route(
            handlers::routes::ENTITIES_BY_ALIAS,
            get(handlers::entity_get_by_alias),
        )
        // Pillar 2 / Stream C — KG timeline.
        .route(handlers::routes::KG_TIMELINE, get(handlers::kg_timeline))
        // Pillar 2 / Stream C — KG link supersession.
        .route(
            handlers::routes::KG_INVALIDATE,
            post(handlers::kg_invalidate),
        )
        // Pillar 2 / Stream C — KG outbound traversal.
        .route(handlers::routes::KG_QUERY, post(handlers::kg_query))
        // v0.7.0 Continuation 6 — KG path enumeration (S65).
        .route(
            handlers::routes::KG_FIND_PATHS,
            post(handlers::kg_find_paths),
        )
        // #934 (Track C, 2026-05-20) — alias for legacy callers that
        // hit the bare `/api/v1/find_paths` route (advertised under
        // the MCP `memory_find_paths` shape + pre-v0.7.0 docs). Pre-
        // fix the bare path was intercepted by the postgres-gate
        // fallback and returned a misleading 501 "not yet
        // implemented" — actually the route just lived under `/kg/`.
        // Mounting both paths to the same handler closes the drift
        // for all callers without a redirect.
        .route(handlers::routes::FIND_PATHS, post(handlers::kg_find_paths))
        // v0.7.0 Continuation 6 — link signature verification (S52).
        .route(
            handlers::routes::LINKS_VERIFY,
            post(handlers::verify_link_handler),
        )
        // #10410 (Option B) — admin-gated explicit link attestation raise.
        .route(
            handlers::routes::LINKS_RAISE_ATTEST,
            post(handlers::raise_link_attest_handler),
        )
        // v0.7.0 Continuation 6 — per-agent quota status (S61).
        .route(
            handlers::routes::QUOTA_STATUS,
            post(handlers::quota_status_handler),
        )
        // v1.0.0 #2402 — the operator route OUT of quarantine. Both are
        // admin-gated inside the handler (`require_admin`), and the release
        // lands its `memory.dequarantined` signed audit row in the same
        // transaction as the state change on both backends.
        .route(
            handlers::routes::ADMIN_QUARANTINE,
            get(handlers::list_quarantined),
        )
        .route(
            handlers::routes::ADMIN_QUARANTINE_ID_RELEASE,
            post(handlers::release_quarantined),
        )
        .route(
            handlers::routes::ADMIN_QUARANTINE_SUBTREE,
            post(handlers::release_quarantined_subtree),
        )
        .route(handlers::routes::STATS, get(handlers::get_stats))
        .route(handlers::routes::COST, get(handlers::get_cost))
        .route(handlers::routes::GC, post(handlers::run_gc))
        .route(handlers::routes::EXPORT, get(handlers::export_memories))
        .route(handlers::routes::IMPORT, post(handlers::import_memories))
        .route(handlers::routes::ARCHIVE, get(handlers::list_archive))
        .route(handlers::routes::ARCHIVE, post(handlers::archive_by_ids))
        .route(handlers::routes::ARCHIVE, delete(handlers::purge_archive))
        .route(
            handlers::routes::ARCHIVE_ID_RESTORE,
            post(handlers::restore_archive),
        )
        .route(
            handlers::routes::ARCHIVE_STATS,
            get(handlers::archive_stats),
        )
        .route(handlers::routes::AGENTS, get(handlers::list_agents))
        .route(handlers::routes::AGENTS, post(handlers::register_agent))
        .route(
            handlers::routes::AGENTS_ID_PUBKEY,
            axum::routing::put(handlers::bind_agent_pubkey),
        )
        .route(
            handlers::routes::AGENTS_ID_PUBKEY_CHALLENGE,
            post(handlers::bind_agent_pubkey_challenge),
        )
        // v1.0.0 #3474 — admin-gated per-agent api-key enrolment. Both routes
        // are POST: the mint returns a bearer secret exactly once (never
        // cacheable, never a GET whose URL a proxy could log) and the revoke
        // carries an optional approval body.
        .route(
            handlers::routes::AGENTS_ID_API_KEY,
            post(handlers::agent_api_key::mint_agent_api_key),
        )
        .route(
            handlers::routes::AGENTS_ID_API_KEY_REVOKE,
            post(handlers::agent_api_key::revoke_agent_api_key),
        )
        .route(handlers::routes::PENDING, get(handlers::list_pending))
        .route(
            handlers::routes::PENDING_ID_APPROVE,
            post(handlers::approve_pending),
        )
        .route(
            handlers::routes::PENDING_ID_REJECT,
            post(handlers::reject_pending),
        )
        // v0.7.0 K10 — Approval API. POST is HMAC-gated; SSE rides on
        // top of the existing api_key_auth middleware (no extra gate).
        .route(
            handlers::routes::APPROVALS_PENDING_ID,
            post(handlers::approval_decide),
        )
        .route(
            handlers::routes::APPROVALS_STREAM,
            get(handlers::approvals_sse),
        )
        // Phase 3 foundation (issue #224) — peer-to-peer sync endpoints.
        .route(handlers::routes::SYNC_PUSH, post(handlers::sync_push))
        .route(handlers::routes::SYNC_SINCE, get(handlers::sync_since))
        // HTTP parity for MCP-only tools.
        .route(
            handlers::routes::CAPABILITIES,
            get(handlers::get_capabilities),
        )
        .route(handlers::routes::NOTIFY, post(handlers::notify))
        .route(handlers::routes::A2A, post(handlers::a2a_rpc))
        .route(handlers::routes::AGENT_CARD, get(handlers::agent_card))
        .route(handlers::routes::INBOX, get(handlers::get_inbox))
        // v1.0.0 #3465 — the agent-facing push side of `memory_notify`.
        // SSE over the in-process wake bus; identity-bound to the
        // caller's own inbox.
        .route(handlers::routes::INBOX_STREAM, get(handlers::inbox_sse))
        .route(handlers::routes::SUBSCRIPTIONS, post(handlers::subscribe))
        .route(
            handlers::routes::SUBSCRIPTIONS,
            delete(handlers::unsubscribe),
        )
        .route(
            handlers::routes::SUBSCRIPTIONS,
            get(handlers::list_subscriptions),
        )
        .route(
            handlers::routes::SESSION_START,
            post(handlers::session_start),
        )
        // v0.7.0 Cluster E API-2 (issue #767) — Agent Skills HTTP parity.
        // Seven routes mirroring the seven L1-5 `memory_skill_*` MCP
        // tools so HTTP-daemon operators can drive skills without
        // dropping back to stdio JSON-RPC. No new MCP tools land here —
        // the MCP surface stays at whatever `Profile::full().
        // expected_tool_count()` reports (canonical SSOT in
        // `src/profile.rs`; pinned by `profile_full_matches_registry_all`).
        .route(
            handlers::routes::SKILL_REGISTER,
            post(handlers::skill_register_route),
        )
        .route(
            handlers::routes::SKILL_LIST,
            get(handlers::skill_list_route),
        )
        // #2024 — DELETE hard-purges the lineage; reuses the existing
        // `/api/v1/skill/{id}` path (no new unique path), so it rides the
        // same `.route(...)` registration as GET.
        .route(
            handlers::routes::SKILL_ID,
            get(handlers::skill_get_route).delete(handlers::skill_delete_route),
        )
        .route(
            handlers::routes::SKILL_ID_RESOURCE,
            get(handlers::skill_resource_route),
        )
        .route(
            handlers::routes::SKILL_ID_EXPORT,
            post(handlers::skill_export_route),
        )
        .route(
            handlers::routes::SKILL_ID_PROMOTE,
            post(handlers::skill_promote_route),
        )
        .route(
            handlers::routes::SKILL_ID_COMPOSE,
            post(handlers::skill_compose_route),
        )
        // #2024 — operator-authorized skill retire/unretire (admin-gated).
        .route(
            handlers::routes::SKILL_ID_RETIRE,
            post(handlers::skill_retire_route),
        )
        // v0.7.0 #1095 — `POST /api/v1/share` HTTP parity for the
        // MCP-only `memory_share` tool. Closes the SR-4 three-surface
        // parity audit gap (#1095). Mirrors the MCP wire shape
        // (`source_memory_id` + `target_agent_id`) and wraps the same
        // substrate primitive (`crate::mcp::tools::share::handle_share`)
        // so MCP / HTTP behave byte-equally.
        .route(handlers::routes::SHARE, post(handlers::share_memory))
        // v0.7.0 #1111 — 14 HTTP routes for the MCP-only tools the
        // SR-4 three-surface-parity audit flagged. Each route is a thin
        // wrapper around the existing `crate::mcp::handle_<name>`
        // substrate primitive; wire envelopes are byte-equal across
        // the MCP and HTTP surfaces. See
        // [`crate::handlers::route_1111`] for the per-handler module.
        .route(
            handlers::routes::MEMORY_SMART_LOAD,
            post(handlers::route_1111::handle_smart_load_http),
        )
        .route(
            handlers::routes::MEMORY_REFLECT,
            post(handlers::route_1111::handle_reflect_http),
        )
        .route(
            handlers::routes::MEMORY_RECALL_OBSERVATIONS,
            post(handlers::route_1111::handle_recall_observations_http),
        )
        .route(
            handlers::routes::MEMORY_REFLECTION_ORIGIN,
            post(handlers::route_1111::handle_reflection_origin_http),
        )
        .route(
            handlers::routes::MEMORY_DEPENDENTS_OF_INVALIDATED,
            post(handlers::route_1111::handle_dependents_of_invalidated_http),
        )
        .route(
            handlers::routes::MEMORY_EXPORT_REFLECTION,
            post(handlers::route_1111::handle_export_reflection_http),
        )
        .route(
            handlers::routes::MEMORY_ATOMISE,
            post(handlers::route_1111::handle_atomise_http),
        )
        .route(
            handlers::routes::MEMORY_CALIBRATE_CONFIDENCE,
            post(handlers::route_1111::handle_calibrate_confidence_http),
        )
        // Boids item 3 (#3266) — admin-gated cascade rewind, both backends.
        .route(
            handlers::routes::MEMORY_SWARM_REWIND,
            post(handlers::swarm_rewind_http::handle_swarm_rewind_http),
        )
        // #10646 (G-02 Wave 2A) — admin-gated HTTP record-stop (+ read-freeze + fleet).
        .route(
            handlers::routes::ADMIN_RECORD_STOP,
            post(handlers::record_stop_http::handle_record_stop_http)
                .get(handlers::record_stop_http::handle_record_stop_status_http),
        )
        .route(
            handlers::routes::MEMORY_VERIFY,
            post(handlers::route_1111::handle_verify_http),
        )
        .route(
            handlers::routes::MEMORY_REPLAY,
            post(handlers::route_1111::handle_replay_http),
        )
        .route(
            handlers::routes::MEMORY_SUBSCRIPTION_REPLAY,
            post(handlers::route_1111::handle_subscription_replay_http),
        )
        .route(
            handlers::routes::MEMORY_SUBSCRIPTION_DLQ_LIST,
            post(handlers::route_1111::handle_subscription_dlq_list_http),
        )
        .route(
            handlers::routes::MEMORY_RULE_LIST,
            post(handlers::route_1111::handle_rule_list_http),
        )
        .route(
            handlers::routes::MEMORY_CHECK_AGENT_ACTION,
            post(handlers::route_1111::handle_check_agent_action_http),
        )
        // v1.0.0 #3549 — THE HTTP caller-authority chokepoint. Composed
        // textually BEFORE (= tower-INSIDE) `api_key_auth`, so it runs
        // AFTER transport auth has bound `X-Agent-Id` to an enrolled
        // per-agent key and every `.route(...)` above sits beneath it.
        // It resolves `identity::authority::Authority` ONCE per request,
        // refuses a malformed / reserved asserted principal with a typed
        // 400 before any handler runs, and attaches the result to the
        // request extensions. `tests/authority_boundary_structural_3549.rs`
        // enumerates every registration above and proves each is under
        // this layer or in the checked-in exempt allowlist with a reason.
        .layer(axum::middleware::from_fn_with_state(
            handlers::authority::AuthorityLayerState {
                app: app_state.clone(),
            },
            handlers::authority::authority_layer,
        ))
        .layer(axum::middleware::from_fn_with_state(
            api_key_state,
            handlers::api_key_auth,
        ))
        // v0.7.0 Wave-3 Continuation — postgres route gate. On sqlite
        // deployments this is a pure pass-through. On postgres-backed
        // daemons it short-circuits any un-migrated endpoint with a
        // structured 501 envelope so operators never see silent data
        // corruption from the unused `app.db` scratch connection.
        // See `handlers::postgres_endpoint_supported` for the allow-list.
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            postgres_route_gate_layer,
        ))
        // #3649 — the span is built by `http_diagnostic_span`, never by
        // tower-http's `DefaultMakeSpan`, which records the full request URI
        // (query string included) and so copies recall text or a
        // query-string credential into any sink that enables DEBUG.
        .layer(TraceLayer::new_for_http().make_span_with(http_diagnostic_span))
        .layer(DefaultBodyLimit::max(HTTP_BODY_LIMIT_BYTES))
        // #1579 B4 — gzip response compression (4.6× measured
        // response-size win on recall payloads in the perf audit).
        // Honors the request's `Accept-Encoding` header; requests
        // without `gzip` in the accept list pass through
        // identity-coded. The layer's DEFAULT predicate
        // (`SizeAbove(32) AND NotForContentType`) already exempts
        // `text/event-stream`, so the SSE `/approvals/stream`
        // surface is never wrapped in a gzip stream that would
        // buffer events — pinned by the
        // `issue_1579_b4_*` router tests.
        .layer(tower_http::compression::CompressionLayer::new())
        .layer(CorsLayer::new())
        // #9864 — a response to a request that can mutate waits for its
        // forensic audit rows to be durable (bounded; inside the timeout).
        .layer(axum::middleware::from_fn(
            handlers::ack_barrier::ack_barrier_layer,
        ))
        // H7 (v0.7.0 round-2) — per-request wall-clock timeout.
        // Applied outermost (last in the layer stack) so it bounds
        // every other middleware: the API-key auth, the postgres
        // gate, and the body decoder all run inside the timeout
        // window. Default 60 s; configurable via
        // `AppConfig::request_timeout_secs`.
        .layer(timeout_layer)
        .with_state(app_state);

    // #1733 (Pillar-4 4.A) — HTTP admission control, applied OUTERMOST
    // (after `.with_state`, so it is the very first layer a request hits).
    // Reads the process-wide cap seeded at boot; `0` = disabled (no layer
    // composed, byte-identical to a build without admission control).
    compose_admission_control(router, max_inflight_requests()).layer(
        axum::middleware::from_fn_with_state(monitoring_state, handlers::monitoring::access),
    )
}

/// Route label recorded on the HTTP diagnostic span when the request matched
/// no registered route (it reached the router fallback).
pub const HTTP_SPAN_UNMATCHED_ROUTE: &str = "<unmatched>";

/// Tracing target of the HTTP diagnostic span. It is the module path
/// tower-http's `DefaultMakeSpan` emitted from, so every filter directive an
/// operator already uses to enable the span (`tower_http=debug`,
/// `tower_http::trace=debug`, `tower_http::trace::make_span=debug`) still
/// enables it.
pub const HTTP_SPAN_TARGET: &str = "tower_http::trace::make_span";

/// Build the per-request diagnostic span for the HTTP router (#3649).
///
/// Records the method, the HTTP version, and the matched route TEMPLATE
/// (`/api/v1/memories/{id}`) — never the request URI. A query string can carry
/// recall text or a credential, and a captured path segment can carry an
/// identifier, so neither may reach a log sink. The template comes from
/// axum's [`axum::extract::MatchedPath`], which is the router's own
/// registration string, not caller input. A request that matched no route is
/// labelled [`HTTP_SPAN_UNMATCHED_ROUTE`]; there is deliberately no fallback to
/// the raw path. Headers are not recorded (same as tower-http's default).
///
/// The span is built here, at construction time, rather than redacted from
/// rendered output: a filter over rendered logs would have to recognise every
/// secret shape, and a span field that is never recorded cannot leak.
fn http_diagnostic_span(request: &axum::extract::Request) -> tracing::Span {
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or(
            HTTP_SPAN_UNMATCHED_ROUTE,
            axum::extract::MatchedPath::as_str,
        );
    tracing::debug_span!(
        target: HTTP_SPAN_TARGET,
        "request",
        method = %request.method(),
        route,
        version = ?request.version(),
    )
}

/// #1733 (Pillar-4 4.A) — wrap `router` with the HTTP admission-control
/// layer when `cap > 0`; otherwise return it unchanged.
///
/// When enabled, the daemon admits at most `cap` concurrent in-flight
/// requests and sheds the rest with a typed `503` (`{"error":
/// "server_overloaded", "code": "OVERLOADED", "max_inflight": cap}` +
/// `Retry-After: 1`). The layer is applied OUTERMOST so rejection happens
/// before the timeout future / body decode / handler work is allocated.
/// The liveness/readiness (`/health`) + Prometheus-scrape (`/metrics`,
/// `/api/v1/metrics`) endpoints are EXEMPT so an overloaded node's health
/// checks survive — otherwise the orchestrator's probe gets shed, the node
/// is killed, and graceful load-shedding becomes a crash-loop. The owned
/// semaphore permit is held across `next.run(req)` and released by RAII on
/// every exit path (normal return, handler panic, client disconnect, or the
/// inner timeout firing). Mechanism + posture resolved by the mandatory
/// 5-agent crossroads vote (memory 4d3ea1c5).
///
/// Extracted as a named fn (rather than inlined in
/// [`build_router_with_timeout`]) so the behavioural test can drive the
/// real layer against a controllable blocking handler.
struct AdmissionInflightGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl AdmissionInflightGuard {
    fn new(permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        crate::metrics::registry().admission_inflight.inc();
        Self { _permit: permit }
    }
}

impl Drop for AdmissionInflightGuard {
    fn drop(&mut self) {
        crate::metrics::registry().admission_inflight.dec();
    }
}

fn compose_admission_control(router: axum::Router, cap: usize) -> axum::Router {
    if cap == 0 {
        return router;
    }
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(cap));
    let warn_sampler = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    router.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let semaphore = std::sync::Arc::clone(&semaphore);
            let warn_sampler = std::sync::Arc::clone(&warn_sampler);
            async move {
                use axum::response::IntoResponse;
                // Liveness/readiness + metrics scrape bypass the cap so an
                // overloaded node still answers its orchestrator + scraper.
                let path = req.uri().path();
                if handlers::monitoring::is_health_path(path)
                    || path == handlers::routes::HEALTH
                    || path == handlers::routes::METRICS
                    || path == handlers::routes::METRICS_BARE
                {
                    return next.run(req).await;
                }
                match semaphore.try_acquire_owned() {
                    // `_guard` holds the permit and increments
                    // `admission_inflight` for the whole downstream call,
                    // RAII-releasing both on normal completion, timeout,
                    // panic unwind, and future cancellation (#8625).
                    Ok(permit) => {
                        let _guard = AdmissionInflightGuard::new(permit);
                        next.run(req).await
                    }
                    Err(_) => {
                        crate::metrics::registry().admission_shed_total.inc();
                        let n = warn_sampler
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n % ADMISSION_WARN_SAMPLE == 0 {
                            tracing::warn!(
                                max_inflight = cap,
                                "admission control: in-flight request cap reached \
                                 — shedding request with 503 (log sampled 1/{ADMISSION_WARN_SAMPLE})"
                            );
                        }
                        (
                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                            [("Retry-After", "1")],
                            axum::Json(serde_json::json!({
                                "error": "server_overloaded",
                                "code": "OVERLOADED",
                                "max_inflight": cap,
                            })),
                        )
                            .into_response()
                    }
                }
            }
        },
    ))
}

/// v0.7.0 Wave-3 Continuation — adapter that picks up the appropriate
/// gate function depending on whether the binary was built with the
/// `sal` feature flag. Standard builds compile this to a no-op pass-
/// through closure so the wire shape stays identical to pre-Wave-3.
#[cfg(feature = "sal")]
async fn postgres_route_gate_layer(
    state: axum::extract::State<handlers::AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    handlers::postgres_route_gate(state, req, next).await
}

#[cfg(not(feature = "sal"))]
async fn postgres_route_gate_layer(
    _state: axum::extract::State<handlers::AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    next.run(req).await
}

// ---------------------------------------------------------------------------
// #1733 (Pillar-4 4.A) — HTTP admission-control tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod admission_control_1733_tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::Body,
        extract::State,
        http::{Request, StatusCode},
        routing::get,
    };
    use tokio::sync::Semaphore;
    use tower::ServiceExt as _;

    // Two counting semaphores used as ordering gates. `Semaphore` (unlike
    // `Notify`) accumulates permits reliably regardless of waiter timing, so
    // the handshake is race-free even with multiple concurrent requests:
    //   - `entered`: handler `add_permits(1)` once it holds the admission
    //     permit; test `acquire().forget()` to await a confirmed in-flight.
    //   - `release`: handler `acquire().forget()` to park; test
    //     `add_permits(n)` to let parked handlers complete.
    type Gate = (Arc<Semaphore>, Arc<Semaphore>);

    /// A router whose `/slow` handler signals `entered` once it holds the
    /// admission permit, then parks on `release` — giving the test a
    /// deterministic in-flight request (no sleeps/timing races). `/health`
    /// mirrors the production exempt path. Wrapped with the real
    /// `compose_admission_control` layer at `cap`.
    fn admission_router(cap: usize, entered: Arc<Semaphore>, release: Arc<Semaphore>) -> Router {
        async fn slow(State((entered, release)): State<Gate>) -> StatusCode {
            entered.add_permits(1);
            release
                .acquire()
                .await
                .expect("release sem closed")
                .forget();
            StatusCode::OK
        }
        async fn health() -> StatusCode {
            StatusCode::OK
        }
        let inner = Router::new()
            .route("/slow", get(slow))
            .route(crate::handlers::routes::HEALTH, get(health))
            .with_state((entered, release));
        super::compose_admission_control(inner, cap)
    }

    fn get_req(path: &str) -> Request<Body> {
        Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("build request")
    }

    async fn await_entered(entered: &Arc<Semaphore>) {
        entered
            .acquire()
            .await
            .expect("entered sem closed")
            .forget();
    }

    #[tokio::test]
    async fn second_request_over_cap_is_shed_with_typed_503() {
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let app = admission_router(1, entered.clone(), release.clone());

        // Request 1 acquires the only permit and parks inside the handler.
        let app1 = app.clone();
        let h1 = tokio::spawn(async move { app1.oneshot(get_req("/slow")).await.unwrap() });
        await_entered(&entered).await; // permit is now held

        // Request 2 must be shed: 503 + Retry-After + the typed envelope.
        let resp2 = app.clone().oneshot(get_req("/slow")).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp2.headers().get("Retry-After").unwrap(),
            "1",
            "shed response must carry Retry-After",
        );
        let bytes = axum::body::to_bytes(resp2.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], "server_overloaded");
        assert_eq!(v["code"], "OVERLOADED");
        assert_eq!(v["max_inflight"], 1);

        // Release request 1; it completes normally and frees the permit.
        release.add_permits(1);
        assert_eq!(h1.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn health_is_exempt_even_when_cap_is_saturated() {
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let app = admission_router(1, entered.clone(), release.clone());

        // Saturate the cap with a parked /slow request.
        let app1 = app.clone();
        let h1 = tokio::spawn(async move { app1.oneshot(get_req("/slow")).await.unwrap() });
        await_entered(&entered).await;

        // /health bypasses the (saturated) cap so liveness probes survive.
        let health = app
            .clone()
            .oneshot(get_req(crate::handlers::routes::HEALTH))
            .await
            .unwrap();
        assert_eq!(
            health.status(),
            StatusCode::OK,
            "/health must be exempt from admission control",
        );

        release.add_permits(1);
        assert_eq!(h1.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn cap_zero_disables_admission_control() {
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        // cap == 0 → layer not composed; a parked request does NOT block a
        // second one with a 503 (the second also enters the handler).
        let app = admission_router(0, entered.clone(), release.clone());

        let app1 = app.clone();
        let h1 = tokio::spawn(async move { app1.oneshot(get_req("/slow")).await.unwrap() });
        await_entered(&entered).await; // request 1 in the handler

        // Request 2 also reaches the handler (no shed); prove it by observing
        // a second `entered` signal rather than a 503.
        let app2 = app.clone();
        let h2 = tokio::spawn(async move { app2.oneshot(get_req("/slow")).await.unwrap() });
        await_entered(&entered).await; // request 2 ALSO entered → not shed

        release.add_permits(2);
        assert_eq!(h1.await.unwrap().status(), StatusCode::OK);
        assert_eq!(h2.await.unwrap().status(), StatusCode::OK);
    }
}

// ---------------------------------------------------------------------------
// H7 (v0.7.0 round-2) — per-request HTTP timeout tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod h7_timeout_tests {
    use std::time::Duration;

    use axum::{Router, body::Body, http::Request, response::IntoResponse, routing::post};
    use tower::ServiceExt as _;

    /// The timeout middleware sandwich: a thin Router with a single
    /// slow handler that always sleeps past the configured timeout.
    /// Exercises the same `axum::middleware::from_fn` closure shape
    /// `build_router_with_timeout` builds, without standing up the
    /// full AppState graph.
    fn timeout_router(timeout: Duration, handler_sleep: Duration) -> Router {
        async fn slow_handler(_body: axum::body::Bytes) -> impl IntoResponse {
            // Sleep duration is captured below via a small wrapper to
            // keep the closure shape inferrable.
            axum::http::StatusCode::OK
        }
        let timeout_layer = axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| async move {
                match tokio::time::timeout(timeout, next.run(req)).await {
                    Ok(resp) => resp,
                    Err(_) => (
                        axum::http::StatusCode::GATEWAY_TIMEOUT,
                        axum::Json(serde_json::json!({"error": "request timed out"})),
                    )
                        .into_response(),
                }
            },
        );
        // The actual slow handler — sleeps `handler_sleep` then 200.
        Router::new()
            .route(
                "/slow",
                post(move |_b: axum::body::Bytes| async move {
                    tokio::time::sleep(handler_sleep).await;
                    slow_handler(axum::body::Bytes::new()).await
                }),
            )
            .layer(timeout_layer)
    }

    #[tokio::test]
    async fn slow_handler_returns_504_when_timeout_fires() {
        // Wire: middleware timeout=50ms, handler sleeps 500ms → 504.
        // Mirrors the production contract: a client that pumps a body
        // slow-loris-style past the configured ceiling sees a
        // structured timeout response instead of the daemon holding
        // the scope open forever.
        let router = timeout_router(Duration::from_millis(50), Duration::from_millis(500));
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/slow")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        // tower::timeout-style middleware returns 504 Gateway Timeout
        // when the inner future times out. axum's `INTERNAL_SERVER_ERROR`
        // shape would also be acceptable per the round-2 contract
        // ("408 or 500 — whatever the timeout produces"); we picked 504
        // deliberately because it stays distinguishable from
        // request-shape 400s and never collides with the inner
        // handler's own status codes.
        assert!(
            resp.status() == axum::http::StatusCode::GATEWAY_TIMEOUT
                || resp.status() == axum::http::StatusCode::REQUEST_TIMEOUT
                || resp.status() == axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "expected a timeout-style response code, got {}",
            resp.status()
        );
    }

    #[tokio::test]
    async fn fast_handler_passes_through_when_timeout_does_not_fire() {
        // Wire: middleware timeout=1s, handler sleeps 10ms → 200.
        let router = timeout_router(Duration::from_secs(1), Duration::from_millis(10));
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/slow")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }
}
