// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Phase-1 pg-parity remediation (5-agent vote `4d3ea1c5`, Option B+) —
//! the CLAIMS-PARITY ANTI-REGRESSION GATE.
//!
//! ## Why this test exists
//!
//! The postgres surface gate (`postgres_endpoint_supported`,
//! `src/handlers/postgres_gate.rs`) is a HAND-MAINTAINED allow-list. A
//! route reaches a postgres-backed daemon's handler ONLY if it appears
//! there; everything else is shielded by a fail-closed 501 so an
//! un-migrated handler can never silently fall through to the empty
//! in-memory scratch SQLite `app.db` and read/write the WRONG database
//! (data corruption / loss, invisible to green CI).
//!
//! The v1.0 cert audit found the register's advertised pg-supported
//! count (56), the audit's count (73), and the SSOT total (94/80) all
//! disagreed — because a hand-maintained allow-list drifts silently
//! against the router. **That silent drift IS the omission class this
//! gate closes.** It converts every future edit to the allow-list (or
//! to the router) into a change this test flags, forcing an explicit,
//! reviewed update to the pinned inventory below — at which point a
//! reviewer must confirm the opened route's handler genuinely dispatches
//! to `app.store` (the pg SAL) and never `app.db.lock()`, per the
//! BINDING SAFETY INVARIANT.
//!
//! ## What it pins
//!
//! 1. **Source-level membership freeze** — the exact set of route-const
//!    and path-matcher names the allow-list references. A silent
//!    add/remove of a match arm fails here.
//! 2. **Runtime inventory + count** — over every registered production
//!    route, the authoritative pg-supported count and the exact
//!    fully-501 inventory. A route that gains/loses pg support fails
//!    here.
//! 3. **Structural subset** — every pg-supported (method, path) is a
//!    registered route (a supported-but-unregistered tuple would be a
//!    501-vs-404 wire-truthfulness violation).
//!
//! ## Companion control
//!
//! Freezing membership is HALF the control. The other half is the
//! per-opened-route PROOF-OF-DISPATCH integration test (drive the route
//! against a live pg daemon whose scratch sqlite is empty; assert a row
//! written via pg is returned — proving SAL dispatch, not a scratch
//! read). See `tests/serve_postgres_extended.rs` and the reflect /
//! reflection_origin / recall_observations proof tests. This gate makes
//! the inventory reviewable; those tests make each entry behaviourally
//! true.

// This gate's value is the prose: the doc comments ARE the reviewable,
// authoritative pg-supported inventory + the binding-safety rationale.
// Relax the doc-STYLE pedantic lints (identifier backticks / list
// indentation) here — the prose is intentional and human-facing. These
// allows sit BEFORE the `#![cfg]` so they still apply to the crate-level
// `//!` module docs on a non-sal build (e.g. the vectorlite CI leg),
// where `#![cfg(feature = "sal")]` empties the crate but the module docs
// are still linted.
// consolidated: promoted inner attribute to parent module
//
//
//
//
// consolidated: promoted inner attribute to parent module

use axum::http::Method;
use std::collections::BTreeSet;

use ai_memory::handlers::routes;
use ai_memory::handlers::{path_is_registered_route, postgres_endpoint_supported};

/// Every production `/api/v1` URL-path const, referenced by name so a
/// renamed/removed const breaks compilation here (router SSOT binding).
/// This IS the 80-unique-path inventory the `ARCHITECTURE_REFERENCE.md` architecture note
/// pins; keep it in lockstep with `src/handlers/routes.rs`.
fn all_registered_paths() -> Vec<&'static str> {
    vec![
        routes::ACTIONS_FRONTIER,
        routes::ACTIONS_ID_TRANSITION,
        routes::LEASES,
        routes::LEASES_ID,
        routes::LEASES_RELEASE,
        routes::LEASES_RENEW,
        // v1.0.0 #8444 + v1.1.0 #10813 - the Agent2Agent standard binding + SSE stream (served on postgres).
        routes::A2A,
        routes::AGENT_CARD,
        routes::A2A_STREAM,
        // v1.0.0 #2402 + #10646 G-13b — operator quarantine route-OUT + subtree decontamination.
        routes::ADMIN_QUARANTINE,
        routes::ADMIN_QUARANTINE_ID_RELEASE,
        routes::ADMIN_QUARANTINE_SUBTREE,
        // #10646 (G-02 Wave 2A) — admin-gated HTTP record-stop (+ read-freeze + fleet).
        routes::ADMIN_RECORD_STOP,
        routes::AGENTS,
        routes::AGENTS_ID_PUBKEY,
        // v1.0.0 #3464 — the proof-of-possession bind challenge.
        routes::AGENTS_ID_PUBKEY_CHALLENGE,
        // v1.0.0 #3474 — the admin per-agent api-key enrolment pair.
        routes::AGENTS_ID_API_KEY,
        routes::AGENTS_ID_API_KEY_REVOKE,
        routes::APPROVALS_PENDING_ID,
        routes::APPROVALS_STREAM,
        routes::ARCHIVE,
        routes::ARCHIVE_ID_RESTORE,
        routes::ARCHIVE_STATS,
        routes::AUTO_TAG,
        routes::CAPABILITIES,
        routes::CAPTURE_TURN,
        routes::CHECK_DUPLICATE,
        routes::CHECKPOINTS_ID_RESOLVE,
        routes::CONSOLIDATE,
        routes::CONTRADICTIONS,
        // v1.0.0 #3323 (G-12) — live cost observability (both SQLite & PG).
        routes::COST,
        routes::DETECT_CONTRADICTION,
        routes::ENTITIES,
        routes::ENTITIES_BY_ALIAS,
        routes::EXPAND_QUERY,
        routes::EXPORT,
        routes::FIND_PATHS,
        routes::FORGET,
        routes::GC,
        routes::HEALTH,
        routes::MONITORING_STATUS,
        routes::MONITORING_METRICS,
        routes::IMPORT,
        routes::INBOX,
        // v1.0.0 #3465 — agent-facing inbox wake SSE stream.
        routes::INBOX_STREAM,
        routes::KG_FIND_PATHS,
        routes::KG_INVALIDATE,
        routes::KG_QUERY,
        routes::KG_TIMELINE,
        routes::LINKS,
        routes::LINKS_ID,
        routes::LINKS_RAISE_ATTEST,
        routes::LINKS_VERIFY,
        routes::MEMORIES,
        routes::MEMORIES_BULK,
        routes::MEMORIES_ID,
        routes::MEMORIES_ID_CORROBORATE,
        routes::MEMORIES_ID_LINEAGE,
        routes::MEMORIES_ID_PAYLOAD,
        routes::MEMORIES_ID_PROMOTE,
        routes::MEMORIES_RESOLVE,
        routes::MEMORY_ATOMISE,
        routes::MEMORY_CALIBRATE_CONFIDENCE,
        routes::MEMORY_CHECK_AGENT_ACTION,
        routes::MEMORY_DEPENDENTS_OF_INVALIDATED,
        routes::MEMORY_EXPORT_REFLECTION,
        routes::MEMORY_LOAD_FAMILY,
        routes::MEMORY_RECALL_OBSERVATIONS,
        routes::MEMORY_REFLECT,
        routes::MEMORY_REFLECTION_ORIGIN,
        routes::MEMORY_REPLAY,
        routes::MEMORY_RULE_LIST,
        routes::MEMORY_SMART_LOAD,
        // Boids item 3 (#3266) — admin cascade rewind.
        routes::MEMORY_SWARM_REWIND,
        routes::MEMORY_SUBSCRIPTION_DLQ_LIST,
        routes::MEMORY_SUBSCRIPTION_REPLAY,
        routes::MEMORY_VERIFY,
        routes::METRICS,
        routes::METRICS_BARE,
        routes::NAMESPACES,
        routes::NAMESPACES_NS_STANDARD,
        routes::NOTIFY,
        routes::PENDING,
        routes::PENDING_ID_APPROVE,
        routes::PENDING_ID_REJECT,
        routes::QUOTA_STATUS,
        routes::RECALL,
        routes::SEARCH,
        routes::SESSION_START,
        routes::SHARE,
        routes::SIGNALS,
        routes::SKILL_ID,
        routes::SKILL_ID_COMPOSE,
        routes::SKILL_ID_EXPORT,
        routes::SKILL_ID_PROMOTE,
        routes::SKILL_ID_RESOURCE,
        routes::SKILL_ID_RETIRE,
        routes::SKILL_LIST,
        routes::SKILL_REGISTER,
        routes::SKILLS_ID_OUTCOMES,
        routes::SKILLS_ID_ROLLBACK,
        routes::SOVEREIGN_AGREEMENTS_VERIFY,
        routes::SOVEREIGN_ERASE_RECEIPTS_VERIFY,
        routes::STATS,
        routes::SUBSCRIPTIONS,
        routes::SYNC_PUSH,
        routes::SYNC_SINCE,
        routes::TAXONOMY,
        routes::TOOLS_LIST,
    ]
}

const METHODS: [Method; 4] = [Method::GET, Method::POST, Method::PUT, Method::DELETE];

/// The AUTHORITATIVE pg-supported inventory (2026-08-09, Phase-1 vote
/// `4d3ea1c5`): of the 82 unique production URL paths, exactly these 18
/// are FULLY fail-closed (no HTTP method reaches a postgres-backed
/// handler). Each is honest-v1.x-rescoped OR verified app.db-bound /
/// SAL-less:
///   - 8 skill routes — no pg skills table (`migrate_v82` no-op).
///   - `/api/v1/find_paths` — bare alias; operators use `/api/v1/kg/find_paths`.
///   - `/api/v1/share` — blocked on #3379, NOT on a missing pg SAL method.
///     `mcp::tools::share::handle_share` applies no caller-owns-source gate
///     at all, so a pg port must pick a `CallerContext` for the source read:
///     `for_admin` reproduces that hole as a cross-tenant read primitive, and
///     the header-derived caller closes it but makes pg deliberately stricter
///     than sqlite on a data-plane write. Fix #3379 first, then open the
///     route on BOTH backends together.
///   - route_1111 family that is verified app.db-bound (calls `app.db.lock()`
///     with no pg branch) or has NO SAL trait method:
///       memory_atomise, memory_calibrate_confidence, memory_smart_load,
///       memory_subscription_replay,
///       memory_subscription_dlq_list  (do-not-touch honest-v1.x set);
///       memory_rule_list + memory_check_agent_action (postgres ships NO
///         `governance_rules` table — a ~300+ LOC new-table gap the vote
///         explicitly refused to rush into the cert window).
/// 2026-08-29 (#3064): `memory_verify` LEFT this set — SAL
/// `verify_link` + `signed_at` on `VerifyLinkReport`.
/// 2026-08-29 (#3064 batch B): `memory_dependents_of_invalidated` LEFT
/// this set — SAL `list_dependents_of_invalidated` + `lineage_descendants`.
/// 2026-08-29 (#3064 batch C): `memory_export_reflection` LEFT this set —
/// SAL `get` + `list_outbound_reflects_on`.
/// 2026-08-29 (#3064 batch D): `memory_replay` LEFT this set —
/// SAL `replay_transcript_union` + `fetch_transcript_content`
/// (pg `memory_transcripts` / `memory_transcript_links` v22/v24).
/// 2026-09-05 (#3064 lane L-PGP family F5): `memory_atomise` LEFT this set
/// — its HTTP surface is STORAGE-FREE (the call site passes `handler: None`,
/// so `atomise_precheck` short-circuits to the tier-locked envelope before
/// any storage access), so the honest answer on postgres is that envelope
/// rather than a 501 implying the route works on sqlite.
/// 2026-09-05 (#3064 lane L-PGP family F3): `memory_calibrate_confidence`
/// LEFT this set — SAL `calibrate_confidence_report` over the pg
/// `confidence_shadow_observations` table (present since the bootstrap
/// schema; no new relation, no schema rung). CAVEAT: the port
/// reproduced sqlite's posture verbatim, and that posture has NO caller
/// gate on either backend — the aggregation spans every namespace, so
/// the report discloses per-namespace names + aggregate confidence
/// statistics to any caller reaching the route. Opening it on postgres
/// did not WIDEN the exposure (sqlite already served it) but does share
/// it with pg deployments. Tracked in #3507; fix belongs on BOTH
/// backends at once (cf. `/api/v1/share` + #3379 above).
/// 2026-09-05 (#3064 lane L-PGP family F2): `memory_smart_load` LEFT this
/// set — the family PICK is the pure `mcp::pick_family_for_intent` and the
/// family-tagged READ is the SAME SAL `list` + `Filter::metadata_eq` path
/// `memory_load_family` already uses on postgres. Never `app.db.lock()`.
/// 2026-09-05 (#3064 lane L-PGP family F1): `/api/v1/find_paths` LEFT
/// this set. It is a bare ALIAS: `src/lib.rs` routes it to the SAME
/// handler as the already-pg-supported `/api/v1/kg/find_paths`
/// (`handlers::kg_find_paths`, SAL `MemoryStore::find_paths`), so the
/// 501 was an allow-list omission, not a missing SAL method.
/// Opening ANY of these requires proving SAL dispatch first (see the
/// module doc) and updating this list with justification.
fn expected_fully_501_paths() -> BTreeSet<&'static str> {
    // `#10830` (`ARCH-03`) — all 5 remaining non-skill routes (`SHARE`,
    // `MEMORY_CHECK_AGENT_ACTION`, `MEMORY_RULE_LIST`,
    // `MEMORY_SUBSCRIPTION_DLQ_LIST`, `MEMORY_SUBSCRIPTION_REPLAY`) are now
    // SAL-backed on PostgreSQL; only the 8 skill routes remain 501.
    [
        routes::SKILL_ID,
        routes::SKILL_ID_COMPOSE,
        routes::SKILL_ID_EXPORT,
        routes::SKILL_ID_PROMOTE,
        routes::SKILL_ID_RESOURCE,
        routes::SKILL_ID_RETIRE,
        routes::SKILL_LIST,
        routes::SKILL_REGISTER,
    ]
    .into_iter()
    .collect()
}

/// Authoritative counts pinned 2026-08-09 (Phase-1). Bump in lockstep
/// with a dated justification when the allow-list legitimately changes.
// 2026-08-22 (#2402) — bumped 59 -> 61 pg-supported / 80 -> 82 total: the two
// operator quarantine route-OUT paths (`GET /api/v1/admin/quarantine`,
// `POST /api/v1/admin/quarantine/{id}/release`). Both are pg-SUPPORTED and the
// BINDING SAFETY INVARIANT is met by construction: each handler takes the
// `StorageBackend::Postgres` branch and dispatches to `app.store`
// (`MemoryStore::list_quarantined` / `operator_dequarantine`, both implemented
// by `PostgresStore`), never `app.db.lock()`. Proof-of-dispatch:
// `tests/quarantine_operator_surface_2402.rs::
// postgres_operator_quarantine_surface_parity_2402` drives both verbs against a
// live postgres and asserts the row AND its `memory.dequarantined` signed-chain
// audit row land on that backend. The fully-501 inventory is unchanged.
// 2026-08-29 (#3064) — bumped 61 -> 62 pg-supported / 21 -> 20 fully-501:
// `POST /api/v1/memory_verify` now SAL-dispatches to `MemoryStore::verify_link`
// (PostgresStore impl already existed). MCP `signed_at` is
// `VerifyLinkReport::signed_at` (link valid_from). Never `app.db.lock()`.
// 2026-08-29 (#3064 batch B) — bumped 62 -> 63 / 20 -> 19:
// `POST /api/v1/memory_dependents_of_invalidated` SAL-dispatches to
// `list_dependents_of_invalidated` (+ `lineage_descendants` when
// `transitive`). Never `app.db.lock()`.
// 2026-08-29 (#3064 batch C) — bumped 63 -> 64 / 19 -> 18:
// `POST /api/v1/memory_export_reflection` SAL-dispatches to `get` +
// `list_outbound_reflects_on`. Never `app.db.lock()`.
// 2026-08-29 (#3064 batch D) — bumped 64 -> 65 / 18 -> 17:
// `POST /api/v1/memory_replay` SAL-dispatches to
// `replay_transcript_union` + `fetch_transcript_content`. Never
// `app.db.lock()`.
// v1.0.0 #3464 — +1: `/api/v1/agents/{id}/pubkey/challenge`, the
// proof-of-possession bind challenge. Storage-free (it mints a nonce into the
// in-process challenge store), so there is no `app.db` scratch-read hazard;
// refusing it on postgres would make key enrollment unreachable on that
// backend.
// 2026-09-05 (#3465) — bumped 66 -> 67 / 83 -> 84 (501 count unchanged):
// `GET /api/v1/inbox/stream` is a NEW route AND pg-supported. It is
// backend-blind: it reads NOTHING from either store — it fans out the
// in-process `inbox_wake` broadcast bus, which BOTH SAL adapters
// publish to from their `notify` impl. Never `app.db.lock()`, never
// `app.store` either.
// 2026-09-05 (#3064 lane L-PGP family F1) — bumped 66 -> 67 pg-supported /
// 17 -> 16 fully-501: `POST /api/v1/find_paths`. The BINDING SAFETY INVARIANT
// is met by construction rather than by a new port — `src/lib.rs` wires this
// path and `routes::KG_FIND_PATHS` to the SAME `handlers::kg_find_paths`
// handler, which takes the `StorageBackend::Postgres` branch into
// `MemoryStore::find_paths` and never `app.db.lock()`. The alias was refused
// only because it was absent from `postgres_endpoint_supported`, which made a
// postgres daemon 501 a route whose supported twin it already serves.
// Proof-of-dispatch: `tests/pg_parity_3064.rs::
// f1_find_paths_alias_matches_kg_find_paths_on_both_backends`.
// 2026-09-05 (#3064 lane L-PGP family F2) — bumped 67 -> 68 pg-supported /
// 16 -> 15 fully-501: `POST /api/v1/memory_smart_load`. The BINDING SAFETY
// INVARIANT holds because the handler's postgres branch dispatches through
// `crate::handlers::power_consolidation::load_family_rows_via_store` ->
// `MemoryStore::list` (the SAME `Filter::metadata_eq` GIN pushdown +
// `is_visible_to_caller` re-apply the already-supported
// `MEMORY_LOAD_FAMILY` route uses) and never `app.db.lock()`. smart_load
// wraps load_family, so opening it adds NO storage surface that was not
// already pg-supported; the routing decision is a pure function of the
// intent string and the optional embedder.
// Proof-of-dispatch: `tests/pg_parity_3064.rs::
// f2_smart_load_wraps_load_family_{sqlite,postgres}` (owner sees the
// family-tagged row, a second principal does not).
// 2026-09-05 (#3064 lane L-PGP family F3) — bumped 68 -> 69 pg-supported /
// 15 -> 14 fully-501: `POST /api/v1/memory_calibrate_confidence`. The
// BINDING SAFETY INVARIANT holds because the handler's postgres branch
// dispatches to `MemoryStore::calibrate_confidence_report`
// (`src/store/postgres/parity_3064.rs`) and never `app.db.lock()`. That
// distinction is unusually load-bearing on this route: the empty scratch
// sqlite ALSO ships a `confidence_shadow_observations` table, so the
// pre-fix handler would have returned a plausible all-zero report instead
// of erroring — the exact silent-wrong-answer class the gate exists to
// prevent. The pg table has shipped in the bootstrap schema since v0.7.0;
// no new relation and no schema rung.
// Proof-of-dispatch: `tests/pg_parity_3064.rs::
// f3_calibrate_confidence_{sqlite,postgres}` — the postgres leg SEEDS the
// postgres table and asserts the seeded baseline appears, so a scratch read
// fails loudly.
// The tool's CALLER-GATE posture (absent on both backends; cross-namespace
// aggregate disclosure) is a separate concern from this dispatch entry and
// is tracked in #3507 — opening the route on pg reproduced sqlite's
// behaviour rather than widening it.
// 2026-09-05 (#3064 lane L-PGP family F5) — bumped 69 -> 70 pg-supported /
// 14 -> 13 fully-501: `POST /api/v1/memory_atomise`. This entry is unlike its
// siblings: NOTHING was ported, because the HTTP surface never had storage
// access to port. `handle_atomise_http`'s call site has passed
// `handler: None` since #1111, and `mcp::handle_atomise` short-circuits to
// the tier-locked advisory envelope whenever the handler is absent — BEFORE
// it touches `conn`. Every HTTP `memory_atomise` call therefore returns the
// same envelope on both backends. The BINDING SAFETY INVARIANT is met by
// construction and not by a promise: the postgres branch drives the shared
// `mcp::atomise_precheck` with `handler_present = false`, whose type
// signature makes the engine arm unreachable, and that arm fails CLOSED with
// `postgres_not_implemented` if a future change ever wires a real handler
// onto this surface. Refusing the route with a 501 was the LESS truthful
// answer: it implied the route works on a sqlite daemon, which it does not.
// Proof: `tests/pg_parity_3064.rs::f5_atomise_tier_locked_{sqlite,postgres}`
// asserts the SAME envelope, byte for byte, on both backends.
// v1.0.0 #3474 — +2 pg-supported / +2 total (501 count UNCHANGED):
// `/api/v1/agents/{id}/api-key` + `/api/v1/agents/{id}/api-key/revoke`, the
// admin per-agent api-key enrolment pair. Every store touch on that lane
// (bind / revoke / list / queue-pending / approve / resolve-policy) rides a
// `MemoryStore` trait method BOTH adapters implement, so there is no `app.db`
// scratch-read hazard; refusing them on postgres would make credential
// enrolment unreachable on the certified tier, which is the #3418 defect
// again. Re-derived from the ACTUAL 71 / 13 / 84 on the rebase base — the
// pre-rebase branch read 68 / 17 / 85 against a base that has since moved,
// and adding a delta to a moved base is how this inventory drifts.
// #3646: +2 metadata-only health paths; live PostgreSQL dispatch is pinned by
// monitoring_api_3646::issue_3646_postgres_routes_and_seeded_non_disclosure.
// 2026-09-24 (Boids item 3, #3266, vote `4d3ea1c5`) — +1 pg-supported / +1
// total (501 count UNCHANGED): `POST /api/v1/memory_swarm_rewind`. Its
// postgres arm dispatches to `MemoryStore::swarm_rewind` (implemented by
// `PostgresStore`, `src/store/postgres/swarm_rewind.rs`) and resolves the
// target through the unfiltered `PostgresStore::get_any` — no `app.db`
// scratch read. A 501 here would be the #3921 false-parity shape: an
// actuator implemented on PG with no way to call it. Proof:
// `tests/swarm_rewind_pg_item3_3266.rs` (store) and
// `tests/swarm_rewind_route_item3_3266.rs` (route, both backends).
// 2026-12-03 (#10410 Option B) — +1 pg-supported / +1 total (501 count UNCHANGED):
// `POST /api/v1/links/raise-attest`. Admin-gated (`require_admin`), dispatches
// through `app.store.raise_link_attestation` (`PostgresStore` impl in
// `src/store/postgres/link_raise_attest_10410.rs`), never `app.db.lock()`.
// Proof: `tests/link_raise_attest_10410.rs`.
// 2026-12-06 (#10646 G-13b) — +1 pg-supported / +1 total (501 count UNCHANGED):
// `POST /api/v1/admin/quarantine/{id}/release-subtree`. Admin-gated (`require_admin`),
// record-stop gated, dispatches through `app.store.decontaminate_subtree`
// (`PostgresStore` impl in `store::postgres::swarm_rewind`), never `app.db.lock()`.
// Proof: `tests/boid_s2_rewind_decontam_10646.rs`.
// 2026-12-06 (#10646 G-02) — +1 pg-supported / +1 total (501 count UNCHANGED):
// `GET/POST /api/v1/admin/record-stop`. Admin-gated (`require_admin`), dispatches
// through `app.store.record_stop` / `record_stop_status`, never `app.db.lock()`.
// Proof: `tests/boid_w2a_fleet_rewind_stop_10646.rs`.
// 2026-12-06 (#10646 G-07 / #3806) — +1 pg-supported / +1 total (501 count UNCHANGED):
// `POST /api/v1/memories/detect-contradiction`. Dispatches to `app.store.get` +
// `PostgresStore::conserve_contradiction_pg` on Postgres (never `app.db.lock()`).
// 2026-12-06 (#3323, G-12) — +1 pg-supported / +1 total (501 count UNCHANGED):
// `GET /api/v1/cost`. Dispatches to `crate::cost::postgres` against
// `PostgresStore::pool()` on postgres daemons, never `app.db.lock()`.
// Proof: `tests/cost_surfaces_3323.rs`.
// 2026-12-06 (#10646 G-03b) — +1 pg-supported / +1 total (501 count UNCHANGED):
// `POST /api/v1/memories/{id}/corroborate`. Authenticated-caller gated, dispatches
// through `app.store.corroborate_memory` (`PostgresStore` impl in
// `store::postgres::corroboration`), never `app.db.lock()`.
// Proof: `tests/boid_w2b_corroboration_gate_10646.rs`.
// 2026-12-25 (#10830 ARCH-03) — +10 pg-supported (5 ported from 501:
// SHARE, MEMORY_RULE_LIST, MEMORY_CHECK_AGENT_ACTION,
// MEMORY_SUBSCRIPTION_DLQ_LIST, MEMORY_SUBSCRIPTION_REPLAY; +5 newly exposed
// HTTP coordination surfaces: ACTIONS_FRONTIER, LEASES, LEASES_RENEW,
// LEASES_RELEASE, LEASES_ID). Fully-501 drops 13 -> 8 (skills only);
// total unique paths rises 97 -> 102.
// 2026-12-22 (#10816 Track B) — +1 pg-supported / +1 total (501 count UNCHANGED):
// `POST /api/v1/memories/resolve`. Dispatches through `app.store.resolve_link_atomic`
// (`PostgresStore` impl in `store::postgres::resolve_atomic`), never `app.db.lock()`.
// 2026-12-22 (#10813, v1.1.0 Wave 2) — +1 pg-supported / +1 total (501 count UNCHANGED):
// `GET /api/v1/a2a/stream` (authenticated SSE push plane over `a2a_delivery_events`).
// 2026-12-30 (#10765, #10806, v1.1.0 P0-6) — +5 pg-supported / +5 total (501 count UNCHANGED):
// mounted `v110_surfaces` HTTP routes (`POST/GET /api/v1/memories/{id}/payload`,
// `POST /api/v1/skills/{id}/outcomes`, `POST /api/v1/skills/{id}/rollback`,
// `POST /api/v1/sovereign/agreements/verify`, `POST /api/v1/sovereign/erase-receipts/verify`),
// all backed by `PostgresStore` / `ServerV110TrustContext`.
const EXPECTED_PG_SUPPORTED_UNIQUE_PATHS: usize = 101;
const EXPECTED_FULLY_501_PATHS: usize = 8;
const EXPECTED_TOTAL_UNIQUE_PATHS: usize = 109;

/// Source-level membership freeze: the exact route-const + path-matcher
/// names the allow-list body references. A silent match-arm add/remove
/// (the drift class that produced the audit's count disagreement) fails
/// here until this SSOT is updated — forcing a reviewed edit.
const EXPECTED_ALLOWLIST_CONSTS: &[&str] = &[
    "ACTIONS_FRONTIER",
    // v1.0.0 #2402 — operator quarantine inspect (the release half is a
    // path-parameter route, frozen as a helper below).
    "ADMIN_QUARANTINE",
    // #10646 (G-02 Wave 2A) — admin-gated HTTP record-stop (+ read-freeze + fleet).
    "ADMIN_RECORD_STOP",
    // v1.0.0 #8444 + v1.1.0 #10813 - the Agent2Agent standard binding + SSE stream.
    "A2A",
    "A2A_STREAM",
    "AGENT_CARD",
    "AGENTS",
    "APPROVALS_STREAM",
    "ARCHIVE",
    "ARCHIVE_STATS",
    "AUTO_TAG",
    "CAPABILITIES",
    "CAPTURE_TURN",
    "CHECK_DUPLICATE",
    "CONSOLIDATE",
    "CONTRADICTIONS",
    // v1.0.0 #3323 (G-12) — live cost observability (`GET /api/v1/cost`).
    "COST",
    "DETECT_CONTRADICTION",
    "ENTITIES",
    "ENTITIES_BY_ALIAS",
    "EXPAND_QUERY",
    "EXPORT",
    // #3064 family F1 — the bare `/api/v1/find_paths` alias (same handler as
    // the already-frozen `KG_FIND_PATHS`).
    "FIND_PATHS",
    "FORGET",
    "GC",
    "HEALTH",
    "MONITORING_STATUS",
    "MONITORING_METRICS",
    "IMPORT",
    "INBOX",
    // v1.0.0 #3465 — agent-facing inbox wake SSE stream.
    "INBOX_STREAM",
    "KG_FIND_PATHS",
    "KG_INVALIDATE",
    "KG_QUERY",
    "KG_TIMELINE",
    "LEASES",
    "LEASES_RELEASE",
    "LEASES_RENEW",
    "LINKS",
    "LINKS_RAISE_ATTEST",
    "LINKS_VERIFY",
    "MEMORIES",
    "MEMORIES_BULK",
    "MEMORIES_RESOLVE",
    // #3064 family F3 — SAL `calibrate_confidence_report` over the pg
    // `confidence_shadow_observations` table.
    // #3064 family F5 — storage-free tier-locked envelope on both backends.
    "MEMORY_ATOMISE",
    "MEMORY_CALIBRATE_CONFIDENCE",
    "MEMORY_CHECK_AGENT_ACTION",
    "MEMORY_DEPENDENTS_OF_INVALIDATED",
    "MEMORY_EXPORT_REFLECTION",
    "MEMORY_LOAD_FAMILY",
    "MEMORY_RECALL_OBSERVATIONS",
    "MEMORY_REFLECT",
    "MEMORY_REFLECTION_ORIGIN",
    "MEMORY_REPLAY",
    "MEMORY_RULE_LIST",
    // #3064 family F2 — smart_load wraps the already-frozen
    // `MEMORY_LOAD_FAMILY` read through the shared SAL helper.
    "MEMORY_SMART_LOAD",
    "MEMORY_SUBSCRIPTION_DLQ_LIST",
    "MEMORY_SUBSCRIPTION_REPLAY",
    // Boids item 3 (#3266) — admin cascade rewind; PG dispatch via the SAL.
    "MEMORY_SWARM_REWIND",
    "MEMORY_VERIFY",
    "METRICS",
    "METRICS_BARE",
    "NAMESPACES",
    "NOTIFY",
    "PENDING",
    "QUOTA_STATUS",
    "RECALL",
    "SEARCH",
    "SESSION_START",
    "SHARE",
    "SIGNALS",
    "SOVEREIGN_AGREEMENTS_VERIFY",
    "SOVEREIGN_ERASE_RECEIPTS_VERIFY",
    "STATS",
    "SUBSCRIPTIONS",
    "SYNC_PUSH",
    "SYNC_SINCE",
    "TAXONOMY",
    "TOOLS_LIST",
];

const EXPECTED_ALLOWLIST_HELPERS: &[&str] = &[
    "actions_transition_path",
    // v1.0.0 #2402 — /api/v1/admin/quarantine/{id}/release
    "admin_quarantine_release_path",
    // #10646 G-13b — /api/v1/admin/quarantine/{id}/release-subtree
    "admin_quarantine_release_subtree_path",
    // v1.0.0 #3474 — /api/v1/agents/{id}/api-key and
    // /api/v1/agents/{id}/api-key/revoke (admin per-agent api-key enrolment).
    "agents_api_key_path",
    "agents_api_key_revoke_path",
    "agents_pubkey_challenge_path",
    "agents_pubkey_path",
    "approvals_decide_path",
    "archive_restore_path",
    "checkpoints_resolve_path",
    "leases_id_path",
    "links_id_path",
    "memory_corroborate_path",
    "memory_id_path",
    "memory_lineage_path",
    "memory_payload_path",
    "memory_promote_path",
    "skills_outcomes_path",
    "skills_rollback_path",
    "namespace_standard_delete_path",
    "namespace_standard_post_path",
    "pending_decide_path",
];

/// Extract the body of `postgres_endpoint_supported` from the on-disk
/// source and return the sets of route-const + path-matcher names it
/// references.
fn allowlist_referenced_names() -> (BTreeSet<String>, BTreeSet<String>) {
    let src = include_str!("../../crates/ai-memory-http/src/postgres_gate/route_allowlist.rs");
    let start = src
        .find("pub fn postgres_endpoint_supported")
        .expect("postgres_endpoint_supported present");
    // The fn body ends at the next top-level `\npub fn ` after the start.
    let rest = &src[start..];
    let end = rest[1..].find("\npub fn ").map_or(rest.len(), |i| i + 1);
    let body = &rest[..end];

    let mut consts = BTreeSet::new();
    let mut helpers = BTreeSet::new();
    // routes::CONST references.
    let bytes = body.as_bytes();
    let needle = b"routes::";
    let mut i = 0;
    while let Some(p) = find_sub(&bytes[i..], needle) {
        let s = i + p + needle.len();
        let mut e = s;
        while e < bytes.len() && (bytes[e].is_ascii_alphanumeric() || bytes[e] == b'_') {
            e += 1;
        }
        if e > s {
            consts.insert(body[s..e].to_string());
        }
        i = e;
    }
    // `foo_path(` matcher references.
    for (idx, _) in body.match_indices("_path(") {
        // walk backwards to the start of the identifier
        let mut s = idx;
        while s > 0 {
            let c = bytes[s - 1];
            if c.is_ascii_alphanumeric() || c == b'_' {
                s -= 1;
            } else {
                break;
            }
        }
        let ident = &body[s..idx + "_path".len()];
        // Only accept a plain call (identifier immediately followed by
        // "_path("); exclude any `::`-qualified path helper (there are
        // none, but be defensive).
        if !ident.is_empty() && ident.ends_with("_path") {
            helpers.insert(ident.to_string());
        }
    }
    (consts, helpers)
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn allowlist_membership_is_frozen_at_source() {
    let (consts, helpers) = allowlist_referenced_names();
    let expected_consts: BTreeSet<String> = EXPECTED_ALLOWLIST_CONSTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let expected_helpers: BTreeSet<String> = EXPECTED_ALLOWLIST_HELPERS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    assert_eq!(
        consts,
        expected_consts,
        "postgres_endpoint_supported allow-list route-const membership drifted.\n\
         The hand-maintained gate lagging the router IS the omission class that \
         produced the v1.0 pg-parity 501s. If you INTENTIONALLY opened/closed a \
         route, update EXPECTED_ALLOWLIST_CONSTS + the pinned counts below WITH a \
         dated justification, and prove the opened handler dispatches to app.store \
         (never app.db.lock()) via a proof-of-dispatch test.\n\
         added-in-source: {:?}\nremoved-from-source: {:?}",
        consts.difference(&expected_consts).collect::<Vec<_>>(),
        expected_consts.difference(&consts).collect::<Vec<_>>(),
    );
    assert_eq!(
        helpers,
        expected_helpers,
        "postgres_endpoint_supported path-matcher membership drifted; \
         see the message above.\nadded: {:?}\nremoved: {:?}",
        helpers.difference(&expected_helpers).collect::<Vec<_>>(),
        expected_helpers.difference(&helpers).collect::<Vec<_>>(),
    );
}

#[test]
fn pg_supported_inventory_and_counts_are_pinned() {
    let paths = all_registered_paths();
    assert_eq!(
        paths.len(),
        EXPECTED_TOTAL_UNIQUE_PATHS,
        "unique production path count drifted from the routes.rs SSOT"
    );

    let mut supported_paths: BTreeSet<&'static str> = BTreeSet::new();
    let mut fully_501: BTreeSet<&'static str> = BTreeSet::new();

    for &path in &paths {
        let any_supported = METHODS.iter().any(|m| postgres_endpoint_supported(m, path));
        // Structural subset: a pg-supported PATH must be a registered route
        // (under some method), else the gate would fabricate a 501 for an
        // unrouted path — a 404-vs-501 wire-truthfulness violation (#1410).
        // Checked at the PATH level because the metadata early-returns
        // (health/capabilities/metrics) are intentionally method-agnostic
        // while only their GET form is registered.
        if any_supported {
            assert!(
                METHODS.iter().any(|m| path_is_registered_route(m, path)),
                "{path} is pg-supported but is NOT a registered route under any \
                 method (postgres_endpoint_supported / path_is_registered_route drift)"
            );
            supported_paths.insert(path);
        } else {
            fully_501.insert(path);
        }
    }

    assert_eq!(
        fully_501,
        expected_fully_501_paths(),
        "the fully-501 (not pg-supported) path inventory drifted.\n\
         unexpectedly-501: {:?}\nunexpectedly-supported: {:?}\n\
         Update expected_fully_501_paths() + the counts WITH justification, and \
         prove SAL dispatch for any newly-opened route.",
        fully_501
            .difference(&expected_fully_501_paths())
            .collect::<Vec<_>>(),
        expected_fully_501_paths()
            .difference(&fully_501)
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        fully_501.len(),
        EXPECTED_FULLY_501_PATHS,
        "fully-501 path count drifted"
    );
    assert_eq!(
        supported_paths.len(),
        EXPECTED_PG_SUPPORTED_UNIQUE_PATHS,
        "pg-supported unique-path count drifted"
    );
    assert_eq!(
        supported_paths.len() + fully_501.len(),
        EXPECTED_TOTAL_UNIQUE_PATHS,
        "supported + fully-501 must partition the full path set"
    );
}

/// The route_1111 routes that ARE pg-supported (SAL-backed with a
/// verified `StorageBackend::Postgres` branch dispatching to
/// `app.store.{reflect,get_reflection_origin,list_recall_observations,verify_link}`)
/// must stay supported — a regression that dropped them would silently
/// 501 a working pg surface.
#[test]
fn already_open_sal_route_1111_routes_stay_supported() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_REFLECT
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_REFLECTION_ORIGIN
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_RECALL_OBSERVATIONS
    ));
    // #3064 — memory_verify now SAL-dispatches on postgres.
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_VERIFY
    ));
    // #3064 batch B — dependents now SAL-dispatches on postgres.
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_DEPENDENTS_OF_INVALIDATED
    ));
    // #3064 batch C — export_reflection now SAL-dispatches on postgres.
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_EXPORT_REFLECTION
    ));
    // #3064 batch D — replay now SAL-dispatches on postgres.
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_REPLAY
    ));
    // `#10830` (`ARCH-03`) — all 5 remaining non-skill routes now SAL-dispatch on PG.
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_RULE_LIST
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_CHECK_AGENT_ACTION
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_SUBSCRIPTION_DLQ_LIST
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::MEMORY_SUBSCRIPTION_REPLAY
    ));
    assert!(postgres_endpoint_supported(&Method::POST, routes::SHARE));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        routes::ACTIONS_FRONTIER
    ));
    assert!(postgres_endpoint_supported(&Method::POST, routes::LEASES));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::LEASES_RENEW
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        routes::LEASES_RELEASE
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        "/api/v1/leases/act-1"
    ));
    // Skill routes remain fail-closed (no PG skills table).
    assert!(!postgres_endpoint_supported(
        &Method::GET,
        routes::SKILL_LIST
    ));
}
