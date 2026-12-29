// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.0 Pillar-3 (#1709 / #224) — CRDT-lite per-field memory merge.
//!
//! [`merge_memory`] is a **pure, deterministic** field-wise reconciler:
//! given two divergent same-`id` [`Memory`] rows (a `local` and a
//! `remote`/peer replica) it produces a single merged row by applying
//! the canonical #224 design-table rule to each field independently.
//!
//! ## Why CRDT-lite
//!
//! The substrate's pre-existing federation conflict path
//! (`storage::insert_if_newer`) resolves a `(title, namespace)`
//! collision by whole-column newer-wins inside one SQL `ON CONFLICT`
//! statement: scalar last-write-wins for most columns, with a handful
//! of `MAX(...)` / `COALESCE(...)` arms. That is a *coarse* merge —
//! `tags` are REPLACED, not unioned, and `metadata` is preserved only
//! for `agent_id`. The #224 design table specifies a *finer* merge
//! where each field carries the resolution rule that preserves the
//! most information (union, max, min, deep-JSON-merge), so two agents
//! that each appended a distinct tag both keep their tag after the
//! merge.
//!
//! [`merge_memory`] implements that finer table as a free function over
//! two in-memory [`Memory`] values, with **no I/O and no clock reads**
//! — it never calls `Utc::now()` and never touches the database, so it
//! is trivially testable and replayable. Wiring it into the SQL
//! conflict path is a *separate* unit (the SQL upsert would have to
//! become a read-merge-write transaction); this module lands the pure
//! reconciler + its exhaustive per-rule test suite.
//!
//! ## Determinism / algebraic properties
//!
//! Every "last-write-wins" (LWW) resolution tiebreaks on the total
//! order `(updated_at, attest_rank, id)` (#1719 item 3a) — strictly
//! newer `updated_at` wins; on an `updated_at` tie the higher
//! attestation rank wins (a verified `agent_attested` row beats an
//! unsigned `claimed` one); and only on a further tie does the
//! lexically-greater `id` break it. Because the tiebreak is a *total
//! order over the two operands* (never "keep the first argument"),
//! `merge_memory` is:
//!
//! * **commutative** — `merge(a, b)` and `merge(b, a)` serialise
//!   identically (max / min / union are order-free; LWW picks the same
//!   `(updated_at, attest_rank, id)`-maximal side regardless of argument
//!   position);
//! * **idempotent** — `merge(a, a) == a`;
//! * **associative** on the commutative fields (max/min/union) and on
//!   the LWW fields (which all collapse to the global
//!   `(updated_at, attest_rank, id)`-maximal operand).
//!
//! The `attest_rank` middle key is trustworthy only because the
//! federation merge boundary (`merge_inbound`) calls
//! [`sanitize_inbound_attestation`] on the untrusted remote first, so a
//! peer cannot win the tiebreak by self-asserting a verified level — see
//! that function's docs and #1755 (3b) for the `updated_at`-postdating
//! residual.
//!
//! These are the convergence properties a CRDT needs: peers that
//! receive the same set of replicas in any order reach the same state.
//!
//! **What makes the associativity claim true (v1.0.0 #4030 / #4031):**
//! every timestamp is ordered by INSTANT, never by string
//! ([`super::crdt_field_clock::temporal_cmp`]), so the content winner and
//! the stamped `updated_at` always agree; and a value RETAINED from an
//! operand the other side lacked keeps its OWN version (the per-path
//! clocks in `metadata.crdt_field_clocks`) instead of inheriting the merged
//! row's newer clock. **Documented exceptions:** the node-local fields
//! (`agent_id`, `governance`, `valid_from`, `cid`, the node-local metadata
//! keys, the containment lifecycle overlay) are local-wins by design, and an
//! exactly-equal `(updated_at, attest_rank)` pair with different content is
//! the #344 same-clock residual. **Bounded (#4032):** the tag union and the
//! metadata join are capped at the replicated-state limits every receiver
//! validates against; past a cap the join degrades deterministically (see
//! `merge_tags` / `merge_memory`), WARNed on [`CRDT_BOUND_TRACE_TARGET`].
//! The tag bound ("the k smallest of the union") is itself a join, so it
//! stays associative. The METADATA bound is NOT: its fallback (the row-LWW
//! winner's ordinary keys) depends on which intermediate join first crossed
//! the byte cap, so replicas that join over-cap rows in different orders can
//! keep different subsets of the LOSING operands' disjoint keys. That is the
//! documented residual of a byte-bounded map (sizes differ per key, so no
//! byte-bounded selection is a join); it is reachable only past the 512 KiB
//! replicated cap, every drop is WARNed and the pre-merge row survives in the
//! `federation_merge` archive snapshot. The visibility keys
//! (`VISIBILITY_METADATA_KEYS`) are exempt from the fallback and always
//! resolve through the full per-path join, so the residual never changes who
//! can read a row.
//!
//! **Equal-clock residuals (extend #344; stated precisely).** Every claim
//! above is for operands with DISTINCT `(updated_at, attest_rank)`. The `id`
//! tie-break is inert inside `merge_memory` (both operands share the id), so
//! at an exactly equal `(updated_at, attest_rank)`:
//! * the metadata bounded fallback is NOT commutative — neither side "wins"
//!   the row-LWW order, so the LOCAL operand's ordinary keys are kept in
//!   both argument orders (`L@5{k1}` vs `R@5{k2}` keeps `k1` on L's node and
//!   `k2` on R's);
//! * an object/scalar flip at the same microsecond is not associative (the
//!   flip is decided by `(version, rank, fingerprint)`, and which floor is
//!   recorded depends on grouping);
//! * the visibility keys fail CLOSED at a tie: at an equal VERSION an absence
//!   beats any presence, whatever the attestation rank of either row, and two
//!   different PRESENT `scope` values resolve to the NARROWER one (an
//!   unrecognised or non-string value, then `private`, `team`, `unit`, `org`,
//!   and `collective` / the legacy broad set last), so an equal-microsecond
//!   `private` vs `collective` ends private in every grouping; only the
//!   agent-id keys, which have no narrowness order, fall to the value
//!   fingerprint (deterministic, not "most restrictive"). The visibility
//!   register compares `(version, narrowness, fingerprint)` and never the rank
//!   because the rank is read from the MERGED row's `attest_level`: a value
//!   that landed in an attested row would carry rank 1 into the next merge and
//!   the verdict would then depend on the merge grouping (f2r, rank
//!   laundering; cell
//!   `pure_visibility_register_never_fails_open_by_grouping_rank_laundering`).
//!   The register applies to EVERY value shape: an object at a visibility key
//!   is an opaque register value, never routed to the generic join (r11 F1:
//!   there a one-sided presence survives and a later scalar beats the object);
//! * the same rank laundering leaves an associativity residual for the
//!   NON-visibility keys at an equal clock: with `a = {u:20, k:"x"}`,
//!   `b = {u:20, attested}` and `c = {u:21, k:"y", leaf /k@20}`, `(a|b)|c`
//!   keeps `"x"` while the other groupings keep `"y"`. Ordinary data only, it
//!   never changes who can read a row.
//!
//! **Share revocation by an unrelated newer row (availability, fail closed).**
//! A MISSING visibility key is dated at its row's clock, so any peer row newer
//! than a share's own version revokes that share even when the peer never
//! received it: local `{u:34, target_agent_id:"bob"@22, scope:"collective"@22}`
//! merged with `{u:31, note:"y"}` loses both keys in both orders (plain
//! row-LWW would have kept them). This is the design: an absence is a
//! statement "as of this clock", so the merge can only narrow, never widen.
//! It is operator-visible: a share made on one node can be revoked by an
//! unrelated concurrent edit on a node that never saw it. To recover, the
//! owner re-shares (a new write of `scope` / `target_agent_id` carries a fresh
//! version that beats every older absence).
//!
//! **Clock-map bytes are not convergent.** The merged VALUES converge; the
//! reserved `metadata.crdt_field_clocks` object can differ in BYTES between
//! replicas that joined the same rows in different groupings:
//! a leaf is recorded only when a retained value is older than that join's
//! row clock, and floors are recorded per join. Anything that compares whole
//! metadata objects to detect a USER edit (for example the #4216 merge
//! version bump) MUST exclude `crdt_field_clocks` and `version_vector`, or it
//! will report a change no user made.
//!
//! ## Metadata sub-rules (#224 + Task 1.8 #196)
//!
//! `metadata` is a deep JSON merge (objects merge key-wise recursively;
//! disjoint keys both survive; non-object collisions fall back to LWW),
//! with four overrides applied AFTER the deep merge:
//!
//! * `metadata.agent_id` — **immutable, original (`local`) wins**
//!   (NHI provenance is write-once; a peer must not rewrite it).
//! * `metadata.scope`, `metadata.target_agent_id`,
//!   `metadata.recipient_agent_id` (the visibility keys) — per-key LWW by the
//!   key's own version (#4031), where ABSENCE is a versioned value too (f2r
//!   review): an owner makes a row private by dropping `scope` and revokes a
//!   share by dropping `target_agent_id`, so a NEWER absence beats an OLDER
//!   presence. This is the one deliberate exception to "absence is never a
//!   deletion": preserving a stale visibility value would re-widen a row its
//!   owner narrowed.
//! * `metadata.governance` — **keep `local`'s** (owner-only override; a
//!   merge must never let a peer rewrite governance).
//! * `metadata.version_vector` — **pointwise-max [`VectorClock`] merge**
//!   (#1756 / #1719 item 2): the per-memory CRDT clock must join by
//!   per-peer max, NOT the default deep-merge/LWW (which would discard a
//!   peer observation carried by the row that lost the row-level LWW).
//!   Carried + merged only at this milestone — not yet read to gate a
//!   dominant-side discard (#1709 ship-but-don't-gate).

use serde_json::{Map, Value};

use super::attest_level::AttestLevel;
use super::crdt_field_clock::FieldClockMerge;
use super::crdt_primitives::{OrSet, PnCounter};
use super::field_names;
use super::link::VectorClock;
use super::memory::{LifecycleState, Memory};
use crate::models::mcp_names as param_names;

mod attest_and_clock;
mod node_local_overlay;

pub use attest_and_clock::{
    LOCAL_VERSION_VECTOR_MAX_FUTURE_SKEW_SECS, clamp_inbound_updated_at, is_verified_signed_unit,
    persisted_is_verified_unit, reassert_verified_attestation, sanitize_inbound_attestation,
    stamp_local_version_vector, stamp_version_vector,
};
use attest_and_clock::{attest_rank, parse_version_vector};
use node_local_overlay::max_opt_string;
pub use node_local_overlay::{
    NODE_LOCAL_LIFECYCLE_STATES, NODE_LOCAL_METADATA_KEYS, corroboration_content_sha256,
    is_node_local_lifecycle, lifecycle_local_taint_wins_case, merge_lifecycle_local_taint_wins,
    normalise_inbound_node_local_overlay, pg_merge_inbound_node_local_overlay,
    pg_node_local_overlay, pg_title_slot_newer_metadata, preserve_or_strip_local_restored_at,
    sqlite_title_slot_newer_metadata, strip_caller_local_restored_at,
};

/// Delegate a #224 max-merged counter field to the [`PnCounter`] lattice
/// (monotonic — a merge never rolls the value backwards). Used for
/// `priority` / `confidence` / `access_count` / `version` /
/// `reflection_depth`.
fn merge_counter<T: PartialOrd + Clone>(local: T, remote: T) -> T {
    PnCounter::new(local)
        .merge(&PnCounter::new(remote))
        .into_inner()
}

/// Total-order LWW verdict: `true` when `remote` should win the
/// last-write-wins tiebreak over `local`.
///
/// The order is `(updated_at, attest_rank, id)` (#1719 item 3a): a
/// strictly-greater `updated_at` wins; on an `updated_at` tie the
/// higher attestation rank wins ([`attest_rank`] — a verified
/// `agent_attested` row beats an unsigned `claimed` one); and only on a
/// further tie does the lexically-greater `id` break it. Using a total
/// order over BOTH operands (rather than "remote wins only on
/// strict-greater, else keep local") is what makes [`merge_memory`]
/// fully commutative — `merge(a, b)` and `merge(b, a)` pick the same
/// side because the winner is a property of the pair, not of argument
/// position. Inserting `attest_rank` as the middle key keeps that
/// property (it is a deterministic function of each operand) while
/// preventing a same-`updated_at` unsigned edit from clobbering a
/// locally-attested row by `id` manipulation.
fn lww_updated_at_key(m: &Memory) -> Option<chrono::DateTime<chrono::Utc>> {
    // #4030 / #10403 — the SAME instant order the merged `updated_at` is
    // chosen by ([`super::crdt_field_clock::later`]), so the content winner
    // and the stamped clock can never disagree.
    super::crdt_field_clock::instant_of(&m.updated_at)
}

/// #10830 (`DIST-P1-5`) — deterministic BLAKE3 fingerprint over ONLY the
/// LWW-governed scalar fields (`namespace`, `title`, `content`, `source`) so
/// equal-`(updated_at, attest_rank, id)` concurrent edits converge identically
/// on every replica while preserving 3-way associativity and replay absorption
/// (`merge(merge(A, B), A) == merge(A, B)`). Fields governed by non-LWW merge
/// rules (`memory_kind`, `confidence_source`, `updated_at`) are excluded so
/// their independent winners can never mutate the LWW tiebreak hash.
fn lww_content_tiebreak(m: &Memory) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for field in [
        m.namespace.as_str(),
        m.title.as_str(),
        m.content.as_str(),
        m.source.as_str(),
    ] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn remote_wins_lww(local: &Memory, remote: &Memory) -> bool {
    let l_key = (
        lww_updated_at_key(local),
        attest_rank(local),
        local.id.as_str(),
    );
    let r_key = (
        lww_updated_at_key(remote),
        attest_rank(remote),
        remote.id.as_str(),
    );
    match r_key.cmp(&l_key) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => lww_content_tiebreak(remote) > lww_content_tiebreak(local),
    }
}

/// #10830 (`STD1-P1-4` / `#2395`) — atomic confidence-tuple selector defined
/// by a strict total order SOLELY over the confidence tuple's own fields:
/// 1. `confidence.is_finite()` (finite always beats NaN / Inf — anti-NaN-poison),
/// 2. `confidence.total_cmp(...)` (`PERF-25`),
/// 3. `confidence_richness(m)` (signals/decayed_at presence),
/// 4. length-prefixed BLAKE3 over `(confidence_source, confidence_decayed_at,
///    canonical confidence_signals)`.
///
/// Depending strictly on the 4 fields copied atomically keeps the join
/// commutative, 3-way associative, and idempotent independent of LWW content.
fn confidence_richness(m: &Memory) -> (bool, bool) {
    (
        m.confidence_signals.is_some(),
        m.confidence_decayed_at.is_some(),
    )
}

fn hash_canonical_json_value(hasher: &mut blake3::Hasher, value: &Value) {
    match value {
        Value::Null => {
            hasher.update(b"N");
        }
        Value::Bool(b) => {
            hasher.update(if *b { b"B1" } else { b"B0" });
        }
        Value::Number(n) => {
            let s = n.to_string();
            hasher.update(b"D");
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::String(s) => {
            hasher.update(b"S");
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::Array(items) => {
            hasher.update(b"A");
            hasher.update(&(items.len() as u64).to_le_bytes());
            for item in items {
                hash_canonical_json_value(hasher, item);
            }
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            hasher.update(b"O");
            hasher.update(&(keys.len() as u64).to_le_bytes());
            for k in keys {
                hasher.update(&(k.len() as u64).to_le_bytes());
                hasher.update(k.as_bytes());
                if let Some(v) = map.get(k) {
                    hash_canonical_json_value(hasher, v);
                }
            }
        }
    }
}

fn confidence_tuple_tiebreak(m: &Memory) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let src = m.confidence_source.as_str();
    hasher.update(&(src.len() as u64).to_le_bytes());
    hasher.update(src.as_bytes());
    match m.confidence_decayed_at.as_deref() {
        None => {
            hasher.update(&[0u8]);
        }
        Some(ts) => {
            hasher.update(&[1u8]);
            hasher.update(&(ts.len() as u64).to_le_bytes());
            hasher.update(ts.as_bytes());
        }
    }
    match m.confidence_signals.as_ref() {
        None => {
            hasher.update(&[0u8]);
        }
        Some(sig) => {
            hasher.update(&[1u8]);
            if let Ok(val) = serde_json::to_value(sig) {
                hash_canonical_json_value(&mut hasher, &val);
            }
        }
    }
    *hasher.finalize().as_bytes()
}

fn remote_wins_confidence_tuple(local: &Memory, remote: &Memory) -> bool {
    match remote
        .confidence
        .is_finite()
        .cmp(&local.confidence.is_finite())
    {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match remote.confidence.total_cmp(&local.confidence) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => {
                match confidence_richness(remote).cmp(&confidence_richness(local)) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Less => false,
                    std::cmp::Ordering::Equal => {
                        confidence_tuple_tiebreak(remote) > confidence_tuple_tiebreak(local)
                    }
                }
            }
        },
    }
}

/// #10830 (`STD1-P1-4`) — sticky `memory_kind` merge matching the title-slot
/// federation SQL arms: `Reflection` and `Persona` are never downgraded to an
/// ordinary kind by a newer peer write; non-sticky kinds resolve via LWW.
/// Ordering `Reflection` ahead of `Persona` keeps the join commutative.
fn merge_memory_kind(local: &Memory, remote: &Memory) -> super::memory::MemoryKind {
    use super::memory::MemoryKind;
    if local.memory_kind == MemoryKind::Reflection || remote.memory_kind == MemoryKind::Reflection {
        MemoryKind::Reflection
    } else if local.memory_kind == MemoryKind::Persona || remote.memory_kind == MemoryKind::Persona
    {
        MemoryKind::Persona
    } else {
        lww(local, remote, &local.memory_kind, &remote.memory_kind)
    }
}

/// LWW pick of a cloneable field: returns `remote`'s value when it wins
/// the `(updated_at, attest_rank, id)` tiebreak, else `local`'s.
fn lww<T: Clone>(local: &Memory, remote: &Memory, local_val: &T, remote_val: &T) -> T {
    if remote_wins_lww(local, remote) {
        remote_val.clone()
    } else {
        local_val.clone()
    }
}

/// `tags` union with a deterministic, stable order: preserve `local`'s
/// order first, then append the `remote` tags not already seen. Dedup
/// is exact-string. The result is independent of argument order *as a
/// set* (the merge is commutative on tag membership); the surface
/// ordering is local-first by design and is asserted as a set in the
/// commutativity test.
///
/// #4032 — the union is BOUNDED by the replicated-state tag cap
/// ([`crate::validate::MAX_REPLICATED_TAGS`], the cap every full-row
/// receiver validates against), so a joined row can always be relayed.
/// Past the cap the join keeps the cap-many lexicographically SMALLEST tags:
/// "the k smallest of a union" is itself a join (commutative, associative,
/// idempotent), so replicas still converge; the drop is WARNed loudly and
/// the pre-merge row stays in the `federation_merge` archive snapshot.
fn merge_tags(local: &[String], remote: &[String]) -> Vec<String> {
    let mut union = OrSet::new(local.to_vec())
        .merge(&OrSet::new(remote.to_vec()))
        .into_inner();
    let cap = crate::validate::MAX_REPLICATED_TAGS;
    if union.len() > cap {
        let joined = union.len();
        union.sort();
        union.truncate(cap);
        tracing::warn!(
            target: CRDT_BOUND_TRACE_TARGET,
            joined,
            cap,
            "crdt merge: tag union exceeds the replicated-state cap; keeping the {cap} \
             lexicographically smallest tags (#4032 bounded join)"
        );
    }
    union
}

/// `tier` resolution (#224): **max durability** on the total order
/// `short < mid < long` — a merge NEVER downgrades a memory's
/// durability tier. `Tier` deliberately does not derive `Ord` (the
/// enum-proliferation audit #970 keeps the wire enums non-comparable),
/// so the durability rank is matched explicitly here. Commutative +
/// idempotent (it is a `max` over a 3-element chain).
fn merge_tier(local: &super::memory::Tier, remote: &super::memory::Tier) -> super::memory::Tier {
    use super::memory::Tier;
    // Durability rank: Short=0, Mid=1, Long=2. Take the higher.
    fn rank(t: &Tier) -> u8 {
        match t {
            Tier::Short => 0,
            Tier::Mid => 1,
            Tier::Long => 2,
        }
    }
    if rank(remote) > rank(local) {
        remote.clone()
    } else {
        local.clone()
    }
}

/// `expires_at` resolution (#224): **null = never expires, so null WINS
/// over any non-null** (preservation over loss); when both are present,
/// the later expiry wins — by INSTANT (#4030: a raw-string compare
/// mis-orders offset renderings), keeping the winner's original bytes.
fn merge_expires_at(local: &Option<String>, remote: &Option<String>) -> Option<String> {
    match (local, remote) {
        // Either side immortal ⇒ result immortal (null wins).
        (None, _) | (_, None) => None,
        (Some(l), Some(r)) => Some(super::crdt_field_clock::later(l, r).to_string()),
    }
}

/// Pre-#4031 whole-value fallback for a MALFORMED (non-object) metadata
/// operand: the row-level LWW winner's value is taken whole. The substrate's
/// `metadata` is always an object (`{}` by default, and the validator refuses
/// anything else), so this arm exists only so a corrupt row still merges.
fn lww_whole_value(local: &Value, remote: &Value, remote_wins: bool) -> Value {
    if remote_wins {
        remote.clone()
    } else {
        local.clone()
    }
}

/// Top-level metadata keys NOT resolved by the generic per-key LWW-element
/// map: each has its own rule, applied below (the node-local keys are added
/// from [`NODE_LOCAL_METADATA_KEYS`]).
///
/// `#10830` (`STD1-P1-4`) — includes all `RESERVED_UPSERT_METADATA_KEYS`
/// (`agent_id`, `derived_from`, `consolidated_from_agents`, `content_principal`,
/// `agent_pubkey`, `pubkey_bound_at`) so a same-id federation merge preserves
/// every immutable provenance & identity-binding key identically to the SQL
/// upsert preserve-lists (`#2941`).
const SPECIAL_METADATA_KEYS: [&str; 10] = [
    param_names::AGENT_ID,
    crate::META_KEY_DERIVED_FROM,
    crate::META_KEY_CONSOLIDATED_FROM_AGENTS,
    super::sentinels::META_CONTENT_PRINCIPAL,
    field_names::AGENT_PUBKEY,
    field_names::PUBKEY_BOUND_AT,
    super::memory::METADATA_KIND_PROVENANCE_KEY,
    field_names::GOVERNANCE,
    field_names::VERSION_VECTOR,
    field_names::CRDT_FIELD_CLOCKS,
];

/// Reserved upsert metadata keys preserved local-wins alongside `agent_id`
/// (`#10830` `STD1-P1-4` / `#2941`).
const RESERVED_LOCAL_WINS_KEYS: [&str; 5] = [
    crate::META_KEY_DERIVED_FROM,
    crate::META_KEY_CONSOLIDATED_FROM_AGENTS,
    super::sentinels::META_CONTENT_PRINCIPAL,
    field_names::AGENT_PUBKEY,
    field_names::PUBKEY_BOUND_AT,
];

/// The metadata keys the visibility gate reads (`crate::visibility`): the
/// scope arm and the private arm's inbox-target / legacy-recipient grants.
/// The #4032 bounded fallback still resolves them through the full per-path
/// join, so a bounded merge never widens who can read a row.
const VISIBILITY_METADATA_KEYS: [&str; 3] = [
    crate::META_KEY_SCOPE,
    crate::META_KEY_TARGET_AGENT_ID,
    crate::META_KEY_RECIPIENT_AGENT_ID,
];

/// Resolve `metadata` (#224 + #4031).
///
/// Every ordinary key — at any depth — is an LWW-element-map entry resolved
/// by its OWN version ([`super::crdt_field_clock`]): a key present on one
/// side survives with the clock it was written at (never the merged row's
/// newer clock), a collision takes the newer version, objects merge
/// key-wise. `scope` is such an ordinary key (LWW, a conscious visibility
/// edit). Then the special keys: `agent_id` immutable→local, `governance`
/// →local, `version_vector` pointwise-max, the node-local keys →local, and
/// the rebuilt [`field_names::CRDT_FIELD_CLOCKS`] map.
fn merge_metadata(
    local: &Memory,
    remote: &Memory,
    clocks: &mut FieldClockMerge,
    bounded: bool,
) -> Value {
    let (Value::Object(lmap), Value::Object(rmap)) = (&local.metadata, &remote.metadata) else {
        return lww_whole_value(
            &local.metadata,
            &remote.metadata,
            remote_wins_lww(local, remote),
        );
    };
    let skip: Vec<&str> = SPECIAL_METADATA_KEYS
        .iter()
        .copied()
        .chain(NODE_LOCAL_METADATA_KEYS)
        .collect();
    // #4032 bounded fallback: the row-LWW loser contributes no ordinary key —
    // EXCEPT the authorization-bearing visibility keys, which always resolve
    // through the full per-path join so the bounded fallback can never make a
    // row visible to anyone the unbounded join would not (a retained older
    // `scope=collective` on the winner must still lose to the loser's newer
    // `scope=private`).
    let loser_visibility = |m: &Map<String, Value>| -> Map<String, Value> {
        VISIBILITY_METADATA_KEYS
            .iter()
            .filter_map(|k| m.get(*k).map(|v| ((*k).to_string(), v.clone())))
            .collect()
    };
    let (l_bounded, r_bounded);
    let (lgen, rgen) = match (bounded, remote_wins_lww(local, remote)) {
        (false, _) => (lmap, rmap),
        (true, true) => {
            l_bounded = loser_visibility(lmap);
            (&l_bounded, rmap)
        }
        (true, false) => {
            r_bounded = loser_visibility(rmap);
            (lmap, &r_bounded)
        }
    };
    let mut map = clocks.merge_metadata_keys(lgen, rgen, &skip, &VISIBILITY_METADATA_KEYS);

    // agent_id — immutable, original (local) wins. Write-once NHI
    // provenance (Task 1.8 #196): a peer must never rewrite it. Local never
    // had one ⇒ absent (a remote-introduced agent_id is NOT provenance the
    // local row authored; absence is the original).
    if let Some(local_agent) = lmap.get(param_names::AGENT_ID) {
        map.insert(param_names::AGENT_ID.to_string(), local_agent.clone());
    }

    // #10830 (`STD1-P1-4` / `#2941`) — preserve all remaining
    // `RESERVED_UPSERT_METADATA_KEYS` local-wins (`derived_from`,
    // `consolidated_from_agents`, `content_principal`, `agent_pubkey`,
    // `pubkey_bound_at`). A peer cannot overwrite or unbind locally bound
    // keys or provenance; when local lacks a provenance key (other than
    // binding keys `agent_pubkey` / `pubkey_bound_at`, which never arrive
    // over federation per #3464), retain remote's provenance if present.
    for key in RESERVED_LOCAL_WINS_KEYS {
        if let Some(local_val) = lmap.get(key) {
            map.insert(key.to_string(), local_val.clone());
        } else if key != field_names::AGENT_PUBKEY
            && key != field_names::PUBKEY_BOUND_AT
            && let Some(remote_val) = rmap.get(key)
        {
            map.insert(key.to_string(), remote_val.clone());
        }
    }

    // #10830 (`STD1-P1-4` / `#2394`) — resolve `metadata.kind_provenance`
    // through `FieldClockMerge` bound strictly to the surviving `memory_kind`
    // so sticky `Reflection`/`Persona` (or LWW) never leaves a mismatched
    // `kind_provenance` or stale `/kind_provenance` field clock.
    let kp_key = super::memory::METADATA_KIND_PROVENANCE_KEY;
    let merged_kind = merge_memory_kind(local, remote);
    let merged_kp = if local.memory_kind == remote.memory_kind {
        clocks.merge_selected_key(kp_key, lmap.get(kp_key), rmap.get(kp_key))
    } else if merged_kind == local.memory_kind {
        clocks.merge_selected_key(kp_key, lmap.get(kp_key), None)
    } else {
        clocks.merge_selected_key(kp_key, None, rmap.get(kp_key))
    };
    if let Some(val) = merged_kp {
        map.insert(kp_key.to_string(), val);
    }

    // governance — keep local's (owner-only override; a merge must not let
    // a peer rewrite governance).
    if let Some(local_gov) = lmap.get(field_names::GOVERNANCE) {
        map.insert(field_names::GOVERNANCE.to_string(), local_gov.clone());
    }

    // version_vector — per-memory CRDT vector clock (#1756 / #1719 item 2).
    // MUST merge by pointwise-max (`VectorClock::merge`): a per-peer
    // timestamp collision resolved by any LWW would DISCARD a peer
    // observation the losing row carried (the 5-agent vote 4d3ea1c5
    // finding). Carried + merged only (ship-but-don't-gate, #1709 /
    // 0623aebf). Absent on both sides ⇒ key stays absent.
    let mut merged_vc = parse_version_vector(&local.metadata);
    merged_vc.merge(&parse_version_vector(&remote.metadata));
    if !merged_vc.entries.is_empty()
        && let Ok(vc_value) = serde_json::to_value(&merged_vc)
    {
        map.insert(field_names::VERSION_VECTOR.to_string(), vc_value);
    }

    // v0.9.0 G7 (#1824) — the three `contradiction_*` markers are node-local:
    // they encode a LOCAL conserve decision + soft down-weight and MUST NOT
    // leak to — or arrive from — a peer, or a peer's re-entry gate in
    // `autonomy::forget_if_superseded` would trip on a marker it never
    // authored. LOCAL wins: keep local's value, drop any remote-introduced
    // key. Boids item 3 R2.3 (#3266) — the #3324 `contamination` marker is
    // node-local by the SAME rule.
    for key in NODE_LOCAL_METADATA_KEYS {
        if let Some(local_val) = lmap.get(key) {
            map.insert(key.to_string(), local_val.clone());
        }
    }

    Value::Object(map)
}

/// Tracing target of the #4032 bounded-join WARNs (tags / metadata past the
/// replicated-state caps).
pub const CRDT_BOUND_TRACE_TARGET: &str = "crdt.bounded_join";

/// The fields [`merge_memory`] resolves through the #4031 per-field clocks.
struct ClockedFields {
    metadata: Value,
    valid_until: Option<String>,
    entity_id: Option<String>,
    persona_version: Option<i32>,
    citations: Vec<super::memory::Citation>,
    source_uri: Option<String>,
    source_span: Option<super::memory::SourceSpan>,
}

/// #4032 — does a joined `metadata` exceed the replicated-state size cap
/// (the bound every full-row receiver validates against)?
fn metadata_exceeds_replicated_cap(metadata: &Value) -> bool {
    // An unserializable value counts as over the cap (take the bounded
    // fallback rather than persist something unmeasurable).
    !serde_json::to_string(metadata)
        .is_ok_and(|s| s.len() <= crate::validate::MAX_REPLICATED_METADATA_SIZE)
}

/// Resolve `metadata` and the optional provenance fields through ONE
/// [`FieldClockMerge`] (#4031). `bounded` (#4032) drops the row-LWW LOSER's
/// ordinary metadata keys — the deterministic fallback when the full join
/// would exceed the replicated cap.
fn resolve_clocked_fields(local: &Memory, remote: &Memory, bounded: bool) -> ClockedFields {
    let mut clocks = FieldClockMerge::new(
        &local.metadata,
        &local.updated_at,
        attest_rank(local),
        &remote.metadata,
        &remote.updated_at,
        attest_rank(remote),
    );
    let mut metadata = merge_metadata(local, remote, &mut clocks, bounded);
    let valid_until = clocks.merge_opt(
        field_names::VALID_UNTIL,
        &local.valid_until,
        &remote.valid_until,
    );
    let entity_id = clocks.merge_opt(field_names::ENTITY_ID, &local.entity_id, &remote.entity_id);
    let persona_version = clocks.merge_opt(
        field_names::PERSONA_VERSION,
        &local.persona_version,
        &remote.persona_version,
    );
    // An empty `citations` vec is "absent" (a peer carrying fact-provenance
    // is not clobbered by a row that recorded none).
    let non_empty = |c: &Vec<super::memory::Citation>| (!c.is_empty()).then(|| c.clone());
    let citations = clocks
        .merge_opt(
            param_names::CITATIONS,
            &non_empty(&local.citations),
            &non_empty(&remote.citations),
        )
        .unwrap_or_default();
    let source_uri = clocks.merge_opt(
        field_names::SOURCE_URI,
        &local.source_uri,
        &remote.source_uri,
    );
    let source_span = clocks.merge_opt(
        field_names::SOURCE_SPAN,
        &local.source_span,
        &remote.source_span,
    );
    if let (Some(clock_map), Value::Object(map)) = (clocks.finish(), &mut metadata) {
        map.insert(field_names::CRDT_FIELD_CLOCKS.to_string(), clock_map);
    }
    ClockedFields {
        metadata,
        valid_until,
        entity_id,
        persona_version,
        citations,
        source_uri,
        source_span,
    }
}

/// v0.8.0 Pillar-3 (#1709 / #224) — pure, deterministic CRDT-lite merge
/// of two divergent same-`id` [`Memory`] rows.
///
/// Resolves every field per the canonical #224 design table (see the
/// module docs). **Precondition:** `local.id == remote.id` (same row);
/// `debug_assert_eq!`-checked. The returned [`Memory`] is constructed
/// field-by-field with NO `..local.clone()` rest-spread, so a future
/// field added to [`Memory`] fails to compile here until an explicit
/// merge rule is chosen for it.
///
/// Pure: no I/O, no clock reads. Commutative + associative (up to the
/// `(updated_at, id)` LWW total order) + idempotent — except past the #4032
/// metadata byte cap, where the bounded fallback is commutative (for distinct
/// `(updated_at, attest_rank)`) but not associative (see the module docs).
#[must_use]
pub fn merge_memory(local: &Memory, remote: &Memory) -> Memory {
    debug_assert_eq!(
        local.id, remote.id,
        "merge_memory precondition: both operands must carry the same id"
    );

    // #4031 — per-field clocks: every retained metadata value and optional
    // field keeps the version it was written at, never the merged row's.
    // #4032 — the joined metadata is bounded by the REPLICATED-state cap the
    // receivers validate against; past it the join degrades deterministically
    // to the row-LWW winner's metadata (commutative for distinct clocks, never
    // unrelayable; see the module docs for the equal-clock residual).
    let mut clocked = resolve_clocked_fields(local, remote, false);
    if metadata_exceeds_replicated_cap(&clocked.metadata) {
        tracing::warn!(
            target: CRDT_BOUND_TRACE_TARGET,
            memory_id = %local.id,
            cap = crate::validate::MAX_REPLICATED_METADATA_SIZE,
            "crdt merge: joined metadata exceeds the replicated-state cap; keeping the \
             row-LWW winner's metadata (the loser's disjoint keys stay in the \
             pre-merge archive snapshot) (#4032 bounded join)"
        );
        clocked = resolve_clocked_fields(local, remote, true);
    }
    let ClockedFields {
        mut metadata,
        valid_until,
        entity_id,
        persona_version,
        citations,
        source_uri,
        source_span,
    } = clocked;

    let merged_valid_from = local.valid_from.clone();
    let merged_title = lww(local, remote, &local.title, &remote.title);
    let merged_content = lww(local, remote, &local.content, &remote.content);
    let merged_version = merge_counter(local.version, remote.version);
    let merged_kind = merge_memory_kind(local, remote);

    // #10830 (`STD1-P1-4` / `#2395`) — atomic confidence tuple selection.
    let (
        merged_confidence,
        merged_confidence_source,
        merged_confidence_signals,
        merged_confidence_decayed_at,
    ) = if remote_wins_confidence_tuple(local, remote) {
        (
            remote.confidence,
            remote.confidence_source,
            remote.confidence_signals.clone(),
            remote.confidence_decayed_at.clone(),
        )
    } else {
        (
            local.confidence,
            local.confidence_source,
            local.confidence_signals.clone(),
            local.confidence_decayed_at.clone(),
        )
    };

    // #10830 (`STD2-NHI-P0-1`) — `NODE_LOCAL_METADATA_KEYS` prevents adopting
    // wire `corroboration`, but if a newer remote changed `(title, content,
    // valid_until)` relative to `local`, we must NOT blindly keep `local`'s
    // prior `Corroborated`/`Established` record bound to the old text. Reset
    // `metadata.corroboration` to `Asserted` bound to the new `content_sha256`.
    let local_vu_canon = crate::validate::canonical_valid_time_opt(local.valid_until.as_deref());
    let merged_vu_canon = crate::validate::canonical_valid_time_opt(valid_until.as_deref());
    let substantive_changed = merged_title != local.title
        || merged_content != local.content
        || merged_vu_canon != local_vu_canon;
    if substantive_changed {
        let corrob_key = crate::models::config_section_types::CORROBORATION_METADATA_KEY;
        if let Some(obj) = metadata.as_object_mut()
            && let Some(prev) = obj.get(corrob_key).cloned()
        {
            let author = obj
                .get(param_names::AGENT_ID)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let required = prev
                .get(crate::models::field_names::REQUIRED_CORROBORATION)
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(2)
                .clamp(2, 16);
            let discount = prev
                .get("same_model_family_discount")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .map_or(0.5, |v| v.clamp(0.0, 1.0));
            let (distinct_writers, effective_weight): (Vec<String>, f64) = match author {
                Some(a) => (vec![a], 1.0),
                None => (Vec::new(), 0.0),
            };
            let new_sha = corroboration_content_sha256(
                &merged_title,
                &merged_content,
                merged_valid_from.as_deref(),
                valid_until.as_deref(),
            );
            obj.insert(
                corrob_key.to_string(),
                serde_json::json!({
                    "status": "asserted",
                    "distinct_writers": distinct_writers,
                    "distinct_model_families": [],
                    (crate::models::field_names::REQUIRED_CORROBORATION): required,
                    "effective_weight": effective_weight,
                    "same_model_family_discount": discount,
                    "operator_endorsed": false,
                    "corroborations": [],
                    (crate::models::field_names::CONTENT_SHA256): new_sha,
                    "content_version": merged_version,
                }),
            );
        }
    }

    Memory {
        // `id` — equality (precondition above). Both args share it; take
        // local's deterministically.
        id: local.id.clone(),
        // v0.9.0 G8 (#1825) — `cid` is genesis identity, immutable and
        // never LWW'd: a federation merge PRESERVES the LOCAL row's
        // content-id (the persist path `overwrite_full_row_by_id` leaves
        // `cid`/`cid_genesis` untouched, so this carried value is
        // informational). `federation_merge_preserves_local_cid`.
        cid: local.cid.clone(),
        // #1834 claim-bitemporal VALID-time (#2207 fix): `valid_from` is the
        // genesis assertion instant — LOCAL-wins (immutable), matching the
        // `(title, namespace)` upsert arms' `valid_from = memories.valid_from`
        // rule and the fact that no UPDATE SET list ever rewrites it.
        // `valid_until` is caller-CLOSABLE, so it MUST resolve NEWER-WINS by
        // the same `(updated_at, attest_rank, id)` LWW tiebreak the rest of the
        // row uses — otherwise a peer that CLOSED a claim (newer `updated_at`,
        // `valid_until = Some(T)`) would merge to the local OPEN value (`None`)
        // and replicas would DIVERGE on VALID-time (a `valid_at` recall on the
        // receiver would keep returning the closed claim as still-asserted).
        // Present beats absent, so a close is sticky against a stale remote
        // reopen-to-`None`; #4031 — with the close's OWN clock.
        valid_from: merged_valid_from,
        valid_until,
        // v1.1.0 (#10838) — sticky taint semilattice join (commutative,
        // associative, idempotent): a federation merge never launders taint.
        authority_origin: local.authority_origin.join_taint(remote.authority_origin),
        // v1.1.0 (#10835) — per-record falsifiers resolve LWW by updated_at
        // so status transitions (Active -> Triggered / Retired) converge.
        falsifiers: lww(local, remote, &local.falsifiers, &remote.falsifiers),
        // `tier` — max durability (short < mid < long); never downgrade.
        tier: merge_tier(&local.tier, &remote.tier),
        // `namespace` — LWW by updated_at (tiebreak id).
        namespace: lww(local, remote, &local.namespace, &remote.namespace),
        // `title` — LWW by updated_at.
        title: merged_title,
        // `content` — LWW by updated_at.
        content: merged_content,
        // `tags` — union (dedup, stable local-first order).
        tags: merge_tags(&local.tags, &remote.tags),
        // `priority` — max (PN-Counter).
        priority: merge_counter(local.priority, remote.priority),
        // `confidence` — atomic #2395 tuple (lexicographic max over confidence, LWW).
        confidence: merged_confidence,
        // `source` — LWW by updated_at.
        source: lww(local, remote, &local.source, &remote.source),
        // `access_count` — max (PN-Counter).
        access_count: merge_counter(local.access_count, remote.access_count),
        // `created_at` — min (earliest creation), by INSTANT (#4030 / #10403);
        // the winner keeps its original (signed) bytes.
        created_at: super::crdt_field_clock::earlier(&local.created_at, &remote.created_at)
            .to_string(),
        // `updated_at` — max (latest update), by the SAME instant order the
        // content LWW uses (#4030 / #10403): the merged row's clock can never
        // regress below the content it carries.
        updated_at: super::crdt_field_clock::later(&local.updated_at, &remote.updated_at)
            .to_string(),
        // `last_accessed_at` — max; absence is the floor, so a present
        // value beats None (prefer-non-null), and on both-present the
        // later stamp wins.
        last_accessed_at: max_opt_string(&local.last_accessed_at, &remote.last_accessed_at),
        // `expires_at` — max, BUT null (never-expires) wins over any
        // non-null (preservation over loss).
        expires_at: merge_expires_at(&local.expires_at, &remote.expires_at),
        // `metadata` — per-key LWW-element map + the special keys (#4031).
        metadata,
        // `reflection_depth` — max (PN-Counter; monotonic — the
        // reflection signal must not be lost on merge).
        reflection_depth: merge_counter(local.reflection_depth, remote.reflection_depth),
        // #10830 (`STD1-P1-4`) — sticky `Reflection` / `Persona`, else LWW.
        memory_kind: merged_kind,
        // #224 structural / provenance fields (entity_id, persona_version,
        // citations, source_uri, source_span): prefer non-null, else the
        // newer value — #4031 each by its OWN clock (resolved above).
        entity_id,
        persona_version,
        citations,
        source_uri,
        source_span,
        // #10830 (`STD1-P1-4` / `#2395`) — atomic confidence tuple from the
        // same winner as `confidence`.
        confidence_source: merged_confidence_source,
        confidence_signals: merged_confidence_signals,
        confidence_decayed_at: merged_confidence_decayed_at,
        // #224: version not in design table — max (PN-Counter; monotonic
        // optimistic-concurrency counter; never roll backwards).
        version: merged_version,
        // Boids item 3 R2.1 (#3266 / #3750 / #3905, vote `4d3ea1c5`, ruling
        // variant B): LWW for ordinary states (tombstoned included), but a
        // LOCAL contaminated / quarantined overlay is never replaced and a
        // remote taint is never adopted. See `merge_lifecycle_local_taint_wins`.
        lifecycle_state: merge_lifecycle_local_taint_wins(local, remote),
    }
}

#[cfg(test)]
mod crdt_merge_tests;
