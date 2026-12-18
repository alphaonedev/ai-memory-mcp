// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Recall row decoration: freshness state, attestation rank, provenance tier, and scheduled validity.

use crate::models::{AttestLevel, Memory, field_names};
use serde_json::{Value, json};

/// v0.7.0 Gap 7 (#890) — derive a coarse freshness state from
/// substrate-side timestamps.
///
/// - `"expired"` — `expires_at` is set and lies in the past.
/// - `"stale"`   — no access recorded in the last 30 days (long-tier
///                 rows that haven't been touched for a month).
/// - `"warm"`    — has been accessed in the last 30 days.
/// - `"fresh"`   — newly created OR `last_accessed_at == created_at`
///                 (never touched, but young).
///
/// Conservative defaults: a row with unparseable timestamps lands in
/// `"warm"` (the substrate sees activity recently enough to surface
/// it via recall, so blocking it on a timestamp parse would be
/// hostile). Pure function; no DB queries.
///
/// v0.9.0 P0-1 (#1869) — recall is pure by default, so
/// `access_count` / `last_accessed_at` reflect the state as of the
/// LAST FOLD, not the current request: `freshness_state` lags recall
/// activity by up to the fold interval (default 60 s;
/// `AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS=0` degrades to the 30-min gc
/// tick). At day-scale thresholds (30 d / 1 d) the lag is invisible in
/// practice; documented for completeness.
pub(crate) fn freshness_state(mem: &Memory) -> &'static str {
    let now = chrono::Utc::now();
    if let Some(exp) = mem.expires_at.as_deref()
        && let Ok(dt) = chrono::DateTime::parse_from_rfc3339(exp)
        && dt < now
    {
        return "expired";
    }
    let last = mem.last_accessed_at.as_deref().unwrap_or(&mem.created_at);
    let Ok(last_dt) = chrono::DateTime::parse_from_rfc3339(last) else {
        return "warm";
    };
    let age_days = (now - last_dt.with_timezone(&chrono::Utc)).num_days();
    if age_days > 30 {
        "stale"
    } else if age_days < 1 && mem.access_count == 0 {
        "fresh"
    } else {
        "warm"
    }
}

pub(crate) const fn attest_rank(level: AttestLevel) -> u8 {
    // v0.7.0 #1430 fix: new SignedByPeer (L4 capture_turn) + DaemonSigned
    // (governance audit) variants ranked alongside the original 3.
    // Ranking semantics:
    //   - Unsigned     (0) — no signature, lowest trust
    //   - SelfSigned   (1) — writer-local signature
    //   - DaemonSigned (1) — substrate-self signature on its own
    //                        audit emission (semantically equivalent
    //                        rank to SelfSigned — daemon writing about
    //                        its own actions)
    //   - SignedByPeer (2) — host-supplied signature, allowlist-verified
    //                        (equivalent rank to PeerAttested: both
    //                        require an external pubkey enrollment +
    //                        signature verification)
    //   - PeerAttested (2) — federation H3 inbound, allowlist-verified
    match level {
        AttestLevel::Unsigned => 0,
        // RecorderSigned (v0.9.0 G9 #1826) — the substrate's own recorder-role
        // signature on its own governance-audit emission; same rank as
        // DaemonSigned (substrate self-signature, distinct role key).
        // LineageSigned (v0.9.0 G13 #1828) — an identity-lineage witness
        // row's succession signature: signed by the agent's own retiring
        // key over its own handoff, so it ranks with the writer-local
        // self-signature class (it never appears on recall rows in
        // practice — the level is exclusive to signed_events witnesses).
        AttestLevel::SelfSigned
        | AttestLevel::DaemonSigned
        | AttestLevel::RecorderSigned
        | AttestLevel::LineageSigned => 1,
        AttestLevel::PeerAttested | AttestLevel::SignedByPeer => 2,
    }
}

/// v0.8.0 #1709 §2.5 T1 (C1a) — the ordered provenance-tier vocabulary
/// surfaced as the recall-row `provenance_tier` decoration. These are
/// the SSOT wire strings for [`provenance_tier`]; defining them once
/// keeps the ≥3-site literal-duplication ratchet
/// (`scripts/check-hardcoded-literals.sh`) green and makes the ordered
/// set greppable. Ordering (strongest → weakest):
/// `signed_peer` > `curator_derived` > `self_signed` > `unsigned_caller`.
pub(super) const PROVENANCE_TIER_SIGNED_PEER: &str = "signed_peer";
pub(super) const PROVENANCE_TIER_CURATOR_DERIVED: &str = "curator_derived";
pub(super) const PROVENANCE_TIER_SELF_SIGNED: &str = "self_signed";
pub(super) const PROVENANCE_TIER_UNSIGNED_CALLER: &str = "unsigned_caller";

/// v0.8.0 #1709 §2.5 T1 (C1a) — map a row's already-fetched provenance
/// signals to one ordered `provenance_tier` decoration string. PURE:
/// no DB query, no LLM — it reads only the row's
/// [`ConfidenceSource`](crate::models::ConfidenceSource) and the
/// strongest incident link-attestation already resolved into the batch
/// `attest_map` by [`latest_link_attest_level_many`] (passed here as the
/// parsed [`AttestLevel`], or `None` when no link is incident).
///
/// This tier is **decoration only** — it is NOT a ranking key; recall
/// ordering is untouched (the `m.confidence * 2.0` SQL term and the
/// reranker remain the sole rank inputs).
///
/// Ordered mapping (strongest first; the match is evaluated top-down so
/// a stronger arm always wins):
///   1. attest is `SignedByPeer` / `PeerAttested` (the strongest
///      attestation tier — an external pubkey enrollment + verified
///      signature) → `signed_peer`.
///   2. else `confidence_source` is engine-derived
///      (`CuratorDerived` — atomiser/persona; `AutoDerived` — Form-5
///      derive engine; `Calibrated` — calibration sweep) → the value
///      was computed by the substrate, not asserted by a caller →
///      `curator_derived`.
///   3. else attest is `SelfSigned` / `DaemonSigned` (a writer-local /
///      substrate-self signature) → `self_signed`.
///   4. else → `unsigned_caller` (caller-provided / compiled-default /
///      decayed value with no link attestation — the lowest-trust
///      bucket).
pub(super) const fn provenance_tier(
    confidence_source: crate::models::ConfidenceSource,
    attest: Option<AttestLevel>,
) -> &'static str {
    use crate::models::ConfidenceSource;
    match (attest, confidence_source) {
        (Some(AttestLevel::SignedByPeer | AttestLevel::PeerAttested), _) => {
            PROVENANCE_TIER_SIGNED_PEER
        }
        (
            _,
            ConfidenceSource::CuratorDerived
            | ConfidenceSource::AutoDerived
            | ConfidenceSource::Calibrated,
        ) => PROVENANCE_TIER_CURATOR_DERIVED,
        (Some(AttestLevel::SelfSigned | AttestLevel::DaemonSigned), _) => {
            PROVENANCE_TIER_SELF_SIGNED
        }
        _ => PROVENANCE_TIER_UNSIGNED_CALLER,
    }
}

/// v0.8.0 #1709 §2.5 T4 (D1-anchor) — as-of QUANTIZATION bucket (seconds)
/// for the [`scheduled_validity`] recompute. Quantizing the wall clock to
/// the nearest hour floor is what makes the decoration DETERMINISTIC: two
/// recalls that land in the same hour bucket compute a byte-identical
/// `scheduled_validity` from the same `(anchor, created_at, as_of)` triple,
/// so the §2.6 Invariant-1 determinism property holds at the decoration
/// surface (the decoration is never a ranking key, but it must still be
/// stable for the same input bucket). Reuses the crate-level
/// [`crate::SECS_PER_HOUR`] const — NO inline `3600`.
pub(super) const VALIDITY_AS_OF_BUCKET_SECS: i64 = crate::SECS_PER_HOUR;

/// v0.8.0 #1709 §2.5 T4 (D1-anchor) — the "expiring" cutoff as a fraction
/// of the scheduled-validity window remaining. When the remaining lifetime
/// (`anchor - as_of`) is at or below this fraction of the total scheduled
/// window (`anchor - created_at`) — but still positive — the row maps to
/// `expiring` rather than `valid`. Named const so the threshold is a single
/// greppable knob (no inline magic number).
pub(super) const SCHEDULED_VALIDITY_EXPIRING_FRACTION: f64 = 0.2;

/// v0.8.0 #1709 §2.5 T4 (D1-anchor) — the ordered `scheduled_validity`
/// vocabulary surfaced as a recall-row decoration. SSOT wire strings for
/// [`scheduled_validity`]; defined once so the ≥3-site literal-duplication
/// ratchet (`scripts/check-hardcoded-literals.sh`) stays green and the
/// ordered set is greppable. Ordering (most life remaining → none):
/// `valid` > `expiring` > `expired`.
pub(super) const SCHEDULED_VALIDITY_VALID: &str = "valid";
pub(super) const SCHEDULED_VALIDITY_EXPIRING: &str = "expiring";
pub(super) const SCHEDULED_VALIDITY_EXPIRED: &str = "expired";

/// v0.8.0 #1709 §2.5 T4 (D1-anchor) — deterministic scheduled-fact validity
/// recomputed from the memory's ANCHOR. PURE: no DB query, no LLM, no
/// learned model, branch-free over the parsed inputs. The recompute is a
/// pure function of stored fields + a QUANTIZED as-of bucket, so two reads
/// over the same `(anchor, created_at, as_of-bucket)` produce a
/// byte-identical result.
///
/// "Scheduled-fact" / "anchor" mapping: there is no dedicated anchor column
/// on [`Memory`]. The scheduled-validity HORIZON is
/// [`Memory::effective_expires_at`](crate::models::Memory::effective_expires_at)
/// — the explicit `expires_at` when set, else `created_at + tier TTL — and
/// the validity START is `created_at`. The window is `[created_at, anchor)`.
///
/// **v1.0.0 #2431 — the #1834 claim-VALID interval now OVERRIDES that TTL
/// window wherever it is present.** Before this fix the function read only
/// the `expires_at`-derived anchor and `created_at`: it was a
/// TTL-remaining metric carrying a validity NAME, so a claim whose stored
/// `valid_until` closed in 2021 was reported `scheduled_validity: "valid"`
/// on the recall wire while `memory_get` on the SAME row showed the
/// closure. That is not a missing signal, it is an affirmatively false
/// assertion — the substrate stating a claim is valid while its own stored
/// interval says otherwise. `valid_from` / `valid_until` are the half-open
/// `[valid_from, valid_until)` bounds off the row (RFC3339, SQL:2011
/// convention — a claim ending at T is not valid AT T).
///
/// `anchor` and `created_at` are RFC3339 strings (the on-row wire form);
/// `as_of_secs` is the QUANTIZED unix-second as-of bucket from
/// [`VALIDITY_AS_OF_BUCKET_SECS`]. Mapping:
///   * `valid_from` present and `as_of < valid_from`      → `None`
///     (the claim's window has NOT OPENED — the caller OMITS the field
///     rather than assert any point on a vocabulary that only describes
///     life REMAINING; silence beats a wrong label)
///   * `valid_until` present and `as_of >= valid_until`   → `expired`
///   * `as_of >= anchor`                                  → `expired`
///   * unparsable inputs / unparsable bound /
///     non-positive window                                → `expired`
///     (fail-closed: a row we cannot reason about is treated as past its
///     scheduled validity rather than asserted `valid`)
///   * remaining-fraction `(horizon - as_of)/(horizon - start)`
///     at or below [`SCHEDULED_VALIDITY_EXPIRING_FRACTION`]              → `expiring`
///   * else                                               → `valid`
///
/// where `horizon = min(anchor, valid_until)` and
/// `start = max(created_at, valid_from)` — so a claim closing BEFORE its TTL
/// anchor reports `expiring` against the real closure, not against a TTL it
/// will never reach.
///
/// This is **decoration only** — never a ranking key, never written back,
/// `m.confidence` untouched. Mirrors [`freshness_state`]'s pure style but
/// QUANTIZED (freshness_state stays un-quantized; this is the new
/// deterministic-anchor field).
pub(super) fn scheduled_validity(
    anchor: &str,
    created_at: &str,
    as_of_secs: i64,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
) -> Option<&'static str> {
    let Ok(anchor_dt) = chrono::DateTime::parse_from_rfc3339(anchor) else {
        return Some(SCHEDULED_VALIDITY_EXPIRED);
    };
    let Ok(start_dt) = chrono::DateTime::parse_from_rfc3339(created_at) else {
        return Some(SCHEDULED_VALIDITY_EXPIRED);
    };
    let mut horizon_secs = anchor_dt.timestamp();
    let mut start_secs = start_dt.timestamp();

    // #2431 — honour the claim's VALID-time start. A window that has not
    // opened yet carries no current validity at all; the ordered vocabulary
    // (`valid` > `expiring` > `expired`) describes life REMAINING and has no
    // point that means "not yet", so the honest answer is to say nothing.
    if let Some(raw) = valid_from {
        let Ok(vf) = chrono::DateTime::parse_from_rfc3339(raw) else {
            return Some(SCHEDULED_VALIDITY_EXPIRED);
        };
        let vf_secs = vf.timestamp();
        if as_of_secs < vf_secs {
            return None;
        }
        start_secs = start_secs.max(vf_secs);
    }
    // #2431 — honour the claim's VALID-time close. Half-open interval: a
    // claim ending at T is NOT valid at T.
    if let Some(raw) = valid_until {
        let Ok(vu) = chrono::DateTime::parse_from_rfc3339(raw) else {
            return Some(SCHEDULED_VALIDITY_EXPIRED);
        };
        let vu_secs = vu.timestamp();
        if as_of_secs >= vu_secs {
            return Some(SCHEDULED_VALIDITY_EXPIRED);
        }
        horizon_secs = horizon_secs.min(vu_secs);
    }

    // Saturating so a pathological far-future / far-past RFC3339 bound can
    // never wrap the window arithmetic into a bogus verdict (PERF-03).
    let total = horizon_secs.saturating_sub(start_secs);
    let remaining = horizon_secs.saturating_sub(as_of_secs);
    if remaining <= 0 || total <= 0 {
        return Some(SCHEDULED_VALIDITY_EXPIRED);
    }
    // Both are positive i64 second counts; the ratio is in (0.0, 1.0].
    #[allow(clippy::cast_precision_loss)]
    let remaining_fraction = remaining as f64 / total as f64;
    if remaining_fraction <= SCHEDULED_VALIDITY_EXPIRING_FRACTION {
        Some(SCHEDULED_VALIDITY_EXPIRING)
    } else {
        Some(SCHEDULED_VALIDITY_VALID)
    }
}

/// FX-4 / PERF-2 (2026-05-26) — batched lookup of the strongest
/// attestation level across every link incident on each `memory_id`
/// in `ids`. v0.8.0 #1709 §2.5 T0 — this is now the SOLE attestation
/// decoration path; the per-row `latest_link_attest_level` lookup it
/// replaced (one round-trip per row × N rows = N round-trips under
/// the lock) was removed once the MCP recall path joined the HTTP
/// path on the batched decorator.
/// One `IN(...)` SQL emit covers the batch; the map is keyed by
/// `memory_id` and only entries with a non-`None` level land in it.
/// Best-effort: a SQL error returns an empty map so the recall
/// response keeps its remaining decoration.
pub(crate) fn latest_link_attest_level_many(
    conn: &rusqlite::Connection,
    ids: &[&str],
) -> std::collections::HashMap<String, String> {
    let mut out: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if ids.is_empty() {
        return out;
    }
    // Chunk to keep the SQL parameter count well below sqlite's
    // default `SQLITE_LIMIT_VARIABLE_NUMBER` (999 on the standard
    // build); each row contributes 2 placeholders (source_id +
    // target_id) so 250 ids per chunk = 500 params, comfortable
    // headroom. The recall handler caps `limit` at 50 today so the
    // typical batch is one chunk; the cap is defensive only.
    const CHUNK: usize = 250;
    // Track best attestation per id across both the `source_id` and
    // `target_id` columns. A link with `target_id = id` still
    // contributes to `id`'s attestation rank because `get_links`
    // surfaces incident edges in either direction.
    let mut best_by_id: std::collections::HashMap<String, AttestLevel> =
        std::collections::HashMap::new();
    for chunk in ids.chunks(CHUNK) {
        let placeholders = std::iter::repeat("?")
            .take(chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT source_id, target_id, attest_level \
             FROM memory_links \
             WHERE source_id IN ({placeholders}) OR target_id IN ({placeholders})"
        );
        // Bind ids twice — once for the `source_id IN (...)` clause
        // and once for the `target_id IN (...)` clause. Allocation
        // is a single `Vec<&str>` of length 2 × chunk.len().
        let mut params: Vec<&str> = Vec::with_capacity(chunk.len() * 2);
        params.extend_from_slice(chunk);
        params.extend_from_slice(chunk);
        let Ok(mut stmt) = conn.prepare(&sql) else {
            // Prepare error — return what we have. The decorator
            // already treats `None` as a degraded-best-effort signal.
            return out;
        };
        let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(params.iter()), |row| {
            let source_id: String = row.get(0)?;
            let target_id: String = row.get(1)?;
            let level: Option<String> = row.get(2)?;
            Ok((source_id, target_id, level))
        }) else {
            return out;
        };
        // `chunk` is &[&str] — convert to a HashSet<&str> for O(1)
        // membership tests across both columns.
        let in_batch: std::collections::HashSet<&str> = chunk.iter().copied().collect();
        for r in rows {
            let Ok((source_id, target_id, level_opt)) = r else {
                continue;
            };
            let Some(level_str) = level_opt else { continue };
            let Some(level) = AttestLevel::from_str(&level_str) else {
                continue;
            };
            let rank = attest_rank(level);
            // Apply to whichever endpoint(s) of the link are in our
            // batch — both directions count as "incident" per the
            // per-row implementation above.
            for endpoint in [&source_id, &target_id] {
                if !in_batch.contains(endpoint.as_str()) {
                    continue;
                }
                match best_by_id.get(endpoint) {
                    None => {
                        best_by_id.insert(endpoint.clone(), level);
                    }
                    Some(curr) if rank > attest_rank(*curr) => {
                        best_by_id.insert(endpoint.clone(), level);
                    }
                    _ => {}
                }
            }
        }
    }
    for (id, level) in best_by_id {
        out.insert(id, level.as_str().to_string());
    }
    out
}

/// FX-4 / PERF-2 (2026-05-26) — batched recall-row decorator used by
/// both the HTTP recall handler and (v0.8.0 #1709 §2.5 T0) the MCP
/// recall path. Resolves the verbose-decoration link-attestation
/// lookup for every memory in one SQL round-trip via
/// [`latest_link_attest_level_many`] instead of N round-trips.
/// Returns one `Value` per `(mem, score)` in input order so the
/// caller can splice it straight into the response payload.
///
/// Per-row fields (`confidence_tier`, `freshness_state`, the
/// serialised `Memory` body, the rounded `score`, and — under
/// verbose — `latest_link_attest_level`) are byte-identical to the
/// legacy per-row decorator this replaced; the only structural
/// difference is that the attestation lookup is amortised across the
/// batch. The verbose-OFF path emits the bare serde body + rounded
/// `score` (no DB queries) and is short-circuited here.
pub fn decorate_memory_many(
    rows: &[(Memory, f64)],
    verbose_provenance: bool,
    conn: &rusqlite::Connection,
) -> Vec<Value> {
    if !verbose_provenance {
        return rows
            .iter()
            .map(|(mem, score)| {
                let mut val = serde_json::to_value(mem).unwrap_or_default();
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "score".to_string(),
                        json!(
                            (score * crate::SCORE_DISPLAY_ROUND_FACTOR).round()
                                / crate::SCORE_DISPLAY_ROUND_FACTOR
                        ),
                    );
                }
                val
            })
            .collect();
    }
    let ids: Vec<&str> = rows.iter().map(|(m, _)| m.id.as_str()).collect();
    let attest_map = latest_link_attest_level_many(conn, &ids);
    // v0.8.0 #1709 §2.5 T4 (D1-anchor) — read the process-wide decay flag
    // ONCE for the whole batch and quantize the wall clock to the as-of
    // bucket ONCE, so every row in this recall decorates against the same
    // deterministic `as_of`. Read pattern matches the rest of the codebase
    // (`crate::confidence::decay::decay_enabled` is the canonical
    // `AI_MEMORY_CONFIDENCE_DECAY=1` accessor).
    let decay_enabled = crate::confidence::decay::decay_enabled();
    let validity_as_of_secs =
        (chrono::Utc::now().timestamp() / VALIDITY_AS_OF_BUCKET_SECS) * VALIDITY_AS_OF_BUCKET_SECS;
    rows.iter()
        .map(|(mem, score)| {
            let mut val = serde_json::to_value(mem).unwrap_or_default();
            let Some(obj) = val.as_object_mut() else {
                return val;
            };
            obj.insert(
                "score".to_string(),
                json!(
                    (score * crate::SCORE_DISPLAY_ROUND_FACTOR).round()
                        / crate::SCORE_DISPLAY_ROUND_FACTOR
                ),
            );
            obj.insert(
                "confidence_tier".to_string(),
                json!(mem.confidence_tier().as_str()),
            );
            obj.insert("freshness_state".to_string(), json!(freshness_state(mem)));
            // v0.8.0 #1709 §2.5 T1 (C1a) — the strongest incident
            // attestation already resolved into `attest_map` (one
            // batched IN(...) emit, no per-row query). Re-parse the
            // wire string back to the typed `AttestLevel` so the
            // provenance mapping stays exhaustive over the enum.
            let attest_level = attest_map
                .get(&mem.id)
                .and_then(|s| AttestLevel::from_str(s));
            if let Some(level) = attest_map.get(&mem.id) {
                obj.insert("latest_link_attest_level".to_string(), json!(level));
            }
            // v0.8.0 #1709 §2.5 T1 (C1a); #3548 Part A — the EDGE-derived
            // attestation, composed PURELY from already-fetched data (the row's
            // confidence_source + the batched strongest-incident-link attest
            // level). No new DB query, no LLM. Decoration only — NOT a ranking
            // key. This is a property of HOW the memory was reached (the
            // incident link), not of the memory itself.
            let link_attestation = provenance_tier(mem.confidence_source, attest_level);
            // #3548 Part A — `link_attestation` is the first-class, honestly
            // named field for the edge-derived value. `provenance_tier` is kept
            // as its documented ALIAS for one release (v1.0.0 → removed v1.0.1)
            // so existing consumers keep working.
            obj.insert("link_attestation".to_string(), json!(link_attestation));
            obj.insert("provenance_tier".to_string(), json!(link_attestation));
            // #3548 Part A (rework) — `content_attestation` is the row's OWN write
            // attestation: a VERBATIM pass-through of the memory's top-level
            // `metadata.attest_level`, whose CLOSED value set is owned by
            // `identity::verify::ATTEST_LEVEL_MEMORY_STAMP_VALUES` — `claimed` /
            // `agent_attested` from the identity and store paths, `self_signed` /
            // `signed_by_peer` from the L4 capture channel (its host-key
            // attestation, kept distinct from the agent key on purpose). It is
            // NOT parsed with any enum: parsing it with the link enum returned
            // `None` for every stored row and read an agent_attested row as
            // unsigned (the reviewer-f2r finding); it is a different concept from
            // `link_attestation` (the strongest incident EDGE) even where a
            // spelling coincides. Absent stamp ⇒ `claimed`, the write path's own
            // insert-if-absent default (`identity::attest::stamp_claimed_if_absent`).
            let content_attestation = mem
                .metadata
                .get(field_names::ATTEST_LEVEL)
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(crate::identity::verify::AttestLevel::Claimed.as_str());
            obj.insert(
                "content_attestation".to_string(),
                json!(content_attestation),
            );
            // #3548 Part B + #10646 G-03a — surface the raw stored confidence
            // (`confidence_value`) beside `confidence_source` and the honest
            // `confidence_tier` (`Memory::confidence_tier`), which caps
            // `ConfidenceSource::Default` and uncorroborated `MemoryKind::Claim`
            // rows at `likely` so bare claims never present as `confirmed`.
            obj.insert("confidence_value".to_string(), json!(mem.confidence));
            // v0.8.0 #1709 §2.5 T4 (D1-anchor) — deterministic
            // scheduled-fact validity recomputed from the row's ANCHOR
            // (`effective_expires_at`), emitted ONLY when confidence-decay
            // is enabled AND the row has an anchor. No anchor (long-tier,
            // no explicit expiry) or decay-off ⇒ field absent (no noise).
            // Decoration only — never a ranking key, never written back.
            // v1.0.0 #2431 — `None` ⇒ the row's `[valid_from, ..)` window has
            // not opened, so NO validity is asserted (field omitted) rather
            // than a label the vocabulary cannot express honestly.
            if decay_enabled
                && let Some(anchor) = mem.effective_expires_at()
                && let Some(verdict) = scheduled_validity(
                    &anchor,
                    &mem.created_at,
                    validity_as_of_secs,
                    mem.valid_from.as_deref(),
                    mem.valid_until.as_deref(),
                )
            {
                obj.insert("scheduled_validity".to_string(), json!(verdict));
            }
            val
        })
        .collect()
}
