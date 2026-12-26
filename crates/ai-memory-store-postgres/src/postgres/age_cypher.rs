// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Decode an AGE agtype scalar that may be a quoted string or the
/// agtype `null` token. Returns `None` for `null`, otherwise the
/// dequoted UTF-8 payload.
///
/// AGE's `cypher()` SRF returns each column as `agtype`. Casting to
/// `text` produces `"value"` for strings and the literal token `null`
/// for missing data. The CTE branch returns `Option<String>` directly
/// v0.7.0 Wave-3 Continuation 5 — render an AGE `cypher()` parameters
/// dictionary as a SQL literal. AGE rejects `$1::agtype` (the third
/// argument must be a bare Param node, not a FuncExpr cast); the
/// workaround is to inline the params as `'<json>'::agtype`. Caller
/// sites must pass UUID-validated / RFC3339-validated values so the
/// inline literal is injection-safe.
///
/// The rendered form is `'{"k":"v",...}'::agtype`. Single quotes inside
/// the JSON are escaped as `''` (SQL standard); the agtype JSON dialect
/// uses `"` for string delimiters and `\"` for embedded double quotes,
/// so the only character that needs SQL-side escaping here is `'`.
/// Defense-in-depth check for ids that we inline directly into a
/// cypher() body string (the 2-arg form, where there's no params dict
/// to substitute through). The upstream `validate_memory_id` already
/// constrains the format to a UUIDv4-style alphabet but this assert
/// rejects anything outside `[A-Za-z0-9_-]` so a future code path
/// that bypasses validation still can't SQL-inject through cypher.
#[cfg(test)]
pub(super) fn assert_age_id_safe(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 {
        return Err(format!(
            "id length {} out of bounds for cypher inline (1..=128)",
            id.len()
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "id contains characters unsafe for cypher inline (allowed: [A-Za-z0-9_-]): {id:?}"
        ));
    }
    Ok(())
}

/// #1689 — builds the current-view `kg_query` Cypher body for the AGE
/// backend, including the per-edge temporal-validity filter that
/// excludes invalidated edges (`r.valid_until` SET by
/// `kg_invalidate_cypher`).
///
/// `max_depth` is interpolated into the variable-length pattern (Cypher
/// forbids a parameter there); it is clamped by `validate_depth` upstream
/// so it carries no injection surface. The start id is bound through
/// AGE's `$vars` JSON (`age_params_jsonb` + the [`Agtype`] bind, #2511),
/// never interpolated.
///
/// # #2511 — only AGE-PARSEABLE constructs may appear here
///
/// The pre-#2511 body used two constructs Apache AGE's Cypher parser
/// does NOT implement, verified live against AGE 1.7.0 (the same grammar
/// wall the deleted `find_paths` AGE reader hit for `reduce`, #2613):
///
/// * `ALL(e IN relationships(p) WHERE …)` — the list predicate for the
///   #1689 temporal-validity guard. `ERROR: syntax error at or near "("`.
///   `ANY` / `NONE` / `filter(…)` / list comprehensions
///   (`[e IN … WHERE …]`) are all equally unsupported.
/// * `reduce(s = a.id, n IN nodes(p)[1..] | s + '->' + n.id)` — the
///   `a->b->c` path-string builder. `ERROR: syntax error at or near "|"`.
///   `extract(…|…)` fails identically.
/// * `length(r)` over a variable-length pattern's relationship LIST —
///   `ERROR: length() argument must resolve to a scalar`.
///
/// Any ONE of those made the statement unparseable, so the AGE branch
/// could never return a row on ANY deployment — the dispatcher's
/// `is_age_runtime_failure` arm silently re-served every request from
/// the relational CTE while `Capabilities.kg_backend` reported `Age`.
/// (Fixing only #2511's `'{…}'::agtype` third argument would have left
/// that intact.)
///
/// The body is now reduced to the SMALLEST AGE surface that can carry the
/// contract — a plain variable-length `MATCH`, one scalar (`b.id`), and
/// `nodes(p)` / `relationships(p)`, which return the full vertex / edge
/// payloads. Everything derived (`relation`, `depth`, the path string,
/// the temporal filter, node-uniqueness) is computed Rust-side in
/// [`PostgresStore::kg_query_cypher`] from those payloads, so the
/// traversal semantics stay identical to `kg_query_cte_filtered` (the
/// #648 parity contract) instead of being dropped — and there is far
/// less Cypher surface left for a future AGE version to reject.
///
/// Anything added here MUST be probed against the certified AGE build
/// first: an unsupported construct does not fail loudly, it degrades the
/// whole backend to the CTE.
pub(super) fn build_kg_query_current_view_cypher(max_depth: usize) -> String {
    // #2792 — the pattern is UNTYPED (`-[r*1..N]->`), NOT the pre-fix
    // single-type `-[r:related_to*1..N]->`. The SQLite recursive CTE
    // (`db::kg_query`) traverses `memory_links` with NO relation filter, so
    // it walks ALL 9 `MemoryLinkRelation` variants; the pre-fix Cypher matched
    // ONLY `related_to`, silently under-reporting every `supersedes` /
    // `contradicts` / `derived_from` / `reflects_on` / `derives_from` /
    // `decomposes_into` / `depends_on` / `advances` edge (kg_query count:0 on
    // pg vs count:1 on sqlite for an identical `supersedes` edge).
    //
    // A relationship-type ALTERNATION (`-[r:a|b|c*1..N]->`) is NOT an option:
    // Apache AGE's cypher parser does not implement it — `ERROR: syntax error
    // at or near "|"`, verified live on AGE 1.6.0 AND 1.7.0 (the same wall the
    // #2511 lineage path hit; see `build_kg_query_lineage_cypher`'s notes). The
    // untyped traversal is instead kept row-for-row equivalent to the CTE's
    // CHECK-constrained relation set by the Rust-side membership guard
    // `age_edge_is_memory_link_relation`, applied per edge in
    // [`PostgresStore::kg_query_cypher`].
    format!(
        "MATCH p = (a)-[r*1..{max_depth}]->(b) \
         WHERE a.id = $start_id \
         RETURN b.id AS target_id, \
                nodes(p) AS path_nodes, \
                relationships(p) AS path_edges"
    )
}

/// #2792 — is this decoded AGE edge one of the 9 canonical
/// [`crate::models::MemoryLinkRelation`] variants?
///
/// The kg_query current-view traversal mirrors the SQLite recursive CTE
/// (`db::kg_query`), which reads `memory_links` — a column CHECK-constrained
/// to exactly `MemoryLinkRelation::all()`. The AGE `memory_graph` projection
/// is populated ONLY by [`project_link_into_age`] (those same 9 labels), but
/// an untyped `-[r*1..N]->` pattern (the #2792 fix for AGE's missing
/// type-alternation support) would surface ANY edge in the graph. This
/// fail-CLOSED membership guard keeps the AGE branch row-for-row equivalent
/// to the CTE even if a stray non-link edge ever lands in the projection — the
/// North-Star "DEGRADE (fewer results), never WRONG results" reading, and the
/// exact structural twin of [`age_edge_is_lineage_relation`] (which filters to
/// the stricter provenance subset P).
///
/// Prefers the `relation` PROPERTY and falls back to the edge LABEL —
/// [`project_link_into_age`] writes the identical SAL relation value to both.
pub(super) fn age_edge_is_memory_link_relation(edge: &serde_json::Value) -> bool {
    let name = edge
        .get(field_names::PROPERTIES)
        .and_then(|p| p.get("relation"))
        .and_then(|r| r.as_str())
        .or_else(|| edge.get("label").and_then(|l| l.as_str()));
    let Some(name) = name else {
        // Fail CLOSED: an edge whose relation cannot be read is NOT provably a
        // memory-link edge, so it must not widen the traversal.
        return false;
    };
    ai_memory_core::models::MemoryLinkRelation::from_str(name).is_some()
}

pub(super) fn age_last_edge_relation(edges: &[serde_json::Value]) -> String {
    edges
        .last()
        .and_then(|e| {
            e.get(field_names::PROPERTIES)
                .and_then(|p| p.get("relation"))
                .and_then(|r| r.as_str())
                .or_else(|| e.get("label").and_then(|l| l.as_str()))
        })
        .unwrap_or_default()
        .to_string()
}

/// #2511 — AGE renders a list of graph entities in its own text format,
/// which is JSON plus a `::vertex` / `::edge` / `::path` type tag after
/// each element. Strip the tags, parse, and return the elements.
///
/// Used by [`PostgresStore::kg_query_cypher`] (and the sibling AGE
/// timeline/lineage readers) so every AGE-payload decode shares one
/// contract. (`find_paths` no longer has an AGE reader — #2613 deleted
/// `find_paths_cypher`; it is served by the relational CTE.)
pub(super) fn age_decode_entity_list(what: &str, raw: &str) -> StoreResult<Vec<serde_json::Value>> {
    // QC Obs #8 (2026-05-20) / #1895 — cap the echoed payload at 200
    // CHARS (never a raw byte index: `&s[..200]` panics mid-UTF-8) so an
    // unbounded or adversarial AGE response can't blow up the log body.
    let preview = |s: &str| -> String {
        if s.len() <= 200 {
            s.to_string()
        } else {
            let end = s.char_indices().nth(200).map_or(s.len(), |(i, _)| i);
            format!("{}…<{}b truncated>", &s[..end], s.len() - end)
        }
    };
    let json_payload = raw
        .replace("::vertex", "")
        .replace("::edge", "")
        .replace("::path", "");
    let parsed: serde_json::Value =
        serde_json::from_str(&json_payload).map_err(|e| StoreError::IntegrityFailed {
            detail: format!("non-JSON AGE {what} payload: {}: {e}", preview(raw)),
        })?;
    match parsed {
        serde_json::Value::Array(items) => Ok(items),
        _ => Err(StoreError::IntegrityFailed {
            detail: format!("AGE {what} is not an array: {}", preview(raw)),
        }),
    }
}

/// #2511 — pull `properties.id` out of each vertex of a decoded
/// `nodes(p)` payload, in traversal order.
pub(super) fn age_vertex_ids(entities: &[serde_json::Value]) -> Vec<String> {
    entities
        .iter()
        .filter_map(|v| {
            v.get(field_names::PROPERTIES)
                .and_then(|p| p.get("id"))
                .and_then(|i| i.as_str())
                .map(String::from)
        })
        .collect()
}

/// #2511 — Rust-side twin of the #1689 per-edge temporal-validity guard
/// that AGE's parser cannot express (`ALL(e IN relationships(p) WHERE
/// e.valid_until IS NULL OR e.valid_until > $now)`).
///
/// `true` when EVERY edge on the path is currently valid. An edge with no
/// `valid_until` property was never invalidated and stays visible (the
/// `IS NULL` arm is load-bearing: relations like `supersedes`, and any
/// never-retracted `related_to`, carry no such property — without it the
/// filter would silently drop uninvalidated paths). A non-null
/// `valid_until` at or before `now` hides the path, mirroring the
/// relational `valid_until IS NULL OR valid_until > NOW()`.
///
/// The comparison is a lexicographic string compare against an RFC3339
/// `+00:00` stamp, which orders chronologically because the invalidate
/// write path (`kg_invalidate_cypher`) and the projection
/// (`project_link_into_age`, #2377) both store `valid_until` through the one
/// stamp SSOT [`age_stamp`] (#10049), byte-for-byte.
///
/// Fail-CLOSED on a malformed stamp: a `valid_until` that is present but
/// not a string is treated as INVALIDATING the path. A derived-graph read
/// must never widen visibility on unparseable data.
pub(super) fn age_path_edges_all_current(edges: &[serde_json::Value], now_stamp: &str) -> bool {
    edges.iter().all(|e| {
        match e
            .get(field_names::PROPERTIES)
            .and_then(|p| p.get(field_names::VALID_UNTIL))
        {
            None | Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::String(vu)) => vu.as_str() > now_stamp,
            Some(_) => false,
        }
    })
}

/// v0.7.0.1 G2 — sqlx-bindable wrapper for AGE's `agtype` parameter
/// type. **The ONLY supported way this adapter passes a params dict to
/// `cypher()`** (#2511).
///
/// The cypher() set-returning function's third argument is a `cstring`
/// at the catalog level but AGE's `convert_cypher_to_subquery` analyzer
/// rejects ANY non-`Param` node there: literals (`'…'::agtype`), casts
/// over a `text`-declared param (`$1::agtype`), and scalar subqueries
/// all fail with `third argument of cypher function must be a
/// parameter`. Verified live on AGE **1.6.0** (the CI-certified image)
/// and **1.7.0** (the SSOT-pinned version) — a `PREPARE q(agtype) …
/// cypher(…, $1)` round-trip is accepted, while both
/// `'{…}'::agtype` and `PREPARE q(text) … cypher(…, $1::agtype)` are
/// rejected at parse analysis.
///
/// The parameter must therefore reach parse analysis as a BARE,
/// `agtype`-TYPED `Param`. This wrapper declares its sqlx type as
/// `ag_catalog.agtype` by name, so sqlx resolves the real type OID and
/// sends it in the `Parse` message — the wire equivalent of
/// `PREPARE q(agtype)` — and the call sites write a bare `$1` with no
/// SQL-side cast. (`resolve_type_id` runs before `Parse` for the
/// UNNAMED statement too, so `.persistent(false)` is safe.)
///
/// #2511 postmortem: a former `age_params_literal` helper inlined the
/// dict as `'{…}'::agtype` at the four AGE READ sites on the strength of
/// a v0.7.0 comment that mis-attributed the rejection to the CAST rather
/// than to the parameter's declared type. Every AGE-routed `kg_query` /
/// `kg_timeline` / `lineage` / `kg_invalidate` therefore failed at parse
/// analysis and was silently re-served by the relational CTE while
/// `Capabilities.kg_backend` still reported `Age`. The helper is deleted
/// rather than deprecated so the rejected shape cannot be reintroduced;
/// `tests/age_cypher_param_binding_2511.rs` pins that mechanically.
///
/// The on-wire text format for `agtype` is the same JSON shape AGE
/// accepts inline (e.g. `{"start_id":"…"}`) — build it with
/// [`age_params_jsonb`].
pub(super) struct Agtype(pub(super) String);

impl sqlx::Type<sqlx::Postgres> for Agtype {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        sqlx::postgres::PgTypeInfo::with_name("agtype")
    }
    fn compatible(_ty: &sqlx::postgres::PgTypeInfo) -> bool {
        true
    }
}

impl<'q> sqlx::Encode<'q, sqlx::Postgres> for Agtype {
    fn encode_by_ref(
        &self,
        buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        // sqlx 0.8 sends every parameter in PostgreSQL's binary
        // (`Bind`) format. AGE's `agtype_recv` (binary input) expects:
        //
        //   ┌────────────┬─────────────────────────────────┐
        //   │ version u8 │ JSON-text payload (no NUL term) │
        //   └────────────┴─────────────────────────────────┘
        //
        // where `version == 1`. Sending just the JSON bytes makes AGE
        // interpret the first byte (`{` == 0x7B == 123) as a version
        // number and fail with `unsupported agtype version number 123`
        // — see `src/backend/utils/adt/agtype.c::agtype_recv` in the
        // PG16/v1.5.0 AGE branch.
        buf.push(1);
        buf.extend_from_slice(self.0.as_bytes());
        Ok(sqlx::encode::IsNull::No)
    }
}

impl<'r> sqlx::Decode<'r, sqlx::Postgres> for Agtype {
    fn decode(value: sqlx::postgres::PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        // Mirror of the encoder: AGE ships agtype values back as
        // version byte (0x01) followed by the JSON-compatible text
        // payload in binary mode, or just the text in text mode.
        match value.format() {
            sqlx::postgres::PgValueFormat::Binary => {
                let bytes = value.as_bytes()?;
                if bytes.is_empty() {
                    return Err("empty agtype payload".into());
                }
                let version = bytes[0];
                if version != 1 {
                    return Err(format!("unsupported agtype version: {version}").into());
                }
                let text = std::str::from_utf8(&bytes[1..])?.to_string();
                Ok(Agtype(text))
            }
            sqlx::postgres::PgValueFormat::Text => {
                let text = value.as_str()?.to_string();
                Ok(Agtype(text))
            }
        }
    }
}

/// v0.7.0.1 G2 — render an AGE params dict as a JSON string compatible
/// with agtype's text input format. Pair-driven so callers don't drag
/// `serde_json::Value` into the call site.
pub(super) fn age_params_jsonb(pairs: &[(&str, &str)]) -> String {
    let mut map = serde_json::Map::with_capacity(pairs.len());
    for (k, v) in pairs {
        map.insert(
            (*k).to_string(),
            serde_json::Value::String((*v).to_string()),
        );
    }
    serde_json::Value::Object(map).to_string()
}

/// #2511 — read one `agtype` cell as its raw text payload.
///
/// sqlx has no first-class `agtype` decoder, and `try_get::<String, _>`
/// is NOT a substitute: sqlx sends every parameter and receives every
/// result in PostgreSQL's BINARY format, and AGE's binary wire form is a
/// `version` byte (`0x01`) followed by the text payload. A `String`
/// decode therefore either fails the type check outright or yields a
/// leading `0x01` byte glued to the value.
///
/// That bug sat latent from v0.7.0 until #2511: the AGE read branches
/// were rejected at parse analysis, so `rows` was always empty and the
/// decode loops never ran. Fixing the statements made the decode
/// reachable for the first time. Route every agtype cell through the
/// [`Agtype`] wrapper, which strips the version byte in binary mode and
/// passes text mode through unchanged.
///
/// Returns the payload verbatim (AGE's own quoting intact) so callers can
/// apply [`strip_agtype_quotes`] or [`agtype_optional_string`] exactly as
/// the shape requires.
///
/// # An ABSENT property is SQL NULL, not the agtype text `null`
///
/// Verified live on AGE 1.7.0: projecting a property a node/edge does not
/// carry (`RETURN n.missing AS x`) yields a **SQL NULL** `agtype` cell
/// (`x IS NULL` → true), NOT an agtype scalar spelling `null`. So this
/// reader is `Option`-returning and every caller must state which it
/// wants. `try_get::<Agtype, _>` (or the pre-#2511
/// `try_get::<String, _>`) on such a cell raises sqlx's `UnexpectedNull`,
/// which [`to_store_err`] maps to `BackendUnavailable` — i.e.
/// [`is_age_runtime_failure`] treats a perfectly normal absent property as
/// an AGE OUTAGE and silently re-serves the request from the CTE.
///
/// That is exactly how #2511's follow-up regression happened:
/// `kg_invalidate_cypher` reads `prior` = `r.valid_until`, which is ABSENT
/// on every never-yet-invalidated edge, so the read errored, the whole
/// cypher invalidation fell back to `kg_invalidate_cte`, and only the
/// RELATIONAL mirror got `valid_until` — leaving the AGE edge permanently
/// un-invalidated while `kg_query`'s current view (correctly) kept
/// returning it. The bug pre-dates #2511 but was unreachable while the
/// statements were rejected at parse analysis.
pub(super) fn age_cell_text_opt(
    row: &sqlx::postgres::PgRow,
    col: &str,
    what: &str,
) -> StoreResult<Option<String>> {
    use sqlx::Row as _;
    let raw: Option<Agtype> = row
        .try_get::<Option<Agtype>, _>(col)
        .map_err(|e| to_store_err(what, e))?;
    Ok(raw.map(|a| a.0))
}

/// #2511 — [`age_cell_text_opt`] for a cell the projection contract says is
/// ALWAYS present (a matched node's `id`, a path's `nodes(p)`/
/// `relationships(p)`).
///
/// A NULL here is a genuine projection-integrity violation, so it raises
/// `IntegrityFailed` — which is deliberately NOT an
/// [`is_age_runtime_failure`], so it propagates to the caller instead of
/// being laundered into another silent CTE fallback. Fail loudly on
/// corrupt derived state; never serve a wrong answer quietly.
pub(super) fn age_cell_text_required(
    row: &sqlx::postgres::PgRow,
    col: &str,
    what: &str,
) -> StoreResult<String> {
    age_cell_text_opt(row, col, what)?.ok_or_else(|| StoreError::IntegrityFailed {
        detail: format!("AGE returned NULL for the required column {col:?} ({what})"),
    })
}

/// from sqlx; the AGE branch needs this helper to mirror the same
/// shape so the upper-layer handler stays backend-blind.
pub(super) fn agtype_optional_string(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    Some(strip_agtype_quotes(trimmed).to_string())
}

/// Strip the surrounding double-quotes that AGE wraps around its
/// agtype string scalars when they get cast to text.
///
/// AGE returns scalar values as text in the form `"value"` (note the
/// embedded quotes). Calling `.trim_matches('"')` is enough to recover
/// the original UTF-8 — agtype escaping for embedded quotes uses `\"`,
/// and the v0.7 KG corpus does not write ids containing literal quote
/// characters. If that contract changes we'll replace this with a
/// dedicated agtype parser; keeping it minimal avoids pulling another
/// crate just to peel a string.
pub(super) fn strip_agtype_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

/// #10049 — the one AGE edge stamp SSOT: the microsecond-truncated
/// `to_rfc3339()` text (`...+00:00`) every AGE writer stores in an edge's
/// `valid_from` / `valid_until` property and binds as the current-view `$now`.
/// PostgreSQL `timestamptz` keeps microseconds, so a stamp re-rendered from
/// the relational row (outbox drain, native restore) is byte-identical to the
/// one the live writer stored.
pub(crate) fn age_stamp(t: DateTime<Utc>) -> String {
    truncate_to_microseconds(t).to_rfc3339()
}
