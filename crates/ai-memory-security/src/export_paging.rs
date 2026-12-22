// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3288 — the bounded, keyset-paged admin export.
//!
//! # The defect
//!
//! `GET /api/v1/export` read the WHOLE exportable corpus into one
//! `Vec<Memory>` (postgres walked keyset pages but pushed every page into the
//! same vector; sqlite ran one unbounded `SELECT`) and serialised it as ONE
//! JSON body, together with the WHOLE link table. On a multi-million-row
//! tenant that is an out-of-memory kill of the daemon, and for a postgres
//! deployment this route is the only backup path. Rows the decrypt projection
//! skipped were reported to the log only, so a partial body looked complete.
//!
//! # The contract (5-agent vote, `4d3ea1c5` protocol — see #3288)
//!
//! * **Paged mode** — `?limit=N` and/or `?cursor=<opaque>`. One request reads
//!   at most `N <= max_page_size` memory rows plus the graph edges that page
//!   OWNS (below), and returns `next_cursor` (`null` on the last page).
//! * **Legacy mode** — no paging parameter. The historical full body, but
//!   only while the corpus fits the page ceiling; past it the request is
//!   REFUSED with a typed `413` ([`crate::errors::error_codes::EXPORT_PAGING_REQUIRED`]).
//!   It never returns a partial body under the legacy shape, because a
//!   client that predates paging would store it as a complete backup.
//! * **Honesty** — every body carries the #2490 withheld ledger for the rows
//!   it covers, the count of rows the decrypt projection could not open
//!   (`undecryptable`), and `partial`. A paging client sums the per-page
//!   counts; the cursor carries position only, never accounting state.
//!
//! # Edge ownership
//!
//! Pages partition the key space `(created_at, id)` into consecutive ranges
//! `(lower, upper]`; the final page's range is open-ended. An edge is owned
//! by the page holding its LATER-keyed exported endpoint, so when a client
//! imports the pages in order every emitted edge's endpoints already exist.
//! The edge is emitted only when BOTH endpoints are carried by the export
//! (they pass the export filters, the decrypt projection and the
//! forbidden-class screen); otherwise it is counted in
//! `dangling_links_withheld` exactly once, on the page that owns it. Nothing
//! is buffered across requests. [`plan_edge`] is the pure decision.
//!
//! # Why the cursor is not signed
//!
//! The cursor is opaque (versioned JSON, base64url) and strictly validated,
//! but not MAC'd: every page re-runs the admin gate, and the only party that
//! can present a cursor is an admin already entitled to the whole corpus. A
//! forged cursor can make that admin skip rows of their own backup, nothing
//! more. The expiry cutoff `as_of` is pinned in the cursor so every page of
//! one walk applies the same retention boundary.

use std::collections::HashSet;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::models::{Memory, MemoryLink};

/// Wire version of the cursor. A cursor minted by another version is refused
/// with a 400 rather than silently re-interpreted.
pub const CURSOR_VERSION: u8 = 1;

/// Upper bound on the encoded cursor. The payload is two short keys and a
/// timestamp; anything longer is not a cursor this server minted.
pub const MAX_CURSOR_BYTES: usize = 1024;

/// Upper bound on each key component inside a decoded cursor.
const MAX_CURSOR_KEY_BYTES: usize = 256;

/// Tolerated clock skew for a cursor's pinned `as_of`. A cutoff further in the
/// future than this was not minted by this server's clock.
const MAX_AS_OF_SKEW_SECS: i64 = 300;

/// Position of a row in the export walk: the `(created_at, id)` keyset tuple,
/// with `created_at` in the backend's own ordering domain (sqlite: the stored
/// TEXT; postgres: the `timestamptz` rendered to RFC 3339 microseconds, which
/// round-trips exactly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportKey {
    /// Backend-native `created_at` of the row.
    pub created_at: String,
    /// The row id (the unique tiebreak, compared byte-wise on both backends).
    pub id: String,
}

/// Resume point of a paged export: walk rows strictly after `after`, applying
/// the expiry cutoff `as_of` pinned when the walk started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportCursor {
    /// Last row key the previous page covered.
    pub after: ExportKey,
    /// Expiry cutoff of the whole walk.
    pub as_of: DateTime<Utc>,
    /// #3427 — the namespace scope the walk was started with (`None` = the
    /// whole corpus). Pinned in the cursor so a page can never be served
    /// under a different scope than the one the operator asked for.
    pub namespace: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorWire {
    v: u8,
    c: String,
    i: String,
    a: String,
    /// #3427 — namespace scope; absent on an unscoped walk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    n: Option<String>,
}

/// Why a presented cursor was refused (rendered into a 400 body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportCursorError(pub String);

impl std::fmt::Display for ExportCursorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn key_component_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_CURSOR_KEY_BYTES && !s.chars().any(char::is_control)
}

impl ExportCursor {
    /// Encode as the opaque wire token.
    ///
    /// # Errors
    ///
    /// Only if JSON serialisation of the three strings fails, which it does
    /// not for valid UTF-8; the error is propagated rather than unwrapped.
    pub fn encode(&self) -> Result<String, ExportCursorError> {
        let wire = CursorWire {
            v: CURSOR_VERSION,
            c: self.after.created_at.clone(),
            i: self.after.id.clone(),
            a: self
                .as_of
                .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            n: self.namespace.clone(),
        };
        let bytes = serde_json::to_vec(&wire)
            .map_err(|e| ExportCursorError(format!("cursor encode failed: {e}")))?;
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Decode and validate a wire token.
    ///
    /// # Errors
    ///
    /// Refuses anything this server could not have minted: oversize, not
    /// base64url, not the versioned JSON shape, an unknown version, empty or
    /// oversize or control-character key components, an unparseable cutoff,
    /// or a cutoff in the future beyond the skew allowance.
    pub fn decode(raw: &str, now: DateTime<Utc>) -> Result<Self, ExportCursorError> {
        if raw.is_empty() || raw.len() > MAX_CURSOR_BYTES {
            return Err(ExportCursorError(format!(
                "cursor must be 1..={MAX_CURSOR_BYTES} bytes"
            )));
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(raw.as_bytes())
            .map_err(|_| ExportCursorError("cursor is not a valid export cursor".into()))?;
        let wire: CursorWire = serde_json::from_slice(&bytes)
            .map_err(|_| ExportCursorError("cursor is not a valid export cursor".into()))?;
        if wire.v != CURSOR_VERSION {
            return Err(ExportCursorError(format!(
                "cursor version {} is not supported (expected {CURSOR_VERSION})",
                wire.v
            )));
        }
        if !key_component_ok(&wire.c) || !key_component_ok(&wire.i) {
            return Err(ExportCursorError("cursor key is malformed".into()));
        }
        let as_of = DateTime::parse_from_rfc3339(&wire.a)
            .map_err(|_| ExportCursorError("cursor cutoff is malformed".into()))?
            .with_timezone(&Utc);
        if as_of > now + chrono::Duration::seconds(MAX_AS_OF_SKEW_SECS) {
            return Err(ExportCursorError("cursor cutoff is in the future".into()));
        }
        if let Some(ns) = &wire.n
            && crate::validate::validate_namespace(ns).is_err()
        {
            return Err(ExportCursorError(
                "cursor namespace scope is malformed".into(),
            ));
        }
        Ok(Self {
            after: ExportKey {
                created_at: wire.c,
                id: wire.i,
            },
            as_of,
            namespace: wire.n,
        })
    }
}

/// How a request is served, resolved from its query parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportMode {
    /// No paging parameter: the historical full body, refused past `ceiling`.
    Legacy {
        /// Maximum rows the legacy body may carry.
        ceiling: usize,
        /// Expiry cutoff for this one-shot read.
        as_of: DateTime<Utc>,
    },
    /// One page of a keyset walk.
    Paged {
        /// Resume point (`None` = first page).
        cursor: Option<ExportCursor>,
        /// Rows per page.
        limit: usize,
        /// Expiry cutoff: the cursor's pinned one, or `now` on the first page.
        as_of: DateTime<Utc>,
    },
}

/// Why a request's paging parameters were refused (rendered into a 400).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportModeError {
    /// `limit` outside `1..=max_page_size`.
    LimitOutOfRange {
        /// The page ceiling in force.
        max: usize,
    },
    /// The cursor failed [`ExportCursor::decode`].
    Cursor(ExportCursorError),
}

/// Resolve the serving mode. `max_page_size` is the operator's page ceiling
/// (`AI_MEMORY_MAX_PAGE_SIZE`), which bounds both a page and the legacy body.
///
/// # Errors
///
/// [`ExportModeError`] for an out-of-range `limit` or an invalid cursor.
/// A limit above the ceiling is refused rather than clamped: the caller
/// learns the real ceiling instead of silently receiving a smaller page.
pub fn resolve_mode(
    limit: Option<usize>,
    cursor: Option<&str>,
    max_page_size: usize,
    now: DateTime<Utc>,
    namespace: Option<&str>,
) -> Result<ExportMode, ExportModeError> {
    let max = max_page_size.max(1);
    if limit.is_none() && cursor.is_none() {
        return Ok(ExportMode::Legacy {
            ceiling: max,
            as_of: now,
        });
    }
    let limit = match limit {
        None => max,
        Some(n) if (1..=max).contains(&n) => n,
        Some(_) => return Err(ExportModeError::LimitOutOfRange { max }),
    };
    let cursor = cursor
        .map(|raw| ExportCursor::decode(raw, now))
        .transpose()
        .map_err(ExportModeError::Cursor)?;
    // #3427 — a cursor minted under one namespace scope cannot continue a
    // walk under another: the operator would receive rows outside the scope
    // they asked for, with a 200. Refused, never widened or narrowed.
    if let Some(c) = &cursor
        && c.namespace.as_deref() != namespace
    {
        return Err(ExportModeError::Cursor(ExportCursorError(
            "cursor was minted under a different namespace scope; restart the walk with the \
             scope you want (or continue it with the scope it was started with)"
                .into(),
        )));
    }
    let as_of = cursor.as_ref().map_or(now, |c| c.as_of);
    Ok(ExportMode::Paged {
        cursor,
        limit,
        as_of,
    })
}

/// The key range one page covers: `(lower, upper]`. `upper == None` means the
/// range is open-ended (this is the last page).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportPageRange {
    /// Exclusive lower bound (`None` = start of the corpus).
    pub lower: Option<ExportKey>,
    /// Inclusive upper bound (`None` = end of the corpus).
    pub upper: Option<ExportKey>,
}

/// Rows inside a page's range that the export's SQL filters excluded
/// (reported, see [`crate::export_scope::ExportWithholdLedger`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExportExcludedCounts {
    /// `lifecycle_state = quarantined` rows.
    pub quarantined: usize,
    /// `lifecycle_state = tombstoned` rows.
    pub tombstoned: usize,
    /// Rows past their `expires_at` at the walk's cutoff.
    pub expired: usize,
}

/// What a page's link read needs to know about the page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportPageScope {
    /// The page's key range.
    pub range: ExportPageRange,
    /// Expiry cutoff of the walk.
    pub as_of: DateTime<Utc>,
    /// #3427 — the namespace scope (`None` = whole corpus). A counterpart
    /// outside the scope is not carried by the export, so its edge is
    /// withheld like any other dangling edge.
    pub namespace: Option<String>,
    /// Ids of EVERY row the page query returned, including rows the decrypt
    /// projection then skipped.
    pub raw_ids: Vec<String>,
}

/// One page of memories, before the export confidentiality screen.
#[derive(Debug, Clone, Default)]
pub struct ExportMemoriesPage {
    /// Projected rows, in walk order.
    pub memories: Vec<Memory>,
    /// Rows returned by the query but skipped by the decrypt projection.
    pub undecryptable: usize,
    /// Rows in the range the SQL filters excluded.
    pub excluded: ExportExcludedCounts,
    /// Range, cutoff and raw ids, for [`plan_edge`] and the link read.
    pub scope: ExportPageScope,
    /// Resume point for the next page (`None` = walk complete).
    pub next_cursor: Option<ExportCursor>,
}

impl ExportMemoriesPage {
    /// Rows the page query returned (projected + undecryptable).
    #[must_use]
    pub fn raw_rows(&self) -> usize {
        self.scope.raw_ids.len()
    }
}

/// The edges one page owns, after the survival checks.
#[derive(Debug, Clone, Default)]
pub struct ExportLinksPage {
    /// Edges emitted with this page.
    pub links: Vec<MemoryLink>,
    /// Owned edges withheld because an endpoint is not carried by the export.
    pub dangling: usize,
}

/// Where an edge endpoint sits relative to the page being built. The first
/// flag is computed from [`ExportPageScope::raw_ids`]; the other three come
/// from the link query, evaluated with the same key order and the same
/// export filters as the page query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EndpointPos {
    /// The endpoint is one of the rows this page's query returned.
    pub in_page: bool,
    /// Its key is at or before the page's lower bound (an earlier page).
    pub before_page: bool,
    /// Its key is after the page's upper bound (a later page).
    pub after_page: bool,
    /// It passes the export's SQL filters at the walk's cutoff.
    pub exportable: bool,
}

/// The pure per-edge decision for one page. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgePlan {
    /// Neither endpoint is on this page: not this page's edge.
    NotIncident,
    /// A later page owns this edge.
    Defer,
    /// Owned here, and the counterpart is known not to be carried: withhold.
    Withhold,
    /// Owned here; emit iff the in-page endpoint(s) survived the screen.
    /// `counterpart` names an EARLIER-page endpoint whose survival must be
    /// re-established (re-read, projected, screened) first.
    Decide {
        /// In-page endpoint ids that must be in the screened survivor set.
        in_page: Vec<String>,
        /// Earlier-page endpoint to re-check, if any.
        counterpart: Option<String>,
    },
}

/// Decide what this page does with one incident edge.
#[must_use]
pub fn plan_edge(link: &MemoryLink, source: EndpointPos, target: EndpointPos) -> EdgePlan {
    match (source.in_page, target.in_page) {
        (false, false) => EdgePlan::NotIncident,
        (true, true) => {
            let mut in_page = vec![link.source_id.clone()];
            if link.target_id != link.source_id {
                in_page.push(link.target_id.clone());
            }
            EdgePlan::Decide {
                in_page,
                counterpart: None,
            }
        }
        (true, false) => plan_one_sided(&link.source_id, &link.target_id, target),
        (false, true) => plan_one_sided(&link.target_id, &link.source_id, source),
    }
}

fn plan_one_sided(in_page_id: &str, other_id: &str, other: EndpointPos) -> EdgePlan {
    if other.after_page && other.exportable {
        // The counterpart will be returned by a later page, which then sees
        // this endpoint as an earlier-page counterpart and owns the edge.
        return EdgePlan::Defer;
    }
    if !other.exportable {
        // Never carried by this walk (filtered out, in or beyond this range):
        // no later page will see the edge, so this page owns and withholds it.
        return EdgePlan::Withhold;
    }
    // Exportable and not after this page and not in it: an earlier page
    // carried it, unless the projection or screen dropped it there.
    EdgePlan::Decide {
        in_page: vec![in_page_id.to_string()],
        counterpart: Some(other_id.to_string()),
    }
}

/// Finish a page's edges: emit the planned edges whose endpoints all survived
/// and count the rest as withheld. `survivors` is the screened in-page set;
/// `counterpart_survivors` the earlier-page endpoints that re-checked alive.
#[must_use]
pub fn finalize_edges(
    planned: Vec<(MemoryLink, EdgePlan)>,
    survivors: &HashSet<String>,
    counterpart_survivors: &HashSet<String>,
) -> ExportLinksPage {
    let mut out = ExportLinksPage::default();
    for (link, plan) in planned {
        match plan {
            EdgePlan::NotIncident | EdgePlan::Defer => {}
            EdgePlan::Withhold => out.dangling += 1,
            EdgePlan::Decide {
                in_page,
                counterpart,
            } => {
                let alive = in_page.iter().all(|id| survivors.contains(id))
                    && counterpart
                        .as_ref()
                        .is_none_or(|id| counterpart_survivors.contains(id));
                if alive {
                    out.links.push(link);
                } else {
                    out.dangling += 1;
                }
            }
        }
    }
    out
}

/// Earlier-page endpoints a set of plans needs re-checked, de-duplicated.
#[must_use]
pub fn counterparts_to_recheck(planned: &[(MemoryLink, EdgePlan)]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, plan) in planned {
        if let EdgePlan::Decide {
            counterpart: Some(id),
            ..
        } = plan
            && seen.insert(id.clone())
        {
            out.push(id.clone());
        }
    }
    out
}

/// Whether a re-read earlier-page endpoint is still carried by the export:
/// the projection produced it (`Some`) and the forbidden-class screen keeps
/// it. The same screen the handler applies to in-page rows.
#[must_use]
pub fn counterpart_survives(projected: Option<&Memory>) -> bool {
    projected.is_some_and(|m| crate::export_taxonomy::classify_memory(m).is_none())
}

/// Build the page range and the next cursor from the rows a page query
/// returned. `fetched` is the number of rows returned; `limit` what was asked
/// for. A short page is the last page: its range is open-ended and there is
/// no next cursor.
#[must_use]
pub fn close_page(
    lower: Option<ExportKey>,
    last: Option<ExportKey>,
    fetched: usize,
    limit: usize,
    as_of: DateTime<Utc>,
    namespace: Option<&str>,
) -> (ExportPageRange, Option<ExportCursor>) {
    match last {
        Some(last) if fetched >= limit => (
            ExportPageRange {
                lower,
                upper: Some(last.clone()),
            },
            Some(ExportCursor {
                after: last,
                as_of,
                namespace: namespace.map(str::to_owned),
            }),
        ),
        _ => (ExportPageRange { lower, upper: None }, None),
    }
}

#[cfg(test)]
#[path = "export_paging_tests.rs"]
mod tests;
