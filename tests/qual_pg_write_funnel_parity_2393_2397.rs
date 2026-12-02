// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #2393 (N12) + #2397 (N17) — BACKEND-BLIND mechanical pins for the
//! postgres write-funnel column/unprojection parity fixes.
//!
//! ## Why a source-inspection test
//!
//! Both defects are invisible without a live postgres: #2393 is a missing
//! column in a `sqlx::query` SQL string plus its `.bind(...)` in the chain,
//! and #2397 is a missing call inside a transaction that only an
//! AGE-enabled postgres can observe. The functional regressions live in
//! `tests/store_parity_gaps.rs` behind `#[ignore]` +
//! `AI_MEMORY_TEST_POSTGRES_URL` / `AI_MEMORY_TEST_AGE_URL`, so on a host
//! (or a contributor laptop) with no database they never run and the fix is
//! effectively uncovered.
//!
//! This file closes that gap the way the `qual_*` family already does for
//! module size and legacy error types: it reads `src/store/postgres.rs` off
//! disk, extracts each target function's source span by indentation-matched
//! brace scanning, and asserts the fix tokens are present in the RIGHT
//! function. It runs under a plain `cargo test` with zero infrastructure.
//!
//! ## What it does NOT prove (honest scope)
//!
//! A source-token assertion proves the column name and the bind call are
//! present in the function body. It does NOT prove the `$N` positional
//! placeholder lines up with that specific `.bind()` in execution order — a
//! misordered bind still passes here and only a live postgres catches it.
//! This pin is therefore NECESSARY BUT NOT SUFFICIENT, and is explicitly
//! additive to (never a replacement for) the `#[ignore]`d live-PG / AGE
//! functional tests. Degrade, never corrupt: a mechanical pin that catches
//! the whole-column-omission class on every run beats a functional test that
//! catches everything but runs almost never.

#![allow(clippy::missing_panics_doc)]

// #4023: ONE shared loader reads `postgres.rs` AND every child module under
// `src/store/postgres/` (fail closed on an empty / short file set).
#[path = "common/pathpin.rs"]
mod pathpin;

#[path = "common/pg_sources.rs"]
mod pg_sources;

// #9367: the ONE resolver of what is test-only (#4198/#4200), never copied.
#[path = "common/cfg_test_modules.rs"]
mod cfg_test_modules;

/// The postgres SAL adapter root, relative to `CARGO_MANIFEST_DIR`. The
/// scanned source is the root PLUS every child module (see `pg_sources`).
const PG_ADAPTER_PATH: &str = pg_sources::PG_ROOT_REL;

/// The v79/#1945 denormalised epistemic-typing column (spec §4).
const KIND_PROVENANCE_COLUMN: &str = "kind_provenance";

/// The single SSOT helper every write funnel must route the bind through —
/// it validates the closed vocab (`declared`/`channel_derived`/`regex`/`llm`)
/// and returns `None` for unstamped/off-vocab metadata, so the column stays
/// honestly NULL rather than carrying an unvalidated caller string.
const KIND_PROVENANCE_BIND: &str = "extract_kind_provenance(";

/// The #1783 AGE `DETACH DELETE` helper every postgres hard-delete path must
/// call so the `memory_graph` projection never serves a deleted memory.
const AGE_UNPROJECT_CALL: &str = "unproject_memory_from_age(";

/// Every postgres funnel that INSERTs a `memories` row and MUST persist
/// `kind_provenance`, because its sqlite twin does. Sweeping the whole set
/// (not just the funnels issue #2393 named) is the FBL-22/FBL-12 lesson:
/// a parity fix that closes five of eight arms has not closed the class.
///
/// Deliberately ABSENT — `consolidate`: the sqlite twin
/// (`storage::consolidate`) does not bind it either, and NEITHER backend
/// binds `memory_kind` on that funnel (the consolidated row takes the SQL
/// column DEFAULT `'observation'`). Nobody assigned the kind, so there is no
/// provenance to record and NULL is the honest value. Binding on postgres
/// alone would MANUFACTURE a divergence where the backends currently agree —
/// the exact failure mode this campaign exists to prevent. Tracked
/// separately; see the PR body for the 2x3 adversarial vote (4 of 6 for
/// leave-symmetric, 0 of 6 for postgres-only).
const KIND_PROVENANCE_FUNNELS: &[&str] = &[
    // Already correct before #2393 — pinned so they cannot regress.
    // #8890 — `store` delegates its in-tx INSERT to `pg_store_in_tx` (shared
    // with single-transaction vertical promote and `entity_register`); the
    // guard follows the INSERT to the function that owns it (same precedent
    // as `archive_restore_inner` #4447 and `store_with_embedding_inner` #2771).
    "pg_store_in_tx",
    "store_batch", // #2289
    // #4447 — `archive_restore` is now a thin delegator to the inherent
    // `archive_restore_inner` (moved verbatim to
    // `postgres/federation_by_id_4447.rs` to gain the in-transaction peer-scope
    // re-check). The guard follows the INSERT..SELECT to the function that owns
    // it, the same move as `store_with_embedding_inner` above (#2771).
    "archive_restore_inner", // #2333 / FBL-03
    // Fixed by #2393 — the three funnels the issue named…
    // #2771 — `store_with_embedding` was refactored into a thin delegator to the
    // shared inherent `store_with_embedding_inner`, which now holds the INSERT +
    // every column bind. BOTH create funnels (`store_with_embedding` merge +
    // `store_with_embedding_no_overwrite` fail-closed) delegate to it, so the
    // provenance-bind guard follows the INSERT to `_inner` — strictly stronger,
    // since it now also covers the no-overwrite arm's bind.
    "store_with_embedding_inner",
    "capture_turn_idempotent",
    "recover_turn_idempotent",
    // …and the three the completeness sweep found that it did not.
    "update_with_archive_on_supersede",
    "reflect_with_hooks",
    "apply_remote_memory",
];

/// Funnels that persist `kind_provenance` through an `INSERT ... SELECT` over
/// the archive table rather than a Rust-side bind (they still must name the
/// column). One list for the named-funnel pin AND the child-module sweep.
const INSERT_SELECT_CARRIERS: &[&str] = &["archive_restore", "archive_restore_inner"];

/// Every postgres funnel that hard-DELETEs a live `memories` row and MUST
/// therefore unproject it from the AGE `memory_graph` projection.
/// `update_with_archive_on_supersede` is the #2397 net-new arm; the rest
/// were already correct (`archive_by_ids` by #2315) and are pinned here so
/// the class stays closed.
const AGE_UNPROJECT_FUNNELS: &[&str] = &[
    "delete",
    // #4447 — `apply_remote_deletion` is a thin delegator to
    // `apply_remote_deletion_inner` (moved to `postgres/federation_by_id_4447.rs`);
    // the guard follows the DELETE to the function that owns it.
    "apply_remote_deletion_inner",
    "forget",
    // #4045/#4046/#4047 — `consolidate` was refactored into a thin delegator to
    // `consolidate_with_expected_versions`, which now holds the hard-DELETE of
    // the source rows and their AGE unprojection. The guard follows the DELETE
    // to the function that owns it (same move as `store_with_embedding_inner`
    // above for #2771); the wrapper deletes nothing itself.
    "consolidate_with_expected_versions",
    "run_gc",
    "size_gc",
    // #4447 — `archive_by_ids` delegates to `archive_by_ids_inner` (moved).
    "archive_by_ids_inner",
    "update_with_archive_on_supersede", // #2397 (N17)
];

fn adapter_source() -> String {
    // Every adapter file (root first, then each child module), CRLF
    // normalised to LF at the single ingest point inside the shared loader,
    // so no downstream consumer in this file has to reason about line endings.
    // `fn_span` below is independently CRLF-correct. Taking the FIRST match
    // keeps `postgres.rs` ahead of any child.
    pg_sources::pg_adapter_concat()
}

/// Extract the source span of the FIRST production `impl`-level function
/// named `name` in `src`.
///
/// Functions in this file live inside `impl` blocks, so their signature
/// starts at exactly four spaces of indentation and the body terminator is a
/// line that is exactly `    }`. Taking the FIRST match keeps us on the
/// production definition — the `#[cfg(test)]` module lives at the bottom of
/// the file and its same-named test fns can never shadow it.
///
/// Returns `None` when no such function exists, so a rename surfaces as an
/// explicit "function not found" failure rather than a silently-vacuous pass.
/// Line terminators are NEVER reconstructed by arithmetic here. The original
/// implementation summed `line.len() + 1` to rebuild byte offsets, which
/// assumes a ONE-byte terminator; `str::lines()` strips `\r\n` as well as
/// `\n`, so on a CRLF checkout every line under-counted by one byte and the
/// error ACCUMULATED — by the time the scan reached a function late in this
/// 31k-line file the returned slice was thousands of bytes off and landed in
/// a DIFFERENT function, silently reporting the fix as missing. Offsets now
/// come from the real slice lengths via `split_inclusive('\n')`, which keeps
/// each terminator, so LF, CRLF, and a final line with no terminator are all
/// exact.
fn fn_span<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let sig_a = format!("    async fn {name}(");
    let sig_b = format!("    pub async fn {name}(");
    // #4447 — methods moved into child modules are `pub(super)` / `pub(crate)`.
    let sig_c = format!("    pub(super) async fn {name}(");
    let sig_d = format!("    pub(crate) async fn {name}(");

    // (byte_start, byte_end_past_terminator, content_without_terminator)
    let mut lines: Vec<(usize, usize, &str)> = Vec::new();
    let mut offset = 0usize;
    for raw in src.split_inclusive('\n') {
        let start = offset;
        offset += raw.len();
        let content = raw.strip_suffix('\n').unwrap_or(raw);
        let content = content.strip_suffix('\r').unwrap_or(content);
        lines.push((start, offset, content));
    }

    // Single-line-signature variants (e.g. `archive_restore`, `delete`).
    let start = lines.iter().position(|(_, _, l)| {
        l.starts_with(&sig_a)
            || l.starts_with(&sig_b)
            || l.starts_with(&sig_c)
            || l.starts_with(&sig_d)
    })?;
    let end = lines[start + 1..]
        .iter()
        .position(|(_, _, l)| *l == "    }")
        .map(|off| start + 1 + off)?;
    // Verbatim slice of the original source (line-join would drop the
    // original line endings).
    Some(&src[lines[start].0..lines[end].1])
}

/// The span extractor is the load-bearing part of both assertions below —
/// if it silently returned an empty or mis-bounded slice, every assertion
/// would pass vacuously. Prove it works before trusting it.
///
/// Probes an EARLY and a LATE function deliberately. The original version of
/// this guard probed only `store_with_embedding`, which sits early enough in
/// the file that the CRLF offset drift had not yet exceeded one span length —
/// so the slice still landed inside the right body and the guard passed while
/// four LATE funnels were being mis-read on Windows. A drift bug is
/// proportional to how far into the file the scan has walked, so the guard has
/// to assert at the far end of the file to be meaningful.
#[test]
fn span_extractor_is_load_bearing() {
    let src = adapter_source();

    // --- EARLY function -------------------------------------------------
    // #2771 — `store_with_embedding` is now a thin delegator; the INSERT + all
    // column binds moved to the inherent `store_with_embedding_inner` that both
    // create funnels share. Probe BOTH: the delegator (proves it still exists +
    // forwards, so the parity guards can't silently stop covering this funnel)
    // and `_inner` (proves it carries the INSERT the guards below scan). Keep
    // the exact-start anchoring — a `contains` cannot detect offset drift.
    let span = fn_span(&src, "store_with_embedding").expect("store_with_embedding must exist");
    assert!(
        span.starts_with("    async fn store_with_embedding(")
            || span.starts_with("    pub async fn store_with_embedding("),
        "span must begin EXACTLY at the target signature line, got: {:?}",
        &span[..span.len().min(80)]
    );
    assert!(
        span.contains("store_with_embedding_inner("),
        "the thin store_with_embedding must DELEGATE to store_with_embedding_inner \
         (#2771) — if the delegation vanishes the parity guards stop covering it"
    );
    assert!(
        !span.contains("async fn store_with_embedding_no_overwrite("),
        "span must NOT bleed into the sibling function"
    );

    let inner =
        fn_span(&src, "store_with_embedding_inner").expect("store_with_embedding_inner must exist");
    assert!(
        inner.starts_with("    async fn store_with_embedding_inner(")
            || inner.starts_with("    pub async fn store_with_embedding_inner("),
        "the inner span must begin EXACTLY at its own signature, got: {:?}",
        &inner[..inner.len().min(80)]
    );
    assert!(
        inner.contains("INSERT INTO memories"),
        "the store_with_embedding_inner span must contain the INSERT (#2771 moved \
         it here from the thin delegator)"
    );
    assert!(
        !inner.contains("async fn list_archived_pg("),
        "the inner span must NOT bleed into the following function"
    );

    // --- LATE function (the accumulated-drift detector) -----------------
    // `apply_remote_memory` is one of the funnels the CRLF drift actually
    // mis-read; it lives near the end of the adapter, so any offset error
    // that accumulates per line is maximal here.
    let late = fn_span(&src, "apply_remote_memory").expect("apply_remote_memory must exist");
    assert!(
        late.starts_with("    async fn apply_remote_memory(")
            || late.starts_with("    pub async fn apply_remote_memory("),
        "the LATE span must begin EXACTLY at its own signature — this is the \
         assertion that catches per-line offset drift (e.g. a CRLF checkout, \
         where the accumulated error is maximal this deep into the file) \
         before Windows CI does. Got: {:?}",
        &late[..late.len().min(80)]
    );
    assert!(
        late.contains("apply_remote_memory upsert"),
        "the LATE span must contain apply_remote_memory's own error label"
    );
    assert!(
        late.contains("redact_memory_for_receive"),
        "Wave-2 B4: apply_remote_memory must receive-redact (ReceiveAttestationLeaves), \
         not TrustedByName storage-screen"
    );
    assert!(
        !late.contains("let screened = screen_storage_memory"),
        "Wave-2 B4: apply_remote_memory must not call the TrustedByName \
         storage-screen helper (local store / store_batch keep that path)"
    );
    assert!(
        !late.contains("async fn merge_inbound("),
        "the LATE span must NOT bleed into the following function"
    );

    assert!(
        fn_span(&src, "a_function_that_does_not_exist_2393").is_none(),
        "a missing function must be reported, never silently skipped"
    );
}

/// Regression pin for the CRLF offset-drift bug that red-ded Windows CI while
/// Linux stayed green (`\n` is genuinely one byte there, so the faulty
/// `len() + 1` arithmetic was accidentally correct).
///
/// Constructs a synthetic adapter with `\r\n` terminators and asserts
/// `fn_span` still returns the CORRECT body. The two functions are ordered so
/// that a one-byte-per-line under-count would push the second span's start
/// backwards into the first function's body — the exact production symptom.
#[test]
fn fn_span_is_crlf_correct() {
    let lf = concat!(
        "impl PostgresStore {\n",
        "    async fn early_funnel(&self) -> Result<()> {\n",
        "        // padding line to build up offset drift\n",
        "        // padding line to build up offset drift\n",
        "        let marker = \"EARLY_ONLY_MARKER\";\n",
        "        Ok(())\n",
        "    }\n",
        "\n",
        "    async fn late_funnel(&self) -> Result<()> {\n",
        "        let marker = \"LATE_ONLY_MARKER\";\n",
        "        Ok(())\n",
        "    }\n",
        "}\n",
    );
    let crlf = lf.replace('\n', "\r\n");

    for (label, src) in [("LF", lf), ("CRLF", crlf.as_str())] {
        // `starts_with`, NOT `contains`. The accumulated drift over a fixture
        // this small is only a handful of bytes — far too little to reach a
        // neighbouring marker — so a `contains`-based assertion passes even
        // against the buggy arithmetic and pins NOTHING. (Verified: an earlier
        // draft of this very test did exactly that.) Anchoring the exact start
        // byte is what detects a one-byte-per-line error.
        let early = fn_span(src, "early_funnel")
            .unwrap_or_else(|| panic!("{label}: early_funnel span must be found"));
        assert!(
            early.starts_with("    async fn early_funnel("),
            "{label}: early span must begin EXACTLY at its own signature, got: {:?}",
            &early[..early.len().min(60)]
        );
        assert!(
            early.contains("EARLY_ONLY_MARKER"),
            "{label}: early span must contain its own body"
        );
        assert!(
            !early.contains("LATE_ONLY_MARKER"),
            "{label}: early span must not bleed into the later function"
        );

        let late = fn_span(src, "late_funnel")
            .unwrap_or_else(|| panic!("{label}: late_funnel span must be found"));
        assert!(
            late.starts_with("    async fn late_funnel("),
            "{label}: late span must begin EXACTLY at its OWN signature — under \
             the old `len() + 1` arithmetic this drifted backwards by one byte \
             per preceding line on CRLF. Got: {:?}",
            &late[..late.len().min(60)]
        );
        assert!(
            late.contains("LATE_ONLY_MARKER"),
            "{label}: late span must contain its own body"
        );
        assert!(
            !late.contains("EARLY_ONLY_MARKER"),
            "{label}: late span must NOT contain the earlier function's body"
        );
        // The span must also END exactly at its closing brace line.
        assert!(
            late.trim_end().ends_with("    }"),
            "{label}: late span must end at its own closing brace"
        );
    }
}

/// #2393 (N12) — every postgres funnel that persists a `memories` row must
/// bind `kind_provenance`, routed through the vocab-validating
/// `extract_kind_provenance` SSOT.
#[test]
fn pg_write_funnels_bind_kind_provenance_2393() {
    let src = adapter_source();
    let mut missing: Vec<String> = Vec::new();
    for name in KIND_PROVENANCE_FUNNELS {
        let Some(span) = fn_span(&src, name) else {
            missing.push(format!("  {name}: function not found in {PG_ADAPTER_PATH}"));
            continue;
        };
        if !span.contains(KIND_PROVENANCE_COLUMN) {
            missing.push(format!(
                "  {name}: SQL does not mention the `{KIND_PROVENANCE_COLUMN}` column"
            ));
        }
        // `archive_restore` carries the column through an INSERT ... SELECT
        // over `archived_memories` (with a metadata-carrier COALESCE fallback
        // for legacy pre-v87 archive rows), so it has no Rust-side bind.
        if !INSERT_SELECT_CARRIERS.contains(name) && !span.contains(KIND_PROVENANCE_BIND) {
            missing.push(format!(
                "  {name}: no `{KIND_PROVENANCE_BIND}` bind — a raw literal or a \
                 dropped column silently NULLs the v79/#1945 provenance on postgres"
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "#2393 (N12): postgres write funnels missing the kind_provenance bind \
         (sqlite persists it — this is the cross-backend divergence class):\n{}",
        missing.join("\n")
    );
}

/// #2397 (N17) — every postgres funnel that hard-DELETEs a live `memories`
/// row must unproject it from AGE, or the `memory_graph` projection keeps
/// serving a ghost `:Memory` node with live-looking incident edges.
#[test]
fn pg_hard_delete_funnels_unproject_from_age_2397() {
    let src = adapter_source();
    let mut missing: Vec<String> = Vec::new();
    for name in AGE_UNPROJECT_FUNNELS {
        let Some(span) = fn_span(&src, name) else {
            missing.push(format!("  {name}: function not found in {PG_ADAPTER_PATH}"));
            continue;
        };
        if !unprojects_or_delegates(&src, span, DELEGATION_HOPS) {
            missing.push(format!(
                "  {name}: hard-deletes a memories row without unprojecting it \
                 from the AGE memory_graph — leaves a ghost node kg_query serves"
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "#2397 (N17): postgres hard-delete funnels missing AGE unprojection \
         (the graph projection would serve deleted state as live):\n{}",
        missing.join("\n")
    );
}

/// How many `self.<method>(..)` delegation hops the AGE-unprojection check
/// follows from a named funnel to the method that owns its DELETE.
const DELEGATION_HOPS: usize = 4;

/// True when `span` unprojects from AGE itself, or (#8741) holds no
/// `DELETE FROM memories` of its own and delegates through `self.<m>(..)`
/// to an adapter method that does. A span that DELETEs must unproject in
/// its own body, so a sibling call can never cover for a local DELETE.
fn unprojects_or_delegates(src: &str, span: &str, hops: usize) -> bool {
    // `delete` / `apply_remote_deletion` run pool-direct (no surrounding
    // tx) and route through the `unproject_memory_ids_best_effort`
    // wrapper, which calls the helper on their behalf.
    if span.contains(AGE_UNPROJECT_CALL) || span.contains("unproject_memory_ids_best_effort(") {
        return true;
    }
    if hops == 0 || has_sql(span, "DELETE FROM memories") {
        return false;
    }
    delegated_methods(span).iter().any(|callee| {
        fn_span(src, callee).is_some_and(|inner| unprojects_or_delegates(src, inner, hops - 1))
    })
}

/// The `self.<ident>(` method names called in `span`, in order.
fn delegated_methods(span: &str) -> Vec<String> {
    span.match_indices("self.")
        .filter_map(|(at, _)| {
            let rest = &span[at + "self.".len()..];
            let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
            (end > 0 && rest[end..].starts_with('(')).then(|| rest[..end].to_string())
        })
        .collect()
}

/// #8741 — the delegation walk is load-bearing both ways: a delegator to an
/// unprojecting owner passes, a delegator to a non-unprojecting method and a
/// span with its own DELETE that only calls an unprojecting sibling fail.
#[test]
fn age_unprojection_follows_delegation_only_without_a_local_delete_8741() {
    let src = concat!(
        "    async fn thin(&self) -> R {\n",
        "        self.owner(ctx).await\n",
        "    }\n",
        "    pub async fn owner(&self) -> R {\n",
        "        sqlx::query(\"DELETE FROM memories WHERE id = $1\");\n",
        "        unproject_memory_from_age(&mut tx, &ids).await;\n",
        "    }\n",
        "    async fn ghost_thin(&self) -> R {\n",
        "        self.ghost(ctx).await\n",
        "    }\n",
        "    async fn ghost(&self) -> R {\n",
        "        sqlx::query(\"DELETE FROM memories WHERE id = $1\");\n",
        "    }\n",
        "    async fn local_delete(&self) -> R {\n",
        "        sqlx::query(\"DELETE FROM memories WHERE id = $1\");\n",
        "        self.owner(ctx).await\n",
        "    }\n",
    );
    let check = |name: &str| {
        let span = fn_span(src, name).expect("fixture span");
        unprojects_or_delegates(src, span, DELEGATION_HOPS)
    };
    assert!(check("thin"), "a delegator to an unprojecting owner passes");
    assert!(!check("ghost_thin"), "a delegator to a ghost DELETE fails");
    assert!(
        !check("local_delete"),
        "a local DELETE is not covered by an unprojecting sibling call"
    );
}

/// Split one adapter file into `(fn name, body)` spans at every `fn` item
/// (any indentation) of its production text: every `cfg(test)` module body is
/// removed by the ONE resolver (#9367), so test fixtures are never swept and
/// an adapter fn after an inner `#[cfg(test)]` item still is.
fn child_fn_spans(text: &str) -> Vec<(String, String)> {
    let prod = cfg_test_modules::strip_cfg_test_inline_mods(text);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut cur: Option<(String, String)> = None;
    for line in prod.lines() {
        let t = line.trim_start();
        let t = t
            .strip_prefix("pub(crate) ")
            .or_else(|| t.strip_prefix("pub(super) "))
            .or_else(|| t.strip_prefix("pub "))
            .unwrap_or(t);
        let t = t.strip_prefix("async ").unwrap_or(t);
        if let Some(rest) = t.strip_prefix("fn ")
            && let Some(end) = rest.find(['(', '<'])
            && rest[..end].chars().all(|c| c.is_alphanumeric() || c == '_')
        {
            if let Some(done) = cur.take() {
                out.push(done);
            }
            cur = Some((rest[..end].to_string(), String::new()));
        }
        if let Some((_, body)) = cur.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    if let Some(done) = cur.take() {
        out.push(done);
    }
    out
}

/// True when `body` contains the SQL fragment `needle` (whitespace-collapsed,
/// case-insensitive) as a whole word.
fn has_sql(body: &str, needle: &str) -> bool {
    let norm = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_uppercase();
    let needle = needle.to_uppercase();
    let mut from = 0;
    while let Some(pos) = norm[from..].find(&needle) {
        let after = from + pos + needle.len();
        let next = norm[after..].chars().next();
        if next.is_none_or(|c| !(c.is_alphanumeric() || c == '_')) {
            return true;
        }
        from = after;
    }
    false
}

/// #4023 — child modules are NOT a blind spot. The two named-funnel lists
/// above pin specific `postgres.rs` functions; a write funnel added to (or
/// moved into) a `src/store/postgres/*.rs` child module would never be named
/// there. So every function in a child module that INSERTs a `memories` row
/// must bind `kind_provenance` (#2393), and every one that hard-DELETEs a
/// `memories` row must unproject it from AGE (#2397). Today no child does
/// either; this keeps it that way. The loader asserts the child set is
/// non-empty and contains the expected modules, so this cannot pass vacuously.
#[test]
fn pg_child_module_memories_writes_obey_2393_2397_4023() {
    let sources = pg_sources::pg_adapter_sources();
    let children: Vec<&pg_sources::PgSource> = sources
        .iter()
        .filter(|s| s.rel != PG_ADAPTER_PATH)
        .collect();
    assert!(
        children.len() >= pg_sources::EXPECTED_CHILDREN.len(),
        "child scan saw only {} files — the sweep would be vacuous",
        children.len()
    );
    let mut violations: Vec<String> = Vec::new();
    for child in children {
        for (name, body) in child_fn_spans(&child.text) {
            if has_sql(&body, "INSERT INTO memories")
                && !(body.contains(KIND_PROVENANCE_COLUMN)
                    && (body.contains(KIND_PROVENANCE_BIND)
                        || INSERT_SELECT_CARRIERS.contains(&name.as_str())))
            {
                violations.push(format!(
                    "  {}::{name}: INSERTs a memories row without the kind_provenance \
                     column + `{KIND_PROVENANCE_BIND}` bind (#2393)",
                    child.rel
                ));
            }
            if has_sql(&body, "DELETE FROM memories")
                && !(body.contains(AGE_UNPROJECT_CALL)
                    || body.contains("unproject_memory_ids_best_effort("))
            {
                violations.push(format!(
                    "  {}::{name}: hard-DELETEs a memories row without AGE \
                     unprojection (#2397)",
                    child.rel
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "#4023: child-module write funnels violate the #2393/#2397 parity pins:\n{}",
        violations.join("\n")
    );
}

/// #4447 — `fn_span` finds methods whose visibility is `pub(super)` /
/// `pub(crate)` (the moved federation by-id bodies), and still bounds them.
#[test]
fn fn_span_matches_restricted_visibility_methods_4447() {
    let src = concat!(
        "impl PostgresStore {\n",
        "    pub(super) async fn moved_funnel(\n",
        "        &self,\n",
        "    ) -> Result<()> {\n",
        "        let marker = \"MOVED_ONLY_MARKER\";\n",
        "        Ok(())\n",
        "    }\n",
        "\n",
        "    pub(crate) async fn next_funnel(&self) -> Result<()> {\n",
        "        Ok(())\n",
        "    }\n",
        "}\n",
    );
    let span = fn_span(src, "moved_funnel").expect("pub(super) method must be found");
    assert!(span.contains("MOVED_ONLY_MARKER"));
    assert!(!span.contains("next_funnel"), "span must not bleed");
    assert!(
        fn_span(src, "next_funnel").is_some(),
        "pub(crate) method must be found"
    );
}
