// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_export`, `cmd_import`, `cmd_mine` migrations.

mod import;
mod types;

use import::write_parents_left_out;
pub use import::{import, import_from_str};
pub use types::{ExportArgs, ImportArgs, MineArgs, OnConflict};

use crate::cli::CliOutput;
use crate::db::ConflictMode;
use crate::models::ConfidenceSource;
use crate::{config, db, identity, mine, models};
use anyhow::Result;
use chrono::{Duration, Utc};
use models::Tier;
use std::path::Path;
use types::VERB_EXPORT;

/// `export` handler. Dumps every memory + link as pretty JSON.
///
/// #1944 (`B_WARN` de-silencing, 2×5 vote `woaiwndla` / `4d3ea1c5`): this is
/// a **memories + links convenience view**, NOT the portability path — it
/// silently omitted the tamper-evidence + governance spine
/// ([`crate::export_scope::OMITTED_SIGNED_CLASSES`]). The de-silencing hedge
/// is two-fold and additive (the `{memories, links, count, exported_at}`
/// shape is unchanged): a prominent stderr WARN (NEVER stdout — a piped
/// `export > x.json` must stay valid JSON) and in-band scope markers so a
/// pipe-to-file consumer that never sees the WARN still learns the scope.
/// The full integrity-complete exporter defers to v1.x (see
/// `docs/spec/PORTABILITY-V2.md` §V2-7). The serialization core
/// (`db::export_all` / `db::export_links`) is deliberately untouched.
pub fn export(db_path: &Path, args: &ExportArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    use crate::export_scope;
    use crate::models::field_names;

    // v1.0.0 #2490 — resolve (and where necessary REFUSE) the configured
    // store BEFORE anything is created on disk, exactly as #2444 did for
    // `backup`. Executed evidence at the parent commit: with
    // `AI_MEMORY_STORE_URL=postgres://…` and no `--db` file present, `export`
    // exited 0, CREATED an 802,816-byte SQLite database, and emitted
    // `{"count":0,"memories":[],"links":[]}` — a successful-looking, EMPTY,
    // apparently-valid export of a Postgres corpus. `export --full` was
    // worse: the conjured file bootstraps real default governance rules, so
    // the v2 envelope carried `db_schema_version: 87` + 4 `governance_rules`
    // + 1 `trust_anchor` around `memories: []`, and emitted no stderr at all.
    let source_db = crate::cli::backup::resolve_sqlite_store(
        db_path,
        args.store_url.as_deref(),
        VERB_EXPORT,
        crate::cli::backup::StoreDisagreement::RedirectWithNote,
        None,
        out,
    )?;
    // #2444 shape — `db::open` CREATES the file when absent and then runs the
    // whole migration ladder on it, so the created file is NOT distinguishable
    // from a real database by any schema probe. Non-existence is the only
    // honest discriminator, and it is destroyed by the first invocation.
    if !source_db.exists() {
        anyhow::bail!(
            "no SQLite database at {} — refusing to create one and export it. \
             An export of a database that does not exist would emit a \
             structurally VALID `count: 0` artifact and exit 0, which is \
             indistinguishable from a genuinely empty corpus (#2490).",
            source_db.display()
        );
    }
    let conn = db::open(&source_db)?;

    // v1.0.0 #2006 — the integrity portability path. `--full` emits the full
    // Portability-v2 envelope (every signed record class byte-preserved +
    // re-verifiable, spec `docs/spec/PORTABILITY-V2.md`) with a COMPUTED
    // `conformance_level` marker. This IS the portability path, so it does NOT
    // emit the scope-limiting stderr WARN the convenience view carries. The
    // memories are still screened by `build_full_envelope` (same
    // confidentiality boundary).
    if args.full {
        let (mut envelope, ledger) = crate::portability::emit::build_full_envelope_audited(
            &conn,
            "ai-memory",
            &Utc::now().to_rfc3339(),
        )?;
        // v1.0.0 #2490 — `portability_complete` was computed ONLY from the
        // audit-chain re-verify + operator anchor, so it was structurally
        // blind to the rows the confidentiality boundary withheld: an
        // artifact could assert `portability_complete: true` over a corpus it
        // provably did not carry. Make the marker an AND. This is a VALUE
        // correction to an EXISTING field, so it costs zero cross-version
        // compatibility — the envelope is parsed with
        // `#[serde(deny_unknown_fields)]` under `spec_version = "2"`, so
        // ADDING a field would make every already-shipped binary refuse the
        // new bundle (5-agent vote 4d3ea1c5, objection O2; D7 = A).
        if ledger.is_partial() {
            envelope.portability_complete = false;
        }
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&envelope)?)?;
        // #10411 F1 (3-agent vote (71472661) A-6) — the v2 envelope is
        // `deny_unknown_fields`, so it has no receipt key for the export
        // count; the count goes to stderr, where the stdout JSON stays valid.
        let carried: Vec<String> = envelope.memories.iter().map(|m| m.id.clone()).collect();
        let left_out = crate::portability::atom_columns::parents_left_out(
            &envelope.memory_atom_columns,
            &carried,
        );
        write_parents_left_out(&left_out, out)?;
        return finish_export_report(&ledger, &source_db, envelope.count, args, out);
    }

    let memories = db::export_all(&conn)?;
    // v1.0.0 Gate-3 (#1838/G28 + #1844) — unify the export confidentiality
    // boundary with the HTTP admin sibling (`handlers::admin::export_memories`).
    // This CLI path is the documented operator backup surface
    // (`ai-memory export > backup.json`) and historically serialized every row
    // VERBATIM — bypassing BOTH the fail-closed forbidden-class gate and the
    // secret screen — so a PEM private key / `threshold_share` /
    // `operator_signing_key` / `metadata.embedding_class="biometric"` /
    // metadata- or title-stashed credential rode the export in the clear.
    // Screen BEFORE the pretty-print (drop forbidden-class rows + emit the
    // signed `export.forbidden_class_refused` audit row via the local conn,
    // and mask credential VALUES in content/title/tags/metadata); the surviving
    // rows keep the #1944 in-band scope markers below and stdout stays valid
    // JSON.
    let (memories, mut ledger) =
        crate::export_taxonomy::screen_memories_for_export_audited(memories, Some(&conn));
    let (quarantined, tombstoned, expired) = db::export_excluded_counts(&conn)?;
    ledger.quarantined = quarantined;
    ledger.tombstoned = tombstoned;
    ledger.expired = expired;
    // v1.0.0 #3405 — REFERENTIAL INTEGRITY of the emitted bundle. `memories`
    // above and `links` here are two INDEPENDENT reads: the lifecycle
    // allow-list + the confidentiality screen withhold rows that
    // `export_links` (expiry-filtered only) still names. Pre-fix, `export`
    // emitted edges pointing at memories the artifact does not contain and
    // exited 0; `import` then could not materialise them (`memory_links`
    // carries `REFERENCES memories(id)` FKs) and exited
    // EXIT_EXPORT_INCOMPLETE on the FIRST run and forever after, with no
    // operator disposition — `export | import` could not round-trip its own
    // bundle (#3405). The producer is the funnel: never claim an edge this
    // artifact cannot carry, and REPORT the ones dropped.
    // #10393 — the links carry their stored attest_level (omitted when
    // `unsigned`, 3-agent vote (71472661) L-1) so the destination can prove it
    // again; the federation wire keeps it absent (L-8).
    let (links, dangling_edges) = export_scope::retain_resolvable_links(
        &memories,
        crate::portability::link_restore::export_links_with_attestation(&conn)?,
    );
    ledger.dangling_link_edges = dangling_edges;
    // In-band, additive, non-breaking scope markers (critical: the stderr
    // WARN below is invisible to a pipe-to-file consumer).
    //
    // v1.0.0 #2490 — `withheld` joins them. `count` alone is
    // self-CONSISTENT (`count == memories.len()` always), so the loss was
    // unfalsifiable from the bundle: a 3-row corpus whose PEM row the
    // forbidden-class gate dropped emitted `count: 2` with nothing to
    // contradict it. COUNTS + a class histogram only — never the withheld
    // ids, which would publish a precise index into the source corpus's key
    // material into the very artifact that crosses trust boundaries
    // (5-agent vote 4d3ea1c5, security objection O3). The ids go to stderr.
    //
    // Extra top-level keys are safe on THIS wire form: `import_from_str`
    // reads only `data["memories"]` / `data["links"]`, and there is no
    // `spec_version`, so the strict v2 envelope parse is never reached.
    // Pinned by `tests/export_import_false_success_2490.rs`.
    let mut bundle = serde_json::json!({
        "memories": memories, "links": links, "count": memories.len(),
        // #8444 r2 sec LOW-2: content-free A2A task rows (additive key).
        "a2a_tasks": crate::storage::a2a_tasks::a2a_task_export(&conn)?,
        (field_names::EXPORTED_AT): Utc::now().to_rfc3339(),
        (field_names::EXPORT_SCOPE): export_scope::SCOPE_MEMORIES_LINKS,
        (field_names::PORTABILITY_COMPLETE): export_scope::PORTABILITY_COMPLETE,
        (field_names::EXCLUDES): export_scope::OMITTED_SIGNED_CLASSES,
        (field_names::WITHHELD): ledger.in_band_marker(),
    });
    // #10029 — the atomisation columns of the screened rows, as an additive
    // key present only when at least one row carries one (vote A-2), so a
    // bundle without such a row is byte-identical to the pre-#10029 shape. A
    // binary older than this key ignores it: the named lossy boundary.
    let carried_ids: Vec<String> = memories.iter().map(|m| m.id.clone()).collect();
    let atom_columns = crate::portability::atom_columns::read(&conn, &carried_ids)?;
    let left_out = crate::portability::atom_columns::parents_left_out(&atom_columns, &carried_ids);
    if !atom_columns.is_empty()
        && let Some(obj) = bundle.as_object_mut()
    {
        obj.insert(
            crate::portability::atom_columns::SIDECAR_KEY.to_string(),
            serde_json::to_value(&atom_columns)?,
        );
    }
    // #10411 F1 (3-agent vote (71472661) A-6) — the export-time count of
    // atoms whose parent this bundle leaves out, as additive keys present
    // only with the sidecar (a bundle without one keeps its earlier shape).
    if !atom_columns.is_empty() {
        left_out.insert_into(&mut bundle);
    }
    writeln!(out.stdout, "{}", serde_json::to_string_pretty(&bundle)?)?;
    // Prominent WARN to STDERR only, so the stdout JSON stays pipeline-valid.
    writeln!(out.stderr, "{}", export_scope::export_scope_warn())?;
    write_parents_left_out(&left_out, out)?;
    let exported = memories.len();
    finish_export_report(&ledger, &source_db, exported, args, out)
}

/// v1.0.0 #2490 — emit the structured export report and decide the exit code.
///
/// Two channels, deliberately:
/// * ONE structured stderr line under the stable
///   [`crate::export_scope::EXPORT_REPORT_EVENT`] key, carrying the ids, so a
///   fleet controller aggregates 10^6 nodes without regexing prose. The
///   signed refusal row the screen already emits lands in the SOURCE
///   database — which in a disaster is exactly the artefact the operator no
///   longer has — so stdout/stderr/exit-code is the ENTIRE signal surface.
/// * A distinct exit code, so `cmd > out.tmp && mv out.tmp out` can be
///   branched on rather than collapsing "incomplete but valid" into "crashed".
///
/// The artifact is ALWAYS written first: DEGRADE, never withhold what IS
/// exportable.
fn finish_export_report(
    ledger: &crate::export_scope::ExportWithholdLedger,
    source_db: &Path,
    exported: usize,
    args: &ExportArgs,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // #3405 — a dangling-edge withholding is reported on the SAME structured
    // line even when the export is not partial (the tombstone/expiry case),
    // so a graph that arrives smaller than the corpus is never silent.
    if ledger.is_partial() || ledger.redacted_total() > 0 || ledger.dangling_links_total() > 0 {
        writeln!(
            out.stderr,
            "{}",
            ledger.stderr_report_line(&source_db.to_string_lossy(), exported)
        )?;
    }
    if !ledger.is_partial() {
        return Ok(0);
    }
    let withheld = ledger.withheld_total() + ledger.quarantined;
    let acknowledged = args.expect_withheld.unwrap_or(0);
    if withheld <= acknowledged {
        writeln!(
            out.stderr,
            "note: {withheld} withheld row(s) are within the --expect-withheld {acknowledged} \
             baseline; exiting 0. This export is NOT a complete copy of the corpus (#2490)."
        )?;
        return Ok(0);
    }
    writeln!(
        out.stderr,
        "ERROR: this export is INCOMPLETE — {withheld} row(s) present in the corpus were \
         withheld ({} by the export confidentiality boundary, {} quarantined). The artifact \
         WAS written and is internally valid, but it is not a faithful copy: restoring from \
         it would silently return fewer memories than exist. Exiting {} so a backup job \
         cannot mistake it for a complete one. Acknowledge a known steady-state count with \
         --expect-withheld <N> (#2490).",
        ledger.withheld_total(),
        ledger.quarantined,
        crate::export_scope::EXIT_EXPORT_INCOMPLETE
    )?;
    Ok(crate::export_scope::EXIT_EXPORT_INCOMPLETE)
}

/// `mine` handler.
#[allow(clippy::too_many_lines)]
pub fn mine(
    db_path: &Path,
    args: MineArgs,
    json_out: bool,
    app_config: &config::AppConfig,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let miner_agent_id = identity::resolve_agent_id(cli_agent_id, None)?;
    let conflict_mode: ConflictMode = args.on_conflict.into();
    let format = mine::Format::from_str(&args.format).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid format: {} (use claude, chatgpt, slack)",
            args.format
        )
    })?;
    // v1.0.0 #3130 — already fail-closed; routed through the shared
    // `Tier::parse_strict` so the refusal wording is single-sourced.
    let tier = Tier::parse_strict(&args.tier).map_err(|e| anyhow::anyhow!(e))?;
    let namespace = args.namespace.unwrap_or_else(|| match format {
        mine::Format::Claude => "claude-export".to_string(),
        mine::Format::ChatGpt => "chatgpt-export".to_string(),
        mine::Format::Slack => "slack-export".to_string(),
    });

    let path = std::path::Path::new(&args.path);

    let conversations = match format {
        mine::Format::Claude => mine::parse_claude(path)?,
        mine::Format::ChatGpt => mine::parse_chatgpt(path)?,
        mine::Format::Slack => mine::parse_slack(path)?,
    };

    let filtered: Vec<_> = conversations
        .iter()
        .filter(|c| c.messages.len() >= args.min_messages)
        .collect();

    if args.dry_run {
        if json_out {
            let items: Vec<serde_json::Value> = filtered
                .iter()
                .filter_map(|c| {
                    mine::conversation_to_memory(c, format).map(|m| {
                        serde_json::json!({
                            "title": m.title,
                            "content_length": m.content.len(),
                            "messages": c.messages.len(),
                            "source": m.source_format,
                        })
                    })
                })
                .collect();
            writeln!(
                out.stdout,
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "dry_run": true,
                    "total_conversations": conversations.len(),
                    "filtered": filtered.len(),
                    "would_import": items.len(),
                    "namespace": namespace,
                    "tier": tier.as_str(),
                    "memories": items,
                }))?
            )?;
        } else {
            writeln!(out.stdout, "Dry run — no memories will be stored\n")?;
            writeln!(
                out.stdout,
                "Total conversations found: {}",
                conversations.len()
            )?;
            writeln!(
                out.stdout,
                "After filter (>={} messages): {}",
                args.min_messages,
                filtered.len()
            )?;
            writeln!(out.stdout, "Namespace: {namespace}")?;
            writeln!(out.stdout, "Tier: {tier}\n")?;
            for c in &filtered {
                if let Some(m) = mine::conversation_to_memory(c, format) {
                    writeln!(
                        out.stdout,
                        "  {} ({} msgs, {} bytes)",
                        m.title,
                        c.messages.len(),
                        m.content.len()
                    )?;
                }
            }
        }
        return Ok(());
    }

    // v1.0.0 #2572 — REFUSE on a Postgres store BEFORE the local sqlite write
    // path (the dry-run above only reads the on-disk export and never opens the
    // DB, so it is intentionally not guarded).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "mine", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    crate::cli::helpers::opportunistic_gc(&conn, app_config.effective_archive_on_gc());
    let now = Utc::now();

    let mut imported = 0usize;
    let mut skipped = 0usize;
    let mut errors = 0usize;

    // #3163 — RAII: an early `?` return (or a panic) inside the import loop
    // below now rolls the in-flight chunk back instead of leaving an open
    // transaction on the connection.
    //
    // BEGIN IMMEDIATE (#5084, the #2250 class): every `db::insert_with_conflict`
    // reads the title slot before it writes, so a DEFERRED chunk fails with
    // SQLITE_BUSY_SNAPSHOT (never retried by busy_timeout) when the daemon
    // commits to the same file between the first read and the first write.
    // This supersedes the #3163 rationale that DEFERRED was correct here because
    // the importer owns a process-private connection: the daemon is a second
    // writer on the same file, and the first-write lock upgrade is not retried
    // by busy_timeout. The chunk takes the write lock at BEGIN, where contention
    // is retried (#5462). The trade is a write lock held for the whole chunk.
    let mut write_txn = crate::storage::connection::WriteTxn::begin(&conn)?;

    for conv in &filtered {
        let Some(mined) = mine::conversation_to_memory(conv, format) else {
            skipped += 1;
            continue;
        };

        let expires_at = app_config
            .effective_ttl()
            .ttl_for_tier(&tier)
            .map(|s| (now + Duration::seconds(s)).to_rfc3339());

        let mut metadata = models::default_metadata();
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                "agent_id".to_string(),
                serde_json::Value::String(miner_agent_id.clone()),
            );
            obj.insert(
                "mined_from".to_string(),
                serde_json::Value::String(format.source_tag().to_string()),
            );
        }
        // #8443 (arXiv 2610.38209) - a mined transcript carries role labels
        // ("user:", "assistant:") the miner did not author; the speaker is
        // not provably the owner, so the row is stamped unknown (fail-visible).
        crate::role_grounding::stamp_content_principal(
            &mut metadata,
            &crate::role_grounding::ContentPrincipal::unknown(),
        );
        let mem = models::Memory {
            cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: tier.clone(),
            namespace: namespace.clone(),
            title: mined.title,
            content: mined.content,
            tags: vec![format.source_tag().to_string()],
            priority: 5,
            confidence: 0.8,
            source: mined.source_format,
            access_count: 0,
            created_at: mined.created_at.unwrap_or_else(|| now.to_rfc3339()),
            updated_at: now.to_rfc3339(),
            last_accessed_at: None,
            expires_at,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            // #1780 root-cause — distinct conversations that truncate to
            // the same 100-char title still carry a distinct provenance
            // pointer. `Conversation::id` is the source's own stable
            // unique id (Claude `uuid` / ChatGPT `id` / Slack thread id),
            // namespaced by the source-format tag so the URI is globally
            // unambiguous: `mine-claude:<conv-id>`.
            source_uri: Some(format!("{}:{}", format.source_tag(), conv.id)),
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };

        // #1780 — honour the operator's collision disposition. The
        // default `version` mode auto-suffixes a colliding title so a
        // distinct same-title conversation is never clobbered; an
        // Error-mode collision or a Version "no free suffix" error is
        // counted + warned per-row and the loop continues.
        match db::insert_with_conflict(&conn, &mem, conflict_mode) {
            Ok(_) => imported += 1,
            Err(e) => {
                errors += 1;
                writeln!(
                    out.stderr,
                    "warning: failed to store '{}': {}",
                    mem.title, e
                )?;
            }
        }

        if imported.is_multiple_of(100) && imported > 0 {
            // Close the chunk and open the next one. `commit` consumes the
            // guard, so the reassignment is what keeps the loop guarded. The
            // next chunk is IMMEDIATE for the same #5084 reason as the first.
            write_txn.commit()?;
            write_txn = crate::storage::connection::WriteTxn::begin(&conn)?;
        }
    }

    write_txn.commit()?;

    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string(&serde_json::json!({
                "imported": imported,
                "skipped": skipped,
                "errors": errors,
                "total_conversations": conversations.len(),
                "namespace": namespace,
                "tier": tier.as_str(),
            }))?
        )?;
    } else {
        writeln!(
            out.stdout,
            "Imported {} memories from {} conversations (skipped: {}, errors: {})",
            imported,
            conversations.len(),
            skipped,
            errors
        )?;
        writeln!(out.stdout, "Namespace: {namespace}, Tier: {tier}")?;
    }

    Ok(())
}

#[cfg(test)]
#[path = "io/export_tests.rs"]
mod export_tests;
#[cfg(test)]
#[path = "io/import_tests.rs"]
mod import_tests;
#[cfg(test)]
#[path = "io/mine_tests.rs"]
mod mine_tests;
