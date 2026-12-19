// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory import` execution (v1 convenience + v2 portability bundles).

use super::types::{ImportArgs, VERB_IMPORT};
use crate::cli::CliOutput;
use crate::db::ConflictMode;
use crate::{db, identity, models, validate};
use anyhow::Result;
use std::path::Path;

/// `import` handler. Reads JSON from `import_reader` (defaulting to
/// stdin in production) and inserts into the DB.
pub fn import(
    db_path: &Path,
    args: &ImportArgs,
    json_out: bool,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let mut buf = String::new();
    use std::io::Read as _;
    std::io::stdin().read_to_string(&mut buf)?;
    import_from_str(&buf, db_path, args, json_out, cli_agent_id, out)
}

/// Stdin-decoupled half of `import`. Tests call this directly with a
/// literal payload instead of redirecting the process's stdin.
///
/// # Errors
///
/// Returns an error if the JSON payload is malformed, the target database
/// cannot be opened or written, or a fail-closed v2 integrity check rejects
/// the bundle.
#[allow(clippy::too_many_lines)]
pub fn import_from_str(
    payload: &str,
    db_path: &Path,
    args: &ImportArgs,
    json_out: bool,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // v1.0.0 #2490 — resolve (and where necessary REFUSE) the configured
    // store BEFORE any row is written. Executed evidence at the parent
    // commit: with `AI_MEMORY_STORE_URL=postgres://…` and no `--db` file
    // present, `import` exited 0 reporting `{"imported":1}` — into a
    // freshly-conjured SQLite file the served Postgres store never reads.
    // The write is not "diverged", it is simply LOST, at the moment the
    // operator is told it landed.
    //
    // `import` WRITES, so a `sqlite://` URL that disagrees with `--db` is
    // REFUSED rather than silently redirected — the read-verb redirect would
    // send a scratch import into the deployment's real database (F5).
    let target_db = crate::cli::backup::resolve_sqlite_store(
        db_path,
        args.store_url.as_deref(),
        VERB_IMPORT,
        crate::cli::backup::StoreDisagreement::Refuse,
        None,
        out,
    )?;
    // Deliberately NO `!exists` refusal here (unlike `export`): importing
    // into a fresh local database is the documented restore path
    // (`docs/USER_GUIDE.md` §"Export and Backup"), so creating the file is
    // the operation, not a false-success.
    let db_path = target_db.as_path();
    let data: serde_json::Value = serde_json::from_str(payload)?;

    // v1.0.0 #2006 — a v2 integrity envelope carries `spec_version`. Route it
    // to the full byte-preserving, re-verifying importer. A v1 payload
    // (memories+links, no `spec_version`) stays on the L1 path below,
    // UNCHANGED.
    //
    // #2210 — the route is FAIL-CLOSED on the envelope itself: the
    // `spec_version` VALUE must be the supported "2" (a newer spec refuses
    // loudly instead of deserializing with its new record classes silently
    // dropped — a v2+ envelope must NEVER fall through to the L1 path, which
    // would drop the whole signed spine), and the strict
    // (`deny_unknown_fields`) envelope parse refuses an unrecognized
    // top-level class array.
    //
    // #2211 — `ImportArgs` is honoured on this path exactly like L1: the
    // default restamps `metadata.agent_id` with the caller's id
    // (`--trust-source` preserves verbatim), and `--on-conflict` governs
    // `(title, namespace)` collisions with existing destination rows.
    if let Some(spec) = data.get("spec_version") {
        let supported = crate::portability::emit::SPEC_VERSION_V2;
        if spec.as_str() != Some(supported) {
            anyhow::bail!(
                "import REFUSED (fail-closed): unsupported portability spec_version {spec} — \
                 this node understands spec_version \"{supported}\". The bundle was produced \
                 by a newer/unknown spec; importing it here could silently drop signed record \
                 classes. Upgrade this node instead; no rows were applied"
            );
        }
        let envelope: crate::portability::emit::ExportEnvelope = serde_json::from_value(data)
            .map_err(|e| {
                anyhow::anyhow!(
                    "import REFUSED (fail-closed): the v2 envelope did not parse strictly \
                     ({e}) — an unrecognized or malformed field means the bundle carries \
                     content this node would otherwise silently drop; no rows were applied"
                )
            })?;
        let caller_id = identity::resolve_agent_id(cli_agent_id, None)?;
        let opts = crate::portability::import::ImportOptions {
            trust_source: args.trust_source,
            caller_agent_id: caller_id,
            on_conflict: args.on_conflict.into(),
            quarantine_unverified: args.quarantine_unverified,
        };
        let conn = db::open(db_path)?;
        let report = crate::portability::import::import_full_envelope(&conn, &envelope, &opts)?;
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&report)?)?;
        if args.trust_source {
            writeln!(
                out.stderr,
                "warning: --trust-source: agent_id from imported JSON was preserved as-is"
            )?;
        }
        write_parents_absent_lines(
            report.atom_parents_absent,
            &report.atom_parents_absent_warnings,
            out,
        )?;
        // v1.0.0 #2490 — the v2 importer already counts every per-row
        // refusal in its report, but returned `Ok(())` unconditionally, so a
        // bundle whose rows were ALL refused still exited 0. Refusals are a
        // failure to reconstruct the bundle; the covenant-honoured skips
        // (a destination forget tombstone, a dest-archived id) are NOT —
        // they are steady-state on any repeated restore, and an
        // in-place-edited row lands in `archived_memories` by #1725, so
        // counting them would pin a re-import forever-red (objection O9).
        // #2571 — a dual-residency-refused archived row is the inverse
        // direction of `archived_skipped` (that one skips a LIVE memories[]
        // entry colliding with a dest-archived id; this one skips an
        // ARCHIVED entry colliding with a dest-LIVE id) but the same
        // covenant-protective disposition: steady-state on any repeated
        // restore, never a reconstruction failure.
        let covenant = report.tombstoned_skipped
            + report.archived_skipped
            + report.tombstones_skipped_live
            + report.archived_memories_skipped_dual_residency;
        let mut refused = report.invalid_skipped
            + report.invalid_links_skipped
            + report.conflicts_skipped
            + report.forged_signature_skipped
            + report.governance_rejected
            // #10388 — a link skipped for a forged signature is a refusal.
            + report.links_attest_forged_skipped;
        // An endpoint-missing link skip is a reconstruction FAILURE only when
        // no covenant skip fired in this bundle. Otherwise it is the
        // downstream consequence of an honoured erasure / archival — and
        // because #1725 puts every in-place-edited row into
        // `archived_memories`, counting it would pin a repeat restore of an
        // edited corpus forever-red, which ends as `|| true`. The v2 report
        // does not attribute WHICH endpoint went missing, so attribute
        // conservatively rather than manufacture a permanent alarm.
        if covenant == 0 {
            // v1.0.0 #3405 — same disposition as the L1 lane: the skip is
            // always reported per-edge; `--allow-dangling` decides only
            // whether it counts toward the non-zero exit.
            refused += account_dangling_links(report.links_skipped_missing_endpoint, args, out)?;
        }
        return import_exit_code(refused, out);
    }

    let memories: Vec<models::Memory> =
        serde_json::from_value(data.get("memories").cloned().unwrap_or_default())?;
    // v1.0.0 #2490 — PER-ELEMENT link parse.
    //
    // The pre-fix line was
    // `serde_json::from_value::<Vec<MemoryLink>>(..).unwrap_or_default()`,
    // so a SINGLE edge serde could not deserialize — an unrecognised
    // `relation` token, a missing field — collapsed the WHOLE array to
    // empty. Every other edge in the bundle vanished with it, uncounted and
    // unreported, and the import still exited 0. Parsing element-by-element
    // confines the failure to the edge that caused it and lets it be
    // reported like any other refusal.
    let (links, mut malformed_links) = parse_links_leniently(data.get("links"));
    // v1.0.0 #3405 — the ids the BUNDLE itself carries, borrowed straight off
    // the parsed payload (never a per-row `String` clone: a restore of 10^6
    // rows must not pay a second id heap allocation each). This is the
    // discriminator the pre-fix importer lacked: an edge endpoint that is
    // absent at the destination AND absent from this bundle is a DANGLING
    // ARTIFACT (a producer defect — see `export_scope::retain_resolvable_links`),
    // whereas an endpoint the bundle DID carry but whose row did not land is a
    // genuine reconstruction FAILURE. Pre-fix both collapsed into
    // `links_refused`, so `ai-memory export | ai-memory import` exited
    // EXIT_EXPORT_INCOMPLETE on its own artifact, on the first run and forever,
    // with no operator disposition.
    let bundle_memory_ids: std::collections::HashSet<&str> = data
        .get("memories")
        .and_then(serde_json::Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row.get("id").and_then(serde_json::Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    // #10029 — the atomisation sidecar, checked against the bundle BEFORE the
    // destination is opened: an entry naming a row the bundle does not carry
    // refuses the whole import with nothing written (vote A-3).
    let atom_columns: Vec<crate::portability::dto::AtomColumnsDto> =
        match data.get(crate::portability::atom_columns::SIDECAR_KEY) {
            Some(v) => serde_json::from_value(v.clone())?,
            None => Vec::new(),
        };
    crate::portability::atom_columns::check_bundle(&atom_columns, &bundle_memory_ids)?;

    let caller_id = identity::resolve_agent_id(cli_agent_id, None)?;
    let conflict_mode: ConflictMode = args.on_conflict.into();

    let conn = db::open(db_path)?;
    // #10029 — rows, links and the sidecar apply in ONE BEGIN IMMEDIATE
    // transaction (the #5084 precedent below), so a sidecar refusal after
    // the live inserts rolls every row back. `atom_written` names the rows
    // THIS import wrote; only those take a sidecar entry.
    let write_txn = crate::storage::connection::WriteTxn::begin(&conn)?;
    let mut atom_written: std::collections::HashSet<String> = std::collections::HashSet::new();
    let atom_entry_ids: std::collections::HashSet<&str> =
        atom_columns.iter().map(|e| e.id.as_str()).collect();
    // #10411 F2 — bundle id to the existing row a `--on-conflict merge` landed it on.
    let mut atom_merged: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut imported = 0usize;
    let mut restamped = 0usize;
    let mut pubkey_bindings_stripped = 0usize;
    let mut attestation_downgraded = 0usize;
    let mut forged_signature_skipped = 0usize;
    let mut errors = Vec::new();
    // v1.0.0 #2490 — split the per-row dispositions. `errors` used to hold
    // BOTH kinds and the command exited 0 regardless; the counters below are
    // what the exit code is computed from.
    //
    // `covenant_skipped` = a destination forget tombstone or a GENUINELY
    // archived id refused re-admission. These are the substrate HONOURING an
    // erasure / archival decision; they are steady-state on any repeat
    // restore, so treating them as failures would make a re-import forever-red
    // and the alarm would be `|| true`-ed away (objection O9). v1.0.0 #2570 —
    // an `archive_reason='in_place_edit'` snapshot is a backup of a row that
    // is STILL LIVE (#1725), NOT a genuine archival, so it no longer lands
    // here: the gate below discriminates via `memory_is_genuinely_archived`
    // and the live row is admitted (then idempotent-skipped just below).
    let mut covenant_skipped = 0usize;
    let mut covenant_skipped_ids: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    // `refused` = the bundle could NOT be faithfully reconstructed here.
    let mut refused = 0usize;
    // v1.0.0 #2569 — `idempotent_skipped` = a row whose id is ALREADY LIVE at
    // the destination (re-importing the corpus's own export onto an existing
    // corpus). A NO-OP, NOT a failure and NOT counted in `imported` (no write
    // happened); the durable row is kept, never overwritten. Deliberately
    // excluded from the exit-code sum so an idempotent restore exits 0.
    let mut idempotent_skipped = 0usize;
    for mut mem in memories {
        let original_claim = mem
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        // #2208 re-audit N1 — the v1 wire-form must honour the SAME forget
        // covenant as the v2 route: stripping `spec_version` from a bundle
        // must not become a DOWNGRADE BYPASS that resurrects a
        // dest-forgotten id (the dest tombstone is the durable erasure
        // receipt; `insert_with_conflict` performs no tombstone check).
        if db::memory_is_tombstoned(&conn, &mem.id)? {
            errors.push(format!(
                "{}: skipped — a destination forget tombstone forbids re-admission",
                mem.id
            ));
            covenant_skipped += 1;
            covenant_skipped_ids.insert(mem.id.clone());
            continue;
        }
        // #2208 N1 mirror — a dest-ARCHIVED id must not be re-admitted live
        // (dual residency); the sanctioned way back is memory_archive_restore.
        //
        // v1.0.0 #2570 — DISCRIMINATE the archive_reason via the shared
        // `memory_is_genuinely_archived` predicate (identical to the v2
        // `portability::import` funnel): skip ONLY a GENUINE archival. #1725
        // snapshots the prior content of a STILL-LIVE row into
        // `archived_memories` under `archive_reason='in_place_edit'` on every
        // in-place edit, so keying on mere presence made an edited-but-live
        // row fail the re-import of its OWN backup. This admits the
        // in_place_edit snapshot and blocks only a real archival.
        if db::memory_is_genuinely_archived(&conn, &mem.id)? {
            errors.push(format!(
                "{}: skipped — the id is archived at the destination \
                 (restore via memory_archive_restore, not import)",
                mem.id
            ));
            covenant_skipped += 1;
            covenant_skipped_ids.insert(mem.id.clone());
            continue;
        }
        // v1.0.0 #2569 — IDEMPOTENT same-id re-import. A row whose id is
        // ALREADY LIVE at the destination (re-importing the corpus's own
        // export onto an existing corpus — the documented restore path) is a
        // NO-OP, not a `UNIQUE constraint failed: memories.id` refusal (the
        // default `ConflictMode::Version` reuses the payload id, so it cannot
        // re-insert an existing id). The durable row is the source of truth
        // and is NEVER overwritten (mirrors #2878 never-clobber + the v2
        // idempotent skip). This runs AFTER the forget/archive covenant gates
        // above, so it can never resurrect a forgotten/archived id (5-agent
        // vote 4d3ea1c5). A per-row WARNING is surfaced when the incoming
        // DURABLE content diverges from the stored row (title/content only —
        // never restamped metadata) so a divergent backup is not silently
        // swallowed; to overwrite a diverged row the operator opts into
        // `--on-conflict merge`.
        if db::memory_exists(&conn, &mem.id)? {
            let visible = db::get(&conn, &mem.id)?;
            if let Some(existing) = &visible
                && db::imported_row_diverges(existing, &mem)
            {
                errors.push(format!(
                    "{}: already present — durable row kept; incoming content \
                     differs (use --on-conflict merge to overwrite)",
                    mem.id
                ));
            }
            // #10411 F3a — the shared rule for a row already present.
            if let Some(existing) = &visible
                && atom_entry_ids.contains(mem.id.as_str())
                && crate::portability::atom_columns::present_row_takes_entry(
                    true,
                    !db::imported_row_diverges(existing, &mem),
                    crate::portability::atom_columns::columns_all_null(&conn, &mem.id)?,
                )
            {
                atom_written.insert(mem.id.clone());
            }
            idempotent_skipped += 1;
            continue;
        }
        // v1.0.0 #2490 — REDACTION-OVERWRITE REFUSAL.
        //
        // `ai-memory export` runs the secret screen over every surviving row
        // and silently MUTATES `content` / `title` / `tags` / metadata string
        // leaves, replacing credential values with
        // `secret_screen::REDACTION_PLACEHOLDER`. Executed at the parent
        // commit: a row stored as `aws key AKIA… token ghp_…` exported as
        // `aws key [REDACTED:secret] token [REDACTED:secret]`, and importing
        // that artifact back PERSISTED the masked string as the durable
        // content. That is the one path where an export-time confidentiality
        // control turns into destruction of the source of truth at restore
        // time — the sharpest possible reading of "never corrupt".
        //
        // So: refuse to REPLACE a live, unmasked destination row with a
        // masked incoming one. A masked row is still admitted when the
        // destination has no such row (nothing is being destroyed) or when
        // the destination row is itself already masked (no information is
        // lost). This is the guard that makes the "report redaction, exit 0"
        // export disposition safe (5-agent vote 4d3ea1c5, objection O7).
        if let Some(reason) = redaction_would_clobber(&conn, &mem) {
            errors.push(format!("{}: refused — {reason}", mem.id));
            refused += 1;
            continue;
        }
        // v1.0.0 #3464 — sanitize the complete `_agents` registration
        // projection BEFORE the legacy v1 metadata-only ownership restamp.
        // If that older block removes `metadata.agent_pubkey` first, the
        // shared sanitizer can no longer tell that a parseable `content`
        // mirror's signature/attestation became stale. Running the
        // two-projection funnel first keeps metadata + content consistent and
        // makes the attempted trust import operator-visible under both source
        // trust postures.
        if crate::storage::strip_unproven_agent_pubkey_binding(&mut mem) {
            pubkey_bindings_stripped += 1;
            errors.push(format!(
                "{}: warning — imported agent_pubkey binding stripped; bind with a persisted \
                 proof-of-possession challenge or verified lineage succession",
                mem.id
            ));
        }
        if !args.trust_source {
            let original = mem
                .metadata
                .get("agent_id")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string);
            if let Some(obj) = mem.metadata.as_object_mut() {
                use crate::models::field_names;

                obj.insert(
                    "agent_id".to_string(),
                    serde_json::Value::String(caller_id.clone()),
                );
                if let Some(orig) = original.as_ref()
                    && orig.as_str() != caller_id
                {
                    obj.insert(
                        crate::models::field_names::IMPORTED_FROM_AGENT_ID.to_string(),
                        serde_json::Value::String(orig.clone()),
                    );
                    restamped += 1;
                }

                // #8443 (arXiv 2610.38209) - an untrusted import never keeps
                // a claimed `content_principal` (it could claim "owner"); the
                // row is the exporter's content unless it is the caller's own.
                crate::role_grounding::restamp_untrusted_import(
                    obj,
                    original.as_deref(),
                    caller_id.as_str(),
                );

                // #2264 — the v1 wire form is unauthenticated under the
                // default posture. Never let an imported `_agents` row seed
                // the destination's enrolled-key lookup, and never preserve
                // an attestation/signature after changing its bound agent id.
                obj.remove(field_names::AGENT_PUBKEY);
                let carried_attestation = obj.remove(field_names::ATTEST_LEVEL).is_some();
                let carried_signature = obj.remove(field_names::WRITE_SIGNATURE).is_some();
                if carried_attestation || carried_signature {
                    obj.insert(
                        field_names::ATTEST_LEVEL.to_string(),
                        serde_json::Value::String(
                            crate::identity::verify::AttestLevel::Claimed
                                .as_str()
                                .to_string(),
                        ),
                    );
                }
            }
        }
        // #3625 — TAIL GUARANTEE: the `!trust_source` block above restamps to
        // the caller (import provenance hygiene); this closes the gap where a
        // trust-source row with no agent_id landed UNSTAMPED (Applied). A present
        // author is Kept; non-object metadata is left UNTOUCHED (NotAnObject) so
        // the metadata-shape validation below still refuses it (#2264). ONE
        // predicate, shared with the v2 importer and receive.
        crate::identity::owner_stamp::ensure_stamped(&mut mem.metadata, &caller_id);
        // #3464 — this CLI import is a per-row apply (each row under its own
        // savepoint inside the #10029 import transaction). Resolve
        // the authoritative historical key only after stripping transported
        // trust fields and immediately before verification; never freeze a key
        // that a later rotation makes invalid for this signed timestamp.
        let resolved_pubkeys = if let Some(author) =
            crate::identity::attest::presented_attestation_author_needing_bound_key(
                &mem,
                original_claim.as_deref(),
            ) {
            match db::agent_pubkey_for_attestation_at(&conn, author, &mem.created_at) {
                Ok(resolved) => Some(resolved),
                Err(e) => {
                    tracing::warn!(
                        memory_id = %mem.id,
                        "import: signed row refused because destination key-history resolution failed: {e}"
                    );
                    errors.push(format!(
                        "{}: refused — destination key history unavailable",
                        mem.id
                    ));
                    refused += 1;
                    continue;
                }
            }
        } else {
            None
        };
        let attest = crate::identity::attest::reconcile_imported_attestation(
            &mut mem,
            original_claim.as_deref(),
            false,
            resolved_pubkeys.as_ref(),
        );
        if let Some(cause) = attest.skipped() {
            forged_signature_skipped += 1;
            refused += 1;
            errors.push(format!(
                "{}: skipped — presented write_signature is malformed or forged: {cause}",
                mem.id
            ));
            continue;
        }
        if let Some(cause) = attest.downgraded() {
            attestation_downgraded += 1;
            errors.push(format!(
                "{}: warning — wire attestation downgraded to claimed: {cause}",
                mem.id
            ));
        }
        crate::portability::import::normalise_import_overlay(&mut mem, args.trust_source);
        if let Err(e) = validate::validate_memory(&mem) {
            errors.push(format!("{}: {}", mem.id, e));
            refused += 1;
            continue;
        }
        crate::portability::import::quarantine_if_unverified_import(
            &mut mem,
            args.quarantine_unverified,
        );
        // #1780 — honour the operator's collision disposition instead
        // of the legacy silent merge. A Version "no free suffix" error
        // or an Error-mode collision is reported per-row and the loop
        // continues; the whole import is never aborted on one row.
        match crate::portability::atom_columns::in_row_savepoint(&conn, || {
            db::insert_with_conflict_source_clock(&conn, &mem, conflict_mode)
        }) {
            Ok(id) => {
                if id == mem.id {
                    atom_written.insert(id);
                } else {
                    atom_merged.insert(mem.id.clone(), id);
                }
                imported += 1;
            }
            Err(e) => {
                errors.push(format!("{}: {}", mem.id, e));
                refused += 1;
            }
        }
    }
    // v1.0.0 #2490 — LINKS WERE TOTALLY SILENT. The pre-fix loop was
    // `if validate_link(..).is_err() { continue; }` followed by
    // `let _ = db::create_link(..)`, and links were never counted in the
    // report at all. Executed at the parent commit: importing a bundle whose
    // link has a missing endpoint reported `{"imported":1,"errors":[]}`,
    // exit 0, EMPTY stderr — and zero links landed. Same for an unrecognised
    // relation. A restore whose entire graph vanished reported success.
    let mut links_imported = 0usize;
    let mut links_refused = 0usize;
    let mut links_skipped_by_covenant = 0usize;
    // v1.0.0 #3405 — edges the BUNDLE cannot resolve (see `bundle_memory_ids`).
    let mut links_skipped_dangling = 0usize;
    // #10393 — the attestation tally and its per-link warnings, in bundle order.
    let mut link_tally = crate::portability::link_restore::LinkAdmission::default();
    let mut link_warnings: Vec<String> = Vec::new();
    for reason in malformed_links.drain(..) {
        errors.push(reason);
        links_refused += 1;
    }
    for link in links {
        if let Err(e) =
            validate::validate_link(&link.source_id, &link.target_id, link.relation.as_str())
        {
            errors.push(format!(
                "link {}->{}: refused — failed validation: {e}",
                link.source_id, link.target_id
            ));
            links_refused += 1;
            continue;
        }
        // An edge whose endpoint was withheld by the forget/archive covenant
        // above is a DOWNSTREAM consequence of an honoured erasure, not a
        // reconstruction failure — count it separately so a repeat restore of
        // an edited corpus does not go red (objection O9).
        if covenant_skipped_ids.contains(&link.source_id)
            || covenant_skipped_ids.contains(&link.target_id)
        {
            errors.push(format!(
                "link {}->{}: skipped — an endpoint was withheld by the destination \
                 forget/archive covenant",
                link.source_id, link.target_id
            ));
            links_skipped_by_covenant += 1;
            continue;
        }
        // v1.0.0 #3405 — ENDPOINT-PRESENCE gate, split by ATTRIBUTION.
        //
        // `create_link` refuses an absent endpoint with `MemoryNotFound`, and
        // pre-fix every such refusal was counted as a reconstruction failure —
        // including the ones the exporter itself manufactured by emitting an
        // edge to a row it withheld. Probe the STAGED state (the memories loop
        // above already ran on this connection) and attribute:
        //   * endpoint absent here AND never carried by the bundle → the
        //     artifact is DANGLING. Skipped + reported; counted toward the exit
        //     unless the operator passed `--allow-dangling`.
        //   * endpoint carried by the bundle but not landed → its row was
        //     refused earlier in THIS import, which IS a reconstruction
        //     failure. Counted, exactly as before.
        let source_missing = !db::memory_exists(&conn, &link.source_id)?;
        let target_missing = !db::memory_exists(&conn, &link.target_id)?;
        if source_missing || target_missing {
            let endpoint_was_in_bundle = (source_missing
                && bundle_memory_ids.contains(link.source_id.as_str()))
                || (target_missing && bundle_memory_ids.contains(link.target_id.as_str()));
            if endpoint_was_in_bundle {
                errors.push(format!(
                    "link {}->{}: refused — an endpoint memory WAS carried by this bundle but \
                     did not land at the destination (see its per-row reason above)",
                    link.source_id, link.target_id
                ));
                links_refused += 1;
            } else {
                errors.push(format!(
                    "link {}->{}: skipped — the bundle names an endpoint memory it does not \
                     itself carry (DANGLING artifact). The destination cannot invent the row; \
                     re-export from a binary carrying the #3405 producer fix, or pass \
                     --allow-dangling to accept the incomplete graph",
                    link.source_id, link.target_id
                ));
                links_skipped_dangling += 1;
            }
            continue;
        }
        // #10393 — the ONE link write and the ONE attestation rule
        // (`portability::link_restore`), behind the gates `create_link` ran.
        // valid_from, valid_until, observed_by, signature and both cids land
        // verbatim; the level is the one this destination proves. An
        // already-present edge counts as imported, as `create_link`'s
        // `INSERT OR IGNORE` did; a forged one is counted and refused.
        // #10414: an edge already present counts as imported only when the
        // stored row equals the bundle row; a different stored row is kept
        // and counted in `links_conflict_kept` (V-1). The gates check the
        // resolved caller (N-2). Wrapped in `in_row_savepoint` (#10029) so a
        // refused link rolls back cleanly inside the import transaction.
        match crate::portability::atom_columns::in_row_savepoint(&conn, || {
            crate::portability::link_restore::restore_live_link_gated(
                &conn,
                &link,
                &caller_id,
                crate::portability::link_restore::LinkRestoreGates::Import,
                &mut link_tally,
                &mut link_warnings,
            )
        }) {
            Ok(
                crate::portability::link_restore::LinkRestoreOutcome::Written
                | crate::portability::link_restore::LinkRestoreOutcome::AlreadyPresent,
            ) => links_imported += 1,
            Ok(
                crate::portability::link_restore::LinkRestoreOutcome::ForgedSkipped
                | crate::portability::link_restore::LinkRestoreOutcome::ConflictKept,
            ) => {}
            Ok(crate::portability::link_restore::LinkRestoreOutcome::Suppressed) => {
                errors.push(format!(
                    "link {}->{}: refused — {}",
                    link.source_id,
                    link.target_id,
                    crate::portability::link_restore::LINK_SUPPRESSED
                ));
                links_refused += 1;
            }
            Ok(crate::portability::link_restore::LinkRestoreOutcome::Refused(reason)) => {
                errors.push(format!(
                    "link {}->{}: refused — {reason}",
                    link.source_id, link.target_id
                ));
                links_refused += 1;
            }
            Err(e) => {
                errors.push(format!(
                    "link {}->{}: refused — {e}",
                    link.source_id, link.target_id
                ));
                links_refused += 1;
            }
        }
    }
    // #10029 — after every live insert and link, inside the same
    // transaction; a refusal drops `write_txn` (ROLLBACK) on the `?`.
    // #10411 F2 — an entry whose row merged into another row refuses the import.
    crate::portability::atom_columns::check_merged(&atom_columns, &atom_merged)?;
    let atoms = crate::portability::atom_columns::apply(&conn, &atom_columns, &|id| {
        atom_written.contains(id)
    })?;
    write_txn.commit()?;
    if json_out {
        let mut receipt = serde_json::json!({
            "imported": imported,
            "restamped": restamped,
            "trusted_source": args.trust_source,
            // #2490 — links are now REPORTED. `links_imported` is the
            // count that actually landed; the two skip counters carry the
            // reason so a restore can be audited from the report alone.
            "links_imported": links_imported,
            "links_refused": links_refused,
            "links_skipped_by_covenant": links_skipped_by_covenant,
            // #3405 — edges the BUNDLE could not resolve. Reported
            // separately from `links_refused` so an operator can tell a
            // producer defect (re-export) from a destination refusal.
            "links_skipped_dangling": links_skipped_dangling,
            "allow_dangling": args.allow_dangling,
            "refused": refused,
            "skipped_by_covenant": covenant_skipped,
            // v1.0.0 #2569 — rows whose id was ALREADY present (idempotent
            // re-import onto an existing corpus). A success, NOT a refusal:
            // excluded from the exit-code sum so a restore of an unchanged
            // corpus exits 0.
            "idempotent_skipped": idempotent_skipped,
            (models::field_names::PUBKEY_BINDINGS_STRIPPED): pubkey_bindings_stripped,
            (models::field_names::ATTESTATION_DOWNGRADED): attestation_downgraded,
            (models::field_names::FORGED_SIGNATURE_SKIPPED): forged_signature_skipped,
            // #10393 — links stored `unsigned` below their claim, links
            // skipped for a forged signature, and one line naming each.
            "links_attest_lowered": link_tally.lowered,
            "links_attest_forged_skipped": link_tally.forged_skipped,
            // #10414 — additive: claims the proof replaced, and stored
            // rows kept because they differ from the bundle row.
            "links_attest_relabeled": link_tally.relabeled,
            "links_conflict_kept": link_tally.conflict_kept,
            "link_warnings": crate::portability::link_restore::cap_link_warnings(&link_warnings),
            "errors": errors
        });
        // #10411 F1 (3-agent vote (71472661)) — atoms restored with atom_of
        // NULL: the exact total and the capped, named list.
        atoms.parents_absent.insert_into(&mut receipt);
        writeln!(out.stdout, "{receipt}")?;
    } else {
        writeln!(
            out.stdout,
            "imported: {imported} (restamped agent_id on {restamped}, \
             already-present {idempotent_skipped}), links: {links_imported}"
        )?;
        if args.trust_source {
            writeln!(
                out.stderr,
                "warning: --trust-source: agent_id from imported JSON was preserved as-is"
            )?;
        }
        if pubkey_bindings_stripped > 0 {
            writeln!(
                out.stderr,
                "warning: stripped {pubkey_bindings_stripped} imported agent public-key \
                 binding(s); use the persisted proof-of-possession or lineage bind flow"
            )?;
        }
        if attestation_downgraded > 0 || forged_signature_skipped > 0 {
            writeln!(
                out.stderr,
                "warning: import attestation re-verification downgraded {attestation_downgraded} row(s) and skipped {forged_signature_skipped} forged/malformed row(s)"
            )?;
        }
        if !errors.is_empty() {
            for e in &errors {
                writeln!(out.stderr, "  {e}")?;
            }
        }
        for w in &link_warnings {
            writeln!(out.stderr, "warning: {w}")?;
        }
        write_parents_absent(&atoms.parents_absent, out)?;
    }
    let dangling_counted = account_dangling_links(links_skipped_dangling, args, out)?;
    import_exit_code(
        refused + links_refused + link_tally.forged_skipped + dangling_counted,
        out,
    )
}

/// #10411 F1 (3-agent vote (71472661)) — the text-receipt rows for the atoms
/// an import restored with `atom_of` NULL: one count line and the capped,
/// named list, on stderr. Nothing is written when there are none.
pub(super) fn write_parents_absent(
    absent: &crate::portability::atom_columns::AtomParentsAbsent,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    write_parents_absent_lines(absent.total(), &absent.warnings(), out)
}

pub(super) fn write_parents_absent_lines(
    total: usize,
    warnings: &[String],
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if total == 0 {
        return Ok(());
    }
    writeln!(
        out.stderr,
        "warning: {total} atom(s) restored with atom_of NULL because the parent is absent"
    )?;
    for w in warnings {
        writeln!(out.stderr, "  {w}")?;
    }
    Ok(())
}

/// #10411 F1 (vote A-6) — the one stderr line an export prints when its
/// sidecar names parents the export does not carry. Nothing is written when
/// there are none.
pub(super) fn write_parents_left_out(
    left_out: &crate::portability::atom_columns::AtomParentsAbsent,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if left_out.total() > 0 {
        writeln!(
            out.stderr,
            "{}",
            crate::portability::atom_columns::export_warning_line(left_out)
        )?;
    }
    Ok(())
}

/// v1.0.0 #3405 — report the edges a bundle named but does not carry, and
/// return how many of them count toward the non-zero exit.
///
/// The skip itself is NOT optional and NOT silenceable: a dangling edge can
/// never be materialised (`memory_links` carries `REFERENCES memories(id)`
/// and `db::open` sets `PRAGMA foreign_keys=ON`), and it is always written to
/// the operator channel. `--allow-dangling` decides ONLY the exit code, the
/// same ratchet shape as `export --expect-withheld` (#2490): the default is
/// fail-closed, and the acknowledgement is an explicit operator act recorded
/// in the report rather than a mute that also hides the NEXT defect.
pub(super) fn account_dangling_links(
    dangling: usize,
    args: &ImportArgs,
    out: &mut CliOutput<'_>,
) -> Result<usize> {
    if dangling == 0 {
        return Ok(0);
    }
    if args.allow_dangling {
        writeln!(
            out.stderr,
            "note: {dangling} edge(s) in this bundle name an endpoint memory the bundle does \
             not itself carry; --allow-dangling was passed, so they were SKIPPED and are NOT \
             counted against the exit code. Every other row and edge was applied. The stored \
             graph is smaller than the bundle claims (#3405)."
        )?;
        return Ok(0);
    }
    writeln!(
        out.stderr,
        "ERROR: {dangling} edge(s) in this bundle name an endpoint memory the bundle does not \
         itself carry — a DANGLING artifact. `memory_links` carries `REFERENCES memories(id)`, \
         so the destination cannot materialise them and cannot invent the missing rows; they \
         were SKIPPED and every other row and edge was applied. Re-export from a binary \
         carrying the #3405 producer fix (an export no longer emits edges it withheld the \
         endpoint of), or pass --allow-dangling to accept the incomplete graph."
    )?;
    Ok(dangling)
}

/// v1.0.0 #2490 — decide the `import` exit code from the count of rows /
/// edges the destination could NOT faithfully reconstruct.
///
/// Pre-fix, `import` returned `Ok(())` unconditionally: a bundle in which
/// every memory was refused and every link silently vanished still reported
/// success. That is the #2444 false-success class on the RESTORE side, which
/// is strictly worse than on the backup side — it is the moment the operator
/// has already lost the original.
///
/// Covenant-honoured skips are deliberately NOT counted by the caller (see
/// the call sites): a destination forget tombstone and a dest-archived id are
/// the substrate doing its job, and they recur on every repeat restore.
pub(super) fn import_exit_code(refused: usize, out: &mut CliOutput<'_>) -> Result<i32> {
    if refused == 0 {
        return Ok(0);
    }
    writeln!(
        out.stderr,
        "ERROR: this import was INCOMPLETE — {refused} row(s)/edge(s) in the bundle could not \
         be applied (see the per-row reasons above). The destination does NOT hold a faithful \
         copy of the bundle. Exiting {} so a restore job cannot mistake it for a complete one \
         (#2490).",
        crate::export_scope::EXIT_EXPORT_INCOMPLETE
    )?;
    Ok(crate::export_scope::EXIT_EXPORT_INCOMPLETE)
}

/// v1.0.0 #2490 — deserialize the `links` array ELEMENT BY ELEMENT.
///
/// Returns the edges that parsed plus one operator-facing reason per edge
/// that did not. The pre-fix whole-array `unwrap_or_default()` meant one
/// bad edge silently discarded every good one; confining the failure keeps
/// the rest of the graph and makes the loss reportable.
pub(super) fn parse_links_leniently(
    raw: Option<&serde_json::Value>,
) -> (Vec<models::MemoryLink>, Vec<String>) {
    let mut parsed = Vec::new();
    let mut malformed = Vec::new();
    let Some(serde_json::Value::Array(items)) = raw else {
        return (parsed, malformed);
    };
    for (idx, item) in items.iter().enumerate() {
        match serde_json::from_value::<models::MemoryLink>(item.clone()) {
            Ok(link) => parsed.push(link),
            Err(e) => malformed.push(format!(
                "link[{idx}] {}->{}: refused — the bundle entry did not parse ({e}); \
                 the rest of the graph was still applied (#2490)",
                item.get("source_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<absent>"),
                item.get("target_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<absent>"),
            )),
        }
    }
    (parsed, malformed)
}

/// v1.0.0 #2490 — would applying `incoming` REPLACE a live, unmasked
/// destination row with a secret-screen-masked one?
///
/// Returns the operator-facing reason when the write would destroy readable
/// content, `None` when it is safe.
///
/// The check is deliberately narrow: masking is only a problem when it
/// OVERWRITES something better. A masked row landing where the destination
/// has nothing loses no information (the artifact is all that survives), and
/// a masked row landing on an already-masked row is a no-op. Both are
/// admitted.
///
/// # The probe NEVER aborts the import
///
/// `db::get` is pinned to [`crate::storage::DecryptFailurePolicy::FailClosed`]
/// (env #146), so a destination row whose at-rest envelope will not open
/// returns `Err`. Propagating that would let ONE poisoned destination row
/// abort the whole restore — the #2497 lesson about building a gate on a
/// full-row read. The probe therefore returns a PER-ROW refusal instead:
/// when the destination cannot be inspected we cannot prove the overwrite is
/// safe, so the masked incoming row is refused (fail-closed on the one row)
/// while every other row in the bundle still applies.
pub(super) fn redaction_would_clobber(
    conn: &rusqlite::Connection,
    incoming: &models::Memory,
) -> Option<String> {
    let placeholder = crate::secret_screen::REDACTION_PLACEHOLDER;
    if !incoming.content.contains(placeholder) && !incoming.title.contains(placeholder) {
        return None;
    }
    // The destination row this write would land on: same id first (the
    // ConflictMode::Merge upsert keys on `(title, namespace)`, but an id
    // collision is the more direct clobber).
    let by_id = match db::get(conn, &incoming.id) {
        Ok(row) => row,
        Err(e) => {
            return Some(format!(
                "the incoming row carries the secret-screen placeholder `{placeholder}`, and \
                 the destination row with the same id could not be read to check whether it \
                 holds unmasked content ({e}). Refusing this ONE row rather than risk \
                 persisting the mask over readable data; the rest of the bundle still \
                 applies (#2490)"
            ));
        }
    };
    let existing = match by_id {
        Some(row) => Some(row),
        None => match db::find_by_title_namespace(conn, &incoming.title, &incoming.namespace, None)
        {
            Ok(Some(id)) => match db::get(conn, &id) {
                Ok(row) => row,
                Err(e) => {
                    return Some(format!(
                        "the incoming row carries the secret-screen placeholder \
                         `{placeholder}`, and the colliding destination row {id} could not be \
                         read to check whether it holds unmasked content ({e}). Refusing this \
                         ONE row; the rest of the bundle still applies (#2490)"
                    ));
                }
            },
            Ok(None) => None,
            Err(e) => {
                return Some(format!(
                    "the incoming row carries the secret-screen placeholder `{placeholder}` \
                     and the destination collision probe failed ({e}). Refusing this ONE row; \
                     the rest of the bundle still applies (#2490)"
                ));
            }
        },
    };
    let existing = existing?;
    if existing.content.contains(placeholder) {
        return None;
    }
    Some(format!(
        "the incoming row's content carries the secret-screen placeholder `{placeholder}` \
         but the destination row {} holds unmasked content. Applying it would persist the \
         mask as the durable source of truth, destroying readable data that this import \
         cannot restore. Re-export from the source with AI_MEMORY_SECRET_SCREEN_MODE=off, \
         or delete the destination row first if the mask is intended (#2490)",
        existing.id
    ))
}
