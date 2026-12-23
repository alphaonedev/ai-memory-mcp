// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use rusqlite::Connection;

use super::envelopes::{
    MemoryEnvelope, TranscriptEnvelope, atom_ids_of_source, atom_of_for,
    build_atomisation_envelope, fetch_atomisation_signed_events_for, fetch_edges_for,
    fetch_signed_events_for, read_classified_for_bundle, walk_reflection_chain,
};
use super::signing::{hex_sha256, sign_manifest_if_keyed};
use super::{
    BUNDLE_SCHEMA_VERSION, BundleFiles, ExportForensicBundleArgs, MANIFEST_FILE_NAME, Manifest,
    ManifestFile,
};

/// In-memory variant of [`build`]. Returns the
/// path-keyed `BundleFiles` map ready to be serialised by either
/// [`write_ustar`] (production) or `pack_to_vec` (tests). Public so
/// the integration test suite can rebuild the same bundle twice and
/// diff the bytes without going through the filesystem.
pub fn build_files(
    conn: &Connection,
    args: &ExportForensicBundleArgs,
    generated_at: Option<&str>,
) -> Result<BundleFiles> {
    let generated_at: String = generated_at
        .map(ToString::to_string)
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

    // 1) Walk the reflects_on graph backward from memory_id to assemble
    //    the set of in-scope memory ids.
    let mut chain_ids = walk_reflection_chain(conn, &args.memory_id)?;

    // v0.7.0 WT-1-E — atomisation-chain expansion. When the target
    // memory (or any ancestor) is an archived source, fold its atoms
    // in. When the target is itself an atom, fold its parent source
    // in. Both directions are needed so an auditor sees the full
    // chain regardless of which "end" of it they queried by id.
    // The expansion is purely additive — reflections + atomisation
    // can coexist on the same memory.
    if args.include_atomisation_chain {
        let mut expanded = chain_ids.clone();
        for mid in &chain_ids {
            // Source → atoms (when this id is an archived source)
            for atom_id in atom_ids_of_source(conn, mid)? {
                if !expanded.contains(&atom_id) {
                    expanded.push(atom_id);
                }
            }
            // Atom → source (when this id is an atom)
            if let Some(parent_id) = atom_of_for(conn, mid)? {
                if !expanded.contains(&parent_id) {
                    expanded.push(parent_id.clone());
                    // Recursively pick up sibling atoms of that
                    // parent so the auditor sees the whole sibling
                    // cohort, not just the one atom that was the
                    // entry point.
                    for atom_id in atom_ids_of_source(conn, &parent_id)? {
                        if !expanded.contains(&atom_id) {
                            expanded.push(atom_id);
                        }
                    }
                }
            }
        }
        expanded.sort();
        chain_ids = expanded;
    }

    let mut files: BundleFiles = BTreeMap::new();

    // 2) Memory envelopes (target + ancestors when --include-reflections).
    //    The atomisation expansion above is preserved verbatim when
    //    --include-reflections=true; when --include-reflections=false
    //    the original reflects_on logic emits only the target row,
    //    but the atomisation enrichment is still attached to it.
    let memory_ids_to_emit: Vec<String> = if args.include_reflections {
        chain_ids.clone()
    } else if args.include_atomisation_chain {
        // Even without --include-reflections, emit the target's
        // atomisation cohort (source + sibling atoms) so the bundle
        // is self-contained for the substrate-visible chain.
        let mut ids = vec![args.memory_id.clone()];
        for atom_id in atom_ids_of_source(conn, &args.memory_id)? {
            if !ids.contains(&atom_id) {
                ids.push(atom_id);
            }
        }
        if let Some(parent) = atom_of_for(conn, &args.memory_id)? {
            if !ids.contains(&parent) {
                ids.push(parent.clone());
            }
            for atom_id in atom_ids_of_source(conn, &parent)? {
                if !ids.contains(&atom_id) {
                    ids.push(atom_id);
                }
            }
        }
        ids.sort();
        ids
    } else {
        vec![args.memory_id.clone()]
    };
    // v1.0.0 #10063 — classify EVERY in-scope row on its at-rest envelope
    // before any projection, and refuse the whole bundle with
    // `SEALED_EXPORT_REFUSED` when one is sealed: no bundle format carries
    // the envelope, so a sealed row is never decrypted into the tar and
    // never skipped. The refusal returns before `write_ustar` creates the
    // output file, so nothing partial is written.
    let in_scope = read_classified_for_bundle(conn, &memory_ids_to_emit)?;
    for mem in in_scope {
        let path = format!("memories/{}.json", mem.id);
        // v1.0.0 G28 (#1838) — forbidden-export-class gate (fail-closed),
        // FIRST + on the UN-redacted row so a class hit is always a DROP
        // (never softened to a mask by the secret screen redacting a PEM
        // block out first), unified with the CLI + HTTP export siblings.
        // A whole envelope whose content/metadata classifies as private
        // key material / master-threshold secret / governance signing key
        // / a producer-tagged biometric embedding is SKIPPED (never
        // bundled in the clear) and a signed refusal is emitted.
        // Structurally these live in the key-dir, not the DB, so a hit
        // means a mis-stored secret rode a memory row.
        // Fail-CLOSED on a serialize failure, mirroring `classify_memory`'s
        // `Err => PrivateKeyMaterial` DROP disposition in the CLI/HTTP
        // corpus screen (#2008 unification): an un-serializable row cannot
        // be screened for a forbidden export class, so it must never be
        // bundled in the clear. Practically unreachable (`Memory` carries no
        // fallible serializers — a non-finite f64 confidence serializes to
        // `null`, not an error), but the prior `unwrap_or(Null)` fail-OPENED
        // (Null classifies as clean → bundled), the opposite of both siblings.
        let record = match serde_json::to_value(&mem) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    memory_id = %mem.id,
                    error = %e,
                    "forensic export: row failed to serialize for export-class screening — dropping (fail-closed)"
                );
                continue;
            }
        };
        if crate::export_taxonomy::screen_export_value_audited(
            conn,
            &path,
            crate::identity::sentinels::DAEMON_PRINCIPAL,
            &record,
        )
        .is_some()
        {
            continue;
        }
        // v0.8.1 W1.3 (#1821 / gap G29) → v1.0.0 Gate-3 (#1844) — egress
        // credential screen (defense-in-depth) on the SURVIVOR. A secret
        // that PRE-DATES the write screen must not leak through a forensic
        // export; mask credential VALUES on the way out across EVERY
        // cleartext field — `content` AND `title` AND `tags` AND
        // non-carve-out `metadata` leaves — not `content` alone (the
        // pre-#1844 gap that cloned title/metadata verbatim). One
        // `redact_memory_for_storage` call = the same helper the CLI/HTTP
        // corpus screen uses. No-op unless screening was seeded non-`off`.
        let mem = crate::secret_screen::redact_memory_for_storage(&mem).unwrap_or(mem);
        let atomisation = if args.include_atomisation_chain {
            build_atomisation_envelope(conn, &mem)?
        } else {
            None
        };
        let env = MemoryEnvelope {
            id: mem.id.clone(),
            namespace: mem.namespace.clone(),
            title: mem.title.clone(),
            content: mem.content.clone(),
            tier: mem.tier.as_str().to_string(),
            memory_kind: format!("{:?}", mem.memory_kind).to_ascii_lowercase(),
            reflection_depth: mem.reflection_depth,
            created_at: mem.created_at.clone(),
            updated_at: mem.updated_at.clone(),
            metadata: mem.metadata.clone(),
            atomisation,
            // v0.7.0 Form 4 (issue #757) — fact-provenance fields
            // ride alongside the existing envelope shape. Citations
            // always lands (defaults to empty); source_uri /
            // source_span emit only when populated.
            citations: mem.citations.clone(),
            source_uri: mem.source_uri.clone(),
            source_span: mem.source_span,
            // v0.7.0 Form 5 (issue #758) — confidence-provenance
            // fields round-trip into the bundle so an auditor can
            // verify whether the `confidence` value was caller-
            // provided, auto-derived, calibrated, or decayed.
            confidence_source: mem.confidence_source,
            confidence_signals: mem.confidence_signals.clone(),
            confidence_decayed_at: mem.confidence_decayed_at.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&env).context("serialise MemoryEnvelope")?;
        files.insert(path, bytes);
    }

    // 3) Edge envelopes — every reflects_on / supersedes / derived_from
    //    edge whose source is in `chain_ids`. WT-1-E folds in
    //    `derives_from` (atom → parent) alongside the existing
    //    relations — see [`fetch_edges_for`]. When the
    //    `include_atomisation_chain` flag is unset, drop
    //    `derives_from` edges from the output so the auditor
    //    sees only the atom rows (the historical record stays
    //    in the substrate; the bundle just doesn't carry it).
    let edges_raw = fetch_edges_for(conn, &chain_ids)?;
    let edges: Vec<_> = if args.include_atomisation_chain {
        edges_raw
    } else {
        edges_raw
            .into_iter()
            .filter(|e| e.relation != crate::models::MemoryLinkRelation::DerivesFrom.as_str())
            .collect()
    };
    for edge in &edges {
        let bytes = serde_json::to_vec_pretty(edge).context("serialise EdgeEnvelope")?;
        // Lexicographic path so determinism survives row-order shuffling.
        // Path components are safe ASCII (uuid + relation name); no
        // sanitisation needed.
        let path = format!(
            "edges/{}__{}__{}.json",
            edge.source_id, edge.relation, edge.target_id
        );
        files.insert(path, bytes);
    }

    // 4) signed_events slice — every audit row whose agent_id matches
    //    a memory in the chain (the H5 convention is to use agent_id =
    //    actor's id; the memory_id is embedded in the payload).
    let mut event_ids_emitted: std::collections::HashSet<String> = std::collections::HashSet::new();
    let events = fetch_signed_events_for(conn, &chain_ids)?;
    for ev in &events {
        let bytes = serde_json::to_vec_pretty(ev).context("serialise SignedEventEnvelope")?;
        files.insert(format!("signed_events/{}.json", ev.id), bytes);
        event_ids_emitted.insert(ev.id.clone());
    }

    // v0.7.0 WT-1-E — atomisation-chain signed_events. Two event
    // shapes need to land in the bundle even when their agent_id is
    // not itself a memory id in the chain:
    //
    //   * `atomisation_complete` — the summary event the WT-1-B
    //     atomiser emits per source. Its `agent_id` is the calling
    //     agent's id (e.g. `ai:claude@host:pid-…`), not a memory
    //     id, so the H5-agent-id-match query above misses it.
    //   * `memory_link.created` for each `derives_from` atom→parent
    //     edge. Again the agent_id is the writer, not the memory.
    //
    // We fetch these explicitly by joining the memory_links table
    // (for the per-atom edge events) and by event_type +
    // payload_hash cross-reference (for the summary event). Both
    // sets are unioned with the existing agent-id-matched events,
    // de-duped, then emitted under the same path scheme.
    if args.include_atomisation_chain {
        let extra = fetch_atomisation_signed_events_for(conn, &chain_ids)?;
        for ev in &extra {
            if event_ids_emitted.contains(&ev.id) {
                continue;
            }
            let bytes = serde_json::to_vec_pretty(ev).context("serialise SignedEventEnvelope")?;
            files.insert(format!("signed_events/{}.json", ev.id), bytes);
            event_ids_emitted.insert(ev.id.clone());
        }
    }

    // 5) Transcript union (per L2-4) when --include-transcripts.
    if args.include_transcripts {
        let entries =
            crate::transcripts::replay::replay_transcript_union(conn, &args.memory_id, None)
                .context("replay_transcript_union for bundle")?;

        // Dedup by transcript id (replay_transcript_union already
        // dedups, but defensive coding here keeps the manifest stable
        // if the upstream contract loosens).
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for entry in &entries {
            if !seen.insert(entry.meta.id.clone()) {
                continue;
            }
            // Gather every memory_id that linked to this transcript
            // (deterministic order via sort).
            let mut linked: Vec<String> = entries
                .iter()
                .filter(|e| e.meta.id == entry.meta.id)
                .map(|e| e.memory_id.clone())
                .collect();
            linked.sort();
            linked.dedup();

            let env = TranscriptEnvelope {
                id: entry.meta.id.clone(),
                namespace: entry.meta.namespace.clone(),
                created_at: entry.meta.created_at.clone(),
                expires_at: entry.meta.expires_at.clone(),
                compressed_size: entry.meta.compressed_size,
                original_size: entry.meta.original_size,
                linked_memory_ids: linked,
            };
            let meta_bytes =
                serde_json::to_vec_pretty(&env).context("serialise TranscriptEnvelope")?;
            files.insert(format!("transcripts/{}.json", entry.meta.id), meta_bytes);

            if let Some(content) = crate::transcripts::storage::fetch(conn, &entry.meta.id)
                .context("fetch transcript content for bundle")?
            {
                // #1845 (security review S3, CWE-312) — mask any credential in
                // the raw transcript body on egress, identical to the memory
                // content mask above; a secret pasted into a captured turn must
                // not leak verbatim into the signed bundle handed to an auditor.
                let screened =
                    crate::secret_screen::redact_for_storage(&content).unwrap_or(content);
                files.insert(
                    format!("transcripts/{}.content", entry.meta.id),
                    screened.into_bytes(),
                );
            }
        }
    }

    // 6) Embed the L1-3 verify-reflection-chain JSON as verification.json.
    //    Pass `generated_at` through so the embedded report's
    //    timestamp matches the manifest's — keeps the bundle
    //    reproducible per #670's "byte-identical mod timestamp"
    //    acceptance criterion (the manifest's `generated_at` is the
    //    one legitimate non-deterministic field).
    let report = crate::forensic::chain_verify::build_chain_report_at(
        conn,
        &args.memory_id,
        true,
        Some(&generated_at),
    )
    .context("build_chain_report for bundle")?;
    let verification_bytes =
        serde_json::to_vec_pretty(&report).context("serialise chain report")?;
    files.insert("verification.json".to_string(), verification_bytes);

    // 7) Build the manifest (every file EXCEPT manifest.json itself
    //    contributes to the SHA-256 index) and sign it.
    let mut manifest = Manifest {
        schema_version: BUNDLE_SCHEMA_VERSION,
        memory_id: args.memory_id.clone(),
        generated_at,
        include_reflections: args.include_reflections,
        include_transcripts: args.include_transcripts,
        files: files
            .iter()
            .map(|(p, body)| ManifestFile {
                path: p.clone(),
                size: body.len() as u64,
                sha256: hex_sha256(body),
            })
            .collect(),
        signer_agent_id: None,
        signature: None,
    };

    // 8) Sign the manifest with the operator's keypair, if one is on
    //    disk. The signature commits to a canonical concatenation of
    //    every file's path + size + sha256 (the rest of the manifest
    //    fields are reconstructible from the tarball at verify time).
    if let Some((agent_id, sig_b64)) = sign_manifest_if_keyed(&manifest)? {
        manifest.signer_agent_id = Some(agent_id);
        manifest.signature = Some(sig_b64);
    }

    let manifest_bytes = serde_json::to_vec_pretty(&manifest).context("serialise Manifest")?;
    files.insert(MANIFEST_FILE_NAME.to_string(), manifest_bytes);

    Ok(files)
}
