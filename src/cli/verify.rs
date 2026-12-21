// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory verify-reflection-chain` — external verifier for
//! reflection chains (procurement-grade audit tool, v0.7.0 L1-3).
//!
//! Walks the `reflects_on` edges backward from the supplied memory to
//! depth 0, verifies each Ed25519 signature (when present) using the
//! `identity::verify` infrastructure, optionally checks `signed_events`
//! creation entries, and emits a structured chain-integrity report.
//!
//! ## Exit codes
//!
//! - `0` — chain fully verified (or no signatures present and
//!   `bounded_status != "exceeded_cap"`), the root's content-id is
//!   verified or was not checked (no genesis or no cid), and (with
//!   `--cid`) no swept row mismatched or was unreadable.
//! - `1` — the root memory was not found (#3436), or the arguments are
//!   wrong (a caller error).
//! - `2` — verification failed: at least one edge failed signature
//!   verification, the chain exceeds its namespace
//!   `max_reflection_depth` cap, (#9505) the root's content-id
//!   genesis mismatches its cid or cannot be read, (#9634) the
//!   `--cid` sweep found a mismatched or unreadable row, or (#9505) an
//!   input could not be read at all (the database, the root row, the
//!   chain or the sweep query): one UNREADABLE document naming the
//!   stage and the `error_class` is printed.
//!
//! ## Output formats
//!
//! - `--format text` (default) — human-readable report printed to
//!   stdout: exactly one summary line, and (#9636) every stored value
//!   escaped and bounded by [`Printed`].
//! - `--format json` — structured `AgenticMem Attest` tier evidence
//!   packet serialised as ONE JSON document (the `--cid` sweep is its
//!   optional `cid_sweep` field).

pub(crate) use crate::forensic::chain_verify::{chain, report};
mod cid_sweep;
mod print;

#[cfg(test)]
mod test_helpers;
#[cfg(test)]
mod tests_chain;
#[cfg(test)]
mod tests_print;
#[cfg(test)]
mod tests_unreadable;

use std::path::Path;

use anyhow::{Context, Result};

use crate::cli::CliOutput;

pub use self::chain::{build_chain_report, build_chain_report_at};
pub use self::cid_sweep::run_cid_sweep;
pub use self::print::{MAX_PRINTED_FIELD_CHARS, Printed};
pub use self::report::{
    ChainReport, CidSweepReport, EdgeResult, GenesisReadErrorClass, MAX_SWEEP_DETAIL_ROWS,
    ReadFault, ReadStage, RootCidCheck, SignedEventSummary, UnreadableRow,
};

use self::cid_sweep::{CID_SWEEP_SQL, run_cid_sweep_query};
use self::print::{EDGE_ID_PREFIX_CHARS, UNREADABLE_ID_LABEL, json_for_terminal};
use self::report::check_root_cid;

// ─────────────────────────────────────────────────────────────────────
// CLI argument struct (consumed by daemon_runtime)
// ─────────────────────────────────────────────────────────────────────

/// Arguments for `ai-memory verify-reflection-chain`.
#[derive(clap::Args, Debug)]
pub struct VerifyChainArgs {
    /// Memory id to start the chain walk from.
    pub memory_id: String,

    /// Output format: `json` or `text`.
    #[arg(long, value_name = "FORMAT", default_value = "text")]
    pub format: String,

    /// Include `signed_events` creation entries in the report.
    #[arg(long)]
    pub include_signed_events: bool,

    /// v0.9.0 G8 (#1825) — opt-in fleet-wide content-id (cid) sweep:
    /// recompute every stamped memory's BLAKE3 address from its stored
    /// `cid_genesis` pre-image and report matches / mismatches. Detects
    /// partial corruption of `cid` / `cid_genesis`. Never mutates. #9634:
    /// the sweep runs before anything is printed and is part of the one
    /// verdict: a mismatched row or a row whose columns do not decode makes
    /// `ok` false and the exit code `2`. `AI_MEMORY_CID_ENFORCE=1` raises
    /// the log level of a mismatch to `WARN`.
    #[arg(long)]
    pub cid: bool,
}

// ─────────────────────────────────────────────────────────────────────
// Text renderer
// ─────────────────────────────────────────────────────────────────────

/// #9636 — every stored value below goes through [`Printed`]; the verdict
/// and the counts are the verb's own values.
pub(super) fn render_text(report: &ChainReport, out: &mut CliOutput<'_>) -> Result<()> {
    writeln!(
        out.stdout,
        "verify-reflection-chain: root={} memories={} depth={} edges={} failed={} ok={}",
        Printed::field(&report.root_id),
        report.n_memories,
        report.chain_depth,
        report.edges.len(),
        report.edges_failed,
        report.ok,
    )?;
    writeln!(out.stdout, "bounded_status: {}", report.bounded_status)?;
    writeln!(out.stdout, "generated_at:   {}", report.generated_at)?;
    // v0.9.0 G8 (#1825) / #9505 — the root's content-id verdict, decided
    // before this function runs. Not checked = no line.
    match &report.root_cid {
        Some(RootCidCheck::Verified { cid }) => {
            writeln!(out.stdout, "cid_verified:   true ({})", Printed::field(cid))?;
        }
        Some(RootCidCheck::Mismatch { cid }) => {
            writeln!(
                out.stdout,
                "cid_verified:   false ({})",
                Printed::field(cid)
            )?;
        }
        Some(RootCidCheck::Unreadable { error_class }) => writeln!(
            out.stdout,
            "cid_verified:   unreadable ({})",
            error_class.label()
        )?,
        None => {}
    }

    if !report.max_reflection_depth_per_namespace.is_empty() {
        writeln!(out.stdout, "\nmax_reflection_depth per namespace:")?;
        let mut ns_vec: Vec<_> = report.max_reflection_depth_per_namespace.iter().collect();
        ns_vec.sort_by_key(|(ns, _)| ns.as_str());
        for (ns, depth) in ns_vec {
            writeln!(out.stdout, "  {}: {depth}", Printed::field(ns))?;
        }
    }

    if !report.edges.is_empty() {
        writeln!(out.stdout, "\nedges:")?;
        for e in &report.edges {
            let status = if e.verified { "OK" } else { "FAIL" };
            // Char-boundary prefixes (OWNERSHIP-15): a byte slice of a
            // stored id could split a multi-byte character and panic.
            write!(
                out.stdout,
                "  [{status}] {} -> {}  attest={}",
                Printed::prefix(&e.source_id, EDGE_ID_PREFIX_CHARS),
                Printed::prefix(&e.target_id, EDGE_ID_PREFIX_CHARS),
                Printed::field(&e.attest_level),
            )?;
            if let Some(ref reason) = e.failure_reason {
                let reason = Printed::field(reason);
                write!(out.stdout, "  reason=\"{reason}\"")?;
            }
            writeln!(out.stdout)?;
        }
    }

    if !report.signed_events.is_empty() {
        writeln!(
            out.stdout,
            "\nsigned_events ({} rows):",
            report.signed_events.len()
        )?;
        for ev in &report.signed_events {
            writeln!(
                out.stdout,
                "  {} | {} | {} | sig={}",
                Printed::field(&ev.event_id),
                Printed::field(&ev.event_type),
                Printed::field(&ev.timestamp),
                if ev.signature_present { "yes" } else { "no" }
            )?;
        }
    }

    // #9634 — the `--cid` sweep, decided before this function runs.
    if let Some(sweep) = &report.cid_sweep {
        writeln!(
            out.stdout,
            "cid sweep: checked={} verified={} mismatched={} unreadable={} unverifiable={}",
            sweep.checked,
            sweep.cid_verified,
            sweep.cid_mismatched,
            sweep.cid_unreadable,
            sweep.cid_unverifiable
        )?;
        for m in &sweep.mismatches {
            writeln!(out.stdout, "  MISMATCH {}", Printed::field(m))?;
        }
        for row in &sweep.unreadable {
            writeln!(
                out.stdout,
                "  UNREADABLE {} ({})",
                Printed::field(row.id.as_deref().unwrap_or(UNREADABLE_ID_LABEL)),
                row.error_class.label()
            )?;
        }
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────
// Entry point called by daemon_runtime dispatch
// ─────────────────────────────────────────────────────────────────────

/// Run the `verify-reflection-chain` subcommand against the SQLite DB at
/// `db_path`. Returns an exit code: `0` if the chain is intact, `1` if the
/// root memory does not exist, `2` if the chain is broken.
///
/// v1.0.0 #3436 — the `1` (NOT FOUND) arm is new. Before it, an unknown
/// root produced an empty walk whose `ok` predicate was vacuously true, so
/// the verb answered `ok: true` / exit 0 about a memory it had never found.
/// "I could not find it" and "I checked it and it is broken" are different
/// answers and a CI gate must be able to tell them apart.
///
/// v0.7.0 G-PHASE-E-4 (#709) — raised the failure exit code from `1`
/// to `2`. The previous `1` was indistinguishable from CLI argument
/// errors / unwrap panics under shell error trapping; `2` is the
/// conventional "verification failed" code (matches the convention
/// raised on `verify-forensic-bundle` in the same fold) and aligns
/// with the new top-line `ok` field in [`ChainReport`].
///
/// #9505 (3-agent vote (71472661), ruling fe96bc17) — an input that cannot
/// be read (the database, the root row, the chain, the `--cid` sweep query)
/// is UNREADABLE: one document naming the stage and the error class, exit
/// `2`. It is never the generic `Err` path, which `main` turns into exit 1.
///
/// # Errors
///
/// Propagates only a failure to write the report to `out`.
pub fn run(db_path: &Path, args: &VerifyChainArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    run_with_sweep_sql(db_path, args, out, CID_SWEEP_SQL)
}

/// [`run`] with the `--cid` sweep query given (the unit cells pass a query
/// that cannot be prepared or stepped).
fn run_with_sweep_sql(
    db_path: &Path,
    args: &VerifyChainArgs,
    out: &mut CliOutput<'_>,
    sweep_sql: &str,
) -> Result<i32> {
    let json = args.format.to_ascii_lowercase() == "json";
    let root_id = args.memory_id.as_str();
    let conn = match crate::db::open(db_path) {
        Ok(conn) => conn,
        Err(err) => {
            return report_unreadable(out, json, root_id, ReadFault::of(ReadStage::Open, &err));
        }
    };

    // v1.0.0 #3436 — REFUSE an unknown root instead of certifying it.
    //
    // `build_chain_report` walks outward from `root_id`; a root that does
    // not exist simply yields an empty walk, whose `ok` predicate
    // (`edges_failed == 0 && bounded_status != "exceeded_cap"`) is
    // vacuously TRUE. So `verify-reflection-chain <typo>` reported
    // `ok: true` and exited 0 — a verifier that answers "verified" about
    // a memory it never found is the worst failure mode a verifier has,
    // and it is exactly what a CI gate would trust.
    //
    // The existence check lives HERE, at the CLI entry point, rather than
    // inside `build_chain_report`: the forensic-bundle builder calls that
    // same function for a root it has already resolved, and turning a
    // missing row into a hard error there would change bundle semantics
    // for no benefit.
    //
    // Exit 1 = NOT FOUND, deliberately distinct from exit 2 = verification
    // FAILED (#709). "I could not find it" and "I checked it and it is
    // broken" are different answers and a script must be able to tell them
    // apart.
    let root = match crate::db::get(&conn, root_id) {
        Ok(root) => root,
        Err(err) => {
            return report_unreadable(out, json, root_id, ReadFault::of(ReadStage::Root, &err));
        }
    };
    if root.is_none() {
        if json {
            let payload = serde_json::json!({
                "ok": false,
                "root_id": args.memory_id,
                "not_found": true,
                "error": crate::errors::msg::not_found(&args.memory_id),
            });
            let payload = serde_json::to_string_pretty(&payload)?;
            writeln!(out.stdout, "{}", json_for_terminal(&payload)?)?;
        } else {
            writeln!(
                out.stderr,
                "{}",
                Printed::field(&crate::errors::msg::not_found(&args.memory_id))
            )?;
        }
        return Ok(1);
    }

    // #9505 (3-agent vote (71472661), B + J1) — the root content-id check
    // runs BEFORE anything is printed, in both modes, and folds into the ONE
    // final `ok` that the summary, the JSON and the exit code all read. The
    // root row is the one resolved above: no second read, nothing swallowed.
    // #9634 — the `--cid` sweep runs here too, before any output, and is
    // embedded in the same report: one JSON document, one summary line.
    let root_cid = root.as_ref().and_then(|row| check_root_cid(&conn, row));
    let cid_sweep = if args.cid {
        match run_cid_sweep_query(&conn, sweep_sql) {
            Ok(sweep) => Some(sweep),
            Err(fault) => return report_unreadable(out, json, root_id, fault),
        }
    } else {
        None
    };
    let report = match build_chain_report(&conn, root_id, args.include_signed_events) {
        Ok(report) => report.with_root_cid(root_cid).with_cid_sweep(cid_sweep),
        Err(err) => {
            return report_unreadable(out, json, root_id, ReadFault::of(ReadStage::Chain, &err));
        }
    };

    if json {
        let payload = serde_json::to_string_pretty(&report).context("serialise chain report")?;
        writeln!(out.stdout, "{}", json_for_terminal(&payload)?)?;
    } else {
        render_text(&report, out)?;
    }
    match &report.root_cid {
        Some(RootCidCheck::Mismatch { cid }) => writeln!(
            out.stderr,
            "verify-reflection-chain: root content-id mismatch (cid {}): the stored genesis \
             is not the pre-image of the cid; verification failed",
            Printed::field(cid)
        )?,
        Some(RootCidCheck::Unreadable { error_class }) => writeln!(
            out.stderr,
            "verify-reflection-chain: root content-id genesis unreadable ({}); verification failed",
            error_class.label()
        )?,
        Some(RootCidCheck::Verified { .. }) | None => {}
    }
    if let Some(sweep) = report.cid_sweep.as_ref().filter(|s| !s.passes()) {
        writeln!(
            out.stderr,
            "verify-reflection-chain: cid sweep failed (mismatched={} unreadable={}); \
             verification failed",
            sweep.cid_mismatched, sweep.cid_unreadable
        )?;
    }

    // Exit code mirrors `report.ok`. The predicate is
    // `edges_failed == 0 && bounded_status != "exceeded_cap"` AND (#9505)
    // a checked root content-id is `verified` AND (#9634) the `--cid`
    // sweep, when asked for, found no mismatched and no unreadable row. A
    // failed check is a failed verification, exit 2, never the generic
    // `Err` path, which `main` turns into exit 1 = NOT FOUND's code. It is
    // set once, by `with_root_cid` and `with_cid_sweep`, before anything
    // was printed. An input that could not be read returned above through
    // `report_unreadable` (exit 2, one document); the only `Err` left is a
    // failure to write to `out`.
    if report.ok { Ok(0) } else { Ok(2) }
}

/// #9505 — print the ONE UNREADABLE document for `fault` and return exit
/// `2`. JSON mode prints one object (`ok` false, `root_id`, `unreadable`
/// with the stage and error class); text mode prints one summary line. Both
/// streams carry fixed labels only, plus the caller's root id through the
/// terminal funnels.
fn report_unreadable(
    out: &mut CliOutput<'_>,
    json: bool,
    root_id: &str,
    fault: ReadFault,
) -> Result<i32> {
    if json {
        let payload = serde_json::json!({
            "ok": false,
            "root_id": root_id,
            "unreadable": fault,
        });
        let payload = serde_json::to_string_pretty(&payload).context("serialise unreadable")?;
        writeln!(out.stdout, "{}", json_for_terminal(&payload)?)?;
    } else {
        writeln!(
            out.stdout,
            "verify-reflection-chain: root={} unreadable={} error_class={} ok=false",
            Printed::field(root_id),
            fault.stage.label(),
            fault.error_class.label()
        )?;
    }
    writeln!(
        out.stderr,
        "verify-reflection-chain: {fault}; verification failed"
    )?;
    Ok(2)
}

// ─────────────────────────────────────────────────────────────────────
// Unit tests
// ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use rusqlite::params;
    use tempfile::TempDir;

    use super::chain::verify_edge;
    use super::test_helpers::{insert_mem, open_test_db};
    use super::tests_print::hidden_list;
    use crate::identity::keypair as kp_mod;
    use crate::identity::sign;

    /// #9636 — `ai-memory verify` text mode prints each code point of the
    /// list inside a failure reason as an escape, on the exact edge line, and
    /// keeps the `reason="{reason}"` literal the stale-contract gate reads
    /// (#9660: the gate takes `reason="` out of that literal).
    #[test]
    fn render_text_escapes_every_hidden_list_code_point_in_reason_9636() {
        const EDGE_LINE: &str = "  [FAIL] src-id-l -> tgt-id-l  attest=self_signed  reason=";
        let list = hidden_list();
        let edge = |reason: String| EdgeResult {
            source_id: "src-id-long-1234".to_string(),
            target_id: "tgt-id-long-5678".to_string(),
            signature_hex: Some("aabb".to_string()),
            attest_level: "self_signed".to_string(),
            verified: false,
            failure_reason: Some(reason),
        };
        let mut edges = vec![edge("tampered".to_string())];
        edges.extend(list.iter().map(|c| edge(format!("x{c}y"))));
        let report = ChainReport {
            ok: false,
            root_id: "0123456789abcdef0123".to_string(),
            n_memories: 2,
            chain_depth: 1,
            edges_verified: 0,
            edges_failed: edges.len(),
            edges,
            max_reflection_depth_per_namespace: std::collections::HashMap::new(),
            bounded_status: "within_cap".to_string(),
            root_cid: None,
            cid_sweep: None,
            signed_events: vec![],
            generated_at: "2026-05-13T00:00:00Z".to_string(),
        };
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
        render_text(&report, &mut out).expect("render");
        let s = String::from_utf8(stdout).expect("utf-8");
        let got: Vec<&str> = s.lines().filter(|l| l.starts_with("  [FAIL]")).collect();
        let mut want = vec![format!("{EDGE_LINE}\"tampered\"")];
        want.extend(
            list.iter()
                .map(|&c| format!("{EDGE_LINE}\"x\\u{{{:x}}}y\"", u32::from(c))),
        );
        assert_eq!(got, want);

        // The literal itself, split here so this cell does not match itself.
        let pinned = ["write!(out.stdout, \"  reason=\\\"{", "reason}\\\"\")?;"].concat();
        assert_eq!(
            include_str!("verify.rs").matches(pinned.as_str()).count(),
            1,
            "{pinned}"
        );
    }

    #[test]
    fn tampered_sig_edge_marked_failed() {
        // Serialise the `AI_MEMORY_KEY_DIR` mutation on the crate-global env
        // lock so it cannot race keypair/cli::store/governance tests that
        // also stomp this process-wide var. #626 Layer-3.
        let _g = kp_mod::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tmp = TempDir::new().unwrap();
        let keys_tmp = crate::identity::test_key_dir::private_tempdir();
        let (conn, _) = open_test_db(&tmp);

        let agent = kp_mod::generate("tester-l13").expect("gen");
        kp_mod::save(&agent, keys_tmp.path()).expect("save");

        let d0 = insert_mem(&conn, "ns", 0);
        let d1 = insert_mem(&conn, "ns", 1);

        let now = Utc::now().to_rfc3339();
        let link = sign::SignableLink {
            src_id: &d1,
            dst_id: &d0,
            relation: "reflects_on",
            observed_by: Some(&agent.agent_id),
            created_at: Some(&now),
            valid_from: Some(&now),
            valid_until: None,
        };
        let mut sig = sign::sign(&agent, &link).expect("sign");
        sig[0] ^= 0x01; // tamper

        conn.execute(
            "INSERT OR IGNORE INTO memory_links \
             (source_id, target_id, relation, created_at, valid_from, \
              signature, observed_by, attest_level) \
             VALUES (?1, ?2, 'reflects_on', ?3, ?3, ?4, ?5, 'self_signed')",
            params![d1, d0, now, sig, agent.agent_id],
        )
        .expect("insert tampered");

        // Point key lookup at the test key dir.
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", keys_tmp.path());
        }
        let report = build_chain_report(&conn, &d1, false).expect("report");
        unsafe {
            std::env::remove_var("AI_MEMORY_KEY_DIR");
        }

        assert_eq!(report.edges_failed, 1, "tampered edge must count as failed");
        assert!(
            report.edges[0].failure_reason.is_some(),
            "tampered edge must carry a reason"
        );
    }

    #[test]
    fn verify_edge_signed_with_unknown_agent_fails() {
        // Force `lookup_peer_public_key` to return None by pointing the
        // key dir at a fresh empty tempdir.
        // Serialise on the crate-global env lock so the `AI_MEMORY_KEY_DIR`
        // mutation cannot race sibling tests that share this var. #626 Layer-3.
        let _g = kp_mod::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let keys_tmp = crate::identity::test_key_dir::private_tempdir();
        // SAFETY: this test mutates a process-wide env var; the helper
        // chain assumes no concurrent test relies on the previous value
        // during this assertion.
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", keys_tmp.path());
        }
        let sig = vec![0xff; 64];
        let (verified, reason, _) = verify_edge(
            "src",
            "tgt",
            Some(&sig),
            Some("never-enrolled-agent"),
            None,
            None,
            None,
            "self_signed",
        );
        unsafe {
            std::env::remove_var("AI_MEMORY_KEY_DIR");
        }
        assert!(!verified);
        let reason = reason.expect("reason set");
        assert!(reason.contains("no public key enrolled"), "got: {reason}");
    }
}
