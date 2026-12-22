// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 [#2402] + Epic #10646 (`G-13b`, `G-13c`) —
//! `ai-memory quarantine list | release <id> | release --subtree <root_id>`:
//! the OPERATOR surface for the quarantine & contamination route-OUT.
//!
//! * `quarantine list` — what is being held. Identifying metadata only, never
//!   `content` (see [`crate::models::QuarantinedMemory`]).
//! * `quarantine release <id>` — release one quarantined or contaminated row,
//!   appending `memory.dequarantined` or `swarm.decontaminate` in ONE
//!   transaction on BOTH SQLite and PostgreSQL 19.0.
//! * `quarantine release --subtree <root_id>` — atomically decontaminate a
//!   contaminated subtree rooted at `<root_id>` (walking `contaminated_from`
//!   and `derives_from` lineage up to `--max-depth`), restoring each row's
//!   `prior_lifecycle_state`, stripping `metadata.contamination`, and
//!   appending ONE signed `swarm.decontaminate` audit event binding all
//!   released ids in the SAME transaction (`--dry-run` previews with zero
//!   writes).
//! * `--operator-key <path>` (`G-13c`) — optional Ed25519 operator private
//!   signing key (mode `0600`, 32-byte seed) to attest `swarm.decontaminate`
//!   with key-fingerprint attribution and strict verification (falls back
//!   cleanly to the daemon key when omitted).
//!
//! [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
//! [#1948]: https://github.com/alphaonedev/ai-memory-mcp/issues/1948

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde_json::json;

use crate::cli::CliOutput;
use crate::storage::decontaminate::{
    OperatorDecontaminateKey, SubtreeDecontaminateReport, clamp_subtree_depth,
};

/// Default page size for `quarantine list`. A quarantine backlog under a
/// federation storm can be large, and an unbounded operator read is its own
/// availability hazard; the operator raises it with `--limit` when needed.
pub use crate::models::vocab::QUARANTINE_DEFAULT_LIST_LIMIT as DEFAULT_LIST_LIMIT;

/// `ai-memory quarantine` — operator inspection + release of quarantined and
/// contaminated rows.
#[derive(Args)]
pub struct QuarantineArgs {
    /// Operate against a `postgres://…` SAL store instead of the local
    /// sqlite `--db` path, so an enterprise-tier deployment has the same
    /// verb. Requires a binary built with `--features sal`.
    #[arg(long, global = true, value_name = "URL")]
    pub store_url: Option<String>,
    #[command(subcommand)]
    pub action: QuarantineAction,
}

/// `ai-memory quarantine` sub-subcommands.
#[derive(Subcommand)]
pub enum QuarantineAction {
    /// List the memories currently held in quarantine or contamination. Read-only.
    List {
        /// Restrict the listing to one namespace.
        #[arg(long)]
        namespace: Option<String>,
        /// Optional lifecycle state filter (`quarantined` or `contaminated`).
        #[arg(long)]
        state: Option<String>,
        /// Maximum rows to return.
        #[arg(long, default_value_t = DEFAULT_LIST_LIMIT)]
        limit: i64,
    },
    /// Release one quarantined/contaminated memory, OR atomically decontaminate
    /// a contaminated subtree (`--subtree <root_id>`). Appends a signed audit
    /// row in the same transaction. Idempotent on already-open rows.
    Release {
        /// Single memory id to release (mutually exclusive with `--subtree`).
        #[arg(
            value_name = "ID",
            required_unless_present = "subtree",
            conflicts_with = "subtree"
        )]
        id: Option<String>,
        /// Atomically decontaminate a contaminated subtree rooted at `<ROOT_ID>`
        /// (walks `contaminated_from` and `derives_from` lineage in one transaction).
        #[arg(long, value_name = "ROOT_ID", conflicts_with = "id")]
        subtree: Option<String>,
        /// Maximum lineage depth to traverse for `--subtree` (clamped to server ceiling).
        #[arg(long = "max-depth", value_name = "N", requires = "subtree")]
        max_depth: Option<usize>,
        /// Preview `--subtree` decontamination with zero writes and no audit row.
        #[arg(long = "dry-run", requires = "subtree")]
        dry_run: bool,
        /// Optional path to an Ed25519 operator private signing key (mode 0600,
        /// 32-byte seed) to attest the `swarm.decontaminate` audit event instead
        /// of the daemon key (#10646 G-13c).
        #[arg(long = "operator-key", value_name = "PATH")]
        operator_key: Option<PathBuf>,
        /// #9150 — optional SHA-256 hex digest of the reviewed content; refuses
        /// single-row release if the stored content changed since operator review.
        #[arg(long)]
        expected_content_hash: Option<String>,
    },
}

/// Render a listing as the CLI result payload.
fn list_payload(rows: &[crate::models::QuarantinedMemory]) -> serde_json::Value {
    json!({
        "count": rows.len(),
        (crate::models::field_names::QUARANTINED): rows,
    })
}

/// Render a single-row release outcome as the CLI result payload.
fn release_payload(
    id: &str,
    released: bool,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> serde_json::Value {
    let mut payload = json!({
        "id": id,
        "released": released,
        "note": if released {
            "released to lifecycle_state=open; a memory.dequarantined signed audit row was appended"
        } else {
            "no change: that id is not currently quarantined (already released, never quarantined, or unknown id)"
        },
    });
    if let (Some(key), Some(obj)) = (operator_key, payload.as_object_mut()) {
        obj.insert(
            crate::storage::decontaminate::SIGNER_KEY_ID_KEY.to_string(),
            json!(key.signer_key_id()),
        );
    }
    payload
}

/// Render an atomic subtree decontamination report as the CLI result payload.
fn subtree_release_payload(report: &SubtreeDecontaminateReport) -> Result<serde_json::Value> {
    let mut val = serde_json::to_value(report)?;
    if let Some(obj) = val.as_object_mut() {
        let note = if report.dry_run {
            format!(
                "dry-run preview: would decontaminate {} row(s) rooted at {} (zero writes)",
                report.released_count, report.root_id
            )
        } else if report.released_count > 0 {
            format!(
                "decontaminated {} row(s) rooted at {}; one swarm.decontaminate signed audit row was appended",
                report.released_count, report.root_id
            )
        } else {
            "no change: no contaminated rows found in subtree (already open, unknown id, or system-only)"
                .to_string()
        };
        obj.insert("note".to_string(), json!(note));
    }
    Ok(val)
}

/// Load the optional `--operator-key` fail-closed before touching any store.
fn load_optional_operator_key(path: Option<&Path>) -> Result<Option<OperatorDecontaminateKey>> {
    path.map(crate::storage::decontaminate::load_operator_decontaminate_key)
        .transpose()
        .context("quarantine: load --operator-key")
}

/// Run the verb against the LOCAL sqlite database.
///
/// # Errors
///
/// Bubbles a database open / query failure, operator-key load failure, or a
/// write failure from the audited release path.
pub fn run(
    db_path: &Path,
    args: &QuarantineArgs,
    cli_agent_id: Option<&str>,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let agent_id = crate::identity::resolve_agent_id(cli_agent_id, None)
        .context("quarantine: resolve caller agent id")?;
    let agent_id = agent_id.as_str();
    match &args.action {
        QuarantineAction::List {
            namespace,
            state,
            limit,
        } => {
            let conn = crate::db::open(db_path)
                .with_context(|| format!("quarantine: open db at {}", db_path.display()))?;
            let rows = crate::db::list_quarantined_by_state(
                &conn,
                namespace.as_deref(),
                state.as_deref(),
                *limit,
            )
            .context("quarantine: list quarantined memories")?;
            crate::cli::rules::emit_ok(json_out, out, "quarantine.list", &list_payload(&rows))
        }
        QuarantineAction::Release {
            id,
            subtree,
            max_depth,
            dry_run,
            operator_key,
            expected_content_hash,
        } => {
            let loaded_key = load_optional_operator_key(operator_key.as_deref())?;
            let mut conn = crate::db::open(db_path)
                .with_context(|| format!("quarantine: open db at {}", db_path.display()))?;
            if let Some(root_id) = subtree.as_deref() {
                let depth = clamp_subtree_depth(*max_depth);
                let report = crate::db::decontaminate::decontaminate_subtree_sqlite(
                    &mut conn,
                    root_id,
                    depth,
                    agent_id,
                    *dry_run,
                    loaded_key.as_ref(),
                )
                .context("quarantine: decontaminate subtree")?;
                let payload = subtree_release_payload(&report)?;
                return crate::cli::rules::emit_ok(
                    json_out,
                    out,
                    "quarantine.release_subtree",
                    &payload,
                );
            }
            let target_id = id
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("quarantine release: id or --subtree required"))?;
            if let Some(expected) = expected_content_hash
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Some(row) = crate::db::get_any(&conn, target_id)
                    .context("quarantine: read row for content-hash verification")?
                && !crate::federation::peer_reputation::content_hash_matches(&row.content, expected)
            {
                anyhow::bail!(
                    "quarantine release refused (#9150): stored content hash does not match --expected-content-hash"
                );
            }
            let released = crate::db::decontaminate::operator_dequarantine_with_key_sqlite(
                &mut conn,
                target_id,
                agent_id,
                loaded_key.as_ref(),
            )
            .context("quarantine: release quarantined memory")?;
            crate::cli::rules::emit_ok(
                json_out,
                out,
                "quarantine.release",
                &release_payload(target_id, released, loaded_key.as_ref()),
            )
        }
    }
}

/// Run the verb against a SAL store (the `--store-url postgres://…` path), so
/// the enterprise tier has the SAME operator surface as sqlite. Both branches
/// land the same audit row, on their own backend, inside the same transaction
/// as the state change.
///
/// # Errors
///
/// Bubbles operator-key load errors or the adapter error.
#[cfg(feature = "sal")]
pub async fn run_store(
    store: &dyn crate::store::MemoryStore,
    args: &QuarantineArgs,
    cli_agent_id: Option<&str>,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let agent_id = crate::identity::resolve_agent_id(cli_agent_id, None)
        .context("quarantine: resolve caller agent id")?;
    match &args.action {
        QuarantineAction::List {
            namespace,
            state,
            limit,
        } => {
            let rows = store
                .list_quarantined_by_state(namespace.as_deref(), state.as_deref(), *limit)
                .await
                .context("quarantine: list quarantined memories")?;
            crate::cli::rules::emit_ok(json_out, out, "quarantine.list", &list_payload(&rows))
        }
        QuarantineAction::Release {
            id,
            subtree,
            max_depth,
            dry_run,
            operator_key,
            expected_content_hash,
        } => {
            let loaded_key = load_optional_operator_key(operator_key.as_deref())?;
            let ctx = crate::store::CallerContext::for_admin(agent_id.clone());
            if let Some(root_id) = subtree.as_deref() {
                let depth = clamp_subtree_depth(*max_depth);
                let report = store
                    .decontaminate_subtree(&ctx, root_id, depth, *dry_run, loaded_key.as_ref())
                    .await
                    .context("quarantine: decontaminate subtree")?;
                let payload = subtree_release_payload(&report)?;
                return crate::cli::rules::emit_ok(
                    json_out,
                    out,
                    "quarantine.release_subtree",
                    &payload,
                );
            }
            let target_id = id
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("quarantine release: id or --subtree required"))?;
            if let Some(expected) = expected_content_hash
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Some(content) = store
                    .get_content_for_quarantine_release(&ctx, target_id)
                    .await
                    .context("quarantine: read row for content-hash verification")?
                && !crate::federation::peer_reputation::content_hash_matches(&content, expected)
            {
                anyhow::bail!(
                    "quarantine release refused (#9150): stored content hash does not match --expected-content-hash"
                );
            }
            let released = store
                .operator_dequarantine_with_key(&ctx, target_id, loaded_key.as_ref())
                .await
                .context("quarantine: release quarantined memory")?;
            crate::cli::rules::emit_ok(
                json_out,
                out,
                "quarantine.release",
                &release_payload(target_id, released, loaded_key.as_ref()),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_payload_distinguishes_a_real_release_from_a_no_op() {
        let released = release_payload("m1", true, None);
        assert_eq!(released["released"], json!(true));
        assert!(
            released["note"].as_str().unwrap().contains("audit"),
            "a real release must tell the operator an audit row was written"
        );
        let noop = release_payload("m1", false, None);
        assert_eq!(noop["released"], json!(false));
        assert!(
            noop["note"]
                .as_str()
                .unwrap()
                .contains("not currently quarantined"),
            "a no-op must not read as a success"
        );
    }

    #[test]
    fn subtree_release_payload_distinguishes_dry_run_release_and_noop() {
        let dry = SubtreeDecontaminateReport {
            root_id: "r1".into(),
            dry_run: true,
            released_count: 2,
            ..SubtreeDecontaminateReport::default()
        };
        let dry_v = subtree_release_payload(&dry).expect("dry json");
        assert!(dry_v["note"].as_str().unwrap().contains("dry-run preview"));

        let real = SubtreeDecontaminateReport {
            root_id: "r1".into(),
            dry_run: false,
            released_count: 2,
            ..SubtreeDecontaminateReport::default()
        };
        let real_v = subtree_release_payload(&real).expect("real json");
        assert!(
            real_v["note"]
                .as_str()
                .unwrap()
                .contains("swarm.decontaminate")
        );

        let noop = SubtreeDecontaminateReport {
            root_id: "r1".into(),
            dry_run: false,
            released_count: 0,
            ..SubtreeDecontaminateReport::default()
        };
        let noop_v = subtree_release_payload(&noop).expect("noop json");
        assert!(noop_v["note"].as_str().unwrap().contains("no change"));
    }

    #[test]
    fn list_payload_reports_a_count_alongside_the_rows() {
        let rows = vec![crate::models::QuarantinedMemory {
            id: "m1".into(),
            namespace: "global".into(),
            title: "unattributed inbound".into(),
            source: "federation".into(),
            memory_kind: "observation".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-02T00:00:00Z".into(),
            lifecycle_state: "quarantined".into(),
        }];
        let payload = list_payload(&rows);
        assert_eq!(payload["count"], json!(1));
        assert_eq!(payload["quarantined"][0]["id"], json!("m1"));
        assert!(
            payload["quarantined"][0].get("content").is_none(),
            "the listing must never project the (untrusted, possibly sealed) content"
        );
    }

    #[test]
    fn an_empty_listing_is_an_explicit_zero_not_a_silent_omission() {
        let payload = list_payload(&[]);
        assert_eq!(payload["count"], json!(0));
        assert_eq!(payload["quarantined"], json!([]));
    }
}
