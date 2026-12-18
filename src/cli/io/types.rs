// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! CLI argument types and conflict-mode definitions for `export`, `import`, and `mine`.

use crate::db::ConflictMode;
use clap::{Args, ValueEnum};
use std::path::PathBuf;

/// Verb name carried into the #2490 store-guard refusal messages so the
/// operator is told which command refused. Mirrors `cli::backup`'s
/// `VERB_BACKUP` / `VERB_RESTORE` consts.
pub(super) const VERB_EXPORT: &str = "export";
/// See [`VERB_EXPORT`].
pub(super) const VERB_IMPORT: &str = "import";

/// `--on-conflict <mode>` selector for `import` / `mine` writes (#1780,
/// 5-agent vote 4d3ea1c5). A `(title, namespace)` collision is the
/// substrate's silent-clobber footgun: the legacy `db::insert`
/// (`ConflictMode::Merge`) UPSERT silently overwrote a distinct
/// pre-existing memory. This clap wrapper maps the three operator
/// dispositions onto the storage [`ConflictMode`] enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OnConflict {
    /// Refuse a colliding row with a typed per-row error; the existing
    /// memory is left untouched and the import continues with the rest.
    Error,
    /// Legacy silent-upsert: merge the incoming row into the existing
    /// `(title, namespace)` memory. This is the prior (pre-#1780)
    /// idempotent behaviour — opt into it explicitly to re-import a
    /// backup without creating suffixed duplicates.
    Merge,
    /// A `(title, namespace)` collision with a DIFFERENT existing row is
    /// auto-suffixed (`title (2)`, `title (3)`, …) into a free slot, then
    /// inserted — never clobbers; both rows persist. A row whose `id` is
    /// ALREADY present (re-importing the corpus's own export onto an existing
    /// corpus) is an IDEMPOTENT no-op: the durable row is kept, never
    /// re-inserted or overwritten (#2569). The #1780 default — re-importing a
    /// backup adds the missing rows and keeps the existing ones, without
    /// duplicating or clobbering; use `merge` to overwrite a diverged row.
    #[default]
    Version,
}

impl From<OnConflict> for ConflictMode {
    fn from(v: OnConflict) -> Self {
        match v {
            OnConflict::Error => ConflictMode::Error,
            OnConflict::Merge => ConflictMode::Merge,
            OnConflict::Version => ConflictMode::Version,
        }
    }
}

/// v1.0.0 #2006 — arguments for `ai-memory export`.
#[derive(Args, Default)]
pub struct ExportArgs {
    /// Emit the FULL Portability-v2 integrity envelope — every signed record
    /// class (audit chain, revisions, tombstones, lineage, attestations,
    /// governance rules + trust anchors) byte-preserved and re-verifiable at
    /// import, with a computed `conformance_level` (L1/L2/L3) marker. This is
    /// the integrity portability path. It carries 12 record classes and is
    /// NOT a full backup: offloaded blobs and the key history are omitted
    /// (use `ai-memory backup`, #10021). Without `--full`, `export` stays the
    /// memories+links convenience view.
    #[arg(long, default_value_t = false)]
    pub full: bool,
    /// v1.0.0 #2490 — the configured store, read through the SAME channels
    /// `serve` uses (`AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL` >
    /// this flag, #1927). `export` acts on a local SQLite database; naming a
    /// Postgres store here makes the command REFUSE instead of conjuring an
    /// empty SQLite file and emitting a `count: 0` artifact that exits 0.
    #[arg(long)]
    pub store_url: Option<String>,
    /// v1.0.0 #2490 — acknowledge up to N rows withheld by the export
    /// confidentiality boundary without failing the command.
    ///
    /// A partial export exits [`crate::export_scope::EXIT_EXPORT_INCOMPLETE`]
    /// so a backup job cannot mistake it for a complete one. On a corpus that
    /// permanently holds, say, one quarantined row that would pin the job red
    /// forever — and a forever-red job becomes `|| true`, which silences the
    /// NEXT withholding too. This is a RATCHET, not a mute: the exit stays 0
    /// while `withheld <= N` and goes non-zero the moment it EXCEEDS the
    /// number the operator acknowledged, so a new withholding still alarms.
    /// The in-band counts are emitted either way.
    #[arg(long)]
    pub expect_withheld: Option<usize>,
}

#[derive(Args)]
pub struct ImportArgs {
    /// Trust `metadata.agent_id` in imported JSON (default: restamp with caller's id).
    /// Only use this when importing a JSON export you fully trust (e.g., your own backup).
    #[arg(long, default_value_t = false)]
    pub trust_source: bool,
    /// v1.0.0 #2490 — the configured store, read through the SAME channels
    /// `serve` uses. `import` WRITES to a local SQLite database; naming a
    /// Postgres store makes the command REFUSE instead of writing rows into a
    /// conjured SQLite file the served store never reads. A `sqlite://` URL
    /// that DISAGREES with `--db` is also refused (never silently redirected)
    /// — see [`crate::cli::backup::StoreDisagreement`].
    #[arg(long)]
    pub store_url: Option<String>,
    /// Disposition on a `(title, namespace)` collision with a DIFFERENT
    /// existing memory: `version` (default — auto-suffix `title (N)`, never
    /// clobber), `merge` (legacy silent upsert — the way to OVERWRITE a
    /// diverged row on restore), or `error` (refuse + skip the colliding row,
    /// continue). A row whose `id` already exists is always an idempotent
    /// no-op under `version`/`error` (kept, never overwritten; #2569).
    #[arg(long, value_enum, default_value_t = OnConflict::Version)]
    pub on_conflict: OnConflict,
    /// v1.0.0 #3405 — accept a bundle whose `links[]` names an endpoint
    /// memory the bundle itself does not carry (a DANGLING artifact, e.g. one
    /// produced before the #3405 exporter fix). Such an edge can NEVER be
    /// materialised — `memory_links` carries `REFERENCES memories(id)` and
    /// `db::open` sets `PRAGMA foreign_keys=ON` — so it is always SKIPPED and
    /// reported per-edge; this flag only decides whether the skip counts
    /// toward the non-zero exit. Default OFF (fail-closed: a bundle that
    /// cannot be faithfully reconstructed exits
    /// [`crate::export_scope::EXIT_EXPORT_INCOMPLETE`]); passing it is the
    /// operator explicitly accepting the incomplete graph, exactly like
    /// `export --expect-withheld`. It NEVER relaxes any other refusal.
    #[arg(long, default_value_t = false)]
    pub allow_dangling: bool,
    /// #10646 (`G-16`) — land any imported memory lacking a destination-verified
    /// Ed25519 agent attestation (`attest_level != "agent_attested"`) as
    /// `quarantined` with `metadata.quarantine_reason = "import_unverified"`.
    #[arg(long, default_value_t = false)]
    pub quarantine_unverified: bool,
}

#[derive(Args)]
pub struct MineArgs {
    /// Path to the export file or directory
    pub path: PathBuf,
    /// Export format: claude, chatgpt, slack
    #[arg(long, short)]
    pub format: String,
    /// Namespace for imported memories (auto-detected if omitted)
    #[arg(long, short)]
    pub namespace: Option<String>,
    /// Memory tier for imported memories
    ///
    /// `default_value` must be a literal at attribute-parse time, so
    /// the wire string is kept here verbatim; it is byte-equal to
    /// `crate::models::Tier::Mid.as_str()` (pm-v3.1 PR6 #1174 sweep —
    /// raw tier literals are confined to the deserializer + clap
    /// `default_value` attrs that cannot accept const expressions).
    #[arg(long, short, default_value = "mid")]
    pub tier: String,
    /// Minimum message count to import a conversation
    #[arg(long, default_value_t = 3)]
    pub min_messages: usize,
    /// Dry run — show what would be imported without writing
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Disposition on a `(title, namespace)` collision with an existing
    /// memory: `version` (default — auto-suffix `title (N)`, never
    /// clobber), `merge` (legacy silent idempotent upsert), or `error`
    /// (refuse + skip the colliding conversation, continue the mine).
    #[arg(long, value_enum, default_value_t = OnConflict::Version)]
    pub on_conflict: OnConflict,
}
