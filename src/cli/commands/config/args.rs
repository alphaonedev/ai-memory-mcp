// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! CLI argument definitions for `ai-memory config <subcommand>`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

/// Args for `ai-memory config <subcommand>`.
#[derive(Args, Debug, Clone)]
pub struct ConfigCliArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum ConfigAction {
    /// Rewrite a legacy v1 (flat-field) `config.toml` to the v2
    /// sectioned shape (`[llm]`, `[embeddings]`, `[reranker]`,
    /// `[storage]`).
    ///
    /// Default behaviour: write `<config.toml>.bak.<timestamp>` then
    /// rewrite the live file. Idempotent — running against a v2 file
    /// is a no-op `INFO` log.
    Migrate {
        /// Print the diff to stderr without writing anything. Exits
        /// with code 1 (informational).
        #[arg(long)]
        dry_run: bool,

        /// Additionally remove every `mcpServers.<*>.env` block whose
        /// command resolves to `ai-memory` from `~/.claude.json`. A
        /// timestamped `.bak` is written alongside. Default OFF — the
        /// operator must opt in after verifying the new
        /// `config.toml` works.
        #[arg(long)]
        also_clean_claude_json: bool,
    },

    /// Validate that a config file is parseable TOML without printing
    /// its contents (#3197). Used by `entrypoint.plan-c.sh` after
    /// rendering so a malformed secret cannot leak into container
    /// logs via `config migrate --dry-run`'s diff, and so a parse
    /// failure refuses `exec` (EX_CONFIG) instead of
    /// `AppConfig::load_from` fail-opening to a keyless daemon.
    ///
    /// Exit 0 = valid TOML with no unknown keys, or no `--file` and no
    /// file at the default path (the daemon starts on compiled defaults,
    /// #9620); 2 = the `--file` path is missing; 3 =
    /// not valid TOML; 4 = unreadable; 5 = valid TOML carrying keys the
    /// daemon refuses to boot on (#3715 — run this BEFORE upgrading; it
    /// never refuses, it reports). The toml crate's `Display` is deliberately
    /// omitted from the error line — it can echo the offending
    /// source, which may carry `api_key`.
    Check {
        /// Config file to validate. Defaults to the resolved
        /// `~/.config/ai-memory/config.toml`.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
    },

    /// #3714 — print the deployment shape and every setting it derives,
    /// each marked FLOOR (an override below it refuses boot) or default
    /// (an explicit value wins). Prints no secret and no effective
    /// value: it renders what the SHAPE says, so an operator can see
    /// which knobs they may override before they touch one.
    Show {
        /// Config file to read the `[deployment]` block from. Defaults to
        /// the resolved `~/.config/ai-memory/config.toml`; a missing file
        /// renders the `singleton` table.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// #3715 — print the configuration AS THE DAEMON RESOLVES IT (the
        /// same loader `serve` boots through: file over compiled defaults,
        /// unknown and removed keys refused), rendered as TOML with every
        /// secret-bearing value masked.
        #[arg(long)]
        effective: bool,
        /// #3715 — with --effective: one line per accepted key naming its
        /// value and origin (`file <path>` or `compiled-default`, plus the
        /// deprecation state), then the AI_MEMORY_* environment variables
        /// present in this process (names only; each is consulted by its
        /// own setting at use time).
        #[arg(long, requires = "effective")]
        provenance: bool,
    },
}
