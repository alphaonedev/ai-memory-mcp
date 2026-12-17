// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory rules` subcommand — operator-facing CRUD for the
//! substrate-level agent-action rules engine (issue #691).
//!
//! Six verbs:
//!
//! * `add`     — insert a new rule (mutation: requires operator key).
//! * `list`    — print every rule, including disabled ones (read).
//! * `check`   — evaluate a proposed action against the live rule set
//!               and print the [`Decision`] (read).
//! * `enable`  — flip `enabled = 1` on an existing rule (mutation).
//! * `disable` — flip `enabled = 0` on an existing rule (mutation).
//! * `remove`  — delete a rule (mutation).
//!
//! # Operator identity (mutation gate)
//!
//! Per issue #691 design revision 2026-05-13, the four mutation
//! verbs require the operator's Ed25519 keypair on disk at
//! `${AI_MEMORY_KEY_DIR:-~/.config/ai-memory/keys}/operator.priv`
//! (mode 0600). The CLI:
//!
//! 1. Resolves the key directory (env override → default).
//! 2. Loads `operator.priv` and verifies mode bits (0600 on Unix).
//! 3. Signs the canonical rule encoding via Ed25519.
//! 4. Persists the signature alongside the rule (
//!    [`crate::governance::rules_store::update_signature`]).
//!
//! If the key file is absent / wrong-mode, the CLI refuses with
//! `governance.no_operator_key` error. No mutation lands.
//!
//! The HTTP / MCP surfaces enforce the same gate: HTTP verifies an
//! Ed25519 signature header against `operator.pub`; MCP stdio
//! mutation tools are explicitly disabled (return
//! `governance.not_available_over_mcp`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signer, SigningKey};

use crate::cli::CliOutput;
use crate::governance::agent_action::check_agent_action;
use crate::governance::rules_store::{self, Rule};
use crate::identity::keypair as kp;
use crate::models::field_names;

mod format;
mod types;

pub(crate) use types::emit_ok;
pub use types::{RulesAction, RulesArgs};

use format::{build_action, rule_to_json, rule_to_json_with_pubkey};

/// Operator Ed25519 private-key file name under the key dir (#1558 batch 6).
const OPERATOR_KEY_FILENAME: &str = "operator.key";

/// Wire id reserved for the operator's keypair file on disk. Stored
/// under the same directory as per-agent keys but treated specially
/// — the agent_id resolution stack never returns this id; only the
/// rules subcommand looks for it.
pub const OPERATOR_KEY_ID: &str = "operator";

/// `attest_level` stamped on rules after the operator signs them.
/// Re-exported from the governance layer so the rules table and the
/// `signed_events` audit chain share one source of truth for the
/// literal (see [`crate::governance::rules_store::OPERATOR_SIGNED_ATTEST_LEVEL`]).
pub const OPERATOR_SIGNED_LEVEL: &str =
    crate::governance::rules_store::OPERATOR_SIGNED_ATTEST_LEVEL;

/// Length of a raw Ed25519 signing-key seed on disk.
const ED25519_SEED_LEN: usize = ed25519_dalek::SECRET_KEY_LENGTH;
/// Length of a raw Ed25519 verifying-key on disk (decoded base64).
const ED25519_PUBLIC_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

/// Resolve the caller's agent_id for `created_by` provenance. Uses
/// the same NHI vocabulary as the rest of the CLI. Falls back to a
/// process-bound id if env / clientInfo resolution fails.
fn resolve_agent_id() -> String {
    crate::identity::resolve_agent_id(None, None)
        .unwrap_or_else(|_| format!("anonymous:pid-{}", std::process::id()))
}

/// Dispatch entry point called by `daemon_runtime::run`.
///
/// # Errors
///
/// Returns an error on a SQLite / key / signature failure; the
/// caller surfaces the error to the operator via the standard
/// `anyhow` chain.
pub fn run(
    db_path: &std::path::Path,
    args: RulesArgs,
    json: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // Open via the migrating path (`crate::db::open` runs apply_migrations)
    // rather than a raw `rusqlite::Connection::open`, so the `rules` verbs
    // work against a FRESH db — the `governance_rules` table is created on
    // open like every other db-opening CLI command. Pre-fix, a standalone
    // `ai-memory rules <verb>` against a never-migrated db failed with
    // `rules_store::list: prepare — no such table: governance_rules`; this
    // broke Form-7 governance bootstrap on fresh (esp. postgres-backed)
    // fleet peers where the daemon — which would otherwise have migrated the
    // local sqlite — has not yet started. Surfaced by the do-1461 A2A run.
    let conn = crate::db::open(db_path)
        .with_context(|| format!("rules: open db at {}", db_path.display()))?;
    // `List` and `Check` are documented read-only / no-key. Resolving the
    // default key dir here made `rules list` refuse on a 0o775 host
    // keystore (#3198) — a silent tightening of "no key required".
    // `Keygen --out PATH` writes PATH, not the default dir.
    let key_dir = match &args.action {
        RulesAction::List | RulesAction::Check { .. } => std::path::PathBuf::new(),
        RulesAction::Keygen { out: Some(_), .. }
            if args.key_dir.is_none() && kp::key_dir_env_override().is_none() =>
        {
            std::path::PathBuf::new()
        }
        _ => resolve_key_dir(args.key_dir.as_deref())?,
    };

    match args.action {
        RulesAction::Add {
            id,
            kind,
            matcher,
            severity,
            reason,
            namespace,
            disabled,
            sign,
        } => {
            if !sign {
                bail!("governance.no_operator_key: `rules add` requires --sign");
            }
            let signing_key = load_operator_signing_key_from_dir(&key_dir)?;
            // Validate matcher JSON shape now — better to refuse at
            // input time than on the next check call.
            let matcher_json: serde_json::Value = serde_json::from_str(&matcher)
                .with_context(|| format!("rules add: matcher is not valid JSON: {matcher}"))?;
            // v1.0.0 #3031 — per-kind matcher SCHEMA validation. JSON syntax
            // alone was never enough: `--kind bash --matcher
            // '{"totally_bogus_key":123}' --severity refuse --sign` parsed
            // fine and minted an ENABLED, operator-signed rule that enforced
            // NOTHING (`matcher_applies` returns false for an unrecognised
            // shape, so `rules check` answered `allow`). Refuse at write time
            // so an inert rule is structurally unminting-able through the
            // supported path.
            crate::governance::agent_action::validate_matcher_for_kind(&kind, &matcher_json)
                .map_err(|e| anyhow::anyhow!("rules add: {e}"))?;
            // SEC-12 / COR-10 (Cluster D, issue #767) — the bash
            // matcher field is a LITERAL substring (despite the
            // legacy `command_regex` field name). Reject regex
            // metacharacters at CLI input time so an operator who
            // pastes `rm\s+-rf` does not silently install a
            // never-matching rule.
            if let Some(val) = matcher_json
                .get(crate::governance::agent_action::MATCHER_COMMAND_SUBSTRING)
                .or_else(|| {
                    matcher_json.get(crate::governance::agent_action::MATCHER_COMMAND_REGEX)
                })
                .and_then(|v| v.as_str())
            {
                crate::governance::agent_action::validate_command_substring(val)
                    .map_err(|e| anyhow::anyhow!("rules add: {e}"))?;
                if matcher_json
                    .get(crate::governance::agent_action::MATCHER_COMMAND_REGEX)
                    .is_some()
                    && matcher_json
                        .get(crate::governance::agent_action::MATCHER_COMMAND_SUBSTRING)
                        .is_none()
                {
                    tracing::warn!(
                        "rules add: matcher field `command_regex` is DEPRECATED — rename to \
                         `command_substring` (the engine has always done literal substring \
                         matching, not regex). See SEC-12 in the v0.7.0 cluster-D fix."
                    );
                }
            }
            let created_at = chrono::Utc::now().timestamp();
            let agent_id = resolve_agent_id();
            let mut rule = Rule {
                id: id.clone(),
                kind,
                matcher,
                severity,
                reason,
                namespace,
                created_by: agent_id,
                created_at,
                enabled: !disabled,
                signature: None,
                attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
            };
            // v0.7.0 issue #800 / Form 7 critical fix: sign the
            // canonical bytes that `verify_rule_signature` will read
            // back. `canonical_bytes` (without `enabled`) and
            // `canonical_bytes_for_signing` (with `enabled`) were
            // out-of-sync between the signer and verifier — the
            // signatures produced here never validated, the L1-6
            // gate silently skipped every "operator_signed" rule,
            // and Form 7 enforcement returned `allow` for every
            // action. Use `canonical_bytes_for_signing` so the
            // verifier accepts what we produce.
            let canonical = rules_store::canonical_bytes_for_signing(&rule)?;
            let sig = signing_key.sign(&canonical);
            rule.signature = Some(sig.to_bytes().to_vec());
            rule.attest_level = OPERATOR_SIGNED_LEVEL.to_string();
            // v0.9.0 §25.3 S4 (F-41, #1853) — insert + advance the policy
            // version atomically, so a signed rule ADD bumps the monotonic
            // policy surface in the same transaction as the insert.
            rules_store::insert_signed(&conn, &rule, &signing_key, OPERATOR_KEY_ID)?;
            emit_ok(json, out, "rules.add", &rule_to_json(&rule))?;
            Ok(())
        }
        RulesAction::List => {
            let rules = rules_store::list(&conn)?;
            // #3430 — resolve the operator pubkey once for the whole
            // table; every row's `enforced` / `enforcement_state`
            // projection is derived from it.
            let operator_pubkey = rules_store::resolve_operator_pubkey();
            let payload = serde_json::Value::Array(
                rules
                    .iter()
                    .map(|r| rule_to_json_with_pubkey(r, operator_pubkey.as_ref()))
                    .collect(),
            );
            emit_ok(json, out, "rules.list", &payload)?;
            Ok(())
        }
        RulesAction::Check {
            kind,
            payload,
            agent_id,
        } => {
            let action = build_action(&kind, &payload)?;
            let resolved_agent = agent_id.unwrap_or_else(resolve_agent_id);
            let decision = check_agent_action(&conn, &resolved_agent, &action)?;
            emit_ok(json, out, "rules.check", &serde_json::to_value(&decision)?)?;
            Ok(())
        }
        RulesAction::Enable { id, sign } => {
            if !sign {
                bail!("governance.no_operator_key: `rules enable` requires --sign");
            }
            let signing_key = load_operator_signing_key_from_dir(&key_dir)?;
            // v1.0.0 #3031 — `rules add` refuses an inert matcher, but a
            // pre-#3031 row can still be sitting disabled. Enabling it
            // would restore the exact inert-enabled-refuse hole (every
            // action of that kind fail-closes). Validate before flip;
            // tell the operator to re-mint via `rules add`.
            let existing = rules_store::get(&conn, &id)?
                .with_context(|| format!("rules.enable: no rule with id={id}"))?;
            let matcher_json: serde_json::Value =
                serde_json::from_str(&existing.matcher).map_err(|e| {
                    anyhow::anyhow!(
                        "rules.enable: stored matcher is not valid JSON ({e}); \
                         re-mint with `rules add`"
                    )
                })?;
            crate::governance::agent_action::validate_matcher_for_kind(
                &existing.kind,
                &matcher_json,
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "rules.enable: {e}. Re-mint with `rules add` — enabling an \
                     inert matcher would fail-close every '{}' action (#3031)",
                    existing.kind
                )
            })?;
            // v0.9.0 §25.3 S3 (F-40, #1853) — route through the audited,
            // atomic signed path. `set_enabled_signed` flips `enabled`,
            // re-signs the canonical (post-state) bytes, appends the
            // operator-signed `governance.rule_enabled` audit row, and
            // advances the policy version — all in ONE transaction,
            // closing the two-statement atomicity gap the old
            // set_enabled + update_signature pair had.
            let updated_flag =
                rules_store::set_enabled_signed(&conn, &id, true, &signing_key, OPERATOR_KEY_ID)?;
            if !updated_flag {
                bail!("rules.enable: no rule with id={id}");
            }
            let updated =
                rules_store::get(&conn, &id)?.context("rules.enable: row vanished after update")?;
            emit_ok(json, out, "rules.enable", &rule_to_json(&updated))?;
            Ok(())
        }
        RulesAction::Disable { id, sign } => {
            if !sign {
                bail!("governance.no_operator_key: `rules disable` requires --sign");
            }
            let signing_key = load_operator_signing_key_from_dir(&key_dir)?;
            // v0.9.0 §25.3 S3 (F-40, #1853) — audited, atomic disable:
            // a disable is a silent neuter of an enforcement rule, so it
            // MUST leave an operator-signed `governance.rule_disabled`
            // residue on the chain. See the Enable arm.
            let updated_flag =
                rules_store::set_enabled_signed(&conn, &id, false, &signing_key, OPERATOR_KEY_ID)?;
            if !updated_flag {
                bail!("rules.disable: no rule with id={id}");
            }
            let updated = rules_store::get(&conn, &id)?
                .context("rules.disable: row vanished after update")?;
            emit_ok(json, out, "rules.disable", &rule_to_json(&updated))?;
            Ok(())
        }
        RulesAction::Remove { id, sign } => {
            if !sign {
                bail!("governance.no_operator_key: `rules remove` requires --sign");
            }
            let signing_key = load_operator_signing_key_from_dir(&key_dir)?;
            // v0.7.0 SR — route deletion through the audited path so the
            // removal lands an operator-signed row on the signed_events
            // chain before the rule row is deleted (atomic). The old
            // bare `rules_store::remove` left no tamper-evident trace.
            let removed = rules_store::remove_signed(&conn, &id, &signing_key, OPERATOR_KEY_ID)?;
            let payload = serde_json::json!({ "id": id, "removed": removed });
            emit_ok(json, out, "rules.remove", &payload)?;
            Ok(())
        }
        RulesAction::Keygen {
            out: out_path,
            force,
        } => {
            // #1610 — keygen must write where the signing verbs read.
            // When the operator relocated the key store (`--key-dir`
            // flag or `AI_MEMORY_KEY_DIR`), the default write path is
            // `<key_dir>/operator.key` — the exact Layout-2 path
            // `load_operator_signing_key_from_dir` and the L1-6
            // verify ladder consult. Only with NO override in force
            // does the legacy singleton `<config>/ai-memory/operator.key`
            // location apply (the Layout-3 parent fallback covers it).
            let key_dir_overridden = args.key_dir.is_some() || kp::key_dir_env_override().is_some();
            let resolved =
                resolve_keygen_out_path(out_path.as_deref(), &key_dir, key_dir_overridden)?;
            let fingerprint = keygen_operator(&resolved, force, json, out)?;
            // #1686 — generating an operator key flips the substrate to
            // attest-active (`resolve_operator_pubkey().is_some()`), which makes
            // `enforced_rule_passes` SKIP every enabled rule that is not
            // operator-signed. The --force path warns about prior operator-signed
            // rules going invalid, but a FRESH keygen silently disables any
            // enabled-but-unsigned seed rules. Warn loudly so the operator knows
            // to run `rules sign-seed`.
            if let Ok(rules) = rules_store::list(&conn) {
                let dormant = rules
                    .iter()
                    .filter(|r| r.enabled && r.attest_level != OPERATOR_SIGNED_LEVEL)
                    .count();
                if dormant > 0 {
                    writeln!(
                        out.stderr,
                        "WARNING: {dormant} enabled rule(s) are not operator-signed. \
                         Generating this operator key activates signature enforcement, so \
                         those rules will be SKIPPED at load time until you run \
                         `ai-memory rules sign-seed`."
                    )?;
                }
            }
            let payload = serde_json::json!({
                "path": resolved.display().to_string(),
                "public_path": format!("{}.pub", resolved.display()),
                "fingerprint": fingerprint,
            });
            emit_ok(json, out, "rules.keygen", &payload)?;
            Ok(())
        }
        RulesAction::SignSeed { key, db } => {
            // The top-level `--db` flag already produced `conn` above.
            // When the operator passes `--db` on the subcommand (the
            // L1-6 ergonomic shortcut for one-shot scripts), reopen
            // against that path; otherwise reuse the open handle.
            //
            // #822: precedence for the operator key path —
            //   1. explicit `--key <PATH>` on the subcommand wins;
            //   2. else derive a path under the top-level `--key-dir` /
            //      `AI_MEMORY_KEY_DIR` resolution (line above), matching
            //      the dual-layout discipline of
            //      `load_operator_signing_key_from_dir` —
            //         a. `<key_dir>/operator.key` (the singleton
            //            layout `rules keygen` writes);
            //         b. `<key_dir>/operator.priv` (the legacy `kp::save`
            //            layout that paired with `operator.pub`).
            //      Both files are raw 32-byte ed25519 seeds, so the
            //      same `load_operator_signing_key` reader handles
            //      either path without further branching;
            //   3. else `sign_seed_rules`'s own fallback to
            //      `resolve_operator_key_path(None)` (the legacy
            //      `~/.config/ai-memory/operator.key` shape) keeps
            //      working when neither is supplied.
            let resolved_key: Option<PathBuf> = key.or_else(|| {
                let key_layout = key_dir.join(OPERATOR_KEY_FILENAME);
                if key_layout.exists() {
                    return Some(key_layout);
                }
                let priv_layout = key_dir.join("operator.priv");
                if priv_layout.exists() {
                    return Some(priv_layout);
                }
                None
            });
            if let Some(db_path) = db {
                // Migrating open (see the note on the top-level `conn`): the
                // `--db` sign-seed override must also create the schema on a
                // fresh path.
                let conn2 = crate::db::open(&db_path).with_context(|| {
                    format!("rules.sign-seed: open db at {}", db_path.display())
                })?;
                sign_seed_rules(&conn2, resolved_key.as_deref(), json, out)?;
            } else {
                sign_seed_rules(&conn, resolved_key.as_deref(), json, out)?;
            }
            Ok(())
        }
    }
}

/// Generate a fresh Ed25519 keypair, write the 32-byte seed to `path`
/// (mode 0600 on Unix) and the base64-encoded verifying key to
/// `<path>.pub` (mode 0644). Returns the public-key fingerprint
/// (`sha256(pub_bytes)` truncated to 16 hex chars) for the success
/// line.
///
/// # Invariants
///
/// - Refuses to overwrite an existing private or public file unless
///   `force` is true.
/// - Even with `force`, emits a `WARNING` line to `stderr` reminding
///   the operator that all prior signatures will become invalid.
/// - On non-Unix targets the mode bits cannot be enforced; the
///   function emits a `WARNING` to `stderr` and skips the chmod.
///
/// # Security
///
/// The 32-byte seed is in scope only inside this function. It is
/// never returned, never logged, never embedded in a `tracing!`
/// macro. The caller receives only the fingerprint.
fn keygen_operator(
    path: &Path,
    force: bool,
    json: bool,
    out: &mut CliOutput<'_>,
) -> Result<String> {
    let pub_path = pub_sibling_path(path);
    let key_exists = std::fs::symlink_metadata(path).is_ok();
    let pub_exists = std::fs::symlink_metadata(&pub_path).is_ok();

    if !force && (key_exists || pub_exists) {
        bail!(
            "rules.keygen: refusing to overwrite existing key material at {} (or {}). \
             Pass --force to replace — note that all prior operator-signed rules \
             will fail signature verification with the new key.",
            path.display(),
            pub_path.display()
        );
    }
    if force && (key_exists || pub_exists) {
        writeln!(
            out.stderr,
            "WARNING: rules.keygen --force replaces existing operator key. \
             All prior operator-signed rules become INVALID and will be skipped at \
             load time until re-signed with the new key."
        )?;
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("rules.keygen: create parent dir {}", parent.display()))?;
    }
    // Refuse planted symlinks at either path even under `--force` (#8950/#10358).
    crate::storage::snapshot_file::refuse_symlink(path)?;
    crate::storage::snapshot_file::refuse_symlink(&pub_path)?;

    // SECURITY: `OsRng` is the platform CSPRNG; ed25519-dalek's
    // `SigningKey::generate` consumes 32 bytes from it as the seed.
    let mut csprng = rand_core::OsRng;
    let signing = SigningKey::generate(&mut csprng);
    let verifying = signing.verifying_key();
    let seed = signing.to_bytes();
    let pub_bytes = verifying.to_bytes();

    // Private seed (mode 0600 on Unix) + public key (mode 0644 on Unix).
    // #10358: under `--force`, replace atomically via staged fsync + rename
    // (never unlink the existing key first); without `--force`, preserve
    // `create_new` fail-closed semantics so a concurrent creator is never
    // overwritten. Every directory fsync outcome is tracked in `report`.
    let mut report = crate::storage::snapshot_file::NotDurableReport::new();
    if let Err(err) = write_operator_private_seed(path, &seed, force, out, &mut report)
        .and_then(|()| write_operator_public_key(&pub_path, &pub_bytes, force, &mut report))
    {
        return Err(report.context_on(err));
    }
    report.fail_on(out.stderr)?;

    // Best-effort post-write fingerprint. We zero `seed` after use
    // out of habit; the local variable goes out of scope at function
    // end so the memory page is reclaimed on the next allocation.
    let fingerprint = pub_fingerprint(&pub_bytes);

    // SECURITY: print the fingerprint, never the seed.
    //
    // v1.0.0 #3436 — through the `--json` contract funnel. This line used to
    // go to stdout UNCONDITIONALLY and was immediately followed by
    // `emit_ok`'s JSON envelope on the same stream, so `rules keygen --json`
    // emitted `<human line>\n<json>` and no caller could pipe it into `jq`.
    // Under `--json` it now goes to stderr; the fingerprint and both paths
    // are already in the JSON payload, so nothing is lost to the machine and
    // nothing is hidden from the human.
    out.human_line(
        json,
        format_args!(
            "Ed25519 operator key generated: {fingerprint} -> {}",
            path.display()
        ),
    )?;

    // `seed` is `[u8; 32]`, a `Copy` type, so an explicit `drop`
    // call is a no-op. The Rust compiler reclaims the stack slot
    // automatically on scope exit; we simply rely on that.

    Ok(fingerprint)
}

/// Write a new key file atomically with `create_new(true)` (fail-closed if a
/// file appeared concurrently), fsync it, and fsync its parent directory.
/// Used when `rules keygen` runs without `--force` (#10358).
fn write_operator_create_new(
    path: &Path,
    bytes: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
    what: &'static str,
    label: &str,
    report: &mut crate::storage::snapshot_file::NotDurableReport,
) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("rules.keygen: create {}", path.display()))?;
    let write_res = (|| -> Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("rules.keygen: write {label} to {}", path.display()))?;
        #[cfg(test)]
        if let Some(injected) = crate::storage::snapshot_file::seam::on_step(
            crate::storage::snapshot_file::seam::Step::FileSync,
            path,
        ) {
            return Err(injected)
                .with_context(|| format!("rules.keygen: fsync {}", path.display()));
        }
        file.sync_all()
            .with_context(|| format!("rules.keygen: fsync {}", path.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(path);
        return Err(err);
    }
    report.note(crate::storage::snapshot_file::sync_parent_dir(path, what));
    Ok(())
}

/// Write the 32-byte private seed to `path` with mode 0600 (#10358).
/// Under `force == true`, stages and atomically renames over any existing file
/// via [`crate::identity::keypair::write_with_mode_durable`] without unlinking
/// first; under `force == false`, uses `create_new` so a concurrent creator is
/// refused. After the write on Unix, verifies mode bits are `0o600`.
fn write_operator_private_seed(
    path: &Path,
    seed: &[u8; ED25519_SEED_LEN],
    force: bool,
    #[cfg_attr(unix, allow(unused_variables))] out: &mut CliOutput<'_>,
    report: &mut crate::storage::snapshot_file::NotDurableReport,
) -> Result<()> {
    #[cfg(not(unix))]
    writeln!(
        out.stderr,
        "WARNING: Windows: operator key permissions not enforced; protect manually"
    )?;

    if force {
        let durability = crate::identity::keypair::write_with_mode_durable(
            path,
            seed,
            0o600,
            "operator signing key",
        )
        .with_context(|| format!("rules.keygen: replace seed at {}", path.display()))?;
        report.note(durability);
    } else {
        write_operator_create_new(path, seed, 0o600, "operator signing key", "seed", report)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // Verify the mode bits actually landed without following symlinks
        // (defense against an `OpenOptionsExt::mode` regression or weird umask).
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("rules.keygen: stat {}", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!(crate::storage::snapshot_file::symlink_refusal(path));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            // Try once more to chmod to 0600 — best effort recovery.
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(path, perms)
                .with_context(|| format!("rules.keygen: chmod 0600 {}", path.display()))?;
            let verified = std::fs::symlink_metadata(path)?.permissions().mode() & 0o777;
            if verified != 0o600 {
                bail!(
                    "rules.keygen: could not enforce mode 0600 on {} (observed {verified:o})",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

/// Write the base64-encoded verifying key to `<path>.pub` (mode 0644 on Unix).
/// Under `force == true`, replaces atomically without pre-unlinking; under
/// `force == false`, preserves `create_new` fail-closed semantics (#10358).
fn write_operator_public_key(
    pub_path: &Path,
    pub_bytes: &[u8; ED25519_PUBLIC_LEN],
    force: bool,
    report: &mut crate::storage::snapshot_file::NotDurableReport,
) -> Result<()> {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pub_bytes);
    if force {
        let durability = crate::identity::keypair::write_with_mode_durable(
            pub_path,
            encoded.as_bytes(),
            0o644,
            "operator public key",
        )
        .with_context(|| format!("rules.keygen: replace pub at {}", pub_path.display()))?;
        report.note(durability);
    } else {
        write_operator_create_new(
            pub_path,
            encoded.as_bytes(),
            0o644,
            "operator public key",
            "pub",
            report,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// L1-6 — operator keypair generation + loading + seed-rule signing
// ---------------------------------------------------------------------------

/// Resolve where `rules keygen` writes (#1610). Precedence:
///
/// 1. explicit `--out <PATH>` — always wins;
/// 2. `<key_dir>/operator.key` when a key-dir override is in force
///    (`--key-dir` flag or `AI_MEMORY_KEY_DIR`) — keeps the write
///    path and the `--sign` verbs' read path
///    ([`load_operator_signing_key_from_dir`] Layout 2) on the SAME
///    directory, closing the split-brain where keygen wrote
///    `~/.config/ai-memory/operator.key` while `enable --sign` read
///    an empty `/etc/ai-memory/keys` and R001–R004 never enabled;
/// 3. the legacy singleton `<config>/ai-memory/operator.key`
///    ([`resolve_operator_key_path`]) when nothing is overridden —
///    the Layout-3 parent fallback makes `keygen → enable` work
///    there without any mirroring.
fn resolve_keygen_out_path(
    explicit_out: Option<&Path>,
    key_dir: &Path,
    key_dir_overridden: bool,
) -> Result<PathBuf> {
    if let Some(p) = explicit_out {
        return Ok(p.to_path_buf());
    }
    if key_dir_overridden {
        return Ok(key_dir.join(OPERATOR_KEY_FILENAME));
    }
    resolve_operator_key_path(None)
}

/// Resolve the operator key path: explicit `--out` override → default
/// `~/.config/ai-memory/operator.key`. The default lives next to the
/// per-agent `keys/` directory rather than under it because the
/// operator key is a singleton, not an enumerable list — see
/// `migrations/sqlite/0024_v07_governance_rules.sql` for the design
/// note.
fn resolve_operator_key_path(override_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        return Ok(p.to_path_buf());
    }
    let base = dirs::config_dir()
        .ok_or_else(|| anyhow::anyhow!("rules.keygen: OS did not advertise a config directory"))?;
    Ok(base.join("ai-memory").join(OPERATOR_KEY_FILENAME))
}

/// Compute the `sha256(pub_bytes)` fingerprint truncated to 16 hex
/// chars. Used in the success line `Ed25519 operator key generated:
/// <fp> -> <path>` so the operator can sanity-check the public key
/// without inspecting the file. Truncated to 16 chars (64 bits) —
/// collision resistance is irrelevant here (the operator already
/// trusts the file path; this is for human-readable disambiguation).
fn pub_fingerprint(pub_bytes: &[u8; ED25519_PUBLIC_LEN]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(pub_bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Resolve the public-key sibling path for a given private-seed path.
/// `~/.config/ai-memory/operator.key` → `~/.config/ai-memory/operator.key.pub`.
fn pub_sibling_path(seed_path: &Path) -> PathBuf {
    let mut s = seed_path.as_os_str().to_os_string();
    s.push(".pub");
    PathBuf::from(s)
}

/// Load the operator signing key from `path` (32 raw bytes, mode
/// 0600 on Unix). This is the public helper exposed for tests and
/// the L1-6 sign-seed pipeline.
///
/// # Errors
///
/// - Returns a clear error mentioning `0600` when the file mode is
///   anything other than 0o600 on Unix.
/// - Returns an error when the file length is not exactly 32 bytes.
/// - On non-Unix targets the mode check is skipped (file ACL applies
///   instead; the OSS layer does not enforce hardware-backed storage —
///   see `src/identity/keypair.rs` "Hardware-backed key storage"
///   section).
pub fn load_operator_signing_key(path: &Path) -> Result<SigningKey> {
    // #1790 finding 2 — open the file ONCE and run the 0600 gate on THAT
    // handle (`f.metadata()` = fstat), then read the seed from the SAME
    // handle. The pre-fix form did `fs::metadata(path)` then
    // `fs::read(path)`: two path lookups, so a local attacker able to write
    // the directory could satisfy the 0600 gate with a decoy and have a
    // different file read as the OPERATOR SIGNING SEED in its place — the
    // key that authenticates every `governance_rules` row.
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("load_operator_signing_key: read {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f
            .metadata()
            .with_context(|| format!("load_operator_signing_key: stat {}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            bail!(
                "load_operator_signing_key: {} has mode {mode:o}; permissions too open; \
                 chmod 0600 {} to restore",
                path.display(),
                path.display()
            );
        }
    }
    let mut bytes = Vec::new();
    {
        use std::io::Read as _;
        f.read_to_end(&mut bytes)
            .with_context(|| format!("load_operator_signing_key: read {}", path.display()))?;
    }
    if bytes.len() != ED25519_SEED_LEN {
        bail!(
            "load_operator_signing_key: {} has {} bytes, expected {ED25519_SEED_LEN}",
            path.display(),
            bytes.len()
        );
    }
    let mut seed = [0u8; ED25519_SEED_LEN];
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

/// L1-6 Deliverable B — sign R001..R004 (and any other rows in
/// `governance_rules`) with the operator key. Idempotent: re-running
/// computes the same canonical bytes → same signature → same UPDATE;
/// a row whose `signature` already matches the freshly computed bytes
/// is a no-op.
///
/// `enabled` STAYS at whatever the row already holds — operator
/// activates manually after audit. Canonical bytes include `enabled`
/// (see [`rules_store::canonical_bytes_for_signing`]), so a post-sign
/// `UPDATE governance_rules SET enabled = 1` would invalidate the
/// recorded signature: that is the bypass-prevention property the
/// L1-6 integration tests pin.
///
/// Returns the number of rows that were freshly signed (excluding
/// idempotent no-ops).
fn sign_seed_rules(
    conn: &rusqlite::Connection,
    key_path: Option<&Path>,
    json: bool,
    out: &mut CliOutput<'_>,
) -> Result<usize> {
    let resolved = match key_path {
        Some(p) => p.to_path_buf(),
        None => resolve_operator_key_path(None)?,
    };
    let signing_key = load_operator_signing_key(&resolved).with_context(|| {
        format!(
            "rules.sign-seed: load operator key from {}",
            resolved.display()
        )
    })?;

    let rules = rules_store::list(conn)?;
    let mut signed_now = 0usize;
    let mut summary: Vec<serde_json::Value> = Vec::new();
    for rule in rules {
        let canonical = rules_store::canonical_bytes_for_signing(&rule)?;
        let signature = signing_key.sign(&canonical);
        let sig_bytes = signature.to_bytes();
        let already_signed = matches!(
            (rule.signature.as_deref(), rule.attest_level.as_str()),
            (Some(existing), OPERATOR_SIGNED_LEVEL) if existing == sig_bytes.as_slice()
        );
        if !already_signed {
            rules_store::update_signature(
                conn,
                &rule.id,
                sig_bytes.as_slice(),
                OPERATOR_SIGNED_LEVEL,
            )?;
            signed_now += 1;
        }
        summary.push(serde_json::json!({
            "id": rule.id,
            (field_names::ATTEST_LEVEL): OPERATOR_SIGNED_LEVEL,
            "signed_now": !already_signed,
        }));
    }

    let payload = serde_json::json!({
        "signed_now": signed_now,
        "rules": summary,
    });
    emit_ok(json, out, "rules.sign-seed", &payload)?;
    Ok(signed_now)
}

/// Resolve the operator key directory, honoring `--key-dir` →
/// `AI_MEMORY_KEY_DIR` → `kp::default_key_dir()`.
pub(crate) fn resolve_key_dir(override_dir: Option<&std::path::Path>) -> Result<PathBuf> {
    if let Some(p) = override_dir {
        return Ok(p.to_path_buf());
    }
    kp::default_key_dir()
}

/// Load the operator's signing key from `key_dir`. Auto-detects which
/// of the two operator-key naming conventions is in use:
///
/// 1. `operator.priv` (raw 32-byte seed) + `operator.pub` (raw 32-byte
///    verifying key) — the legacy dir-based layout the `add` / `enable`
///    / `disable` / `remove` verbs originally targeted, loaded via
///    [`kp::load`].
/// 2. `operator.key` (raw 32-byte seed) + `operator.key.pub` (base64url
///    no-pad encoded 32-byte verifying key) — the layout `rules keygen`
///    writes (`~/.config/ai-memory/operator.key`) per the L1-6 spec.
///
/// v0.7.0 G-PHASE-E-3 (#708) — before this fix, `rules keygen` wrote
/// files under (2) but `rules enable --sign` only looked for (1), so
/// the documented flow `keygen → enable` was broken end-to-end without
/// any error message that hinted at the naming mismatch. Now both
/// conventions are accepted; the error message when neither is found
/// names both so the operator can pick the right one.
///
/// Refuses if no matching pair is present, if the private-half mode
/// bits are not 0600 on Unix, or if the parsed bytes are not a valid
/// 32-byte Ed25519 signing key. Returns the typed `SigningKey` ready
/// to call `.sign()`.
pub(crate) fn load_operator_signing_key_from_dir(
    key_dir: &std::path::Path,
) -> Result<ed25519_dalek::SigningKey> {
    // Layout 1 — `operator.priv` + `operator.pub` (the legacy dir
    // layout). `kp::load` already handles mode-bit + length + curve
    // checks. Empty-dir cases that lack any operator file land in the
    // unified error path below.
    let priv_legacy = key_dir.join("operator.priv");
    let pub_legacy = key_dir.join("operator.pub");
    if priv_legacy.exists() && pub_legacy.exists() {
        let kp = kp::load(OPERATOR_KEY_ID, key_dir).with_context(|| {
            format!(
                "governance.no_operator_key: failed loading operator.priv/operator.pub at {}",
                key_dir.display()
            )
        })?;
        return kp.private.ok_or_else(|| {
            anyhow::anyhow!(
                "governance.no_operator_key: operator keypair has no private half (public-only load)"
            )
        });
    }
    // Layout 2 — `operator.key` (raw 32-byte seed) + `operator.key.pub`
    // (base64url no-pad encoded 32-byte verifying key). This is what
    // `rules keygen` writes; verify the public half decodes and matches
    // the seed's derived verifying key before returning so a tampered
    // .pub surfaces here, not on the next signature-verify call.
    let priv_keygen = key_dir.join(OPERATOR_KEY_FILENAME);
    let pub_keygen = key_dir.join("operator.key.pub");
    if priv_keygen.exists() {
        let signing = load_operator_signing_key(&priv_keygen).with_context(|| {
            format!(
                "governance.no_operator_key: failed loading {}",
                priv_keygen.display()
            )
        })?;
        if pub_keygen.exists() {
            use base64::Engine;
            let encoded = std::fs::read_to_string(&pub_keygen).with_context(|| {
                format!("governance.no_operator_key: read {}", pub_keygen.display())
            })?;
            let trimmed = encoded.trim();
            let pub_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(trimmed)
                .with_context(|| {
                    format!(
                        "governance.no_operator_key: decode base64url public key at {}",
                        pub_keygen.display()
                    )
                })?;
            if pub_bytes.len() != ED25519_PUBLIC_LEN {
                bail!(
                    "governance.no_operator_key: public key {} decoded to {} bytes (expected {ED25519_PUBLIC_LEN})",
                    pub_keygen.display(),
                    pub_bytes.len(),
                );
            }
            if signing.verifying_key().to_bytes().as_slice() != pub_bytes.as_slice() {
                bail!(
                    "governance.no_operator_key: private key {} does not match public key {}",
                    priv_keygen.display(),
                    pub_keygen.display(),
                );
            }
        }
        return Ok(signing);
    }
    // Layout 3 (#800 Gap #6 — keygen↔enable path-mismatch fallback) —
    // `ai-memory rules keygen` writes the operator key to
    // `<config-dir>/operator.key` (parent of the key_dir), per
    // `resolve_operator_key_path`'s "singleton, not enumerable list"
    // rationale documented in
    // `migrations/sqlite/0024_v07_governance_rules.sql`. The L1-6
    // verify path (`rules_store::resolve_operator_pubkey`) reads from
    // the parent dir for the same reason. Before this fallback, the
    // `enable/disable/add --sign` verbs refused with
    // `governance.no_operator_key` even when a fresh keygen had just
    // run. The install-batman-active.sh script worked around it by
    // mirroring the key into both locations. This in-process fallback
    // closes the wart so a fresh keygen + immediate enable just works.
    if let Some(parent) = key_dir.parent() {
        let parent_priv = parent.join(OPERATOR_KEY_FILENAME);
        let parent_pub = parent.join("operator.key.pub");
        if parent_priv.exists() {
            let signing = load_operator_signing_key(&parent_priv).with_context(|| {
                format!(
                    "governance.no_operator_key: failed loading {}",
                    parent_priv.display()
                )
            })?;
            if parent_pub.exists() {
                use base64::Engine;
                let encoded = std::fs::read_to_string(&parent_pub).with_context(|| {
                    format!("governance.no_operator_key: read {}", parent_pub.display())
                })?;
                let trimmed = encoded.trim();
                let pub_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(trimmed)
                    .with_context(|| {
                        format!(
                            "governance.no_operator_key: decode base64url public key at {}",
                            parent_pub.display()
                        )
                    })?;
                if pub_bytes.len() != ED25519_PUBLIC_LEN {
                    bail!(
                        "governance.no_operator_key: public key {} decoded to {} bytes (expected {ED25519_PUBLIC_LEN})",
                        parent_pub.display(),
                        pub_bytes.len(),
                    );
                }
                if signing.verifying_key().to_bytes().as_slice() != pub_bytes.as_slice() {
                    bail!(
                        "governance.no_operator_key: private key {} does not match public key {}",
                        parent_priv.display(),
                        parent_pub.display(),
                    );
                }
            }
            return Ok(signing);
        }
    }

    // Neither layout present — name all three so the operator picks
    // the right one to materialise.
    bail!(
        "governance.no_operator_key: no operator key found at {dir} \
         (also checked parent dir for the keygen layout). \
         Expected either `operator.priv` + `operator.pub` (raw 32-byte pair, \
         as produced by per-agent `keypair` generation) OR \
         `operator.key` + `operator.key.pub` (raw 32-byte seed + base64url \
         verifier, as produced by `ai-memory rules keygen` — searched both \
         `{dir}/` and `{dir}/../`)",
        dir = key_dir.display(),
    )
}

#[cfg(test)]
mod test_errnos {
    pub(super) const EIO: i32 = libc::EIO;
    pub(super) const ENOSPC: i32 = libc::ENOSPC;
}

#[cfg(test)]
#[path = "rules/commands_tests.rs"]
mod commands_tests;
#[cfg(test)]
#[path = "rules/keygen_tests.rs"]
mod keygen_tests;
#[cfg(test)]
#[path = "rules/signing_tests.rs"]
mod signing_tests;
