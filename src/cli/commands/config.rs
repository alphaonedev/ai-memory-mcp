// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.x (#1146) — `ai-memory config <subcommand>` CLI surface.
//!
//! Exposes `migrate` (rewrite a legacy v1 flat-field `config.toml` to
//! the canonical v2 sectioned shape) and `check` (#3197 — parse-only
//! TOML validation that never echoes the file, so a secret-bearing
//! config cannot leak into logs).
//!
//! ## Wire shape
//!
//! ```bash
//! ai-memory config migrate              # write <file>.bak.<ts> + rewrite
//! ai-memory config migrate --dry-run    # print diff, write nothing
//! ai-memory config migrate \
//!     --also-clean-claude-json          # additionally remove the
//!                                       # mcpServers.<*>.env block from
//!                                       # ~/.claude.json after verifying
//!                                       # the new config.toml works
//! ai-memory config check                # validate resolved config.toml
//! ai-memory config check --file PATH    # validate a specific file
//! ```
//!
//! ## Exit codes
//!
//! | Code | Meaning                                                  |
//! |-----:|----------------------------------------------------------|
//! |   0  | success — file migrated or already v2 (no-op INFO)       |
//! |   1  | informational — dry-run mode, no writes performed        |
//! |   2  | file not found (no `~/.config/ai-memory/config.toml`)    |
//! |   3  | parse error — input is not valid TOML, OR (#3001) the     |
//! |      | migrated output does not round-trip through `AppConfig`   |
//! |      | (refused; no file written, original untouched)           |
//! |   4  | write error — could not write `.bak` or new file         |
//! |   6  | (#10263) the `.bak` is written but not confirmed durable |
//! |      | (its directory fsync failed); the migrated file is NOT   |
//! |      | written, original untouched                              |

use std::path::Path;

use anyhow::Result;

use crate::cli::CliOutput;

mod args;
mod check;
mod migrate_table;
mod show;

pub use args::{ConfigAction, ConfigCliArgs};

/// Entry point dispatched by `daemon_runtime::run`.
///
/// # Errors
///
/// Returns the underlying I/O / parse error if the migration fails.
pub fn run(_db: &Path, args: ConfigCliArgs, out: &mut CliOutput) -> Result<i32> {
    match args.action {
        ConfigAction::Migrate {
            dry_run,
            also_clean_claude_json,
        } => migrate(dry_run, also_clean_claude_json, out),
        ConfigAction::Check { file } => check::check_toml(file.as_deref(), out),
        ConfigAction::Show {
            file,
            effective: false,
            ..
        } => show::show_shape(file.as_deref(), out),
        ConfigAction::Show {
            file,
            effective: true,
            provenance,
        } => show::show_effective(file.as_deref(), provenance, out),
    }
}

fn migrate(dry_run: bool, also_clean_claude_json: bool, out: &mut CliOutput) -> Result<i32> {
    use crate::config::AppConfig;

    let Some(path) = AppConfig::config_path() else {
        let _ = writeln!(
            out.stderr,
            "ERROR: $HOME is not set; cannot resolve config path."
        );
        return Ok(2);
    };

    let contents = match migrate_table::read_existing_config(&path, out) {
        migrate_table::ReadConfigOutcome::Ready(c) => c,
        migrate_table::ReadConfigOutcome::Exit(code) => return Ok(code),
    };

    let original_table = match migrate_table::parse_legacy_table(&path, &contents, out) {
        Ok(t) => t,
        Err(code) => return Ok(code),
    };

    if migrate_table::is_already_v2(&original_table) {
        let _ = writeln!(
            out.stderr,
            "INFO: {} is already schema_version >= 2 with no legacy fields; no migration needed.",
            path.display()
        );
        return Ok(0);
    }

    let migrated_table = migrate_table::build_migrated_table(&original_table);
    // #3432 — the display copy the redaction funnel renders. Kept separate
    // from `migrated_value`/`migrated_text` so the bytes written to disk
    // can never be the masked ones.
    let migrated_table_for_display = migrated_table.clone();
    let migrated_value = toml::Value::Table(migrated_table);
    let migrated_text = toml::to_string_pretty(&migrated_value).unwrap_or_else(|_| String::new());

    if dry_run {
        migrate_table::print_dry_run(
            &path,
            &migrated_table_for_display,
            also_clean_claude_json,
            out,
        );
        return Ok(1);
    }

    match migrate_table::validate_migrated_toml(&path, &migrated_text, out) {
        migrate_table::ValidationOutcome::Valid => {}
        migrate_table::ValidationOutcome::Refused(code) => return Ok(code),
    }

    // Write backup. v1.0.0 #8950 — a new owner-only file that never follows
    // or replaces a symlink planted at the timestamped name.
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    // A backup already taken in the same second keeps its copy; this one
    // takes the next numbered name.
    let wanted = path.with_extension(format!("toml.bak.{timestamp}"));
    // #10263: an `Err` is "not written" (exit 4). A backup whose directory
    // fsync failed IS written but may not survive a crash, so the migrated
    // file is not written over the only durable copy of the original (exit 6).
    let backup_path = match crate::storage::snapshot_file::write_new_private_unique(
        &wanted,
        "config backup",
        contents.as_bytes(),
    ) {
        Ok((written, crate::storage::snapshot_file::Durability::Durable)) => written,
        Ok((_, crate::storage::snapshot_file::Durability::NotDurable(not_durable))) => {
            let _ = writeln!(
                out.stderr,
                "ERROR: {not_durable}; refusing to write the migrated config {} over the \
                 original until its backup is durable. Your original config is untouched.",
                path.display(),
            );
            return Ok(6);
        }
        Err(e) => {
            let _ = writeln!(
                out.stderr,
                "ERROR: could not write backup {}: {e:#}",
                wanted.display(),
            );
            return Ok(4);
        }
    };

    // Write migrated file.
    if let Err(e) = std::fs::write(&path, &migrated_text) {
        let _ = writeln!(
            out.stderr,
            "ERROR: could not write {}: {}",
            path.display(),
            e
        );
        return Ok(4);
    }

    let _ = writeln!(
        out.stderr,
        "OK: migrated {} (backup: {})",
        path.display(),
        backup_path.display()
    );

    if also_clean_claude_json {
        migrate_table::report_claude_clean(clean_claude_json(&timestamp), out);
    } else {
        let _ = writeln!(
            out.stderr,
            "INFO: your ~/.claude.json may still carry an mcpServers env block. \
             Re-run with `--also-clean-claude-json` to remove it after verifying \
             the new config.toml works."
        );
    }

    Ok(0)
}

/// Remove `mcpServers.<*>.env` blocks (the entire `env` key) from any
/// `mcpServers` entry whose `command` resolves to an `ai-memory`
/// binary. Returns the backup path on change; `None` when no change
/// was needed.
fn clean_claude_json(timestamp: &str) -> Result<Option<String>> {
    let home = std::env::var("HOME").map_err(|_| anyhow::anyhow!("$HOME not set"))?;
    clean_claude_json_in(Path::new(&home), timestamp)
}

fn clean_claude_json_in(home: &Path, timestamp: &str) -> Result<Option<String>> {
    let path = home.join(".claude.json");
    match std::fs::metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(&path).is_ok() {
                anyhow::bail!(
                    "could not stat {} (dangling symbolic link): {e}",
                    path.display()
                );
            }
            return Ok(None);
        }
        Err(e) => {
            anyhow::bail!("could not stat {}: {e}", path.display());
        }
    }

    let contents = std::fs::read_to_string(&path)?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)?;

    if !migrate_table::strip_ai_memory_env_blocks(&mut value) {
        return Ok(None);
    }

    let wanted = format!("{}.bak.{}", path.display(), timestamp);
    // v1.0.0 #8950 — never follows or replaces a link at the backup name;
    // a backup already taken in the same second keeps its copy.
    let (written, durability) = crate::storage::snapshot_file::write_new_private_unique(
        Path::new(&wanted),
        "config backup",
        contents.as_bytes(),
    )?;
    // #10214: a backup not confirmed durable is no safety net, so the
    // original is not rewritten; the backup stays on disk.
    match durability {
        crate::storage::snapshot_file::Durability::Durable => {}
        crate::storage::snapshot_file::Durability::NotDurable(not_durable) => anyhow::bail!(
            "{not_durable}; refusing to rewrite {} until its backup is durable (it is untouched)",
            path.display()
        ),
    }
    std::fs::write(&path, serde_json::to_string_pretty(&value)?)?;

    Ok(Some(written.display().to_string()))
}

#[cfg(test)]
#[allow(clippy::needless_borrows_for_generic_args)]
mod tests_helpers;
#[cfg(test)]
#[allow(clippy::needless_borrows_for_generic_args)]
mod tests_migrate;

#[cfg(test)]
#[allow(clippy::needless_borrows_for_generic_args)]
mod tests {
    use super::tests_helpers::{
        S_EMBEDDINGS, S_HMAC, S_LEGACY_TOP, S_LLM, S_RERANKER, S_WRONG_TYPED, legacy_body_maximal,
        legacy_body_migratable, legacy_body_wrong_typed_secret, run_check_file, run_show_action,
        v2_body_partial,
    };
    use super::*;
    use crate::cli::CliOutput;

    /// Serialise the `$HOME`-mutating `run`/`migrate` tests — env
    /// mutation is process-global, so two of these running concurrently
    /// would race on `AppConfig::config_path()`.
    ///
    /// #1998: delegates to the single crate-canonical
    /// [`crate::config::test_env_lock`]. These tests mutate `HOME`, and the
    /// `config::tests` filter runs this module alongside `config::tests`;
    /// a private per-module mutex here let a `HOME` restore land inside a
    /// `config::tests` critical section (which then read the real
    /// `~/.config/ai-memory/config.toml`). One shared lock closes the race.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::config::test_env_lock()
    }

    /// Run `migrate` against a `config.toml` materialised under a
    /// tempdir `$HOME`. Returns (exit_code, stdout_text, stderr_text,
    /// on_disk_config). Holds the env lock for the duration.
    pub(super) fn run_migrate_with_home(
        config_body: Option<&str>,
        dry_run: bool,
        also_clean: bool,
    ) -> (i32, String, String, String) {
        let _g = env_lock();
        let home = tempfile::tempdir().expect("tempdir");
        let cfg_path = home.path().join(".config/ai-memory/config.toml");
        if let Some(body) = config_body {
            let dir = cfg_path.parent().expect("config parent");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&cfg_path, body).unwrap();
        }
        let prev_home = std::env::var("HOME").ok();
        let prev_xdg = std::env::var("XDG_CONFIG_HOME").ok();
        // SAFETY: serialised via `env_lock()`; restored before the lock
        // is released so no other test observes the tempdir HOME.
        //
        // #3002 — `AppConfig::config_path()` now resolves through
        // `dirs::config_dir()`, which honors `XDG_CONFIG_HOME`. Pin it to
        // the tempdir's `.config` so the migrate command resolves to the
        // same `<home>/.config/ai-memory/config.toml` this helper writes,
        // regardless of the ambient host `XDG_CONFIG_HOME`.
        unsafe {
            std::env::set_var("HOME", home.path());
            std::env::set_var("XDG_CONFIG_HOME", home.path().join(".config"));
        }
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let code = {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let args = ConfigCliArgs {
                action: ConfigAction::Migrate {
                    dry_run,
                    also_clean_claude_json: also_clean,
                },
            };
            run(std::path::Path::new("unused.db"), args, &mut out).expect("run ok")
        };
        let on_disk = std::fs::read_to_string(&cfg_path).unwrap_or_default();
        unsafe {
            match prev_home {
                Some(h) => std::env::set_var("HOME", h),
                None => std::env::remove_var("HOME"),
            }
            match prev_xdg {
                Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
        }
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
            on_disk,
        )
    }

    /// #3432 — like [`run_migrate_with_home`] but also returns stdout and
    /// the on-disk config AFTER the run, so a test can assert both that no
    /// secret reached a stream and that the durable file still holds the
    /// real secret (the redaction is display-only).
    pub(super) fn run_migrate_capture(
        config_body: &str,
        dry_run: bool,
    ) -> (i32, String, String, String) {
        run_migrate_with_home(Some(config_body), dry_run, false)
    }

    /// DENIED path, table-driven: across both layouts and both modes (and
    /// the validator-refused arm), no secret VALUE may appear on stdout or
    /// stderr.
    #[test]
    fn migrate_never_prints_a_secret_value_3432() {
        let secrets = [
            S_LEGACY_TOP,
            S_RERANKER,
            S_LLM,
            S_EMBEDDINGS,
            S_HMAC,
            S_WRONG_TYPED,
        ];
        let cases: [(&str, String, bool, i32); 7] = [
            ("legacy/maximal", legacy_body_maximal(), true, 1),
            // The migrated file carries an inline `[llm].api_key`, so the
            // daemon's secret-handling validator refuses the write. The
            // refusal message must not carry the secret either.
            ("legacy/maximal", legacy_body_maximal(), false, 3),
            ("legacy/migratable", legacy_body_migratable(), true, 1),
            ("legacy/migratable", legacy_body_migratable(), false, 0),
            ("v2/partial", v2_body_partial(), true, 1),
            ("v2/partial", v2_body_partial(), false, 0),
            // #3432 amendment 2 — the round-trip arm. The migrated text is
            // valid TOML but does not deserialize into `AppConfig`, so
            // `migrate` refuses (exit 3) and reports serde's error, which
            // embeds the offending VALUE in the message BODY.
            (
                "legacy/wrong-typed-secret",
                legacy_body_wrong_typed_secret(),
                false,
                3,
            ),
        ];
        for (layout, body, dry_run, expected_code) in cases {
            let (code, stdout, stderr, on_disk) = run_migrate_capture(&body, dry_run);
            assert_eq!(
                code, expected_code,
                "{layout} dry_run={dry_run}: unexpected exit\nstderr: {stderr}"
            );
            // #6583 — a failing leak check names the fixture by index and
            // never echoes the fixture or the stream that carries it.
            for (fixture_idx, fixture) in secrets.iter().enumerate() {
                if !body.contains(fixture) {
                    continue;
                }
                assert!(
                    !stdout.contains(fixture),
                    "{layout} dry_run={dry_run}: credential fixture #{fixture_idx} leaked on STDOUT"
                );
                assert!(
                    !stderr.contains(fixture),
                    "{layout} dry_run={dry_run}: credential fixture #{fixture_idx} leaked on STDERR"
                );
            }
            // Data integrity: the redaction is DISPLAY-ONLY. Whatever ends
            // up on disk must still hold the real credentials — a masked
            // value written back would be silent credential destruction.
            if code == 0 {
                for (fixture_idx, fixture) in secrets.iter().enumerate() {
                    if body.contains(fixture) {
                        assert!(
                            on_disk.contains(fixture),
                            "{layout}: migrate MASKED credential fixture #{fixture_idx} in the \
                             written file — redaction must never touch the durable artifact"
                        );
                    }
                }
            } else {
                assert_eq!(
                    on_disk, body,
                    "{layout} dry_run={dry_run}: a non-success run must leave the \
                     original config byte-identical"
                );
            }
        }
    }

    /// `config check`'s #3197 guarantee is preserved AND its diagnostics
    /// improved: the position survives, the value does not.
    #[test]
    fn check_reports_the_position_without_the_value_3432() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad-3432.toml");
        std::fs::write(&path, format!("api_key = \"{S_LEGACY_TOP}\"unclosed\n")).unwrap();
        let (code, stdout, err) = run_check_file(path);
        assert_eq!(code, 3);
        assert!(
            !err.contains(S_LEGACY_TOP),
            "the output must not contain the forbidden text"
        );
        assert!(err.contains("not valid TOML"), "{err}");
        assert!(
            err.contains("line"),
            "the position must survive so the operator can fix it: {err}"
        );
        assert!(stdout.is_empty());
    }

    /// #3001 — a malformed legacy value (here `cross_encoder` as a STRING,
    /// which the migrator folds into `[reranker].enabled` where a bool is
    /// expected) must NOT be laundered into a v2 file the daemon then fails
    /// to parse. The migrate command must FAIL LOUD (non-zero exit, no v2
    /// file written, no `.bak`), leaving the original config byte-identical.
    #[test]
    fn run_migrate_malformed_legacy_fails_closed_and_writes_nothing() {
        let _g = env_lock();
        let home = tempfile::tempdir().expect("tempdir");
        let dir = home.path().join(".config/ai-memory");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        // Valid TOML, but `cross_encoder` is a STRING (should be a bool);
        // `build_migrated_table` maps it into `[reranker].enabled`.
        let body = "tier = \"autonomous\"\ncross_encoder = \"ms-marco-MiniLM-L-6-v2\"\n";
        std::fs::write(&cfg_path, body).unwrap();

        let prev_home = std::env::var("HOME").ok();
        let prev_xdg = std::env::var("XDG_CONFIG_HOME").ok();
        // SAFETY: serialised via `env_lock()`; restored below.
        unsafe {
            std::env::set_var("HOME", home.path());
            std::env::set_var("XDG_CONFIG_HOME", home.path().join(".config"));
        }
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let code = {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let args = ConfigCliArgs {
                action: ConfigAction::Migrate {
                    dry_run: false,
                    also_clean_claude_json: false,
                },
            };
            run(std::path::Path::new("unused.db"), args, &mut out).expect("run ok")
        };
        unsafe {
            match prev_home {
                Some(h) => std::env::set_var("HOME", h),
                None => std::env::remove_var("HOME"),
            }
            match prev_xdg {
                Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
        }

        let stderr = String::from_utf8(stderr).unwrap();
        // FAIL LOUD: non-zero exit, never "OK: migrated".
        assert_ne!(
            code, 0,
            "expected non-zero refusal, got 0; stderr: {stderr}"
        );
        assert!(
            stderr.contains("does not parse") && stderr.contains("refusing to write"),
            "expected a loud parse-refusal, got: {stderr}"
        );
        assert!(!stderr.contains("OK: migrated"), "must NOT claim success");
        // The original config is byte-identical (nothing was written).
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            body,
            "original config must be untouched"
        );
        // No `.bak` file was written alongside it.
        let bak_present = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".bak."));
        assert!(
            !bak_present,
            "no backup file must be written on a refused migrate"
        );
    }

    #[test]
    fn check_valid_toml_returns_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ok.toml");
        std::fs::write(&path, "tier = \"keyword\"\n").unwrap();
        let (code, _stdout, err) = run_check_file(path);
        assert_eq!(code, 0);
        assert!(err.contains("valid TOML"), "got: {err}");
    }

    #[test]
    fn check_invalid_toml_returns_three_without_echoing_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.toml");
        std::fs::write(&path, "api_key = \"sekrit-must-not-leak\"unclosed\n").unwrap();
        let (code, _stdout, err) = run_check_file(path);
        assert_eq!(code, 3);
        assert!(err.contains("not valid TOML"), "got: {err}");
        assert!(
            !err.contains("sekrit-must-not-leak"),
            "toml error Display must not leak the secret"
        );
    }

    /// #3715 — `config check` is the DETECTOR: valid TOML carrying keys the
    /// daemon would refuse to boot on exits 5, names every key with its
    /// nearest sibling and the repair command, and never refuses (it is a
    /// report). Secrets on the same file are not echoed.
    #[test]
    fn check_reports_unknown_keys_with_exit_five_and_no_secret_echo() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg.toml");
        std::fs::write(
            &path,
            "api_key = \"sekrit-must-not-leak\"\n\n[memory]\ntier = \"x\"\n\n[storage]\ndb_mmap_size_byte = 1\n",
        )
        .unwrap();
        let (code, _stdout, err) = run_check_file(path.clone());
        assert_eq!(code, 5);
        assert!(err.contains("WOULD REFUSE"), "got: {err}");
        assert!(err.contains("`memory`"), "got: {err}");
        assert!(err.contains("`storage.db_mmap_size_byte`"), "got: {err}");
        assert!(err.contains("db_mmap_size_bytes"), "nearest sibling: {err}");
        assert!(err.contains("config check --file"), "repair hint: {err}");
        assert!(!err.contains("sekrit-must-not-leak"), "secret echoed");
        // The file is untouched — a detector never repairs.
        assert!(std::fs::read_to_string(&path).unwrap().contains("[memory]"));
    }

    /// #3715 — a clean file still exits 0 and says so.
    #[test]
    fn check_clean_file_reports_no_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg.toml");
        std::fs::write(
            &path,
            "schema_version = 2\n[deployment]\nshape = \"team\"\n",
        )
        .unwrap();
        let (code, _stdout, err) = run_check_file(path);
        assert_eq!(code, 0);
        assert!(err.contains("no unknown keys"));
    }

    /// #3714 — `config show` renders the shape's derivation table with a
    /// FLOOR / default marker on every row; a missing file renders
    /// `singleton`; an unknown key ELSEWHERE in the file does not stop the
    /// render (it parses through `toml::Value`).
    #[test]
    fn show_renders_the_shape_table_with_markers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg.toml");
        std::fs::write(
            &path,
            "[deployment]\nshape = \"production\"\n\n[memory]\ntier = \"x\"\n",
        )
        .unwrap();
        let (code, text, _stderr) = run_show_action(&path, false, false);
        assert_eq!(code, 0);
        assert!(
            text.contains("[deployment] shape = \"production\""),
            "{text}"
        );
        assert!(
            text.contains("security_posture") && text.contains("asi-hard"),
            "{text}"
        );
        assert!(text.contains("FLOOR"), "{text}");
        assert!(
            text.contains("at_rest") && text.contains("pending recovery escrow"),
            "{text}"
        );

        let missing = dir.path().join("absent.toml");
        let (code, text, _stderr) = run_show_action(&missing, false, false);
        assert_eq!(code, 0);
        assert!(
            text.contains("[deployment] shape = \"singleton\""),
            "{text}"
        );
        assert!(text.contains("standard"), "{text}");
    }

    /// #3714 — a typo in the primary input fails loud, never `singleton`.
    #[test]
    fn show_refuses_an_unrecognised_shape_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg.toml");
        std::fs::write(&path, "[deployment]\nshape = \"prod\"\n").unwrap();
        let (code, _stdout, stderr) = run_show_action(&path, false, false);
        assert_eq!(code, 3);
        assert!(stderr.contains("production"));
    }

    /// #3715 item 4 — `--effective --provenance`: a value the file sets is
    /// printed and attributed to the file (presence); a leaf the file does
    /// not set is listed as unset / compiled-default (absence on the same
    /// manifest); a secret-bearing value is masked while its key stays
    /// (presence of the key, absence of the credential); the printed
    /// document re-loads through the boot loader to the same configuration
    /// and carries no key the schema does not know.
    #[test]
    fn issue_3715_show_effective_attributes_each_leaf_and_masks_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg.toml");
        // The #3432 funnel's value-shape backstop is what this cell holds
        // load-bearing: NO accepted, serialised AppConfig field carries a
        // secret-suffixed NAME (`api_key` / `hmac_secret` are skip-serialised;
        // `[llm].api_key` is refused at load), so the funnel's key heuristic
        // has nothing to mask here — but a credential parked in an INNOCENT
        // field (an AWS access-key id as `[llm].model`) is exactly what the
        // backstop exists for, and bypassing `render_redacted_toml` prints it.
        crate::secret_screen::set_screen_mode(crate::secret_screen::SecretScreenMode::Redact);
        std::fs::write(
            &path,
            "schema_version = 2\napi_key = \"sk-PLAINTEXT-CREDENTIAL-3715\"\n\
             [llm]\nmodel = \"AKIAEXAMPLE3715AAAAB\"\n\
             [storage]\ndefault_namespace = \"team-x\"\n",
        )
        .unwrap();
        let (code, text, err) = run_show_action(&path, true, true);
        assert_eq!(code, 0, "{err}");
        let file_origin = format!("# file {}", path.display());
        assert!(
            !text.contains("AKIAEXAMPLE3715AAAAB"),
            "the funnel masks a credential-shaped value"
        );
        assert!(
            text.contains(&format!(
                "model = {:?}",
                crate::secret_screen::REDACTION_PLACEHOLDER
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "llm.model = {:?}  {file_origin}",
                crate::secret_screen::REDACTION_PLACEHOLDER
            )),
            "the manifest carries the masked value too: {text}"
        );
        assert!(
            text.contains("# effective configuration: loaded from"),
            "{text}"
        );
        // Presence: the file value, in the document and in the manifest.
        assert!(text.contains("default_namespace = \"team-x\""), "{text}");
        assert!(
            text.contains(&format!(
                "storage.default_namespace = \"team-x\"  {file_origin}"
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!("schema_version = 2  {file_origin}")),
            "{text}"
        );
        // Absence on the same manifest: an unset leaf is not attributed to
        // the file and is not given a value this verb did not resolve.
        assert!(
            text.contains(
                "storage.archive_on_gc = (unset: the compiled default applies at use)  \
                 # compiled-default"
            ),
            "{text}"
        );
        // The credential: key present, bytes absent.
        assert!(
            !text.contains("sk-PLAINTEXT-CREDENTIAL-3715"),
            "the output must not contain the forbidden text"
        );
        assert!(
            text.contains(&format!(
                "api_key = {:?}  {file_origin}",
                crate::config_redact::CONFIG_REDACTION_MASK
            )),
            "{text}"
        );
        // The environment section names variables, never values.
        assert!(text.contains("# environment: "), "{text}");
        assert!(text.contains("names only"), "{text}");
        // Round trip: the printed document (above the manifest) is a config
        // the boot loader accepts with no unknown key, and it resolves to
        // the same storage section.
        let document: String = text
            .lines()
            .skip(1)
            .take_while(|l| !l.starts_with("# provenance"))
            .collect::<Vec<_>>()
            .join("\n");
        let again = dir.path().join("again.toml");
        std::fs::write(&again, &document).unwrap();
        let reloaded = crate::config::AppConfig::try_load_from_optional(&again)
            .expect("the effective document re-loads through the boot loader");
        assert_eq!(
            reloaded
                .storage
                .as_ref()
                .and_then(|s| s.default_namespace.clone())
                .as_deref(),
            Some("team-x")
        );
        assert_eq!(reloaded.schema_version, Some(2));
        let value: toml::Value = toml::from_str(&document).unwrap();
        assert!(
            crate::config::unknown_keys::find_unknown_keys(&value).is_empty(),
            "the effective document must carry no key the schema does not know"
        );
    }

    /// #3715 item 3 through item 4: a deprecated key is shown with its
    /// replacement on the manifest and its value still applies (control);
    /// the boot loader's refusals reach this verb unchanged — an unknown
    /// key exits EX_CONFIG with the unknown-key text, and the document is
    /// not printed.
    #[test]
    fn issue_3715_show_effective_names_deprecations_and_refuses_like_boot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.toml");
        std::fs::write(&path, "llm_model = \"legacy-m\"\n").unwrap();
        let (code, text, err) = run_show_action(&path, true, true);
        assert_eq!(code, 0, "{err}");
        assert!(
            text.contains("llm_model = \"legacy-m\""),
            "the value still applies: {text}"
        );
        assert!(
            text.contains("# DEPRECATED since 0.7.0 — use [llm].model; removal not scheduled"),
            "{text}"
        );
        // A replacement key carries no deprecation note (absence, same manifest).
        assert!(!text.contains("llm.model = (unset: the compiled default applies at use)  # compiled-default  # DEPRECATED"), "the output must not contain the forbidden text");

        let bad = dir.path().join("typo.toml");
        std::fs::write(&bad, "[storage]\ndefault_namespac = \"x\"\n").unwrap();
        let (code, text, err) = run_show_action(&bad, true, false);
        assert_eq!(code, crate::config::EX_CONFIG, "{err}");
        assert!(err.contains("unknown key"), "{err}");
        assert!(err.contains("default_namespac"), "{err}");
        assert!(
            !text.contains("default_namespac"),
            "nothing printed on refusal"
        );
    }

    /// v1.0.0 #10263 — one row per outcome of the backup write: the exit
    /// code and the exact first line. A backup whose directory fsync failed
    /// IS on disk but may not survive a crash, so the migrated file is not
    /// written over the only durable copy of the original (exit 6); a backup
    /// that was never written stays exit 4 with its own words.
    #[test]
    fn run_migrate_backup_outcome_table_10263() {
        use crate::storage::snapshot_file::seam;
        const LEGACY_BODY: &str = "llm_model = \"gemma\"\n";
        // (failing step, exit code, stderr fragment, original untouched)
        let rows: [(Option<seam::Step>, i32, &str, bool); 3] = [
            (None, 0, "OK: migrated", false),
            (
                Some(seam::Step::FileSync),
                4,
                "ERROR: could not write backup",
                true,
            ),
            (
                Some(seam::Step::DirSync),
                6,
                "is written but not confirmed durable: the fsync of its directory",
                true,
            ),
        ];
        for (step, want_code, want_text, untouched) in rows {
            seam::reset();
            if let Some(step) = step {
                seam::inject_step_errno_at(step, libc::EIO, 1);
            }
            let (code, _stdout, stderr, on_disk) =
                run_migrate_with_home(Some(LEGACY_BODY), false, false);
            seam::reset();
            assert_eq!(code, want_code, "row {step:?}: {stderr}");
            assert!(stderr.contains(want_text), "row {step:?}: {stderr}");
            assert_eq!(on_disk == LEGACY_BODY, untouched, "row {step:?}: {on_disk}");
            if want_code == 6 {
                assert!(
                    stderr.contains("refusing to write the migrated config"),
                    "row {step:?}: {stderr}"
                );
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::needless_borrows_for_generic_args)]
#[path = "config_not_durable_10317_tests.rs"]
mod not_durable_10317_tests;
