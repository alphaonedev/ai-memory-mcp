// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10837`) — Operator Identity Bootstrap & 1-command preset setup:
//! `ai-memory init --preset <workstation|team|enterprise-fed>`.
//!
//! Ties `#10836` + `#10837` + `#10840` + `#10843` together with zero Minute-1 friction:
//! 1. Creates keys directory at `0700` and mints the operator signing keypair
//!    (`operator.key` `0600` + `operator.key.pub` `0644`) + per-agent signing
//!    keypair (`<agent>.priv` `0600` + `<agent>.pub` `0644`).
//! 2. Initializes the SQLite database at `0600` (`workstation`/`team`) — or
//!    scaffolds a PostgreSQL 19 connection template (`enterprise-fed`).
//! 3. Writes a validated hardened `config.toml` (`0600`) with
//!    `[security] require_agent_attestation = true`,
//!    `[swarm_guard] enabled = true`, `[corroboration] cap_non_operator_writes = true`,
//!    `[deployment] shape`, and honest `AI_MEMORY_CONFIDENCE_DECAY=1` +
//!    `AI_MEMORY_APPEND_ONLY=1` runtime notes.
//! 4. Prints the copy-paste MCP client block (`--profile core` or `--profile full`)
//!    and runs read-only posture verification checks for clean sign-off.

use crate::cli::CliOutput;
use anyhow::{Context as _, Result, bail};
use clap::{Args, ValueEnum};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Deployment preset for `ai-memory init --preset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InitPreset {
    /// Single-operator workstation (SQLite 0600, `shape = "singleton"`).
    Workstation,
    /// Multi-agent team server (SQLite 0600, `shape = "team"`).
    Team,
    /// Enterprise federated PostgreSQL 19 cluster (`shape = "federated"`).
    EnterpriseFed,
}

impl InitPreset {
    /// Canonical `[deployment] shape` token for this preset.
    #[must_use]
    pub const fn deployment_shape(self) -> &'static str {
        match self {
            Self::Workstation => "singleton",
            Self::Team => "team",
            Self::EnterpriseFed => "federated",
        }
    }

    /// Canonical preset name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workstation => "workstation",
            Self::Team => "team",
            Self::EnterpriseFed => "enterprise-fed",
        }
    }
}

/// MCP tool profile printed in the copy-paste client snippet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InitProfile {
    #[default]
    Core,
    Full,
}

impl InitProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Full => "full",
        }
    }
}

#[derive(Args)]
pub struct InitArgs {
    /// Deployment preset (`workstation`, `team`, or `enterprise-fed`).
    #[arg(long, value_enum, default_value_t = InitPreset::Workstation)]
    pub preset: InitPreset,
    /// Target directory for config, keys, and SQLite DB (defaults to `~/.config/ai-memory`).
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Agent identifier to mint a signing keypair for (default: `ai:operator`).
    #[arg(long, default_value = "ai:operator")]
    pub agent_id: String,
    /// MCP profile to emit in the copy-paste client config snippet (`core` or `full`).
    #[arg(long, value_enum, default_value_t = InitProfile::Core)]
    pub profile: InitProfile,
    /// Overwrite an existing `config.toml` (existing signing keys are NEVER overwritten).
    #[arg(long)]
    pub force_config: bool,
}

/// Outcome of bootstrapping the operator Ed25519 keypair in `key_dir`.
#[derive(Debug, Clone, Serialize)]
pub struct OperatorKeyBootstrap {
    pub key_path: PathBuf,
    pub pub_path: PathBuf,
    pub pubkey_b64: String,
    pub minted: bool,
}

/// Idempotently ensure `<key_dir>/operator.key` (mode `0600`, raw 32-byte seed)
/// and `<key_dir>/operator.key.pub` (mode `0644`, URL-safe base64 no-pad) exist.
/// Never overwrites an existing operator key.
///
/// # Errors
/// Fails if `key_dir` cannot be created/chmodded, if a symlink is planted at
/// either key path, or if an existing key file is malformed.
pub fn ensure_operator_keypair(key_dir: &Path) -> Result<OperatorKeyBootstrap> {
    use base64::Engine as _;

    std::fs::create_dir_all(key_dir)
        .with_context(|| format!("init: create key dir {}", key_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(key_dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("init: chmod 0700 {}", key_dir.display()))?;
    }

    let key_path = key_dir.join("operator.key");
    let pub_path = key_dir.join(crate::governance::rules_store::OPERATOR_PUBKEY_KEYGEN_FILE);
    crate::storage::snapshot_file::refuse_symlink(&key_path)?;
    crate::storage::snapshot_file::refuse_symlink(&pub_path)?;

    if key_path.exists() {
        let raw = zeroize::Zeroizing::new(
            std::fs::read(&key_path)
                .with_context(|| format!("init: read existing {}", key_path.display()))?,
        );
        let seed_arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "init: existing operator key {} has invalid length {} (expected 32 bytes)",
                key_path.display(),
                raw.len()
            )
        })?;
        let seed = zeroize::Zeroizing::new(seed_arr);
        let verifying = SigningKey::from_bytes(&seed).verifying_key();
        let pubkey_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verifying.to_bytes());
        if !pub_path.exists() {
            write_file_mode(&pub_path, pubkey_b64.as_bytes(), 0o644)?;
        }
        return Ok(OperatorKeyBootstrap {
            key_path,
            pub_path,
            pubkey_b64,
            minted: false,
        });
    }

    let mut csprng = rand_core::OsRng;
    let signing = SigningKey::generate(&mut csprng);
    let seed = signing.to_bytes();
    let pub_bytes = signing.verifying_key().to_bytes();
    let pubkey_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pub_bytes);

    write_file_mode(&key_path, &seed, 0o600)?;
    write_file_mode(&pub_path, pubkey_b64.as_bytes(), 0o644)?;

    Ok(OperatorKeyBootstrap {
        key_path,
        pub_path,
        pubkey_b64,
        minted: true,
    })
}

fn write_file_mode(path: &Path, bytes: &[u8], #[allow(unused_variables)] mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("init-file");
    let pid = std::process::id();

    let mut stage_path = None;
    let mut stage_file = None;
    for attempt in 0u32..32 {
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{attempt}"));
        match crate::storage::snapshot_file::open_new_private_io(&candidate) {
            Ok(f) => {
                stage_path = Some(candidate);
                stage_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(e).with_context(|| format!("init: stage {}", path.display()));
            }
        }
    }
    let tmp_path = stage_path.ok_or_else(|| {
        anyhow::anyhow!(
            "init: could not allocate staging file for {}",
            path.display()
        )
    })?;
    let mut f = stage_file.expect("stage_file is paired with stage_path");

    let write_res = (|| -> Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(mode))?;
        }
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("init: commit {}", path.display()))?;
        let _ = crate::storage::snapshot_file::sync_parent_dir(path, "init");
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Build the hardened `config.toml` body for `preset` and validate that it
/// deserializes cleanly into [`crate::config::AppConfig`].
///
/// # Errors
/// Fails if the generated TOML cannot be validated against `AppConfig`.
pub fn render_hardened_config(
    preset: InitPreset,
    db_path: Option<&Path>,
    operator_pubkey_b64: &str,
) -> Result<String> {
    render_hardened_config_for_agent(preset, db_path, operator_pubkey_b64, "ai:operator")
}

/// Build the hardened `config.toml` body for `preset` with an explicit
/// `[admin].agent_ids` entry for `admin_agent_id` so `[corroboration]
/// cap_non_operator_writes = true` never silently downgrades the bootstrapped
/// operator's own `tier = "long"` writes (`#10836` Field Lesson #6 / `#10837`).
///
/// # Errors
/// Fails if `admin_agent_id` fails validation or the generated TOML cannot be
/// validated against `AppConfig`.
pub fn render_hardened_config_for_agent(
    preset: InitPreset,
    db_path: Option<&Path>,
    operator_pubkey_b64: &str,
    admin_agent_id: &str,
) -> Result<String> {
    crate::validate::validate_agent_id(admin_agent_id)
        .with_context(|| format!("init: invalid admin_agent_id '{admin_agent_id}'"))?;
    let shape = preset.deployment_shape();
    let db_line = db_path.map_or_else(
        || "# store_url configured via AI_MEMORY_STORE_URL_FILE (PostgreSQL 19)\n".to_string(),
        |p| format!("db = \"{}\"\n", p.display().to_string().replace('\\', "/")),
    );
    let rendered = format!(
        "# Generated by `ai-memory init --preset {}` (v1.1.0)\n\
         # Operator verifying key (stored in keys/operator.key.pub):\n\
         #   AI_MEMORY_OPERATOR_PUBKEY={operator_pubkey_b64}\n\
         # Recommended runtime env:\n\
         #   export AI_MEMORY_CONFIDENCE_DECAY=1\n\
         #   export AI_MEMORY_APPEND_ONLY=1\n\
         #   export AI_MEMORY_ADMIN_AGENT_IDS={admin_agent_id}\n\
         {db_line}\n\
         [deployment]\n\
         shape = \"{shape}\"\n\n\
         [admin]\n\
         agent_ids = [\"{admin_agent_id}\"]\n\n\
         [governance]\n\
         require_operator_pubkey = true\n\n\
         [security]\n\
         require_agent_attestation = true\n\
         secret_screen_mode = \"refuse\"\n\n\
         [swarm_guard]\n\
         enabled = true\n\n\
         [corroboration]\n\
         cap_non_operator_writes = true\n",
        preset.as_str()
    );
    let _parsed: crate::config::AppConfig = toml::from_str(&rendered)
        .context("init: generated config.toml failed AppConfig validation")?;
    Ok(rendered)
}

#[derive(Debug, Serialize)]
struct InitReport {
    preset: InitPreset,
    deployment_shape: &'static str,
    root_dir: PathBuf,
    keys_dir: PathBuf,
    operator_key: OperatorKeyBootstrap,
    agent_id: String,
    agent_pubkey_b64: String,
    config_path: PathBuf,
    db_path: Option<PathBuf>,
    pg_template_path: Option<PathBuf>,
    mcp_client_snippet: serde_json::Value,
    doctor_signoff_ok: bool,
    checks: Vec<String>,
}

/// Execute `ai-memory init --preset <workstation|team|enterprise-fed>`.
///
/// # Errors
/// Returns an error if validation, key bootstrap, DB init, config write, or
/// read-only verification checks fail.
pub fn run(args: InitArgs, json: bool, out: &mut CliOutput<'_>) -> Result<()> {
    crate::validate::validate_agent_id(&args.agent_id)
        .with_context(|| format!("init: invalid --agent-id '{}'", args.agent_id))?;

    let root_dir = match args.dir {
        Some(d) => d,
        None => dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ai-memory"),
    };
    std::fs::create_dir_all(&root_dir)
        .with_context(|| format!("init: create root dir {}", root_dir.display()))?;
    let keys_dir = root_dir.join("keys");

    // 1. Operator signing keypair (0700 dir, 0600 priv, 0644 pub) + agent signing keypair.
    let operator_key = ensure_operator_keypair(&keys_dir)?;
    let (agent_kp_opt, _) = crate::identity::keypair::ensure_and_load_label_keypair_in(
        Ok(keys_dir.clone()),
        &args.agent_id,
        true,
    )
    .with_context(|| format!("init: mint agent keypair for '{}'", args.agent_id))?;
    let agent_kp = agent_kp_opt
        .ok_or_else(|| anyhow::anyhow!("init: failed to load agent keypair '{}'", args.agent_id))?;
    let agent_pubkey_b64 = agent_kp.public_base64();

    // 2. Database initialization (SQLite 0600) or PG 19 template scaffold.
    let mut db_path: Option<PathBuf> = None;
    let mut pg_template_path: Option<PathBuf> = None;
    match args.preset {
        InitPreset::Workstation | InitPreset::Team => {
            let p = root_dir.join("ai-memory.db");
            let conn = crate::db::open(&p)
                .with_context(|| format!("init: open/migrate SQLite DB at {}", p.display()))?;
            drop(conn);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("init: chmod 0600 {}", p.display()))?;
            }
            db_path = Some(p);
        }
        InitPreset::EnterpriseFed => {
            let tpl = root_dir.join("postgres-store.env.example");
            let tpl_body = "# PostgreSQL 19 + Apache AGE + pgvector connection template\n\
                            # Store actual credentials in a 0600 file and point AI_MEMORY_STORE_URL_FILE at it.\n\
                            # postgres://<user>:<password>@<host>:5445/ai_memory?sslmode=verify-full&sslrootcert=<ca.crt>\n\
                            AI_MEMORY_CONFIDENCE_DECAY=1\n\
                            AI_MEMORY_APPEND_ONLY=1\n";
            write_file_mode(&tpl, tpl_body.as_bytes(), 0o600)?;
            pg_template_path = Some(tpl);
        }
    }

    // 3. Validated hardened config.toml (with `[admin].agent_ids` wired for
    //    `args.agent_id` so `cap_non_operator_writes = true` never downgrades
    //    the bootstrapped operator's `tier = "long"` writes).
    let config_path = root_dir.join("config.toml");
    let rendered_cfg = render_hardened_config_for_agent(
        args.preset,
        db_path.as_deref(),
        &operator_key.pubkey_b64,
        &args.agent_id,
    )?;
    if config_path.exists() && !args.force_config {
        // Validate existing config rather than clobbering user customizations.
        let existing = std::fs::read_to_string(&config_path)?;
        let _: crate::config::AppConfig = toml::from_str(&existing).with_context(|| {
            format!("init: existing {} failed validation", config_path.display())
        })?;
    } else {
        write_file_mode(&config_path, rendered_cfg.as_bytes(), 0o600)?;
    }

    // 4. Copy-paste MCP client block + read-only doctor posture verification.
    let mut mcp_args = vec![
        "mcp".to_string(),
        "--profile".to_string(),
        args.profile.as_str().to_string(),
    ];
    if let Some(ref p) = db_path {
        mcp_args.push("--db".to_string());
        mcp_args.push(p.display().to_string());
    }
    let mcp_client_snippet = serde_json::json!({
        "mcpServers": {
            "ai-memory": {
                "command": "ai-memory",
                "args": mcp_args,
                "env": {
                    "AI_MEMORY_KEY_DIR": keys_dir.display().to_string(),
                    "AI_MEMORY_ADMIN_AGENT_IDS": args.agent_id,
                    "AI_MEMORY_CONFIDENCE_DECAY": "1",
                    "AI_MEMORY_APPEND_ONLY": "1"
                }
            }
        }
    });

    // Step 4: read-only verification checks via real `ai-memory doctor`
    // (never opens the freshly initialized SQLite DB read-write).
    let mut checks = Vec::new();
    let cfg_ok = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| toml::from_str::<crate::config::AppConfig>(&s).ok())
        .is_some();
    checks.push(format!("config_toml_valid={cfg_ok}"));
    let op_pub_ok = operator_key.pub_path.is_file() && operator_key.key_path.is_file();
    checks.push(format!("operator_keypair_present={op_pub_ok}"));
    let db_ok = match &db_path {
        Some(p) => {
            let mut doc_stdout = Vec::new();
            let mut doc_stderr = Vec::new();
            let mut doc_out = CliOutput::from_std(&mut doc_stdout, &mut doc_stderr);
            let doc_args = crate::cli::doctor::DoctorArgs {
                json: true,
                fail_on_warn: false,
                agent_id: Some(args.agent_id.clone()),
                ..crate::cli::doctor::DoctorArgs::default()
            };
            match crate::cli::doctor::run(p, &doc_args, &mut doc_out) {
                Ok(exit_code) => {
                    let parsed_doc = serde_json::from_slice::<serde_json::Value>(&doc_stdout).ok();
                    let overall = parsed_doc
                        .as_ref()
                        .and_then(|v| v.get("overall"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown");
                    let critical_sections: Vec<String> = parsed_doc
                        .as_ref()
                        .and_then(|v| v.get("sections"))
                        .and_then(serde_json::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter(|s| {
                                    s.get("severity").and_then(serde_json::Value::as_str)
                                        == Some("critical")
                                })
                                .filter_map(|s| s.get("name").and_then(serde_json::Value::as_str))
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    checks.push(format!(
                        "doctor_readonly_exit={exit_code},overall={overall},critical={}",
                        critical_sections.join("|")
                    ));
                    // Storage section must not be Critical; host-wide sections
                    // outside the freshly initialized root_dir (e.g. an unrelated
                    // already-present host keystore or global config) must not
                    // falsely fail an isolated `--dir` bootstrap, whereas
                    // Storage/Housekeeping Critical findings always fail sign-off.
                    let storage_critical = critical_sections
                        .iter()
                        .any(|n| n == "Storage" || n == "Housekeeping");
                    p.is_file() && !storage_critical && parsed_doc.is_some()
                }
                Err(e) => {
                    checks.push(format!("doctor_readonly_error={e}"));
                    false
                }
            }
        }
        None => pg_template_path.as_ref().is_some_and(|p| p.is_file()),
    };
    checks.push(format!("storage_ready={db_ok}"));
    let doctor_signoff_ok = cfg_ok && op_pub_ok && db_ok;

    let report = InitReport {
        preset: args.preset,
        deployment_shape: args.preset.deployment_shape(),
        root_dir,
        keys_dir,
        operator_key,
        agent_id: args.agent_id,
        agent_pubkey_b64,
        config_path,
        db_path,
        pg_template_path,
        mcp_client_snippet,
        doctor_signoff_ok,
        checks,
    };

    if json {
        writeln!(out.stdout, "{}", serde_json::to_string(&report)?)?;
    } else {
        writeln!(
            out.stdout,
            "ai-memory init complete (preset={}, shape={}, signoff={})",
            report.preset.as_str(),
            report.deployment_shape,
            if report.doctor_signoff_ok {
                "PASS"
            } else {
                "FAIL"
            }
        )?;
        writeln!(
            out.stdout,
            "  operator key: {} (minted={})",
            report.operator_key.key_path.display(),
            report.operator_key.minted
        )?;
        writeln!(
            out.stdout,
            "  operator pub: {} ({})",
            report.operator_key.pub_path.display(),
            report.operator_key.pubkey_b64
        )?;
        writeln!(
            out.stdout,
            "  config.toml:  {}",
            report.config_path.display()
        )?;
        if let Some(ref p) = report.db_path {
            writeln!(out.stdout, "  sqlite db:    {}", p.display())?;
        }
        if let Some(ref p) = report.pg_template_path {
            writeln!(out.stdout, "  pg template:  {}", p.display())?;
        }
        writeln!(out.stdout, "\nMCP client snippet:")?;
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string_pretty(&report.mcp_client_snippet)?
        )?;
    }

    if !report.doctor_signoff_ok {
        bail!("ai-memory init verification checks failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_all_three_presets_end_to_end() {
        for preset in [
            InitPreset::Workstation,
            InitPreset::Team,
            InitPreset::EnterpriseFed,
        ] {
            let td = tempfile::tempdir().expect("tempdir under TMPDIR");
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let args = InitArgs {
                preset,
                dir: Some(td.path().to_path_buf()),
                agent_id: "ai:operator".to_string(),
                profile: InitProfile::Core,
                force_config: false,
            };
            run(args, true, &mut out).expect("init preset succeeds");
            let parsed: serde_json::Value =
                serde_json::from_slice(&stdout).expect("valid json report");
            assert_eq!(parsed["doctor_signoff_ok"], true);
            assert_eq!(parsed["deployment_shape"], preset.deployment_shape());
            assert!(td.path().join("keys/operator.key").is_file());
            assert!(td.path().join("keys/operator.key.pub").is_file());
            assert!(td.path().join("config.toml").is_file());
            let cfg_text = std::fs::read_to_string(td.path().join("config.toml")).unwrap();
            assert!(
                cfg_text.contains("[admin]") && cfg_text.contains("agent_ids = [\"ai:operator\"]"),
                "hardened config.toml must wire [admin].agent_ids for the bootstrapped operator \
                 so cap_non_operator_writes never downgrades operator writes: {cfg_text}"
            );
            assert_eq!(
                parsed["mcp_client_snippet"]["mcpServers"]["ai-memory"]["env"]["AI_MEMORY_ADMIN_AGENT_IDS"],
                "ai:operator"
            );
            if matches!(preset, InitPreset::Workstation | InitPreset::Team) {
                let checks_arr = parsed["checks"].as_array().expect("checks array");
                assert!(
                    checks_arr.iter().any(|c| {
                        c.as_str()
                            .is_some_and(|s| s.starts_with("doctor_readonly_exit="))
                    }),
                    "Step 4 must run read-only doctor on SQLite presets: {checks_arr:?}"
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let dir_mode = std::fs::metadata(td.path().join("keys"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(dir_mode, 0o700);
                let key_mode = std::fs::metadata(td.path().join("keys/operator.key"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(key_mode, 0o600);
            }
            // Re-running init must NOT overwrite the existing operator key.
            let first_bytes = std::fs::read(td.path().join("keys/operator.key")).unwrap();
            let mut stdout2 = Vec::new();
            let mut stderr2 = Vec::new();
            let mut out2 = CliOutput::from_std(&mut stdout2, &mut stderr2);
            run(
                InitArgs {
                    preset,
                    dir: Some(td.path().to_path_buf()),
                    agent_id: "ai:operator".to_string(),
                    profile: InitProfile::Full,
                    force_config: false,
                },
                true,
                &mut out2,
            )
            .expect("second init is idempotent");
            let second_bytes = std::fs::read(td.path().join("keys/operator.key")).unwrap();
            assert_eq!(first_bytes, second_bytes);
            let parsed2: serde_json::Value = serde_json::from_slice(&stdout2).unwrap();
            assert_eq!(parsed2["operator_key"]["minted"], false);
        }
    }
}
