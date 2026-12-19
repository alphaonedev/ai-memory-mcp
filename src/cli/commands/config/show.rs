// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory config show` rendering — deployment shape table (#3714) and
//! redacted effective configuration with provenance (#3715).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::check::write_not_valid_toml;
use crate::cli::CliOutput;
use crate::models::field_names;

/// #3715 item 4 — the provenance word for a leaf the file does not set.
const ORIGIN_COMPILED_DEFAULT: &str = "compiled-default";

/// #3715 item 4 — where the effective configuration came from.
enum EffectiveSource {
    File(PathBuf),
    NoFile(Option<PathBuf>),
    SkipConfig,
}

impl EffectiveSource {
    fn describe(&self) -> String {
        match self {
            Self::File(p) => format!("loaded from {}", p.display()),
            Self::NoFile(Some(p)) => format!("no config at {} — compiled defaults", p.display()),
            Self::NoFile(None) => "no config path ($HOME unset) — compiled defaults".to_string(),
            Self::SkipConfig => "AI_MEMORY_NO_CONFIG set — compiled defaults".to_string(),
        }
    }
}

/// #3715 item 4 — `config show --effective [--provenance]`.
///
/// ONE loader: [`crate::config::AppConfig::try_load_from_optional`], the boot funnel, so an
/// unknown or removed key refuses here exactly as it refuses `serve`
/// (exit [`crate::config::EX_CONFIG`]), and what prints is what boots.
/// Rendering goes through the #3432 redaction funnel — a secret-bearing
/// value is masked, a URL keeps only its allowlisted parts.
///
/// Provenance in this cut is `file <path>` / `compiled-default` per accepted
/// leaf plus the deprecation row; environment overrides are applied by each
/// setting's own accessor at use time (not merged here), so they are listed
/// by NAME as present, never attributed to a leaf and never printed by value.
pub(super) fn show_effective(
    file: Option<&Path>,
    provenance: bool,
    out: &mut CliOutput,
) -> Result<i32> {
    use crate::config::AppConfig;

    let (source, path) = match file {
        Some(p) if p.exists() => (
            EffectiveSource::File(p.to_path_buf()),
            Some(p.to_path_buf()),
        ),
        Some(p) => (EffectiveSource::NoFile(Some(p.to_path_buf())), None),
        None if crate::config::skip_config() => (EffectiveSource::SkipConfig, None),
        None => match AppConfig::config_path() {
            Some(p) if p.exists() => (EffectiveSource::File(p.clone()), Some(p)),
            other => (EffectiveSource::NoFile(other), None),
        },
    };
    let cfg = match &path {
        Some(p) => match AppConfig::try_load_from_optional(p) {
            Ok(cfg) => cfg,
            Err(e) => {
                let _ = writeln!(out.stderr, "ERROR: {e:#}");
                return Ok(crate::config::EX_CONFIG);
            }
        },
        None => AppConfig::default(),
    };
    let serialised = toml::to_string(&cfg).context("serialising the effective configuration")?;
    let effective: toml::Value =
        toml::from_str(&serialised).context("re-parsing the effective configuration")?;
    let table = effective
        .as_table()
        .cloned()
        .context("the effective configuration is not a table")?;
    let _ = writeln!(
        out.stdout,
        "# effective configuration: {} (the document the boot loader accepted, secrets \
         masked; a setting absent here takes its compiled default at use)",
        source.describe()
    );
    let _ = write!(
        out.stdout,
        "{}",
        crate::config_redact::render_redacted_toml(&table)
    );
    if !provenance {
        return Ok(0);
    }

    // The raw document decides "file" vs "compiled-default": a key the
    // operator wrote is in the raw tree; everything else is a default.
    let raw: Option<toml::Value> = path
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|c| toml::from_str(&c).ok());
    let mut redacted = toml::Value::Table(table);
    crate::config_redact::redact_toml_value(&mut redacted);
    let _ = writeln!(out.stdout);
    let _ = writeln!(
        out.stdout,
        "# provenance: <key> = <value>  # <origin>  (origin: file <path> | {ORIGIN_COMPILED_DEFAULT})"
    );
    for key in crate::config::unknown_keys::accepted_leaf_keys() {
        if key.contains("<key>") || key.contains("[]") {
            // Map / array-of-tables wildcards have no single leaf to name.
            continue;
        }
        // Every top-level `AppConfig` field is an `Option`: a leaf the file
        // does not set is ABSENT here and takes its compiled default inside
        // its own accessor at use time — say so, rather than print a value
        // this verb did not resolve.
        let file_origin = match (&raw, &path) {
            (Some(raw_tree), Some(p)) if lookup_path(raw_tree, key).is_some() => {
                Some(format!("file {}", p.display()))
            }
            _ => None,
        };
        let (rendered, origin) = match (lookup_path(&redacted, key), file_origin) {
            (Some(value), Some(origin)) => (render_scalar(value), origin),
            (Some(value), None) => (render_scalar(value), ORIGIN_COMPILED_DEFAULT.to_string()),
            // In the file but withheld by the serialiser: a secret-bearing
            // field (`skip_serializing`). The key is real; the bytes are not
            // this verb's to print.
            (None, Some(origin)) => (
                format!("{:?}", crate::config_redact::CONFIG_REDACTION_MASK),
                origin,
            ),
            (None, None) => (
                "(unset: the compiled default applies at use)".to_string(),
                ORIGIN_COMPILED_DEFAULT.to_string(),
            ),
        };
        let deprecation =
            crate::config::deprecated_keys::lookup(key).map_or_else(String::new, |row| {
                format!(
                    "  # DEPRECATED since {} — use {}; removal {}",
                    row.deprecated_in,
                    row.replacement,
                    row.removed_in.map_or_else(
                        || "not scheduled".to_string(),
                        |r| format!("scheduled for {r}")
                    )
                )
            });
        let _ = writeln!(out.stdout, "{key} = {rendered}  # {origin}{deprecation}");
    }
    let mut env_names: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .filter(|k| k.starts_with("AI_MEMORY_"))
        .collect();
    env_names.sort();
    let _ = writeln!(out.stdout);
    let _ = writeln!(
        out.stdout,
        "# environment: {} AI_MEMORY_* variable{} present (names only; each is consulted by \
         its own setting at use time and is NOT merged into the table above)",
        env_names.len(),
        if env_names.len() == 1 { "" } else { "s" }
    );
    for name in env_names {
        // Escaped: a name is the operator's own process state, but control
        // characters in a NAME are pathological and this line is pasted
        // into tickets (the #3264 S1 rule for operator-facing renders).
        let _ = writeln!(out.stdout, "#   {name:?}");
    }
    Ok(0)
}

/// Walk a dotted key path through a TOML tree.
fn lookup_path<'a>(tree: &'a toml::Value, dotted: &str) -> Option<&'a toml::Value> {
    dotted
        .split('.')
        .try_fold(tree, |node, seg| node.as_table().and_then(|t| t.get(seg)))
}

/// A scalar or inline value on one line, TOML-quoted.
fn render_scalar(value: &toml::Value) -> String {
    match value {
        toml::Value::String(s) => format!("{s:?}"),
        other => other.to_string(),
    }
}

/// #3714 — render the shape-derived table for the config at `file`.
/// Parses through `toml::Value` first so an unknown key elsewhere in the
/// file cannot stop the operator from seeing what their shape derives;
/// only the `[deployment]` block is interpreted.
pub(super) fn show_shape(file: Option<&Path>, out: &mut CliOutput) -> Result<i32> {
    use crate::config::{AppConfig, DeploymentShape};

    let resolved;
    let path: Option<&Path> = if let Some(p) = file {
        Some(p)
    } else {
        resolved = AppConfig::config_path();
        resolved.as_deref()
    };
    let shape = match path {
        Some(p) if p.exists() => {
            let contents = std::fs::read_to_string(p)
                .with_context(|| crate::config::reading_config_context(p))?;
            let value: toml::Value = match toml::from_str(&contents) {
                Ok(v) => v,
                Err(e) => {
                    write_not_valid_toml(out, p, &e);
                    return Ok(3);
                }
            };
            match value
                .get(field_names::DEPLOYMENT)
                .and_then(|d| d.get(field_names::SHAPE))
                .and_then(toml::Value::as_str)
            {
                Some(token) => match DeploymentShape::parse(token) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(out.stderr, "ERROR: {}: {e}", p.display());
                        return Ok(3);
                    }
                },
                None => DeploymentShape::Singleton,
            }
        }
        _ => DeploymentShape::Singleton,
    };
    let source = match path {
        Some(p) if p.exists() => format!("from {}", p.display()),
        Some(p) => format!("no config at {} — singleton", p.display()),
        None => "no config path ($HOME unset) — singleton".to_string(),
    };
    let _ = writeln!(out.stdout, "# {source}");
    let _ = write!(out.stdout, "{}", shape.derive().render_table());
    Ok(0)
}
