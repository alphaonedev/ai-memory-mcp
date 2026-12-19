// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Parse-only TOML validation (`ai-memory config check`) and shared
//! redacted parse-error reporting (#3197, #3432, #3715, #9620).

use std::path::Path;

use anyhow::Result;

use crate::cli::CliOutput;

/// The ONE "not valid TOML" error line (three verbs; pm-v3.1
/// hardcoded-literal gate). Routes the toml error through the #3432
/// redaction funnel so the offending source line is never echoed.
pub(super) fn write_not_valid_toml(out: &mut CliOutput, path: &Path, e: &toml::de::Error) {
    let _ = writeln!(
        out.stderr,
        "ERROR: {} is not valid TOML: {}",
        path.display(),
        crate::config_redact::redact_parse_error(e)
    );
}

/// #3197 — parse-only TOML check. Does not migrate, does not print the
/// file, does not run `AppConfig::load_from` (which fail-opens).
pub(super) fn check_toml(file: Option<&Path>, out: &mut CliOutput) -> Result<i32> {
    use crate::config::AppConfig;

    let resolved;
    let path: &Path = if let Some(p) = file {
        p
    } else {
        let Some(p) = AppConfig::config_path() else {
            let _ = writeln!(
                out.stderr,
                "ERROR: $HOME is not set; cannot resolve config path."
            );
            return Ok(2);
        };
        resolved = p;
        &resolved
    };
    match std::fs::metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A dangling symlink reports NotFound on `metadata` while
            // `symlink_metadata` succeeds; surface that as exit 4 rather than
            // pretending no config file exists.
            if std::fs::symlink_metadata(path).is_ok() {
                let _ = writeln!(
                    out.stderr,
                    "ERROR: could not stat {} (dangling symbolic link): {}",
                    path.display(),
                    e
                );
                return Ok(4);
            }
            // #9620: a missing file at the resolved default path is the state
            // the daemon boots from (compiled defaults), so there is nothing
            // wrong to report: exit 0, as before read-only verbs stopped
            // seeding the file. A missing explicit `--file` stays exit 2.
            if file.is_none() {
                let _ = writeln!(
                    out.stderr,
                    "OK: no config file at {}; the daemon starts on compiled defaults (nothing to check)",
                    path.display()
                );
                return Ok(0);
            }
            let _ = writeln!(
                out.stderr,
                "ERROR: no config file at {} — nothing to check.",
                path.display()
            );
            return Ok(2);
        }
        Err(e) => {
            let _ = writeln!(
                out.stderr,
                "ERROR: could not stat {}: {}",
                path.display(),
                e
            );
            return Ok(4);
        }
    }
    let contents = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(
                out.stderr,
                "ERROR: could not read {}: {}",
                path.display(),
                e
            );
            return Ok(4);
        }
    };
    match toml::from_str::<toml::Value>(&contents) {
        Ok(value) => {
            // #3715 — the DETECTOR half of fail-closed unknown keys. This
            // verb parses through `toml::Value` and never refuses; it
            // reports what the boot loader WOULD refuse so an operator
            // finds it on their schedule, before upgrading. Exit 5 =
            // valid TOML that the daemon would refuse to boot on.
            let unknown = crate::config::unknown_keys::find_unknown_keys(&value);
            if unknown.is_empty() {
                let _ = writeln!(
                    out.stderr,
                    "OK: {} is valid TOML with no unknown keys",
                    path.display()
                );
                return Ok(0);
            }
            let _ = writeln!(
                out.stderr,
                "WOULD REFUSE: {} is valid TOML but carries {} unknown key{} the daemon \
                 refuses to boot on (#3715):",
                path.display(),
                unknown.len(),
                if unknown.len() == 1 { "" } else { "s" }
            );
            for u in &unknown {
                let _ = writeln!(
                    out.stderr,
                    "  - {}",
                    crate::config::unknown_keys::describe(u)
                );
            }
            let _ = writeln!(
                out.stderr,
                "  {}",
                crate::config::unknown_keys::repair_hint(path, &unknown)
            );
            Ok(5)
        }
        Err(e) => {
            // #3197 refused to interpolate the toml error at all, because
            // its `Display` echoes the offending line (which may carry
            // `api_key`). #3432 keeps that guarantee and restores the
            // position: the shared funnel drops the echoed source block and
            // screens what is left, so the operator gets "line 3, column 11"
            // instead of an unlocatable "not valid TOML".
            write_not_valid_toml(out, path, &e);
            Ok(3)
        }
    }
}
