// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared test fixtures and non-writing CLI invocation helpers for
//! `cli::commands::config` unit tests.

use std::path::PathBuf;

use super::{ConfigAction, ConfigCliArgs, run};
use crate::cli::CliOutput;

// -----------------------------------------------------------------
// #3432 — no config-printing verb may echo a secret value
//
// `config check` (#3197) was hardened so a secret-bearing config could
// not reach container logs; `config migrate --dry-run` then printed the
// whole resolved table, and both migrate parse arms interpolated the
// `toml` Display, which renders the offending SOURCE LINE. These fixtures
// support tests pinning BOTH directions: no secret VALUE on either stream,
// and the output still useful (non-secret values, key names and the `_env`
// / `_file` pointers survive) — plus the data-integrity half, that the
// redaction is display-only and the durable file keeps the real secret.
// -----------------------------------------------------------------

pub(super) const S_LEGACY_TOP: &str = "legacy-top-level-secret-must-not-leak-3432";
pub(super) const S_RERANKER: &str = "reranker-secret-must-not-leak-3432";
pub(super) const S_LLM: &str = "llm-secret-must-not-leak-3432";
pub(super) const S_EMBEDDINGS: &str = "embeddings-secret-must-not-leak-3432";
pub(super) const S_HMAC: &str = "hmac-secret-must-not-leak-3432";
/// #3432 amendment 2 — a NUMERIC secret. Deliberately not
/// credential-shaped, so only the message-body masking can stop it.
pub(super) const S_WRONG_TYPED: &str = "987654321321";

/// Legacy (v1 flat-field) layout carrying every inline-secret shape,
/// including the two (`[llm]` / `[embeddings]` `api_key`) the daemon's
/// secret-handling validator refuses. Used for the dry-run and the
/// REFUSED arms.
pub(super) fn legacy_body_maximal() -> String {
    format!(
        "tier = \"smart\"\n\
         llm_model = \"gemma\"\n\
         ollama_url = \"http://localhost:11434\"\n\
         api_key = \"{S_LEGACY_TOP}\"\n\
         \n[reranker]\nenabled = true\napi_key = \"{S_RERANKER}\"\n\
         \n[llm]\nbackend = \"xai\"\napi_key = \"{S_LLM}\"\n\
         \n[embeddings]\nbackend = \"xai\"\napi_key = \"{S_EMBEDDINGS}\"\n\
         \n[hooks.subscription]\nhmac_secret = \"{S_HMAC}\"\n"
    )
}

/// Legacy layout whose inline secrets all live in sections the
/// validator does not refuse, so a real (non-dry-run) migrate succeeds
/// and writes.
pub(super) fn legacy_body_migratable() -> String {
    format!(
        "tier = \"smart\"\n\
         llm_model = \"gemma\"\n\
         ollama_url = \"http://localhost:11434\"\n\
         api_key = \"{S_LEGACY_TOP}\"\n\
         \n[reranker]\nenabled = true\napi_key = \"{S_RERANKER}\"\n\
         \n[hooks.subscription]\nhmac_secret = \"{S_HMAC}\"\n"
    )
}

/// A numeric secret in a string-typed field. The migrated text parses as
/// TOML but FAILS `toml::from_str::<AppConfig>`, and serde's
/// `invalid type: integer \`…\`, expected a string` embeds the VALUE in
/// the message BODY — outside any gutter, and not vendor-shaped, so
/// neither the gutter filter nor the value-shape screen catches it.
/// #3432 amendment 2.
pub(super) fn legacy_body_wrong_typed_secret() -> String {
    format!(
        "tier = \"smart\"\n\
         llm_model = \"gemma\"\n\
         \n[hooks.subscription]\nhmac_secret = {S_WRONG_TYPED}\n"
    )
}

/// v2 sectioned layout that still carries ONE legacy field (a partially
/// migrated file — the realistic shape an operator runs `migrate`
/// against). A pure v2 file is a no-op that prints nothing, so it has
/// no print path to test.
pub(super) fn v2_body_partial() -> String {
    format!(
        "schema_version = 2\n\
         tier = \"smart\"\n\
         default_namespace = \"proj\"\n\
         api_key = \"{S_LEGACY_TOP}\"\n\
         \n[llm]\nbackend = \"xai\"\napi_key_env = \"XAI_API_KEY\"\n\
         \n[reranker]\nenabled = true\napi_key = \"{S_RERANKER}\"\n\
         \n[hooks.subscription]\nhmac_secret = \"{S_HMAC}\"\n"
    )
}

pub(super) fn run_check_file(path: PathBuf) -> (i32, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = ConfigCliArgs {
            action: ConfigAction::Check { file: Some(path) },
        };
        run(std::path::Path::new("unused.db"), args, &mut out).expect("run ok")
    };
    (
        code,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

pub(super) fn run_show_action(
    path: &std::path::Path,
    effective: bool,
    provenance: bool,
) -> (i32, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = ConfigCliArgs {
            action: ConfigAction::Show {
                file: Some(path.to_path_buf()),
                effective,
                provenance,
            },
        };
        run(std::path::Path::new("unused.db"), args, &mut out).expect("run ok")
    };
    (
        code,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}
