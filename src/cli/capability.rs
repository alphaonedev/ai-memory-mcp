// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory capability` subcommand — macaroon capability-token
//! lifecycle (v0.9.0 G10.1, #1827; R9 zero-config owner mint, #1960).
//!
//! Six verbs over the stateless primitive in
//! [`crate::governance::capability`]:
//!
//! - `init`      — R9 (#1960) zero-config OWNER mint: idempotently create the
//!   reserved `owner` keypair (`owner.priv`/`owner.pub`) + `owner.caproot`
//!   mint secret, so the owner can mint attenuated tokens with NO
//!   `[capabilities.issuers]` config. Custody follows the key-dir discipline
//!   (0o600 private material). Re-running is a no-op.
//! - `keygen`    — generate the issuer's 32-byte HMAC mint secret
//!   (`<key_dir>/<issuer>.caproot`, mode `0o600`). Refuses to overwrite:
//!   rotation is an explicit delete-then-keygen (which consciously
//!   invalidates every outstanding token minted under the old secret).
//! - `mint`      — mint a root token. Requires BOTH the issuer's Ed25519
//!   private key (`<issuer>.priv`, attribution) and the `.caproot`
//!   secret (the SOLE mint gate). Enforces the mandatory-expiry lint:
//!   an unbounded token (no `--expires-at` / `--expires-in-secs`) is
//!   refused.
//! - `attenuate` — append caveats to an existing token, keyless
//!   (needs only the token itself; the result is strictly narrower).
//! - `inspect`   — decode and print a token's structure (no
//!   verification, no secrets).
//! - `verify`    — run the full fail-closed verify against the loaded
//!   `[capabilities]` config and a request tuple.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};

use crate::cli::CliOutput;
#[cfg(test)]
use crate::governance::capability::mint_with_secret;
use crate::governance::capability::{
    CapRequest, CapabilityToken, Caveat, OWNER_ISSUER, OpLevel, attenuate, caveats_have_expiry,
    mint_with_secret_and_alg, read_root_secret, verify_with_min_mac_alg, write_root_secret,
};
use crate::identity::keypair;
pub(crate) use crate::keys::owner_custody::init_owner;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn init_owner_for_test(dir: &std::path::Path) -> anyhow::Result<()> {
    init_owner(dir).map(|_| ())
}

/// Shared caveat flags for `mint` / `attenuate`. Every provided flag
/// becomes one first-party [`Caveat`]; each further NARROWS the grant
/// (AND semantics).
#[derive(Args, Debug, Clone, Default)]
pub struct CaveatFlags {
    /// Restrict to this namespace or its `/`-descendants.
    #[arg(long)]
    pub namespace_prefix: Option<String>,
    /// Op-level ceiling: none / read / write / admin.
    #[arg(long)]
    pub op_ceiling: Option<String>,
    /// Restrict to exactly this governed action (Store/Delete/Promote/Reflect).
    #[arg(long)]
    pub action: Option<String>,
    /// Bind the token to this presenting agent id.
    #[arg(long)]
    pub agent: Option<String>,
    /// Unix-seconds instant the token stops being valid.
    #[arg(long)]
    pub expires_at: Option<i64>,
    /// Relative expiry in seconds from now (alternative to --expires-at).
    #[arg(long)]
    pub expires_in_secs: Option<i64>,
    /// Unix-seconds instant the token starts being valid.
    #[arg(long)]
    pub not_before: Option<i64>,
}

impl CaveatFlags {
    /// Materialise the provided flags into caveats, in a stable order.
    ///
    /// # Errors
    /// Rejects an unparseable `--op-ceiling` and a
    /// `--expires-at`/`--expires-in-secs` double-specification.
    fn to_caveats(&self, now: i64) -> Result<Vec<Caveat>> {
        let mut out = Vec::new();
        if let Some(p) = &self.namespace_prefix {
            out.push(Caveat::NamespacePrefix(p.clone()));
        }
        if let Some(raw) = &self.op_ceiling {
            let Some(level) = OpLevel::parse(raw) else {
                bail!("invalid --op-ceiling {raw:?} (expected none/read/write/admin)");
            };
            out.push(Caveat::OpCeiling(level));
        }
        if let Some(a) = &self.action {
            out.push(Caveat::Action(a.clone()));
        }
        if let Some(a) = &self.agent {
            out.push(Caveat::Agent(a.clone()));
        }
        if let Some(nb) = self.not_before {
            out.push(Caveat::NotBefore(nb));
        }
        match (self.expires_at, self.expires_in_secs) {
            (Some(_), Some(_)) => {
                bail!("pass either --expires-at or --expires-in-secs, not both");
            }
            (Some(t), None) => out.push(Caveat::ExpiresAt(t)),
            (None, Some(secs)) => out.push(Caveat::ExpiresAt(now.saturating_add(secs))),
            (None, None) => {}
        }
        Ok(out)
    }
}

#[derive(Args)]
pub struct CapabilityArgs {
    /// Override the default key storage directory (honors
    /// `AI_MEMORY_KEY_DIR` when omitted). Used by keygen / mint /
    /// attenuate; `verify` resolves issuers via the loaded
    /// `[capabilities]` config (which itself honors `AI_MEMORY_KEY_DIR`).
    #[arg(long, value_name = "PATH", global = true)]
    pub key_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub action: CapabilityAction,
}

#[derive(Subcommand)]
pub enum CapabilityAction {
    /// Zero-config owner mint (R9, #1960): idempotently create the reserved
    /// `owner` capability keypair + `.caproot` mint secret in the key dir,
    /// so the owner can immediately mint attenuated tokens WITHOUT editing
    /// `config.toml`. Re-running is a no-op (custody already present).
    Init,
    /// Generate the issuer's `.caproot` mint secret (mode 0o600).
    Keygen {
        /// Issuer id (must also be listed under `[capabilities.issuers]`).
        issuer: String,
    },
    /// Mint a root capability token (needs `<issuer>.priv` + `.caproot`).
    Mint {
        /// Issuer id.
        issuer: String,
        #[command(flatten)]
        caveats: CaveatFlags,
    },
    /// Append caveats to an existing token (keyless; strictly narrows).
    Attenuate {
        /// The `cap1:...` wire token to narrow.
        #[arg(long)]
        token: String,
        #[command(flatten)]
        caveats: CaveatFlags,
    },
    /// Decode and print a token's structure (no verification).
    Inspect {
        /// The `cap1:...` wire token.
        #[arg(long)]
        token: String,
    },
    /// Verify a token against the `[capabilities]` config + request tuple.
    Verify {
        /// The `cap1:...` wire token.
        #[arg(long)]
        token: String,
        /// Governed action name (Store/Delete/Promote/Reflect).
        #[arg(long)]
        action: String,
        /// Target namespace.
        #[arg(long)]
        namespace: String,
        /// The presenting agent id.
        #[arg(long)]
        agent: String,
        /// Verification instant (unix seconds); defaults to now.
        #[arg(long)]
        now: Option<i64>,
    },
}

/// Resolve the effective key directory: `--key-dir` > `AI_MEMORY_KEY_DIR`
/// > the platform default.
fn resolve_key_dir(flag: Option<PathBuf>) -> Result<PathBuf> {
    match flag {
        Some(d) => Ok(d),
        None => keypair::default_key_dir(),
    }
}

/// Render a token summary for `inspect` / post-mint output.
fn token_summary(tok: &CapabilityToken) -> Result<serde_json::Value> {
    Ok(serde_json::json!({
        "v": tok.v,
        "issuer": tok.issuer,
        "root_id": tok.root_id,
        "root_caveats": serde_json::to_value(&tok.root_caveats)?,
        "ext_caveats": serde_json::to_value(&tok.ext_caveats)?,
        "has_expiry": caveats_have_expiry(&tok.root_caveats)
            || caveats_have_expiry(&tok.ext_caveats),
    }))
}

/// Parse a wire token or fail with the reject code.
fn parse_wire(token: &str) -> Result<CapabilityToken> {
    CapabilityToken::from_wire(token.trim())
        .map_err(|rej| anyhow::anyhow!("invalid capability token: {rej}"))
}

/// Dispatch an `ai-memory capability <verb>` invocation.
///
/// # Errors
/// Any verb-specific failure (missing keys, mandatory-expiry lint,
/// malformed token, verify reject) surfaces as an `Err` so the caller
/// exits non-zero.
pub fn run(
    args: CapabilityArgs,
    json_out: bool,
    app_config: &crate::config::AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    match args.action {
        CapabilityAction::Init => {
            let dir = resolve_key_dir(args.key_dir)?;
            let mut outcome = init_owner(&dir)?;
            // #10329 — not durable: a stderr note, then the report as the error.
            std::mem::take(&mut outcome.not_durable).fail_on(out.stderr)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        "issuer": OWNER_ISSUER,
                        "key_dir": dir.display().to_string(),
                        "created_keypair": outcome.created_keypair,
                        "created_root_secret": outcome.created_root_secret,
                        "already_initialized": outcome.already_initialized(),
                    })
                )?;
            } else if outcome.already_initialized() {
                writeln!(
                    out.stdout,
                    "owner capability key already initialized in {} (no-op)",
                    dir.display()
                )?;
            } else {
                writeln!(
                    out.stdout,
                    "owner capability key initialized in {}",
                    dir.display()
                )?;
                writeln!(
                    out.stdout,
                    "mint attenuated tokens with: ai-memory capability mint {OWNER_ISSUER} \
                     --op-ceiling read --expires-in-secs 3600 [--namespace-prefix <ns>]"
                )?;
            }
            Ok(())
        }
        CapabilityAction::Keygen { issuer } => {
            let dir = resolve_key_dir(args.key_dir)?;
            let path = write_root_secret(&dir, &issuer)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        "issuer": issuer,
                        "root_secret_path": path.display().to_string(),
                    })
                )?;
            } else {
                writeln!(out.stdout, "root secret written: {}", path.display())?;
                writeln!(
                    out.stdout,
                    "list the issuer under [capabilities.issuers.\"{issuer}\"] with a max_op \
                     ceiling to activate it"
                )?;
            }
            Ok(())
        }
        CapabilityAction::Mint { issuer, caveats } => {
            let dir = resolve_key_dir(args.key_dir)?;
            let now = chrono::Utc::now().timestamp();
            let root_caveats = caveats.to_caveats(now)?;
            // Mandatory-expiry lint (T9): refuse an unbounded token —
            // stateless revocation relies on short ExpiresAt bounds.
            if !caveats_have_expiry(&root_caveats) {
                bail!(
                    "refusing to mint an unbounded token: pass --expires-at or \
                     --expires-in-secs (revocation in G10.1 is expiry + root-secret rotation)"
                );
            }
            let kp = keypair::load(&issuer, &dir)
                .with_context(|| format!("loading issuer keypair for '{issuer}'"))?;
            let Some(private) = kp.private else {
                bail!(
                    "issuer '{issuer}' has no private key in {} — minting needs \
                     <issuer>.priv (attribution) plus <issuer>.caproot (mint gate)",
                    dir.display()
                );
            };
            let secret = read_root_secret(&dir, &issuer)?;
            let root_id = uuid::Uuid::new_v4().to_string();
            let mac_alg = crate::identity::hash_alg::active_hash_algorithm();
            let tok = mint_with_secret_and_alg(
                &private,
                &secret,
                &issuer,
                &root_id,
                root_caveats,
                mac_alg,
            )?;
            let wire = tok.to_wire()?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({ "token": wire, "summary": token_summary(&tok)? })
                )?;
            } else {
                writeln!(out.stdout, "{wire}")?;
            }
            Ok(())
        }
        CapabilityAction::Attenuate { token, caveats } => {
            let now = chrono::Utc::now().timestamp();
            let to_add = caveats.to_caveats(now)?;
            if to_add.is_empty() {
                bail!("attenuate needs at least one caveat flag (nothing to narrow)");
            }
            let mut tok = parse_wire(&token)?;
            for c in to_add {
                tok = attenuate(&tok, c)?;
            }
            let wire = tok.to_wire()?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({ "token": wire, "summary": token_summary(&tok)? })
                )?;
            } else {
                writeln!(out.stdout, "{wire}")?;
            }
            Ok(())
        }
        CapabilityAction::Inspect { token } => {
            let tok = parse_wire(&token)?;
            let summary = token_summary(&tok)?;
            if json_out {
                writeln!(out.stdout, "{summary}")?;
            } else {
                writeln!(out.stdout, "{}", serde_json::to_string_pretty(&summary)?)?;
            }
            Ok(())
        }
        CapabilityAction::Verify {
            token,
            action,
            namespace,
            agent,
            now,
        } => {
            let tok = parse_wire(&token)?;
            let cfg = app_config.load_capability_config();
            let req = CapRequest {
                action,
                namespace,
                agent_id: agent,
                now: now.unwrap_or_else(|| chrono::Utc::now().timestamp()),
            };
            let min_alg = crate::identity::hash_alg::active_hash_algorithm();
            match verify_with_min_mac_alg(&tok, &cfg, &req, min_alg) {
                Ok(grant) => {
                    if json_out {
                        writeln!(
                            out.stdout,
                            "{}",
                            serde_json::json!({
                                "verified": true,
                                "issuer": grant.issuer,
                                "root_id": grant.root_id,
                                "op_level": grant.op_level.as_str(),
                                "namespace_prefix": grant.namespace_prefix,
                            })
                        )?;
                    } else {
                        writeln!(
                            out.stdout,
                            "verified: issuer={} op_level={} namespace_prefix={:?}",
                            grant.issuer,
                            grant.op_level.as_str(),
                            grant.namespace_prefix,
                        )?;
                    }
                    Ok(())
                }
                Err(rej) => {
                    if json_out {
                        writeln!(
                            out.stdout,
                            "{}",
                            serde_json::json!({ "verified": false, "code": rej.code() })
                        )?;
                    } else {
                        writeln!(out.stderr, "reject: {rej}")?;
                    }
                    bail!("capability token rejected: {rej}");
                }
            }
        }
    }
}

#[cfg(test)]
mod capability_tests;

// v1.0.0 #10309 / #10329 — a written-but-not-durable file fails the command
// closed: a stderr note names the kept files and the durability report is
// the error.
#[cfg(test)]
#[path = "capability_not_durable_10309_tests.rs"]
mod not_durable_10309_tests;
