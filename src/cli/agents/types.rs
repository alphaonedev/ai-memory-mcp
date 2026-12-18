// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Argument types and shared helpers for `ai-memory agents` and `ai-memory pending`.

use crate::agent_key_file::{AGENT_API_KEY_FILE_ENV, read_api_key_token_file};
use anyhow::Result;
use clap::{Args, Subcommand};
use std::path::Path;

#[derive(Args)]
pub struct AgentsArgs {
    #[command(subcommand)]
    pub action: Option<AgentsAction>,
}

#[derive(Subcommand)]
pub enum AgentsAction {
    /// List registered agents (default)
    List,
    /// Register or refresh an agent
    Register {
        /// Agent identifier
        #[arg(long)]
        agent_id: String,
        /// Agent type. Curated values: human, system, ai:claude-opus-4.6,
        /// ai:claude-opus-4.7, ai:codex-5.4, ai:grok-4.2. Any `ai:<name>`
        /// form is also accepted (e.g. `ai:gpt-5`, `ai:gemini-2.5`) —
        /// red-team #235.
        #[arg(long)]
        agent_type: String,
        /// Comma-separated capability tags
        #[arg(long, default_value = "")]
        capabilities: String,
    },
    /// Bootstrap (or reassert) the Ed25519 public key used to attest an
    /// agent's signed writes (#626 Layer-3). The agent MUST already be
    /// registered.
    ///
    /// v1.0.0 #3464 — the bind now requires PROOF OF POSSESSION of the
    /// candidate key. By default the private half is loaded from the local key
    /// store and the proof is produced in-process; `--proof-file` supplies it
    /// for an offline signer (see `bind-challenge`). Every key is kept in the
    /// append-only `agent_pubkey_history` ledger so writes it already attested
    /// stay verifiable. A DISTINCT replacement must use `identity succeed`,
    /// whose succession is signed by the current lineage key; admin authority
    /// plus candidate possession alone cannot rotate another identity.
    BindKey {
        /// Agent identifier (must be registered)
        #[arg(long)]
        agent_id: String,
        /// Base64-encoded Ed25519 public key (URL-safe-no-pad or
        /// standard padding accepted).
        ///
        /// #3019 — `allow_hyphen_values` is LOAD-BEARING, not cosmetic:
        /// `identity export-pub` emits url-safe-no-pad base64, whose
        /// alphabet includes `-` and `_`, so ~1 key in 40 (2 of the 64
        /// possible leading characters) starts with `-` and was parsed by
        /// clap as a flag — a hard usage error (exit 2) on an otherwise
        /// valid enrollment, and the documented `--pubkey <KEY>` recipe in
        /// `docs/attestation.md` used exactly that failing space form.
        #[arg(long, allow_hyphen_values = true)]
        pubkey: String,
        /// v1.0.0 #3464 — path to a JSON proof produced by an OFFLINE signer:
        /// `{nonce, expires_at, signature_b64}`, answering a transcript from
        /// `agents bind-challenge`. Omit it when the private key is in the
        /// local key store and the CLI can prove possession itself.
        #[arg(long)]
        proof_file: Option<std::path::PathBuf>,
    },
    /// v1.0.0 #3464 — print the challenge an OFFLINE holder of the candidate
    /// key must sign before `bind-key` will accept it. Emits the nonce, the
    /// expiry, and the exact base64 transcript bytes, so the signer never has
    /// to re-derive the encoding. Feed the answer back via
    /// `bind-key --proof-file`.
    BindChallenge {
        /// Agent identifier the key will be bound to.
        #[arg(long)]
        agent_id: String,
        /// Base64-encoded candidate Ed25519 public key.
        #[arg(long, allow_hyphen_values = true)]
        pubkey: String,
    },
    /// v1.0.0 #3464 — REVOKE a persisted per-instance sub-key certificate by
    /// its row id (`agents subkey-certs` lists them). A revoked sub-key can no
    /// longer attest a write: the v2 ingest gate refuses it even though the
    /// cert still verifies under the root and is still inside its validity
    /// window. One-way by design — a key believed compromised is replaced,
    /// never re-trusted. Idempotent.
    RevokeSubkeyCert {
        /// The `b3:`-prefixed cert row id to revoke.
        #[arg(long)]
        cert_id: String,
    },
    /// Revoke the Ed25519 public key bound to an agent (#626 Layer-3).
    /// The agent reverts to the configured unbound-key posture. The closed
    /// history cannot be reopened by another direct candidate proof: a
    /// replacement must use signed lineage succession / guardian recovery.
    /// Idempotent.
    RevokeKey {
        /// Agent identifier (must be registered)
        #[arg(long)]
        agent_id: String,
    },
    /// v1.0.0 #2044 (#2032-A / H1 IDOR + M1 admin spoof) — enroll a per-agent
    /// HTTP api-key so an `X-Agent-Id: <agent>` on the HTTP surface must prove
    /// possession of THIS token (the server stores only `sha256(token)`; the
    /// raw token is never persisted). v1.0.0 #3418 — the daemon re-reads the
    /// enrolled set on a bounded cadence, so this takes effect within that
    /// refresh window with NO restart (`AI_MEMORY_AGENT_KEY_REFRESH_SECS`,
    /// default 15s; `0` restores the pre-#3418 restart-required behaviour).
    ///
    /// v1.0.0 #3535 — re-binding the same token to the SAME agent is an
    /// idempotent no-op; re-binding it to a DIFFERENT agent is REFUSED and
    /// nothing changes. It used to rotate the mapping in place, which meant a
    /// paste error silently re-pointed a live bearer credential at another
    /// principal — and silently deleted the enrolment it replaced.
    BindApiKey {
        /// Agent identifier the presenting caller is bound to.
        #[arg(long)]
        agent_id: String,
        /// #3781 — a token on argv is REFUSED (world-readable via
        /// `/proc/<pid>/cmdline`). Kept only so the refusal can name the flag;
        /// supply the token via `--token-file` or `AI_MEMORY_AGENT_API_KEY_FILE`.
        #[arg(long)]
        token: Option<String>,
        /// Path to a `0600` file whose sole contents are the per-agent api-key
        /// token (#3781). The hygienic channel: unlike `--token`, a file path is
        /// not the secret and never lands in `/proc/<pid>/cmdline`. Equivalent to
        /// the `AI_MEMORY_AGENT_API_KEY_FILE` env var (the flag wins when both set).
        /// That variable has a second use (#9367): an `ai-memory mcp` process with
        /// `mcp_federation_forward_url` sends the file's key as `X-API-Key` on every
        /// forwarded write, with `AI_MEMORY_AGENT_ID` as `X-Agent-Id`.
        #[arg(long)]
        token_file: Option<std::path::PathBuf>,
        /// v1.0.0 #3418 — the data tier this enrollment is written to.
        ///
        /// Before #3418 the ONLY way to reach a postgres tier from this verb
        /// was the non-argv `AI_MEMORY_STORE_URL` / `AI_MEMORY_STORE_URL_FILE`
        /// channel, which is undiscoverable from `--help` — so the certified
        /// enterprise configuration looked like it had no way to enroll a
        /// per-agent key at all, and the `enforce` identity posture looked
        /// unreachable there. The flag makes the supported path visible.
        ///
        /// It is declared on THIS verb rather than on `agents` as a whole so
        /// clap itself refuses `--store-url` on every verb that would ignore
        /// it — a structural control, not a runtime check. (A flag that
        /// silently does nothing is how an operator ends up believing they
        /// enrolled a key on a tier that never saw it.)
        ///
        /// The #1927 env/file channel still works and is still the hygienic
        /// path: a URL on argv is world-readable via `/proc/<pid>/cmdline`.
        /// Requires a build with `--features sal`; refused otherwise.
        #[arg(long, value_name = "URL")]
        store_url: Option<String>,
    },
    /// v1.0.0 #2095 — revoke (invalidate) EVERY enrolled per-agent HTTP api-key
    /// bound to `agent_id`. The PK is the token digest, so a leaked key can only
    /// be invalidated by revoking the agent's binding(s). v1.0.0 #3418 — the
    /// revocation stops the key authenticating within the daemon's refresh
    /// window with NO restart; that window is the upper bound on how long a
    /// leaked key stays live, so keep it short on a fleet.
    RevokeApiKey {
        /// Agent identifier whose api-key binding(s) to remove.
        #[arg(long)]
        agent_id: String,
        /// v1.0.0 #3418 — the data tier this enrollment is written to.
        ///
        /// Before #3418 the ONLY way to reach a postgres tier from this verb
        /// was the non-argv `AI_MEMORY_STORE_URL` / `AI_MEMORY_STORE_URL_FILE`
        /// channel, which is undiscoverable from `--help` — so the certified
        /// enterprise configuration looked like it had no way to enroll a
        /// per-agent key at all, and the `enforce` identity posture looked
        /// unreachable there. The flag makes the supported path visible.
        ///
        /// It is declared on THIS verb rather than on `agents` as a whole so
        /// clap itself refuses `--store-url` on every verb that would ignore
        /// it — a structural control, not a runtime check. (A flag that
        /// silently does nothing is how an operator ends up believing they
        /// enrolled a key on a tier that never saw it.)
        ///
        /// The #1927 env/file channel still works and is still the hygienic
        /// path: a URL on argv is world-readable via `/proc/<pid>/cmdline`.
        /// Requires a build with `--features sal`; refused otherwise.
        #[arg(long, value_name = "URL")]
        store_url: Option<String>,
    },
    /// v1.0.0 crypto-core (#1942, spec §2.3) — pre-enroll a per-instance
    /// sub-key certificate from a JSON file. The cert is verified under the
    /// principal's bound root key (`bind-key` first) BEFORE it is stored, so
    /// only a root-signed cert can be enrolled. The file carries the frozen
    /// bound fields + the principal-root signature:
    /// `{principal, instance_key_id, model_version_ref, not_before,
    /// not_after, cert_signature}` (bytes base64-encoded).
    EnrollSubkeyCert {
        /// Path to the JSON cert-envelope file.
        #[arg(long)]
        file: std::path::PathBuf,
    },
    /// v1.0.0 crypto-core (#1942, spec §2.3) — list persisted sub-key
    /// certificates (optionally for one principal).
    SubkeyCerts {
        /// Filter the inventory to a single principal (agent id). Omit to
        /// list EVERY persisted sub-key certificate on this node.
        ///
        /// #3017 — this is `--principal`, NOT `--agent-id`, and it is
        /// deliberately NOT env-backed. The clap `--agent-id` at
        /// `daemon_runtime::Cli` is `global = true, env = "AI_MEMORY_AGENT_ID"`,
        /// and clap propagates a matched global DOWN into every subcommand's
        /// `ArgMatches`, OVERWRITING a same-named subcommand-local arg. The
        /// certified posture always exports `AI_MEMORY_AGENT_ID`, so the
        /// node-wide cert inventory was silently filtered to that one id and
        /// an operator auditing per-instance sub-keys was told
        /// `{"count":0}` while the table held rows — a security-inventory
        /// FALSE NEGATIVE. A distinct arg id cannot be shadowed.
        #[arg(long = "principal", value_name = "AGENT_ID")]
        principal: Option<String>,
    },
}

#[derive(Args)]
pub struct PendingArgs {
    #[command(subcommand)]
    pub action: PendingAction,
}

#[derive(Subcommand)]
pub enum PendingAction {
    /// List pending actions (optionally filter by status).
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Approve a pending action by id.
    Approve {
        id: String,
        /// R40 signed approval, `<pubkey_b64>:<signature_b64>` (repeatable).
        /// REQUIRED when the pending was routed from a governance escalation
        /// (`requires_signed_approval`): an m-of-n Ed25519 quorum over enrolled
        /// approver keys must be met before the CLI operator can approve it.
        /// Each `<signature_b64>` signs
        /// `approvals::signed::approval_signing_bytes(id, Approve)`.
        // #3511: URL-safe base64 can begin with `-`, which clap would parse as
        // a flag. Plain `//` so the rationale stays out of the operator's help.
        #[arg(
            long = "approval",
            value_name = "PUBKEY_B64:SIG_B64",
            allow_hyphen_values = true
        )]
        approvals: Vec<String>,
    },
    /// Reject a pending action by id.
    Reject { id: String },
}

/// v1.0.0 #3418 — refuse `--store-url` on the LOCAL-sqlite execution path.
///
/// The `sal` dispatch in [`crate::daemon_runtime`] intercepts `bind-api-key` /
/// `revoke-api-key` and routes them through the configured backend, so a
/// `--store-url` that reaches THIS function is one no store abstraction can
/// honour: either the binary was built without `--features sal`, or the caller
/// invoked `run_agents` directly.
///
/// Refuse rather than ignore. Silently writing an enrollment to the local
/// sqlite file while reporting success is precisely the wrong-and-reassuring
/// answer #3418 exists to remove — the operator would believe the certified
/// tier had the key, and the `enforce` posture there would stay unreachable
/// for a reason nothing in the output mentions.
/// #3781 — resolve the `bind-api-key` token from a non-argv channel, REFUSING a
/// token supplied on argv (`--token`).
///
/// Resolution order (first hit wins): `--token-file <path>` > the
/// [`AGENT_API_KEY_FILE_ENV`] file > REFUSE `--token` > error when none is given.
///
/// # Errors
///
/// - a token was supplied on argv (`--token`) — refused, naming the file forms;
/// - no token channel was supplied;
/// - the file cannot be read or (unix) has group/world-accessible permissions
///   without the lax-perms opt-out ([`read_api_key_token_file`]).

pub(super) fn resolve_bind_api_key_token_inner(
    argv_token: Option<&str>,
    token_file: Option<&Path>,
) -> Result<String> {
    // #3781 (rules o+s): refuse an argv `--token` as the VERY FIRST act, before
    // any file channel is consulted. A caller who passed BOTH `--token` and a
    // file channel has ALREADY leaked the token through /proc/<pid>/cmdline and
    // `ps auxww`; honouring the file channel silently would accept that leak
    // without a word of refusal. Unconditional on the presence of the argv token.
    if argv_token.is_some() {
        anyhow::bail!(
            "bind-api-key: a token on `--token` (argv) is REFUSED — it is world-readable \
             via /proc/<pid>/cmdline and `ps auxww`. Supply it via `--token-file <0600 path>` \
             or the owner-only `{AGENT_API_KEY_FILE_ENV}` environment variable (#3781)."
        );
    }
    if let Some(path) = token_file {
        return read_api_key_token_file(path);
    }
    if let Some(env_path) = std::env::var_os(AGENT_API_KEY_FILE_ENV) {
        if !env_path.is_empty() {
            return read_api_key_token_file(Path::new(&env_path));
        }
    }
    anyhow::bail!(
        "bind-api-key: no api-key token — supply `--token-file <0600 path>` or set \
         `{AGENT_API_KEY_FILE_ENV}` (a token on `--token` argv is refused; #3781)."
    )
}

pub(super) fn refuse_store_url_on_sqlite_path(
    store_url: Option<&str>,
    verb: &str,
) -> anyhow::Result<()> {
    if store_url.is_some() {
        anyhow::bail!(
            "`agents {verb} --store-url` requires a build with `--features sal` (this \
             binary has no store-abstraction layer, so the only reachable backend is the \
             local sqlite database). NOTHING WAS EXECUTED — no api-key binding was \
             written anywhere."
        );
    }
    Ok(())
}

/// Parse repeatable `--approval <pubkey_b64>:<signature_b64>` CLI specs into
/// R40 [`SignedApproval`](crate::approvals::signed::SignedApproval)s. The `:`
/// separator is unambiguous — it never occurs in standard OR url-safe base64.
pub(super) fn parse_cli_approvals(
    specs: &[String],
) -> Result<Vec<crate::approvals::signed::SignedApproval>> {
    specs
        .iter()
        .map(|spec| {
            let (pubkey, signature) = spec.split_once(':').ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid --approval {spec:?}: expected <pubkey_b64>:<signature_b64>"
                )
            })?;
            Ok(crate::approvals::signed::SignedApproval {
                signer_pubkey_b64: pubkey.to_string(),
                signature_b64: signature.to_string(),
            })
        })
        .collect()
}
