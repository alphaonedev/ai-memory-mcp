// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

/// v0.7.0 (issue #518) — `[agents]` top-level block. Today only carries
/// the `defaults` sub-block (`[agents.defaults.recall_scope]`); future
/// agent-scoped knobs (per-agent quota overrides, per-agent autonomy
/// hook policy) can stack here without bloating the top-level
/// `AppConfig` surface.
///
/// Wire format:
/// ```toml
/// [agents.defaults.recall_scope]
/// namespaces = ["projects/atlas"]
/// since = "24h"
/// tier = "long"
/// limit = 50
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentsConfig {
    /// `[agents.defaults]` sub-block. `None` keeps recall semantics
    /// exactly as v0.6.x — every cross-session `memory_recall` requires
    /// explicit filters. `Some` enables `session_default=true` callers
    /// to splice these defaults into their request before storage
    /// dispatch.
    #[serde(default)]
    pub defaults: Option<AgentDefaults>,
}

/// v0.7.0 (issue #518) — `[agents.defaults]` sub-block. Today exposes a
/// single field: `recall_scope`. Future expansion (per-call timeouts,
/// per-call tag filters, …) lives here.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentDefaults {
    /// `[agents.defaults.recall_scope]` — default filter set spliced
    /// into recall calls that pass `session_default=true` and omit
    /// individual filter fields. See [`RecallScope`] for field
    /// semantics. `None` is equivalent to "no defaults configured".
    #[serde(default)]
    pub recall_scope: Option<RecallScope>,
}

/// v0.7.0 (issue #518) — operator-configured recall defaults. Each
/// field is optional; when present and the inbound recall request
/// omits the corresponding axis AND passes `session_default=true`, the
/// handler splices in the configured value before dispatching to the
/// storage layer.
///
/// Resolution: **explicit request args > recall_scope defaults >
/// compiled defaults**. The splice never overrides an explicit filter
/// — operators can always narrow the result set further at call time.
///
/// Wire format:
/// ```toml
/// [agents.defaults.recall_scope]
/// namespaces = ["projects/atlas"]   # default namespace filter
/// since = "24h"                     # duration → since = now() - 24h
/// tier = "long"                     # "short" / "mid" / "long"
/// limit = 50                        # default cap
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RecallScope {
    /// Default namespace filter applied when the request omits its
    /// own `namespace` field. The current recall handlers accept a
    /// single namespace per call; when multiple namespaces are
    /// configured we apply the first one. (The list form is future-
    /// compatible with a planned multi-namespace recall surface.)
    #[serde(default)]
    pub namespaces: Option<Vec<String>>,
    /// Default time-window applied when the request omits `since`.
    /// Expressed as a duration string: `"24h"`, `"7d"`, `"30m"`, … See
    /// `parse_duration_string` for the parser. The handler resolves
    /// it to `now() - duration` at request time and passes the
    /// resulting RFC3339 timestamp through the existing `since`
    /// filter — no new SQL path.
    #[serde(default)]
    pub since: Option<String>,
    /// Default tier filter applied when the request omits its own
    /// `tier`. Accepted values: `"short"` / `"mid"` / `"long"`. The
    /// sqlite recall handlers do not currently expose a tier
    /// parameter, so this knob is applied on the postgres SAL path
    /// (which carries a `Filter.tier`) and stored on the request
    /// envelope for forward-compatibility on sqlite (no observable
    /// behaviour change there).
    #[serde(default)]
    pub tier: Option<String>,
    /// Default recall limit applied when the request omits its own
    /// `limit`. The handler still clamps to the per-tool maximum
    /// (50) after applying this default, so an oversized value here
    /// degrades gracefully.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// v0.7.0 Cluster G (#767) — `[confidence]` config block. Carries the
/// retention window for `confidence_shadow_observations` consumed by
/// the periodic GC sweep wired into `daemon_runtime::spawn_gc_loop`.
///
/// Wire format:
/// ```toml
/// [confidence]
/// shadow_retention_days = 30
/// ```
///
/// `None` → the compiled default
/// ([`crate::confidence::shadow::DEFAULT_SHADOW_RETENTION_DAYS`] = 30)
/// applies. Set to `0` or a negative value to disable the sweep
/// (matches the audit-honest "do-nothing-on-zero" convention used by
/// `archive_max_days`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct ConfidenceConfig {
    /// Retention window (in days) for shadow-mode observation rows.
    /// Rows whose `observed_at` is older than `now - N days` are
    /// deleted by the GC sweep. `None` → compiled default of 30 days.
    /// `Some(0)` or `Some(<0)` → sweep is a no-op (operator opt-out
    /// for compliance / forensic-retention scenarios).
    pub shadow_retention_days: Option<i64>,
}

impl ConfidenceConfig {
    /// Effective retention window, honoring the compiled default when
    /// the config block is absent or `shadow_retention_days` is unset.
    #[must_use]
    pub fn effective_shadow_retention_days(&self) -> i64 {
        self.shadow_retention_days
            .unwrap_or(crate::models::config_defaults::DEFAULT_SHADOW_RETENTION_DAYS)
    }
}

/// v0.7.0 H7 (round-2) — compiled default per-request HTTP timeout.
/// Applied when `AppConfig::request_timeout_secs` is `None`.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 60;

/// v0.7.0 H8 (round-2) — compiled default per-LLM-call timeout.
/// Applied when `AppConfig::llm_call_timeout_secs` is `None`.
pub const DEFAULT_LLM_CALL_TIMEOUT_SECS: u64 = 30;

// ---------------------------------------------------------------------------
// Hooks / subscription HMAC (K7)
// ---------------------------------------------------------------------------

/// `[hooks]` config block. v0.7.0 K7 — operator-facing knobs for the
/// outgoing-webhook surface.
///
/// Wire format:
/// ```toml
/// [hooks.subscription]
/// hmac_secret = "<plaintext-secret>"
/// ```
///
/// When `hmac_secret` is set, EVERY outbound webhook payload is signed
/// with `HMAC-SHA256(hmac_secret, "<timestamp>.<body>")` and the hex
/// digest is sent as the `X-AI-Memory-Signature: sha256=<hex>` header.
/// The override applies even to subscriptions that did not register a
/// per-subscription secret. When both are set, the per-subscription
/// secret wins (subscription-scoped trust beats server-scoped trust).
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HooksConfig {
    /// `[hooks.subscription]` sub-block. Optional — when omitted, no
    /// server-wide HMAC override applies.
    pub subscription: Option<HooksSubscriptionConfig>,
    /// #1734 PE-1 — mandatory-hook presence enforcement mode
    /// (`off` / `advisory` / `enforce`). Env override:
    /// `AI_MEMORY_HOOKS_ENFORCE_MODE` (see [`crate::config::ENV_HOOKS_ENFORCE_MODE`]).
    /// `None` / omitted → compiled default `off` (byte-identical to today).
    #[serde(default)]
    pub enforce_mode: Option<super::HookEnforceMode>,
    /// #1734 PE-1 — events that MUST have an enabled hook present. Default
    /// EMPTY (an empty set is a hard no-op even under `enforce` — the
    /// self-DOS guard). Only pre-* mutation / governance events are eligible;
    /// ineligible entries are dropped with a WARN by
    /// [`crate::config::AppConfig::resolve_required_events`].
    #[serde(default)]
    pub required_events: Option<Vec<super::HookEvent>>,
}

/// `[hooks.subscription]` sub-block. K7 ships one knob today
/// (`hmac_secret`); future K-track work may add per-event opt-out
/// filters or alternate signing algorithms.
///
/// #1262 — `Debug` is implemented manually to redact `hmac_secret` so
/// accidental `{:?}` prints never leak the signing key. #1258 — the
/// manual `Drop` impl zeroizes the secret on scope exit.
#[derive(Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HooksSubscriptionConfig {
    /// Server-wide HMAC secret. Plaintext on disk — operators are
    /// expected to chmod 600 the config file (same posture as the
    /// existing `api_key` field).
    ///
    /// #1262 — `skip_serializing` blocks the secret from being echoed
    /// through any `serde_json::to_string(&HooksSubscriptionConfig)`
    /// path.
    #[serde(default, skip_serializing)]
    pub hmac_secret: Option<String>,
}

impl std::fmt::Debug for HooksSubscriptionConfig {
    /// #1262 — redact `hmac_secret` to `<redacted>` when present.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HooksSubscriptionConfig")
            .field(
                "hmac_secret",
                &self
                    .hmac_secret
                    .as_ref()
                    .map(|_| crate::REDACTED_PLACEHOLDER),
            )
            .finish()
    }
}

impl HooksSubscriptionConfig {
    /// #1258 — zeroize the `hmac_secret` buffer in place. Idempotent.
    /// The `Drop` impl below delegates here so the helper is the
    /// single source of truth for the zero-on-secret-loss contract.
    /// Tests probe the buffer via this entry point so they observe
    /// the post-zeroize state of a still-live allocation (probing
    /// after the owning value is dropped is UB — the allocator's
    /// free-list bookkeeping stamps the first 8-16 bytes of the
    /// just-freed slot and that's not a `zeroize` defect; see #1321).
    pub fn zeroize_secrets(&mut self) {
        if let Some(secret) = self.hmac_secret.as_mut() {
            use zeroize::Zeroize;
            secret.zeroize();
        }
    }
}

impl Drop for HooksSubscriptionConfig {
    /// #1258 — zeroize `hmac_secret` on scope exit. Delegates to
    /// [`HooksSubscriptionConfig::zeroize_secrets`].
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// v0.7.0 H5 (round-2) — `[verify]` config block. Operator-facing
/// knobs for `POST /api/v1/links/verify`. Today exposes one knob:
/// `require_nonce` (default `false`).
///
/// Wire format:
/// ```toml
/// [verify]
/// require_nonce = true     # strict mode — every verify request
///                          # must carry verification_nonce
/// ```
///
/// When `require_nonce = false` (the default), the handler logs a
/// deprecation WARN when a request omits `verification_nonce` but
/// still allows it through. When `true`, missing nonces are rejected
/// with 409 Conflict and the operator's audit trail receives every
/// attempted reuse.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VerifyConfig {
    /// When `true`, `POST /api/v1/links/verify` requires every
    /// request body to include a `verification_nonce` field. Missing
    /// or empty nonces produce a 400 Bad Request. Already-seen
    /// `(link_id, signature, nonce)` tuples produce a 409 Conflict
    /// with `{"error":"verification replay detected"}`. Default `false`
    /// preserves the v0.6.x verify-anytime semantics; operators
    /// opting into the H5 replay-protection guarantee set this to
    /// `true` after their clients have been updated to emit nonces.
    #[serde(default)]
    pub require_nonce: bool,
}

/// v0.7.0 H11 (#628 blocker) — `[subscriptions]` block. Operator
/// knobs for the outgoing-webhook surface that are NOT specific to
/// HMAC signing (which lives under `[hooks.subscription]`).
///
/// Wire format:
/// ```toml
/// [subscriptions]
/// allow_loopback_webhooks = true   # default false; opt-in for testing
/// ```
///
/// When unset (or false), the SSRF guard rejects webhook URLs that
/// resolve to loopback addresses (`127.0.0.0/8`, `localhost`, `::1`).
/// Loopback hosts are reachable from the daemon process itself, so
/// permitting them by default exposes any locally-bound service
/// (database, internal admin sockets) to authenticated SSRF.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SubscriptionsConfig {
    /// Re-enable loopback webhook URLs. Default `false` (loopback
    /// rejected). Operators who need to point a webhook at a local
    /// listener (CI, dev) set this to `true` explicitly.
    #[serde(default)]
    pub allow_loopback_webhooks: bool,
    /// v1.0.0 #3705 — a PEM certificate (or CA) the webhook dispatcher
    /// trusts IN ADDITION to the public roots, so a receiver behind a
    /// private PKI can be reached over https:// (plaintext webhooks are
    /// refused everywhere). A configured file that cannot be read or parsed
    /// refuses boot — never silently ignored.
    #[serde(default)]
    pub ca_cert: Option<std::path::PathBuf>,
}

/// v1.0.0 #3467 (EPIC #3466) — `[wake_hub]` config block.
///
/// Operator knobs for `ai-memory wake-hub`, the same-host, CONTENT-FREE agent
/// wake plane. Every field is optional and every unset field falls through to
/// the compiled bound in [`crate::wake_hub::limits`], so a partial block can
/// never widen a limit by omission.
///
/// Wire format:
/// ```toml
/// [wake_hub]
/// socket = "/run/user/1000/ai-memory/wake-hub.sock"
/// hub_id = "ai-memory-wake-hub"
/// max_connections = 256
/// queue_bytes = 65536          # per recipient
/// global_egress_bytes = 33554432
/// rate_per_sec = 500
/// rate_burst = 2000
/// pending_max_agents = 1024
/// pending_max_ids = 64
/// ```
///
/// Note what is NOT configurable: there is no key that disables identity
/// verification, none that lets the hub carry a message body, and none that
/// removes a bound. `deny_unknown_fields` makes a typo'd or invented key a
/// hard config error rather than a silently-ignored line, so an operator who
/// believes they tightened a limit cannot be wrong about it (#3166 fail-closed
/// config posture).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WakeHubConfig {
    /// Unix socket to listen on. Its parent directory must be owner-only
    /// (0700) and the socket is forced to 0600 with the mode verified after
    /// `chmod`. Unset resolves to the platform runtime directory, else
    /// `~/.ai-memory/wake-hub.sock`.
    #[serde(default)]
    pub socket: Option<std::path::PathBuf>,
    /// Hub identifier bound into every handshake transcript, so a signature
    /// for one hub cannot be replayed at another.
    #[serde(default)]
    pub hub_id: Option<String>,
    /// Hard connection ceiling, further clamped at start-up by `RLIMIT_NOFILE`.
    #[serde(default)]
    pub max_connections: Option<usize>,
    /// Per-recipient egress ceiling in BYTES — the bound that actually caps
    /// memory (the frame count alone does not).
    #[serde(default)]
    pub queue_bytes: Option<usize>,
    /// Hub-wide ceiling on queued egress bytes across every recipient.
    #[serde(default)]
    pub global_egress_bytes: Option<usize>,
    /// Authenticated frames per second, per connection.
    #[serde(default)]
    pub rate_per_sec: Option<u32>,
    /// Authenticated burst, per connection. Fan-out is charged to the sender,
    /// so a topic wake costs `1 + recipients` against this budget.
    #[serde(default)]
    pub rate_burst: Option<u32>,
    /// Agents for which coalesced offline state is retained.
    #[serde(default)]
    pub pending_max_agents: Option<usize>,
    /// Inbox-row ids retained per offline agent before the set stops growing
    /// and raises its `lagged` marker instead.
    #[serde(default)]
    pub pending_max_ids: Option<usize>,
    /// v1.0.0 #3469 — the hub socket THIS DAEMON forwards substrate wakes
    /// to. Distinct from [`Self::socket`], which is where a hub LISTENS:
    /// this key is the client end, read by `serve`, and it is the ONE
    /// switch that makes `memory_notify` push a wake instead of leaving the
    /// recipient to poll.
    ///
    /// Unset means NO forwarder is started. That is the fail-closed
    /// default: opening a socket and joining an identity plane is an
    /// operator decision, never something a daemon infers. Set it and the
    /// daemon ALSO needs its enrolled signing key plus an allowlist row
    /// binding `wake-hub-producer` to that key at the hub; without either
    /// the forwarder refuses to start and says exactly what is missing.
    #[serde(default)]
    pub sink_socket: Option<std::path::PathBuf>,
    /// v1.0.0 #3468 — path to the DERIVED allowlist cache: the agents
    /// permitted to join, with their ENROLLED public keys. Public material
    /// only, 0600 enforced at load, refreshed out of band from ai-memory.
    ///
    /// Unset means the hub admits NOBODY. That is the fail-closed default: a
    /// wake plane with no identity source must refuse, not fall back to
    /// trusting whoever can reach the socket. `ai-memory wake-hub --posture`
    /// reports which of the two verifiers a given configuration installs.
    #[serde(default)]
    pub allowlist: Option<std::path::PathBuf>,
}

const fn default_public_agent_card() -> bool {
    true
}

/// v1.1.0 #10813 (CV-A4 Option B) — `[a2a]` config block.
///
/// Controls whether the signed, leak-free public
/// `GET /.well-known/agent-card.json` endpoint is advertised and optional
/// Tier 2 gRPC mTLS listener settings (`--features a2a-grpc`).
///
/// Wire format:
/// ```toml
/// [a2a]
/// public_agent_card = true   # default true; set false to opt out
/// grpc_bind = "127.0.0.1:50051" # optional; unset disables gRPC listener
/// grpc_client_ca = "/path/to/ca.crt" # optional CA bundle for mTLS clients
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct A2aConfig {
    /// Publish the strict-allowlist, signed `GET /.well-known/agent-card.json`
    /// endpoint. Defaults to `true`; set `false` to opt out.
    #[serde(default = "default_public_agent_card")]
    pub public_agent_card: bool,
    /// Optional `host:port` bind address for the Tier 2 A2A gRPC mTLS server
    /// (`#10813`, requires `--features a2a-grpc`). Overridden by
    /// `AI_MEMORY_A2A_GRPC_BIND`. Unset keeps the gRPC listener disabled.
    #[serde(default)]
    pub grpc_bind: Option<String>,
    /// Optional PEM CA certificate bundle used to verify gRPC mTLS client
    /// certificates. Overridden by `AI_MEMORY_A2A_GRPC_CLIENT_CA`. When unset,
    /// falls back to the daemon's own TLS certificate chain as the trust root.
    #[serde(default)]
    pub grpc_client_ca: Option<std::path::PathBuf>,
}

impl Default for A2aConfig {
    fn default() -> Self {
        Self {
            public_agent_card: default_public_agent_card(),
            grpc_bind: None,
            grpc_client_ca: None,
        }
    }
}

#[cfg(test)]
mod a2a_config_tests {
    use super::A2aConfig;
    use crate::config::AppConfig;

    #[test]
    fn public_agent_card_defaults_true_and_supports_opt_out() {
        assert!(A2aConfig::default().public_agent_card);
        let empty: A2aConfig = toml::from_str("").expect("empty [a2a]");
        assert!(empty.public_agent_card);
        let opt_out: A2aConfig = toml::from_str("public_agent_card = false").expect("opt out");
        assert!(!opt_out.public_agent_card);
        let app_default = AppConfig::default();
        assert!(app_default.effective_public_agent_card());
        let app_off: AppConfig =
            toml::from_str("[a2a]\npublic_agent_card = false\n").expect("app config opt out");
        assert!(!app_off.effective_public_agent_card());
        let app_on: AppConfig =
            toml::from_str("[a2a]\npublic_agent_card = true\n").expect("app config opt in");
        assert!(app_on.effective_public_agent_card());
    }
}
