// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Serve-time federation configuration (`FederationConfig` and `PeerEndpoint`).

use crate::replication::QuorumPolicy;

/// Configured-at-serve federation state. Parsed from
/// `--quorum-writes` + `--quorum-peers` + `--quorum-timeout-ms`.
#[derive(Clone)]
pub struct FederationConfig {
    pub policy: QuorumPolicy,
    pub peers: Vec<PeerEndpoint>,
    pub client: reqwest::Client,
    pub sender_agent_id: String,
    /// v0.7.0 fold-A2A1.4 (#702) — the operator-configured `[api] api_key`
    /// from the local daemon's `AppConfig`, threaded here so outbound
    /// federation POSTs can attach the `x-api-key` header. Without this,
    /// a peer that itself runs with `api_key` set rejects every fanout
    /// with 401 and quorum can never converge across hosts. `None` means
    /// the local daemon doesn't run with api-key auth — outbound headers
    /// stay unmodified (backwards-compatible with mTLS-only deployments
    /// and the v0.6.x default-off auth posture).
    pub api_key: Option<String>,
    /// v0.7.0 #791 — Ed25519 signing key the outbound `post_once` uses
    /// to compute the `X-Memory-Sig: ed25519=<base64>` header. `None`
    /// = no header attached (legacy peers + receivers that opted out
    /// via `AI_MEMORY_FED_REQUIRE_SIG=0` keep working).
    pub signing_key: Option<std::sync::Arc<ed25519_dalek::SigningKey>>,
    /// v0.7.0 Track D #933 — federation push DLQ sink. When `Some`,
    /// per-peer fanout failures inside `broadcast_store_quorum`
    /// (Fail outcome OR no-Ack-before-deadline) land a row in
    /// `federation_push_dlq` via this sink, and the
    /// `replay_federation_push_dlq` worker re-attempts the push
    /// later. `None` preserves pre-#933 behaviour (silent fanout
    /// failures) for builds/configs that haven't wired the SAL store
    /// — typically test harnesses that exercise `broadcast_*_quorum`
    /// in isolation.
    ///
    /// #2678 — always present. Default-build daemons wire
    /// [`push_dlq::SqliteDlqSink`]; postgres daemons wire
    /// [`push_dlq::PostgresDlqSink`] under `sal-postgres`. `None` only
    /// in isolated unit tests that exercise `broadcast_*_quorum`
    /// without a durable sink.
    pub dlq_sink: Option<std::sync::Arc<dyn super::push_dlq::sink::FederationDlqSink>>,
}

/// A single peer in the quorum mesh. The `id` is what we record in
/// the ack tracker: the credential-free `stable_peer_id` digest of the
/// normalized URL (#2442), never the URL itself. `sync_push_url` may carry
/// credentials, so render it only through `url_display::url_origin_and_path`
/// (#3667/#3711: an allowlist renderer, never a masker).
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    pub id: String,
    pub sync_push_url: String,
    /// #9996 — what this node may send to this peer. Built `Deny` by
    /// [`FederationConfig::build`]; set from
    /// `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` by [`outbound_scope::apply_env`].
    pub outbound_scope: super::outbound_scope::policy::PeerOutboundScope,
}
