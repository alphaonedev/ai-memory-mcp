// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Clap-derived argument shape for the `store` subcommand.

use clap::Args;

/// Clap-derived arg shape for the `store` subcommand. Definition moved
/// from main.rs verbatim in W5a — fields and attrs unchanged.
#[derive(Args)]
pub struct StoreArgs {
    /// Memory tier. `default_value` must be a literal at attribute-parse
    /// time, so the wire string is kept here verbatim; it is byte-equal
    /// to `crate::models::Tier::Mid.as_str()` (pm-v3.1 PR6 #1174 sweep
    /// — raw tier literals are confined to the deserializer + clap
    /// `default_value` attrs that cannot accept const expressions).
    #[arg(long, short, default_value = "mid")]
    pub tier: String,
    #[arg(long, short)]
    pub namespace: Option<String>,
    #[arg(long, short = 'T', allow_hyphen_values = true)]
    pub title: String,
    /// Content (use - to read from stdin)
    #[arg(long, short, allow_hyphen_values = true)]
    pub content: String,
    #[arg(long, default_value = "")]
    pub tags: String,
    #[arg(long, short, default_value_t = 5)]
    pub priority: i32,
    /// Confidence 0.0-1.0. When omitted (#1591) the compiled default is
    /// stamped with truthful `confidence_source = "default"` provenance
    /// instead of falsely claiming `caller_provided`.
    #[arg(long)]
    pub confidence: Option<f64>,
    /// Source: user, claude, hook, api
    #[arg(long, short = 'S', default_value = "cli")]
    pub source: String,
    /// Explicit expiry timestamp (RFC3339). Overrides tier default.
    #[arg(long)]
    pub expires_at: Option<String>,
    /// v1.1.0 #10817 — RFC 3339 parked-note proactive review trigger timestamp.
    #[arg(long)]
    pub review_due_at: Option<String>,
    /// TTL in seconds. Overrides tier default.
    #[arg(long)]
    pub ttl_secs: Option<i64>,
    /// Task 1.5 visibility scope: private (default) / team / unit / org / collective.
    /// Stored as `metadata.scope`; affects which agents can recall this memory
    /// when queries use `--as-agent`.
    #[arg(long)]
    pub scope: Option<String>,
    /// v0.7.0 F2.3 (#1427) — Form-6 typed memory kind. One of:
    /// observation (default), reflection, persona, concept, entity,
    /// claim, relation, event, conversation, decision. Maps to
    /// `Memory::memory_kind` (canonical: `crate::models::MemoryKind`).
    #[arg(long)]
    pub kind: Option<String>,
    /// v0.7.0 F2.3 (#1427) — Form-4 fact-provenance citations array.
    /// JSON array of `{uri, accessed_at, hash?, span?}` entries. Maps
    /// to `Memory::citations` (validated via `validate::validate_citation`).
    /// Pass `--citations '[{"uri":"https://example.com","accessed_at":"2026-05-31T00:00:00Z"}]'`.
    #[arg(long)]
    pub citations: Option<String>,
    /// v0.7.0 F2.3 (#1427) — Form-4 first-class source URI pointer.
    /// Accepted schemes: `uri:` / `doc:` / `file:`. Maps to
    /// `Memory::source_uri` (validated via `validate::validate_source_uri`).
    #[arg(long)]
    pub source_uri: Option<String>,
    /// v0.7.0 F2.3 (#1427) — Form-4 byte-range pin into the source body.
    /// JSON `{start: <usize>, end: <usize>}`. Maps to `Memory::source_span`
    /// (validated via `validate::validate_source_span`).
    #[arg(long)]
    pub source_span: Option<String>,
    /// #2258 / #1834 — claim-bitemporal VALID-time start (RFC3339). Records
    /// when the fact BECAME true (backfill / future-effective), distinct from
    /// `created_at` transaction-time. Maps to `Memory::valid_from` (validated
    /// via `validate::validate_valid_at`). IMMUTABLE after create.
    #[arg(long)]
    pub valid_from: Option<String>,
    /// #2258 / #1834 — claim-bitemporal VALID-time end bound (RFC3339,
    /// half-open `[valid_from, valid_until)`). Maps to `Memory::valid_until`
    /// (validated via `validate::validate_valid_at`); stays updatable via
    /// `ai-memory update`.
    #[arg(long)]
    pub valid_until: Option<String>,
    /// v0.7.0 F2.3 (#1427) — QW-2 persona artefact entity binding.
    /// Required when `--kind persona`. Maps to `Memory::entity_id`.
    #[arg(long)]
    pub entity_id: Option<String>,
    /// #626 Layer-3 (Task 1.3 / C5) — sign this write with the resolved
    /// agent's local Ed25519 keypair so the stored row is *attested*
    /// rather than merely *claimed*. Requires a `<agent_id>.priv` under
    /// the key directory (`AI_MEMORY_KEY_DIR` or the platform default);
    /// the bound public key must match (see `ai-memory agents bind-key`).
    /// When unset, the CLI surface is permissive by default (#1985
    /// operator-as-actor `WriteSurface::Cli`), so the unsigned write lands
    /// *claimed*; it is only REJECTED if the operator forces global-strict
    /// `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`.
    #[arg(long)]
    pub sign: bool,
    /// v1.0.0 #3409 — with `--sign`, accept a `claimed` write when no bound
    /// public key can verify the signature (the agent has a local keypair but
    /// its public key is not bound in this store), and print a WARN naming
    /// the missing binding. Without it, `--sign` REFUSES rather than silently
    /// storing an unsigned row: the caller asked for a signed write.
    #[arg(long, default_value_t = false)]
    pub allow_claimed: bool,
    /// v1.0.0 crypto-core (#1942/#1941, spec §2.2/§2.3) — path to a JSON
    /// `write_v2` presentation envelope (certified sub-key signature over the
    /// v2 CBOR-array pre-image). When present it takes precedence over
    /// `--sign` and, on success, stamps `agent_attested`; an invalid/forged
    /// envelope is REJECTED. See `docs/attestation.md` §"v2".
    #[arg(long = "write-v2")]
    pub write_v2: Option<std::path::PathBuf>,
    /// v0.9.0 G10.1 (#1827) — optional macaroon capability token
    /// (`cap1:...`) that may flip a governance Deny/Pending to Allow
    /// within its caveats. Inert unless `[capabilities].enabled`.
    ///
    /// SECURITY: a token passed here lands in world-readable
    /// `/proc/<pid>/cmdline`, `ps auxww` and shell history, where any local
    /// UID can lift and replay it within its caveats. Prefer
    /// `--capability-file` (or `AI_MEMORY_CAPABILITY_FILE`); this flag warns
    /// when used.
    #[arg(long)]
    pub capability: Option<String>,
    /// Path to a `0600` file whose sole contents are the `cap1:` token — the
    /// non-argv channel (never in `/proc/<pid>/cmdline`, never in shell
    /// history), mirroring `--store-url`'s `AI_MEMORY_STORE_URL_FILE` (#1927).
    /// Conflicts with `--capability`.
    #[arg(long, conflicts_with = "capability")]
    pub capability_file: Option<std::path::PathBuf>,
    /// v1.1.0 (`#10838`) — first-class authority origin & sticky taint provenance:
    /// `operator_directive`, `verified_evidence`, `agent_inference` (default),
    /// `peer_agent`, or `external_untrusted`.
    #[arg(long = "authority-origin", value_name = "ORIGIN")]
    pub authority_origin: Option<String>,
    /// v1.1.0 (`#10835`) — JSON array of structured falsifier objects
    /// `[{condition, evidence_kind?, check_uri?, status?, source_ref?}]`.
    #[arg(long = "falsifiers", value_name = "JSON")]
    pub falsifiers: Option<String>,
    /// `#3035` — Conflict strategy when a memory with the same `(title, namespace)`
    /// already exists: `merge` (default on CLI — upsert), `error` (refuse), or
    /// `version` (store under the next versioned title).
    #[arg(long = "on-conflict")]
    pub on_conflict: Option<String>,
}
