// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Logging facility (PR-5)
// ---------------------------------------------------------------------------

/// `[logging]` block in `config.toml`. Every field is `Option`; missing
/// fields fall back to the documented defaults.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LoggingConfig {
    /// Master toggle. Default `false`.
    pub enabled: Option<bool>,
    /// Directory for rotated logs. Default `~/.local/state/ai-memory/logs/`.
    pub path: Option<String>,
    /// Soft cap on a single rotated file (advisory — informs rotation
    /// configuration; the appender enforces this via the chosen
    /// `rotation` cadence). Default 100.
    pub max_size_mb: Option<u64>,
    /// Maximum number of rotated files retained on disk. Default 30.
    pub max_files: Option<usize>,
    /// Days of log history to keep before `ai-memory logs archive`
    /// would compress them. Default 90.
    pub retention_days: Option<u32>,
    /// Emit JSON lines instead of the human-readable fmt layer. Default `false`.
    pub structured: Option<bool>,
    /// Tracing level / `EnvFilter` directive. Default `"info"`.
    pub level: Option<String>,
    /// Rotation policy: `minutely | hourly | daily | never`. Default `"daily"`.
    pub rotation: Option<String>,
    /// Override the rotated-file prefix. Default `"ai-memory.log"`.
    pub filename_prefix: Option<String>,
    /// Operational-log SINK destination (#1463 Tier 1): `file` (default —
    /// the rolling file appender, byte-identical to pre-#1463) or `stdout`
    /// (structured-stdout, so the init system — systemd-journald / macOS
    /// unified logging / Windows Event Log — captures + routes/retains it
    /// natively). The native `journald` / `syslog` sinks are the dep-gated
    /// Tier 2 (separate issue). An unrecognized value falls back to `file`
    /// with a one-shot WARN. Resolved once at boot (env `AI_MEMORY_LOG_SINK`
    /// > this field > `file`); never read on the store/recall hot path.
    pub sink: Option<String>,
    /// #1765 Tier 2 — remote syslog collector address `host:port` (e.g.
    /// `logs.example.com:6514`). Required when `sink = "syslog"`. Consulted
    /// only for the syslog sink; env `AI_MEMORY_LOG_SYSLOG_ADDRESS` wins.
    pub syslog_address: Option<String>,
    /// #1765 Tier 2 — syslog transport: `tls` (RFC 5425, default, the norm for
    /// any routable collector) or `tcp` (plaintext; only for a loopback /
    /// sidecar forwarder). Env `AI_MEMORY_LOG_SYSLOG_TRANSPORT` wins.
    pub syslog_transport: Option<String>,
    /// #1765 Tier 2 — PEM file with the collector's CA / self-signed cert used
    /// to verify the TLS server certificate (the dep-free trust anchor; no
    /// public-roots dependency). Required when the transport is `tls`. Env
    /// `AI_MEMORY_LOG_SYSLOG_TLS_CA_FILE` wins.
    pub syslog_tls_ca_file: Option<String>,
    /// #1765 Tier 2 — RFC 5424 `APP-NAME` field stamped on every emitted
    /// record. `None` → `"ai-memory"`. Consulted only for the syslog sink.
    pub syslog_app_name: Option<String>,
}

// ---------------------------------------------------------------------------
// Audit facility (PR-5)
// ---------------------------------------------------------------------------

/// `[audit]` block in `config.toml`. Drives the hash-chained audit
/// trail emitted from every memory mutation call site.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AuditConfig {
    /// Master toggle for the flat audit trail. Default `false`. The forensic
    /// log is written regardless: its integrity rows (truncation watermark,
    /// rollback / restore evidence) and its screened governance decision rows
    /// (#3647 — keyed commitments, never request content).
    pub enabled: Option<bool>,
    /// Audit log path. Either a directory (in which case `audit.log`
    /// is appended) or an explicit file path. Default
    /// `~/.local/state/ai-memory/audit/`.
    pub path: Option<String>,
    /// Documented schema version on the wire. The binary always emits
    /// `audit::SCHEMA_VERSION`; this knob is reserved for forward
    /// compatibility and must equal the binary's emitted version today.
    /// VALIDATED at init (FBL-31): an explicit value that does not match
    /// `audit::SCHEMA_VERSION` fails the audit-sink init fail-closed.
    /// Unset is the default (no-op).
    pub schema_version: Option<u32>,
    /// Whether to redact `memory.content` from emitted events. **The
    /// only supported value in v1 is `true`** — the audit schema does
    /// not expose a content field at all; this flag is reserved for a
    /// future per-namespace exception API. Forensic decision rows never carry
    /// request content or free text, only keyed commitments (#3647); an
    /// explicit `false` is unsupported and ignored with a boot diagnostic.
    pub redact_content: Option<bool>,
    /// Whether to compute and verify the per-line hash chain. The
    /// cross-row hash chain is MANDATORY (the load-bearing tamper-evidence)
    /// and cannot be disabled — an explicit `hash_chain = false` is REFUSED
    /// at audit init fail-closed (FBL-31). Default (unset) / `true` proceed.
    pub hash_chain: Option<bool>,
    /// Cadence in minutes for the periodic `CHECKPOINT.sig` attestation
    /// marker — a synthetic audit event that would pin the chain head into
    /// the log so a file-truncation attacker can't silently rewind history.
    /// **RESERVED / NOT YET EMITTED (FBL-31):** no emission loop exists yet;
    /// an audit-enabled daemon with a non-zero cadence emits a one-shot
    /// operator WARN naming the reserved status instead of silently
    /// advertising attestation it does not get. The load-bearing
    /// anti-truncation evidence today is the `signed_events` witness /
    /// watermark chain, not this marker. Default 60. 0 disables the WARN.
    pub attestation_cadence_minutes: Option<u32>,
    /// Apply the platform-appropriate "append-only" file flag at
    /// startup. Best-effort defense in depth; the chain is the
    /// load-bearing tamper-evidence. Default `true`.
    pub append_only: Option<bool>,
    /// Retention horizon (days). `ai-memory logs purge` warns about
    /// deleting audit records younger than this, and `audit verify`
    /// surfaces gaps when retention is shorter than the chain extent.
    /// Default 90. Compliance presets override.
    pub retention_days: Option<u32>,
    /// Compliance presets — apply industry-standard retention /
    /// redaction policy on top of the base config. See
    /// `docs/security/audit-trail.md` §Compliance.
    pub compliance: Option<AuditComplianceConfig>,
}

impl AuditConfig {
    /// Resolve the effective retention horizon after applying any
    /// active compliance preset. Presets win when `applied = true`;
    /// when multiple presets are applied the most-conservative
    /// (longest) retention wins so the binary never picks a value
    /// that violates any active policy.
    #[must_use]
    pub fn effective_retention_days(&self) -> u32 {
        let mut chosen = self.retention_days.unwrap_or(90);
        if let Some(comp) = &self.compliance {
            for preset in comp.applied_presets() {
                if let Some(d) = preset.retention_days
                    && d > chosen
                {
                    chosen = d;
                }
            }
        }
        chosen
    }

    /// Resolve the effective attestation cadence — the most-frequent
    /// (smallest non-zero) cadence across the base config and applied
    /// presets so the strictest compliance rule wins.
    #[must_use]
    pub fn effective_attestation_cadence_minutes(&self) -> u32 {
        let base = self.attestation_cadence_minutes.unwrap_or(60);
        let mut chosen = base;
        if let Some(comp) = &self.compliance {
            for preset in comp.applied_presets() {
                if let Some(m) = preset.attestation_cadence_minutes
                    && m > 0
                    && (chosen == 0 || m < chosen)
                {
                    chosen = m;
                }
            }
        }
        chosen
    }
}

// ---------------------------------------------------------------------------
// Boot privacy controls (PR-9h, v0.6.3.1, issue #487 PR #497 req #73)
// ---------------------------------------------------------------------------

/// `[boot]` block in `config.toml`. Drives the privacy kill-switch +
/// title-redaction behaviour of `ai-memory boot`. Both fields default
/// to the historical (pre-v0.6.3.1) behaviour so existing users see no
/// change.
///
/// Precedence for `enabled`:
///   `AI_MEMORY_BOOT_ENABLED=0` env var (truthy "0/false/no/off") >
///   `[boot] enabled` config value > compiled default `true`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BootConfig {
    /// Master toggle. Default `true`. When set to `false`, `ai-memory
    /// boot` exits 0 with **empty stdout AND empty stderr** — the
    /// privacy-sensitive escape hatch for hosts where memory titles
    /// must never enter CI logs. The hook injects nothing.
    pub enabled: Option<bool>,
    /// When `true`, the manifest header still appears but every
    /// memory row's `title` field is replaced with `<redacted>` —
    /// useful for compliance contexts that need an audit trail of
    /// "boot ran with N memories" without exposing memory subjects.
    /// Default `false`.
    pub redact_titles: Option<bool>,
}

impl BootConfig {
    /// Resolve the effective `enabled` value with env-var precedence.
    /// `AI_MEMORY_BOOT_ENABLED=0/false/no/off` forces disabled;
    /// `=1/true/yes/on` forces enabled. Anything else falls through to
    /// the config file value (or the compiled default `true`).
    #[must_use]
    pub fn effective_enabled(&self) -> bool {
        if let Ok(v) = std::env::var("AI_MEMORY_BOOT_ENABLED") {
            let v = v.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "0" | "false" | "no" | "off") {
                return false;
            }
            if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
                return true;
            }
        }
        self.enabled.unwrap_or(true)
    }

    /// Resolve the effective `redact_titles` value. Default `false`.
    #[must_use]
    pub fn effective_redact_titles(&self) -> bool {
        self.redact_titles.unwrap_or(false)
    }
}

// ---------------------------------------------------------------------------
// MCP server tunables (v0.6.4)
// ---------------------------------------------------------------------------

/// `[mcp]` block in `config.toml` — v0.6.4 addition. Today this only
/// carries the named tool `profile`. v0.6.4 Track D will extend with
/// `[mcp.allowlist]` for per-agent capability gating.
///
/// Resolution for `profile`: CLI flag > `AI_MEMORY_PROFILE` env (both
/// merged by clap) > this config field > compiled default `"core"`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpConfig {
    /// Named tool profile. One of `core`, `graph`, `admin`, `power`,
    /// `full`, or a comma-separated custom list (e.g.,
    /// `core,graph,archive`). Default `core` (v0.6.4 default flip).
    pub profile: Option<String>,

    /// v0.6.4-008 — per-agent capability allowlist. Maps an agent_id
    /// pattern to the families that agent may request via
    /// `memory_capabilities --include-schema family=<f>`. Patterns
    /// resolve to a `Vec<String>` (the family names). The wildcard
    /// pattern `"*"` is the default for agents not otherwise listed.
    /// When the entire allowlist is absent (`mcp.allowlist = None`),
    /// the gate is disabled — every caller may expand any family
    /// (Tier-1 single-process semantics, profile flag rules).
    ///
    /// Example config.toml:
    /// ```toml
    /// [mcp.allowlist]
    /// "alice" = ["core", "graph"]
    /// "bob"   = ["full"]
    /// "*"     = ["core"]
    /// ```
    pub allowlist: Option<std::collections::HashMap<String, Vec<String>>>,

    /// #1254 (MED, 2026-05-25) — error-oracle posture for
    /// `tools/call` against a tool that exists but is not loaded
    /// under the active profile.
    ///
    /// Default `false` (production-secure): the daemon returns a
    /// minimal `"unknown tool: <name>"` regardless of whether the
    /// tool exists in another family. This prevents a lower-profile
    /// client from probing the surface of a higher-profile tool set
    /// (e.g. `admin` or `power` family names) by walking error
    /// messages.
    ///
    /// Set to `true` to restore the v0.6.4-002 helpful hint
    /// ("tool 'X' is in family 'Y' which is not loaded under the
    /// active profile. Restart with `--profile <name>` ..."). The
    /// hint is convenient for single-tenant dev environments where
    /// every operator sees the full surface anyway, but leaks
    /// family membership in any multi-tenant deployment.
    #[serde(default)]
    pub profile_hint_in_errors: bool,

    /// #3356 — explicitly restore legacy cross-agent `memory_inbox` access
    /// when no stable `AI_MEMORY_AGENT_ID` is configured. Default `false`:
    /// an unresolved MCP caller cannot select another agent's private inbox.
    /// This is only safe for an isolated single-tenant process and emits a
    /// WARN on every use.
    #[serde(default)]
    pub single_tenant_trust_all: bool,
}

impl McpConfig {
    /// v0.6.4-008 — resolve the allowlist decision for an agent
    /// requesting a family.
    ///
    /// Returns:
    /// - `AllowlistDecision::Disabled` if the entire allowlist is
    ///   absent (Tier-1 default — gate is off).
    /// - `AllowlistDecision::Allow` if a matching pattern includes
    ///   the requested family (or `"full"`).
    /// - `AllowlistDecision::Deny` if a pattern matches but does
    ///   not list the family.
    /// - `AllowlistDecision::Deny` if no pattern matches and there
    ///   is no `"*"` wildcard.
    ///
    /// Pattern matching: exact match wins; otherwise the wildcard
    /// `"*"` is consulted. Multiple-pattern precedence follows
    /// longest-prefix order with stable tie-break by config order
    /// (since `HashMap` is unordered, we sort by key length
    /// descending for the comparison).
    #[must_use]
    pub fn allowlist_decision(&self, agent_id: Option<&str>, family: &str) -> AllowlistDecision {
        let table = match self.allowlist.as_ref() {
            Some(t) if !t.is_empty() => t,
            _ => return AllowlistDecision::Disabled,
        };
        // Tier-1: no agent_id → only the wildcard rule applies. Same
        // restrictive default as for an unknown agent.
        let aid = agent_id.unwrap_or("");
        // Exact match first.
        if let Some(families) = table.get(aid) {
            return decide(families, family);
        }
        // Longest-prefix match next (excluding `"*"`).
        let mut keys: Vec<&String> = table
            .keys()
            .filter(|k| k.as_str() != "*" && aid.starts_with(k.as_str()))
            .collect();
        keys.sort_by_key(|k| std::cmp::Reverse(k.len()));
        if let Some(k) = keys.first() {
            if let Some(families) = table.get(*k) {
                return decide(families, family);
            }
        }
        // Wildcard fallback.
        if let Some(families) = table.get("*") {
            return decide(families, family);
        }
        AllowlistDecision::Deny
    }
}

fn decide(families: &[String], requested: &str) -> AllowlistDecision {
    if families.iter().any(|f| f == "full" || f == requested) {
        AllowlistDecision::Allow
    } else {
        AllowlistDecision::Deny
    }
}

/// v0.6.4-008 — outcome of an allowlist check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowlistDecision {
    /// Allowlist is not configured; no gate.
    Disabled,
    /// Pattern match grants access to the requested family.
    Allow,
    /// Pattern match denies (or no pattern matched).
    Deny,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AuditComplianceConfig {
    pub soc2: Option<CompliancePreset>,
    pub hipaa: Option<CompliancePreset>,
    pub gdpr: Option<CompliancePreset>,
    pub fedramp: Option<CompliancePreset>,
}

impl AuditComplianceConfig {
    /// Iterate over every preset whose `applied = true`.
    pub fn applied_presets(&self) -> impl Iterator<Item = &CompliancePreset> {
        [
            self.soc2.as_ref(),
            self.hipaa.as_ref(),
            self.gdpr.as_ref(),
            self.fedramp.as_ref(),
        ]
        .into_iter()
        .flatten()
        .filter(|p| p.applied.unwrap_or(false))
    }

    /// Iterate over every preset whose `applied = true`, paired with its
    /// wire name (`soc2` / `hipaa` / `gdpr` / `fedramp`).
    fn applied_presets_named(&self) -> impl Iterator<Item = (&'static str, &CompliancePreset)> {
        [
            ("soc2", self.soc2.as_ref()),
            ("hipaa", self.hipaa.as_ref()),
            ("gdpr", self.gdpr.as_ref()),
            ("fedramp", self.fedramp.as_ref()),
        ]
        .into_iter()
        .filter_map(|(name, p)| p.map(|p| (name, p)))
        .filter(|(_, p)| p.applied.unwrap_or(false))
    }

    /// v1.0.0 #2401 — enumerate the compliance-preset fields that are
    /// ADVERTISED (an `applied` preset sets the flag `true`) but whose real
    /// enforcement gate is NOT active in this process, so the boot funnel can
    /// name each unenforced claim explicitly as it REFUSES to boot. This is the
    /// fix for the
    /// compliance-defaults-lie where the HIPAA/GDPR preset templates print
    /// `encrypt_at_rest = true` / `pseudonymize_actors = true` while the
    /// substrate performs neither — a bet-the-farm overclaim on a compliance
    /// surface.
    ///
    /// `at_rest_content_encryption_active` is the live at-rest content-encryption
    /// gate (production passes [`crate::encryption::encryption_enabled`]`(None)`,
    /// the exact signal the storage write path consults); it is threaded in so
    /// this pure core is unit-testable without touching process env or the
    /// build's `sqlcipher` feature.
    ///
    /// - `encrypt_at_rest = true` is unenforced when at-rest content encryption
    ///   is NOT active (env #37 `AI_MEMORY_ENCRYPT_AT_REST` or
    ///   `[encryption].at_rest = true` — app-level ChaCha20-Poly1305; whole-DB
    ///   SQLCipher is a separate control).
    /// - `pseudonymize_actors = true` is ALWAYS unenforced at v1.0.0: the knob
    ///   has NO consumer anywhere in the substrate (reserved / unimplemented),
    ///   so an `applied` preset asserting it can never be honored this release.
    ///
    /// Per the operator cutline ruling (2026-08-01, §1-condition-2) a compliance
    /// defaults-lie is a HARD BOOT ERROR: the boot funnel refuses to start when
    /// this returns a non-empty list (see [`Self::overclaim_refusal_message`] +
    /// the `daemon_runtime::run` gate). This binding prescription governs over
    /// the earlier 5-agent WARN vote — a vote cannot override an explicit
    /// operator ruling, and a lying compliance control being corrected is not
    /// the `tls_bind_guard` new-control-with-rollout-window shape.
    #[must_use]
    pub fn unenforced_claims(
        &self,
        at_rest_content_encryption_active: bool,
    ) -> Vec<UnenforcedComplianceClaim> {
        let mut claims = Vec::new();
        for (preset, cfg) in self.applied_presets_named() {
            if cfg.encrypt_at_rest == Some(true) && !at_rest_content_encryption_active {
                claims.push(UnenforcedComplianceClaim {
                    preset,
                    field: "encrypt_at_rest",
                    does_not:
                        "the daemon does NOT encrypt memory content at rest — memory content is \
                         persisted in PLAINTEXT",
                    remediation:
                        "set AI_MEMORY_ENCRYPT_AT_REST=1 or [encryption].at_rest = true \
                         (app-level ChaCha20-Poly1305 content encryption), or remove \
                         `encrypt_at_rest` from the preset",
                });
            }
            if cfg.pseudonymize_actors == Some(true) {
                claims.push(UnenforcedComplianceClaim {
                    preset,
                    field: "pseudonymize_actors",
                    does_not:
                        "the daemon does NOT pseudonymize actor ids — the knob is RESERVED and has \
                         no consumer at v1.0.0, so audit actor ids are recorded verbatim",
                    remediation:
                        "remove `pseudonymize_actors` from the preset; do not rely on it for \
                         compliance until a future release implements it",
                });
            }
        }
        claims
    }

    /// v1.0.0 #2401 — the boot-REFUSAL message for a non-empty
    /// [`Self::unenforced_claims`] list. `daemon_runtime::run` returns this as a
    /// hard error so an overclaiming compliance config REFUSES to boot (operator
    /// ruling 2026-08-01 §1-condition-2). Names every offending
    /// `[audit.compliance.<preset>].<field>`, what the daemon does NOT do, and
    /// the remediation, so the operator can either enable the real gate or drop
    /// the false claim. Pure + testable — the caller supplies the claims.
    #[must_use]
    pub fn overclaim_refusal_message(claims: &[UnenforcedComplianceClaim]) -> String {
        let detail = claims
            .iter()
            .map(|c| {
                format!(
                    "[audit.compliance.{}].{} = true but {} (remediation: {})",
                    c.preset, c.field, c.does_not, c.remediation
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        format!(
            "refusing to boot: {} applied compliance-preset control(s) ADVERTISED but NOT \
             ENFORCED — {detail}",
            claims.len(),
        )
    }
}

/// v1.0.0 #2401 — one ADVERTISED-but-UNENFORCED compliance-preset field,
/// surfaced by [`AuditComplianceConfig::unenforced_claims`] so the boot path can
/// REFUSE to boot with an error naming exactly what an `applied` preset claims
/// that the running daemon does NOT actually perform (operator ruling
/// 2026-08-01 §1-condition-2: a compliance defaults-lie is a hard boot ERROR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnenforcedComplianceClaim {
    /// The preset wire name that carries the unenforced field
    /// (`soc2` / `hipaa` / `gdpr` / `fedramp`).
    pub preset: &'static str,
    /// The `CompliancePreset` field that is advertised but unenforced.
    pub field: &'static str,
    /// A plain statement of what the daemon does NOT do, despite the claim.
    pub does_not: &'static str,
    /// The operator-actionable remediation (enable the real gate, or drop the
    /// unenforced claim).
    pub remediation: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CompliancePreset {
    pub applied: Option<bool>,
    pub retention_days: Option<u32>,
    pub redact_content: Option<bool>,
    pub attestation_cadence_minutes: Option<u32>,
    /// Enforcement-gated CLAIM of at-rest content encryption — NOT a switch
    /// (#2401). This field has no consumer that turns encryption on; at-rest
    /// content encryption is active under `AI_MEMORY_ENCRYPT_AT_REST=1`
    /// (env #37) or `[encryption].at_rest = true` (Wave-2 B3), via
    /// [`crate::encryption::encryption_enabled`]. When an `applied` preset sets
    /// this `true` while that gate is inactive,
    /// [`AuditComplianceConfig::unenforced_claims`] flags it and the boot path
    /// REFUSES to boot (operator ruling 2026-08-01) — the preset must not
    /// advertise a control the daemon does not perform. Whole-DB SQLCipher
    /// (`--features sqlcipher` + passphrase) is a separate control.
    pub encrypt_at_rest: Option<bool>,
    /// RESERVED / NOT IMPLEMENTED at v1.0.0 (#2401). The GDPR-style
    /// actor-pseudonymization toggle has NO consumer anywhere in the substrate —
    /// audit actor ids are recorded verbatim regardless of this flag. No shipped
    /// preset sets it (retired from the templates); an `applied` preset that
    /// sets it `true` is unsatisfiable, so it is ALWAYS flagged by
    /// [`AuditComplianceConfig::unenforced_claims`] and REFUSES to boot.
    pub pseudonymize_actors: Option<bool>,
}

/// Identity-resolution configuration (Task 1.2 follow-up #198).
///
/// Lets operators opt out of the default `host:<hostname>:pid-<pid>-<uuid8>`
/// fallback when no explicit `agent_id` is supplied. `anonymize_default = true`
/// swaps the hostname-revealing default for `anonymous:pid-<pid>-<uuid8>`,
/// matching what the `AI_MEMORY_ANONYMIZE=1` env var does ephemerally.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IdentityConfig {
    /// When true, the "no flag, no env, no MCP clientInfo" fallback uses
    /// `anonymous:pid-<pid>-<uuid8>` instead of the hostname-revealing
    /// `host:<hostname>:pid-<pid>-<uuid8>`. Default false.
    #[serde(default)]
    pub anonymize_default: bool,
}
