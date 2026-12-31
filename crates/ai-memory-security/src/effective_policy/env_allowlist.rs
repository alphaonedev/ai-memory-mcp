// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#8258` (HIGH) — Boot-time allowlist scanner for unknown `AI_MEMORY_*`
//! environment variables.
//!
//! Prevents misspelled security knobs (e.g. `AI_MEMORY_REQUIRE_AGENT_ATTESTATON=1`)
//! from silently leaving the daemon in a permissive default. Never logs or
//! includes environment variable VALUES (names only).

use super::EnvSnapshot;

/// Prefix of all ai-memory process environment knobs.
pub const AI_MEMORY_ENV_PREFIX: &str = "AI_MEMORY_";

/// Explicit operator escape hatch downgrading unknown `AI_MEMORY_*` boot
/// refusal to a WARN (default off: fail-closed).
pub const ENV_ALLOW_UNKNOWN_ENV: &str = "AI_MEMORY_ALLOW_UNKNOWN_ENV";

/// Test/CI harness environment prefixes exempt from boot-time unknown-var
/// refusal (`#8258`), so harness/fault-control names never live as literals
/// in production binaries (`#7103`, `#6344`) while typos in real config or
/// security knobs still fail closed.
const HARNESS_ENV_PREFIXES: &[&str] = &["AI_MEMORY_TEST_", "AI_MEMORY_CI_", "AI_MEMORY_PG_POOL_"];

const ENV_ADMIN_AGENT_IDS: &str = "AI_MEMORY_ADMIN_AGENT_IDS";
const ENV_KEY_FILE_LAX_PERMS: &str = "AI_MEMORY_AGENT_API_KEY_FILE_ALLOW_LAX_PERMS";
const ENV_ALLOW_LOOPBACK_WEBHOOKS: &str = "AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS";
const ENV_ANONYMIZE: &str = "AI_MEMORY_ANONYMIZE";
const ENV_LLM_API_KEY: &str = "AI_MEMORY_LLM_API_KEY";
const ENV_LLM_BACKEND: &str = "AI_MEMORY_LLM_BACKEND";
const ENV_LLM_BASE_URL: &str = "AI_MEMORY_LLM_BASE_URL";
const ENV_LLM_MODEL: &str = "AI_MEMORY_LLM_MODEL";
const ENV_NO_CONFIG: &str = "AI_MEMORY_NO_CONFIG";
const ENV_REQUIRE_AGENT_ATTESTATION: &str = "AI_MEMORY_REQUIRE_AGENT_ATTESTATION";
const ENV_REQUIRE_IDENTITY_LINEAGE: &str = "AI_MEMORY_REQUIRE_IDENTITY_LINEAGE";
const ENV_REQUIRE_ROLE_SEPARATION: &str = "AI_MEMORY_REQUIRE_ROLE_SEPARATION";
const ENV_REQUIRE_WITNESS: &str = "AI_MEMORY_REQUIRE_WITNESS";

/// Sorted canonical allowlist of all recognized `AI_MEMORY_*` environment
/// variable names across the workspace.
pub const KNOWN_AI_MEMORY_ENV_VARS: &[&str] = &[
    "AI_MEMORY_A2A_CROSS_ORG_SOVEREIGN",
    "AI_MEMORY_A2A_GRPC_BIND",
    "AI_MEMORY_A2A_GRPC_CLIENT_CA",
    "AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS",
    "AI_MEMORY_ACTIVE_SOURCE_REFS",
    ENV_ADMIN_AGENT_IDS,
    "AI_MEMORY_ADMIN_HEADER_TRUST",
    "AI_MEMORY_AGENT_API_KEY_FILE",
    ENV_KEY_FILE_LAX_PERMS,
    "AI_MEMORY_AGENT_ID",
    "AI_MEMORY_AGENT_KEY_REFRESH_SECS",
    "AI_MEMORY_AGE_PROJECTION_MODE",
    "AI_MEMORY_ALLOW_KEYLESS_NON_LOOPBACK",
    "AI_MEMORY_ALLOW_LINEAGE_REGRESSION",
    ENV_ALLOW_LOOPBACK_WEBHOOKS,
    "AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK",
    "AI_MEMORY_ALLOW_SCHEMA_AHEAD",
    "AI_MEMORY_ALLOW_UNKNOWN_ENV",
    ENV_ANONYMIZE,
    "AI_MEMORY_API_KEY",
    "AI_MEMORY_APPEND_ONLY",
    "AI_MEMORY_APPROVAL_THRESHOLD",
    "AI_MEMORY_APPROVER_PUBKEYS",
    "AI_MEMORY_ATOMISE_QUEUE_CAPACITY",
    "AI_MEMORY_AUDIT_DIR",
    "AI_MEMORY_AUDIT_HISTORICAL_PUBKEYS",
    "AI_MEMORY_AUDIT_PUBKEY",
    "AI_MEMORY_AUDIT_SIGNING_KEY_FILE",
    "AI_MEMORY_AUTONOMOUS_HOOKS",
    "AI_MEMORY_AUTOTAG_QUEUE_CAPACITY",
    "AI_MEMORY_AUTO_CONFIDENCE",
    "AI_MEMORY_AUTO_CONTAMINATE_LINKS",
    "AI_MEMORY_AUTO_LINK_DETECTOR_BIN",
    "AI_MEMORY_BACKUP_POSTURE_ATTESTATION",
    "AI_MEMORY_BASE_URL",
    "AI_MEMORY_BENCH_STRICT",
    "AI_MEMORY_BIN",
    "AI_MEMORY_BOOT_ENABLED",
    "AI_MEMORY_CAPABILITIES",
    "AI_MEMORY_CAPABILITY_FILE",
    "AI_MEMORY_CAPABILITY_FILE_ALLOW_LAX_PERMS",
    "AI_MEMORY_CAPTURE_NAG_ESCALATE_THRESHOLD",
    "AI_MEMORY_CAPTURE_NAG_THRESHOLD",
    "AI_MEMORY_CAPTURE_TURN_TTL_SECS",
    "AI_MEMORY_CAP_NON_OPERATOR_WRITES",
    "AI_MEMORY_CHAIN_HASH_V1_COMPAT",
    "AI_MEMORY_CID_ENFORCE",
    "AI_MEMORY_COMPACTION_COSINE_THRESHOLD",
    "AI_MEMORY_COMPACTION_ENABLED",
    "AI_MEMORY_CONFIDENCE_DECAY",
    "AI_MEMORY_CONFIDENCE_SHADOW",
    "AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE",
    "AI_MEMORY_CONFIG",
    "AI_MEMORY_CONFIG_DIR",
    "AI_MEMORY_CONFIG_PATH",
    "AI_MEMORY_CONSOLIDATE_TOMBSTONE_SOURCES",
    "AI_MEMORY_CORROBORATION_SAME_MODEL_DISCOUNT",
    "AI_MEMORY_COST_MICRO_USD_PER_1K_TOKENS",
    "AI_MEMORY_DATA_DIR",
    "AI_MEMORY_DB",
    "AI_MEMORY_DB_MMAP_SIZE",
    "AI_MEMORY_DB_PASSPHRASE",
    "AI_MEMORY_DB_PASSPHRASE_FILE",
    "AI_MEMORY_DB_PATH",
    "AI_MEMORY_DB_SYNCHRONOUS",
    "AI_MEMORY_DECISION_ABSTAIN_THRESHOLD",
    "AI_MEMORY_DECISION_ENDPOINT",
    "AI_MEMORY_DECISION_MODEL",
    "AI_MEMORY_DECISION_PROVIDER",
    "AI_MEMORY_DECISION_TIMEOUT_MS",
    "AI_MEMORY_EMBED_API_KEY",
    "AI_MEMORY_EMBED_BACKEND",
    "AI_MEMORY_EMBED_BACKFILL_BATCH",
    "AI_MEMORY_EMBED_BACKFILL_ON_BOOT",
    "AI_MEMORY_EMBED_BASE_URL",
    "AI_MEMORY_EMBED_CONCURRENCY",
    "AI_MEMORY_EMBED_DIM",
    "AI_MEMORY_EMBED_MODEL",
    "AI_MEMORY_EMBED_OFFLINE",
    "AI_MEMORY_ENCRYPT_AT_REST",
    "AI_MEMORY_ENVELOPE_VERSION",
    "AI_MEMORY_ERASURE_COLD_TIER",
    "AI_MEMORY_ERASURE_DATA_SHARDS",
    "AI_MEMORY_ERASURE_DIR",
    "AI_MEMORY_ERASURE_PARITY_SHARDS",
    "AI_MEMORY_ERASURE_RECOVER_QUARANTINE",
    "AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS",
    "AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS",
    "AI_MEMORY_FED_CERT_PEER_BINDING",
    "AI_MEMORY_FED_CERT_PEER_BINDING_MAP",
    "AI_MEMORY_FED_CONTROL_SIGNERS",
    "AI_MEMORY_FED_CRED_CHAIN_PATH",
    "AI_MEMORY_FED_CRED_PATH",
    "AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE",
    "AI_MEMORY_FED_DLQ_DEPTH_WARN_THRESHOLD",
    "AI_MEMORY_FED_DLQ_REPLAY_MAX_BATCH",
    "AI_MEMORY_FED_IDENTITY",
    "AI_MEMORY_FED_INVENTORY_PATH",
    "AI_MEMORY_FED_MAX_IN_FLIGHT_PER_PEER",
    "AI_MEMORY_FED_PEER_ATTESTATION",
    "AI_MEMORY_FED_PEER_FINGERPRINTS",
    "AI_MEMORY_FED_PEER_OUTBOUND_SCOPE",
    "AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD",
    "AI_MEMORY_FED_PEER_REPUTATION_WINDOW_SECS",
    "AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED",
    "AI_MEMORY_FED_QUORUM_PEERS",
    "AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG",
    "AI_MEMORY_FED_REQUIRE_NONCE",
    "AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT",
    "AI_MEMORY_FED_REQUIRE_POLICY_CURRENT",
    "AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE",
    "AI_MEMORY_FED_REQUIRE_SERVER_VERIFY",
    "AI_MEMORY_FED_REQUIRE_SIG",
    "AI_MEMORY_FED_REQUIRE_SIGNAL_SIG",
    "AI_MEMORY_FED_REQUIRE_TRANSITION_SIG",
    "AI_MEMORY_FED_REQUIRE_WRITE_SIG",
    "AI_MEMORY_FED_SKIP_PRIVATE_PUSH",
    "AI_MEMORY_FED_SYNC_TRUST_PEER",
    "AI_MEMORY_FED_TRUST_BODY_AGENT_ID",
    "AI_MEMORY_FED_TRUST_BUNDLE_DIR",
    "AI_MEMORY_FED_TRUST_DOMAIN",
    "AI_MEMORY_FTS_INTEGRITY_INTERVAL_SECS",
    "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR",
    "AI_MEMORY_HASH_ALGORITHM",
    "AI_MEMORY_HOOKS_ENFORCE_MODE",
    "AI_MEMORY_HOOK_CHILD_AUTO",
    "AI_MEMORY_HOOK_CHILD_DB",
    "AI_MEMORY_HOOK_CHILD_MODE",
    "AI_MEMORY_HOOK_CHILD_PG_URL",
    "AI_MEMORY_HOOK_EXPECT_OFFSET",
    "AI_MEMORY_HOST",
    "AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY",
    "AI_MEMORY_INFERENCE_EGRESS",
    crate::governance::audit::JUDGE_KEY_DIR_ENV,
    "AI_MEMORY_JUDGE_PUBKEY",
    crate::identity::keypair::KEY_DIR_ENV,
    "AI_MEMORY_L4_HOST_PUBKEY_ALLOWLIST",
    "AI_MEMORY_LINEAGE_DAG",
    ENV_LLM_API_KEY,
    ENV_LLM_BACKEND,
    ENV_LLM_BASE_URL,
    ENV_LLM_MODEL,
    "AI_MEMORY_LOG_DIR",
    "AI_MEMORY_LOG_SINK",
    "AI_MEMORY_LOG_SYSLOG_ADDRESS",
    "AI_MEMORY_LOG_SYSLOG_TLS_CA_FILE",
    "AI_MEMORY_LOG_SYSLOG_TRANSPORT",
    "AI_MEMORY_MAX_INFLIGHT_REQUESTS",
    "AI_MEMORY_MAX_LINKS_PER_DAY",
    "AI_MEMORY_MAX_MEMORIES_PER_DAY",
    "AI_MEMORY_MAX_PAGE_SIZE",
    "AI_MEMORY_MAX_STORAGE_BYTES",
    "AI_MEMORY_MCP_SIGNING_KEY_FILE",
    "AI_MEMORY_METRICS_GAUGE_REFRESH_SECS",
    "AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES",
    "AI_MEMORY_MTLS_AGENT_BINDING",
    "AI_MEMORY_MTLS_AGENT_BINDING_MAP",
    "AI_MEMORY_NAMESPACE",
    "AI_MEMORY_NON_OPERATOR_MAX_CONFIDENCE",
    "AI_MEMORY_NON_OPERATOR_MAX_PRIORITY",
    "AI_MEMORY_NO_COLOR",
    ENV_NO_CONFIG,
    "AI_MEMORY_OBSERVATIONS_TTL_DAYS",
    "AI_MEMORY_OPERATOR_PUBKEY",
    "AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS",
    "AI_MEMORY_PASSPHRASE_WINDOW_8659_CHILD",
    "AI_MEMORY_PERMISSIONS_MODE",
    "AI_MEMORY_PERMISSIONS_REQUIRE_GOVERNED_NAMESPACE",
    "AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS",
    "AI_MEMORY_PG_AT_REST_ATTESTED",
    "AI_MEMORY_PG_HEAL_FOREIGN_SPACE",
    "AI_MEMORY_PORT",
    "AI_MEMORY_POST_SHIP_CONVERGE_BIN",
    "AI_MEMORY_PRECOMPUTE_FAMILY_EMBEDDINGS",
    "AI_MEMORY_PROFILE",
    "AI_MEMORY_PUBLIC_URL",
    "AI_MEMORY_QUERY_EMBED_CACHE_ENTRIES",
    "AI_MEMORY_RECALL_EMBED_BUDGET_MS",
    "AI_MEMORY_RECALL_TOUCH_SYNC",
    crate::governance::audit::RECORDER_KEY_DIR_ENV,
    "AI_MEMORY_RECORDER_PUBKEY",
    "AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS",
    "AI_MEMORY_RECOVERY_THRESHOLD",
    "AI_MEMORY_REFLECT_DECORRELATION_DOMINANCE_THRESHOLD",
    "AI_MEMORY_REFLECT_DECORRELATION_MODE",
    "AI_MEMORY_REFLECT_DECORRELATION_QUORUM_N",
    ENV_REQUIRE_AGENT_ATTESTATION,
    "AI_MEMORY_REQUIRE_AGENT_ATTESTATION_CLI",
    "AI_MEMORY_REQUIRE_AGENT_ATTESTATION_HTTP",
    "AI_MEMORY_REQUIRE_AGENT_ATTESTATION_MCP",
    "AI_MEMORY_REQUIRE_API_KEY",
    "AI_MEMORY_REQUIRE_AUDIT_TRAIL",
    "AI_MEMORY_REQUIRE_CAUSE_BINDING",
    "AI_MEMORY_REQUIRE_CORROBORATION",
    "AI_MEMORY_REQUIRE_DIM_MATCH",
    "AI_MEMORY_REQUIRE_EMBED_MODEL_MATCH",
    "AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE",
    "AI_MEMORY_REQUIRE_FORENSIC_SINK",
    ENV_REQUIRE_IDENTITY_LINEAGE,
    "AI_MEMORY_REQUIRE_IMMUTABLE_AUTHORSHIP",
    "AI_MEMORY_REQUIRE_OWNED_ROWS",
    ENV_REQUIRE_ROLE_SEPARATION,
    "AI_MEMORY_REQUIRE_ROLLBACK_CHECK",
    "AI_MEMORY_REQUIRE_TLS",
    "AI_MEMORY_REQUIRE_WHY_TRACE",
    ENV_REQUIRE_WITNESS,
    "AI_MEMORY_REQUIRE_WRITE_V2",
    "AI_MEMORY_RERANK_BUDGET_MS",
    "AI_MEMORY_RERANK_MAX_SEQ",
    "AI_MEMORY_RERANK_POOL_SIZE",
    "AI_MEMORY_RERANK_SCORE_FLOOR",
    "AI_MEMORY_RUST_LOG",
    "AI_MEMORY_SECRET_SCREEN_MODE",
    "AI_MEMORY_SECURITY_PROFILE",
    "AI_MEMORY_SIGNATURE_SUITE",
    "AI_MEMORY_SKILLS_EXPORT_ROOT",
    "AI_MEMORY_SKILLS_IMPORT_ROOT",
    "AI_MEMORY_SMOKE_RUN",
    "AI_MEMORY_SOVEREIGN_E1_SHADOW_MODE",
    "AI_MEMORY_SOVEREIGN_ORIGIN_DOMAIN",
    "AI_MEMORY_SOVEREIGN_PEER_TARGETS",
    "AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL",
    crate::governance::audit::STOPPER_KEY_DIR_ENV,
    "AI_MEMORY_STOPPER_PUBKEY",
    "AI_MEMORY_STORE_URL",
    "AI_MEMORY_STORE_URL_FILE",
    "AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS",
    "AI_MEMORY_STRICT_DECRYPT_READS",
    "AI_MEMORY_SUBSCRIBE_SECRET",
    "AI_MEMORY_SWARM_GUARD_AUTO_RECORD_STOP",
    "AI_MEMORY_SWARM_GUARD_COOLDOWN_SECS",
    "AI_MEMORY_SWARM_GUARD_ENABLED",
    "AI_MEMORY_SWARM_GUARD_MAX_CONTRADICTIONS",
    "AI_MEMORY_SWARM_GUARD_MAX_DISTINCT_READERS",
    "AI_MEMORY_SWARM_GUARD_MAX_RECALLS_PER_MEMORY",
    "AI_MEMORY_SWARM_GUARD_MAX_TOKENS",
    "AI_MEMORY_SWARM_GUARD_MAX_WRITES",
    "AI_MEMORY_SWARM_GUARD_WINDOW_SECS",
    "AI_MEMORY_SYNC_API_KEY",
    "AI_MEMORY_SYSTEM_PROMPT_DIR",
    "AI_MEMORY_T0_ORCHESTRATOR_BIN",
    "AI_MEMORY_TAXONOMY_LEGACY_PG",
    "AI_MEMORY_TIER",
    "AI_MEMORY_TLS_PROFILE",
    "AI_MEMORY_TOOLS_VERBOSE",
    "AI_MEMORY_TOOL_PROFILE",
    "AI_MEMORY_TRANSCRIPT_CLASSIFY_ENABLED",
    "AI_MEMORY_TRANSCRIPT_EXTRACTOR_BIN",
    "AI_MEMORY_UNSTAMPED_MUTATION",
    "AI_MEMORY_URL",
    "AI_MEMORY_VECTORLITE_EXTENSION",
    "AI_MEMORY_VECTOR_INDEX_CAPACITY",
    "AI_MEMORY_VECTOR_INDEX_HARD_FAIL",
    "AI_MEMORY_VECTOR_NAMESPACE_ALLOWLIST",
    "AI_MEMORY_WAKE_AGENT_ID",
    "AI_MEMORY_WAKE_DIGEST",
    "AI_MEMORY_WAKE_HUB_ID",
    "AI_MEMORY_WAKE_INBOX_COUNT",
    "AI_MEMORY_WAKE_INBOX_ROW_ID",
    "AI_MEMORY_WAKE_MISSED",
    "AI_MEMORY_WAKE_NAMESPACE",
    "AI_MEMORY_WAKE_PENDING",
    "AI_MEMORY_WAKE_REASON",
    "AI_MEMORY_WAKE_SENDER",
    "AI_MEMORY_WAKE_SEQ",
    "AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY",
    "AI_MEMORY_WITNESS_BEARER_TOKEN",
    crate::governance::audit::WITNESS_KEY_DIR_ENV,
    "AI_MEMORY_WITNESS_MLDSA87_PUBKEY",
    "AI_MEMORY_WITNESS_PUBKEY",
    "AI_MEMORY_WORKSPACE_ROOT",
];

/// One unrecognized `AI_MEMORY_*` variable observed at boot (value redacted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownEnvFinding {
    /// Exact unrecognized environment variable name.
    pub name: String,
    /// Nearest known `AI_MEMORY_*` knob within edit distance <= 4, if any.
    pub nearest_known: Option<&'static str>,
}

/// Scan `snapshot` for any `AI_MEMORY_*` variable name not in
/// [`KNOWN_AI_MEMORY_ENV_VARS`]. Values are never read or returned.
#[must_use]
pub fn find_unknown_ai_memory_env_vars(snapshot: &EnvSnapshot) -> Vec<UnknownEnvFinding> {
    let mut findings = Vec::new();
    for key in snapshot.keys() {
        if !key.starts_with(AI_MEMORY_ENV_PREFIX) {
            continue;
        }
        if HARNESS_ENV_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
        {
            continue;
        }
        if KNOWN_AI_MEMORY_ENV_VARS.binary_search(&key).is_ok() {
            continue;
        }
        let nearest_known = nearest_known_env(key);
        findings.push(UnknownEnvFinding {
            name: key.to_string(),
            nearest_known,
        });
    }
    findings.sort_by(|a, b| a.name.cmp(&b.name));
    findings.dedup_by(|a, b| a.name == b.name);
    findings
}

/// Enforce `#8258` at boot: fails closed on any unknown `AI_MEMORY_*` env var
/// unless `AI_MEMORY_ALLOW_UNKNOWN_ENV` is truthy (in which case it returns
/// `Ok(findings)` for WARN emission).
///
/// # Errors
/// Returns a descriptive refusal naming every unrecognized variable (never its
/// value) and the nearest known knob suggestion.
pub fn check_unknown_ai_memory_env_vars(
    snapshot: &EnvSnapshot,
) -> Result<Vec<UnknownEnvFinding>, String> {
    let findings = find_unknown_ai_memory_env_vars(snapshot);
    if findings.is_empty() {
        return Ok(findings);
    }
    let allow_unknown = snapshot
        .get(ENV_ALLOW_UNKNOWN_ENV)
        .is_some_and(crate::security_profile::is_truthy);
    if allow_unknown {
        return Ok(findings);
    }
    let mut lines = vec![format!(
        "refusing boot: {} unknown AI_MEMORY_* environment variable{} detected (#8258; a typo in a security knob must not silently fall back to a permissive default):",
        findings.len(),
        if findings.len() == 1 { "" } else { "s" }
    )];
    for f in &findings {
        if let Some(hint) = f.nearest_known {
            lines.push(format!("  - {} (did you mean {}?)", f.name, hint));
        } else {
            lines.push(format!("  - {}", f.name));
        }
    }
    lines.push(format!(
        "  remedy: fix or unset the unknown variable(s), or set {ENV_ALLOW_UNKNOWN_ENV}=1 to downgrade this check to a warning."
    ));
    Err(lines.join("\n"))
}

fn nearest_known_env(candidate: &str) -> Option<&'static str> {
    let mut best: Option<(usize, &'static str)> = None;
    for &known in KNOWN_AI_MEMORY_ENV_VARS {
        let d = levenshtein(candidate, known);
        if d <= 4 {
            match best {
                None => best = Some((d, known)),
                Some((bd, _)) if d < bd => best = Some((d, known)),
                _ => {}
            }
        }
    }
    best.map(|(_, k)| k)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len().abs_diff(b_bytes.len()) > 4 {
        return 5;
    }
    let mut prev: Vec<usize> = (0..=b_bytes.len()).collect();
    let mut curr = vec![0usize; b_bytes.len() + 1];
    for (i, &ac) in a_bytes.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_bytes.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_bytes.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_is_sorted_and_deduplicated() {
        for w in KNOWN_AI_MEMORY_ENV_VARS.windows(2) {
            assert!(
                w[0] < w[1],
                "KNOWN_AI_MEMORY_ENV_VARS not strictly sorted: {} >= {}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn unknown_typo_security_knob_refuses_boot_with_suggestion_and_no_value_leak() {
        let snap = EnvSnapshot::from_pairs([
            ("AI_MEMORY_REQUIRE_AGENT_ATTESTATON", "super-secret-value"),
            ("AI_MEMORY_DB", "/path/ok.db"),
            ("UNRELATED_ENV", "ignored"),
        ]);
        let err = check_unknown_ai_memory_env_vars(&snap).expect_err("typo must refuse boot");
        assert!(err.contains("AI_MEMORY_REQUIRE_AGENT_ATTESTATON"), "{err}");
        assert!(err.contains("AI_MEMORY_REQUIRE_AGENT_ATTESTATION"), "{err}");
        assert!(
            !err.contains("super-secret-value"),
            "value must never leak: {err}"
        );
    }

    #[test]
    fn escape_hatch_downgrades_unknown_env_to_warning_findings() {
        let snap = EnvSnapshot::from_pairs([
            ("AI_MEMORY_REQUIRE_AGENT_ATTESTATON", "1"),
            (ENV_ALLOW_UNKNOWN_ENV, "1"),
        ]);
        let findings = check_unknown_ai_memory_env_vars(&snap).expect("escape hatch allows");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].name, "AI_MEMORY_REQUIRE_AGENT_ATTESTATON");
    }

    #[test]
    fn harness_prefixes_are_exempt_while_real_typos_refuse_boot() {
        let snap = EnvSnapshot::from_pairs([
            ("AI_MEMORY_TEST_PG_ISOLATE", "1"),
            ("AI_MEMORY_CI_PG_CONFIG", "/ci/pg.toml"),
            ("AI_MEMORY_PG_POOL_PREFIX", "pool_"),
            ("AI_MEMORY_DB_PASSPHRASE_FILE", "/secure/pass"),
        ]);
        assert!(
            find_unknown_ai_memory_env_vars(&snap).is_empty(),
            "test/CI/pool prefixes and DB_PASSPHRASE_FILE must not fail boot"
        );
        let typo = EnvSnapshot::from_pairs([("AI_MEMORY_TYPO_BOGUS_9999", "1")]);
        let err = check_unknown_ai_memory_env_vars(&typo).expect_err("typo must fail closed");
        assert!(err.contains("AI_MEMORY_TYPO_BOGUS_9999"), "{err}");
    }
}
