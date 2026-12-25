// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core requirement checks (#1–#9 and #11–#15) of the certified
//! enterprise-federation posture.
//!
//! Split out of `enterprise_federation_posture.rs` to keep every module under
//! the 850-LOC ceiling while leaving the ordered check wiring, check #10
//! (`peer_pins`), check #19 (`load_daemon_signing_key`), and all public
//! entrypoints in the parent module. This module is a pure leaf: it imports
//! zero `super::` items, keeping every new edge strictly acyclic.

use std::collections::HashMap;

use crate::config::{AppConfig, PermissionsMode};
use crate::federation::peer_attestation::{PEER_ATTESTATION_ENV, PeerScope};
use crate::security_profile::is_truthy;

/// Read-only view of the resolved posture environment needed by checks
/// #1–#9 and #11–#15, keeping this leaf module free of `super::` imports.
pub(super) trait CheckEnv {
    fn is_asi_hard(&self) -> bool;
    fn resolved_security_profile_label(&self) -> &'static str;
    fn asi_hard_below_floor(&self) -> Vec<(&'static str, String, &'static str)>;
    fn env_var(&self, key: &str) -> Option<String>;
    fn require_peer_enrollment(&self) -> bool;
    fn allow_unenrolled_peers(&self) -> bool;
    fn require_sig(&self) -> bool;
    fn require_nonce(&self) -> bool;
    fn require_push_namespace_scope(&self) -> bool;
    fn permissions_mode(&self, app_config: &AppConfig) -> PermissionsMode;
    fn governance_fail_open(&self) -> bool;
    fn sync_trust_peer_bypass(&self) -> bool;
    fn trust_body_agent_id_bypass(&self) -> bool;
    fn encryption_enabled(&self) -> bool;
}

/// Intermediate row representation returned to the parent module, which converts
/// it into the public `PostureCheck`.
pub(super) struct CheckRow {
    pub(super) control: String,
    pub(super) required: String,
    pub(super) actual: String,
    pub(super) pass: bool,
    pub(super) remediation: String,
}

fn row(control: &str, required: &str, actual: String, pass: bool, remediation: &str) -> CheckRow {
    CheckRow {
        control: control.to_string(),
        required: required.to_string(),
        actual,
        pass,
        remediation: if pass {
            String::new()
        } else {
            remediation.to_string()
        },
    }
}

/// Output of evaluating checks #1–#9 and #11–#15, plus the resolved store URL
/// facts shared with checks #22 and #25.
pub(super) struct CoreEvaluation {
    pub(super) rows_1_to_9: Vec<CheckRow>,
    pub(super) rows_11_to_15: Vec<CheckRow>,
    pub(super) resolved_store_url: Option<String>,
    pub(super) backend_is_postgres: bool,
}

/// #3061 — best-effort machine check that a `postgres://` DSN pins libpq's
/// strictest TLS mode, `sslmode=verify-full` (full server-cert chain AND
/// hostname verification). This is the MACHINE-CHECKED half of the
/// compensating pg at-rest control (check #15 on a postgres backend); the
/// at-rest confidentiality half is operator-vouched (see
/// `ENV_PG_AT_REST_ATTESTED`).
///
/// Only the URL-form DSN reaches here ([`crate::store_url::is_postgres_url`]
/// gates on the `postgres://`/`postgresql://` scheme), so the parameters live
/// in the URL query string. libpq resolves a repeated key to its LAST
/// occurrence, so this mirrors that precedence and fails closed on a
/// malformed / absent query (returns `false`), never opening the control.
pub(super) fn dsn_pins_sslmode_verify_full(dsn: &str) -> bool {
    // #3705 / #4434 — the verdict the connect funnel enforces
    // (`transit_encryption::dsn_floor_verdict`: the options the driver PARSES,
    // not the DSN text), so the check and the enforcement cannot disagree.
    crate::transit_encryption::dsn_pins_sslmode_verify_full(dsn)
}

/// Evaluate posture checks #1–#9 and #11–#15 against `source`.
pub(super) fn evaluate_core_checks<S: CheckEnv>(
    app_config: &AppConfig,
    source: &S,
    msg_unset_defaults_strict: &str,
    env_pg_at_rest_attested: &str,
    cli_store_url: Option<&str>,
) -> CoreEvaluation {
    let mut rows_1_to_9 = Vec::with_capacity(9);

    // ---- 1. asi-hard engaged --------------------------------------
    let asi_hard = source.is_asi_hard();
    rows_1_to_9.push(row(
        "AI_MEMORY_SECURITY_PROFILE",
        "asi-hard",
        source
            .env_var(crate::security_profile::ENV_SECURITY_PROFILE)
            .unwrap_or_else(|| "(unset -> standard)".to_string()),
        asi_hard,
        "set AI_MEMORY_SECURITY_PROFILE=asi-hard",
    ));

    // ---- 2. every asi-hard pinned knob (27) at its hard floor ------
    // Reuses `security_profile::KNOBS` via the read-only accessor — NO
    // knob name or floor value is re-declared here (see module docs).
    //
    // #2923 — this row must never read as a SATISFIED hardened-floor
    // check when the pins are not in force. `asi_hard_below_floor()`
    // reports only knobs a HARDENED process would pin below their floor,
    // so under `standard` it is VACUOUSLY empty and the row rendered
    // `[PASS] … N/N at floor` for a deployment where not one knob is
    // pinned — false assurance in committed, publicly-auditable cert
    // evidence. The floor is only EVALUABLE once the posture engages, so
    // a non-`asi-hard` profile now FAILS with an `actual` that says the
    // floor was not evaluated rather than claiming it was met. Under
    // `asi-hard` the rendered `actual` / `pass` / `fix` are byte-identical
    // to pre-#2923; only the `required` text gained its (always-true,
    // previously implicit) engagement precondition.
    let below_floor = source.asi_hard_below_floor();
    let knob_count = crate::security_profile::pinned_knobs().len();
    // `#10830` (`STD5-P1-8`) — gate SwarmGuard enabled in `enterprise-federation`
    // posture (`env > TOML > posture` precedence; `asi-hard` defaults ON).
    let swarm_guard_enabled = crate::swarm_guard::SwarmGuardConfig::resolve_with_env(
        app_config.swarm_guard.as_ref(),
        asi_hard,
        |k| source.env_var(k),
    )
    .enabled;
    // `#10830` (`STD5-P2-12`) — gate `max_inflight_requests > 0` in `asi-hard` /
    // `enterprise-federation` posture (`env > TOML > CPU-scaled default`).
    let max_inflight = source
        .env_var(crate::config::ENV_MAX_INFLIGHT_REQUESTS)
        .and_then(|v| v.trim().parse::<usize>().ok())
        .or_else(|| {
            app_config
                .limits
                .as_ref()
                .and_then(|l| l.max_inflight_requests)
        })
        .unwrap_or_else(crate::config::resolve_default_max_inflight_requests);
    let max_inflight_ok = max_inflight > 0;
    let pins_at_floor =
        asi_hard && below_floor.is_empty() && swarm_guard_enabled && max_inflight_ok;
    rows_1_to_9.push(row(
        "asi-hard pinned knobs",
        &format!(
            "asi-hard engaged, all {knob_count} at hard floor (security_profile::KNOBS), \
             swarm_guard enabled, and max_inflight_requests > 0"
        ),
        if !asi_hard {
            format!(
                "(profile={} — asi-hard pins not in force; the {knob_count}-knob hard floor was \
                 not evaluated)",
                source.resolved_security_profile_label()
            )
        } else if !below_floor.is_empty() {
            below_floor
                .iter()
                .map(|(env, current, hard)| format!("{env}={current:?} (required {hard:?})"))
                .collect::<Vec<_>>()
                .join("; ")
        } else if !swarm_guard_enabled {
            format!(
                "{knob_count}/{knob_count} at floor; swarm_guard=disabled \
                 (AI_MEMORY_SWARM_GUARD_ENABLED=0 or [swarm_guard].enabled = false)"
            )
        } else if !max_inflight_ok {
            format!(
                "{knob_count}/{knob_count} at floor; max_inflight_requests=0 \
                 (HTTP admission control disabled)"
            )
        } else {
            format!("{knob_count}/{knob_count} at floor")
        },
        pins_at_floor,
        if !asi_hard {
            "set AI_MEMORY_SECURITY_PROFILE=asi-hard so the hardened pins are in force, then \
             re-run this check to evaluate the hard floor; see `src/security_profile.rs::KNOBS`"
        } else if !below_floor.is_empty() {
            "remove the override(s) named in `actual` (asi-hard pins them) or raise each to its \
             hard floor; see `src/security_profile.rs::KNOBS`"
        } else if !swarm_guard_enabled {
            "enable SwarmGuard (set AI_MEMORY_SWARM_GUARD_ENABLED=1 or remove `[swarm_guard] enabled = false`; \
             asi-hard defaults SwarmGuard ON via enterprise_defaults())"
        } else {
            "set AI_MEMORY_MAX_INFLIGHT_REQUESTS / [limits].max_inflight_requests to a positive \
             value (or unset to use the CPU-scaled default)"
        },
    ));

    // ---- 3. AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT (COMBINED with the
    // AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS escape hatch + #10830 STD5-P1-7
    // non-empty mTLS cert↔peer binding map) --------------------------
    let peer_enrollment_required = source.require_peer_enrollment();
    let unenrolled_peers_allowed = source.allow_unenrolled_peers();
    let (binding_map_ok, binding_map_actual) =
        match source.env_var(crate::tls::FED_CERT_PEER_BINDING_MAP_ENV) {
            Some(ref path) if !path.trim().is_empty() => {
                match crate::tls::load_cert_peer_binding_map(std::path::Path::new(path.trim())) {
                    Ok(map) if !map.is_empty() => (true, format!("{} binding(s)", map.len())),
                    Ok(_) => (false, "empty binding map".to_string()),
                    Err(e) => (false, format!("unreadable/invalid ({e:#})")),
                }
            }
            _ => (false, "(unset)".to_string()),
        };
    rows_1_to_9.push(row(
        crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
        "not explicitly disabled (peer enrollment required), \
         AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS not truthy, AND non-empty \
         AI_MEMORY_FED_CERT_PEER_BINDING_MAP configured",
        format!(
            "{}={:?}; {}={:?}; {}={}",
            crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
            source
                .env_var(crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV)
                .unwrap_or_else(|| msg_unset_defaults_strict.to_string()),
            crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV,
            source
                .env_var(crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV)
                .unwrap_or_else(|| "(unset)".to_string()),
            crate::tls::FED_CERT_PEER_BINDING_MAP_ENV,
            binding_map_actual,
        ),
        peer_enrollment_required && !unenrolled_peers_allowed && binding_map_ok,
        "unset AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT (or set it to 1), unset \
         AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS, AND set AI_MEMORY_FED_CERT_PEER_BINDING_MAP to a \
         non-empty `<sha256-hex> <peer-id>` binding file (#10830 STD5-P1-7)",
    ));

    // ---- 4. AI_MEMORY_FED_REQUIRE_SIG ------------------------------
    // NB1 fix (Fable review, 2026-08-11): call the REAL reader
    // (`crate::federation::signing::require_sig`, which delegates to the
    // case-SENSITIVE `receive_auth::env_flag_default_on`) instead of
    // re-deriving falsy grammar with a lowercasing local helper. The
    // local `is_falsy` helper lowercased before matching, so e.g.
    // `AI_MEMORY_FED_REQUIRE_SIG=FALSE` read as non-compliant here while
    // the live gate (exact-lowercase match only) stayed strict —
    // fail-closed drift, but WRONG relative to the process's real
    // behaviour, which is exactly the false-green/false-red class this
    // module exists to prevent.
    let (sig_ok, sig_actual) = (
        source.require_sig(),
        source
            .env_var(crate::federation::signing::REQUIRE_SIG_ENV)
            .unwrap_or_else(|| msg_unset_defaults_strict.to_string()),
    );
    rows_1_to_9.push(row(
        crate::federation::signing::REQUIRE_SIG_ENV,
        "not explicitly disabled (per-message Ed25519 signatures required)",
        sig_actual,
        sig_ok,
        "unset AI_MEMORY_FED_REQUIRE_SIG or set it to 1",
    ));

    // ---- 5. AI_MEMORY_FED_REQUIRE_NONCE -----------------------------
    // NB1 fix — same real-reader substitution as check #4.
    // `#10830` (`STD5-P2-12`) — also fail when `[verify].require_nonce = false`
    // is explicitly configured in TOML.
    let verify_nonce_disabled = app_config.verify.as_ref().is_some_and(|v| !v.require_nonce);
    let nonce_ok = source.require_nonce() && !verify_nonce_disabled;
    let fed_nonce_actual = source
        .env_var(crate::federation::signing::REQUIRE_NONCE_ENV)
        .unwrap_or_else(|| msg_unset_defaults_strict.to_string());
    let nonce_actual = if verify_nonce_disabled {
        format!("{fed_nonce_actual}; [verify].require_nonce=false")
    } else {
        fed_nonce_actual
    };
    rows_1_to_9.push(row(
        crate::federation::signing::REQUIRE_NONCE_ENV,
        "not explicitly disabled (per-message nonce freshness required AND [verify].require_nonce not false)",
        nonce_actual,
        nonce_ok,
        "unset AI_MEMORY_FED_REQUIRE_NONCE (or set it to 1) and remove `[verify] require_nonce = false`",
    ));

    // ---- 6. AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE -------------
    rows_1_to_9.push(row(
        crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
        "not explicitly disabled (inbound-write namespace confinement required)",
        source
            .env_var(crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV)
            .unwrap_or_else(|| msg_unset_defaults_strict.to_string()),
        source.require_push_namespace_scope(),
        "unset AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE or set it to 1",
    ));

    // ---- 7. AI_MEMORY_PERMISSIONS_MODE=enforce ---------------------
    // Ruling §5.3 literal `AI_MEMORY_FED_PERMISSIONS_MODE=enforce`
    // reconciled to the real K3/K9 governance gate (see module docs).
    // `AppConfig::ENV_PERMISSIONS_MODE` is the hoisted const both this
    // label and `effective_permissions_mode()` read from (pm-v3.1
    // hardcoded-literal-duplication gate) — no bare literal here.
    let mode = source.permissions_mode(app_config);
    rows_1_to_9.push(row(
        &format!(
            "{} (ruling: AI_MEMORY_FED_PERMISSIONS_MODE)",
            AppConfig::ENV_PERMISSIONS_MODE
        ),
        "enforce",
        mode.as_str().to_string(),
        mode == PermissionsMode::Enforce,
        &format!(
            "set {}=enforce (or [permissions].mode = \"enforce\")",
            AppConfig::ENV_PERMISSIONS_MODE
        ),
    ));

    // ---- 8. AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=0 --------------
    // Ruling §5.3 literal `AI_MEMORY_FED_GOVERNANCE_FAIL_OPEN_ON_ERROR=0`
    // reconciled to the real knob (see module docs).
    let fail_open = source.governance_fail_open();
    rows_1_to_9.push(row(
        crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN,
        "0 (fail-CLOSED on governance rule-consultation error)",
        source
            .env_var(crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN)
            .unwrap_or_else(|| "(unset -> 0)".to_string()),
        !fail_open,
        "unset AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR or set it to 0",
    ));

    // ---- 9. AI_MEMORY_FED_TRUST_DOMAIN + non-empty TrustBundle (#10830 STD5-P1-6)
    let trust_domain = source
        .env_var(crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV)
        .unwrap_or_default();
    let bundle_dir = source
        .env_var(crate::federation::identity::trust_bundle::TRUST_BUNDLE_DIR_ENV)
        .unwrap_or_default();
    let (bundle_ok, bundle_actual) = if bundle_dir.trim().is_empty() {
        (false, "trust_bundle=(unset)".to_string())
    } else {
        match crate::federation::identity::trust_bundle::TrustBundle::from_dir(
            std::path::Path::new(bundle_dir.trim()),
        ) {
            Ok(b) if !b.is_empty() => (true, format!("trust_bundle={} issuer(s)", b.len())),
            Ok(_) => (
                false,
                "trust_bundle=empty (0 valid issuer keys)".to_string(),
            ),
            Err(e) => (false, format!("trust_bundle=error ({e})")),
        }
    };
    let domain_ok = !trust_domain.trim().is_empty();
    rows_1_to_9.push(row(
        crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV,
        "<set> AND AI_MEMORY_FED_TRUST_BUNDLE_DIR loads a non-empty TrustBundle",
        format!(
            "{}; {bundle_actual}",
            if domain_ok {
                trust_domain.clone()
            } else {
                "(unset)".to_string()
            }
        ),
        domain_ok && bundle_ok,
        "set AI_MEMORY_FED_TRUST_DOMAIN to this deployment's fleet identifier AND point \
         AI_MEMORY_FED_TRUST_BUNDLE_DIR at a directory with at least one valid `<issuer>.pub` key \
         (#10830 STD5-P1-6)",
    ));

    // Check #10 (`peer_pins::check_peer_fingerprints`) runs in the parent module.
    let mut rows_11_to_15 = Vec::with_capacity(5);

    // ---- 11 + 12. AI_MEMORY_FED_PEER_ATTESTATION -------------------
    let attestation_raw = source.env_var(PEER_ATTESTATION_ENV).unwrap_or_default();
    let attestation_set = !attestation_raw.trim().is_empty();
    let parsed: Option<HashMap<String, PeerScope>> = if attestation_set {
        serde_json::from_str(&attestation_raw).ok()
    } else {
        None
    };
    rows_11_to_15.push(row(
        PEER_ATTESTATION_ENV,
        "<set>; valid JSON (MALFORMED must refuse, never silently fall back)",
        if !attestation_set {
            "(unset)".to_string()
        } else if parsed.is_some() {
            format!(
                "valid JSON, {} peer(s) enrolled",
                parsed.as_ref().map(HashMap::len).unwrap_or(0)
            )
        } else {
            "PRESENT BUT MALFORMED JSON".to_string()
        },
        attestation_set && parsed.is_some(),
        "set AI_MEMORY_FED_PEER_ATTESTATION to valid JSON per \
         `PeerAttestationConfig::from_env` (peer-id -> {allowed_sender_agent_ids, allowed_namespaces})",
    ));
    let allow_all_globs: Vec<String> = parsed
        .as_ref()
        .map(|peers| {
            peers
                .iter()
                .filter(|(_, scope)| scope.allowed_namespaces.iter().any(|p| p == "**"))
                .map(|(peer_id, _)| peer_id.clone())
                .collect()
        })
        .unwrap_or_default();
    rows_11_to_15.push(row(
        &format!("{PEER_ATTESTATION_ENV} (no `**` allow-all glob)"),
        "no peer scope's allowed_namespaces contains a literal `**`",
        if !attestation_set {
            "(unset — nothing to check)".to_string()
        } else if parsed.is_none() {
            "(malformed JSON — nothing to check)".to_string()
        } else if allow_all_globs.is_empty() {
            "none".to_string()
        } else {
            format!("`**` on peer(s): {}", allow_all_globs.join(", "))
        },
        attestation_set && parsed.is_some() && allow_all_globs.is_empty(),
        "replace the `**` allow-all glob with an explicit per-namespace allowlist for the \
         named peer(s) — enterprise-federation confinement forbids a deliberate allow-all scope",
    ));

    // ---- 13. AI_MEMORY_FED_SYNC_TRUST_PEER — MUST BE UNSET ---------
    // NB1 fix — call the REAL reader (`peer_attestation::sync_trust_peer_bypass`,
    // exact-literal `"1"` match, `src/federation/peer_attestation.rs`)
    // instead of the broader shared `security_profile::is_truthy` grammar (`1`/`true`/`yes`/`on`).
    // The real gate trips ONLY on the literal `1`, so e.g. `=true` never
    // opens the bypass in production but `must_be_unset_env`'s truthy
    // grammar would have false-FAILED this check against a compliant env.
    let sync_trust_bypassed = source.sync_trust_peer_bypass();
    rows_11_to_15.push(row(
        crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV,
        "UNSET (or not the literal `1` — the real gate's exact-match grammar)",
        source
            .env_var(crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV)
            .map_or_else(|| "(unset)".to_string(), |v| format!("{v:?}")),
        !sync_trust_bypassed,
        "unset AI_MEMORY_FED_SYNC_TRUST_PEER",
    ));

    // ---- 14. AI_MEMORY_FED_TRUST_BODY_AGENT_ID — MUST BE UNSET -----
    // NB1 fix — same real-reader substitution as check #13
    // (`peer_attestation::trust_body_agent_id_bypass`, exact `"1"` match).
    let trust_body_bypassed = source.trust_body_agent_id_bypass();
    rows_11_to_15.push(row(
        crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
        "UNSET (or not the literal `1` — the real gate's exact-match grammar)",
        source
            .env_var(crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV)
            .map_or_else(|| "(unset)".to_string(), |v| format!("{v:?}")),
        !trust_body_bypassed,
        "unset AI_MEMORY_FED_TRUST_BODY_AGENT_ID",
    ));

    // ---- 15. at-rest encryption — BACKEND-AWARE (#3061) ------------
    // Resolve the backend from the store URL via `resolve_store_url(None)`
    // — the `AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL` ENV/FILE
    // channels (and the #2679 wrong-store detector), NOT a bespoke
    // `AI_MEMORY_BACKEND` hint.
    //
    // F3 CAVEAT (review, 2026-08-20): `evaluate` is a PURE fn with no argv,
    // so it sees the ENV/FILE channels ONLY — it does NOT see `serve`'s
    // `--store-url` ARGV flag. A pg node started via
    // `ai-memory serve --store-url postgres://…` with NO store env would be
    // read here as sqlite, evaluating the sqlcipher branch. Therefore
    // `doctor --posture` (and the boot gate) MUST run in the IDENTICAL store
    // ENV as `serve` (under systemd, the daemon's exact `EnvironmentFile`);
    // a deployment that passes the pg DSN only on `serve`'s argv must ALSO
    // export `AI_MEMORY_STORE_URL` so this control resolves the real backend.
    // This mirrors the existing "doctor attests its own process, not a
    // running daemon" caveat already documented in the cert doc.
    //   - sqlite / no store URL: the EXACT sqlcipher predicate, byte-
    //     identical to pre-#3061 — a STRUCTURAL, machine-proven control.
    //   - postgres:// DSN: a COMPENSATING pg-at-rest control. sqlcipher is
    //     a SQLite build feature and cannot encrypt a postgres volume, so
    //     the sqlcipher predicate is UNSATISFIABLE on pg — pre-#3061 that
    //     left #15 permanently FAIL, so `all_pass` could never be true and
    //     the #17 boot gate could never arm a certified pg node. The
    //     compensating control PASSES iff BOTH (a) the DSN pins
    //     `sslmode=verify-full` (machine-checked) AND (b)
    //     AI_MEMORY_PG_AT_REST_ATTESTED is truthy (operator-vouched
    //     volume/tablespace encryption). The attestation half is recorded
    //     verbatim in the posture output but CANNOT be mechanically
    //     verified — it is labelled OPERATOR-VOUCHED (not machine-proven
    //     encryption) in the cert doc control #15. `PostureCheck.pass`
    //     stays a bool: the compensating control genuinely PASSES on pg
    //     (no tri-state).
    let resolved_store_url = crate::store_url::resolve_store_url(cli_store_url)
        .ok()
        .flatten();
    let backend_is_postgres = resolved_store_url
        .as_deref()
        .is_some_and(crate::store_url::is_postgres_url);
    if backend_is_postgres {
        let dsn = resolved_store_url.as_deref().unwrap_or_default();
        let tls_verify_full = dsn_pins_sslmode_verify_full(dsn);
        // #3866 — the `actual` names the TRANSPORT so a socket DSN reads as
        // "TLS not applicable on this transport", never as a pinned floor.
        let transport = match crate::transit_encryption::dsn_floor_verdict(dsn) {
            crate::transit_encryption::SslmodeFloor::Pinned { host }
            | crate::transit_encryption::SslmodeFloor::NotPinned { host }
            | crate::transit_encryption::SslmodeFloor::DriverResolved { host, .. }
            | crate::transit_encryption::SslmodeFloor::DriverHost { named: host, .. }
            | crate::transit_encryption::SslmodeFloor::Unverifiable { host } => {
                format!("tcp host={host}")
            }
            crate::transit_encryption::SslmodeFloor::UnixSocket { dir } => {
                format!("unix-socket host={dir} (TLS not applicable on this transport; #3866)")
            }
            crate::transit_encryption::SslmodeFloor::Unparseable => "unparseable DSN".to_string(),
        };
        let attested_raw = source
            .env_var(env_pg_at_rest_attested)
            .unwrap_or_else(|| "(unset)".to_string());
        let attested = is_truthy(&attested_raw);
        rows_11_to_15.push(row(
            &format!("{env_pg_at_rest_attested} (postgres at-rest, COMPENSATING control)"),
            "postgres backend: store DSN pins TLS sslmode=verify-full (machine-checked) AND \
             AI_MEMORY_PG_AT_REST_ATTESTED truthy (operator-vouched volume/tablespace encryption \
             — NOT machine-proven at-rest encryption)",
            format!(
                "transport={transport}; sslmode=verify-full={tls_verify_full}; \
                 {env_pg_at_rest_attested}={attested_raw}"
            ),
            tls_verify_full && attested,
            "add `?sslmode=verify-full` to the store DSN AND, after confirming the postgres data \
             volume/tablespace is encrypted at rest (LUKS/dm-crypt, cloud-provider volume \
             encryption, or postgres TDE), set AI_MEMORY_PG_AT_REST_ATTESTED=1. This is a \
             COMPENSATING control — the attestation is operator-vouched, not machine-proven \
             encryption; see docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md control #15",
        ));
    } else {
        let sqlcipher_build = crate::build_features::has_feature("sqlcipher");
        let encrypt_env_truthy = source.encryption_enabled();
        rows_11_to_15.push(row(
            crate::encryption::ENV_ENCRYPT_AT_REST,
            "1, on a binary built with --features sqlcipher",
            format!(
                "env={} sqlcipher_build={sqlcipher_build}",
                source
                    .env_var(crate::encryption::ENV_ENCRYPT_AT_REST)
                    .unwrap_or_else(|| "(unset)".to_string())
            ),
            sqlcipher_build && encrypt_env_truthy,
            // NB3 fix (Fable review, 2026-08-11): the parenthetical
            // "(or [encryption].at_rest = true)" was dropped — `evaluate`
            // (matching EVERY production call site of `encryption_enabled`,
            // not merely this one) passes `config_flag: None`, so setting
            // `[encryption].at_rest = true` in config.toml would NOT clear
            // this FAIL; only the env var is a live remediation here.
            "rebuild with --features sqlcipher AND set AI_MEMORY_ENCRYPT_AT_REST=1",
        ));
    }

    // ---- (no pgvector row) — v1.0.0 #3264, DELIBERATELY NOT A CHECK ---
    // #3264 asked for a `pgvector (certified tier pin)` row here. It is
    // NOT added, and this comment is the record of why.
    //
    // `evaluate` is a PURE function of the RESOLVED PROCESS CONFIGURATION
    // and NEVER opens the database (`doctor --posture` is contracted that
    // way in `cli::doctor::run_posture` and in
    // `docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md`). Whether
    // pgvector is INSTALLED is a property of the SERVER, not of any env
    // var, DSN parameter or build feature — so a DB-free row could only
    // ever render one of two things:
    //   (a) an unconditional PASS on every postgres node, which is exactly
    //       the VACUOUS-PASS defect #2923 removed from the `asi-hard
    //       pinned knobs` row ("a row that cannot fail is not a control"), or
    //   (b) a PASS derived from a NEW operator-attestation env var, which
    //       #3264 explicitly rules out ("do not add a new env var"; the
    //       ENV_VAR_CENSUS gate is the mechanical half of that rule).
    // Adding a compensating attestation the way check #15 does was also
    // rejected: #15 compensates for a control that is UNSATISFIABLE on
    // postgres (sqlcipher cannot encrypt a pg volume), whereas pgvector is
    // already MACHINE-ENFORCED — the bootstrap in `store::postgres::connect`
    // fail-closes on a missing/uncreatable `vector` extension with a
    // classified `BackendUnavailable` (#3264 item 1), so a running
    // postgres-backed daemon is itself proof the pin holds, and the
    // operator-facing live probe is `ai-memory doctor` ("Postgres
    // extensions", CRITICAL) and `ai-memory schema-init --json`
    // (`pgvector_available` / `pgvector_installed` / `role_is_superuser` /
    // `age_catalog_usage`). ENTERPRISE_FEDERATION_CHECK_COUNT is therefore
    // unchanged.

    CoreEvaluation {
        rows_1_to_9,
        rows_11_to_15,
        resolved_store_url,
        backend_is_postgres,
    }
}
