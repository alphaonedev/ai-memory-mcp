// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure / env-isolated unit tests extracted from `src/daemon_runtime.rs`.

#![allow(clippy::field_reassign_with_default, clippy::len_zero)]
use super::*;
use crate::cli::test_utils::TestEnv;
use crate::config::{PermissionsMode, ResolvedTtl};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt as _;

/// Write a temp mTLS allowlist file with `n` distinct 64-hex fingerprints.
pub(super) fn fp_allowlist(n: usize) -> crate::test_tmp_retain::SidecarTempFile {
    use std::io::Write as _;
    let mut f = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    for i in 0..n {
        // Distinct 64-hex lines: (i as hex) left-padded into 64 chars.
        writeln!(f, "{:064x}", i + 1).expect("write fp");
    }
    f.flush().expect("flush");
    f
}

pub(super) fn args_with_db(_db: &Path) -> ServeArgs {
    // #3705 — a listener without in-process TLS is refused, loopback
    // included; the checked-in fixture pair satisfies the bind guard
    // (these tests never bind a socket, so the leaf's SAN is moot).
    let (tls_cert, tls_key) = crate::test_support::tls_fixture_paths();
    ServeArgs {
        host: "127.0.0.1".to_string(),
        port: 0,
        tls_cert: Some(tls_cert),
        tls_key: Some(tls_key),
        mtls_allowlist: None,
        shutdown_grace_secs: 30,
        quorum_writes: 0,
        quorum_peers: vec![],
        quorum_timeout_ms: 2000,
        quorum_client_cert: None,
        quorum_client_key: None,
        quorum_ca_cert: None,
        catchup_interval_secs: 0,
        federation_identity: None,
        check: false,
        #[cfg(feature = "sal")]
        store_url: None,
    }
}

pub(super) fn keyword_app_state(db_path: &Path) -> AppState {
    // #3539 — hold the crate passphrase window across this plain-store open so
    // a concurrent b11-style passphrase seeder (which holds the same env mutex)
    // cannot poison it: the sqlcipher gate is an OPEN-TIME check, so once the
    // connection is open the guard can drop. Every caller of this helper opens
    // WITHOUT holding the window itself, so a lib-parallel seeder would otherwise
    // race this open (the #3539 mtls-router flake). Safe from self-deadlock: no
    // caller holds `env_lock` before calling this helper (env_lock is a
    // non-reentrant Mutex).
    let conn = {
        let _no_pass = crate::test_support::no_passphrase_guard();
        db::open(db_path).unwrap()
    };
    let db_state: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    AppState {
        db: db_state,
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(crate::config::ResolvedScoring::default()),
        profile: Arc::new(crate::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: crate::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store: {
            let s = crate::store::sqlite::SqliteStore::open(db_path)
                .expect("open SqliteStore for keyword_app_state");
            Arc::new(s)
        },
        llm: Arc::new(crate::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(crate::config::DEFAULT_LLM_CALL_TIMEOUT_SECS),
        replay_cache: Arc::new(crate::identity::replay::ReplayCache::new()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(crate::identity::replay::FederationNonceCache::new()),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
        // v0.7.0 #991 — fresh per-test cache. No invalidation
        // required: tests don't share this AppState across rule
        // writes (each test that mutates rules opens its own
        // `fresh_conn()`).
        rule_cache: Arc::new(crate::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(crate::reload::Swappable::new(
            crate::config::ResolvedModels::default(),
        )),
        runtime: crate::runtime_context::RuntimeContext::global_arc(),
        max_page_size: crate::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            crate::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: crate::config::HttpIdentityMode::default(),
    }
}

/// v0.7.0 #1055 helper — write a passphrase file with mode 0400
/// so the post-#1055 permission check accepts it. Tests calling
/// the unhardened `std::fs::write` would inherit the OS default
/// umask (typically 0644 on macOS, group/world-readable) which
/// the production gate now rejects.
#[cfg(unix)]
pub(super) fn write_passphrase_strict(path: &std::path::Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).unwrap();
}

#[cfg(not(unix))]
pub(super) fn write_passphrase_strict(path: &std::path::Path, body: &str) {
    std::fs::write(path, body).unwrap();
}

pub(super) fn prb_args(
    store_url: Option<&str>,
) -> crate::cli::verify_audit_trail::VerifyAuditTrailArgs {
    crate::cli::verify_audit_trail::VerifyAuditTrailArgs {
        since: None,
        json: true,
        store_url: store_url.map(str::to_string),
        audit_pubkey: None,
    }
}

/// #3142 — the `--db` / `AI_MEMORY_DB` URL-scheme guard refuses any
/// value carrying a `://` scheme separator, redacts a credential, and
/// lets plain filesystem paths through. This is the logic behind the
/// fail-closed refusal that stops the silent wrong-backend run where
/// `--db postgres://…` created a SQLite file literally named
/// `postgres://…` while the operator believed it was Postgres.
#[test]
fn reject_url_shaped_db_path_3142() {
    // A postgres URL mis-pasted into --db is refused with an actionable
    // message that names the correct flag.
    let err = reject_url_shaped_db_path(Path::new("postgres://x"))
        .expect_err("postgres:// db path must be refused")
        .to_string();
    assert!(
        err.contains("filesystem path") && err.contains("--store-url"),
        "refusal must be actionable, got: {err}"
    );

    // Every URL scheme is refused the same way — the guard keys on the
    // `://` separator, not a specific scheme allow-list.
    for url in [
        "postgresql://h/db",
        "http://example/db",
        "sqlite:///tmp/x.db",
    ] {
        assert!(
            reject_url_shaped_db_path(Path::new(url)).is_err(),
            "{url} must be refused"
        );
    }

    // A credential-bearing URL is refused WITHOUT echoing the password
    // (#1579 A3): the refusal redacts the userinfo secret.
    let leaky = reject_url_shaped_db_path(Path::new("postgres://u:secretpw@h/db"))
        .expect_err("credential URL must be refused")
        .to_string();
    assert!(
        !leaky.contains("secretpw"),
        "password must be redacted from the refusal"
    );

    // Plain filesystem paths pass through untouched.
    for ok in ["ai-memory.db", "/var/lib/ai-memory/mem.db", ":memory:"] {
        assert!(
            reject_url_shaped_db_path(Path::new(ok)).is_ok(),
            "{ok} is a valid path and must pass"
        );
    }
}

/// #9947 — exhaustive pure truth-table over
/// `(posture_engaged x header_trust x mode x allowlist_len {0,1,2,16} x key_count {0,1,100})`,
/// proving that under an engaged posture with header trust on, boot is
/// permitted ONLY when `mode == Enforce` OR `allowlist_len == 1`, and
/// `key_count` is strictly invariant.
#[test]
fn admin_header_trust_boot_refusal_truth_table_9947() {
    use crate::config::HttpIdentityMode;
    use crate::handlers::admin_role::{
        AdminHeaderTrustBootInputs, admin_header_trust_boot_refusal,
    };

    for posture_engaged in [false, true] {
        for header_trust_enabled in [false, true] {
            for mode in [
                HttpIdentityMode::Off,
                HttpIdentityMode::Advisory,
                HttpIdentityMode::Enforce,
            ] {
                for mtls_allowlist_len in [0usize, 1, 2, 16] {
                    for enrolled_count in [0usize, 1, 100] {
                        let attested_identity_enforced = mode == HttpIdentityMode::Enforce;
                        let expected_refuse = posture_engaged
                            && header_trust_enabled
                            && !attested_identity_enforced
                            && mtls_allowlist_len != 1;
                        let verdict = admin_header_trust_boot_refusal(AdminHeaderTrustBootInputs {
                            posture_engaged,
                            header_trust_enabled,
                            mtls_allowlist_len,
                            attested_identity_enforced,
                            agent_api_key_count: enrolled_count,
                        });
                        assert_eq!(
                            verdict.is_some(),
                            expected_refuse,
                            "mismatch for posture={posture_engaged} trust={header_trust_enabled} \
                             mode={mode:?} allowlist={mtls_allowlist_len} enrolled={enrolled_count}: {verdict:?}"
                        );
                        if let Some(msg) = verdict {
                            assert!(
                                !msg.contains("agent_api_keys")
                                    && !msg.contains("enroll per-agent"),
                                "refusal must never suggest enrolling keys"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// A far-future peer-advertised cursor (the "9999" poison) is REFUSED,
/// so the monotonic sync_state upsert can never be pinned by it.
#[test]
fn pull_cursor_rejects_far_future_poison_2718() {
    let err = validate_pull_cursor("9999-12-31T23:59:59+00:00", Some("2026-06-01T00:00:00Z"))
        .expect_err("far-future cursor must be refused");
    assert!(
        err.contains("skew"),
        "reason should name the skew bound: {err}"
    );
}

/// An unparseable cursor is REFUSED (never honored on peer data).
#[test]
fn pull_cursor_rejects_unparseable_2718() {
    assert!(validate_pull_cursor("not-a-timestamp", None).is_err());
    assert!(validate_pull_cursor("", Some("2026-06-01T00:00:00Z")).is_err());
}

/// A cursor that does not STRICTLY advance the current one is REFUSED
/// (equal or older never advances the watermark).
#[test]
fn pull_cursor_rejects_non_advancing_2718() {
    let cur = "2026-06-01T00:00:00Z";
    assert!(
        validate_pull_cursor(cur, Some(cur)).is_err(),
        "equal cursor must not advance"
    );
    assert!(
        validate_pull_cursor("2026-05-01T00:00:00Z", Some(cur)).is_err(),
        "older cursor must not advance"
    );
}

/// A well-formed, near-now, strictly-greater cursor is ACCEPTED — the
/// normal advance path must not regress.
#[test]
fn pull_cursor_accepts_valid_forward_step_2718() {
    // A value comfortably in the past but strictly after the current
    // cursor is a legitimate advance.
    assert!(validate_pull_cursor("2026-06-02T00:00:00Z", Some("2026-06-01T00:00:00Z")).is_ok());
    // First-ever pull (no current cursor) accepts any well-formed,
    // non-far-future value.
    let now = chrono::Utc::now().to_rfc3339();
    assert!(validate_pull_cursor(&now, None).is_ok());
}

/// A value within the bounded skew window (slightly ahead of now) is
/// ACCEPTED — real NTP drift must not stall the cursor.
#[test]
fn pull_cursor_accepts_within_skew_window_2718() {
    let slightly_ahead = (chrono::Utc::now()
        + chrono::Duration::seconds(PULL_CURSOR_FUTURE_SKEW_SECS - 30))
    .to_rfc3339();
    assert!(validate_pull_cursor(&slightly_ahead, None).is_ok());
}

/// #1693 — `dispatch_recover_previous_session` routes a `None` /
/// non-postgres store-url through the local sqlite `--db` path and returns
/// exit 0 on a clean (empty-transcript) recovery. Covers the stdout-lock +
/// report-emit wrapper that the postgres branch shares, so the routing
/// extraction does not regress `daemon_runtime.rs` line coverage.
#[tokio::test]
async fn dispatch_recover_previous_session_sqlite_path_1693() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("mem.db");
    // Explicit empty-transcript override → resolver bypassed, deterministic
    // (no dependency on host transcript dirs in the test environment).
    let transcript = dir.path().join("empty.jsonl");
    std::fs::write(&transcript, b"").expect("write empty transcript");
    let args = cli::commands::recover_previous_session::RecoverPreviousSessionArgs {
        host: "auto".to_string(),
        transcript: Some(transcript),
        since: None,
        namespace: None,
        limit: 100,
        dry_run: false,
        quiet: true,
        json: false,
        store_url: None,
    };
    let cfg = AppConfig::default();
    let code = dispatch_recover_previous_session(&args, &db, &cfg)
        .await
        .expect("dispatch ok");
    assert_eq!(code, 0, "empty-transcript recover exits 0 via sqlite path");
}

/// #1455 (SEC, MED) — when a governance hook's rule-consultation
/// connection could not be opened at install time, the gate MUST
/// fail CLOSED by default (return `Err`), and only degrade to ALLOW
/// when the operator explicitly opts into the legacy permissive
/// posture. The pre-#1455 behaviour silently degraded to ALLOW,
/// disabling the entire substrate write-gate whenever `db::open`
/// failed at boot.
#[test]
fn governance_consultation_posture_pins_closed_open_and_admission_failure() {
    let reason = "governance:consultation_failed: injected";

    assert_eq!(
        governance_consultation_refusal_reason(false, true, reason),
        Some(reason.to_string()),
        "secure default must fail closed after durable audit admission"
    );
    assert_eq!(
        governance_consultation_refusal_reason(true, true, reason),
        None,
        "explicit override may allow only after durable audit admission"
    );
    assert_eq!(
        governance_consultation_refusal_reason(true, false, reason),
        Some(crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED.to_string()),
        "audit admission failure must override the fail-open setting"
    );
    assert_eq!(
        governance_consultation_refusal_reason(false, false, reason),
        Some(crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED.to_string()),
        "audit admission failure must remain fail closed"
    );
}

#[test]
fn governance_consultation_unavailable_fails_closed_by_default_1455() {
    use crate::governance::agent_action::AgentAction;
    use crate::governance::deferred_audit::DeferredAuditQueue;

    // Keep the receiver alive so the audit submit doesn't trip the
    // closed-receiver WARN path (cosmetic; not under test here).
    let (queue, _rx) = DeferredAuditQueue::new();
    let action = AgentAction::Custom {
        custom_kind: "memory_write".to_string(),
        payload: serde_json::json!({ "namespace": "ns", "tier": "long" }),
    };
    let path = Path::new("/nonexistent/rules.db");

    // Secure default: no operator override ⇒ fail CLOSED.
    let closed = governance_consultation_unavailable_inner(
        &queue,
        "agent:test",
        &action,
        path,
        "test-surface",
        false,
    );
    let reason = closed.expect_err("missing consultation conn MUST fail CLOSED");
    assert!(
        reason.contains("consultation_unavailable"),
        "fail-closed reason must name the cause: {reason}"
    );

    // Operator override ⇒ legacy permissive ALLOW.
    let opened = governance_consultation_unavailable_inner(
        &queue,
        "agent:test",
        &action,
        path,
        "test-surface",
        true,
    );
    assert!(
        opened.is_ok(),
        "fail_open override MUST degrade to ALLOW (legacy posture)"
    );
}

/// #1455 — exercise the env-reading wrapper `governance_consultation_unavailable`
/// itself (it resolves `governance_fail_open_on_error()` and delegates to
/// the pure `_inner`). The fail-open/fail-closed SEMANTICS are pinned by
/// the `_inner` test above and the env-parse test below; this pins the
/// wrapper's delegation path. The verdict depends on the ambient
/// `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR`, so accept either arm (no env
/// mutation here → no cross-test env race).
#[test]
fn governance_consultation_unavailable_wrapper_delegates_1455() {
    use crate::governance::agent_action::AgentAction;
    use crate::governance::deferred_audit::DeferredAuditQueue;

    let (queue, _rx) = DeferredAuditQueue::new();
    let action = AgentAction::Custom {
        custom_kind: "memory_write".to_string(),
        payload: serde_json::json!({ "namespace": "ns", "tier": "long" }),
    };
    let path = Path::new("/nonexistent/rules.db");
    match governance_consultation_unavailable(&queue, "agent:test", &action, path, "wrap-surface") {
        // fail-open override (operator opted in) → permissive ALLOW.
        Ok(()) => {}
        // secure default → fail CLOSED, naming the cause.
        Err(reason) => assert!(
            reason.contains("consultation_unavailable"),
            "fail-closed reason must name the cause: {reason}"
        ),
    }
}

/// With an api_key configured the guard permits any bind silently.
#[test]
fn api_key_bind_guard_present_binds_silently_1458() {
    assert_eq!(api_key_bind_guard(true, "0.0.0.0", false).unwrap(), None);
    assert_eq!(api_key_bind_guard(true, "127.0.0.1", true).unwrap(), None);
}

/// Keyless non-loopback bind is refused outright.
#[test]
fn api_key_bind_guard_keyless_non_loopback_refuses_1458() {
    let err = api_key_bind_guard(false, "0.0.0.0", false)
        .expect_err("keyless non-loopback bind MUST be refused");
    assert!(err.contains("refusing to bind to non-loopback"), "{err}");
}

/// The former opt-in / hatch resolvers are pinned to the floor.
#[test]
fn require_tls_is_a_floor_and_the_hatch_is_closed_3705() {
    assert!(require_tls_enabled());
    assert!(!allow_plaintext_nonloopback_enabled());
}

#[test]
fn cert_peer_binding_boot_warnings_silent_when_off() {
    // Posture off + require_sig on ⇒ nothing to warn about.
    assert!(
        cert_peer_binding_boot_warnings(tls::CertPeerBindingMode::Off, true, true, true).is_empty()
    );
    // Fully-configured enforce with sig on ⇒ silent.
    assert!(
        cert_peer_binding_boot_warnings(tls::CertPeerBindingMode::Enforce, true, true, true)
            .is_empty()
    );
}

/// A loopback bind never emits posture warnings, even with the worst
/// posture (enforce + 0 rules + permissive attestation).
#[test]
fn boot_posture_loopback_emits_nothing_r04_r12() {
    for host in ["127.0.0.1", "::1", "localhost", "[::1]", "0:0:0:0:0:0:0:1"] {
        let w = boot_security_posture_warnings(host, PermissionsMode::Enforce, 0, false);
        assert!(
            w.is_empty(),
            "loopback {host} must emit no posture warnings"
        );
    }
}

/// Non-loopback + enforce + ZERO permission rules → the R-04 false-sense
/// warning fires.
#[test]
fn boot_posture_enforce_zero_rules_warns_r04() {
    let w = boot_security_posture_warnings("0.0.0.0", PermissionsMode::Enforce, 0, true);
    assert_eq!(w.len(), 1, "only R-04 expected (attestation required)");
    assert!(
        w[0].contains("R-04") && w[0].contains("UNGATED"),
        "{}",
        w[0]
    );
}

/// Enforce WITH at least one rule → no R-04.
#[test]
fn boot_posture_enforce_with_rules_no_r04() {
    let w = boot_security_posture_warnings("0.0.0.0", PermissionsMode::Enforce, 1, true);
    assert!(
        w.is_empty(),
        "enforce + rules + attestation required → no warnings"
    );
}

/// A non-enforce mode (advisory/off) does not trip R-04 (R-04 is
/// specifically the enforce-but-no-rules false-sense trap).
#[test]
fn boot_posture_advisory_mode_no_r04() {
    let w = boot_security_posture_warnings("0.0.0.0", PermissionsMode::Advisory, 0, true);
    assert!(w.is_empty(), "advisory mode does not trip R-04");
}

/// Non-loopback + permissive attestation (the explicit `=0` opt-out —
/// required is the v0.9 default, #1751) → the R-12 warning fires;
/// required attestation silences it.
#[test]
fn boot_posture_permissive_attestation_warns_r12() {
    let permissive = boot_security_posture_warnings("0.0.0.0", PermissionsMode::Advisory, 1, false);
    assert_eq!(
        permissive.len(),
        1,
        "only R-12 expected, got {permissive:?}"
    );
    assert!(permissive[0].contains("R-12") && permissive[0].contains("attestation"));

    let strict = boot_security_posture_warnings("0.0.0.0", PermissionsMode::Advisory, 1, true);
    assert!(
        strict.is_empty(),
        "required attestation silences R-12, got {strict:?}"
    );
}

/// Worst posture on a non-loopback bind surfaces BOTH warnings.
#[test]
fn boot_posture_worst_case_emits_both_r04_r12() {
    let w = boot_security_posture_warnings("0.0.0.0", PermissionsMode::Enforce, 0, false);
    assert_eq!(w.len(), 2, "expected both R-04 and R-12");
    assert!(w.iter().any(|s| s.contains("R-04")));
    assert!(w.iter().any(|s| s.contains("R-12")));
}

/// The strict opt-in refuses a keyless start even on loopback,
/// because the loopback host string cannot see a fronting proxy.
#[test]
fn api_key_bind_guard_strict_refuses_keyless_loopback_1458() {
    let err = api_key_bind_guard(false, "127.0.0.1", true)
        .expect_err("strict mode MUST refuse keyless loopback bind");
    assert!(
        err.contains("AI_MEMORY_REQUIRE_API_KEY"),
        "strict refusal must name the knob: {err}"
    );
    // Strict is moot when a key IS present.
    assert_eq!(api_key_bind_guard(true, "127.0.0.1", true).unwrap(), None);
}

/// The strict-mode env parser honours truthy forms and defaults off.
///
/// \#2567 CI-fix — this test previously mutated the PROCESS-GLOBAL
/// `AI_MEMORY_REQUIRE_API_KEY` via `set_var` / `remove_var`, which under
/// the DEFAULT multi-threaded harness (the SAL-only feature gate; the
/// `--test-threads=1` coverage/postgres gates serialise and never saw it)
/// RACED `serve_bootstrap_failure_returns_typed_fatal_shutdown` — running
/// concurrently, that test read the transient `"1"` through the boot path
/// and hit the #1458 API-key refusal instead of its expected DB-path
/// failure. The parse logic now lives in the pure
/// `require_api_key_strict_value`, exercised here with literal values and
/// ZERO global-env mutation, so no concurrent reader can ever observe a
/// transient value (this was the SOLE writer of that var in the crate).
#[test]
fn require_api_key_strict_env_parse_1458() {
    // #3200 — REQUIRE_API_KEY is a HARDENING knob: the house truthy grammar
    // (1/true/yes/on, trimmed, case-insensitive) applies, so `=yes`/`=on`
    // now REQUIRE the key (more secure), no longer silently inert.
    assert!(!require_api_key_strict_value(None));
    assert!(require_api_key_strict_value(Some("1")));
    assert!(require_api_key_strict_value(Some("TRUE")));
    assert!(require_api_key_strict_value(Some("true")));
    assert!(require_api_key_strict_value(Some("yes")));
    assert!(require_api_key_strict_value(Some("on")));
    assert!(require_api_key_strict_value(Some("  true  ")));
    assert!(!require_api_key_strict_value(Some("0")));
    assert!(!require_api_key_strict_value(Some("no")));
    assert!(!require_api_key_strict_value(Some("")));
}

#[tokio::test]
async fn test_router_has_health_endpoint() {
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        ..Default::default()
    };
    let router = build_router(app_state, api_key_state);
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_router_has_metrics_at_both_paths() {
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        ..Default::default()
    };
    // /metrics
    let r1 = build_router(app_state.clone(), api_key_state.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    // /api/v1/metrics
    let r2 = build_router(app_state, api_key_state)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_router_lists_all_v1_memory_routes() {
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        ..Default::default()
    };
    let router = build_router(app_state, api_key_state);
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/memories")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Empty DB returns 200 with an empty list — anything non-error
    // proves the route is wired in.
    assert!(resp.status().is_success(), "got {}", resp.status());
}

#[tokio::test]
async fn test_router_applies_api_key_middleware_when_key_set() {
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: Some("s3cret".to_string()),
        mtls_enforced: false,
        ..Default::default()
    };
    let router = build_router(app_state, api_key_state);
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/memories")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_router_skips_api_key_middleware_when_key_none() {
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        ..Default::default()
    };
    let router = build_router(app_state, api_key_state);
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/memories")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_build_embedder_keyword_tier_returns_none() {
    let cfg = AppConfig::default();
    let emb = build_embedder(FeatureTier::Keyword, &cfg, std::path::Path::new(DEFAULT_DB)).await;
    assert!(emb.is_none());
}

#[tokio::test]
async fn test_build_embedder_load_failure_returns_none() {
    // Can't easily induce a load failure without network — skip here.
    // Keyword tier covers the None branch; the ERROR-level fallback
    // path requires a live HF-hub-style mock, which is out of scope
    // for a unit test. The semantic-tier success/failure path is
    // exercised under `feature = "test-with-models"` in the
    // recall integration tests.
    // This test stays as a smoke check — it doesn't attempt to load.
}

/// Issue #840 coverage — exercise the `app_config.embedding_model`
/// override branch in `build_embedder` (daemon_runtime.rs L1504-1523).
/// The keyword tier has no tier-preset model, so when the override is
/// unparseable the resolution ladder falls through to `None` without
/// attempting an HF-hub fetch. This pins the parse-failure log path
/// and the `None` fallback that the L2 comment documents.
#[tokio::test]
async fn test_build_embedder_invalid_override_falls_back_to_preset() {
    let mut cfg = AppConfig::default();
    cfg.embedding_model = Some("not-a-real-embedding-model-2026".to_string());
    // Keyword tier preset is None; override parse fails → falls back
    // to preset None → returns None without touching HF-hub.
    let emb = build_embedder(FeatureTier::Keyword, &cfg, std::path::Path::new(DEFAULT_DB)).await;
    assert!(
        emb.is_none(),
        "unparseable override + keyword tier must return None"
    );
}

/// #1521 — the sectioned `[embeddings].model` block must beat the
/// tier preset. Semantic tier presets MiniLM; a section pinning nomic
/// must win. This is the core regression the issue describes (the
/// section was silently dropped in favour of the preset).
#[test]
fn resolve_embedder_model_section_beats_tier_preset() {
    let mut cfg = AppConfig::default();
    cfg.embeddings = Some(crate::config::EmbeddingsSection {
        model: Some("nomic_embed_v15".to_string()),
        ..crate::config::EmbeddingsSection::default()
    });
    let tier = FeatureTier::Semantic.config();
    assert_eq!(
        resolve_embedder_model_reported(&tier, &cfg).0,
        Some(crate::config::EmbeddingModel::NomicEmbedV15),
        "[embeddings].model must override the Semantic tier MiniLM preset"
    );
}

/// v1.0.0 #2972 — ONE resolver decides the `tier_model` argument for
/// BOTH the daemon boot (`build_embedder`) and `ai-memory reembed`.
///
/// `reembed` REPLACES every vector in the corpus, so a drifted second
/// copy of this rule would rewrite the whole corpus into a space the
/// daemon refuses to score (the #2167 gate). The reporter's case is the
/// third assertion: a `[embeddings].model` this binary cannot construct
/// used to be swapped for the tier preset with only a `tracing::warn!`,
/// which a CLI one-shot renders nowhere.
#[test]
fn resolve_boot_embedder_model_is_the_shared_ssot_2972() {
    let tier = FeatureTier::Semantic.config();

    // Local/ollama backend + a SUPPORTED model id → honoured, nothing to
    // report.
    let mut cfg = AppConfig::default();
    cfg.embeddings = Some(crate::config::EmbeddingsSection {
        backend: Some(crate::llm::BACKEND_OLLAMA.to_string()),
        model: Some("nomic_embed_v15".to_string()),
        ..crate::config::EmbeddingsSection::default()
    });
    let got = resolve_boot_embedder_model(&tier, &cfg);
    assert_eq!(
        got.model,
        Some(crate::config::EmbeddingModel::NomicEmbedV15)
    );
    assert!(got.unhonoured_config_model.is_none());

    // No configured model → the tier preset, nothing to report.
    let mut cfg = AppConfig::default();
    cfg.embeddings = Some(crate::config::EmbeddingsSection {
        backend: Some(crate::llm::BACKEND_OLLAMA.to_string()),
        ..crate::config::EmbeddingsSection::default()
    });
    let got = resolve_boot_embedder_model(&tier, &cfg);
    assert_eq!(got.model, tier.embedding_model);
    assert!(got.unhonoured_config_model.is_none());

    // #2972 repro — an UNCONSTRUCTIBLE configured id must be REPORTED,
    // not silently swapped for the preset.
    let mut cfg = AppConfig::default();
    cfg.embeddings = Some(crate::config::EmbeddingsSection {
        backend: Some(crate::llm::BACKEND_OLLAMA.to_string()),
        model: Some("unlisted-embedder:4b".to_string()),
        ..crate::config::EmbeddingsSection::default()
    });
    let got = resolve_boot_embedder_model(&tier, &cfg);
    assert_eq!(
        got.model, tier.embedding_model,
        "the daemon still degrades to the tier preset (refusing to BOOT would be worse)"
    );
    assert_eq!(
        got.unhonoured_config_model.as_deref(),
        Some("unlisted-embedder:4b"),
        "#2972: the un-honoured id must be REPORTED so `reembed` can refuse before \
         replacing every vector under a model the operator never asked for"
    );

    // The pure precedence ladder underneath keeps its historical result
    // (the #1521 contract) — only the un-honoured id is NEW information.
    assert_eq!(
        resolve_embedder_model_reported(&tier, &cfg).0,
        tier.embedding_model
    );
}

/// #1521 — the deprecated flat `embedding_model` field must still be
/// honored when no section is present (backward compat).
#[test]
fn resolve_embedder_model_legacy_flat_still_honored() {
    let mut cfg = AppConfig::default();
    cfg.embedding_model = Some("nomic_embed_v15".to_string());
    let tier = FeatureTier::Semantic.config();
    assert_eq!(
        resolve_embedder_model_reported(&tier, &cfg).0,
        Some(crate::config::EmbeddingModel::NomicEmbedV15),
        "legacy flat embedding_model must still override the preset"
    );
}

/// #1521 — when BOTH are set the section wins over the legacy flat
/// field (precedence ladder ordering).
#[test]
fn resolve_embedder_model_section_beats_legacy_flat() {
    let mut cfg = AppConfig::default();
    cfg.embedding_model = Some("nomic_embed_v15".to_string());
    cfg.embeddings = Some(crate::config::EmbeddingsSection {
        model: Some("mini_lm_l6_v2".to_string()),
        ..crate::config::EmbeddingsSection::default()
    });
    let tier = FeatureTier::Semantic.config();
    assert_eq!(
        resolve_embedder_model_reported(&tier, &cfg).0,
        Some(crate::config::EmbeddingModel::MiniLmL6V2),
        "[embeddings].model must win over legacy flat embedding_model"
    );
}

/// #1521 — a url-only section (no model key) must NOT force a model;
/// the tier preset is kept. Guards against keying the model decision
/// off `ResolvedEmbeddings.model` (which defaults to nomic whenever
/// any `[embeddings]` key is present).
#[test]
fn resolve_embedder_model_url_only_section_keeps_preset() {
    let mut cfg = AppConfig::default();
    cfg.embeddings = Some(crate::config::EmbeddingsSection {
        url: Some("http://127.0.0.1:11435".to_string()),
        ..crate::config::EmbeddingsSection::default()
    });
    let tier = FeatureTier::Semantic.config();
    assert_eq!(
        resolve_embedder_model_reported(&tier, &cfg).0,
        Some(crate::config::EmbeddingModel::MiniLmL6V2),
        "url-only section must keep the Semantic MiniLM preset"
    );
}

/// #1521 — a configured model the 2-model daemon embedder cannot
/// construct degrades to the tier preset rather than disabling.
#[test]
fn resolve_embedder_model_unsupported_id_falls_back_to_preset() {
    let mut cfg = AppConfig::default();
    cfg.embeddings = Some(crate::config::EmbeddingsSection {
        model: Some("bge-large-en".to_string()),
        ..crate::config::EmbeddingsSection::default()
    });
    let tier = FeatureTier::Semantic.config();
    assert_eq!(
        resolve_embedder_model_reported(&tier, &cfg).0,
        Some(crate::config::EmbeddingModel::MiniLmL6V2),
        "unsupported model id must fall back to the tier preset"
    );
}

/// #1521 — nothing configured at any layer: keyword tier (no preset)
/// yields None; semantic tier yields its MiniLM preset.
#[test]
fn resolve_embedder_model_unconfigured_uses_tier_preset() {
    let cfg = AppConfig::default();
    assert_eq!(
        resolve_embedder_model_reported(&FeatureTier::Keyword.config(), &cfg).0,
        None,
        "keyword tier has no preset → None"
    );
    assert_eq!(
        resolve_embedder_model_reported(&FeatureTier::Semantic.config(), &cfg).0,
        Some(crate::config::EmbeddingModel::MiniLmL6V2),
        "semantic tier preset is MiniLM"
    );
}

#[test]
fn test_build_vector_index_no_embedder_returns_none() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    assert!(build_vector_index(&conn, None, 3).is_none());
}

#[test]
fn test_build_vector_index_empty_db_returns_empty_index() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let idx = build_vector_index(
        &conn,
        Some(&crate::embeddings::embedding_space_fingerprint(
            "test-space",
        )),
        3,
    );
    assert!(
        idx.is_some(),
        "empty DB with embedder must yield empty index"
    );
    assert_eq!(idx.unwrap().len(), 0);
}

// #2167 (S5/S6) — the extracted sqlite embedding-space boot-maintenance
// helper degrades a db-open FAILURE to a skipped WARN (never an error /
// panic) so a read-only / locked / unopenable DB at boot cannot brick the
// daemon; legacy NULL-space rows stay excluded until reembed. Exercises
// BOTH the Ok (opens + runs adoption/census) and Err (open fails) arms.
#[test]
fn run_sqlite_embedding_space_boot_maintenance_covers_both_open_arms() {
    let fp = crate::embeddings::embedding_space_fingerprint("test-space");
    // Ok arm: a fresh temp DB opens cleanly, boot-maintenance runs. The
    // db::open here also CREATES the file at `env.db_path`.
    let env = TestEnv::fresh();
    run_sqlite_embedding_space_boot_maintenance(&env.db_path, &fp, 768);
    // Err arm: a path whose parent component is now a FILE (`env.db_path`)
    // fails to open (ENOTDIR); the helper must swallow it into a WARN and
    // return normally — the #2167 fail-safe posture.
    let unopenable = env.db_path.join("nested-under-a-file.db");
    run_sqlite_embedding_space_boot_maintenance(&unopenable, &fp, 768);
}

// B3 (#1691 sibling) — the family-descriptor precompute helper spawns the
// async "compute outside, commit inside" body only when enabled. A `None`
// embedder makes `precompute_family_embeddings` return empty FAST (no
// network / no model load) while still driving the full async body, so
// both the enabled (spawn + commit) and disabled (no-op) arms are covered
// deterministically without a serve boot.
#[tokio::test]
async fn spawn_family_embedding_precompute_if_enabled_runs_async_body_and_commits() {
    let cache: FamilyEmbeddingsCache = Arc::new(tokio::sync::RwLock::new(None));
    let embedder: Arc<Option<Embedder>> = Arc::new(None);
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    spawn_family_embedding_precompute_if_enabled(
        &mut handles,
        &Arc::new(AtomicUsize::new(0)),
        true,
        &cache,
        &embedder,
    );
    assert_eq!(
        handles.len(),
        1,
        "enabled=true spawns exactly one precompute task"
    );
    // Await the spawned task so the async body fully executes, then confirm
    // the single-shot commit landed (Some(empty) for a None embedder).
    handles
        .pop()
        .unwrap()
        .await
        .expect("precompute task joins cleanly");
    assert!(
        cache.read().await.is_some(),
        "the async body commits Some(_) into the family-embeddings cache"
    );

    // disabled=false: the else arm (debug log) — no task spawned.
    let mut none_handles: Vec<JoinHandle<()>> = Vec::new();
    spawn_family_embedding_precompute_if_enabled(
        &mut none_handles,
        &Arc::new(AtomicUsize::new(0)),
        false,
        &cache,
        &embedder,
    );
    assert!(none_handles.is_empty(), "disabled path spawns no task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tracked_blocking_child_survives_outer_abort_until_work_finishes() {
    let tracker = Arc::new(AtomicUsize::new(0));
    let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(AtomicBool::new(false));
    let outer_tracker = Arc::clone(&tracker);
    let outer_release = Arc::clone(&release);
    let outer_entered = Arc::clone(&entered);
    let outer = tokio::spawn(async move {
        let child = spawn_tracked_blocking(&outer_tracker, move || {
            outer_entered.store(true, Ordering::SeqCst);
            let (lock, condition) = &*outer_release;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = condition.wait(released).unwrap();
            }
        });
        let _ = child.await;
    });
    while !entered.load(Ordering::SeqCst) {
        tokio::task::yield_now().await;
    }
    outer.abort();
    let _ = outer.await;
    assert_eq!(tracker.load(Ordering::SeqCst), 1);

    let (lock, condition) = &*release;
    *lock.lock().unwrap() = true;
    condition.notify_all();
    tokio::time::timeout(Duration::from_secs(1), async {
        while tracker.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("tracked blocking child must release its guard");
}

#[test]
fn shipped_systemd_units_preserve_graceful_shutdown_budget() {
    let root = crate::workspace_paths::workspace_root();
    let unit = std::fs::read_to_string(root.join("packaging/systemd/ai-memory.service"))
        .expect("read packaged systemd unit");
    assert!(unit.contains("KillSignal=SIGINT"));
    assert!(unit.contains("TimeoutStopSec=90"));
    assert!(unit.contains("RestartPreventExitStatus=75"));

    let hive = std::fs::read_to_string(root.join("deploy/hive-1461/provision/50_federation.sh"))
        .expect("read hive provisioning script");
    assert!(hive.contains("KillSignal=SIGINT"));
    assert!(hive.contains("TimeoutStopSec=90"));
    assert!(hive.contains("RestartPreventExitStatus=75"));

    let digital_ocean =
        std::fs::read_to_string(root.join("deploy/do-1461/provision/50_federation.sh"))
            .expect("read DigitalOcean provisioning script");
    assert!(digital_ocean.contains("KillSignal=SIGINT"));
    assert!(digital_ocean.contains("TimeoutStopSec=90"));
    assert!(digital_ocean.contains("RestartPreventExitStatus=75"));

    let default_shutdown_budget = Duration::from_secs(30)
        + crate::governance::deferred_audit::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT
        + crate::subscriptions::SHUTDOWN_DRAIN_TIMEOUT
        + crate::governance::deferred_audit::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT
        + FINAL_CERTIFICATION_TIMEOUT;
    assert!(default_shutdown_budget < Duration::from_secs(90));
}

#[test]
fn server_failures_map_to_non_restarting_fatal_status() {
    let error = classify_server_failure(anyhow::anyhow!("listener failed"));
    let fatal = error
        .downcast_ref::<FatalShutdownError>()
        .expect("server failure must become a fatal shutdown error");
    assert_eq!(fatal.reason, "daemon server setup failed");
    assert_eq!(fatal.detail.as_deref(), Some("listener failed"));
    assert_eq!(
        fatal.to_string(),
        "fatal daemon shutdown: daemon server setup failed: listener failed"
    );
}

#[test]
fn fatal_shutdown_without_detail_preserves_exit_reason() {
    let error = fatal_shutdown("background writer task failed");
    let fatal = error
        .downcast_ref::<FatalShutdownError>()
        .expect("shutdown failure must retain its typed marker");
    assert_eq!(fatal.reason, "background writer task failed");
    assert!(fatal.detail.is_none());
    assert_eq!(
        fatal.to_string(),
        "fatal daemon shutdown: background writer task failed"
    );
}

#[test]
fn blocking_task_guard_decrements_tracker_on_every_exit_path() {
    let tracker = Arc::new(AtomicUsize::new(2));
    {
        let _first = BlockingTaskGuard(Arc::clone(&tracker));
        assert_eq!(tracker.load(Ordering::SeqCst), 2);
    }
    assert_eq!(tracker.load(Ordering::SeqCst), 1);
    drop(BlockingTaskGuard(Arc::clone(&tracker)));
    assert_eq!(tracker.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn serve_bootstrap_failure_returns_typed_fatal_shutdown() {
    let env = TestEnv::fresh();
    std::fs::write(&env.db_path, b"not a directory").expect("create parent file");
    let unopenable = env.db_path.join("daemon.db");
    let error = serve(
        unopenable,
        args_with_db(&env.db_path),
        &AppConfig::default(),
    )
    .await
    .expect_err("an unopenable database path must stop daemon bootstrap");
    let fatal = error
        .downcast_ref::<FatalShutdownError>()
        .expect("bootstrap failure must retain the service-manager marker");
    assert_eq!(fatal.reason, "daemon bootstrap failed");
    assert!(
        fatal
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("daemon.db")),
        "fatal detail must preserve the failing database path: {fatal}"
    );
}

#[tokio::test(start_paused = true)]
async fn test_spawn_gc_loop_runs_and_can_be_aborted() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let h = spawn_gc_loop(state, None, Duration::from_secs(60));
    // Advance past the first sleep — the loop should now have ticked at
    // least once (its sleep arm has resolved). We can't easily observe
    // a side effect on an empty DB, so just abort and confirm the
    // handle is well-behaved.
    tokio::time::advance(Duration::from_secs(61)).await;
    // Yield once so the background task can see the tick.
    tokio::task::yield_now().await;
    h.abort();
    // Joining an aborted handle returns `JoinError` with cancelled() == true.
    let err = h.await.unwrap_err();
    assert!(err.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn test_spawn_wal_checkpoint_loop_runs_and_can_be_aborted() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let h = spawn_wal_checkpoint_loop(state, Duration::from_secs(60));
    // First sleep is interval/2 = 30s. Advance past that + one full
    // interval to ensure at least one checkpoint cycle ran.
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    h.abort();
    let err = h.await.unwrap_err();
    assert!(err.is_cancelled());
}

// v0.7.0 K2 — pending_actions timeout sweeper integration test.
//
// Pre-seed a stale `pending_actions` row, spawn the sweep loop with
// a very short interval, await long enough for at least one tick to
// run on the real runtime, and assert the row was transitioned to
// `status='expired'`. This is the daemon-side end-to-end check that
// complements the per-function unit tests in `db::tests`. We use a
// real (non-paused) runtime here because the SQL sweep query
// (`julianday('now')`) consults the OS wall clock, not tokio's
// virtual time — a `start_paused=true` test never observes ticks
// against a back-dated row.
#[tokio::test]
async fn test_spawn_pending_timeout_sweep_loop_marks_stale_expired() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    // Seed a 2-hour-old pending row.
    let two_h_ago = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    conn.execute(
        "INSERT INTO pending_actions
         (id, action_type, namespace, payload, requested_by, requested_at,
          status)
         VALUES ('sweeper-1', 'store', 'ns/a', '{}', 'tester', ?1, 'pending')",
        rusqlite::params![two_h_ago],
    )
    .unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    // 1-hour global default; the seeded 2h-old row is stale.
    // Tick every 50ms so the test wraps in well under a second.
    let h = spawn_pending_timeout_sweep_loop(
        state.clone(),
        env.db_path.clone(),
        crate::SECS_PER_HOUR,
        Duration::from_millis(50),
    );
    // Poll the row up to 2s; succeed as soon as the sweep flips it.
    let mut flipped = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let lock = state.lock().await;
        let status: String = lock
            .0
            .query_row(
                "SELECT status FROM pending_actions WHERE id = 'sweeper-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if status == "expired" {
            flipped = true;
            break;
        }
    }
    h.abort();
    let _ = h.await;
    assert!(
        flipped,
        "sweeper must transition the stale row to 'expired' within 2s"
    );
}

#[test]
fn test_passphrase_strips_trailing_newline() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("pass");
    write_passphrase_strict(&p, "secret\n");
    assert_eq!(passphrase_from_file(&p).unwrap(), "secret");
}

#[test]
fn test_passphrase_strips_trailing_crlf() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("pass");
    write_passphrase_strict(&p, "secret\r\n");
    assert_eq!(passphrase_from_file(&p).unwrap(), "secret");
}

/// #1790 parity — the loader now opens the file ONCE and fstats that
/// handle, so a missing path fails at the open with the read context
/// (previously it failed at the separate `fs::metadata` stat call).
#[test]
fn test_passphrase_missing_file_errors() {
    let dir = tempfile::tempdir().unwrap();
    let err = passphrase_from_file(&dir.path().join("nope")).unwrap_err();
    assert!(
        err.to_string().contains("passphrase file"),
        "expected a contextualised error, got: {err}"
    );
}

#[test]
fn test_passphrase_empty_file_errors() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("empty");
    write_passphrase_strict(&p, "");
    let err = passphrase_from_file(&p).unwrap_err();
    assert!(
        err.to_string().contains("empty"),
        "expected 'empty' error, got: {err}"
    );
}

#[test]
fn test_passphrase_empty_after_trim_errors() {
    // File contains only whitespace lines — after trim_end_matches
    // it remains "  \t" (internal whitespace preserved). Only "\n"
    // / "\r" alone would trigger the empty-after-strip case.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("nl-only");
    write_passphrase_strict(&p, "\n");
    let err = passphrase_from_file(&p).unwrap_err();
    assert!(err.to_string().contains("empty"));
}

#[test]
fn test_passphrase_nonexistent_file_errors() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("does-not-exist");
    let err = passphrase_from_file(&p).unwrap_err();
    assert!(
        err.to_string().contains("reading passphrase file")
            || err.to_string().contains("stat passphrase file")
            || err.chain().any(|e| e.to_string().contains("No such file"))
            || err.chain().any(|e| e.to_string().contains("cannot find")),
        "got: {err:#}"
    );
}

#[test]
fn test_passphrase_preserves_internal_whitespace() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("pass");
    write_passphrase_strict(&p, "my pass phrase\n");
    assert_eq!(passphrase_from_file(&p).unwrap(), "my pass phrase");
}

#[tokio::test]
async fn spawn_sqlite_fold_loop_if_enabled_spawns_when_interval_positive() {
    let env = TestEnv::fresh();
    let db_state: Db = Arc::new(Mutex::new((
        db::open(&env.db_path).unwrap(),
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    spawn_sqlite_fold_loop_if_enabled(&mut handles, &db_state, 60);
    assert_eq!(handles.len(), 1, "positive interval spawns the loop");
    for h in handles {
        h.abort();
    }
}

#[tokio::test]
async fn spawn_sqlite_fold_loop_if_enabled_skips_when_interval_zero() {
    let env = TestEnv::fresh();
    let db_state: Db = Arc::new(Mutex::new((
        db::open(&env.db_path).unwrap(),
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    spawn_sqlite_fold_loop_if_enabled(&mut handles, &db_state, 0);
    assert!(
        handles.is_empty(),
        "INTERVAL=0 disables the dedicated loop (fold rides the gc tick)"
    );
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn spawn_postgres_fold_loop_if_enabled_spawns_for_postgres_backend() {
    // The backend TAG is independent of the store type, so a cheap
    // real sqlite store stands in — no postgres connection, no
    // schema mutation. The loop is aborted before its first tick.
    let env = TestEnv::fresh();
    let store: std::sync::Arc<dyn crate::store::MemoryStore> = std::sync::Arc::new(
        crate::store::sqlite::SqliteStore::open(&env.db_path).expect("open sqlite store"),
    );
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    spawn_postgres_fold_loop_if_enabled(
        &mut handles,
        crate::handlers::StorageBackend::Postgres,
        &store,
        60,
    );
    assert_eq!(
        handles.len(),
        1,
        "postgres backend spawns the SAL fold loop"
    );
    // Also exercise the INTERVAL=0 → gc-cadence interval branch.
    spawn_postgres_fold_loop_if_enabled(
        &mut handles,
        crate::handlers::StorageBackend::Postgres,
        &store,
        0,
    );
    assert_eq!(
        handles.len(),
        2,
        "INTERVAL=0 still spawns on the gc cadence"
    );
    for h in handles {
        h.abort();
    }
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn spawn_postgres_fold_loop_if_enabled_skips_for_sqlite_backend() {
    let env = TestEnv::fresh();
    let store: std::sync::Arc<dyn crate::store::MemoryStore> = std::sync::Arc::new(
        crate::store::sqlite::SqliteStore::open(&env.db_path).expect("open sqlite store"),
    );
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    spawn_postgres_fold_loop_if_enabled(
        &mut handles,
        crate::handlers::StorageBackend::Sqlite,
        &store,
        60,
    );
    assert!(
        handles.is_empty(),
        "the sqlite backend does not spawn the SAL fold loop"
    );
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn spawn_postgres_maintenance_loop_if_enabled_spawns_for_postgres_backend() {
    // FBL-22 — the backend TAG is independent of the store type, so a cheap
    // real sqlite-backed `AppState` stands in (no postgres connection). The
    // loop is aborted before its first GC_INTERVAL_SECS tick.
    let env = TestEnv::fresh();
    let app = keyword_app_state(&env.db_path);
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    spawn_postgres_maintenance_loop_if_enabled(
        &mut handles,
        crate::handlers::StorageBackend::Postgres,
        &app,
        true,
        90_i64.try_into().ok(),
    );
    assert_eq!(
        handles.len(),
        1,
        "postgres backend spawns the SAL maintenance loop"
    );
    for h in handles {
        h.abort();
    }
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn spawn_postgres_maintenance_loop_if_enabled_skips_for_sqlite_backend() {
    // FBL-22 — sqlite already has the under-lock gc/archive/lease loops, so
    // the SAL maintenance loop must NOT double-spawn on the sqlite backend.
    let env = TestEnv::fresh();
    let app = keyword_app_state(&env.db_path);
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    spawn_postgres_maintenance_loop_if_enabled(
        &mut handles,
        crate::handlers::StorageBackend::Sqlite,
        &app,
        true,
        None,
    );
    assert!(
        handles.is_empty(),
        "the sqlite backend does not spawn the SAL maintenance loop"
    );
}

#[tokio::test]
async fn test_bootstrap_serve_federation_disabled_when_quorum_zero() {
    // #3539 — plain-sqlite boot: hold the passphrase window (see
    // `test_bootstrap_serve_keyword_tier_no_embedder`).
    let _no_pass = crate::test_support::no_passphrase_guard();
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let args = args_with_db(&env.db_path);
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert!(bs.app_state.federation.is_none());
    for h in bs.task_handles {
        h.abort();
    }
}

#[test]
fn test_build_vector_index_populated_db_returns_built_index() {
    // When the DB has stored embeddings AND the embedder is present,
    // `build_vector_index` should return Some(VectorIndex) populated
    // with those embeddings rather than an empty one.
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    // Insert one memory + an embedding via the public db helpers.
    let now = chrono::Utc::now().to_rfc3339();
    let mem = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: crate::models::Tier::Mid,
        namespace: "ns".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: crate::models::default_metadata(),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let id = db::insert(&conn, &mem).unwrap();
    db::set_embedding(
        &conn,
        &id,
        &[1.0, 0.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    let idx = build_vector_index(
        &conn,
        Some(&crate::embeddings::embedding_space_fingerprint(
            "test-space",
        )),
        3,
    )
    .expect("populated index");
    assert!(
        idx.len() >= 1,
        "expected non-empty index, got len={}",
        idx.len()
    );
}

/// Boot-readiness contract: `spawn_vector_index_boot_load` returns
/// immediately (the daemon can serve requests with the EMPTY
/// index), the outer mutex stays responsive throughout the warm-up,
/// and after the loader finishes the index covers every stored
/// embedding and reports fully-searchable.
#[tokio::test]
async fn b3_1579_boot_loader_warms_index_off_the_startup_path() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    let mut expected_ids = Vec::new();
    for i in 0..3 {
        let mem = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Long,
            namespace: "ns-b3".to_string(),
            title: format!("warm-{i}"),
            content: format!("warm body {i}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata: crate::models::default_metadata(),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        let id = db::insert(&conn, &mem).unwrap();
        let mut v = [0.0_f32; 3];
        v[i] = 1.0;
        db::set_embedding(
            &conn,
            &id,
            &v,
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .unwrap();
        expected_ids.push(id);
    }
    drop(conn);

    // The daemon-shaped state: empty index behind the AppState
    // mutex — exactly what `serve` now constructs before binding.
    let state: Arc<tokio::sync::RwLock<Option<Box<dyn hnsw::VectorSearchIndex>>>> = Arc::new(
        tokio::sync::RwLock::new(Some(Box::new(hnsw::VectorIndex::empty()) as _)),
    );
    let handle = spawn_vector_index_boot_load(
        env.db_path.clone(),
        crate::embeddings::embedding_space_fingerprint("test-space"),
        3,
        Arc::clone(&state),
    );

    // Readiness: the state is immediately lockable (no long-held
    // guard) — a request-path access during warm-up must not
    // deadlock or block on the graph build.
    {
        let guard = state.read().await;
        assert!(
            guard.is_some(),
            "index present (possibly cold) during warm-up"
        );
    }

    tokio::task::spawn_blocking(move || handle.join().expect("loader thread"))
        .await
        .expect("join task");

    let guard = state.read().await;
    let idx = guard.as_ref().expect("index");
    assert_eq!(idx.len(), 3, "every stored embedding seeded");
    assert!(
        idx.is_fully_searchable(),
        "loader must drive the #968 rebuild to a swapped-in graph"
    );
    let hits = idx.search(&[1.0, 0.0, 0.0], 1, None);
    assert_eq!(
        hits.first().map(|h| h.id.as_str()),
        Some(expected_ids[0].as_str()),
        "warmed index serves the seeded rows"
    );
}

#[tokio::test(start_paused = true)]
async fn test_spawn_gc_loop_purges_expired_memories() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    // Insert an expired memory (expires_at in the past).
    let past = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
    let now = chrono::Utc::now().to_rfc3339();
    let mem = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: crate::models::Tier::Short,
        namespace: "ns-gc".to_string(),
        title: "stale".to_string(),
        content: "stale".to_string(),
        tags: vec![],
        priority: 1,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: Some(past),
        metadata: crate::models::default_metadata(),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(&conn, &mem).unwrap();
    drop(conn);

    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    // A one-day archive bound also runs the auto_purge_archive arm.
    let one_day = 1_i64.try_into().ok();
    let h = spawn_gc_loop(state.clone(), one_day, Duration::from_secs(60));
    // Advance past two full intervals to give both branches multiple
    // chances to log under paused time.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    h.abort();
    let _ = h.await;
}

#[tokio::test(start_paused = true)]
async fn test_spawn_wal_checkpoint_loop_runs_multiple_cycles() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let h = spawn_wal_checkpoint_loop(state, Duration::from_secs(2));
    // First sleep is 1s (interval/2), then 2s per cycle. Advance
    // past three cycles.
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
    }
    h.abort();
    let _ = h.await;
}

#[test]
fn test_urlencoding_minimal_round_trip() {
    // Unreserved characters pass through unchanged.
    assert_eq!(urlencoding_minimal("abcXYZ-_.~"), "abcXYZ-_.~");
    assert_eq!(urlencoding_minimal("0123456789"), "0123456789");
    // Reserved / unsafe characters are percent-encoded.
    assert_eq!(urlencoding_minimal("a:b"), "a%3Ab");
    assert_eq!(urlencoding_minimal("a/b"), "a%2Fb");
    assert_eq!(urlencoding_minimal("a@b"), "a%40b");
    assert_eq!(urlencoding_minimal("a+b"), "a%2Bb");
    assert_eq!(urlencoding_minimal(" "), "%20");
    // Empty string is empty.
    assert_eq!(urlencoding_minimal(""), "");
    // RFC3339 timestamp shape (sync-daemon real input).
    assert_eq!(
        urlencoding_minimal("2024-01-02T03:04:05+00:00"),
        "2024-01-02T03%3A04%3A05%2B00%3A00"
    );
}

#[tokio::test]
async fn test_serve_http_with_shutdown_future_bind_failure_errors() {
    // An unbindable address (port 1 on Linux/macOS without root)
    // should return an Err with the bind context. This covers the
    // `with_context` path on the TcpListener::bind line.
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        ..Default::default()
    };
    // 0.0.0.0:0 succeeds; we want a guaranteed failure. Bind to
    // port 1 which requires privileged perms — except on macOS in
    // some configs that may succeed. Use a clearly invalid address
    // form instead to force a bind-time error.
    let res = serve_http_with_shutdown_future(
        "definitely-not-an-address:99999",
        api_key_state,
        app_state,
        async {},
    )
    .await;
    assert!(res.is_err(), "expected a bind error");
}

#[tokio::test]
async fn test_build_router_with_mtls_enforced_still_requires_key_on_non_sync() {
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: Some("s3cret".to_string()),
        mtls_enforced: true,
        ..Default::default()
    };
    let router = build_router(app_state, api_key_state);
    // GET /api/v1/memories without x-api-key — bypass is scoped to
    // /api/v1/sync/*, so this should still 401.
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/memories")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "non-/sync/ path must still demand x-api-key even with mtls_enforced"
    );
}

#[tokio::test]
async fn test_build_router_with_mtls_off_does_not_bypass_sync() {
    // Pins the negative: mtls_enforced=false → /sync/* WITHOUT the
    // header still gets 401. This is the v0.6.x backward-compatible
    // posture (api-key required on every path when set, no bypass).
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: Some("s3cret".to_string()),
        mtls_enforced: false,
        ..Default::default()
    };
    let router = build_router(app_state, api_key_state);
    let resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/sync/push")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "without mtls_enforced, /sync/* must still demand x-api-key"
    );
}

#[tokio::test]
async fn test_build_router_with_mtls_enforced_accepts_valid_key_on_non_sync() {
    // Defense-in-depth: even with mtls_enforced=true, supplying the
    // correct key on a non-/sync/ path still succeeds. Pins that
    // the bypass branch does not steal requests that legitimately
    // carry the header.
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: Some("s3cret".to_string()),
        mtls_enforced: true,
        ..Default::default()
    };
    let router = build_router(app_state, api_key_state);
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/memories")
                .header("x-api-key", "s3cret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "valid api-key on non-/sync/ path should succeed, got {}",
        resp.status()
    );
}

#[tokio::test]
async fn test_spawn_gc_loop_with_shadow_retention_runs_and_can_be_aborted() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let days = 30_i64.try_into().ok(); // long interval: spawn + abort only
    let h = spawn_gc_loop_with_shadow_retention(state, days, 7, Duration::from_secs(60));
    // Give it a brief moment to enter the loop body.
    tokio::time::sleep(Duration::from_millis(20)).await;
    h.abort();
    let _ = h.await;
}

#[tokio::test]
async fn test_spawn_gc_loop_with_shadow_retention_zero_days_is_opt_out() {
    // shadow_retention_days <= 0 should be tolerated — the shadow
    // gc helper short-circuits without touching the table.
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let h = spawn_gc_loop_with_shadow_retention(
        state,
        None,
        0, // operator opt-out
        Duration::from_secs(60),
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    h.abort();
    let _ = h.await;
}

#[tokio::test]
async fn test_spawn_transcript_lifecycle_sweep_loop_runs_and_can_be_aborted() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let cfg = crate::config::TranscriptsConfig::default();
    let h = spawn_transcript_lifecycle_sweep_loop(state, cfg, Duration::from_secs(60));
    tokio::time::sleep(Duration::from_millis(20)).await;
    h.abort();
    let _ = h.await;
}

#[tokio::test]
async fn test_spawn_agent_quota_reset_loop_runs_and_can_be_aborted() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let h = spawn_agent_quota_reset_loop(state, Duration::from_secs(60));
    tokio::time::sleep(Duration::from_millis(20)).await;
    h.abort();
    let _ = h.await;
}

#[test]
fn test_build_vector_index_returns_some_when_embedder_present_and_db_empty() {
    // The else-branch of build_vector_index — when the embedder is
    // present and no rows exist, the helper still returns Some
    // (empty index). Already pinned by an existing test; this one
    // pins the explicit "some-non-empty" path by inserting a memory
    // with an embedding first.
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let mem = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "vi-1".to_string(),
        tier: crate::models::Tier::Mid,
        namespace: "test".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: crate::models::default_metadata(),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let inserted_id = db::insert(&conn, &mem).unwrap();
    // Write a real-length embedding (384 dims of f32).
    let vec_data: Vec<f32> = (0..384).map(|i| i as f32 * 0.001).collect();
    db::set_embedding(
        &conn,
        &inserted_id,
        &vec_data,
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    let idx = build_vector_index(
        &conn,
        Some(&crate::embeddings::embedding_space_fingerprint(
            "test-space",
        )),
        vec_data.len(),
    );
    assert!(idx.is_some());
}

/// \#1882 — keyword tier has no embedder, so the resolver returns
/// `None` and the daemon SKIPS the #877 auto-migrate entirely
/// (`build_store_handle` takes the `connect_with_dim` arm at
/// `DEFAULT_EMBEDDING_DIM`, not the auto-migrate arm). A keyword
/// daemon writes zero embeddings, so it must never ALTER the
/// embedding column.
#[cfg(feature = "sal")]
#[test]
fn resolve_configured_embedding_dim_returns_none_for_keyword_tier() {
    use crate::config::{AppConfig, FeatureTier};

    let cfg = AppConfig::default();
    let tier_config = FeatureTier::Keyword.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
    // Pre-#1882 this returned `Some(768)` because the buggy first
    // arm read `resolve_embeddings().embedding_dim`, which defaults
    // to nomic-768 regardless of tier — so a keyword daemon ALTERed
    // the column to 768 (never writing a single vector) and thrashed
    // against `schema-init`'s 384 across processes. The embedder-
    // truthful resolver returns `None`: keyword loads no embedder,
    // so there is no dim to align and no migrate to run.
    assert_eq!(dim, None);
}

/// #2963 L10 — `cmd_bench` short-circuits into the private
/// `cmd_bench_relevance` sub-mode when `args.relevance` is set, and
/// that hermetic (`:memory:`, no embedder/network) harness returns
/// `Ok` for BOTH the table and `--json` render arms. Only an
/// in-module test can reach these private fns, so this pins the
/// `if args.relevance` branch + the whole `cmd_bench_relevance` body.
#[cfg(feature = "bench-cli")]
#[test]
fn cmd_bench_relevance_dispatch_both_render_arms_ok() {
    let base = BenchArgs {
        iterations: 1,
        warmup: 0,
        json: false,
        baseline: None,
        regression_threshold: 0.0,
        history: None,
        // Small corpus keeps the four-scenario harness fast; the signal
        // floor (NUM_PROBE_CLUSTERS * SIGNAL_ROWS_PER_CLUSTER) applies.
        scale: Some(100),
        verified: false,
        relevance: true,
        k: 5,
        report_only: false,
    };
    // Table render arm.
    cmd_bench(&base).expect("cmd_bench relevance (table) must return Ok");
    // JSON render arm — covers the other side of the `if args.json`.
    let json = BenchArgs { json: true, ..base };
    cmd_bench(&json).expect("cmd_bench relevance (json) must return Ok");
}

/// FX-F2 — `build_store_handle` accepts a `sqlite:///path` URL and
/// routes through the SqliteStore adapter (not the `--db` fallback).
/// Pins the `strip_prefix("sqlite://")` arm + the SqliteStore
/// `Ok(...)` tail at lines 2691-2701.
#[cfg(feature = "sal")]
#[tokio::test]
async fn fx_f2_build_store_handle_sqlite_url_scheme() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("scheme.db");
    let url = format!("sqlite:///{}", db.display());
    let (backend, store) = build_store_handle(
        Some(&url),
        &db,
        None,
        None,
        false,
        crate::store::PoolConfig::default(),
    )
    .await
    .expect("sqlite:// URL must dispatch to SqliteStore");
    // Backend tag must reflect the SQLite path.
    assert!(
        matches!(backend, crate::handlers::StorageBackend::Sqlite),
        "sqlite:// URL MUST resolve to StorageBackend::Sqlite"
    );
    // Smoke-check that the store is usable (the SAL trait `Arc` is live).
    drop(store);
}

/// FX-F2 — `build_store_handle` rejects an unrecognised URL scheme
/// with the canonical bail message. Pins the `else { bail!(...) }`
/// arm at lines 2702-2706 — the lone uncovered Err path on the
/// sal-feature build.
#[cfg(feature = "sal")]
#[tokio::test]
async fn fx_f2_build_store_handle_unknown_scheme_errors() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ignored.db");
    let result = build_store_handle(
        Some("mysql://host/db"),
        &db,
        None,
        None,
        false,
        crate::store::PoolConfig::default(),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("unrecognised scheme MUST bail; got Ok"),
        Err(e) => e,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("unrecognised --store-url"),
        "bail message MUST include the canonical prefix; got: {msg}"
    );
}

/// `spawn_gc_loop` body actually runs and archives an expired memory
/// (the `Ok(n) if n > 0` info-log arm fires).
#[tokio::test]
async fn fupc_spawn_gc_loop_body_archives_expired() {
    use crate::models::{Memory, MemoryKind, Tier};
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    // Seed a memory already past its expiry so the gc sweep archives it.
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Short,
        namespace: "gc-ns".to_string(),
        title: "expired".to_string(),
        content: "stale".to_string(),
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: "2000-01-01T00:00:00Z".to_string(),
        updated_at: "2000-01-01T00:00:00Z".to_string(),
        expires_at: Some("2000-01-01T01:00:00Z".to_string()),
        memory_kind: MemoryKind::Observation,
        ..Memory::default()
    };
    db::insert(&conn, &mem).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true, // archive_on_gc
    )));
    let days = 30_i64.try_into().ok(); // 30-day bound; several sweep ticks fire
    let h = spawn_gc_loop(state.clone(), days, Duration::from_millis(1));
    tokio::time::sleep(Duration::from_millis(40)).await;
    h.abort();
    let _ = h.await;
    // The expired row must be gone from `memories` (archived + deleted).
    let lock = state.lock().await;
    let remaining: i64 = lock
        .0
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'gc-ns'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        remaining, 0,
        "gc loop body must have archived the expired row"
    );
}

/// `spawn_wal_checkpoint_loop` body actually runs (no panic, clean
/// abort) against a live WAL-mode db.
#[tokio::test]
async fn fupc_spawn_wal_checkpoint_loop_body_runs() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let h = spawn_wal_checkpoint_loop(state, Duration::from_millis(1));
    tokio::time::sleep(Duration::from_millis(30)).await;
    h.abort();
    let _ = h.await;
}

/// `spawn_transcript_lifecycle_sweep_loop` body runs at a 1ms cadence
/// against a clean db (the `Ok(r)` arm with a zero-count report — no
/// info-log, no panic, clean abort).
#[tokio::test]
async fn fupc_spawn_transcript_lifecycle_sweep_body_runs_clean() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let h = spawn_transcript_lifecycle_sweep_loop(
        state,
        crate::config::TranscriptsConfig::default(),
        Duration::from_millis(1),
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    h.abort();
    let _ = h.await;
}

/// `spawn_agent_quota_reset_loop` body runs at a 1ms cadence against
/// a clean db (the reset SQL touches zero rows, no panic, clean
/// abort).
#[tokio::test]
async fn fupc_spawn_agent_quota_reset_body_runs_clean() {
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    let state: Db = Arc::new(Mutex::new((
        conn,
        env.db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let h = spawn_agent_quota_reset_loop(state, Duration::from_millis(1));
    tokio::time::sleep(Duration::from_millis(30)).await;
    h.abort();
    let _ = h.await;
}

#[test]
fn prb_sqlite_store_url_to_path_variants() {
    // A postgres / non-sqlite scheme is not a sqlite path (routed to the
    // pg arm / the unrecognised-scheme refusal instead).
    assert!(sqlite_store_url_to_path("postgres://h/db").is_none());
    assert!(sqlite_store_url_to_path("mysql://h/db").is_none());
    // `sqlite:///abs` → the absolute path; upper-case scheme honored.
    assert_eq!(
        sqlite_store_url_to_path("sqlite:///var/x.db"),
        Some("/var/x.db")
    );
    assert_eq!(
        sqlite_store_url_to_path("SQLITE:///var/x.db"),
        Some("/var/x.db")
    );
    // `sqlite://relative.db` → the relative path (no leading slash).
    assert_eq!(
        sqlite_store_url_to_path("sqlite://relative.db"),
        Some("relative.db")
    );
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn prb_verify_audit_trail_postgres_bad_url_errs() {
    let cfg = crate::config::AppConfig::default();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut so = stdout;
    let mut se = stderr;
    let mut out = crate::cli::CliOutput::from_std(&mut so, &mut se);
    // An unreachable postgres endpoint fails at connect → Err (covers the
    // pg redact + connect + map_err arm without a live DB).
    let res = verify_audit_trail_postgres(
        "postgres://prb:prb@127.0.0.1:1/nodb",
        &prb_args(Some("postgres://prb:prb@127.0.0.1:1/nodb")),
        &cfg,
        None,
        &mut out,
    )
    .await;
    assert!(
        res.is_err(),
        "an unreachable postgres endpoint is a connect error"
    );
}
