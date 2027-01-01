// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Security posture, bind guard, and env-lock unit tests extracted from `src/daemon_runtime.rs`.

#![allow(clippy::await_holding_lock, clippy::field_reassign_with_default)]
use super::federation_startup_tests::no_config_env;
use super::unit_tests::{args_with_db, fp_allowlist};
use super::*;

/// Keyless loopback bind is permitted but MUST warn about the
/// reverse-proxy/host-network re-exposure hazard.
#[test]
fn api_key_bind_guard_keyless_loopback_warns_1458() {
    for host in ["127.0.0.1", "::1", "localhost", "[::1]", "0:0:0:0:0:0:0:1"] {
        let warning = api_key_bind_guard(false, host, false)
            .unwrap()
            .unwrap_or_else(|| panic!("keyless loopback {host} must warn, not bind silently"));
        assert!(
            warning.contains("reverse proxy") && warning.contains("off-host"),
            "warning must name the proxy hazard for {host}"
        );
    }
}

#[test]
fn cert_peer_binding_boot_warnings_flag_inert_posture() {
    // Posture set but mTLS not configured ⇒ INERT warning.
    let w = cert_peer_binding_boot_warnings(tls::CertPeerBindingMode::Warn, false, false, true);
    assert!(
        w.iter().any(|s| s.contains("INERT") && s.contains("mTLS")),
        "must warn mTLS-not-configured inert"
    );
    // mTLS on but no binding map ⇒ INERT warning.
    let w = cert_peer_binding_boot_warnings(tls::CertPeerBindingMode::Enforce, true, false, true);
    assert!(
        w.iter()
            .any(|s| s.contains("INERT") && s.contains("BINDING_MAP")),
        "must warn no-binding-map inert"
    );
}

#[test]
fn cert_peer_binding_boot_warnings_flag_open_l6_window() {
    // require_sig=0 with binding not enforcing ⇒ the OPEN L6 window WARN.
    for mode in [
        tls::CertPeerBindingMode::Off,
        tls::CertPeerBindingMode::Warn,
    ] {
        let w = cert_peer_binding_boot_warnings(mode, true, true, false);
        assert!(
            w.iter().any(|s| s.contains("spoof window is OPEN")),
            "require_sig=0 + non-enforce must warn open window (mode {mode:?})"
        );
    }
    // require_sig=0 but ENFORCE closes it ⇒ no open-window warning.
    let w = cert_peer_binding_boot_warnings(tls::CertPeerBindingMode::Enforce, true, true, false);
    assert!(
        !w.iter().any(|s| s.contains("spoof window is OPEN")),
        "enforce must NOT warn open window"
    );
}

/// #3142 (wiring) — the guard is live in the `run` dispatch funnel: a
/// URL-shaped `--db` refuses BEFORE any store is opened, so no SQLite
/// file is ever created for it, and the credential never reaches the
/// error surface.
#[tokio::test]
async fn run_refuses_url_shaped_db_3142() {
    let _g = no_config_env();
    let cfg = AppConfig::default();
    // Parsing accepts the value (a PathBuf); the funnel refuses it.
    let cli = Cli::try_parse_from(["ai-memory", "--db", "postgres://u:secretpw@h/db", "stats"])
        .expect("clap parses --db into a PathBuf");
    let err = run(cli, &cfg, None)
        .await
        .expect_err("run must refuse a URL-shaped --db")
        .to_string();
    assert!(
        err.contains("filesystem path") && err.contains("--store-url"),
        "refusal must be actionable, got: {err}"
    );
    assert!(
        !err.contains("secretpw"),
        "password must be redacted from the refusal"
    );
}

// ---- #3065 (Wave-2 Cluster B) — ADMIN_HEADER_TRUST boot-gate WIRING ---
//
// These drive the extracted `enforce_admin_header_trust_boot_gate` wiring
// end-to-end (posture / header-trust env reads → mTLS-allowlist file load +
// fingerprint count → input assembly → refusal → boot error), covering the
// daemon-side path `run()` calls. They run in an ISOLATED CHILD (#2905)
// because they set the process-global posture / header-trust env.

#[tokio::test]
async fn admin_header_trust_boot_gate_refuses_dangerous_topologies_3065() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::security_posture_tests::admin_header_trust_boot_gate_refuses_dangerous_topologies_3065",
    ) {
        return;
    }
    let _g = crate::config::test_env_lock();
    // Certified posture engaged + header-trust on. SAFETY: isolated child.
    unsafe {
        std::env::set_var(
            crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
            "1",
        );
        std::env::set_var(crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST, "1");
    }

    // (a) TWO fingerprints + no per-agent binding → REFUSE.
    let two = fp_allowlist(2);
    let err = enforce_admin_header_trust_boot_gate(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(two.path()),
    )
    .await
    .expect_err("multi-fingerprint header-trust combo must refuse boot");
    assert!(
        format!("{err:#}").contains("AI_MEMORY_ADMIN_HEADER_TRUST"),
        "refusal names the knob: {err:#}"
    );

    // (b) NO --mtls-allowlist at all (None → 0 fingerprints) → REFUSE.
    let err0 =
        enforce_admin_header_trust_boot_gate(crate::config::HttpIdentityMode::Advisory, 0, None)
            .await
            .expect_err("no mTLS allowlist under header-trust must refuse");
    assert!(
        format!("{err0:#}").contains("UNSET"),
        "the len==0 refusal names the unset allowlist: {err0:#}"
    );

    // (c) A present-but-unreadable allowlist path fails closed (read error).
    let err_read = enforce_admin_header_trust_boot_gate(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(std::path::Path::new(
            "/nonexistent/does-not-exist-3065.pins",
        )),
    )
    .await
    .expect_err("an unreadable mTLS allowlist must fail boot (fail-closed)");
    assert!(
        format!("{err_read:#}").contains("mTLS"),
        "the read failure is attributed to the mTLS allowlist: {err_read:#}"
    );

    unsafe {
        std::env::remove_var(
            crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
        );
        std::env::remove_var(crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST);
    }
}

#[tokio::test]
async fn admin_header_trust_boot_gate_permits_safe_topologies_3065() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::security_posture_tests::admin_header_trust_boot_gate_permits_safe_topologies_3065",
    ) {
        return;
    }
    let _g = crate::config::test_env_lock();
    unsafe {
        std::env::set_var(
            crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
            "1",
        );
        std::env::set_var(crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST, "1");
    }

    // (a) EXACTLY one fingerprint (the certified single-proxy runbook) → boot.
    let one = fp_allowlist(1);
    enforce_admin_header_trust_boot_gate(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(one.path()),
    )
    .await
    .expect("single-fingerprint proxy must boot");

    // (b) Multi-fingerprint BUT enforce-mode per-agent binding → backstop → boot.
    let two = fp_allowlist(2);
    enforce_admin_header_trust_boot_gate(
        crate::config::HttpIdentityMode::Enforce,
        0,
        Some(two.path()),
    )
    .await
    .expect("enforce-mode binding backstops a multi-fingerprint allowlist");

    // (c) #9947: Multi-fingerprint + Advisory + enrolled agent keys → REFUSE.
    // Under advisory/off mode, unkeyed X-Agent-Id headers remain Binding::Claimed,
    // so enrolled agent_api_keys NEVER backstop header-asserted identity.
    let err_keys = enforce_admin_header_trust_boot_gate(
        crate::config::HttpIdentityMode::Advisory,
        3,
        Some(two.path()),
    )
    .await
    .expect_err("#9947: enrolled agent keys under advisory mode must NOT backstop header trust");
    let err_keys_msg = format!("{err_keys:#}");
    assert!(
        err_keys_msg.contains("AI_MEMORY_ADMIN_HEADER_TRUST=1"),
        "refusal must name the offending knob: {err_keys_msg}"
    );
    assert!(
        err_keys_msg.contains("admits 2 fingerprints"),
        "refusal must report the allowlist cardinality: {err_keys_msg}"
    );
    assert!(
        err_keys_msg.contains("AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY!=enforce"),
        "refusal must state that attested identity is not enforced: {err_keys_msg}"
    );
    assert!(
        !err_keys_msg.contains("agent_api_keys") && !err_keys_msg.contains("enroll per-agent"),
        "refusal must NEVER cite enrolled agent keys as a fix or backstop"
    );

    // (d) Header-trust OFF short-circuits (allowlist never read) → boot.
    unsafe {
        std::env::remove_var(crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST);
    }
    enforce_admin_header_trust_boot_gate(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(two.path()),
    )
    .await
    .expect("header-trust off must boot (gate inert)");

    unsafe {
        std::env::remove_var(
            crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
        );
    }
}

#[tokio::test]
async fn admin_header_trust_boot_gate_cnsa2_sha384_allowlist_qual_b4() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sha384_one = dir.path().join("allow-sha384-one.pins");
    std::fs::write(&sha384_one, format!("sha384:{}\n", "11".repeat(48))).expect("write 1 sha384");
    let sha384_two = dir.path().join("allow-sha384-two.pins");
    std::fs::write(
        &sha384_two,
        format!("sha384:{}\nsha384:{}\n", "11".repeat(48), "22".repeat(48)),
    )
    .expect("write 2 sha384");
    let sha384_plus_sha256 = dir.path().join("allow-dual.pins");
    std::fs::write(
        &sha384_plus_sha256,
        format!("sha384:{}\n{}\n", "11".repeat(48), "33".repeat(32)),
    )
    .expect("write dual");
    let malformed = dir.path().join("allow-malformed.pins");
    std::fs::write(&malformed, "sha384:not-valid-hex\n").expect("write malformed");
    let sha256_only = fp_allowlist(1);

    // (a) Single `sha384:` pin under `cnsa2` + `asi-hard` + header-trust -> PASSES!
    tls_posture::enforce_admin_header_trust_boot_gate_with_profile(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(&sha384_one),
        true,
        true,
        crate::tls::TlsProfile::Cnsa2,
    )
    .await
    .expect("single sha384 pin must pass admin_header_trust_boot_gate under cnsa2");

    // (b) Dual-pin single cert (1 sha384 + 1 sha256) under `cnsa2` counts 1 effective sha384 pin -> PASSES!
    tls_posture::enforce_admin_header_trust_boot_gate_with_profile(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(&sha384_plus_sha256),
        true,
        true,
        crate::tls::TlsProfile::Cnsa2,
    )
    .await
    .expect("dual-pin allowlist with 1 sha384 pin counts 1 effective cnsa2 pin");

    // (c) Two `sha384:` pins under Advisory -> REFUSES!
    let err_two = tls_posture::enforce_admin_header_trust_boot_gate_with_profile(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(&sha384_two),
        true,
        true,
        crate::tls::TlsProfile::Cnsa2,
    )
    .await
    .expect_err("two sha384 pins under advisory header-trust must refuse");
    assert!(
        format!("{err_two:#}").contains("admits 2 fingerprints"),
        "got: {err_two:#}"
    );

    // (d) SHA-256-only allowlist under `cnsa2` counts 0 effective sha384 pins -> REFUSES (fail-closed)!
    let err_downgrade = tls_posture::enforce_admin_header_trust_boot_gate_with_profile(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(sha256_only.path()),
        true,
        true,
        crate::tls::TlsProfile::Cnsa2,
    )
    .await
    .expect_err("sha256-only allowlist under cnsa2 must refuse fail-closed");
    assert!(
        format!("{err_downgrade:#}").contains("AI_MEMORY_ADMIN_HEADER_TRUST"),
        "got: {err_downgrade:#}"
    );

    // (e) Malformed `sha384:` allowlist fails closed!
    assert!(
        tls_posture::enforce_admin_header_trust_boot_gate_with_profile(
            crate::config::HttpIdentityMode::Advisory,
            0,
            Some(&malformed),
            true,
            true,
            crate::tls::TlsProfile::Cnsa2,
        )
        .await
        .is_err()
    );

    // (f) Same single `sha256` allowlist passes under `interop` (100% backward compat)!
    tls_posture::enforce_admin_header_trust_boot_gate_with_profile(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(sha256_only.path()),
        true,
        true,
        crate::tls::TlsProfile::Interop,
    )
    .await
    .expect("interop preserves single sha256 pin compat");

    // (g) Inert short-circuit when posture or header-trust is off.
    tls_posture::enforce_admin_header_trust_boot_gate_with_profile(
        crate::config::HttpIdentityMode::Advisory,
        0,
        Some(&malformed),
        true,
        false,
        crate::tls::TlsProfile::Cnsa2,
    )
    .await
    .expect("header-trust off short-circuits");
}

// ---- #2718 / CB-14 (B-5) — pull-cursor validation --------------------

/// #1455 — the env-reading wrapper honours the documented
/// `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` truthy values and
/// defaults to `false` (fail-closed) when unset.
#[test]
fn governance_fail_open_on_error_env_parse_1455() {
    // Unset → secure default.
    unsafe { std::env::remove_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR") };
    assert!(!governance_fail_open_on_error());
    // Truthy forms → permissive.
    unsafe { std::env::set_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR", "1") };
    assert!(governance_fail_open_on_error());
    unsafe { std::env::set_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR", "TRUE") };
    assert!(governance_fail_open_on_error());
    // Falsy / junk → secure default.
    unsafe { std::env::set_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR", "0") };
    assert!(!governance_fail_open_on_error());
    unsafe { std::env::remove_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR") };
}

// ---- #1458 (SEC, MED): api_key bind guard ------------------------------

// ----- #2032 M2 → #3705 tls_bind_guard (transit encryption floor) -----

/// In-process TLS present => the bind proceeds on any host.
#[test]
fn tls_bind_guard_tls_present_binds_3705() {
    for host in ["0.0.0.0", "127.0.0.1", "::1", "localhost"] {
        assert!(tls_bind_guard(true, host, 9077).is_ok(), "{host}");
    }
}

/// No in-process TLS => refused on EVERY host, loopback included; the
/// refusal names the plaintext path, the issue and no escape hatch.
#[test]
fn tls_bind_guard_plaintext_refused_everywhere_3705() {
    for host in [
        "0.0.0.0",
        "127.0.0.1",
        "::1",
        "localhost",
        "[::1]",
        "10.0.0.7",
    ] {
        let err = tls_bind_guard(false, host, 9077)
            .expect_err("a plaintext bind must be refused on every host (#3705)")
            .to_string();
        assert!(
            err.contains(crate::transit_encryption::ISSUE_TAG)
                && err.contains(&format!("http://{host}:9077"))
                && err.contains("--tls-cert"),
            "refusal must name the plaintext path for {host}: {err}"
        );
        assert!(
            !err.contains("AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK")
                && !err.contains("AI_MEMORY_REQUIRE_TLS"),
            "no downgrade path may be offered"
        );
    }
}

// ----- #2045 L6 cert-peer-binding boot posture warnings --------------

// ----- R-04 / R-12 boot security-posture warnings (#1798) ------------

// ----- helpers -------------------------------------------------------

/// #3517 AFTER-pin — the `daemon_runtime` twin of
/// `identity::tests::env_var_lock_is_the_one_crate_wide_lock_3517`.
/// Verifies by OBSERVED MUTUAL EXCLUSION that this wrapper is the one
/// crate-wide caller-identity lock, so the `AI_MEMORY_ADMIN_AGENT_IDS` /
/// `AI_MEMORY_ANONYMIZE` mutators below cannot run concurrently with the
/// `AI_MEMORY_AGENT_ID` mutators in `identity` / `mcp::tools::*`.
#[test]
fn env_var_lock_is_the_one_crate_wide_lock_3517() {
    let held = env_var_lock();
    let (tx, rx) = std::sync::mpsc::channel();
    let probe = std::thread::spawn(move || {
        let _g = crate::identity::agent_id_env_test_lock();
        let _ = tx.send(());
    });
    let overlapped = rx
        .recv_timeout(std::time::Duration::from_millis(300))
        .is_ok();
    drop(held);
    probe.join().expect("probe thread must not panic");
    assert!(
        !overlapped,
        "daemon_runtime::env_var_lock() must BE the crate-wide \
         identity::agent_id_env_test_lock() (#3517)"
    );
}

// ----- is_write_command ---------------------------------------------

#[test]
fn test_is_write_command_all_variants() {
    // Use clap's parser to build every Command variant. This avoids
    // having to know each Args struct's required-field set by name —
    // we just feed the same argv form an operator would use, and
    // assert the predicate returns the right answer.
    //
    // Writes (post-run WAL checkpoint expected):
    let writes: &[&[&str]] = &[
        &["ai-memory", "store", "title", "content"],
        &["ai-memory", "update", "id123", "--title", "t"],
        &["ai-memory", "delete", "id123"],
        &["ai-memory", "promote", "id123"],
        &["ai-memory", "forget", "pattern"],
        &["ai-memory", "link", "a", "b"],
        &["ai-memory", "consolidate", "ids"],
        &["ai-memory", "resolve", "a", "b"],
        &["ai-memory", "sync", "--peer", "/tmp/peer.db"],
        &[
            "ai-memory",
            "sync-daemon",
            "--peers",
            "http://x",
            "--interval-secs",
            "60",
        ],
        &["ai-memory", "import"],
        &["ai-memory", "auto-consolidate"],
        &["ai-memory", "gc"],
    ];
    let mut writes_checked = 0;
    for argv in writes {
        // Skip a variant whose required-field set our argv doesn't
        // match (clap will reject it). We still get coverage from the
        // variants that parse cleanly, which is the bulk.
        if let Ok(cli) = Cli::try_parse_from(*argv) {
            assert!(
                is_write_command(&cli.command),
                "expected write for {argv:?}"
            );
            writes_checked += 1;
        }
    }
    assert!(
        writes_checked >= 5,
        "expected at least 5 write variants checked, got {writes_checked}"
    );

    // Reads / no-ops (no checkpoint expected):
    let reads: &[&[&str]] = &[
        &["ai-memory", "mcp"],
        &["ai-memory", "recall", "context"],
        &["ai-memory", "search", "query"],
        &["ai-memory", "get", "id"],
        &["ai-memory", "list"],
        &["ai-memory", "stats"],
        &["ai-memory", "features"],
        &["ai-memory", "namespaces"],
        &["ai-memory", "export"],
        &["ai-memory", "shell"],
        &["ai-memory", "man"],
        &["ai-memory", "completions", "bash"],
        &["ai-memory", "archive", "list"],
        &["ai-memory", "agents", "list"],
        &["ai-memory", "pending", "list"],
        &["ai-memory", "bench"],
        &["ai-memory", "serve", "--host", "127.0.0.1", "--port", "0"],
    ];
    let mut reads_checked = 0;
    for argv in reads {
        if let Ok(cli) = Cli::try_parse_from(*argv) {
            assert!(
                !is_write_command(&cli.command),
                "expected read for {argv:?}"
            );
            reads_checked += 1;
        }
    }
    assert!(
        reads_checked >= 8,
        "expected at least 8 read variants checked, got {reads_checked}"
    );

    // Direct construction of the Args-less variants (10 variants
    // covered programmatically by clap above; pin the no-Args ones
    // here too for explicitness):
    assert!(is_write_command(&Command::Gc));
    assert!(!is_write_command(&Command::Stats));
    assert!(!is_write_command(&Command::Features));
    assert!(!is_write_command(&Command::Namespaces));
    assert!(!is_write_command(&Command::Export(
        cli::io::ExportArgs::default()
    )));
    assert!(!is_write_command(&Command::Shell));
    assert!(!is_write_command(&Command::Man));
    assert!(!is_write_command(&Command::Mcp {
        tier: Some("keyword".to_string()),
        profile: None,
    }));
}

// ----- build_router via lib::build_router ---------------------------

// ----- build_embedder ------------------------------------------------

// ----- resolve_embedder_model_reported (#1521 precedence) -----------

// ----- build_vector_index -------------------------------------------

// ----- spawn_gc_loop / spawn_wal_checkpoint_loop --------------------

// ----- passphrase_from_file -----------------------------------------

#[cfg(unix)]
#[test]
fn test_passphrase_rejects_lax_permissions_1055() {
    // v0.7.0 #1055 — file with mode 0644 (group/world readable)
    // is rejected by the permission gate. Pre-#1055 the function
    // accepted any readable file regardless of mode.
    //
    // Serialise on the shared `env_var_lock` so the sibling
    // `test_passphrase_lax_perms_env_overrides_1055` test can't
    // race the `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS` env
    // var into a state that bypasses the rejection.
    use std::os::unix::fs::PermissionsExt;
    let _g = env_var_lock();
    // SAFETY: serialised via env_var_lock; clear any stale state
    // from a sibling test that exited mid-test.
    unsafe { std::env::remove_var("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS") };
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("lax");
    std::fs::write(&p, "secret\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = passphrase_from_file(&p).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("lax permissions") && msg.contains("0400"),
        "#1055: expected lax-permission rejection with chmod 0400 hint; got: {msg}"
    );
    assert!(
        msg.contains("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS"),
        "#1055: failure message MUST reference the env-var escape hatch; got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn test_passphrase_lax_perms_env_overrides_1055() {
    // v0.7.0 #1055 — operators can opt back into the legacy
    // permissive posture via
    // `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1`.
    use std::os::unix::fs::PermissionsExt;
    let _g = env_var_lock();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("lax-with-env");
    std::fs::write(&p, "secret\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    // SAFETY: serialised via env_var_lock; the lock guard's
    // lifetime brackets the set + remove pair so no sibling
    // test observes the intermediate state.
    unsafe {
        std::env::set_var("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS", "1");
    }
    let result = passphrase_from_file(&p);
    unsafe {
        std::env::remove_var("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS");
    }
    assert_eq!(
        result.unwrap(),
        "secret",
        "#1055: env-var escape hatch MUST restore legacy permissive posture"
    );
}

// ----- apply_anonymize_default --------------------------------------

#[test]
fn test_anonymize_set_when_config_true_and_env_unset() {
    let _g = env_var_lock();
    // SAFETY: serialized via env_var_lock.
    unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
    let mut cfg = AppConfig::default();
    cfg.identity = Some(crate::config::IdentityConfig {
        anonymize_default: true,
    });
    apply_anonymize_default(&cfg);
    assert!(
        crate::identity::anonymize_default_enabled(),
        "config anonymize_default=true with env unset must enable anonymization"
    );
    // #10749: must NOT mutate process environment.
    assert!(std::env::var("AI_MEMORY_ANONYMIZE").is_err());
    crate::identity::set_config_anonymize_default(false);
}

#[test]
fn test_anonymize_unchanged_when_env_already_set() {
    let _g = env_var_lock();
    // SAFETY: serialized via env_var_lock.
    unsafe { std::env::set_var("AI_MEMORY_ANONYMIZE", "0") };
    let mut cfg = AppConfig::default();
    cfg.identity = Some(crate::config::IdentityConfig {
        anonymize_default: true,
    });
    apply_anonymize_default(&cfg);
    // Env var is left alone — caller-set value wins.
    assert_eq!(std::env::var("AI_MEMORY_ANONYMIZE").unwrap(), "0");
    assert!(
        !crate::identity::anonymize_default_enabled(),
        "explicit AI_MEMORY_ANONYMIZE=0 must beat config anonymize_default=true"
    );
    crate::identity::set_config_anonymize_default(false);
    // SAFETY: serialized via env_var_lock.
    unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
}

#[test]
fn test_anonymize_unchanged_when_config_false() {
    let _g = env_var_lock();
    // SAFETY: serialized via env_var_lock.
    unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
    let cfg = AppConfig::default();
    // Default config is false / None for identity.anonymize_default.
    apply_anonymize_default(&cfg);
    assert!(std::env::var("AI_MEMORY_ANONYMIZE").is_err());
    assert!(!crate::identity::anonymize_default_enabled());
}

// ----- bootstrap_serve ----------------------------------------------

#[tokio::test]
async fn test_bootstrap_serve_keyword_tier_no_embedder() {
    // #3539 — `bootstrap_serve` opens sqlite, and
    // `storage::connection::refuse_at_rest_requested_without_sqlcipher`
    // refuses EVERY open while a passphrase is requested — which reads the
    // `cfg(test)` process-global passphrase slot as well as
    // `AI_MEMORY_DB_PASSPHRASE`. Without this window a slot-seeding test
    // running concurrently in the SAME lib test binary turned this boot
    // into the sqlcipher refusal (`macos-fed,sqlite`, 2026-09-08). The
    // seeders hold the same mutex, so entering it makes the overlap
    // impossible rather than unlikely.
    let _no_pass = crate::test_support::no_passphrase_guard();
    // These are the unconditional Tokio handles owned by a sqlite
    // keyword-tier `ServeBootstrap`. Keep the inventory named so a new
    // worker cannot be accepted by changing an unexplained integer.
    const SQLITE_KEYWORD_BASE_TASKS: &[&str] = &[
        "auto-tag worker",
        "garbage-collection loop",
        "offloaded-blob TTL sweep",
        "expired-lease reclaim sweep",
        "FTS5 integrity checker",
        "corpus-size gauge refresher",
        "recall-access fold loop",
        "WAL checkpoint loop",
        "pending-action timeout sweep",
        "transcript lifecycle sweep",
        "agent-quota reset sweep",
    ];

    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let args = args_with_db(&env.db_path);
    let agent_key_refresh_enabled =
        crate::handlers::identity_binding::resolve_agent_key_refresh_interval().is_some();
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    // Keyword tier => no embedder, no vector index.
    assert!(bs.app_state.embedder.is_none());
    let vi = bs.app_state.vector_index.read().await;
    assert!(vi.is_none());
    // #3418 adds one live enrolled-agent-key refresh handle unless the
    // operator explicitly selects the restart-required posture with
    // `AI_MEMORY_AGENT_KEY_REFRESH_SECS=0`. Derive that conditional term
    // from the same resolver that bootstrap uses instead of pinning only
    // today's default. The deferred-audit supervisor has its own shutdown
    // barrier, and the sqlite auto-atomise worker has its own thread handle;
    // neither belongs to `task_handles`. Family-embedding precompute is
    // default-off and the keyword tier has no embedder.
    let expected_task_count =
        SQLITE_KEYWORD_BASE_TASKS.len() + usize::from(agent_key_refresh_enabled);
    assert_eq!(
        bs.task_handles.len(),
        expected_task_count,
        "base task inventory {SQLITE_KEYWORD_BASE_TASKS:?}; agent-key refresh enabled: \
         {agent_key_refresh_enabled}"
    );
    // Cleanly abort the spawned tasks so they don't leak across tests.
    for h in bs.task_handles {
        h.abort();
    }
}

// ----- P0-1 (#1869) fold-loop wiring helpers ------------------------
// These cover the interval/backend DECISIONS in bootstrap_serve
// without a full daemon boot: a throwaway sqlite store stands in for
// any `MemoryStore`, and the spawned loops are aborted before their
// first interval elapses, so no background pass ever runs.

#[tokio::test]
async fn test_bootstrap_serve_with_api_key_logs_enabled() {
    // #3539 — plain-sqlite boot: hold the passphrase window (see
    // `test_bootstrap_serve_keyword_tier_no_embedder`).
    let _no_pass = crate::test_support::no_passphrase_guard();
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    cfg.api_key = Some("test-key".to_string());
    let args = args_with_db(&env.db_path);
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert_eq!(bs.api_key_state.key.as_deref(), Some("test-key"));
    for h in bs.task_handles {
        h.abort();
    }
}

// ----- W12-F: deeper coverage --------------------------------------
//
// Targets the gaps left after W6 + W7 + D6: `bootstrap_serve` variants
// that require a populated DB or federation, the `run` dispatch arms
// not yet exercised, `cmd_bench` end-to-end with a tiny workload,
// `cmd_migrate` (sal feature), `urlencoding_minimal` direct test,
// and the gc / wal-checkpoint loop bodies executing through one
// tick with a measurable side effect.

// ----- bootstrap_serve federation enabled ---------------------------
