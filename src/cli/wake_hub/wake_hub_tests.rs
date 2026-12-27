// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::field_reassign_with_default)]
use super::*;
use crate::config::WakeHubConfig;
use crate::wake_hub::limits::{DEFAULT_MAX_CONNECTIONS, DEFAULT_RATE_TOKENS_PER_SEC};

fn args() -> WakeHubArgs {
    WakeHubArgs {
        socket: None,
        hub_id: None,
        max_connections: None,
        allowlist: None,
        posture: false,
        health: false,
        require_admits: false,
        json: false,
        publish_snapshot: None,
    }
}

#[test]
fn a_cli_flag_beats_the_config_block() {
    let mut a = args();
    a.socket = Some(PathBuf::from("/tmp/flag.sock"));
    a.max_connections = Some(9);
    let mut app = AppConfig::default();
    app.wake_hub = Some(WakeHubConfig {
        socket: Some(PathBuf::from("/tmp/config.sock")),
        max_connections: Some(77),
        ..WakeHubConfig::default()
    });
    let cfg = resolve_config(&a, &app).expect("resolve");
    assert_eq!(cfg.socket_path, PathBuf::from("/tmp/flag.sock"));
    assert_eq!(cfg.max_connections, 9);
}

#[test]
fn the_config_block_beats_the_compiled_default() {
    let mut app = AppConfig::default();
    app.wake_hub = Some(WakeHubConfig {
        socket: Some(PathBuf::from("/tmp/config.sock")),
        hub_id: Some("hub-b".into()),
        rate_per_sec: Some(11),
        ..WakeHubConfig::default()
    });
    let cfg = resolve_config(&args(), &app).expect("resolve");
    assert_eq!(cfg.socket_path, PathBuf::from("/tmp/config.sock"));
    assert_eq!(cfg.hub_id, "hub-b");
    assert_eq!(cfg.rate_per_sec, 11);
    assert_eq!(
        cfg.max_connections, DEFAULT_MAX_CONNECTIONS,
        "an unset config key must fall through to the compiled default"
    );
}

#[test]
fn an_absent_config_block_yields_the_compiled_defaults() {
    let mut a = args();
    a.socket = Some(PathBuf::from("/tmp/x.sock"));
    let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
    assert_eq!(cfg.max_connections, DEFAULT_MAX_CONNECTIONS);
    assert_eq!(cfg.rate_per_sec, DEFAULT_RATE_TOKENS_PER_SEC);
}

/// Ruling 4 (#3468): the posture must report the verifier the hub will
/// ACTUALLY install. JSON, human text and the config knob are pinned
/// together in one test, because the failure mode is precisely the three
/// drifting apart — an operator reading `deny-all` while a delegation
/// verifier runs, or the reverse, is worse than no posture at all.
#[test]
fn posture_reports_the_configured_verifier_in_both_renderings() {
    for (allowlist, expected_label) in [
        (None, "deny-all"),
        (Some(PathBuf::from("/tmp/allow-3468.json")), "delegation/v1"),
    ] {
        let mut a = args();
        a.socket = Some(PathBuf::from("/tmp/never-bound-3468.sock"));
        a.allowlist = allowlist.clone();
        a.posture = true;
        let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
        assert_eq!(
            IdentityPosture::resolve(&cfg).label(),
            expected_label,
            "the knob decides the posture"
        );

        // Human rendering.
        let mut so = Vec::new();
        let mut se = Vec::new();
        let mut out = CliOutput::from_std(&mut so, &mut se);
        print_posture(&cfg, &a, &mut out).expect("posture");
        let text = String::from_utf8(so).expect("utf8");
        assert!(
            text.contains(expected_label),
            "human posture must name the verifier: {text}"
        );
        assert!(text.contains("carries message bodies: no"));

        // Machine rendering.
        let mut a_json = a.clone();
        a_json.json = true;
        let mut so = Vec::new();
        let mut se = Vec::new();
        let mut out = CliOutput::from_std(&mut so, &mut se);
        print_posture(&cfg, &a_json, &mut out).expect("posture");
        let doc: serde_json::Value = serde_json::from_slice(&so).expect("valid JSON");
        assert_eq!(doc["identity_verifier"], expected_label);
        assert_eq!(doc["carries_message_bodies"], false);
        assert_eq!(doc["socket_mode"], "0600");
        assert_eq!(doc["socket_dir_mode"], "0700");
        assert_eq!(
            doc["identity_note"],
            IdentityPosture::resolve(&cfg).note(),
            "the note must come from the same SSOT as the label"
        );

        assert!(
            !std::path::Path::new("/tmp/never-bound-3468.sock").exists(),
            "--posture must never create a socket"
        );
    }
}

#[test]
fn an_absent_allowlist_resolves_to_deny_all() {
    // The fail-closed default is a property of the CONFIG, not of a code
    // path somebody remembered to take.
    let mut a = args();
    a.socket = Some(PathBuf::from("/tmp/x.sock"));
    let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
    assert!(cfg.allowlist_path.is_none());
    assert_eq!(IdentityPosture::resolve(&cfg), IdentityPosture::DenyAll);
}

#[test]
fn the_allowlist_flag_beats_the_config_block() {
    let mut a = args();
    a.socket = Some(PathBuf::from("/tmp/x.sock"));
    a.allowlist = Some(PathBuf::from("/tmp/from-flag.json"));
    let mut app = AppConfig::default();
    app.wake_hub = Some(WakeHubConfig {
        allowlist: Some(PathBuf::from("/tmp/from-config.json")),
        ..WakeHubConfig::default()
    });
    let cfg = resolve_config(&a, &app).expect("resolve");
    assert_eq!(
        cfg.allowlist_path,
        Some(PathBuf::from("/tmp/from-flag.json"))
    );
}

/// #3471 — the ops facts are part of the posture contract: an operator who
/// cannot see the fd budget, the drain deadline and the metric schema from
/// `--posture` has to read the source to write an alert rule.
#[test]
fn the_posture_reports_the_ops_budgets_and_the_metric_schema() {
    let mut a = args();
    a.socket = Some(PathBuf::from("/tmp/never-bound-3471.sock"));
    a.posture = true;
    a.json = true;
    let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
    let mut so = Vec::new();
    let mut se = Vec::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    print_posture(&cfg, &a, &mut out).expect("posture");
    let doc: serde_json::Value = serde_json::from_slice(&so).expect("valid JSON");

    assert_eq!(doc["drain_deadline_ms"], DRAIN_DEADLINE_MS);
    assert_eq!(doc["slow_consumer_percent"], SLOW_CONSUMER_PERCENT);
    assert_eq!(doc["health_probe_timeout_ms"], HEALTH_PROBE_TIMEOUT_MS);
    assert_eq!(doc["fd_budget"]["desired"], DESIRED_NOFILE);
    assert_eq!(
        doc["fd_budget"]["minimum_to_bind"],
        startup::FdBudget::minimum_soft_nofile()
    );
    assert!(doc["fd_budget"]["soft"].as_u64().is_some());
    // The metric schema is present and shaped, and reads as "no traffic"
    // rather than as "everything is instantaneous".
    assert_eq!(doc["metrics_schema"]["connections_current"], 0);
    assert!(doc["metrics_schema"]["queue"].is_object());
    assert!(doc["metrics_schema"]["drops"].is_object());
    assert!(doc["metrics_schema"]["fanout_latency_us"]["p99"].is_null());
    // A posture run binds NOTHING.
    assert!(!std::path::Path::new("/tmp/never-bound-3471.sock").exists());
}

#[test]
fn the_human_posture_names_the_drain_and_the_fd_budget() {
    let mut a = args();
    a.socket = Some(PathBuf::from("/tmp/never-bound-3471b.sock"));
    a.posture = true;
    let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
    let mut so = Vec::new();
    let mut se = Vec::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    print_posture(&cfg, &a, &mut out).expect("posture");
    let text = String::from_utf8(so).expect("utf8");
    assert!(text.contains("drain deadline"), "{text}");
    assert!(text.contains("fd budget"), "{text}");
    assert!(text.contains("slow-consumer mark"), "{text}");
    assert!(text.contains("socket on disk"), "{text}");
}

/// #3471 — the DENIED half of the health probe: an unreachable hub exits
/// non-zero and says why. This is the property a supervisor depends on.
#[tokio::test]
async fn the_health_probe_exits_non_zero_when_the_hub_is_unreachable() {
    let tmp = tempfile::tempdir().expect("tmp");
    let mut a = args();
    a.socket = Some(tmp.path().join("absent.sock"));
    a.health = true;
    a.json = true;
    let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
    let mut so = Vec::new();
    let mut se = Vec::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let code = run_health(&cfg, true, &mut out).await.expect("render");
    assert_eq!(code, health::EXIT_UNREACHABLE);
    let doc: serde_json::Value = serde_json::from_slice(&so).expect("valid JSON");
    assert_eq!(doc["reachable"], false);
    assert_eq!(doc["status"], "socket_missing");
    assert!(
        doc["remedy"].as_str().is_some_and(|s| !s.is_empty()),
        "an unreachable report must carry a remedy"
    );
}

#[tokio::test]
async fn the_human_health_report_names_the_socket_and_the_fix() {
    let tmp = tempfile::tempdir().expect("tmp");
    let mut a = args();
    a.socket = Some(tmp.path().join("absent.sock"));
    a.health = true;
    let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
    let mut so = Vec::new();
    let mut se = Vec::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let code = run_health(&cfg, false, &mut out).await.expect("render");
    assert_eq!(code, health::EXIT_UNREACHABLE);
    let text = String::from_utf8(so).expect("utf8");
    let err = String::from_utf8(se).expect("utf8");
    assert!(text.contains("UNREACHABLE"), "{text}");
    assert!(err.contains("fix:"), "{err}");
}
/// #3643 write a 0600 snapshot naming exactly `n` agents, stamped fresh —
/// the shape the hub loader demands. `n == 0` is the shipped
/// REPLACE_AGENT_ID shape (`identity hub-cache` omits the placeholder,
/// publishing a valid, fresh, ZERO-entry snapshot).
fn write_snapshot(path: &std::path::Path, n: usize) {
    let proven = crate::identity::pubkey_bind::BindAuthority::PossessionProof.as_str();
    let entries: Vec<(String, &str)> = (0..n)
        .map(|i| (format!("agent-3643-cli-{i}"), proven))
        .collect();
    let borrowed: Vec<(&str, &str)> = entries.iter().map(|(a, b)| (a.as_str(), *b)).collect();
    write_snapshot_entries(path, &borrowed);
}

/// #3643 (R2) — the same 0600 fresh snapshot, but with each entry's
/// `(agent_id, bind_authority)` chosen by the cell, so a pin can name
/// entries the hub REFUSES at hello (legacy-unproven, `daemon_key_dir` on a
/// name that is not the reserved producer) next to ones it admits.
fn write_snapshot_entries(path: &std::path::Path, entries: &[(&str, &str)]) {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let agents: Vec<serde_json::Value> = entries
        .iter()
        .enumerate()
        .map(|(i, (agent_id, authority))| {
            let key = ed25519_dalek::SigningKey::from_bytes(&[0xC0u8 + i as u8; 32]);
            serde_json::json!({
                "agent_id": agent_id,
                "pubkey_b64": crate::identity::keypair::encode_public_base64(
                    &key.verifying_key()
                ),
                "bind_authority": authority,
                "bound_at": "2026-09-01T00:00:00Z",
            })
        })
        .collect();
    let body = serde_json::json!({
        "version": crate::wake_hub::delegation_verifier::ALLOWLIST_FILE_VERSION,
        "refreshed_at": chrono::Utc::now().to_rfc3339(),
        "agents": agents,
    });
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("create snapshot");
    f.write_all(&serde_json::to_vec(&body).expect("encode"))
        .expect("write snapshot");
    drop(f);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// #3643 THE PIN — the admit dimension `--health` is structurally blind to
/// must be VISIBLE on `--posture --json` AND must drive a non-zero EXIT
/// under `--require-admits`, so a systemd ExecStartPost can go RED honestly.
///
/// RED LEG: the shipped REPLACE_AGENT_ID shape — a fresh, valid, ZERO-entry
/// snapshot — reports `admits_nobody: true` / `admits: 0` and exits non-zero.
/// The "pin that cannot fail" is now ABLE to fail on exactly the state it
/// exists to catch. ALLOWED-PATH CONTROL: a fresh snapshot naming N > 0
/// principals reports `admits: N` / `admits_nobody: false` and exits ZERO on
/// the SAME sink and the SAME gate. Both admit fields are read off
/// `--posture --json`; both exits off `--posture --require-admits`.
#[tokio::test]
async fn require_admits_reds_on_empty_and_greens_on_populated_3643() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("tmp");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let empty = dir.path().join("empty-allow.json");
    write_snapshot(&empty, 0);
    let full = dir.path().join("full-allow.json");
    write_snapshot(&full, 3);

    // Both legs read `admits` / `admits_nobody` off the SAME `--posture --json`
    // sink the operator would read.
    let admit_doc = |path: &std::path::Path| -> serde_json::Value {
        let mut a = args();
        a.socket = Some(dir.path().join("never-bound-3643.sock"));
        a.allowlist = Some(path.to_path_buf());
        a.posture = true;
        a.json = true;
        let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
        let mut so = Vec::new();
        let mut se = Vec::new();
        let mut out = CliOutput::from_std(&mut so, &mut se);
        print_posture(&cfg, &a, &mut out).expect("posture");
        serde_json::from_slice(&so).expect("valid JSON")
    };

    let red = admit_doc(&empty);
    assert_eq!(red["admit_readiness"]["admits"], 0, "empty admits nobody");
    assert_eq!(red["admit_readiness"]["admits_nobody"], true);

    let green = admit_doc(&full);
    assert_eq!(green["admit_readiness"]["admits"], 3, "populated admits N");
    assert_eq!(green["admit_readiness"]["admits_nobody"], false);

    // The EXIT the ExecStartPost consumes — same admit dimension, same gate.
    let mut a_red = args();
    a_red.socket = Some(dir.path().join("never-bound-red.sock"));
    a_red.allowlist = Some(empty.clone());
    a_red.posture = true;
    a_red.require_admits = true;
    let red_exit = dispatch(&a_red, &AppConfig::default())
        .await
        .expect("dispatch");
    assert_eq!(
        red_exit, EXIT_ADMITS_NOBODY,
        "the empty snapshot must go RED under --require-admits"
    );
    assert_ne!(red_exit, 0, "RED means a non-zero exit for ExecStartPost");

    let mut a_green = a_red.clone();
    a_green.allowlist = Some(full.clone());
    let green_exit = dispatch(&a_green, &AppConfig::default())
        .await
        .expect("dispatch");
    assert_eq!(
        green_exit, 0,
        "a snapshot with N > 0 entries must exit ZERO on the same assertion"
    );

    // Plain `--posture` stays an INSPECTION: exit 0 even when it admits
    // nobody, so the gate is opt-in and does not surprise an operator
    // debugging by hand.
    let mut a_plain = a_red.clone();
    a_plain.require_admits = false;
    let plain_exit = dispatch(&a_plain, &AppConfig::default())
        .await
        .expect("dispatch");
    assert_eq!(
        plain_exit, 0,
        "plain --posture is inspection-only and never gates the exit"
    );
}

/// #3643 R2 — `admits` is an ADMISSION count, not an ENTRY count. The hello
/// path admits an entry only if
/// `RootBindAuthority::from_column(bind_authority).may_delegate_for(agent_id)`
/// (`delegation_verifier.rs`, the `may_delegate_for` gate); a snapshot whose
/// entries the hub would refuse must report `admits: 0` / `admits_nobody:
/// true` and RED the `--require-admits` exit, on the SAME `--posture --json`
/// sink as the empty/populated pin above. Both halves in one cell:
/// (absent) N legacy-unproven entries and a `daemon_key_dir` entry on a name
/// that is not the reserved producer count ZERO; (present) the reserved
/// `wake-hub-producer` entry with `daemon_key_dir` counts ONE — the one
/// `daemon_key_dir` name the hub DOES admit, so the fix cannot be "ignore
/// `daemon_key_dir`" — and a mixed snapshot counts only its admissible entry.
#[tokio::test]
async fn require_admits_counts_admissions_not_entries_3643() {
    use crate::identity::pubkey_bind::BindAuthority;
    use crate::identity::sentinels::WAKE_HUB_PRODUCER;
    use crate::wake_hub::delegation_verifier::{
        DAEMON_KEY_DIR_AUTHORITY, LEGACY_UNPROVEN_AUTHORITY,
    };
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("tmp");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let proven = BindAuthority::PossessionProof.as_str();

    let legacy = dir.path().join("legacy-allow.json");
    write_snapshot_entries(
        &legacy,
        &[
            ("agent-3643-legacy-0", LEGACY_UNPROVEN_AUTHORITY),
            ("agent-3643-legacy-1", LEGACY_UNPROVEN_AUTHORITY),
            ("agent-3643-legacy-2", LEGACY_UNPROVEN_AUTHORITY),
        ],
    );
    let impostor = dir.path().join("impostor-allow.json");
    write_snapshot_entries(
        &impostor,
        &[("agent-3643-not-the-producer", DAEMON_KEY_DIR_AUTHORITY)],
    );
    let producer = dir.path().join("producer-allow.json");
    write_snapshot_entries(&producer, &[(WAKE_HUB_PRODUCER, DAEMON_KEY_DIR_AUTHORITY)]);
    let mixed = dir.path().join("mixed-allow.json");
    write_snapshot_entries(
        &mixed,
        &[
            ("agent-3643-legacy-0", LEGACY_UNPROVEN_AUTHORITY),
            ("agent-3643-proven-0", proven),
            ("agent-3643-legacy-1", LEGACY_UNPROVEN_AUTHORITY),
        ],
    );

    let admit_doc = |path: &std::path::Path| -> serde_json::Value {
        let mut a = args();
        a.socket = Some(dir.path().join("never-bound-3643-r2.sock"));
        a.allowlist = Some(path.to_path_buf());
        a.posture = true;
        a.json = true;
        let cfg = resolve_config(&a, &AppConfig::default()).expect("resolve");
        let mut so = Vec::new();
        let mut se = Vec::new();
        let mut out = CliOutput::from_std(&mut so, &mut se);
        print_posture(&cfg, &a, &mut out).expect("posture");
        serde_json::from_slice(&so).expect("valid JSON")
    };
    let gate_args = |path: &std::path::Path| -> WakeHubArgs {
        let mut a = args();
        a.socket = Some(dir.path().join("never-bound-3643-r2.sock"));
        a.allowlist = Some(path.to_path_buf());
        a.posture = true;
        a.require_admits = true;
        a
    };

    // ABSENT — three entries, zero admissions: the hub refuses every one.
    let doc = admit_doc(&legacy);
    assert_eq!(
        doc["admit_readiness"]["admits"], 0,
        "legacy-unproven entries are not admissions: {doc}"
    );
    assert_eq!(doc["admit_readiness"]["admits_nobody"], true);
    let exit = dispatch(&gate_args(&legacy), &AppConfig::default())
        .await
        .expect("dispatch");
    assert_eq!(exit, EXIT_ADMITS_NOBODY);

    // ABSENT — `daemon_key_dir` on a name that is not the reserved producer.
    let doc = admit_doc(&impostor);
    assert_eq!(doc["admit_readiness"]["admits"], 0, "{doc}");
    assert_eq!(doc["admit_readiness"]["admits_nobody"], true);
    let exit = dispatch(&gate_args(&impostor), &AppConfig::default())
        .await
        .expect("dispatch");
    assert_eq!(exit, EXIT_ADMITS_NOBODY);

    // PRESENT — the reserved producer under `daemon_key_dir` IS admitted.
    let doc = admit_doc(&producer);
    assert_eq!(
        doc["admit_readiness"]["admits"], 1,
        "the reserved wake-hub-producer entry is the one daemon_key_dir admission: {doc}"
    );
    assert_eq!(doc["admit_readiness"]["admits_nobody"], false);
    let exit = dispatch(&gate_args(&producer), &AppConfig::default())
        .await
        .expect("dispatch");
    assert_eq!(exit, 0, "the producer entry must green the gate");

    // MIXED — only the admissible entry counts.
    let doc = admit_doc(&mixed);
    assert_eq!(doc["admit_readiness"]["admits"], 1, "{doc}");
    assert_eq!(doc["admit_readiness"]["admits_nobody"], false);
    let exit = dispatch(&gate_args(&mixed), &AppConfig::default())
        .await
        .expect("dispatch");
    assert_eq!(exit, 0);
}
