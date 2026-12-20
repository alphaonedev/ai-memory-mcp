// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9954 / #10378 — check #10 of the certified enterprise-federation posture:
//! the peer server-cert pin file (`AI_MEMORY_FED_PEER_FINGERPRINTS`).
//!
//! Split out of `enterprise_federation_posture.rs` under the QUAL-10
//! submodule-over-bump rule (the `synchronous` / `backup_signing`
//! precedent).
//!
//! The row passes only when:
//! 1. The file parses, through the SAME resolver the runtime verifier uses
//!    (`tls::peer_fingerprint_map_from_value`), to the typed non-empty
//!    [`crate::tls::PinnedFingerprints`]. A refusal names the runtime's own
//!    reason, so doctor and runtime cannot disagree.
//! 2. At least one federation peer is configured (`AI_MEMORY_FED_QUORUM_PEERS`,
//!    split by `shared_source::canonical_peer_list`) AND every configured peer
//!    host (normalised through `tls::peer_url_host_key`, the same `ServerName`
//!    -> `server_name_host_key` path the runtime verifier uses) has at least
//!    one pin in the loaded map (#10378).

use std::collections::BTreeSet;

use super::{PostureCheck, check};
use crate::federation::shared_source::{PEERS_ENV, canonical_peer_list};
use crate::tls::FED_PEER_FINGERPRINTS_ENV;

const REQUIRED: &str = "<set> to a peer server-cert pin file that parses (non-empty `<host> \
                        <sha256-hex>` lines) and pins every configured federation peer host";
const REMEDIATION: &str = "set AI_MEMORY_FED_PEER_FINGERPRINTS to a `<host> <sha256-hex>` pin file covering every \
     peer in AI_MEMORY_FED_QUORUM_PEERS (#1678, #10378)";
const ACTUAL_UNSET: &str = "(unset)";

/// Read configured federation peer URLs from [`PEERS_ENV`] using the same
/// comma-splitter (`canonical_peer_list`) that `serve` and `doctor` share.
fn configured_peers_from_env() -> Result<Vec<String>, String> {
    match std::env::var(PEERS_ENV) {
        Ok(raw) => Ok(canonical_peer_list(&[raw])),
        Err(std::env::VarError::NotPresent) => Ok(Vec::new()),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{PEERS_ENV} is not valid UTF-8")),
    }
}

/// Check #10 — `AI_MEMORY_FED_PEER_FINGERPRINTS` names a pin file whose
/// content the runtime accepts AND that covers every configured peer (#9954,
/// #10378).
pub(super) fn check_peer_fingerprints() -> PostureCheck {
    let raw = std::env::var_os(FED_PEER_FINGERPRINTS_ENV);
    let (actual, pass) = match configured_peers_from_env() {
        Ok(peers) => peer_pin_row(raw.as_deref(), &peers),
        Err(err) => (err, false),
    };
    check(
        FED_PEER_FINGERPRINTS_ENV,
        REQUIRED,
        actual,
        pass,
        REMEDIATION,
    )
}

/// The row's `(actual, pass)` for one pin-file env value and one resolved
/// configured-peer list, read once by the caller: the runtime resolver decides
/// file validity, and every configured peer host (normalised by
/// `tls::peer_url_host_key`) must appear in the loaded pin map (#10378).
fn peer_pin_row(raw: Option<&std::ffi::OsStr>, peers: &[String]) -> (String, bool) {
    let pins = match crate::tls::peer_fingerprint_map_from_value(raw) {
        Ok(Some(pins)) => pins,
        Ok(None) => return (ACTUAL_UNSET.to_string(), false),
        Err(e) => return (format!("{e:#}"), false),
    };
    let path_display = std::path::Path::new(raw.unwrap_or_default()).display();
    let summary = format!(
        "{path_display}: {} host(s), {} pin(s)",
        pins.len(),
        pins.pin_count()
    );
    if peers.is_empty() {
        return (
            format!("{summary} — pins load, but no federation peer is configured"),
            false,
        );
    }

    let mut configured_hosts: BTreeSet<String> = BTreeSet::new();
    let mut unpinned_hosts: BTreeSet<String> = BTreeSet::new();
    for peer_url in peers {
        let host_key = match crate::tls::peer_url_host_key(peer_url) {
            Ok(k) => k,
            Err(e) => return (format!("{path_display}: {e:#}"), false),
        };
        if pins.get(&host_key).is_none() {
            unpinned_hosts.insert(host_key.clone());
        }
        configured_hosts.insert(host_key);
    }
    if !unpinned_hosts.is_empty() {
        let missing: Vec<&str> = unpinned_hosts.iter().map(String::as_str).collect();
        return (
            format!(
                "{path_display}: unpinned peer host(s): {}",
                missing.join(", ")
            ),
            false,
        );
    }

    let unused_hosts = pins
        .host_keys()
        .filter(|h| !configured_hosts.contains(*h))
        .count();
    if unused_hosts > 0 {
        return (
            format!("{summary}; note: {unused_hosts} pinned host(s) match no configured peer"),
            true,
        );
    }
    (summary, true)
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::evaluate;
    use super::super::tests::{EnvGuard, clear_all, env_lock, find, set_fully_hardened_env};
    use super::peer_pin_row;
    use crate::config::AppConfig;
    use crate::tls::FED_PEER_FINGERPRINTS_ENV;
    use crate::tls::pin_file_cases::{
        DEADLINE_MISS, Expect, build_cases, generated_fp_hex, loader_verdict, with_deadline,
    };

    /// Configured peer matching `pin_file_cases::build_cases` accepted files
    /// (which pin `peer.example` / `peer-a.example` / `peer-b.example` / `192.0.2.1`).
    fn matching_peers_for_case(name: &str) -> Vec<String> {
        match name {
            "two hosts, rotation, comments" => vec![
                "https://peer.example:9077".to_string(),
                "https://b.example:9077".to_string(),
            ],
            _ => vec!["https://peer.example:9077".to_string()],
        }
    }

    /// The doctor row's `(pass, actual)` for the env value `value` and peer
    /// list `peers`, bounded by the row deadline.
    fn doctor_row_with_peers(value: &std::ffi::OsStr, peers: Vec<String>) -> (bool, String) {
        let value = value.to_os_string();
        with_deadline(move || {
            let (actual, pass) = peer_pin_row(Some(&value), &peers);
            (pass, actual)
        })
        .unwrap_or_else(|| (false, DEADLINE_MISS.to_string()))
    }

    /// The runtime resolver's acceptance of the env value `value`.
    fn runtime_accepts(value: &std::ffi::OsStr) -> Result<bool, String> {
        let value = value.to_os_string();
        with_deadline(move || {
            crate::tls::peer_fingerprint_map_from_value(Some(&value))
                .map(|o| o.is_some())
                .map_err(|e| format!("{e:#}"))
        })
        .unwrap_or_else(|| Err(DEADLINE_MISS.to_string()))
    }

    /// The doctor row's `(pass, actual)` through the full posture evaluation
    /// under the env as it stands.
    fn doctor_row_current() -> (bool, String) {
        with_deadline(|| {
            let checks = evaluate(&AppConfig::default());
            let c = find(&checks, FED_PEER_FINGERPRINTS_ENV);
            (c.pass, c.actual.clone())
        })
        .unwrap_or_else(|| (false, DEADLINE_MISS.to_string()))
    }

    /// #9954 — the doctor row passes only on content the runtime accepts,
    /// and names the exact runtime reason on every refusal: empty,
    /// whitespace-only, comment-only, wrong length, wrong alphabet, wrong
    /// algorithm prefix, unreadable, a directory, a dangling symlink, a
    /// FIFO, bad UTF-8 and an oversized file are each FAIL.
    #[test]
    fn peer_pin_row_degenerate_table_9954() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut wrong = Vec::new();
        for case in build_cases(dir.path()) {
            let peers = matching_peers_for_case(case.name);
            let (pass, actual) = doctor_row_with_peers(case.path.as_os_str(), peers);
            let want = match &case.expect {
                Expect::Accept { hosts, pins } => (
                    true,
                    format!("{}: {hosts} host(s), {pins} pin(s)", case.path.display()),
                ),
                Expect::Refuse(reason) => (false, reason.clone()),
            };
            if (pass, actual.clone()) != want {
                wrong.push(format!(
                    "{}: got ({pass}, {actual:?}), want {want:?}",
                    case.name
                ));
            }
        }

        let default_peers = vec!["https://peer.example:9077".to_string()];
        let valid = dir.path().join("valid");
        let padded = format!("  {}  ", valid.display());
        for (name, value, want) in [
            ("empty value", String::new(), (false, "(unset)".to_string())),
            (
                "blank value",
                "   ".to_string(),
                (
                    false,
                    "failed to read peer fingerprint file from    : No such file or directory \
                     (os error 2)"
                        .to_string(),
                ),
            ),
            (
                "padded path",
                padded.clone(),
                (
                    false,
                    format!(
                        "failed to read peer fingerprint file from {padded}: No such file or \
                         directory (os error 2)"
                    ),
                ),
            ),
        ] {
            let got = doctor_row_with_peers(std::ffi::OsStr::new(&value), default_peers.clone());
            if got != want {
                wrong.push(format!("{name}: got {got:?}, want {want:?}"));
            }
        }
        let (actual, pass) = peer_pin_row(None, &default_peers);
        if (pass, actual.clone()) != (false, "(unset)".to_string()) {
            wrong.push(format!("unset: got ({pass}, {actual:?})"));
        }
        assert!(wrong.is_empty(), "doctor rows wrong:\n{}", wrong.join("\n"));
    }

    /// #9954 — agreement: over the same table (with matching peers), the
    /// doctor verdict equals the runtime loader's verdict equals the runtime
    /// resolver's verdict, row by row.
    #[test]
    fn peer_pin_row_agrees_with_runtime_9954() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cases: Vec<(String, std::ffi::OsString, Vec<String>)> = build_cases(dir.path())
            .into_iter()
            .map(|c| {
                let peers = matching_peers_for_case(c.name);
                (c.name.to_string(), c.path.into_os_string(), peers)
            })
            .collect();
        let valid = dir.path().join("valid");
        let default_peers = vec!["https://peer.example:9077".to_string()];
        cases.push(("blank value".into(), "   ".into(), default_peers.clone()));
        cases.push((
            "padded path".into(),
            format!(" {} ", valid.display()).into(),
            default_peers,
        ));
        let mut disagree = Vec::new();
        for (name, value, peers) in cases {
            let (doctor_pass, actual) = doctor_row_with_peers(&value, peers);
            let runtime = runtime_accepts(&value);
            let loader = loader_verdict(std::path::Path::new(&value));
            let runtime_pass = runtime == Ok(true);
            let loader_pass = matches!(loader, Expect::Accept { .. });
            if doctor_pass != runtime_pass || doctor_pass != loader_pass {
                disagree.push(format!(
                    "{name}: doctor ({doctor_pass}, {actual:?}) runtime {runtime:?} loader {loader:?}"
                ));
            }
        }
        assert!(
            disagree.is_empty(),
            "doctor and runtime disagree:\n{}",
            disagree.join("\n")
        );
    }

    /// #10378 — pin-file row checks pins against configured federation peers:
    /// - no peers configured -> FAIL (`pins load, but no federation peer is configured`)
    /// - unrelated pinned host only -> FAIL naming the unpinned peer host(s)
    /// - one of two peers unpinned -> FAIL naming only the missing host
    /// - all peers pinned (host:port, UPPERCASE, trailing-dot, IPv6) -> PASS
    /// - all peers pinned + extra unused host -> PASS with honest note in `actual`
    #[test]
    fn peer_pin_row_checks_configured_peers_10378() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fp_a = generated_fp_hex(b"10378-a");
        let fp_b = generated_fp_hex(b"10378-b");
        let fp_v6 = generated_fp_hex(b"10378-v6");
        let fp_dot = generated_fp_hex(b"10378-dot");

        let single_path = dir.path().join("single.pins");
        std::fs::write(&single_path, format!("peer-a.example {fp_a}\n")).expect("write single");

        let multi_path = dir.path().join("multi.pins");
        std::fs::write(
            &multi_path,
            format!(
                "peer-a.example {fp_a}\npeer-b.example {fp_b}\n2001:db8::1 {fp_v6}\npeer-dot.example. {fp_dot}\n"
            ),
        )
        .expect("write multi");

        let s_disp = single_path.display();
        let m_disp = multi_path.display();

        let cases: [(&str, &std::path::Path, &[&str], bool, String); 8] = [
            (
                "no peers configured",
                &single_path,
                &[],
                false,
                format!(
                    "{s_disp}: 1 host(s), 1 pin(s) — pins load, but no federation peer is configured"
                ),
            ),
            (
                "pins only for unrelated host",
                &single_path,
                &["https://real-peer.example:9077"],
                false,
                format!("{s_disp}: unpinned peer host(s): real-peer.example"),
            ),
            (
                "one of two peers unpinned",
                &single_path,
                &[
                    "https://peer-a.example:9077",
                    "https://peer-missing.example:9077",
                ],
                false,
                format!("{s_disp}: unpinned peer host(s): peer-missing.example"),
            ),
            (
                "single peer pinned exact",
                &single_path,
                &["https://peer-a.example:9077"],
                true,
                format!("{s_disp}: 1 host(s), 1 pin(s)"),
            ),
            (
                "host:port + uppercase folds to pinned lowercase host",
                &single_path,
                &["https://PEER-A.EXAMPLE:8443/sync"],
                true,
                format!("{s_disp}: 1 host(s), 1 pin(s)"),
            ),
            (
                "all peers pinned incl ipv6 and trailing dot",
                &multi_path,
                &[
                    "https://peer-a.example:9077",
                    "https://PEER-B.EXAMPLE:9077",
                    "https://[2001:0db8::1]:9077",
                    "https://peer-dot.example.:9077",
                ],
                true,
                format!("{m_disp}: 4 host(s), 4 pin(s)"),
            ),
            (
                "all peers pinned with extra unused pins notes unused count",
                &multi_path,
                &["https://peer-a.example:9077"],
                true,
                format!(
                    "{m_disp}: 4 host(s), 4 pin(s); note: 3 pinned host(s) match no configured peer"
                ),
            ),
            (
                "unpinned trailing-dot host is distinct from bare host",
                &single_path,
                &["https://peer-a.example.:9077"],
                false,
                format!("{s_disp}: unpinned peer host(s): peer-a.example."),
            ),
        ];

        for (name, path, peers, want_pass, want_actual) in cases {
            let peer_vec: Vec<String> = peers.iter().map(|s| (*s).to_string()).collect();
            let (got_actual, got_pass) = peer_pin_row(Some(path.as_os_str()), &peer_vec);
            assert_eq!(
                (got_pass, got_actual),
                (want_pass, want_actual),
                "case {name:?} mismatch"
            );
        }
    }

    /// #10378 — agreement: whenever `peer_pin_row` returns `pass == true`, the
    /// loaded `PinnedFingerprints` map contains a pin for every configured
    /// peer's runtime host key (`tls::peer_url_host_key`).
    #[test]
    fn peer_pin_row_pass_implies_runtime_covers_every_peer_10378() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("agree.pins");
        std::fs::write(
            &path,
            format!(
                "peer-1.example {}\n192.0.2.10 {}\n",
                generated_fp_hex(b"agree-1"),
                generated_fp_hex(b"agree-2")
            ),
        )
        .expect("write pins");
        let peers = vec![
            "https://PEER-1.EXAMPLE:9077".to_string(),
            "https://192.0.2.10:9077".to_string(),
        ];
        let (_actual, pass) = peer_pin_row(Some(path.as_os_str()), &peers);
        assert!(pass, "expected PASS when every peer host is pinned");
        let loaded = crate::tls::load_peer_fingerprint_map(&path).expect("load pins");
        for peer in &peers {
            let key = crate::tls::peer_url_host_key(peer).expect("host key");
            assert!(
                loaded.get(&key).is_some(),
                "runtime pin map must contain host key {key:?} for {peer:?}"
            );
        }
    }

    /// #9954 / #10378 — wiring through the full evaluation: the hardened
    /// fixture's pin file covers the fixture's configured peer, so the row
    /// passes; with the knob cleared the same row reads `(unset)` and fails.
    #[test]
    fn hardened_fixture_pin_file_is_valid_9954() {
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::enterprise_posture::peer_pins::tests::hardened_fixture_pin_file_is_valid_9954",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let fp_file = set_fully_hardened_env(&_g);
        let fp_path = fp_file
            .fingerprints_path()
            .expect("hardened fixture provides fingerprints file");
        assert_eq!(
            loader_verdict(fp_path),
            Expect::Accept { hosts: 1, pins: 1 }
        );
        assert_eq!(
            doctor_row_current(),
            (true, format!("{}: 1 host(s), 1 pin(s)", fp_path.display()))
        );
        clear_all(&_g);
        assert_eq!(doctor_row_current(), (false, "(unset)".to_string()));
    }
}
