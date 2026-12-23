// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::federation::shared_source` (#10749 Phase 3C A13).

use std::ffi::OsString;

use ai_memory::federation::shared_source::{
    SERVE_PEERS_FLAG, SYNC_DAEMON_PEERS_FLAG, resolve_with,
};

const PEER_A: &str = "https://user:pw@peer-a.example.org:9077/fed";
const PEER_B: &str = "https://peer-b.example.org:9077";

#[allow(clippy::unnecessary_wraps)]
fn os(s: &str) -> Option<OsString> {
    Some(OsString::from(s))
}

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// #10079: the divergence text names the flag of the entry point that
/// refused, written out here so it cannot drift from the clap spelling.
#[test]
fn divergence_names_the_flag_of_each_entry_point_10065() {
    let text = |flag: &str| {
        format!(
            "{flag} names 1 peer(s) that differ from the 1 peer(s) of \
             AI_MEMORY_FED_QUORUM_PEERS: under the enterprise-federation posture the daemon \
             federates only with that key's peers; set {flag} to exactly the \
             AI_MEMORY_FED_QUORUM_PEERS value and restart"
        )
    };
    let cases: [(&'static str, &str); 2] = [
        (SERVE_PEERS_FLAG, "--quorum-peers"),
        (SYNC_DAEMON_PEERS_FLAG, "--peers"),
    ];
    for (flag_name, shown) in cases {
        let err = resolve_with(true, flag_name, &list(&[PEER_A]), os(PEER_B), None).unwrap_err();
        assert_eq!(err.to_string(), text(shown), "{flag_name}");
    }
    // The clap definitions take their long names from the same constants.
    let longs = |cmd: clap::Command| -> Vec<String> {
        cmd.get_arguments()
            .filter_map(|a| a.get_long().map(str::to_string))
            .collect()
    };
    let sync = longs(
        <ai_memory::cli::sync::SyncDaemonArgs as clap::Args>::augment_args(clap::Command::default()),
    );
    assert!(sync.contains(&"peers".to_string()), "{sync:?}");
    let serve = longs(
        <ai_memory::daemon_runtime::ServeArgs as clap::Args>::augment_args(clap::Command::default()),
    );
    assert!(serve.contains(&"quorum-peers".to_string()), "{serve:?}");
}
