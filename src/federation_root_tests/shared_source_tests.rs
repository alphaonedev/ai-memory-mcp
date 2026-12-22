// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Root-crate `shared_source` test checking clap flag parity with `cli::sync` and `daemon_runtime`.

#[cfg(test)]
mod tests {
    use crate::federation::shared_source::{SERVE_PEERS_FLAG, SYNC_DAEMON_PEERS_FLAG};

    #[test]
    fn divergence_names_the_flag_of_each_entry_point_10065() {
        use clap::Args as _;
        let longs = |cmd: clap::Command| -> Vec<String> {
            cmd.get_arguments()
                .filter_map(|a| a.get_long().map(str::to_string))
                .collect()
        };
        let sync = longs(crate::cli::sync::SyncDaemonArgs::augment_args(
            clap::Command::default(),
        ));
        assert!(sync.contains(&"peers".to_string()), "{sync:?}");
        let serve = longs(crate::daemon_runtime::ServeArgs::augment_args(
            clap::Command::default(),
        ));
        assert!(serve.contains(&"quorum-peers".to_string()), "{serve:?}");
        assert_eq!(SERVE_PEERS_FLAG, "quorum-peers");
        assert_eq!(SYNC_DAEMON_PEERS_FLAG, "peers");
    }
}
