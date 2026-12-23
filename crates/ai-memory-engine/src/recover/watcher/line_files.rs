// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Line-file polling and dispatch helpers for the L3 substrate watcher
//! (`--host file:<path>`, issue #3587 U2).

use std::collections::HashMap;
use std::path::PathBuf;

use super::state::{HostTickOutcome, WatchConfig};
use crate::recover::RecoverReport;
use crate::recover::line_file::{self, LineFileState, WatchSource};

pub(super) fn poll_line_files_sqlite(
    db_path: &std::path::Path,
    cfg: &WatchConfig,
    file_states: &mut HashMap<PathBuf, LineFileState>,
) -> Vec<HostTickOutcome> {
    let mut out = Vec::with_capacity(cfg.line_files.len());
    for path in &cfg.line_files {
        let state = file_states.entry(path.clone()).or_default();
        let prev_offset = state.offset;
        let prev_ino = state.ino;
        match ingest_one_line_file(db_path, cfg, path, state) {
            Ok(report) => {
                let changed = report.lines_atomised > 0
                    || report.lines_skipped_dedup > 0
                    || report.lines_skipped_limit > 0
                    || !report.errors.is_empty()
                    || state.offset != prev_offset
                    || state.ino != prev_ino;
                if changed {
                    out.push(HostTickOutcome {
                        host: WatchSource::LineFile(path.clone()),
                        changed: true,
                        recover_report: Some(report),
                        error: None,
                    });
                } else {
                    out.push(HostTickOutcome::unchanged_file(path.clone()));
                }
            }
            Err(e) => out.push(HostTickOutcome {
                host: WatchSource::LineFile(path.clone()),
                changed: true,
                recover_report: None,
                error: Some(e.to_string()),
            }),
        }
    }
    out
}

fn ingest_one_line_file(
    db_path: &std::path::Path,
    cfg: &WatchConfig,
    path: &std::path::Path,
    state: &mut LineFileState,
) -> Result<RecoverReport, line_file::LineFileError> {
    #[cfg(feature = "sal")]
    if let Some(store) = cfg.store.as_ref() {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                return handle.block_on(line_file::ingest_line_file_store(
                    store.as_ref(),
                    path,
                    &cfg.agent_id,
                    cfg.namespace.as_deref(),
                    cfg.limit,
                    cfg.dry_run,
                    state,
                ));
            }
            Err(_) => {
                return Err(line_file::LineFileError(
                    "line-file SAL ingest requires a tokio runtime (no silent sqlite fallback)"
                        .to_string(),
                ));
            }
        }
    }
    line_file::ingest_line_file_sqlite(
        db_path,
        path,
        &cfg.agent_id,
        cfg.namespace.as_deref(),
        cfg.limit,
        cfg.dry_run,
        state,
    )
}
