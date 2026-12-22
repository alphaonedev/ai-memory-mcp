// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Boot-time HNSW embedding loader shared by the HTTP daemon and MCP server.

use std::path::Path;

use crate::db;
use crate::url_display::db_path_display;

const M_HNSW_OPEN_ERR: &str =
    "HNSW boot warm-up: could not open DB; semantic index stays cold (#1579 B3)";
const M_HNSW_LOAD_ERR: &str =
    "HNSW boot warm-up: get_all_embeddings failed; semantic index stays cold (#1579 B3)";

/// #1579 B3 — read the boot warm-up entry set (every stored
/// embedding) over a private connection. Opened fresh so the boot
/// loader thread never touches the request-serving connection;
/// failures degrade to "no warm-up" with a WARN (the daemon keeps
/// serving keyword/FTS recall — the pre-#1579 failure posture).
pub(crate) fn load_boot_index_entries(
    db_path: &Path,
    // v1.0.0 #2167 §3.3 layer 1 — the active embedder fingerprint; the
    // boot seed set is filtered to it in SQL.
    active_space: &str,
    // v1.0.0 #2606 — the active embedder's vector width. The fingerprint
    // omits the dim, so without this a config-only dim change seeds the ANN
    // graph with two dim populations under one fingerprint.
    active_dim: usize,
) -> Option<Vec<(String, Vec<f32>)>> {
    let conn = match db::open(db_path) {
        Ok(c) => c,
        Err(e) => {
            let disp = db_path_display(db_path);
            tracing::warn!(db_path = %disp, err = %e, "{M_HNSW_OPEN_ERR}");
            return None;
        }
    };
    match db::get_all_embeddings(&conn, active_space, active_dim) {
        Ok(entries) => Some(entries),
        Err(e) => {
            tracing::warn!(err = %e, "{M_HNSW_LOAD_ERR}");
            None
        }
    }
}
