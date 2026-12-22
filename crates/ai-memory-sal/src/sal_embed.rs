// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic embedding CAS snapshot and skip-cache types
//! (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from
//! `crate::storage::embed_cas`, `crate::storage::embed_skip`, and
//! `crate::storage::embeddings_write` so existing callers compile unchanged.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Operation label for `update_embedding_if_document` (#8907).
pub const OP_UPDATE_EMBEDDING_IF_DOCUMENT: &str = "update_embedding_if_document";

/// Stored document bytes of one row, exactly as the columns hold them, so a
/// CAS compare against them is a byte compare (#8907).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentSnapshot {
    /// The `title` column.
    pub title: String,
    /// The `content` column (the stored bytes, not the decrypted text).
    pub content: String,
    /// The `encrypted_envelope` column; `None` is SQL NULL.
    pub envelope: Option<Vec<u8>>,
}

/// Why a row was remembered as unembeddable (#3344).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbedSkipReason {
    /// Envelope present but `crate::encryption::open_content` failed.
    Undecryptable,
    /// Resolved plaintext exceeds [`crate::embeddings::EMBED_MAX_BYTES`].
    Oversize,
}

impl EmbedSkipReason {
    /// Wire / SQL value. Keep in lockstep with the table CHECK.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Undecryptable => "undecryptable",
            Self::Oversize => "oversize",
        }
    }

    /// Parse a stored CHECK-constrained reason label.
    #[must_use]
    pub fn from_stored(raw: &str) -> Option<Self> {
        match raw {
            "undecryptable" => Some(Self::Undecryptable),
            "oversize" => Some(Self::Oversize),
            _ => None,
        }
    }
}

/// Minimum interval between full-table stale-marker walks (#3344 amendment 2).
pub const INVALIDATE_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Per-store amortisation of the `embed_skip` stale-marker walk.
pub struct EmbedSkipAmortisation {
    last_walk: Mutex<Option<Instant>>,
    walk_count: AtomicUsize,
}

impl Default for EmbedSkipAmortisation {
    fn default() -> Self {
        Self::new()
    }
}

impl EmbedSkipAmortisation {
    /// Fresh amortisation: the next scan walks.
    #[must_use]
    pub fn new() -> Self {
        Self {
            last_walk: Mutex::new(None),
            walk_count: AtomicUsize::new(0),
        }
    }

    /// True when a full-table stale walk should run.
    pub fn should_walk(&self) -> bool {
        let guard = match self.last_walk.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        match *guard {
            Some(t) => Instant::now().saturating_duration_since(t) >= INVALIDATE_MIN_INTERVAL,
            None => true,
        }
    }

    pub fn mark_walked(&self) {
        let mut guard = match self.last_walk.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *guard = Some(Instant::now());
    }

    pub fn bump_walk(&self) {
        self.walk_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Test pin: number of full-table stale-marker walks on this store.
    #[must_use]
    pub fn table_walk_count(&self) -> usize {
        self.walk_count.load(Ordering::Relaxed)
    }

    /// Number of completed stale-marker walks on this store instance.
    #[must_use]
    pub fn walk_count(&self) -> usize {
        self.walk_count.load(Ordering::Relaxed)
    }
}

/// Resolve the embeddable plaintext for a row: unencrypted content verbatim,
/// encrypted envelopes decrypted under `metadata.agent_id`, or `None` to skip
/// on decrypt failure (#1779 / #2317).
#[must_use]
pub fn resolve_embeddable_content(
    id: &str,
    content: String,
    envelope: Option<Vec<u8>>,
    metadata_json: &str,
) -> Option<String> {
    match envelope {
        None => Some(content),
        Some(env) => {
            let agent_id = serde_json::from_str::<serde_json::Value>(metadata_json)
                .ok()
                .as_ref()
                .and_then(|m| m.get("agent_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            match crate::encryption::open_content(&env, &agent_id) {
                Ok(plaintext) => Some(plaintext),
                Err(e) => {
                    tracing::warn!(
                        memory_id = %id,
                        error = %e,
                        "embed: skipping encrypted row whose envelope failed to decrypt — \
                         embedding its empty placeholder would overwrite a good store-time \
                         embedding (#1779)"
                    );
                    None
                }
            }
        }
    }
}

/// Refuse to stamp an empty or whitespace-only `embedding_space` on a vector (#3085).
///
/// # Errors
///
/// Returns an error naming `op` when `space` is empty or whitespace-only.
pub fn reject_unattributed_embedding_space(op: &str, space: &str) -> anyhow::Result<()> {
    if space.trim().is_empty() {
        anyhow::bail!(
            "{op}: refusing to stamp an EMPTY embedding_space on a vector (#3085). \
             An empty stamp is not a fingerprint and is not NULL, so the row would be \
             excluded from recall AND from every re-embed/heal scan — permanent, silent \
             semantic-recall loss. Pass the live embedder's space fingerprint, or leave \
             the row unembedded so the backfill re-derives it from the durable text."
        );
    }
    Ok(())
}

/// Skip-cache relation name (SSOT for the `embed_skip` table, #3344).
pub const EMBED_SKIP_TABLE: &str = "embed_skip";

/// Log the remembered-skip count ONCE per process (INFO, not per-row WARN).
pub fn log_remembered_once(count: i64) {
    static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if count <= 0 {
        return;
    }
    if LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    tracing::info!(
        skipped = count,
        "embedding backfill: {count} row(s) remembered as unembeddable under \
         current key material (#3344); skipped without re-scan. Restore the \
         decryption key to heal."
    );
}
