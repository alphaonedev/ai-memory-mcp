// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #8907 / `#10830` (`ARCH-05`) — compare-and-set vector write of a
//! re-embed, dispatched directly through [`MemoryStoreBatchEmbed`] without
//! backend downcasting.

use ai_memory_sal::sal_embed::DocumentSnapshot;
use ai_memory_sal::{MemoryStore, StoreError, StoreResult};

/// Operation label for [`update_embedding_if_document`].
pub(crate) use ai_memory_sal::sal_embed::OP_UPDATE_EMBEDDING_IF_DOCUMENT;

fn unsupported(op: &str) -> StoreError {
    StoreError::InvalidInput {
        detail: format!("{op}: this store has no conditional vector write (#8907)"),
    }
}

/// The stored document bytes of row `id` (`None` when absent).
///
/// # Errors
/// The adapter's read error, or [`StoreError::InvalidInput`] for a store
/// without conditional vector write support.
pub async fn read_document_snapshot(
    store: &dyn MemoryStore,
    id: &str,
) -> StoreResult<Option<DocumentSnapshot>> {
    match store.read_document_snapshot(id).await {
        Err(StoreError::UnsupportedCapability { .. }) => Err(unsupported("read_document_snapshot")),
        other => other,
    }
}

/// ONE conditional statement: the vector lands only while row `id` still
/// holds `expected`. Returns the rows affected (`0` = the document moved on;
/// nothing was written, so no other writer's vector is erased).
///
/// # Errors
/// The adapter's write error, or [`StoreError::InvalidInput`] for a store
/// without conditional vector write support.
pub async fn update_embedding_if_document(
    store: &dyn MemoryStore,
    id: &str,
    embedding: &[f32],
    space: &str,
    expected: &DocumentSnapshot,
) -> StoreResult<u64> {
    match store
        .update_embedding_if_document(id, embedding, space, expected)
        .await
    {
        Err(StoreError::UnsupportedCapability { .. }) => {
            Err(unsupported(OP_UPDATE_EMBEDDING_IF_DOCUMENT))
        }
        other => other,
    }
}
