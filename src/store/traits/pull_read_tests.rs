// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Default-arm pull-read tests for [`super::MemoryStore`].

use crate::store::MemoryStoreFederation;
use crate::store::StoreError;
use crate::store::mod_tests::MinimalStore;

#[tokio::test]
async fn default_list_memories_updated_since_unsupported() {
    let s = MinimalStore;
    let err = s.list_memories_updated_since(None, 10).await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}
