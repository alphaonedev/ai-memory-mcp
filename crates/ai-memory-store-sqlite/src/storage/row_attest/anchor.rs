// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Compatibility re-export shim for [`crate::identity::row_attest_anchor`].

pub use crate::identity::row_attest_anchor::{
    ANCHOR_LAYOUT_VERSION, ANCHOR_MARKER_FILE, AnchorKey, AnchorLoad, KeyRefusal,
    MAX_ANCHOR_ENTRIES, SpanKeyRefusal, TrustAnchor, Unanchored,
};
