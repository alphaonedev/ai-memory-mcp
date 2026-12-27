// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L4 constructor for [`crate::identity::attest::ImportedLinkClaim`] from
//! [`crate::portability::dto::ArchivedMemoryLinkDto`], keeping `identity` (L1)
//! free of any upward dependency on `portability` (L4).

use crate::identity::attest::ImportedLinkClaim;
use crate::portability::dto::ArchivedMemoryLinkDto;

/// The claim of an `archived_memory_links` bundle row.
#[must_use]
pub fn imported_link_claim_of_archived(link: &ArchivedMemoryLinkDto) -> ImportedLinkClaim<'_> {
    ImportedLinkClaim {
        attest_level: link.attest_level.as_deref(),
        signature: link.signature.as_ref().map(|s| s.0.as_slice()),
        signable: crate::identity::sign::SignableLink {
            src_id: &link.source_id,
            dst_id: &link.target_id,
            relation: &link.relation,
            observed_by: link.observed_by.as_deref(),
            created_at: Some(link.created_at.as_str()),
            valid_from: link.valid_from.as_deref(),
            valid_until: link.valid_until.as_deref(),
        },
        source_cid: link.source_cid.as_deref(),
        target_cid: link.target_cid.as_deref(),
    }
}
