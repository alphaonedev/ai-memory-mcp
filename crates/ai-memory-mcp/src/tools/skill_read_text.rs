// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9174 R2 — the ONE closed vocabulary of a skill read or export failure,
//! shared by the HTTP routes and the MCP tools.
//!
//! The substrate error text is NEVER rendered. [`SkillReadClass::classify`]
//! only compares it with the text our own builders produce for this request's
//! `skill_id` (and the CALLER's resource path); [`SkillReadClass::caller_text`]
//! then rebuilds the caller text from those builders, so nothing the store
//! returned (SQL fragments, a decoder message, a stored resource path) reaches
//! a caller. The HTTP routes map the class to a status; the MCP export tool
//! renders the same [`SkillReadClass::caller_text`], so the two surfaces are
//! byte-identical by construction (#3762), not by a parity habit.

/// The closed class of a skill read failure. A resource-path variant borrows
/// the CALLER's request path, never the store's text.
pub use crate::models::protocol_names::SkillReadClass;

#[cfg(test)]
mod tests {
    use super::SkillReadClass;
    use crate::errors::msg;

    const ID: &str = "skill-read-text-9174";

    /// Every class renders exactly one fixed text, and a stored-path or SQL
    /// fragment in the raw text never reaches it.
    #[test]
    fn every_class_renders_its_builder_text_9174() {
        let marker = "STORED-PATH-MARKER-9174/../../etc";
        let cases: [(String, String); 7] = [
            (msg::skill_not_found(ID), msg::skill_not_found(ID)),
            (
                msg::skill_digest_mismatch(ID),
                msg::skill_digest_mismatch(ID),
            ),
            (
                msg::skill_signature_invalid(ID),
                msg::skill_signature_invalid(ID),
            ),
            (
                msg::skill_signer_key_unavailable(ID),
                msg::skill_signer_key_unavailable(ID),
            ),
            (
                format!(
                    "{}: resource {marker} digest mismatch",
                    msg::SKILL_INTEGRITY_FAILED
                ),
                msg::skill_integrity_failed(ID),
            ),
            (
                format!("{}{marker}", msg::ZSTD_DECOMPRESS_PREFIX),
                msg::INTERNAL_SERVER_ERROR.to_owned(),
            ),
            (
                format!("no such table: {marker}"),
                msg::INTERNAL_SERVER_ERROR.to_owned(),
            ),
        ];
        for (raw, want) in cases {
            let text = SkillReadClass::classify(&raw, ID, None).caller_text(ID);
            assert_eq!(text, want, "raw {raw:?}");
            assert!(
                !text.contains(marker),
                "stored text reached the caller: {text}"
            );
        }
        assert_eq!(
            SkillReadClass::classify(&msg::skill_signature_missing(ID), ID, None).caller_text(ID),
            msg::skill_signature_missing(ID),
        );
    }
}
