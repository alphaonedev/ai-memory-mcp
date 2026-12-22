// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for skill read/export error classification (`#8834`,
//! extracted from `ai_memory::handlers::skills` for `#10749` Phase 3B).

use ai_memory::errors::msg;
use ai_memory::mcp::SkillReadClass as SkillReadError;

const ID: &str = "sk-8834";
const PATH: &str = "scripts/run.py";

#[test]
fn classify_maps_only_own_builder_text_8834() {
    let cases: [(String, Option<&str>, SkillReadError<'_>); 10] = [
        (msg::skill_not_found(ID), None, SkillReadError::NotFound),
        (
            msg::skill_digest_mismatch(ID),
            None,
            SkillReadError::DigestMismatch,
        ),
        (
            msg::skill_signature_invalid(ID),
            None,
            SkillReadError::SignatureInvalid,
        ),
        (
            msg::skill_signer_key_unavailable(ID),
            None,
            SkillReadError::SignerKeyUnavailable,
        ),
        (
            msg::skill_signature_missing(ID),
            None,
            SkillReadError::SignatureMissing,
        ),
        (
            msg::skill_resource_digest_mismatch("stored/other", ID),
            None,
            SkillReadError::ResourceIntegrity,
        ),
        (
            msg::SKILL_RESOURCE_PATH_REQUIRED.to_string(),
            Some(""),
            SkillReadError::ResourcePathRequired,
        ),
        (
            msg::skill_resource_not_found(ID, PATH),
            Some(PATH),
            SkillReadError::ResourceNotFound(PATH),
        ),
        (
            msg::skill_resource_reference_only(PATH),
            Some(PATH),
            SkillReadError::ResourceReferenceOnly(PATH),
        ),
        // A raw store error, and own text for a DIFFERENT skill id, are
        // outside the vocabulary: the sanitized 500.
        (
            "near \"SELECT\": syntax error in skills".to_string(),
            Some(PATH),
            SkillReadError::Internal,
        ),
    ];
    for (e, path, want) in cases {
        assert_eq!(SkillReadError::classify(&e, ID, path), want, "e={e}");
    }
    assert_eq!(
        SkillReadError::classify(&msg::skill_not_found("sk-other"), ID, None),
        SkillReadError::Internal
    );
}

/// #8834 (code LOW 3) — every loader refusal class renders one status and
/// one body on all four read routes (get, resource, export, compose), and
/// no body carries a stored resource path or decoder text.
#[test]
fn four_read_routes_render_one_status_and_body_per_class_8834() {
    use axum::http::StatusCode;
    const STORED: &str = "stored/secret-path.md";
    let classes: [(String, StatusCode, String); 7] = [
        (
            msg::skill_not_found(ID),
            StatusCode::NOT_FOUND,
            msg::skill_not_found(ID),
        ),
        (
            msg::skill_digest_mismatch(ID),
            StatusCode::BAD_REQUEST,
            msg::skill_digest_mismatch(ID),
        ),
        (
            msg::skill_signature_invalid(ID),
            StatusCode::BAD_REQUEST,
            msg::skill_signature_invalid(ID),
        ),
        (
            msg::skill_signature_missing(ID),
            StatusCode::BAD_REQUEST,
            msg::skill_signature_missing(ID),
        ),
        (
            msg::skill_resource_digest_mismatch(STORED, ID),
            StatusCode::BAD_REQUEST,
            msg::skill_integrity_failed(ID),
        ),
        (
            msg::zstd_decompress_resource(STORED, "bad frame"),
            StatusCode::INTERNAL_SERVER_ERROR,
            msg::INTERNAL_SERVER_ERROR.to_string(),
        ),
        (
            ai_memory::mcp::error_text::DB_ERROR_TEXT.to_string(),
            StatusCode::INTERNAL_SERVER_ERROR,
            msg::INTERNAL_SERVER_ERROR.to_string(),
        ),
    ];
    for (e, want_status, want_body) in classes {
        let routes = [
            (
                "get",
                ai_memory::handlers::skills::test_api::skill_read_status_text("get", &e, ID, None),
            ),
            (
                "resource",
                ai_memory::handlers::skills::test_api::skill_read_status_text(
                    "resource",
                    &e,
                    ID,
                    Some(PATH),
                ),
            ),
            (
                "export",
                ai_memory::handlers::skills::test_api::skill_export_failure_status(
                    &ai_memory::mcp::SkillExportFailure::Read {
                        skill_id: ID.to_owned(),
                        raw: e.clone(),
                    },
                ),
            ),
            (
                "compose",
                ai_memory::handlers::skills::test_api::skill_read_status_text(
                    "compose", &e, ID, None,
                ),
            ),
        ];
        for (route, (status, body)) in routes {
            assert_eq!(status, want_status, "route={route} e={e}");
            assert_eq!(body, want_body, "route={route} e={e}");
            assert!(!body.contains(STORED), "route={route}");
        }
    }
    // #9174 R2 — an export refusal is a 400 with its own fixed text, and
    // read-class text outside the vocabulary is the sanitized 500, never
    // forwarded.
    let own = "target_folder escapes the export root";
    assert_eq!(
        ai_memory::handlers::skills::test_api::skill_export_failure_status(
            &ai_memory::mcp::SkillExportFailure::Refused(own.to_owned())
        ),
        (StatusCode::BAD_REQUEST, own.to_owned())
    );
    assert_eq!(
        ai_memory::handlers::skills::test_api::skill_export_failure_status(
            &ai_memory::mcp::SkillExportFailure::Read {
                skill_id: ID.to_owned(),
                raw: format!("cannot write resource '{STORED}'"),
            }
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            msg::INTERNAL_SERVER_ERROR.to_owned()
        )
    );
}
