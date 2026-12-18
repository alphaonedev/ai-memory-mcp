// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Refused-probe audit-unrecorded and admin-header-trust tests (#9175 / #9947).

use super::probe_refused_section;
use crate::egress::{EgressClass, InferenceEgressMode};

#[test]
fn refused_probe_reports_an_unrecorded_refusal_in_the_note_9175() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join(format!(
            "doctor-audit-unrecorded-9175-{}",
            uuid::Uuid::new_v4()
        ));
    std::fs::create_dir_all(&dir).expect("mkdir scratch");
    let missing = dir.join("vanished.db");
    let target = "https://llm.example.invalid/v1";
    let section = probe_refused_section(
        "llm_reachability",
        "LLM",
        Vec::new(),
        target,
        InferenceEgressMode::Deny,
        "posture refused (#9175 fixture)".to_string(),
        (EgressClass::InferenceLlm, Some(&missing)),
    );
    let expected = format!(
        "inference-egress signed refusal NOT recorded (db open failed) for {} target={}: \
         {}: {}",
        EgressClass::InferenceLlm.as_str(),
        crate::url_display::url_origin(target),
        crate::storage::MISSING_DATABASE_REFUSAL,
        missing.display(),
    );
    let note = section.note.expect("a refused probe carries a note");
    assert!(
        note.ends_with(&format!(" {expected}")),
        "#9175 D-L2: the unrecorded refusal is on doctor's report, exact text: {note}"
    );
    assert!(!missing.exists(), "#9175: the audit open creates no file");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_identity_shares_admin_header_trust_boot_refusal_9947() {
    use super::identity_admin_header_trust_refusal_9947;
    use crate::config::HttpIdentityMode;
    use crate::handlers::admin_role::{
        AdminHeaderTrustBootInputs, admin_header_trust_boot_refusal,
    };

    for posture_engaged in [false, true] {
        for header_trust_enabled in [false, true] {
            for mode in [
                HttpIdentityMode::Off,
                HttpIdentityMode::Advisory,
                HttpIdentityMode::Enforce,
            ] {
                for mtls_allowlist_len in [0usize, 1, 2, 16] {
                    for enrolled in [0usize, 1, 100] {
                        let doctor_verdict = identity_admin_header_trust_refusal_9947(
                            posture_engaged,
                            header_trust_enabled,
                            mtls_allowlist_len,
                            mode,
                            enrolled,
                        );
                        let boot_verdict =
                            admin_header_trust_boot_refusal(AdminHeaderTrustBootInputs {
                                posture_engaged,
                                header_trust_enabled,
                                mtls_allowlist_len,
                                attested_identity_enforced: mode == HttpIdentityMode::Enforce,
                                agent_api_key_count: enrolled,
                            });
                        assert_eq!(
                            doctor_verdict, boot_verdict,
                            "#9947 doctor/boot parity mismatch for posture={posture_engaged} \
                             trust={header_trust_enabled} mode={mode:?} \
                             allowlist={mtls_allowlist_len} enrolled={enrolled}"
                        );
                    }
                }
            }
        }
    }
}
