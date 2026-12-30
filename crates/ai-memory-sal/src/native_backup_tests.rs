// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn native_backup_verify_errors_and_helpers_exhaustive_cov() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let sk_seed: [u8; 32] = Sha256::digest(uuid::Uuid::new_v4().as_bytes()).into();
    let other_seed: [u8; 32] = Sha256::digest(uuid::Uuid::new_v4().as_bytes()).into();
    let sk = SigningKey::from_bytes(&sk_seed);
    let other_sk = SigningKey::from_bytes(&other_seed);
    let vk = sk.verifying_key();

    let data_bytes = b"PGCOPY\n\xff\r\n\0seg1";
    let seg_sha = hex::encode(Sha256::digest(data_bytes));
    let mut body = NativeDumpBody {
        domain: PG_BACKUP_DOMAIN.to_string(),
        backend: PG_BACKUP_BACKEND.to_string(),
        layout_version: PG_BACKUP_LAYOUT_VERSION,
        schema_version: 112,
        tables: vec![TableSegment {
            schema: "public".into(),
            name: "memories".into(),
            columns: vec![ColumnSpec {
                name: "embedding".into(),
                type_name: "vector".into(),
                type_mod: Some(384),
            }],
            rows: 1,
            offset: 0,
            len: data_bytes.len() as u64,
            sha256: seg_sha.clone(),
        }],
        sequences: vec![],
        exclusions: vec![],
        data_len: data_bytes.len() as u64,
        data_sha256: seg_sha,
        created_at: "2026-12-30T00:00:00Z".into(),
        embedding_dim: None,
    };
    assert_eq!(body.tables[0].qualified(), "public.memories");
    assert_eq!(body.resolved_embedding_dim(), Some(384));
    body.embedding_dim = Some(768);
    assert_eq!(body.resolved_embedding_dim(), Some(768));

    let sign_body = |b: &NativeDumpBody, signer: &SigningKey| -> Vec<u8> {
        let payload = serde_json::to_vec(b).expect("ser body");
        let sig = signer.sign(&signed_message(&payload));
        let b64 = base64::engine::general_purpose::STANDARD;
        serde_json::to_vec(&SignedPgManifest {
            domain: PG_BACKUP_DOMAIN.to_string(),
            payload_b64: b64.encode(&payload),
            signature_b64: b64.encode(sig.to_bytes()),
            signer: "op-test".into(),
        })
        .expect("ser manifest")
    };

    let data_path = dir.path().join("ok.pgdata");
    std::fs::write(&data_path, data_bytes).expect("write data");
    let good_manifest = sign_body(&body, &sk);
    let verified = verify_pg_backup(
        &good_manifest,
        std::fs::File::open(&data_path).expect("open"),
        &vk,
    )
    .expect("verify ok");
    assert_eq!(verified.body().schema_version, 112);

    // Wrong anchor -> BadSignature
    assert!(matches!(
        verify_pg_manifest(&good_manifest, &other_sk.verifying_key()),
        Err(NativeBackupError::BadSignature)
    ));
    // Malformed manifest
    assert!(matches!(
        verify_pg_manifest(b"{bad", &vk),
        Err(NativeBackupError::ManifestMalformed { .. })
    ));
    // Unknown outer domain & unsigned
    let bad_outer = serde_json::to_vec(&SignedPgManifest {
        domain: "wrong/domain".into(),
        payload_b64: String::new(),
        signature_b64: String::new(),
        signer: String::new(),
    })
    .expect("ser");
    assert!(matches!(
        verify_pg_manifest(&bad_outer, &vk),
        Err(NativeBackupError::UnknownDomain { .. })
    ));
    let unsigned = serde_json::to_vec(&SignedPgManifest {
        domain: PG_BACKUP_DOMAIN.into(),
        payload_b64: "e30=".into(),
        signature_b64: String::new(),
        signer: String::new(),
    })
    .expect("ser");
    assert!(matches!(
        verify_pg_manifest(&unsigned, &vk),
        Err(NativeBackupError::Unsigned)
    ));

    // Inner domain / cross-backend / unknown layout
    let mut b_dom = body.clone();
    b_dom.domain = "wrong/inner".into();
    assert!(matches!(
        verify_pg_manifest(&sign_body(&b_dom, &sk), &vk),
        Err(NativeBackupError::UnknownDomain { .. })
    ));
    let mut b_back = body.clone();
    b_back.backend = "sqlite".into();
    assert!(matches!(
        verify_pg_manifest(&sign_body(&b_back, &sk), &vk),
        Err(NativeBackupError::CrossBackend { .. })
    ));
    let mut b_lay = body.clone();
    b_lay.layout_version = 99;
    assert!(matches!(
        verify_pg_manifest(&sign_body(&b_lay, &sk), &vk),
        Err(NativeBackupError::UnknownLayout { version: 99 })
    ));

    // Truncated data file
    let short_path = dir.path().join("short.pgdata");
    std::fs::write(&short_path, b"tiny").expect("write short");
    assert!(matches!(
        verify_pg_backup(
            &good_manifest,
            std::fs::File::open(&short_path).expect("open"),
            &vk
        ),
        Err(NativeBackupError::Truncated { .. })
    ));
    // Non-contiguous segment layout
    let mut b_gap = body.clone();
    b_gap.tables[0].offset = 1;
    assert!(matches!(
        verify_pg_backup(
            &sign_body(&b_gap, &sk),
            std::fs::File::open(&data_path).expect("open"),
            &vk
        ),
        Err(NativeBackupError::SegmentLayout { .. })
    ));
    // Per-table digest mismatch
    let mut b_tbad = body.clone();
    b_tbad.tables[0].sha256 = "0".repeat(64);
    assert!(matches!(
        verify_pg_backup(
            &sign_body(&b_tbad, &sk),
            std::fs::File::open(&data_path).expect("open"),
            &vk
        ),
        Err(NativeBackupError::DigestMismatch { .. })
    ));
    // Whole-file digest mismatch
    let mut b_dbad = body.clone();
    b_dbad.data_sha256 = "0".repeat(64);
    assert!(matches!(
        verify_pg_backup(
            &sign_body(&b_dbad, &sk),
            std::fs::File::open(&data_path).expect("open"),
            &vk
        ),
        Err(NativeBackupError::DataDigestMismatch)
    ));

    // Exercise Display for remaining error variants
    for err in [
        NativeBackupError::ManifestTooLarge { len: 999 },
        NativeBackupError::RowCountMismatch {
            table: "t".into(),
            expected: 2,
            actual: 1,
        },
        NativeBackupError::SchemaMismatch {
            artifact: 111,
            target: 112,
        },
        NativeBackupError::CatalogMismatch { detail: "d".into() },
        NativeBackupError::TargetNotEmpty { table: "t".into() },
        NativeBackupError::InsufficientPrivilege,
        NativeBackupError::ActiveTriggerOrRule {
            table: "t".into(),
            kind: "trigger".into(),
            name: "n".into(),
        },
    ] {
        assert!(!err.to_string().is_empty());
    }
}
