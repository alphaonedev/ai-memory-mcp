// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

use super::bundle_tests::{insert_mem, link_unsigned, open_tmp_db};
use super::signing::{bytes_to_hex, hex_sha256, hex_to_bytes};
use super::ustar::{USTAR_BLOCK_SIZE, read_octal_size, write_octal};
use super::verify::verify_edge_envelope;
use super::*;
use crate::models::MemoryKind;

#[test]
fn canonical_signed_bytes_is_stable() {
    let m = Manifest {
        schema_version: 1,
        memory_id: "abc".into(),
        generated_at: "2026-01-01T00:00:00Z".into(),
        include_reflections: true,
        include_transcripts: false,
        files: vec![
            ManifestFile {
                path: "a.json".into(),
                size: 5,
                sha256: "ff".into(),
            },
            ManifestFile {
                path: "b.json".into(),
                size: 10,
                sha256: "ee".into(),
            },
        ],
        signer_agent_id: None,
        signature: None,
    };
    let a = canonical_signed_bytes(&m);
    let b = canonical_signed_bytes(&m);
    assert_eq!(a, b);
    let s = String::from_utf8(a).unwrap();
    assert!(s.contains("a.json:5:ff"));
    assert!(s.contains("b.json:10:ee"));
    assert!(s.contains("memory_id:abc"));
}

#[test]
fn build_chain_includes_ancestors_when_reflections_requested() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let d0 = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let d1 = insert_mem(&conn, "ns", 1, MemoryKind::Reflection);
    let d2 = insert_mem(&conn, "ns", 2, MemoryKind::Reflection);
    link_unsigned(&conn, &d2, &d1);
    link_unsigned(&conn, &d1, &d0);
    let args = ExportForensicBundleArgs {
        memory_id: d2.clone(),
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let files = build_files(&conn, &args, Some("2026-01-01T00:00:00Z")).expect("build");
    for id in [&d0, &d1, &d2] {
        let key = format!("memories/{id}.json");
        assert!(
            files.contains_key(&key),
            "depth-2 chain must include all ancestors; missing {key}"
        );
    }
    // Two reflects_on edges in the chain → two edge files.
    let edge_count = files.keys().filter(|k| k.starts_with("edges/")).count();
    assert_eq!(edge_count, 2, "expected 2 reflects_on edges");
}

#[test]
fn build_chain_excludes_ancestors_without_reflections_flag() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let d0 = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let d1 = insert_mem(&conn, "ns", 1, MemoryKind::Reflection);
    link_unsigned(&conn, &d1, &d0);
    let args = ExportForensicBundleArgs {
        memory_id: d1.clone(),
        include_reflections: false,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let files = build_files(&conn, &args, Some("2026-01-01T00:00:00Z")).expect("build");
    assert!(files.contains_key(&format!("memories/{d1}.json")));
    assert!(
        !files.contains_key(&format!("memories/{d0}.json")),
        "ancestor must be excluded when --include-reflections is unset"
    );
}

#[test]
fn verify_detects_missing_file_from_bundle() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let d0 = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let d1 = insert_mem(&conn, "ns", 1, MemoryKind::Reflection);
    link_unsigned(&conn, &d1, &d0);
    let args = ExportForensicBundleArgs {
        memory_id: d1.clone(),
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let bundle_path = tmp.path().join("bundle.tar");
    build(&conn, &args, &bundle_path, Some("2026-01-01T00:00:00Z")).expect("build");

    let bytes = fs::read(&bundle_path).expect("read");
    let mut files = read_ustar(&bytes).expect("parse");
    let memory_key = files
        .keys()
        .find(|k| k.starts_with("memories/") && k.contains(&d0))
        .expect("ancestor entry present")
        .clone();
    files.remove(&memory_key);
    let new_bytes = pack_to_vec(&files).expect("repack");
    fs::write(&bundle_path, &new_bytes).expect("write");

    let report = verify(&bundle_path).expect("verify");
    assert!(!report.ok, "missing file must fail verification");
    assert!(report.missing_files.contains(&memory_key));
}

#[test]
fn hex_round_trip() {
    let bytes = vec![0u8, 0x0f, 0xa1, 0xff];
    let hex = bytes_to_hex(&bytes);
    assert_eq!(hex, "000fa1ff");
    assert_eq!(hex_to_bytes(&hex).unwrap(), bytes);
}

#[test]
fn hex_to_bytes_rejects_odd_length() {
    assert!(hex_to_bytes("abc").is_err());
}

#[test]
fn ustar_rejects_long_paths() {
    let mut files = BTreeMap::new();
    // 101-char name — must error.
    files.insert("a".repeat(101), b"x".to_vec());
    assert!(pack_to_vec(&files).is_err());
}

#[test]
fn hex_to_bytes_rejects_invalid_pair() {
    // #1891 — non-hex ASCII is now rejected by the up-front hex-digit guard
    // (before any pair slicing), so the error names the non-hex content.
    let err = hex_to_bytes("zz").unwrap_err();
    assert!(format!("{err:#}").contains("non-hex characters"));
}

/// #1891 — non-ASCII / multi-byte input must be rejected as an error, NOT
/// panic via `&s[i..i+2]` slicing across a UTF-8 char boundary. The input
/// comes from attacker-controlled `edges/*.json` `signature_hex`.
#[test]
fn hex_to_bytes_rejects_non_ascii_without_panic() {
    // "a\u{e9}a" is 4 bytes; a byte-range slice [0..2] would cut the 'é'.
    for evil in ["a\u{e9}a", "\u{e9}\u{e9}", "g\u{1f4a9}", "  "] {
        assert!(
            hex_to_bytes(evil).is_err(),
            "non-hex input {evil:?} must error, not panic"
        );
    }
}

#[test]
fn hex_sha256_stable_for_same_input() {
    let a = hex_sha256(b"hello world");
    let b = hex_sha256(b"hello world");
    assert_eq!(a, b);
    // Known fixed property: 64 hex chars
    assert_eq!(a.len(), 64);
    assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn read_octal_size_parses_padded_field() {
    let mut field = [0u8; 12];
    write_octal(&mut field, 256, 11);
    let parsed = read_octal_size(&field).unwrap();
    assert_eq!(parsed, 256);
}

#[test]
fn read_octal_size_empty_returns_zero() {
    let field = [0u8; 12];
    // All zeros after octal write of 0 produces "00000000000\0".
    let parsed = read_octal_size(&field).unwrap();
    assert_eq!(parsed, 0);
}

#[test]
fn read_octal_size_garbage_returns_error_or_zero() {
    // Field starts with non-digit garbage — trim removes it, empty -> 0.
    let field = b"  \0\0\0\0\0\0\0\0\0\0";
    let parsed = read_octal_size(field).unwrap();
    assert_eq!(parsed, 0);
}

#[test]
fn ustar_pack_unpack_empty_files_map() {
    let files: BundleFiles = BTreeMap::new();
    let bytes = pack_to_vec(&files).unwrap();
    let parsed = read_ustar(&bytes).unwrap();
    assert!(parsed.is_empty());
}

#[test]
fn ustar_pack_unpack_handles_block_aligned_body() {
    let mut files = BundleFiles::new();
    // Exactly 512 bytes — no padding inside record.
    files.insert("aligned.bin".to_string(), vec![b'A'; 512]);
    let bytes = pack_to_vec(&files).unwrap();
    let parsed = read_ustar(&bytes).unwrap();
    assert_eq!(parsed.get("aligned.bin").unwrap().len(), 512);
}

#[test]
fn read_ustar_stops_on_zero_block() {
    // Empty zero block at the start -> empty map.
    let bytes = vec![0u8; 1024];
    let parsed = read_ustar(&bytes).unwrap();
    assert!(parsed.is_empty());
}

#[test]
fn canonical_signed_bytes_excludes_signature_fields() {
    // canonical_signed_bytes must not include `signer_agent_id` or
    // `signature` so re-signing produces the same canonical input.
    let mut m1 = Manifest {
        schema_version: 1,
        memory_id: "abc".into(),
        generated_at: "2026-01-01T00:00:00Z".into(),
        include_reflections: true,
        include_transcripts: false,
        files: vec![ManifestFile {
            path: "a.json".into(),
            size: 5,
            sha256: "ff".into(),
        }],
        signer_agent_id: None,
        signature: None,
    };
    let bytes_unsigned = canonical_signed_bytes(&m1);
    m1.signer_agent_id = Some("alice".into());
    m1.signature = Some("0xdead".into());
    let bytes_signed = canonical_signed_bytes(&m1);
    assert_eq!(
        bytes_unsigned, bytes_signed,
        "signer fields must not affect canonical signed bytes"
    );
}

#[test]
fn bytes_to_hex_empty_returns_empty_string() {
    assert_eq!(bytes_to_hex(&[]), "");
}

#[test]
fn hex_to_bytes_empty_returns_empty_vec() {
    let v = hex_to_bytes("").unwrap();
    assert!(v.is_empty());
}

#[test]
fn write_octal_zero_value_is_padded() {
    let mut field = [0u8; 8];
    write_octal(&mut field, 0, 7);
    assert_eq!(&field[..7], b"0000000");
    assert_eq!(field[7], 0);
}

#[test]
fn read_ustar_truncated_body_rejected() {
    // Build a single-file archive and truncate it mid-body.
    let mut files = BundleFiles::new();
    files.insert("x.txt".to_string(), b"hello".to_vec());
    let bytes = pack_to_vec(&files).unwrap();
    // Truncate at 520 bytes (just past header, body is incomplete).
    let truncated = &bytes[..516];
    let err = read_ustar(truncated).unwrap_err();
    let s = format!("{err}");
    assert!(s.contains("extends beyond"));
}

#[test]
fn verify_returns_error_for_missing_bundle_path() {
    let p = std::path::Path::new("/this/does/not/exist/bundle.tar");
    assert!(verify(p).is_err());
}

/// #1250 — regression: a tar header that declares a body size
/// above the hard cap MUST be refused with a typed error rather
/// than wrapping `pos + size` and panicking on the subsequent
/// slice. The pre-#1250 implementation panicked with `index out
/// of bounds` on a crafted oversize entry; the new path rejects
/// via the `MAX_TAR_ENTRY_BYTES` ceiling.
#[test]
fn read_ustar_rejects_oversize_entry_1250() {
    // Build a header by hand. The body size lives at offset
    // 124..136. Fill it with the largest legal 12-byte octal value
    // — 11 octal digits + a terminating space (ustar convention).
    // That decodes to (8^11 - 1) ≈ 8.6 GB, well over
    // `MAX_TAR_ENTRY_BYTES` and, critically, large enough that
    // pre-fix `pos + size` arithmetic would have overflowed on
    // 32-bit and saturated near `usize::MAX` on 64-bit, defeating
    // the `> bytes.len()` guard.
    let mut header = [0u8; USTAR_BLOCK_SIZE];
    // Name "x" + NUL at offset 0..100.
    header[0] = b'x';
    // Size field at 124..136 — 11 '7's + space terminator.
    for b in &mut header[124..135] {
        *b = b'7';
    }
    header[135] = b' ';
    // Mode bits + uid/gid zeros are fine as-is (the parser doesn't
    // read them); the rest of the header stays NUL.
    let err = read_ustar(&header).expect_err("oversize entry must be refused");
    let s = format!("{err}");
    assert!(
        s.contains("exceeds the") || s.contains("hard cap"),
        "expected MAX_TAR_ENTRY_BYTES rejection message, got: {s}"
    );
}

/// #1250 — invariants on the hard cap: must be far enough below
/// `usize::MAX` that `pos.checked_add(size)` cannot overflow even
/// after several iterations, AND must accommodate the largest
/// realistic bundle.
#[test]
fn read_ustar_oversize_cap_invariants_1250() {
    assert!(
        MAX_TAR_ENTRY_BYTES < usize::MAX / 4,
        "MAX_TAR_ENTRY_BYTES must be << usize::MAX so checked_add can never panic"
    );
    assert!(
        MAX_TAR_ENTRY_BYTES >= 100 * 1024 * 1024,
        "MAX_TAR_ENTRY_BYTES must accommodate the largest realistic forensic bundle"
    );
}

// --- FUPC coverage additions (cov-fupc) ---

/// `run_export` with an explicit `--output` writes the bundle there
/// and prints the path, returning exit 0.
#[test]
fn run_export_explicit_output_writes_bundle() {
    let tmp = TempDir::new().unwrap();
    let (conn, db_path) = open_tmp_db(&tmp);
    let id = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    drop(conn); // run_export reopens the db itself
    let output = tmp.path().join("explicit.tar");
    let args = ExportForensicBundleArgs {
        memory_id: id,
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: Some(output.clone()),
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let code = {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_export(&db_path, &args, &mut out).expect("run_export")
    };
    assert_eq!(code, 0);
    assert!(output.exists(), "bundle file must be written");
    let printed = String::from_utf8(stdout).unwrap();
    assert!(printed.contains("forensic bundle written"));
    assert!(printed.contains("explicit.tar"));
}

/// `run_export` with no `--output` derives a default
/// `forensic-bundle-<short>-<ts>.tar` name in the cwd. We run it in
/// a scoped cwd so the derived file lands under the tempdir.
#[test]
fn run_export_default_output_name_derived() {
    let tmp = TempDir::new().unwrap();
    let (conn, db_path) = open_tmp_db(&tmp);
    let id = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    drop(conn);
    let args = ExportForensicBundleArgs {
        memory_id: id.clone(),
        include_reflections: false,
        include_transcripts: false,
        include_atomisation_chain: false,
        output: None,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let code = {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_export(&db_path, &args, &mut out).expect("run_export default name")
    };
    assert_eq!(code, 0);
    let printed = String::from_utf8(stdout).unwrap();
    // The default name carries the 8-char short id prefix.
    let short: String = id.chars().take(8).collect();
    let prefix = format!("forensic-bundle-{short}-");
    assert!(
        printed.contains(&prefix),
        "default name must embed short id: {printed}"
    );
    // The default-name arm writes the bundle into the CWD (relative
    // path). Clean up the artifact so the test does not litter the
    // repo root. Recover the exact name from the stdout line.
    if let Some(name) = printed
        .lines()
        .find_map(|l| l.trim().strip_prefix("forensic bundle written: "))
    {
        let _ = fs::remove_file(name);
    }
}

/// `run_verify` returns exit 0 on a clean bundle and prints
/// "verification OK".
#[test]
fn run_verify_clean_bundle_exit_zero() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let id = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let args = ExportForensicBundleArgs {
        memory_id: id,
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let bundle_path = tmp.path().join("ok.tar");
    build(&conn, &args, &bundle_path, Some("2026-01-01T00:00:00Z")).expect("build");
    let vargs = VerifyForensicBundleArgs {
        bundle_path: bundle_path.clone(),
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let code = {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_verify(&vargs, &mut out).expect("run_verify")
    };
    assert_eq!(code, 0);
    let printed = String::from_utf8(stdout).unwrap();
    assert!(printed.contains("verification OK"));
}

/// `run_verify` returns exit 2 (not 1) on a tampered bundle and
/// prints "verification FAILED".
#[test]
fn run_verify_tampered_bundle_exit_two() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let id = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let args = ExportForensicBundleArgs {
        memory_id: id,
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let bundle_path = tmp.path().join("bad.tar");
    build(&conn, &args, &bundle_path, Some("2026-01-01T00:00:00Z")).expect("build");
    // Tamper a memory entry.
    let bytes = fs::read(&bundle_path).unwrap();
    let mut files = read_ustar(&bytes).unwrap();
    let key = files
        .keys()
        .find(|k| k.starts_with("memories/"))
        .unwrap()
        .clone();
    files.insert(key, b"tampered".to_vec());
    fs::write(&bundle_path, pack_to_vec(&files).unwrap()).unwrap();

    let vargs = VerifyForensicBundleArgs { bundle_path };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let code = {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run_verify(&vargs, &mut out).expect("run_verify")
    };
    assert_eq!(code, 2, "verification failure must exit 2 (#709)");
    let printed = String::from_utf8(stdout).unwrap();
    assert!(printed.contains("verification FAILED"));
}

/// `verify` flags an entry present in the tar but absent from the
/// manifest as an extra file (not part of the signed inventory).
#[test]
fn verify_detects_extra_file_in_bundle() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let id = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let args = ExportForensicBundleArgs {
        memory_id: id,
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let bundle_path = tmp.path().join("extra.tar");
    build(&conn, &args, &bundle_path, Some("2026-01-01T00:00:00Z")).expect("build");
    let bytes = fs::read(&bundle_path).unwrap();
    let mut files = read_ustar(&bytes).unwrap();
    files.insert("memories/intruder.json".to_string(), b"{}".to_vec());
    fs::write(&bundle_path, pack_to_vec(&files).unwrap()).unwrap();

    let report = verify(&bundle_path).expect("verify");
    assert!(
        report
            .extra_files
            .contains(&"memories/intruder.json".to_string()),
        "extra file must be reported: {:?}",
        report.extra_files
    );
    // #1907 — an injected file absent from the signed manifest must flip
    // the top-level verdict to NOT-ok, not just be recorded.
    assert!(
        !report.ok,
        "injected extra file must fail the bundle verdict: {report:#?}"
    );
}

/// `verify` reports a missing manifest as a hard error.
#[test]
fn verify_missing_manifest_errors() {
    let tmp = TempDir::new().unwrap();
    let mut files = BundleFiles::new();
    files.insert("memories/x.json".to_string(), b"{}".to_vec());
    let bundle_path = tmp.path().join("no-manifest.tar");
    fs::write(&bundle_path, pack_to_vec(&files).unwrap()).unwrap();
    let err = verify(&bundle_path).unwrap_err();
    assert!(format!("{err:#}").contains("missing manifest"));
}

/// `verify_edge_envelope` returns true for an unsigned edge (no
/// signature to falsify).
#[test]
fn verify_edge_envelope_unsigned_is_ok() {
    let edge = EdgeEnvelope {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: "reflects_on".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: "unsigned".into(),
        signature_hex: None,
    };
    assert!(verify_edge_envelope(&edge));
}

/// A signed edge with no `observed_by` is a broken envelope → false.
#[test]
fn verify_edge_envelope_signed_without_agent_is_false() {
    let edge = EdgeEnvelope {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: "reflects_on".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: "signed".into(),
        signature_hex: Some("deadbeef".into()),
    };
    assert!(!verify_edge_envelope(&edge));
}

/// A signed edge naming an agent whose key is not enrolled locally
/// is conservatively treated as a verification failure → false.
#[test]
fn verify_edge_envelope_unknown_signer_is_false() {
    let edge = EdgeEnvelope {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: "reflects_on".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        observed_by: Some("nobody:unenrolled".into()),
        valid_from: None,
        valid_until: None,
        attest_level: "signed".into(),
        signature_hex: Some("deadbeef".into()),
    };
    assert!(!verify_edge_envelope(&edge));
}

/// `SignatureStatus` + `VerificationReport` serialize to JSON (the
/// shape `run_verify` prints).
#[test]
fn verification_report_serializes() {
    let report = VerificationReport {
        ok: true,
        bundle_path: "/x.tar".into(),
        manifest_present: true,
        schema_version: BUNDLE_SCHEMA_VERSION,
        memory_id: "abc".into(),
        signer_agent_id: None,
        signature_status: SignatureStatus::Absent,
        tampered_files: Vec::new(),
        missing_files: Vec::new(),
        extra_files: Vec::new(),
        chain_edges_failed: Vec::new(),
    };
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(json.contains("\"ok\":true"));
    assert!(json.contains("abc"));
}
