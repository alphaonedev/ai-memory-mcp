// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::storage::sqlite_transcript_fetch` (#10749 Phase 3C A13).

use std::io::Write;

use ai_memory::storage::sqlite_transcript_fetch::{MAX_DECOMPRESSED_BYTES, fetch};
use ai_memory::storage::zstd_decompress_for_test as zstd_decompress;

fn compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = zstd::stream::write::Encoder::new(&mut out, 3).expect("encoder");
    enc.write_all(input).expect("write");
    enc.finish().expect("finish");
    out
}

#[test]
fn zstd_decompress_roundtrip_and_bomb_cap() {
    let payload = b"hello transcript";
    let compressed = compress(payload);
    assert_eq!(zstd_decompress(&compressed).expect("decode"), payload);

    let oversized = vec![b'A'; MAX_DECOMPRESSED_BYTES + 1024];
    let bomb = compress(&oversized);
    let err = zstd_decompress(&bomb).expect_err("must reject oversized blob");
    assert!(err.to_string().contains("decompression bomb"));
}

#[test]
fn fetch_returns_none_when_absent_and_some_when_present() {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open db");
    assert_eq!(fetch(&conn, "missing-id").expect("fetch absent"), None);
    let t = ai_memory::transcripts::storage::store(&conn, "default", "transcript body", None)
        .expect("store");
    assert_eq!(
        fetch(&conn, &t.id).expect("fetch present").as_deref(),
        Some("transcript body")
    );
}
