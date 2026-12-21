// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite transcript fetch + bounded zstd decompression helper
//! (lifted from `src/transcripts/storage.rs` so `store` (L3) reads
//! transcripts without an upward dependency on `transcripts` (L4), #10749).

use std::io::Read;

use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, OptionalExtension, params};

/// v0.7.0 I1 hardening — hard cap on the size of a single decompressed
/// transcript. A pathological zstd blob (e.g. 1 KB compressed → 1 GB
/// decompressed) would otherwise OOM the daemon when [`fetch`] runs.
/// 16 MiB is large enough that no legitimate transcript stored via
/// `transcripts::storage::store` is rejected (the store path itself ingests
/// `&str`, so rows above this ceiling could only have been hand-crafted by a
/// hostile writer with direct DB access). Surfaced as a constant so a
/// downstream operator can audit the boundary in a code review without
/// chasing magic numbers across modules.
pub use crate::models::subsystem_consts::MAX_DECOMPRESSED_BYTES;

/// Fetch + decompress the transcript identified by `id`. Returns
/// `Ok(None)` when no row matches; callers treat that as "transcript
/// expired or never existed" and surface a structured error upstream.
///
/// # Errors
///
/// Returns an error when the row exists but the blob cannot be
/// decoded (corrupt blob, OOM during decompression) or when the
/// decompressed bytes are not valid UTF-8.
pub fn fetch(conn: &Connection, id: &str) -> Result<Option<String>> {
    let row: Option<Vec<u8>> = conn
        .query_row(
            "SELECT content_blob FROM memory_transcripts WHERE id = ?1",
            params![id],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()
        .context("SELECT memory_transcripts failed")?;

    let Some(blob) = row else {
        return Ok(None);
    };

    let bytes = zstd_decompress(&blob).context("zstd decompression failed")?;
    let text = String::from_utf8(bytes).context("transcript blob did not decode to valid UTF-8")?;
    Ok(Some(text))
}

/// v0.7.0 I1 hardening — bounded zstd decoder.
///
/// Streams the decoder one fixed-size chunk at a time and bails the
/// moment the accumulated decompressed length would exceed
/// [`MAX_DECOMPRESSED_BYTES`]. Without this cap a hostile writer with
/// direct DB access could ship a small (~1 KB) zstd blob that decodes
/// into gigabytes and OOMs the daemon (a classic decompression bomb).
///
/// On overflow the function returns an error AND emits a structured
/// `tracing::warn!` line under the `transcripts.bomb` target so a
/// downstream audit log captures the rejection without the SQLite
/// row id (the caller does not pass it in here — the surrounding
/// [`fetch`] caller logs the id alongside the bubbled error).
pub(crate) fn zstd_decompress(input: &[u8]) -> Result<Vec<u8>> {
    // Cap the initial allocation too — a blob whose compressed size
    // alone is enormous is itself a smell, but `with_capacity` on a
    // hostile input shouldn't reserve gigabytes upfront either.
    let init_cap = std::cmp::min(input.len() * 4, MAX_DECOMPRESSED_BYTES);
    let mut out = Vec::with_capacity(init_cap);
    let mut decoder = zstd::stream::read::Decoder::new(input)?;
    // 64 KiB read window — large enough to amortise syscall overhead
    // on a normal-sized transcript, small enough to bound the
    // post-overflow drain to a single buffer.
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = decoder.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_DECOMPRESSED_BYTES {
            const M_BOMB: &str = "rejecting transcript: decompressed size would exceed cap";
            let cap_bytes = MAX_DECOMPRESSED_BYTES;
            let so_far = out.len();
            tracing::warn!(target: "transcripts.bomb", cap_bytes, so_far, "{M_BOMB}");
            return Err(anyhow!(
                "transcript decompression exceeded {} byte cap (decompression bomb defence)",
                MAX_DECOMPRESSED_BYTES
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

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
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open db");
        assert_eq!(fetch(&conn, "missing-id").expect("fetch absent"), None);
        let t = crate::transcripts::storage::store(&conn, "default", "transcript body", None)
            .expect("store");
        assert_eq!(
            fetch(&conn, &t.id).expect("fetch present").as_deref(),
            Some("transcript body")
        );
    }
}
